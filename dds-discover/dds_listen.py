#!/usr/bin/env python3
"""Subscribe to a DDS topic using advertised writer QoS and print raw samples as hex."""

import argparse
import ipaddress
import math
import socket
import struct
import sys
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Optional, Tuple

import dds_logging
from dds_qos import partitions
from dds_topics import (
    ACKNACK,
    DATA,
    HEARTBEAT,
    INFO_DST,
    MAX_DOMAIN,
    PID_SENTINEL,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    UNKNOWN_READER,
    TopicDiscovery,
    WriterState,
    encode_sequence,
    parameter,
    parameter_list,
    read_string,
    run_discovery,
    sequence_number,
    submessage,
    time_stamp,
)

PUBLICATIONS_WRITER = bytes.fromhex("000003c2")
SUBSCRIPTIONS_WRITER = bytes.fromhex("000004c2")
SUBSCRIPTIONS_READER = bytes.fromhex("000004c7")
PUBLICATIONS_DETECTOR = 1 << 3
SUBSCRIPTIONS_ANNOUNCER = 1 << 4
SUBSCRIPTIONS_DETECTOR = 1 << 5

PID_RELIABILITY = 0x001A
PID_OWNERSHIP = 0x001F
PID_PARTITION = 0x0029
PID_UNICAST_LOCATOR = 0x002F
PID_DEFAULT_UNICAST_LOCATOR = 0x0031
PID_BUILTIN_ENDPOINT_SET = 0x0058
PID_ENDPOINT_GUID = 0x005A
PID_DATA_REPRESENTATION = 0x0073
PID_TYPE_INFORMATION = 0x0075
READER_FOR_WRITER_KIND = {0x02: 0x07, 0x03: 0x04}


@dataclass(frozen=True)
class LocalReader:
    entity_id: bytes
    reliable: bool
    ownership: int
    type_information: bytes
    partitions: tuple


@dataclass
class RemoteWriter:
    reader_kind: int
    reliable: bool
    ownership: int
    partitions: tuple
    address: Optional[Tuple[str, int]]
    reported: WriterState


def has_wildcards(name):
    return any(character in name for character in "*?[\\")


def partitions_match(left, right):
    if not has_wildcards(left):
        return fnmatchcase(left, right)
    if not has_wildcards(right):
        return fnmatchcase(right, left)
    return False


def encode_string(value):
    data = value.encode("utf-8") + b"\0"
    return struct.pack("<I", len(data)) + data


def unicast_locator(value, order, source_ip):
    if len(value) != 24:
        return None
    kind, port = struct.unpack_from(order + "iI", value)
    if kind == 1 and 0 < port <= 65535 and value[20:] == socket.inet_aton(source_ip):
        return source_ip, port
    return None


class TopicListener(TopicDiscovery):
    # Announce the participant, receive publications, and publish our subscription.
    builtin_endpoints = 0x03 | PUBLICATIONS_DETECTOR | SUBSCRIPTIONS_ANNOUNCER

    def __init__(self, sock, domain, topic, type_name, reliable, partition):
        super().__init__(sock, domain)
        self.topic = topic
        self.type_name = type_name
        self.reliable = reliable
        self.partition = partition
        self.readers = {}
        self.readers_by_id = {}
        self.subscriptions = []
        self.subscription_peers = {}
        self.user_addresses = {}
        self.writers = {}
        self.publication_sequences = {}
        self.heartbeat_count = 0
        self.samples = 0

    def announce(self, group):
        super().announce(group)
        for prefix in self.subscription_peers:
            self.send_subscriptions(prefix)

    def participant(self, prefix, body, flags, order, source):
        result = super().participant(prefix, body, flags, order, source)
        if result is None:
            return
        params, order = result
        locator = params.get(PID_DEFAULT_UNICAST_LOCATOR, b"")
        self.user_addresses[prefix] = unicast_locator(locator, order, source[0])
        endpoints = params.get(PID_BUILTIN_ENDPOINT_SET, b"")
        if len(endpoints) == 4:
            mask, = struct.unpack(order + "I", endpoints)
            if mask & SUBSCRIPTIONS_DETECTOR and prefix not in self.subscription_peers:
                self.subscription_peers[prefix] = 1
                self.send_subscriptions(prefix)

    def announce_reader(self, reader):
        ip, port = self.sock.getsockname()
        locator = struct.pack("<iI", 1, port) + bytes(12) + socket.inet_aton(ip)
        reliability = 2 if reader.reliable else 1
        fields = [
            parameter(PID_ENDPOINT_GUID, self.prefix + reader.entity_id),
            parameter(PID_TOPIC_NAME, encode_string(self.topic)),
            parameter(PID_TYPE_NAME, encode_string(self.type_name)),
            parameter(PID_UNICAST_LOCATOR, locator),
            parameter(PID_RELIABILITY, struct.pack("<iII", reliability, 0, 0)),
            parameter(PID_OWNERSHIP, struct.pack("<i", reader.ownership)),
            parameter(PID_DATA_REPRESENTATION, struct.pack("<Ihh", 2, 0, 2)),
        ]
        names = reader.partitions
        if names != ("",):
            value = bytearray(struct.pack("<I", len(names)))
            for name in names:
                encoded = encode_string(name)
                value.extend(encoded + bytes(-len(encoded) % 4))
            fields.append(parameter(PID_PARTITION, value))
        if reader.type_information:
            fields.append(parameter(PID_TYPE_INFORMATION, reader.type_information))
        payload = b"\x00\x03\x00\x00" + b"".join(fields) + parameter(PID_SENTINEL, b"")
        self.subscriptions.append(payload)

        for prefix in self.subscription_peers:
            self.send_subscriptions(prefix)
        mode = "reliable" if reader.reliable else "best effort"
        print(f"Listening on {self.topic} ({self.type_name}) with {mode} QoS "
              f"and partitions {list(names)!r}.", file=sys.stderr, flush=True)

    def send_subscriptions(self, prefix):
        first_pending = self.subscription_peers[prefix]
        last = len(self.subscriptions)
        if first_pending > last:
            return
        header = self.header + submessage(INFO_DST, prefix)
        endpoints = SUBSCRIPTIONS_READER + SUBSCRIPTIONS_WRITER
        destination = self.peers[prefix]
        timestamp = time_stamp()
        for sequence in range(first_pending, last + 1):
            body = struct.pack("<HH", 0, 16) + endpoints + encode_sequence(sequence)
            data = submessage(DATA, body + self.subscriptions[sequence - 1], 0x05)
            dds_logging.log(3, "TX SEDP subscription DATA to %s:%d sequence=%d",
                            *destination, sequence)
            self.sock.sendto(header + timestamp + data, destination)
        self.heartbeat_count = (self.heartbeat_count + 1) & 0xFFFFFFFF
        body = endpoints + encode_sequence(1) + encode_sequence(last)
        body += struct.pack("<I", self.heartbeat_count)
        dds_logging.log(3, "TX SEDP HEARTBEAT to %s:%d last=%d", *destination, last)
        self.sock.sendto(header + submessage(HEARTBEAT, body), destination)

    def sample_received(self, prefix, writer, sequence, payload):
        if writer == PUBLICATIONS_WRITER:
            self.publication(prefix, sequence, payload)
            return
        remote = self.writers[prefix + writer]
        reported = remote.reported
        if reported.has(sequence):
            return
        if self.reliable is False or not remote.reliable:
            reported.mark(reported.base, sequence - 1)
        reported.mark(sequence, sequence)
        self.samples += 1
        guid = (prefix + writer).hex()
        print(f"{sequence}\t{guid}\t{len(payload)}\t{payload.hex()}", flush=True)

    def publication(self, prefix, sequence, payload):
        params, order = parameter_list(payload)
        topic = read_string(params.get(PID_TOPIC_NAME, b""), order)
        type_name = read_string(params.get(PID_TYPE_NAME, b""), order)
        guid = params.get(PID_ENDPOINT_GUID, b"")
        if topic != self.topic or not type_name or len(guid) != 16 or guid[:12] != prefix:
            dds_logging.log(2, "Skipped writer %s: unexpected topic %r or invalid discovery data",
                            guid.hex(), topic)
            return
        dds_logging.log(1, "Discovered writer %s at %s for %r",
                        guid.hex(), self.peers[prefix][0], topic)
        if self.type_name is not None and type_name != self.type_name:
            dds_logging.log(2, "Skipped writer %s: type %r does not match %r",
                            guid.hex(), type_name, self.type_name)
            return
        reader_kind = READER_FOR_WRITER_KIND.get(guid[-1])
        if reader_kind is None:
            dds_logging.log(2, "Skipped writer %s: unsupported writer kind", guid.hex())
            return
        if sequence <= self.publication_sequences.get(guid, 0):
            return
        self.publication_sequences[guid] = sequence
        if self.configure_reader(prefix, guid, type_name, reader_kind, params, order):
            return
        self.writers.pop(guid, None)

    def configure_reader(self, prefix, guid, type_name, reader_kind, params, order):
        # DDS writers default to reliable delivery and shared ownership.
        offered, = struct.unpack_from(order + "i", params.get(
            PID_RELIABILITY, struct.pack(order + "i", 2),
        ))
        dds_logging.log(2, "Writer %s reliability=%s (%s), override=%r",
                        guid.hex(), {1: "best effort", 2: "reliable"}.get(offered, offered),
                        "advertised" if PID_RELIABILITY in params else "DDS default",
                        self.reliable)
        if offered not in (1, 2) or (self.reliable is True and offered != 2):
            dds_logging.log(2, "Skipped writer %s: incompatible reliability", guid.hex())
            return False
        reliable = offered == 2 if self.reliable is None else self.reliable
        ownership, = struct.unpack_from(order + "i", params.get(PID_OWNERSHIP, bytes(4)))
        if ownership not in (0, 1):
            dds_logging.log(2, "Skipped writer %s: unsupported ownership %d",
                            guid.hex(), ownership)
            return False

        offered_names = partitions(params[PID_PARTITION], order) if PID_PARTITION in params else []
        offered_names = tuple(offered_names or [""])
        dds_logging.log(2, "Writer %s partitions=%r (%s), override=%r; ownership=%s (%s)",
                        guid.hex(), offered_names,
                        "advertised" if PID_PARTITION in params else "DDS default",
                        self.partition, "exclusive" if ownership else "shared",
                        "advertised" if PID_OWNERSHIP in params else "DDS default")
        if self.partition is not None:
            names = (self.partition,)
            if not any(partitions_match(self.partition, name) for name in offered_names):
                dds_logging.log(2, "Skipped writer %s: partition mismatch", guid.hex())
                return False
        else:
            names = tuple(sorted({name for name in offered_names if not has_wildcards(name)}))
            if not names:
                dds_logging.log(2, "Skipped writer %s: concrete partition required", guid.hex())
                print(f"Writer {guid.hex()} advertises wildcard partitions "
                      f"{list(offered_names)!r}. Use --partition with a matching concrete name.",
                      file=sys.stderr, flush=True)
                return False

        locator = params.get(PID_UNICAST_LOCATOR, b"")
        address = unicast_locator(locator, order, self.peers[prefix][0])
        previous = self.writers.get(guid)
        reported = previous.reported if previous is not None else WriterState()
        self.writers[guid] = RemoteWriter(reader_kind, offered == 2, ownership, offered_names,
                                          address, reported)
        self.type_name = type_name
        dds_logging.log(1, "Selected QoS for writer %s: %s, %s ownership, partitions=%r",
                        guid.hex(), "reliable" if reliable else "best effort",
                        "exclusive" if ownership else "shared", names)
        profile = reader_kind, reliable, ownership, names
        if profile not in self.readers:
            entity_id = (len(self.readers) + 1).to_bytes(3, "big") + bytes((reader_kind,))
            type_information = params.get(PID_TYPE_INFORMATION, b"") if order == "<" else b""
            reader = LocalReader(entity_id, reliable, ownership, type_information, names)
            self.readers[profile] = reader
            self.readers_by_id[entity_id] = reader
            self.announce_reader(reader)
        return True

    def readers_for(self, prefix, writer, reader):
        if writer == PUBLICATIONS_WRITER:
            return super().readers_for(prefix, writer, reader)
        matched = self.writers.get(prefix + writer)
        if matched is None:
            return ()
        if reader != UNKNOWN_READER:
            return (reader,) if reader in self.readers_by_id else ()
        return tuple(
            local.entity_id for local in self.readers_by_id.values()
            if local.entity_id[-1] == matched.reader_kind
            and local.ownership == matched.ownership
            and (not local.reliable or matched.reliable)
            and any(partitions_match(left, right)
                    for left in local.partitions for right in matched.partitions)
        )

    def ack_destination(self, prefix, writer, local_reader):
        if writer == PUBLICATIONS_WRITER:
            return super().ack_destination(prefix, writer, local_reader)
        if self.readers_by_id[local_reader].reliable:
            return self.writers[prefix + writer].address or self.user_addresses.get(prefix)
        return None

    def record(self, prefix, state, sequence, payload, skip, writer, local_reader):
        if writer != PUBLICATIONS_WRITER and not self.readers_by_id[local_reader].reliable:
            # A best-effort reader advances past samples that were lost.
            state.mark(state.base, sequence - 1)
        super().record(prefix, state, sequence, payload, skip, writer, local_reader)

    def endpoint(self, prefix, kind, body, flags, order):
        if kind != ACKNACK:
            super().endpoint(prefix, kind, body, flags, order)
            return
        if len(body) < 24 or prefix not in self.subscription_peers:
            return
        if body[:8] != SUBSCRIPTIONS_READER + SUBSCRIPTIONS_WRITER:
            return
        base = sequence_number(body, 8, order)
        count, = struct.unpack_from(order + "I", body, 16)
        last = len(self.subscriptions)
        if not 1 <= base <= last + 1 or count > 256 or len(body) < 24 + 4 * ((count + 31) // 32):
            return
        dds_logging.log(3, "RX SEDP ACKNACK from %s base=%d bitmap_bits=%d",
                        prefix.hex(), base, count)
        self.subscription_peers[prefix] = base


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", type=int, help=f"DDS domain ID (0 through {MAX_DOMAIN})")
    parser.add_argument("topic", help="exact DDS topic name")
    parser.add_argument("--type", dest="type_name", help="require this exact DDS type name")
    parser.add_argument("--interface", type=ipaddress.IPv4Address,
                        help="local IPv4 address on the DDS network")
    parser.add_argument("--seconds", type=float, help="stop after this many seconds")
    reliability = parser.add_mutually_exclusive_group()
    reliability.add_argument("--reliable", dest="reliable", action="store_true",
                             help="require reliable delivery")
    reliability.add_argument("--best-effort", dest="reliable", action="store_false",
                             help="request best-effort delivery")
    parser.set_defaults(reliable=None)
    parser.add_argument("--partition", help="override the partition advertised by writers")
    dds_logging.add_argument(parser)
    args = parser.parse_args()
    dds_logging.configure(args.verbose)
    if not 0 <= args.domain <= MAX_DOMAIN:
        parser.error(f"domain must be between 0 and {MAX_DOMAIN}")
    if args.seconds is not None and (not math.isfinite(args.seconds) or args.seconds <= 0):
        parser.error("--seconds must be finite and positive")
    for name in (args.topic, args.type_name, args.partition):
        if name is not None and ("\0" in name or len(name.encode("utf-8")) > 255):
            parser.error("topic, type, and partition must fit in 255 UTF-8 bytes without NULs")
    if not args.topic:
        parser.error("topic must be nonempty")

    def create_listener(sock, domain):
        return TopicListener(sock, domain, args.topic, args.type_name, args.reliable,
                             args.partition)

    print("SEQUENCE\tWRITER GUID\tBYTES\tSERIALIZED SAMPLE HEX", flush=True)
    print(f"Looking for writers on domain {args.domain}, topic {args.topic}.",
          file=sys.stderr, flush=True)
    try:
        interface = str(args.interface) if args.interface else None
        listener = run_discovery(args.domain, interface, args.seconds, create_listener)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"DDS subscription failed: {exc}. Check the local --interface address.",
              file=sys.stderr)
        return 1

    print(f"Received {listener.samples} samples from {len(listener.writers)} discovered writers.",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
