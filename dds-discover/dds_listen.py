#!/usr/bin/env python3
"""Subscribe to one DDS topic and print serialized RTPS samples as hexadecimal."""

import argparse
import ipaddress
import math
import socket
import struct
import sys

from dds_topics import (
    ACKNACK,
    DATA,
    HEARTBEAT,
    INFO_DST,
    MAX_DOMAIN,
    PID_SENTINEL,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    TopicDiscovery,
    bitmap_sequences,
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
PID_PARTITION = 0x0029
PID_UNICAST_LOCATOR = 0x002F
PID_DEFAULT_UNICAST_LOCATOR = 0x0031
PID_BUILTIN_ENDPOINT_SET = 0x0058
PID_ENDPOINT_GUID = 0x005A
PID_DATA_REPRESENTATION = 0x0073
PID_TYPE_INFORMATION = 0x0075
READER_FOR_WRITER_KIND = {0x02: 0x07, 0x03: 0x04}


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
        self.reader = None
        self.subscription = None
        self.subscription_peers = set()
        self.acknowledged = set()
        self.user_addresses = {}
        self.writers = {}
        self.heartbeat_count = 0
        self.samples = 0

    def announce(self, group):
        super().announce(group)
        for prefix in self.subscription_peers - self.acknowledged:
            self.send_subscription(prefix)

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
                self.subscription_peers.add(prefix)
                self.send_subscription(prefix)

    def create_subscription(self, reader_kind, type_information):
        self.reader = bytes((0, 0, 1, reader_kind))
        ip, port = self.sock.getsockname()
        locator = struct.pack("<iI", 1, port) + bytes(12) + socket.inet_aton(ip)
        reliability = 2 if self.reliable else 1
        fields = [
            parameter(PID_ENDPOINT_GUID, self.prefix + self.reader),
            parameter(PID_TOPIC_NAME, encode_string(self.topic)),
            parameter(PID_TYPE_NAME, encode_string(self.type_name)),
            parameter(PID_UNICAST_LOCATOR, locator),
            parameter(PID_RELIABILITY, struct.pack("<iII", reliability, 0, 0)),
            parameter(PID_DATA_REPRESENTATION, struct.pack("<Ihh", 2, 0, 2)),
        ]
        if self.partition:
            fields.append(parameter(PID_PARTITION, struct.pack("<I", 1)
                                    + encode_string(self.partition)))
        if type_information:
            fields.append(parameter(PID_TYPE_INFORMATION, type_information))
        self.subscription = b"\x00\x03\x00\x00" + b"".join(fields)
        self.subscription += parameter(PID_SENTINEL, b"")

        for prefix in self.subscription_peers:
            self.send_subscription(prefix)
        print(f"Discovered {self.topic} ({self.type_name}). Listening for samples.",
              file=sys.stderr, flush=True)

    def send_subscription(self, prefix):
        if self.subscription is None:
            return
        target = submessage(INFO_DST, prefix)
        endpoints = SUBSCRIPTIONS_READER + SUBSCRIPTIONS_WRITER
        body = struct.pack("<HH", 0, 16) + endpoints + encode_sequence(1)
        data = submessage(DATA, body + self.subscription, 0x05)
        self.heartbeat_count = (self.heartbeat_count + 1) & 0xFFFFFFFF
        body = endpoints + encode_sequence(1) * 2 + struct.pack("<I", self.heartbeat_count)
        heartbeat = submessage(HEARTBEAT, body)
        packet = self.header + target + time_stamp() + data + heartbeat
        self.sock.sendto(packet, self.peers[prefix])

    def sample_received(self, prefix, writer, sequence, payload):
        if writer == PUBLICATIONS_WRITER:
            self.publication(prefix, payload)
            return
        self.samples += 1
        guid = (prefix + writer).hex()
        print(f"{sequence}\t{guid}\t{len(payload)}\t{payload.hex()}", flush=True)

    def publication(self, prefix, payload):
        params, order = parameter_list(payload)
        topic = read_string(params.get(PID_TOPIC_NAME, b""), order)
        type_name = read_string(params.get(PID_TYPE_NAME, b""), order)
        guid = params.get(PID_ENDPOINT_GUID, b"")
        if topic != self.topic or not type_name or len(guid) != 16 or guid[:12] != prefix:
            return
        if self.type_name is not None and type_name != self.type_name:
            return
        reader_kind = READER_FOR_WRITER_KIND.get(guid[-1])
        if reader_kind is None or (self.reader is not None and self.reader[-1] != reader_kind):
            return
        locator = params.get(PID_UNICAST_LOCATOR, b"")
        self.writers[guid] = unicast_locator(locator, order, self.peers[prefix][0])
        if self.reader is None:
            self.type_name = type_name
            type_information = params.get(PID_TYPE_INFORMATION) if order == "<" else None
            self.create_subscription(reader_kind, type_information)

    def reader_for(self, prefix, writer):
        if writer == PUBLICATIONS_WRITER:
            return super().reader_for(prefix, writer)
        if prefix + writer in self.writers:
            return self.reader
        return None

    def ack_destination(self, prefix, writer):
        if writer == PUBLICATIONS_WRITER:
            return super().ack_destination(prefix, writer)
        if self.reliable:
            return self.writers[prefix + writer] or self.user_addresses.get(prefix)
        return None

    def record(self, prefix, state, sequence, payload, skip, writer):
        if writer != PUBLICATIONS_WRITER and not self.reliable:
            # A best-effort reader advances past samples that were lost.
            state.mark(state.base, sequence - 1)
        super().record(prefix, state, sequence, payload, skip, writer)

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
        if not 1 <= base <= 2 or count > 256 or len(body) < 24 + 4 * ((count + 31) // 32):
            return
        if base > 1:
            self.acknowledged.add(prefix)
        elif 1 in bitmap_sequences(body, 20, count, base, order):
            self.acknowledged.discard(prefix)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", type=int, help=f"DDS domain ID (0 through {MAX_DOMAIN})")
    parser.add_argument("topic", help="exact DDS topic name")
    parser.add_argument("--type", dest="type_name", help="require this exact DDS type name")
    parser.add_argument("--interface", type=ipaddress.IPv4Address,
                        help="local IPv4 address on the DDS network")
    parser.add_argument("--seconds", type=float, help="stop after this many seconds")
    parser.add_argument("--reliable", action="store_true", help="request reliable delivery")
    parser.add_argument("--partition", help="DDS partition (default: the empty partition)")
    args = parser.parse_args()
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
