#!/usr/bin/env python3
"""List topic names and types advertised on one DDS domain over RTPS UDP/IPv4."""

import argparse
import ipaddress
import math
import secrets
import selectors
import socket
import struct
import sys
import time

import dds_logging
from dds_discover import (
    DATA,
    DOMAIN_GAIN,
    MAX_DOMAIN,
    MULTICAST_GROUP,
    PARTICIPANT_ENTITY,
    PID_DOMAIN_ID,
    PID_PARTICIPANT_GUID,
    PID_SENTINEL,
    PID_STATUS_INFO,
    PORT_BASE,
    SPDP_WRITER,
    read_parameters,
)


ACKNACK = 0x06
GAP = 0x08
INFO_TS = 0x09
INFO_DST = 0x0E
HEARTBEAT = 0x07
DATA_FRAG = 0x16
ZERO_PREFIX = bytes(12)
UNKNOWN_READER = bytes(4)
VERSION = b"\x02\x05"
VENDOR_UNKNOWN = b"\x00\x00"
PID_TOPIC_NAME = 0x0005
PID_TYPE_NAME = 0x0007
PID_METATRAFFIC_UNICAST_LOCATOR = 0x0032

# Each SEDP writer is paired with the built-in reader with entity kind 0xc7.
SEDP_WRITERS = {
    bytes.fromhex("000002c2"): "topic",
    bytes.fromhex("000003c2"): "writer",
    bytes.fromhex("000004c2"): "reader",
}
BUILTIN_READERS = (1 << 29) | (1 << 5) | (1 << 3)
MAX_SAMPLE_SIZE = 4 * 1024 * 1024


def submessage(kind, body, flags=1):
    return struct.pack("<BBH", kind, flags, len(body)) + body


def parameter(kind, value):
    padded = value + bytes(-len(value) % 4)
    return struct.pack("<HH", kind, len(padded)) + padded


def sequence_number(packet, offset, order):
    high, low = struct.unpack_from(order + "iI", packet, offset)
    return (high << 32) | low


def encode_sequence(number):
    return struct.pack("<iI", number >> 32, number & 0xFFFFFFFF)


def time_stamp():
    seconds, nanoseconds = divmod(time.time_ns(), 1_000_000_000)
    fraction = (nanoseconds << 32) // 1_000_000_000
    return submessage(INFO_TS, struct.pack("<II", seconds, fraction))


def participant_announcement(header, prefix, domain, address, port, sequence,
                             builtin_endpoints=BUILTIN_READERS | 0x03):
    locator = struct.pack("<iI", 1, port) + bytes(12) + socket.inet_aton(address)
    payload = b"\x00\x03\x00\x00" + b"".join((
        parameter(PID_PARTICIPANT_GUID, prefix + PARTICIPANT_ENTITY),
        parameter(0x0015, VERSION),
        parameter(0x0016, VENDOR_UNKNOWN),
        parameter(PID_DOMAIN_ID, struct.pack("<I", domain)),
        parameter(PID_METATRAFFIC_UNICAST_LOCATOR, locator),
        parameter(0x0031, locator),  # Default unicast locator
        parameter(0x0002, struct.pack("<iI", 12, 0)),  # Participant lease
        parameter(0x0058, struct.pack("<I", builtin_endpoints)),
        parameter(PID_SENTINEL, b""),
    ))
    body = struct.pack("<HH", 0, 16) + UNKNOWN_READER + SPDP_WRITER
    return header + time_stamp() + submessage(
        DATA, body + encode_sequence(sequence) + payload, 0x05,
    )


def submessages(packet):
    if len(packet) < 20 or packet[:5] != b"RTPS\x02":
        return
    offset = 20
    while offset + 4 <= len(packet):
        kind, flags = packet[offset:offset + 2]
        order = "<" if flags & 1 else ">"
        size, = struct.unpack_from(order + "H", packet, offset + 2)
        start = offset + 4
        end = start + size if size or kind in (0x01, INFO_TS) else len(packet)
        if end > len(packet):
            return
        yield kind, flags, order, packet[start:end]
        offset = end


def data_payload(body, flags, order, minimum):
    if len(body) < minimum:
        raise ValueError("Short DATA submessage")
    inline_offset, = struct.unpack_from(order + "H", body, 2)
    start = 4 + inline_offset
    if not minimum <= start <= len(body):
        raise ValueError("Invalid inline parameter offset")
    disposed = False
    if flags & 0x02:
        inline, start = read_parameters(body, start, len(body), order)
        status = inline.get(PID_STATUS_INFO, b"")
        disposed = len(status) == 4 and bool(status[3] & 0x03)
    return body[start:], disposed


def parameter_list(payload):
    order = {b"\x00\x02": ">", b"\x00\x03": "<"}.get(payload[:2])
    if order is None:
        raise ValueError("Unsupported representation")
    parameters, _ = read_parameters(payload, 4, len(payload), order)
    return parameters, order


def read_string(value, order):
    if len(value) < 5:
        return ""
    size, = struct.unpack_from(order + "I", value)
    if not 1 <= size <= len(value) - 4 or value[3 + size] != 0:
        return ""
    return value[4:3 + size].decode("utf-8", errors="replace")


def bitmap_sequences(body, offset, count, base, order):
    words = (count + 31) // 32
    if count > 256 or len(body) < offset + 4 * words:
        raise ValueError("Invalid sequence bitmap")
    for index in range(words):
        word, = struct.unpack_from(order + "I", body, offset + 4 * index)
        for bit in range(min(32, count - 32 * index)):
            if word & (1 << (31 - bit)):
                yield base + 32 * index + bit


class WriterState:
    def __init__(self):
        self.base = 1
        self.known = []
        self.count = 0
        self.fragments = {}

    def mark(self, first, last):
        """Record a received or unavailable range and advance the ACK base."""
        if last < max(first, self.base):
            return
        result = []
        for low, high in self.known:
            if high + 1 < first:
                result.append((low, high))
            elif last + 1 < low:
                result.append((first, last))
                first, last = low, high
            else:
                first, last = min(first, low), max(last, high)
        result.append((first, last))
        if result[0][0] <= self.base:
            _, high = result.pop(0)
            self.base = high + 1
        self.known = result
        for sequence in tuple(self.fragments):
            if self.has(sequence):
                del self.fragments[sequence]

    def has(self, sequence):
        return sequence < self.base or any(low <= sequence <= high for low, high in self.known)

    def ack(self, first, last):
        self.mark(self.base, first - 1)
        missing = [number - self.base
                   for number in range(self.base, min(last + 1, self.base + 256))
                   if not self.has(number)]
        bits = missing[-1] + 1 if missing else 0
        bitmap = [0] * ((bits + 31) // 32)
        for bit in missing:
            bitmap[bit // 32] |= 1 << (31 - bit % 32)
        self.count += 1
        encoded = encode_sequence(self.base) + struct.pack("<I", bits)
        encoded += b"".join(struct.pack("<I", word) for word in bitmap)
        return encoded + struct.pack("<I", self.count), bool(missing)

    def fragment(self, sequence, body, flags, order):
        if len(body) < 32:
            return None
        start, count, size, total = struct.unpack_from(order + "IHHI", body, 20)
        if not start or not count or not size or not 4 <= total <= MAX_SAMPLE_SIZE:
            return None
        expected = (total + size - 1) // size
        if expected > 8192 or start + count - 1 > expected:
            return None
        payload, disposed = data_payload(body, flags, order, 32)
        begin = (start - 1) * size
        usable = min(total - begin, count * size)
        if len(payload) < usable:
            return None

        # Keep a bounded number of partially received samples per writer.
        if sequence not in self.fragments:
            if len(self.fragments) >= 8:
                return None
            self.fragments[sequence] = (size, total, {}, disposed or bool(flags & 0x04))
        stored_size, stored_total, parts, skip = self.fragments[sequence]
        if (size, total) != (stored_size, stored_total):
            return None
        if disposed and not skip:
            skip = True
            self.fragments[sequence] = (size, total, parts, skip)
        for index in range(count):
            fragment = payload[index * size:min(usable, (index + 1) * size)]
            parts[start + index] = fragment
        if len(parts) != expected:
            return None
        return b"".join(parts[index] for index in range(1, expected + 1)), skip


class TopicDiscovery:
    builtin_endpoints = BUILTIN_READERS | 0x03

    def __init__(self, sock, domain):
        self.sock = sock
        self.domain = domain
        self.prefix = secrets.token_bytes(12)
        self.header = b"RTPS" + VERSION + VENDOR_UNKNOWN + self.prefix
        self.sequence = 0
        self.peers = {}
        self.states = {}
        self.topics = {}

    def announcement(self):
        address, port = self.sock.getsockname()
        self.sequence += 1
        return participant_announcement(
            self.header, self.prefix, self.domain, address, port, self.sequence,
            self.builtin_endpoints,
        )

    def announce(self, group):
        dds_logging.log(3, "TX participant announcement to %s:%d", *group)
        self.sock.sendto(self.announcement(), group)

    def participant(self, prefix, body, flags, order, source):
        if not flags & 0x04:
            return
        payload, disposed = data_payload(body, flags, order, 20)
        if disposed:
            return
        params, order = parameter_list(payload)
        if params.get(PID_PARTICIPANT_GUID) != prefix + PARTICIPANT_ENTITY:
            return
        domain = params.get(PID_DOMAIN_ID)
        if domain is not None and (len(domain) != 4
                                   or struct.unpack(order + "I", domain)[0] != self.domain):
            return
        address = source
        locator = params.get(PID_METATRAFFIC_UNICAST_LOCATOR, b"")
        if len(locator) == 24:
            kind, port = struct.unpack_from(order + "iI", locator)
            if kind == 1 and 0 < port <= 65535:
                address = (source[0], port)
        new_peer = prefix not in self.peers
        self.peers[prefix] = address
        if new_peer:
            dds_logging.log(1, "Discovered participant %s at %s:%d", prefix.hex(), *address)
            dds_logging.log(3, "TX participant announcement to %s:%d", *address)
            self.sock.sendto(self.announcement(), address)
        return params, order

    def record(self, prefix, state, sequence, payload, skip, writer, local_reader):
        state.mark(sequence, sequence)
        if payload and not skip:
            self.sample_received(prefix, writer, sequence, payload)

    def sample_received(self, prefix, writer, sequence, payload):
        params, order = parameter_list(payload)
        topic = read_string(params.get(PID_TOPIC_NAME, b""), order)
        type_name = read_string(params.get(PID_TYPE_NAME, b""), order)
        if topic:
            role = SEDP_WRITERS[writer]
            self.topics.setdefault((topic, type_name), set()).add(role)
            dds_logging.log(2, "Participant %s advertised %s %r with type %r",
                            prefix.hex(), role, topic, type_name)

    def readers_for(self, prefix, writer, reader):
        local_reader = writer[:3] + b"\xc7"
        if writer in SEDP_WRITERS and reader in (UNKNOWN_READER, local_reader):
            return (local_reader,)
        return ()

    def ack_destination(self, prefix, writer, local_reader):
        return self.peers[prefix]

    def endpoint(self, prefix, kind, body, flags, order):
        if kind in (DATA, DATA_FRAG):
            if len(body) < 20:
                return
            reader, writer = body[4:8], body[8:12]
            sequence = sequence_number(body, 12, order)
        elif kind in (HEARTBEAT, GAP):
            if len(body) < 28:
                return
            reader, writer = body[:4], body[4:8]
            sequence = sequence_number(body, 8, order)
        else:
            return
        if sequence <= 0:
            return

        for local_reader in self.readers_for(prefix, writer, reader):
            self.endpoint_change(prefix, writer, local_reader, kind, body, flags, order,
                                 sequence)

    def endpoint_change(self, prefix, writer, local_reader, kind, body, flags, order,
                        sequence):
        dds_logging.log(3, "%s writer=%s:%s reader=%s sequence=%d",
                        dds_logging.SUBMESSAGE_NAMES[kind], prefix.hex(), writer.hex(),
                        local_reader.hex(), sequence)
        state = self.states.setdefault((prefix, writer, local_reader), WriterState())
        if kind == HEARTBEAT:
            destination = self.ack_destination(prefix, writer, local_reader)
            if destination is None:
                return
            last = sequence_number(body, 16, order)
            if last < sequence - 1:
                return
            ack, missing = state.ack(sequence, last)
            if missing or not flags & 0x02:
                info = submessage(INFO_DST, prefix)
                body = local_reader + writer + ack
                flags = 0x01 if missing else 0x03
                dds_logging.log(3, "TX ACKNACK to %s:%d base=%d missing=%s",
                                *destination, state.base, missing)
                self.sock.sendto(self.header + info + submessage(ACKNACK, body, flags),
                                 destination)
        elif kind == GAP:
            base = sequence_number(body, 16, order)
            if base < sequence:
                return
            count, = struct.unpack_from(order + "I", body, 24)
            gaps = list(bitmap_sequences(body, 28, count, base, order))
            dds_logging.log(3, "GAP start=%d bitmap_base=%d extra=%s", sequence, base, gaps)
            state.mark(sequence, base - 1)
            for number in gaps:
                state.mark(number, number)
        elif not state.has(sequence):
            if kind == DATA:
                payload, disposed = data_payload(body, flags, order, 20)
                self.record(prefix, state, sequence, payload, disposed or not flags & 0x04,
                            writer, local_reader)
            else:
                if len(body) >= 32 and dds_logging.verbosity >= 3:
                    first, count = struct.unpack_from(order + "IH", body, 20)
                    dds_logging.log(3, "DATA_FRAG sequence=%d first=%d count=%d",
                                    sequence, first, count)
                sample = state.fragment(sequence, body, flags, order)
                if sample is not None:
                    payload, skip = sample
                    self.record(prefix, state, sequence, payload, skip, writer, local_reader)

    def receive(self, packet, source):
        dds_logging.log(3, "RX UDP %s:%d (%d bytes)", *source, len(packet))
        prefix = packet[8:20]
        if len(prefix) != 12 or prefix == self.prefix:
            return
        destination = ZERO_PREFIX
        for kind, flags, order, body in submessages(packet):
            dds_logging.trace_submessage(kind, flags, len(body))
            if kind == INFO_DST and len(body) == 12:
                destination = body
            if destination not in (ZERO_PREFIX, self.prefix):
                continue
            try:
                if kind == DATA and body[8:12] == SPDP_WRITER:
                    self.participant(prefix, body, flags, order, source)
                elif prefix in self.peers and source[0] == self.peers[prefix][0]:
                    self.endpoint(prefix, kind, body, flags, order)
            except (ValueError, struct.error):
                dds_logging.log(3, "Ignored malformed RTPS submessage 0x%02x", kind)
                continue


def run_discovery(domain, interface, seconds, create_discovery):
    group = (MULTICAST_GROUP, PORT_BASE + DOMAIN_GAIN * domain)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unicast, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as multicast, \
            selectors.DefaultSelector() as selector:
        if not interface:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                route.connect(group)
                interface = route.getsockname()[0]
        unicast.bind((interface, 0))
        unicast.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface))
        multicast.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if sys.platform == "darwin":
            multicast.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        bind_address = "" if sys.platform == "win32" else MULTICAST_GROUP
        multicast.bind((bind_address, group[1]))
        membership = socket.inet_aton(MULTICAST_GROUP) + socket.inet_aton(interface)
        multicast.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        selector.register(multicast, selectors.EVENT_READ)
        selector.register(unicast, selectors.EVENT_READ)

        dds_logging.log(1, "Domain %d local UDP %s:%d, discovery group %s:%d",
                        domain, *unicast.getsockname(), *group)
        discovery = create_discovery(unicast, domain)
        next_send = time.monotonic()
        deadline = math.inf if seconds is None else next_send + seconds
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            if now >= next_send:
                discovery.announce(group)
                next_send = now + 2
            for key, _ in selector.select(max(0, min(next_send, deadline) - time.monotonic())):
                packet, source = key.fileobj.recvfrom(65535)
                discovery.receive(packet, source)
        return discovery


def discover(domain, interface, seconds):
    print(f"Discovering DDS topics on domain {domain} for {seconds:g} seconds.",
          file=sys.stderr, flush=True)
    discovery = run_discovery(domain, interface, seconds, TopicDiscovery)
    return discovery.topics, len(discovery.peers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", type=int, help=f"DDS domain ID (0 through {MAX_DOMAIN})")
    parser.add_argument("--interface", type=ipaddress.IPv4Address,
                        help="local IPv4 address on the DDS network")
    parser.add_argument("--seconds", type=float, default=15, help="scan time (default: 15)")
    dds_logging.add_argument(parser)
    args = parser.parse_args()
    dds_logging.configure(args.verbose)
    if not 0 <= args.domain <= MAX_DOMAIN:
        parser.error(f"domain must be between 0 and {MAX_DOMAIN}")
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds must be finite and positive")
    try:
        interface = str(args.interface) if args.interface else None
        topics, peers = discover(args.domain, interface, args.seconds)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"DDS discovery failed: {exc}. Check the local --interface address.",
              file=sys.stderr)
        return 1

    print("TOPIC\tTYPE\tADVERTISED BY")
    for (name, type_name), sources in sorted(topics.items()):
        print(f"{name}\t{type_name or '-'}\t{', '.join(sorted(sources))}")
    print(f"Observed {len(topics)} topic/type pairs from {peers} remote DDS participants.",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
