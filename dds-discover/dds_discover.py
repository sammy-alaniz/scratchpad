#!/usr/bin/env python3
"""Listen for DDS participant announcements on default RTPS IPv4 multicast ports."""

import argparse
import errno
import ipaddress
import math
import selectors
import socket
import struct
import sys
import time
from contextlib import ExitStack

import dds_logging


MULTICAST_GROUP = "239.255.0.1"
PORT_BASE = 7400
DOMAIN_GAIN = 250
MAX_DOMAIN = (65535 - PORT_BASE) // DOMAIN_GAIN

DATA = 0x15
SPDP_WRITER = bytes.fromhex("000100c2")
PARTICIPANT_ENTITY = bytes.fromhex("000001c1")
PID_SENTINEL = 0x0001
PID_DOMAIN_ID = 0x000F
PID_PARTICIPANT_GUID = 0x0050
PID_STATUS_INFO = 0x0071


def read_parameters(packet, offset, end, byte_order):
    """Read a parameter list and return its entries and the next offset."""
    entries = {}
    while offset + 4 <= end:
        kind, size = struct.unpack_from(byte_order + "HH", packet, offset)
        offset += 4
        if kind == PID_SENTINEL:
            return entries, offset
        if size % 4 or offset + size > end:
            break
        entries[kind] = packet[offset:offset + size]
        offset += size
    raise ValueError("Incomplete or invalid RTPS parameter list")


def read_announcement(packet, start, end, flags, byte_order):
    if not flags & 0x04 or end - start < 20:
        return None
    if packet[start + 8:start + 12] != SPDP_WRITER:
        return None

    # The offset starts immediately after the octetsToInlineQos field.
    inline_offset, = struct.unpack_from(byte_order + "H", packet, start + 2)
    offset = start + 4 + inline_offset
    if not start + 20 <= offset <= end - 4:
        return None

    if flags & 0x02:
        inline, offset = read_parameters(packet, offset, end, byte_order)
        status = inline.get(PID_STATUS_INFO)
        if status and len(status) == 4 and status[3] & 0x03:
            return None

    # The payload can use a different byte order from the DATA submessage.
    representation = packet[offset:offset + 2]
    payload_order = {b"\x00\x02": ">", b"\x00\x03": "<"}.get(representation)
    if payload_order is None:
        return None
    entries, _ = read_parameters(packet, offset + 4, end, payload_order)

    guid = entries.get(PID_PARTICIPANT_GUID, b"")
    if len(guid) != 16 or guid[12:] != PARTICIPANT_ENTITY:
        return None
    domain = entries.get(PID_DOMAIN_ID)
    if domain is not None:
        if len(domain) != 4:
            return None
        domain, = struct.unpack(payload_order + "I", domain)
    return guid, domain


def announcements(packet):
    """Yield the participant GUID and optional domain ID from a datagram."""
    if len(packet) < 20 or packet[:5] != b"RTPS\x02":
        return

    offset = 20
    while offset + 4 <= len(packet):
        kind, flags = packet[offset:offset + 2]
        byte_order = "<" if flags & 0x01 else ">"
        size, = struct.unpack_from(byte_order + "H", packet, offset + 2)
        start = offset + 4
        if size or kind in (0x01, 0x09):
            # PAD and INFO_TS can have an empty body before another submessage.
            end = start + size
        else:
            end = len(packet)
        if end > len(packet):
            break

        dds_logging.trace_submessage(kind, flags, end - start)
        if kind == DATA:
            try:
                result = read_announcement(packet, start, end, flags, byte_order)
            except ValueError:
                result = None
            if result is not None:
                yield result
        offset = end


def listen(first_domain, last_domain, interface, seconds):
    membership = socket.inet_aton(MULTICAST_GROUP) + interface.packed
    seen = set()
    skipped = 0

    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        for domain in range(first_domain, last_domain + 1):
            port = PORT_BASE + DOMAIN_GAIN * domain
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if sys.platform == "darwin":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                # Windows needs a local bind address for multicast reception.
                bind_address = "" if sys.platform == "win32" else MULTICAST_GROUP
                sock.bind((bind_address, port))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
                selector.register(sock, selectors.EVENT_READ, domain)
            except OSError as exc:
                sock.close()
                if exc.errno in (errno.ENODEV, errno.EADDRNOTAVAIL, 10049):
                    raise OSError(
                        f"Cannot use multicast interface {interface}. "
                        "Set --interface to the local IPv4 address on your DDS network."
                    ) from exc
                skipped += 1
                print(f"Domain {domain} unavailable on UDP port {port}: {exc}",
                      file=sys.stderr)
            else:
                stack.callback(sock.close)
                dds_logging.log(1, "Joined %s:%d for domain %d on %s",
                                MULTICAST_GROUP, port, domain, interface)

        count = last_domain - first_domain + 1 - skipped
        if not count:
            return 1

        print(f"Listening on {count} discovery ports for {seconds:g} seconds.",
              file=sys.stderr)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            remaining = max(0, deadline - time.monotonic())
            for key, _ in selector.select(min(remaining, 1)):
                packet, (source_ip, source_port) = key.fileobj.recvfrom(65535)
                dds_logging.log(3, "RX UDP %s:%d on domain port %d (%d bytes)",
                                source_ip, source_port, key.fileobj.getsockname()[1], len(packet))
                for guid, advertised_domain in announcements(packet):
                    # Use the default multicast port when the optional field is absent.
                    domain = key.data
                    source = "port"
                    if advertised_domain is not None:
                        domain = advertised_domain
                        source = "announcement"
                    if (domain, guid) in seen:
                        continue
                    seen.add((domain, guid))
                    dds_logging.log(2, "Participant %s at %s: domain %d from %s",
                                    guid.hex(), source_ip, domain, source)
                    print(f"{domain}\t{source_ip}\t{guid.hex()}\t{source}", flush=True)

    print(f"Found {len(seen)} unique DDS participants.", file=sys.stderr)
    return int(bool(skipped))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first-domain", type=int, default=0)
    parser.add_argument("--last-domain", type=int, default=MAX_DOMAIN)
    parser.add_argument("--interface", type=ipaddress.IPv4Address, default="0.0.0.0",
                        help="local IPv4 address to listen on (default: OS selection)")
    parser.add_argument("--seconds", type=float, default=35,
                        help="discovery time in seconds (default: 35)")
    dds_logging.add_argument(parser)
    args = parser.parse_args()
    dds_logging.configure(args.verbose)
    if not 0 <= args.first_domain <= args.last_domain <= MAX_DOMAIN:
        parser.error(f"domain range must be within 0 through {MAX_DOMAIN}")
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds must be finite and greater than zero")

    print("DOMAIN\tSOURCE IP\tPARTICIPANT GUID\tDOMAIN SOURCE", flush=True)
    try:
        return listen(args.first_domain, args.last_domain, args.interface, args.seconds)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"Discovery failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
