#!/usr/bin/env python3
"""Report discovery QoS for DDS writers and readers on one IPv4 DDS domain."""

import argparse
import ipaddress
import json
import math
import struct
import sys

import dds_logging
from dds_topics import (
    MAX_DOMAIN,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    SEDP_WRITERS,
    TopicDiscovery,
    parameter_list,
    read_string,
    run_discovery,
)

PID_ENDPOINT_GUID = 0x005A
ENUM_POLICIES = {
    0x001D: ("durability", ("volatile", "transient_local", "transient", "persistent")),
    0x001F: ("ownership", ("shared", "exclusive")),
    0x0025: ("destination_order", ("reception_timestamp", "source_timestamp")),
}
DURATION_POLICIES = {
    0x0004: "time_based_filter",
    0x0023: "deadline",
    0x0027: "latency_budget",
    0x002B: "lifespan",
}
INTEGER_POLICIES = {0x0006: "ownership_strength", 0x0049: "transport_priority"}
RELIABILITY = {1: "best_effort", 2: "reliable"}
LIVELINESS = {0: "automatic", 1: "manual_by_participant", 2: "manual_by_topic"}
PRESENTATION = {0: "instance", 1: "topic", 2: "group"}
REPRESENTATION = {0: "XCDR1", 1: "XML", 2: "XCDR2"}


def duration(seconds, subsecond, unit):
    if seconds == 0x7FFFFFFF and subsecond in (0xFFFFFFFE, 0xFFFFFFFF):
        return "infinite"
    if not subsecond:
        return {"seconds": seconds}
    if unit == "nanoseconds":
        return {"seconds": seconds, "nanoseconds": subsecond}
    if unit == "rtps":
        return {"seconds": seconds, "nanoseconds": (subsecond * 1_000_000_000) >> 32}
    # DDS vendors can use different units for the second word of a duration.
    return {"seconds": seconds, "subseconds_raw": subsecond}


def partitions(value, order):
    count, = struct.unpack_from(order + "I", value)
    if count > (len(value) - 4) // 5:
        raise ValueError("Invalid partition count")
    names = []
    offset = 4
    for _ in range(count):
        size, = struct.unpack_from(order + "I", value, offset)
        end = offset + 4 + size
        if size < 1 or end > len(value) or value[end - 1] != 0:
            raise ValueError("Invalid partition name")
        names.append(read_string(value[offset:end], order))
        offset = (end + 3) & ~3
    return names


def decode_policy(pid, value, order, duration_unit):
    if pid in ENUM_POLICIES:
        name, labels = ENUM_POLICIES[pid]
        kind, = struct.unpack_from(order + "i", value)
        return name, labels[kind] if 0 <= kind < len(labels) else kind
    if pid in DURATION_POLICIES:
        seconds, subsecond = struct.unpack_from(order + "iI", value)
        return DURATION_POLICIES[pid], duration(seconds, subsecond, duration_unit)
    if pid in INTEGER_POLICIES:
        number, = struct.unpack_from(order + "i", value)
        return INTEGER_POLICIES[pid], number
    if pid == 0x001A:
        kind, seconds, subsecond = struct.unpack_from(order + "iiI", value)
        return "reliability", {
            "kind": RELIABILITY.get(kind, kind),
            "max_blocking_time": duration(seconds, subsecond, duration_unit),
        }
    if pid == 0x001B:
        kind, seconds, subsecond = struct.unpack_from(order + "iiI", value)
        return "liveliness", {
            "kind": LIVELINESS.get(kind, kind),
            "lease_duration": duration(seconds, subsecond, duration_unit),
        }
    if pid == 0x0021:
        scope, coherent, ordered = struct.unpack_from(order + "iBB", value)
        return "presentation", {
            "access_scope": PRESENTATION.get(scope, scope),
            "coherent_access": bool(coherent),
            "ordered_access": bool(ordered),
        }
    if pid == 0x0029:
        return "partition", partitions(value, order)
    if pid == 0x0073:
        count, = struct.unpack_from(order + "I", value)
        if count > (len(value) - 4) // 2:
            raise ValueError("Invalid representation count")
        formats = struct.unpack_from(order + f"{count}h", value, 4)
        return "data_representation", [REPRESENTATION.get(code, code) for code in formats]
    return None


def endpoint_qos(params, order, role, duration_unit):
    advertised = {}
    invalid = {}
    for pid, value in params.items():
        try:
            policy = decode_policy(pid, value, order, duration_unit)
        except (ValueError, struct.error):
            invalid[f"0x{pid:04x}"] = value.hex()
            continue
        if policy is not None:
            name, setting = policy
            advertised[name] = setting

    # Only include defaults for these common interoperable matching policies.
    defaults = {}
    if 0x001A not in params:
        defaults["reliability"] = {"kind": "reliable" if role == "writer" else "best_effort"}
    if 0x001D not in params:
        defaults["durability"] = "volatile"
    if 0x0029 not in params:
        defaults["partition"] = [""]
    return advertised, defaults, invalid


class QosDiscovery(TopicDiscovery):
    def __init__(self, sock, domain, topic, duration_unit):
        super().__init__(sock, domain)
        self.topic = topic
        self.duration_unit = duration_unit
        self.endpoints = {}

    def sample_received(self, prefix, writer, sequence, payload):
        role = SEDP_WRITERS[writer]
        if role not in ("writer", "reader"):
            return
        params, order = parameter_list(payload)
        topic = read_string(params.get(PID_TOPIC_NAME, b""), order)
        if not topic or (self.topic is not None and topic != self.topic):
            return
        guid = params.get(PID_ENDPOINT_GUID, b"")
        if len(guid) != 16 or guid[:12] != prefix:
            return

        previous = self.endpoints.get(guid)
        if previous is not None and sequence <= previous[0]:
            return
        advertised, defaults, invalid = endpoint_qos(params, order, role, self.duration_unit)
        result = {
            "topic": topic,
            "type": read_string(params.get(PID_TYPE_NAME, b""), order),
            "role": role,
            "endpoint_guid": guid.hex(),
            "participant_ip": self.peers[prefix][0],
            "advertised_qos": advertised,
            "dds_defaults_if_omitted": defaults,
        }
        dds_logging.log(1, "Observed %s %s for %r", role, guid.hex(), topic)
        dds_logging.log(2, "QoS for %s: advertised=%s inferred_defaults=%s malformed_ids=%s",
                        guid.hex(), advertised, defaults, list(invalid))
        if dds_logging.verbosity >= 3:
            dds_logging.log(3, "SEDP parameter IDs for %s: %s", guid.hex(),
                            ", ".join(f"0x{pid:04x}" for pid in sorted(params)))
        if invalid:
            result["malformed_qos_parameters"] = invalid
        self.endpoints[guid] = sequence, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", type=int, help=f"DDS domain ID (0 through {MAX_DOMAIN})")
    parser.add_argument("topic", nargs="?", help="exact topic name (default: all topics)")
    parser.add_argument("--interface", type=ipaddress.IPv4Address,
                        help="local IPv4 address on the DDS network")
    parser.add_argument("--seconds", type=float, default=15, help="scan time (default: 15)")
    parser.add_argument("--duration-unit", choices=("raw", "rtps", "nanoseconds"), default="raw",
                        help="interpret nonzero subsecond duration fields (default: raw)")
    dds_logging.add_argument(parser)
    args = parser.parse_args()
    dds_logging.configure(args.verbose)
    if not 0 <= args.domain <= MAX_DOMAIN:
        parser.error(f"domain must be between 0 and {MAX_DOMAIN}")
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds must be finite and positive")

    dds_logging.log(1, "QoS topic filter: %r; duration unit: %s",
                    args.topic, args.duration_unit)

    def create_discovery(sock, domain):
        return QosDiscovery(sock, domain, args.topic, args.duration_unit)

    print(f"Discovering DDS endpoint QoS on domain {args.domain} for {args.seconds:g} seconds.",
          file=sys.stderr, flush=True)
    try:
        interface = str(args.interface) if args.interface else None
        discovery = run_discovery(args.domain, interface, args.seconds, create_discovery)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"DDS discovery failed: {exc}. Check the local --interface address.",
              file=sys.stderr)
        return 1

    endpoints = [result for _, result in discovery.endpoints.values()]
    endpoints.sort(key=lambda result: (result["topic"], result["role"], result["endpoint_guid"]))
    print(json.dumps({"domain": args.domain, "endpoints": endpoints}, indent=2))
    print(f"Observed {len(endpoints)} endpoints from {len(discovery.peers)} discovered participants.",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
