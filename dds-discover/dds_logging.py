"""Shared command-line diagnostics for the DDS tools."""

import sys


verbosity = 0
SUBMESSAGE_NAMES = {
    0x01: "PAD", 0x06: "ACKNACK", 0x07: "HEARTBEAT", 0x08: "GAP",
    0x09: "INFO_TS", 0x0C: "INFO_SRC", 0x0E: "INFO_DST",
    0x12: "NACK_FRAG", 0x13: "HEARTBEAT_FRAG", 0x15: "DATA",
    0x16: "DATA_FRAG",
}


def add_argument(parser):
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="diagnostics on stderr: -v status, -vv decisions, -vvv RTPS packets")


def configure(count):
    global verbosity
    verbosity = count


def log(level, message, *args):
    if verbosity >= level:
        print(f"[{'v' * level}] {message % args}", file=sys.stderr, flush=True)


def trace_submessage(kind, flags, size):
    log(3, "RTPS %s (0x%02x) flags=0x%02x body_bytes=%d",
        SUBMESSAGE_NAMES.get(kind, "UNKNOWN"), kind, flags, size)
