#!/usr/bin/env python3
"""Return exit code 0 iff `ots_path` has a valid OpenTimestamps SHA-256 header matching `target_path`."""

import hashlib
import sys

OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"


def matches_sha256(target_path: str, ots_path: str) -> bool:
    try:
        with open(target_path, "rb") as tf:
            target_bytes = tf.read()
        with open(ots_path, "rb") as of:
            ots = of.read()
    except FileNotFoundError:
        return False

    return (
        len(ots) >= 65
        and ots[:31] == OTS_MAGIC
        and ots[31] == 1
        and ots[32] == 0x08
        and ots[33:65] == hashlib.sha256(target_bytes).digest()
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(2)
    sys.exit(0 if matches_sha256(sys.argv[1], sys.argv[2]) else 1)
