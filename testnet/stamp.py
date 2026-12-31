# Copyright (c) Rattleglow contributors
# SPDX-License-Identifier: Apache-2.0
"""Prefixes every line read from standard input with the wall-clock time in milliseconds.

The testnet scripts pipe each node's output through this, for both protocols alike, so that
their latencies are measured the same way.
"""

import sys
import time


def main():
    out = sys.stdout.buffer
    while line := sys.stdin.buffer.readline():
        out.write(b"%d " % (time.time_ns() // 1_000_000) + line)
        out.flush()


if __name__ == "__main__":
    main()
