"""Intrusive worker pool (M1+). Intentionally not runnable in M0.

When built it must (invariant 6): poll only the praetor-intrusive task queue, in the
praetor-intrusive Temporal namespace, on an isolated network, inside gVisor/Firecracker,
host only INTRUSIVE/EXPLOIT tools, and use RetryPolicy(maximum_attempts=1) for every tool.
Work reaches it from the engagement namespace via a Nexus operation, never directly.
"""

from __future__ import annotations

import sys


def cli() -> None:
    sys.exit("praetor intrusive worker is not implemented in M0 (no active/intrusive tooling).")


if __name__ == "__main__":
    cli()
