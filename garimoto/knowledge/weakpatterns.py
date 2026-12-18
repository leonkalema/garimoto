"""Known weak patterns for security access and diagnostics.

These are checks the agent can run against a captured seed and a captured key,
or against observed behaviour, to flag a weakness without any OEM secret. They
are intentionally generic. A real OEM algorithm stays unknown to the tool.
"""

from __future__ import annotations

from typing import Callable

# Candidate seed-to-key transforms to try during a security-access probe.
# Each returns the key bytes it would send for a given seed. These cover the
# textbook-weak schemes that should never ship on a production ECU.
SEED_KEY_CANDIDATES: dict[str, Callable[[bytes], bytes]] = {
    "identity (key == seed)": lambda s: bytes(s),
    "xor 0x55": lambda s: bytes(b ^ 0x55 for b in s),
    "xor 0xFF": lambda s: bytes(b ^ 0xFF for b in s),
    "add 0x01": lambda s: bytes((b + 1) & 0xFF for b in s),
    "byte swap": lambda s: bytes(reversed(s)),
    "not (ones complement)": lambda s: bytes((~b) & 0xFF for b in s),
    "constant zero key": lambda s: bytes(len(s)),
}


def constant_seed(seed_a: bytes, seed_b: bytes) -> bool:
    """A real ECU should return a fresh seed each request. Equal seeds are weak."""
    return seed_a == seed_b and len(seed_a) > 0


def low_entropy_seed(seed: bytes) -> bool:
    """Flag a seed that is all one byte or trivially short."""
    if len(seed) < 2:
        return True
    return len(set(seed)) == 1
