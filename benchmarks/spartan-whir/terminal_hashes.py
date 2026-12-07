"""Keccak and digest packing for the pinned upstream Solidity generator."""

from Crypto.Hash import keccak


def keccak256(data):
    return keccak.new(digest_bits=256, data=data).digest()


def limbs_digest(limbs):
    """Decode two big-endian groups of four 30-bit limbs, padded to 32 bytes."""
    if len(limbs) != 8 or any(not 0 <= limb < 1 << 30 for limb in limbs):
        raise ValueError("expected eight 30-bit Keccak240 limbs")
    result = bytearray()
    for start in (0, 4):
        packed = 0
        for limb in limbs[start:start + 4]:
            packed = (packed << 30) | limb
        result.extend(packed.to_bytes(15, "big"))
    return bytes(result) + bytes(2)
