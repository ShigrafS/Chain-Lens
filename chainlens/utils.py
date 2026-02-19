import hashlib
from typing import Tuple, BinaryIO

def double_sha256(data: bytes) -> bytes:
    """Computes double SHA-256 of the input data."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def read_varint(stream: BinaryIO) -> int:
    """Reads a VarInt from the stream."""
    data = stream.read(1)
    if not data:
        raise EOFError("Unexpected end of stream while reading VarInt")
    prefix = data[0]

    if prefix < 0xfd:
        return prefix
    elif prefix == 0xfd:
        return int.from_bytes(stream.read(2), 'little')
    elif prefix == 0xfe:
        return int.from_bytes(stream.read(4), 'little')
    else:
        return int.from_bytes(stream.read(8), 'little')

def read_bytes(stream: BinaryIO, n: int) -> bytes:
    """Reads exactly n bytes from the stream."""
    data = stream.read(n)
    if len(data) < n:
        raise EOFError(f"Expected {n} bytes, got {len(data)}")
    return data

def bytes_to_hex(data: bytes) -> str:
    """Converts bytes to hex string."""
    return data.hex()

def hex_to_bytes(hex_str: str) -> bytes:
    """Converts hex string to bytes."""
    return bytes.fromhex(hex_str)
