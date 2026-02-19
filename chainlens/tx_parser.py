from typing import List, Optional, BinaryIO
import io
from dataclasses import dataclass, field

from .utils import read_varint, read_bytes, double_sha256, bytes_to_hex
from .errors import InvalidTransactionError

@dataclass
class TxIn:
    txid: str
    vout: int
    script_sig: bytes
    sequence: int
    witness: List[bytes] = field(default_factory=list)

    def serialize(self) -> bytes:
        res = bytes.fromhex(self.txid)[::-1] # Internal byte order
        res += self.vout.to_bytes(4, 'little')
        res += len(self.script_sig).to_bytes(1, 'little') if len(self.script_sig) < 0xfd else b'\xfd' + len(self.script_sig).to_bytes(2, 'little') # Simplified VarInt for length
        # TODO: Use proper varint encoding for script_sig length in full implementation if needed, 
        # but for now we assume standard scripts. Actually, let's use a helper if we can, 
        # but for Phase 1 we just need read.
        res += self.script_sig
        res += self.sequence.to_bytes(4, 'little')
        return res

@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        res = self.value.to_bytes(8, 'little')
        # Simplified VarInt for script length
        l = len(self.script_pubkey)
        if l < 0xfd:
            res += l.to_bytes(1, 'little')
        elif l <= 0xffff:
            res += b'\xfd' + l.to_bytes(2, 'little')
        else:
            res += b'\xfe' + l.to_bytes(4, 'little')
        res += self.script_pubkey
        return res

class Transaction:
    def __init__(self):
        self.version = 1
        self.is_segwit = False
        self.inputs: List[TxIn] = []
        self.outputs: List[TxOut] = []
        self.locktime = 0
        self._raw_size = 0
        self._weight = 0

    @classmethod
    def from_hex(cls, hex_str: str) -> 'Transaction':
        stream = io.BytesIO(bytes.fromhex(hex_str))
        return cls.deserialize(stream)

    @classmethod
    def deserialize(cls, stream: BinaryIO) -> 'Transaction':
        tx = cls()
        start_pos = stream.tell()

        tx.version = int.from_bytes(read_bytes(stream, 4), 'little')

        # Check for SegWit marker
        marker_peek = stream.read(2)
        has_witness = False
        if marker_peek == b'\x00\x01':
            has_witness = True
            tx.is_segwit = True
        else:
            stream.seek(-2, io.SEEK_CUR)

        # Inputs
        count_in = read_varint(stream)
        for _ in range(count_in):
            txid_bytes = read_bytes(stream, 32)
            txid = txid_bytes[::-1].hex() # Display order
            vout = int.from_bytes(read_bytes(stream, 4), 'little')
            script_len = read_varint(stream)
            script_sig = read_bytes(stream, script_len)
            sequence = int.from_bytes(read_bytes(stream, 4), 'little')
            tx.inputs.append(TxIn(txid, vout, script_sig, sequence))

        # Outputs
        count_out = read_varint(stream)
        for _ in range(count_out):
            value = int.from_bytes(read_bytes(stream, 8), 'little')
            script_len = read_varint(stream)
            script_pubkey = read_bytes(stream, script_len)
            tx.outputs.append(TxOut(value, script_pubkey))

        # Witnesses
        if has_witness:
            for txin in tx.inputs:
                witness_count = read_varint(stream)
                for _ in range(witness_count):
                    item_len = read_varint(stream)
                    item = read_bytes(stream, item_len)
                    txin.witness.append(item)

        tx.locktime = int.from_bytes(read_bytes(stream, 4), 'little')
        
        end_pos = stream.tell()
        tx._raw_size = end_pos - start_pos
        
        return tx

    def serialize(self, include_witness: bool = True) -> bytes:
        res = self.version.to_bytes(4, 'little')
        if include_witness and self.is_segwit:
            res += b'\x00\x01'
        
        # Inputs count (VarInt) - simplified for Phase 1
        l = len(self.inputs)
        if l < 0xfd: res += l.to_bytes(1, 'little')
        else: res += b'\xfd' + l.to_bytes(2, 'little') # TODO: Full VarInt support

        for txin in self.inputs:
            res += bytes.fromhex(txin.txid)[::-1]
            res += txin.vout.to_bytes(4, 'little')
            sl = len(txin.script_sig)
            if sl < 0xfd: res += sl.to_bytes(1, 'little')
            elif sl <= 0xffff: res += b'\xfd' + sl.to_bytes(2, 'little')
            else: res += b'\xfe' + sl.to_bytes(4, 'little')
            res += txin.script_sig
            res += txin.sequence.to_bytes(4, 'little')

        # Outputs count
        l = len(self.outputs)
        if l < 0xfd: res += l.to_bytes(1, 'little')
        else: res += b'\xfd' + l.to_bytes(2, 'little')

        for txout in self.outputs:
            res += txout.serialize()

        if include_witness and self.is_segwit:
            for txin in self.inputs:
                wl = len(txin.witness)
                if wl < 0xfd: res += wl.to_bytes(1, 'little')
                else: res += b'\xfd' + wl.to_bytes(2, 'little')
                for item in txin.witness:
                    il = len(item)
                    if il < 0xfd: res += il.to_bytes(1, 'little')
                    elif il <= 0xffff: res += b'\xfd' + il.to_bytes(2, 'little')
                    else: res += b'\xfe' + il.to_bytes(4, 'little')
                    res += item

        res += self.locktime.to_bytes(4, 'little')
        return res

    @property
    def txid(self) -> str:
        # TXID is double-sha256 of legacy serialization (no witness)
        raw = self.serialize(include_witness=False)
        return double_sha256(raw)[::-1].hex()

    @property
    def wtxid(self) -> Optional[str]:
        if not self.is_segwit:
            return None
        # WTXID is double-sha256 of full serialization (with witness)
        # Note: Coinbase has special wtxid rule (0x0...0), but for generic parsing:
        raw = self.serialize(include_witness=True)
        return double_sha256(raw)[::-1].hex()

    @property
    def size_bytes(self) -> int:
        return len(self.serialize(include_witness=True))

    @property
    def weight(self) -> int:
        # weight = 3 * base_size + total_size
        base_size = len(self.serialize(include_witness=False))
        total_size = len(self.serialize(include_witness=True))
        return (base_size * 3) + total_size

    @property
    def vbytes(self) -> int:
        return (self.weight + 3) // 4
