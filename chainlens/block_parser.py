import struct
import io
from typing import List, Dict, Optional, BinaryIO
from dataclasses import dataclass, field

from .utils import (
    read_varint, read_bytes, double_sha256, bytes_to_hex, 
    merkle_root, xor_bytes
)
from .tx_parser import Transaction, TxIn, TxOut
from .errors import InvalidBlockError

@dataclass
class BlockHeader:
    version: int
    prev_block_hash: str
    merkle_root: str
    timestamp: int
    bits: int
    nonce: int
    hash: str = ""

    @classmethod
    def from_stream(cls, stream: BinaryIO) -> 'BlockHeader':
        start = stream.tell()
        header_bytes = read_bytes(stream, 80)
        
        # Hash is double-sha256 of the 80-byte header
        block_hash = double_sha256(header_bytes)[::-1].hex()
        
        # Parse fields
        s = io.BytesIO(header_bytes)
        version = int.from_bytes(read_bytes(s, 4), 'little')
        prev_hash = read_bytes(s, 32)[::-1].hex()
        merkle = read_bytes(s, 32)[::-1].hex()
        timestamp = int.from_bytes(read_bytes(s, 4), 'little')
        bits = int.from_bytes(read_bytes(s, 4), 'little')
        nonce = int.from_bytes(read_bytes(s, 4), 'little')
        
        return cls(version, prev_hash, merkle, timestamp, bits, nonce, block_hash)

# --- Undo Parsing Helpers ---

def decompress_amount(n: int) -> int:
    # Based on Bitcoin Core CCompressor::DecompressAmount
    if n == 0: return 0
    n -= 1
    e = n % 10
    n //= 10
    if e < 9:
        d = (n % 9) + 1
        n //= 9
        return n * (10**(e+1)) + d * (10**e)
    else:
        return n * (10**9)

def decompress_script(stream: BinaryIO) -> bytes:
    # Bitcoin Core DecompressScript
    code = read_varint(stream)
    if code == 0x00: # P2PKH
        h = read_bytes(stream, 20)
        return b'\x76\xa9\x14' + h + b'\x88\xac'
    elif code == 0x01: # P2SH
        h = read_bytes(stream, 20)
        return b'\xa9\x14' + h + b'\x87'
    elif code in (0x02, 0x03): # P2PK compressed
        h = read_bytes(stream, 32)
        return b'\x21' + bytes([code]) + h + b'\xac' 
    elif code in (0x04, 0x05): # P2PK uncompressed
        h = read_bytes(stream, 32)
        return b'' # Placeholder if complex
    
    length = code - 6
    if length < 0: raise InvalidBlockError(f"Invalid script compression code: {code}")
    return read_bytes(stream, length)

@dataclass
class Block:
    header: BlockHeader
    transactions: List[Transaction]
    tx_count: int = 0
    stats: Dict = field(default_factory=dict)
    valid_merkle_root: bool = False
    calculated_merkle_root: str = ""

    def calculate_stats(self):
        self.tx_count = len(self.transactions)
        total_fees = 0
        total_weight = 0
        script_types = {}
        
        for i, tx in enumerate(self.transactions):
            total_weight += tx.weight
            
            # Outputs stats
            for out in tx.outputs:
                parsed = out.classify()
                st = parsed.script_type
                script_types[st] = script_types.get(st, 0) + 1
            
            # Fees (skip coinbase)
            if i > 0:
                input_val = 0
                all_inputs_have_prevout = True
                for inp in tx.inputs:
                    if inp.prevout:
                        input_val += inp.prevout.value
                    else:
                        all_inputs_have_prevout = False
                        break
                
                if all_inputs_have_prevout:
                    output_val = sum(o.value for o in tx.outputs)
                    total_fees += (input_val - output_val)

        non_cb_vbytes = sum(tx.vbytes for tx in self.transactions[1:])
        avg_fee_rate = 0
        if non_cb_vbytes > 0:
            avg_fee_rate = total_fees / non_cb_vbytes

        self.stats = {
            "tx_count": self.tx_count,
            "total_fees_sats": total_fees,
            "total_weight": total_weight,
            "avg_fee_rate_sat_vb": round(avg_fee_rate, 2),
            "script_type_summary": script_types
        }

import gzip

def xor_stream_reader(stream, key, offset=0):
    klen = len(key)
    if klen == 0:
        return stream.read
    
    def reader(n):
        nonlocal offset
        data = stream.read(n)
        if not data: return b""
        res = bytearray(len(data))
        for i in range(len(data)):
            res[i] = data[i] ^ key[(offset + i) % klen]
        offset += len(data)
        return bytes(res)
    return reader

from typing import List, Dict, Optional, BinaryIO, Iterator

# ... (imports)

def parse_block_file(block_path: str, undo_path: str = None, xor_path: str = None) -> Iterator[Block]:
    """Parses a block file and corresponding undo file, yielding Blocks."""
    
    xor_key = b""
    if xor_path:
        try:
            with open(xor_path, 'rb') as f: xor_key = f.read()
        except FileNotFoundError: pass

    # Wrapper for XorFile
    class XorFileReader:
        def __init__(self, path, key):
            if path.endswith(".gz"):
                self.f = gzip.open(path, 'rb')
            else:
                self.f = open(path, 'rb')
            self.key = key
            self.pos = 0
        
        def read(self, n):
            data = self.f.read(n)
            if not data: return b""
            if not self.key: return data
            
            klen = len(self.key)
            res = bytearray(len(data))
            for i in range(len(data)):
                res[i] = data[i] ^ self.key[(self.pos + i) % klen]
            self.pos += len(data)
            return bytes(res)
            
        def close(self):
            self.f.close()

    f_chk = XorFileReader(block_path, xor_key)
    u_chk = XorFileReader(undo_path, xor_key) if undo_path else None
    
    try:
        while True:
            # BLOCK HEADER
            b_meta = f_chk.read(8)
            if len(b_meta) < 8: break
            
            b_size = int.from_bytes(b_meta[4:8], 'little')
            block_data = f_chk.read(b_size)
            if len(block_data) < b_size: break
            
            bs = io.BytesIO(block_data)
            header = BlockHeader.from_stream(bs)
            
            # Transactions
            txs = []
            try:
                count_tx = read_varint(bs)
            except EOFError: break 
            
            for _ in range(count_tx):
                try:
                    txs.append(Transaction.deserialize(bs))
                except Exception:
                    break

            block = Block(header, txs)
            
            # UNDO DATA
            if u_chk:
                u_meta = u_chk.read(8)
                if len(u_meta) == 8:
                    u_size = int.from_bytes(u_meta[4:8], 'little')
                    undo_blob = u_chk.read(u_size)
                    
                    us = io.BytesIO(undo_blob)
                    
                    try:
                        num_tx_undos = read_varint(us)
                        tx_idx = 1 # Start after coinbase, as coinbase has no undo data
                        for _ in range(num_tx_undos):
                            if tx_idx >= len(txs): break
                            tx = txs[tx_idx]
                            
                            num_coins = read_varint(us)
                            
                            for i in range(num_coins):
                                if i < len(tx.inputs):
                                    # Parse Coin
                                    code = read_varint(us)
                                    height = code >> 1
                                    is_coinbase = (code & 1) != 0
                                    
                                    amt_comp = read_varint(us)
                                    amount = decompress_amount(amt_comp)
                                    
                                    script = decompress_script(us)
                                    
                                    tx.inputs[i].prevout = TxOut(amount, script)
                            
                            tx_idx += 1
                            
                    except Exception:
                        pass

            # Finalize Block
            block.calculate_stats()
            
            # Verify Merkle
            tx_hashes = [bytes.fromhex(t.txid)[::-1] for t in block.transactions]
            calc_root = merkle_root(tx_hashes)
            
            block.valid_merkle_root = (calc_root == header.merkle_root)
            block.calculated_merkle_root = calc_root
            
            yield block
            
    finally:
        f_chk.close()
        if u_chk: u_chk.close()
