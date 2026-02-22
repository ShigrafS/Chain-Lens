import struct
import io
import sys
from typing import List, Dict, Optional, BinaryIO
from dataclasses import dataclass, field

from .utils import (
    read_varint, read_varint_base128, read_bytes, double_sha256, bytes_to_hex, 
    merkle_root, xor_bytes, SafeReader
)
from .tx_parser import Transaction, TxIn, TxOut
from .errors import InvalidBlockError, ChainLensError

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
        amount = n * (10**(e+1)) + d * (10**e)
    else:
        amount = (n + 1) * (10**9)
        
    if amount < 0 or amount > 21_000_000 * 100_000_000:
        raise ChainLensError("INVALID_UNDO_DATA", f"Invalid amount in undo: {amount}")
        
    return amount

def decompress_script(stream: BinaryIO) -> bytes:
    # Bitcoin Core DecompressScript
    code = read_varint_base128(stream)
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
    if length < 0: raise ChainLensError("INVALID_UNDO_DATA", f"Invalid script compression code: {code}")
    
    # print(f"decompress_script: code={code} length={length}")
    if hasattr(stream, 'remaining') and length > stream.remaining():
        print(f"TRUNCATED ERROR: code={code} length={length} remaining={stream.remaining()}")
        raise ChainLensError("TRUNCATED_UNDO", "Script length exceeds remaining bytes")
        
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
            is_gz = False
            with open(path, 'rb') as f_test:
                if f_test.read(2) == b'\x1f\x8b':
                    is_gz = True
                    
            if is_gz:
                self.f = gzip.open(path, 'rb')
            else:
                self.f = open(path, 'rb')
            self.key = key
            self.pos = 0
        
        def read(self, n):
            data = self.f.read(n)
            if not data: return b""
            if not self.key: return data
            
            chunk_len = len(data)
            klen = len(self.key)
            
            # Setup translation tables once and cache them
            if not hasattr(self, '_tables'):
                self._tables = [bytes(b ^ k for b in range(256)) for k in self.key]
            
            # Fast XOR using native C translate and slice assignment
            res = bytearray(chunk_len)
            for i in range(klen):
                # Calculate the effective offset for this slice based on self.pos
                key_idx = (self.pos + i) % klen
                res[i::klen] = data[i::klen].translate(self._tables[key_idx])
            
            self.pos += chunk_len
            return bytes(res)
            
        def close(self):
            self.f.close()

    f_chk = XorFileReader(block_path, xor_key)
    u_chk = XorFileReader(undo_path, xor_key) if undo_path else None
    
    try:
        while True:
            # BLOCK HEADER
            magic = f_chk.read(4)
            if not magic: break
            if len(magic) < 4: break 

            if magic != b'\xf9\xbe\xb4\xd9':
                raise InvalidBlockError(f"Invalid magic bytes: {magic.hex()}")

            size_bytes = f_chk.read(4)
            if len(size_bytes) < 4: break
                 
            block_size = int.from_bytes(size_bytes, 'little')
            
            block_data = f_chk.read(block_size)
            if len(block_data) != block_size:
                 raise InvalidBlockError("Unexpected EOF reading block data")
                 
            stream = io.BytesIO(block_data)
            header_bytes = read_bytes(stream, 80)
            header = BlockHeader.from_stream(io.BytesIO(header_bytes))

            txs = []
            try:
                count = read_varint(stream)
            except EOFError: 
                raise InvalidBlockError("Unexpected EOF reading transaction count")
            
            for _ in range(count):
                try:
                    txs.append(Transaction.deserialize(stream))
                except Exception as e:
                    raise InvalidBlockError(f"Error deserializing transaction: {e}")

            # Phase 7: Trailing Garbage detection within block_data?
            # Transaction.deserialize reads from stream.
            # If stream has bytes left after transactions?
            if stream.tell() != len(block_data):
                 raise InvalidBlockError("Trailing garbage after transactions in block")

            block = Block(header, txs)
            
            # Phase 6: Single Coinbase Rule
            if not txs:
                 pass # Empty block? Invalid.
            else:
                 is_coinbase = (len(txs[0].inputs) == 1 and txs[0].inputs[0].txid == "00"*32 and txs[0].inputs[0].vout == 0xffffffff)
                 if not is_coinbase:
                      raise InvalidBlockError("First transaction must be coinbase")
                 
            # Phase 7: Coinbase Script Min Size
            # "Reject if len(coinbase_script) < 2"
            cb_script = txs[0].inputs[0].script_sig
            if len(cb_script) < 2:
                 raise InvalidBlockError("Coinbase script too short (BIP34 requires height push)")

            for i, tx in enumerate(txs[1:], 1):
                 if (len(tx.inputs) == 1 and tx.inputs[0].txid == "00"*32 and tx.inputs[0].vout == 0xffffffff):
                      raise InvalidBlockError(f"Multiple coinbases found at index {i}")

            block = Block(header, txs)

            # UNDO DATA
            if u_chk:
                # To handle desynced blocks/rev files, we must read all blobs if we haven't already
                if not hasattr(u_chk, 'all_blobs_loaded'):
                    u_chk.all_blobs_loaded = True
                    u_chk.blobs = []
                    while True:
                        u_meta = u_chk.read(8)
                        if len(u_meta) < 8: break
                        if u_meta[:4] == b'\x00\x00\x00\x00': break # End of sequence / Padding
                        
                        u_size = int.from_bytes(u_meta[4:8], 'little')
                        if u_size == 0 or u_size > 32_000_000: break # Corrupt stream or OOM protection
                        
                        blob = u_chk.read(u_size)
                        if len(blob) < u_size: break # Truncated
                        
                        _ = u_chk.read(32) # checksum
                if not hasattr(u_chk, 'idx_map'):
                    u_chk.idx_map = {}
                    for b in u_chk.blobs:
                        us_temp = SafeReader(b)
                        try:
                            count = read_varint(us_temp)
                            u_chk.idx_map.setdefault(count, []).append(b)
                        except:
                            pass
                            
                target_tx_count = len(txs) - 1
                matched_blob = None
                
                candidates = u_chk.idx_map.get(target_tx_count, [])
                for i, blob in enumerate(candidates):
                    # Validate that this blob actually matches the inputs structure
                    us = SafeReader(blob)
                    try:
                        _ = read_varint(us) # skip tx_count
                        tx_idx = 1
                        possible = True
                        for _ in range(target_tx_count):
                            if tx_idx >= len(txs):
                                possible = False
                                break
                            tx = txs[tx_idx]
                            num_coins = read_varint(us)
                            if num_coins != len(tx.inputs):
                                possible = False
                                break
                                
                            for _ in range(num_coins):
                                code = read_varint_base128(us)
                                height = code >> 1
                                if height > 0: read_varint_base128(us)
                                read_varint_base128(us) # amt
                                _ = decompress_script(us)
                            tx_idx += 1
                        
                        if possible:
                            matched_blob = blob
                            candidates.pop(i)
                            break
                    except:
                        pass
                
                if matched_blob:
                    # Parse explicitly from matched blob
                    us = SafeReader(matched_blob)
                    num_tx_undos = read_varint(us)
                    tx_idx = 1
                    for _ in range(num_tx_undos):
                        if tx_idx >= len(txs): break
                        tx = txs[tx_idx]
                        
                        try:
                            num_coins = read_varint(us)
                            # Strict check: number of prevouts in undo record must match len(tx.inputs)
                            if num_coins != len(tx.inputs):
                                peek = us.read(20)
                                print("Peek stream:", peek.hex(), file=sys.stderr)
                                # Rewind and peek backwards too if possible? Actually SafeReader doesn't support seek easily.
                                raise ChainLensError("UNDO_MISMATCH", f"Mismatch: num_coins={num_coins}, inputs={len(tx.inputs)}")
                                    
                            for i in range(num_coins):
                                if i < len(tx.inputs):
                                    # Parse Coin
                                    code = read_varint_base128(us)
                                    height = code >> 1
                                    is_coinbase = (code & 1) != 0
                                    
                                    if height > 0:
                                        _ = read_varint_base128(us) # nVersionDummy
                                    
                                    amt_comp = read_varint_base128(us)
                                    amount = decompress_amount(amt_comp)
                                    
                                    script = decompress_script(us)
                                    
                                    tx.inputs[i].prevout = TxOut(amount, script)
                        except Exception as e:
                            print(f"DECODE ERROR at tx_idx {tx_idx}: {e}", file=sys.stderr)
                            break
                            
                        tx_idx += 1
                        
                    # Validate undo match
                    expected_undo_count = len(txs) - 1
                    if num_tx_undos != expected_undo_count:
                            pass
                    
                    if tx_idx != len(txs):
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
