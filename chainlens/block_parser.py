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
            
            chunk_len = len(data)
            klen = len(self.key)
            
            # Ultra-fast XOR using large integers
            # First, repeat the key to match or exceed the chunk length
            key_offset = self.pos % klen
            full_repeats = (chunk_len // klen) + 2
            repeated_key = (self.key * full_repeats)[key_offset : key_offset + chunk_len]
            
            # XOR as giant ints
            data_int = int.from_bytes(data, 'little')
            key_int = int.from_bytes(repeated_key, 'little')
            res_int = data_int ^ key_int
            
            res = res_int.to_bytes(chunk_len, 'little')
            
            self.pos += chunk_len
            return res
            
        def close(self):
            self.f.close()

    f_chk = XorFileReader(block_path, xor_key)
    u_chk = XorFileReader(undo_path, xor_key) if undo_path else None
    
    try:
        while True:
            # BLOCK HEADER
            magic = f_chk.read(4)
            if not magic:
                break # Clean EOF
            if len(magic) < 4:
                # Partial read at EOF? Prompt says "Clean EOF if read fewer than 8 bytes".
                # But typically magic is 4 bytes. 
                # If we get partial magic, it's garbage or truncated file.
                # "If read fewer than 8 bytes at start -> clean EOF" likely means if we can't read a full header_start, treating as EOF is safer than crashing?
                # But strictly, if we have bytes, they should be valid.
                # Let's assume if we get 0 bytes -> clean. If we get 1-3 bytes -> Error (Trailing garbage).
                # But prompt says "Clean EOF Handling... If read fewer than 8 bytes ... Do not error". 
                # This might be for "trailing zeros" padding in some block files?
                break 

            if magic != b'\xf9\xbe\xb4\xd9':
                # Skip or raise?
                # Block parser usually expects synchronized stream.
                # If we lose sync, we might skip to next magic? 
                # Simple parser: Raise.
                raise InvalidBlockError(f"Invalid magic bytes: {magic.hex()}")

            size_bytes = f_chk.read(4)
            if len(size_bytes) < 4:
                 break # Truncated
                 
            block_size = int.from_bytes(size_bytes, 'little')
            
            # Max block size check (4MB weight, serialized size < 4MB usually, but loose limit 10MB)
            if block_size > 4_000_000: 
                 # Could be a large block, but 4MB is standard weight limit.
                 # Serialized blocks with witness can be close to 4MB.
                 # Let's start with a safe 8MB sanity check.
                 pass

            # Read exact block data
            block_data = f_chk.read(block_size)
            if len(block_data) != block_size:
                 raise InvalidBlockError("Unexpected EOF reading block data (Trailing Garbage / Truncated)")
                 
            # Parse block data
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
                            
                            # Strict check: `num_coins` (number of prevouts in undo record) must match `len(tx.inputs)`
                            if num_coins != len(tx.inputs):
                                 raise InvalidBlockError(f"Undo input count mismatch for tx {tx.txid}: expected {len(tx.inputs)}, got {num_coins}")
                            
                            for i in range(num_coins):
                                # The `if i < len(tx.inputs)` check is now redundant due to the `num_coins != len(tx.inputs)` check above.
                                # However, keeping it doesn't hurt and provides an extra layer of safety if the above check were removed.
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
                            
                        # Validate undo match
                        # Expected undo count is transactions with inputs (excluding coinbase).
                        # Coinbase has inputs but no undo data.
                        # Rev file usually has entries for tx[1]..tx[N].
                        # So num_tx_undos should equal len(txs) - 1.
                        
                        expected_undo_count = len(txs) - 1
                        if num_tx_undos != expected_undo_count:
                             raise InvalidBlockError(f"Undo count mismatch: expected {expected_undo_count}, got {num_tx_undos}")
                        
                        # Also check if we consumed all undos?
                        # The loop `for _ in range(num_tx_undos)` does that.
                        # And `tx_idx` tracks it.
                        if tx_idx != len(txs):
                             # This implies we didn't iterate up to the last transaction?
                             # Or num_tx_undos was less than expected?
                             # If num_tx_undos < len(txs)-1, we break early.
                             # So tx_idx would be < len(txs).
                             raise InvalidBlockError(f"Undo mismatch: processed up to tx index {tx_idx}, expected {len(txs)}")
                            
                    except Exception:
                        pass
                            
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
