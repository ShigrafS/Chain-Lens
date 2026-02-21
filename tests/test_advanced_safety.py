import unittest
import io
import sys
from chainlens.utils import read_varint, merkle_root
from chainlens.tx_parser import Transaction, parse_script
from chainlens.errors import InvalidTransactionError, ChainLensError

class TestAdvancedSafety(unittest.TestCase):
    
    def test_duplicate_prevouts(self):
        # Version(4) + InCount(2) 
        # In1: TXID(A).. Vout(0).. ScriptLen(0).. Seq(F)
        # In2: TXID(A).. Vout(0).. ScriptLen(0).. Seq(F)
        # OutCount(0) + Locktime(0)
        
        txid_a = "a" * 64
        txid_bytes = bytes.fromhex(txid_a)[::-1]
        
        # Construct raw bytes
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little')) # Version
        stream.write(b'\x02') # 2 Inputs
        
        # Input 1
        stream.write(txid_bytes)
        stream.write(int(0).to_bytes(4, 'little')) # vout 0
        stream.write(b'\x00') # script len 0
        stream.write(b'\xff\xff\xff\xff') # sequence
        
        # Input 2 (Duplicate)
        stream.write(txid_bytes)
        stream.write(int(0).to_bytes(4, 'little')) # vout 0
        stream.write(b'\x00') # script len 0
        stream.write(b'\xff\xff\xff\xff') # sequence
        
        stream.write(b'\x00') # 0 outputs
        stream.write(b'\x00\x00\x00\x00') # locktime
        
        stream.seek(0)
        with self.assertRaisesRegex(InvalidTransactionError, "Duplicate prevout"):
            Transaction.deserialize(stream)

    def test_empty_segwit_witness(self):
        # SegWit tx with valid marker but valid inputs? 
        # If I have 1 input, and witness parsed has 0 items.
        
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little'))
        stream.write(b'\x00\x01') # Marker
        
        stream.write(b'\x01') # 1 Input
        stream.write(bytes.fromhex("a"*64))
        stream.write(int(0).to_bytes(4, 'little'))
        stream.write(b'\x00') 
        stream.write(b'\xff\xff\xff\xff')
        
        stream.write(b'\x00') # 0 Output
        
        # Witness: 1 input -> count 1
        stream.write(b'\x01') # Witness count for input 0
        stream.write(b'\x00') # 0 items on stack
        
        stream.write(b'\x00\x00\x00\x00') # locktime
        
        stream.seek(0)
        # Should raise because has_real_witness will be False
        with self.assertRaisesRegex(InvalidTransactionError, "SegWit marker present but no witness data"):
            Transaction.deserialize(stream)
            
    def test_infinite_varint(self):
        # VarInt encoding allows huge integers. 
        # Python handles arbitrary precision, but we capped it at 64-bit signed max (approx).
        
        # Encode a huge varint: FF <8 bytes>
        # FF FFFFFFFFFFFFFFFF -> 2^64-1
        data = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff'
        stream = io.BytesIO(data)
        
        with self.assertRaisesRegex(ChainLensError, "VarInt abnormally large"):
            read_varint(stream)

    def test_non_minimal_push(self):
        # OP_PUSHDATA1 (4c) with len 1 (should be direct push)
        # 4c 01 55
        script = b'\x4c\x01\x55'
        parsed = parse_script(script)
        self.assertIn("NON_MINIMAL_PUSH", parsed.warnings)
        
    def test_single_tx_merkle(self):
        txid = "a" * 64
        hashes = [bytes.fromhex(txid)[::-1]]
        root = merkle_root(hashes)
        self.assertEqual(root, txid) # Should match exactly

if __name__ == '__main__':
    unittest.main()
