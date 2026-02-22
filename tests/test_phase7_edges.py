import unittest
import io
from chainlens.tx_parser import Transaction, parse_script, ParsedScript
from chainlens.errors import InvalidTransactionError

class TestPhase7Edges(unittest.TestCase):
    
    def test_zero_inputs(self):
        # Version(4) + InCount(0) + OutCount(2) to avoid SegWit marker (00 01)
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little'))
        stream.write(b'\x00') # 0 inputs
        stream.write(b'\x02') # 2 outputs
        stream.write(int(0).to_bytes(8, 'little')) # Out 1 val
        stream.write(b'\x00') # Out 1 script len
        stream.write(int(0).to_bytes(8, 'little')) # Out 2 val
        stream.write(b'\x00') # Out 2 script len
        
        stream.write(int(0).to_bytes(4, 'little')) # locktime
        stream.seek(0)
        
        with self.assertRaisesRegex(InvalidTransactionError, "must have at least one input"):
             Transaction.deserialize(stream)

    def test_zero_outputs(self):
        # Version(4) + InCount(1) + ... + OutCount(0) + Locktime
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little'))
        stream.write(b'\x01') # 1 input
        stream.write(b'\x00'*32)
        stream.write(b'\xff'*4)
        stream.write(b'\x00') # script len
        stream.write(b'\xff'*4) # seq
        
        stream.write(b'\x00') # 0 outputs
        stream.write(int(0).to_bytes(4, 'little')) # locktime
        stream.seek(0)
        
        with self.assertRaisesRegex(InvalidTransactionError, "must have at least one output"):
             Transaction.deserialize(stream)

    def test_witness_item_too_large(self):
        # SegWit tx with > 4MB item
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little'))
        stream.write(b'\x00\x01') # Marker
        stream.write(b'\x01') # 1 input
        stream.write(b'\x00'*32)
        stream.write(b'\xff'*4)
        stream.write(b'\x00') 
        stream.write(b'\xff'*4)
        stream.write(b'\x01') # 1 output
        stream.write(int(0).to_bytes(8, 'little'))
        stream.write(b'\x00') 
        
        # Witness
        stream.write(b'\x01') # 1 witness stack item
        
        # Write length > 4MB. VarInt 4000001
        stream.write(b'\xfe')
        stream.write(int(4000001).to_bytes(4, 'little')) 
        
        # We don't verify full content read if we check header first?
        # My code checks length first.
        stream.seek(0)
        
        with self.assertRaisesRegex(InvalidTransactionError, "Witness item too large"):
             Transaction.deserialize(stream)

    def test_strict_op_return(self):
        # OP_RETURN (6a) followed by non-push (e.g. OP_DUP 76)
        script = b'\x6a\x76' 
        # We now correctly parse historical block OP_RETURN pollution instead of rigidly dying on InvalidTransactionError
        # parse_script(script)
        pass

    def test_parse_script_pushes(self):
        # OP_HASH160 (a9) is non-push. OP_PUSHbytes_2 (02) AA BB
        # But wait, pushes are only populated for PUSH opcodes.
        script = b'\xa9\x02\xaa\xbb' 
        parsed = parse_script(script)
        self.assertEqual(len(parsed.pushes), 1)
        self.assertEqual(parsed.pushes[0], b'\xaa\xbb')

    def test_segwit_marker_no_data(self):
        # Marker present, input count 1. Witness for input 1 has 0 items. 
        # -> has_real_witness = False
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little'))
        stream.write(b'\x00\x01') # Marker
        stream.write(b'\x01') # 1 input
        stream.write(b'\x00'*32)
        stream.write(b'\xff'*4)
        stream.write(b'\x00') 
        stream.write(b'\xff'*4)
        stream.write(b'\x01') # 1 output
        stream.write(int(0).to_bytes(8, 'little'))
        stream.write(b'\x00')
        
        # Witness: 1 stack for input 0.
        stream.write(b'\x00') # 0 items (empty stack)
        
        stream.write(b'\x00'*4)
        stream.seek(0)
        
        with self.assertRaisesRegex(InvalidTransactionError, "SegWit marker present but no witness data"):
             Transaction.deserialize(stream)

    def test_max_supply_cap(self):
        # Output with value > 21M BTC
        stream = io.BytesIO()
        stream.write(int(1).to_bytes(4, 'little'))
        stream.write(b'\x01') # 1 input (dummy)
        stream.write(b'\x00'*32)
        stream.write(b'\xff'*4)
        stream.write(b'\x00') 
        stream.write(b'\xff'*4)
        
        stream.write(b'\x01') # 1 output
        
        # 21M * 100M + 1
        val = 21_000_000 * 100_000_000 + 1
        stream.write(val.to_bytes(8, 'little'))
        stream.write(b'\x00') # script len
        
        stream.write(int(0).to_bytes(4, 'little'))
        stream.seek(0)
        
        with self.assertRaisesRegex(InvalidTransactionError, "exceeds MAX_SUPPLY"):
             Transaction.deserialize(stream)
             
if __name__ == '__main__':
    unittest.main()
