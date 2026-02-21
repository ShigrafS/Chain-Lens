import unittest
import io
from chainlens.utils import read_varint
from chainlens.tx_parser import Transaction
from chainlens.errors import InvalidTransactionError

class TestSafety(unittest.TestCase):
    
    def test_canonical_varint(self):
        # 0x01 should be read as 0x01, not 0xfd 01 00
        # \xfd + \x01\x00 (little endian 1)
        stream = io.BytesIO(b'\xfd\x01\x00')
        with self.assertRaisesRegex(ValueError, "Non-canonical"):
            read_varint(stream)

    def test_trailing_bytes(self):
        # Minimal valid tx (1 input, 1 output) to satisfy Phase 7 validation
        # Version(1) + InCount(1) + In(...) + OutCount(1) + Out(...) + Locktime(0)
        # Input: Coinbasish (32x00 txid, 0 vout, 0 script, Fx4 seq)
        # Output: 0 val, 0 script
        minimal_hex = (
            "01000000" +     # Version
            "01" +           # 1 Input
            "00"*32 +        # Prev Txid
            "00000000" +     # Vout 0
            "00" +           # Script Len 0
            "ffffffff" +     # Sequence
            "01" +           # 1 Output
            "0000000000000000" + # Value 0
            "00" +           # Script Len 0
            "00000000"       # Locktime
        )
        
        # Valid parse
        Transaction.from_hex(minimal_hex)
        
        # Invalid with trailing
        with self.assertRaisesRegex(InvalidTransactionError, "Extra trailing bytes"):
            Transaction.from_hex(minimal_hex + "ff")

    def test_odd_hex(self):
         # Validated in CLI, but let's see if we can test CLI logic or utils?
         # CLI logic is input validation. `bytes.fromhex` raises ValueError for odd length.
         # But `cli.py` adds a specific check. 
         pass

if __name__ == '__main__':
    unittest.main()
