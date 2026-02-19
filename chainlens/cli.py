import sys
import json
import argparse
from typing import Dict, Any

from .tx_parser import Transaction
from .errors import ChainLensError

def main():
    parser = argparse.ArgumentParser(description="Chain Lens Bitcoin Analyzer")
    parser.add_argument("fixture", help="Path to fixture JSON file")
    args = parser.parse_args()

    try:
        with open(args.fixture, 'r') as f:
            fixture_data = json.load(f)

        raw_tx = fixture_data.get('raw_tx')
        if not raw_tx:
            raise ChainLensError("INVALID_FIXTURE", "Missing raw_tx")

        tx = Transaction.from_hex(raw_tx)

        # Build output
        output = {
            "ok": True,
            "network": fixture_data.get("network", "mainnet"),
            "segwit": tx.is_segwit,
            "txid": tx.txid,
            "wtxid": tx.wtxid,
            "version": tx.version,
            "locktime": tx.locktime,
            "size_bytes": tx.size_bytes,
            "weight": tx.weight,
            "vbytes": tx.vbytes,
            "total_input_sats": 0, # Placeholder Phase 2
            "total_output_sats": 0, # Placeholder Phase 2
            "fee_sats": 0, # Placeholder Phase 2
            "fee_rate_sat_vb": 0, # Placeholder Phase 2
            "rbf_signaling": False, # Placeholder Phase 2
            "locktime_type": "none", # Placeholder Phase 2
            "locktime_value": tx.locktime,
            "segwit_savings": None, # Placeholder Phase 2
            "vin": [], # Placeholder Phase 2 (partial)
            "vout": [], # Placeholder Phase 2 (partial)
            "warnings": []
        }
        
        # Populate vin/vout stubs just for structure
        for i, inp in enumerate(tx.inputs):
            output["vin"].append({
                "txid": inp.txid,
                "vout": inp.vout,
                "sequence": inp.sequence,
                "script_sig_hex": inp.script_sig.hex(),
                "script_asm": "", # Placeholder Phase 2
                "witness": [w.hex() for w in inp.witness],
                "script_type": "unknown", # Placeholder Phase 2
                "address": None, # Placeholder Phase 2
                "prevout": { "value_sats": 0, "script_pubkey_hex": "" }, # Placeholder Phase 2
                "relative_timelock": { "enabled": False } # Placeholder Phase 2
            })
            
        for i, out in enumerate(tx.outputs):
            output["vout"].append({
                "n": i,
                "value_sats": out.value,
                "script_pubkey_hex": out.script_pubkey.hex(),
                "script_asm": "", # Placeholder Phase 2
                "script_type": "unknown", # Placeholder Phase 2
                "address": None # Placeholder Phase 2
            })
            
        print(json.dumps(output, indent=2))
        
    except ChainLensError as e:
        error_out = { "ok": False, "error": { "code": e.code, "message": e.message } }
        print(json.dumps(error_out, indent=2))
        sys.exit(1)
    except Exception as e:
        error_out = { "ok": False, "error": { "code": "INTERNAL_ERROR", "message": str(e) } }
        print(json.dumps(error_out, indent=2))
        sys.exit(1)

if __name__ == "__main__":
    main()
