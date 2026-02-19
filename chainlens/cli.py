import sys
import json
import argparse
from typing import Dict, Any

from .tx_parser import Transaction, TxOut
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
        
        # Map prevouts to inputs
        prevouts_map = {}
        if "prevouts" in fixture_data:
            for p in fixture_data["prevouts"]:
                # Normalize key
                k = f"{p['txid']}:{p['vout']}"
                prevouts_map[k] = p

        total_input_sats = 0
        input_details = []
        
        rbf_signaling = False
        
        for i, inp in enumerate(tx.inputs):
            # Link prevout
            k = f"{inp.txid}:{inp.vout}"
            p_data = prevouts_map.get(k)
            
            # If explicit previous output data is found, create a dummy TxOut for classification
            if p_data:
                # Keys from fixture_data["prevouts"] items:
                # "value_sats" and "script_pubkey_hex" are standard based on inspection.
                
                val = p_data.get("value_sats")
                if val is None:
                    # Fallback to "value" (BTC to sats?) or "amount"
                    # Given the ambiguity, let's prefer value_sats.
                    v = p_data.get("value")
                    if isinstance(v, float): val = int(v * 100_000_000)
                    elif isinstance(v, int): val = v
                    else: val = 0
                
                spk_hex = p_data.get("script_pubkey_hex")
                if not spk_hex:
                     spk_hex = p_data.get("scriptPubKey")
                
                # Nested fallback
                if not spk_hex and "prevout" in p_data:
                     # Nested format?
                     spk_hex = p_data["prevout"].get("script_pubkey_hex") or p_data["prevout"].get("scriptPubKey")
                     # value?
                     v = p_data["prevout"].get("value_sats")
                     if v is None: v = p_data["prevout"].get("value", 0)
                     val = v
                
                # Create dummy TxOut object for the input's prevout
                if spk_hex:
                    inp.prevout = TxOut(int(val), bytes.fromhex(spk_hex))
                    total_input_sats += int(val)
            
            # Analyze input (script, rbf)
            parsed = inp.classify()
            
            # RBF: sequence < 0xfffffffe
            if inp.sequence < 0xfffffffe:
                rbf_signaling = True

            item = {
                "txid": inp.txid,
                "vout": inp.vout,
                "sequence": inp.sequence,
                "script_sig_hex": inp.script_sig.hex(),
                "script_asm": parsed.asm,
                "witness": [w.hex() for w in inp.witness],
                "script_type": parsed.script_type,
                "address": parsed.address,
                "prevout": None,
                "relative_timelock": {
                    "enabled": (inp.sequence & (1 << 31)) == 0,
                    "type": "time" if (inp.sequence & (1 << 22)) else "block",
                    "value": inp.sequence & 0xffff
                }
            }
            if inp.prevout:
                item["prevout"] = {
                    "value_sats": inp.prevout.value,
                    "script_pubkey_hex": inp.prevout.script_pubkey.hex(),
                    # "address": ... ? (not required by spec usually, but good to have)
                }
            input_details.append(item)

        total_output_sats = 0
        output_details = []
        warnings = []
        
        for i, out in enumerate(tx.outputs):
            total_output_sats += out.value
            parsed = out.classify()
            
            # Dust check (546 sats) - only if not OP_RETURN
            if parsed.script_type != "op_return" and out.value < 546:
                if "DUST_OUTPUT" not in warnings: warnings.append("DUST_OUTPUT")
            
            if parsed.script_type == "unknown":
                if "UNKNOWN_OUTPUT_SCRIPT" not in warnings: warnings.append("UNKNOWN_OUTPUT_SCRIPT")
            
            o_item = {
                "n": i,
                "value_sats": out.value,
                "script_pubkey_hex": out.script_pubkey.hex(),
                "script_asm": parsed.asm,
                "script_type": parsed.script_type,
                "address": parsed.address
            }
            if parsed.op_return_data_hex is not None:
                o_item["op_return_data_hex"] = parsed.op_return_data_hex
                o_item["op_return_data_utf8"] = parsed.op_return_data_utf8
                o_item["op_return_protocol"] = parsed.op_return_protocol
                
            output_details.append(o_item)

        fee_sats = total_input_sats - total_output_sats
        fee_rate = 0
        if tx.vbytes > 0:
            fee_rate = fee_sats / tx.vbytes

        # Warn High Fee
        if fee_sats > 1_000_000 or fee_rate > 200:
            if "HIGH_FEE" not in warnings: warnings.append("HIGH_FEE")
        
        if rbf_signaling:
             if "RBF_SIGNALING" not in warnings: warnings.append("RBF_SIGNALING")

        # Segwit Savings
        segwit_savings = None
        if tx.is_segwit:
             # Calculate legacy weight (strip witness)
             weight_legacy = len(tx.serialize(include_witness=False)) * 4
             weight_actual = tx.weight
             savings = weight_legacy - weight_actual
             pct = (savings / weight_legacy) * 100
             segwit_savings = {
                 "witness_bytes": tx.size_bytes - len(tx.serialize(include_witness=False)), # Approx
                 "non_witness_bytes": len(tx.serialize(include_witness=False)),
                 "total_bytes": tx.size_bytes,
                 "weight_actual": weight_actual,
                 "weight_if_legacy": weight_legacy,
                 "savings_sats": int(savings / 4 * fee_rate) if fee_rate else 0, # Estimated
                 "savings_pct": round(pct, 2)
             }
        
        # Locktime analysis
        lt_type = "none"
        if tx.locktime > 0:
            if tx.locktime < 500000000:
                lt_type = "block_height"
            else:
                lt_type = "unix_timestamp"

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
            "total_input_sats": total_input_sats,
            "total_output_sats": total_output_sats,
            "fee_sats": fee_sats,
            "fee_rate_sat_vb": round(fee_rate, 2),
            "rbf_signaling": rbf_signaling,
            "locktime_type": lt_type,
            "locktime_value": tx.locktime,
            "segwit_savings": segwit_savings,
            "vin": input_details,
            "vout": output_details,
            "warnings": warnings 
        }
        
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
