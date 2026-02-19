import sys
import json
import argparse
from typing import Dict, Any

from .tx_parser import Transaction, TxOut
from .errors import ChainLensError

def main():
    parser = argparse.ArgumentParser(description="Chain Lens Bitcoin Analyzer")
    parser.add_argument("fixture", nargs='?', help="Path to fixture JSON file")
    parser.add_argument("--block", nargs=3, metavar=('BLK', 'REV', 'XOR'), help="Process block file with undo data and XOR key")
    
    args = parser.parse_args()

    if args.block:
        # Block Mode
        blk_path, rev_path, xor_path = args.block
        from .block_parser import parse_block_file
        
        try:
            results = parse_block_file(blk_path, rev_path, xor_path)
            
            import os
            os.makedirs("out", exist_ok=True)
            
            for block in results:
                # We need to construct the JSON output similar to tx mode but for the whole block
                # Reuse logic? We can extract logic to a helper, but for now let's inline or use a local helper.
                
                tx_list = []
                for tx in block.transactions:
                    # Input details
                    input_details = []
                    rbf = False
                    total_in = 0
                    
                    for i, inp in enumerate(tx.inputs):
                        # Calculate input value if available
                        if inp.prevout:
                            total_in += inp.prevout.value
                            
                        parsed = inp.classify()
                        if inp.sequence < 0xfffffffe: rbf = True
                        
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
                                "script_pubkey_hex": inp.prevout.script_pubkey.hex()
                            }
                        input_details.append(item)

                    # Output details
                    output_details = []
                    total_out = 0
                    warnings = []
                    
                    for i, out in enumerate(tx.outputs):
                        total_out += out.value
                        parsed = out.classify()
                        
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
                        if parsed.op_return_data_hex:
                             o_item["op_return_data_hex"] = parsed.op_return_data_hex
                             o_item["op_return_data_utf8"] = parsed.op_return_data_utf8
                             o_item["op_return_protocol"] = parsed.op_return_protocol
                        output_details.append(o_item)
                        
                    # Fee
                    fee = 0
                    fee_rate = 0
                    # Skip fee/rbf for coinbase
                    is_coinbase = (len(tx.inputs) == 1 and tx.inputs[0].txid == "00"*32)
                    
                    if not is_coinbase:
                        # Fee valid only if all inputs have value
                        if all(inp.prevout for inp in tx.inputs):
                            fee = total_in - total_out
                            if tx.vbytes > 0: fee_rate = fee / tx.vbytes
                            
                            if fee > 1_000_000 or fee_rate > 200:
                                if "HIGH_FEE" not in warnings: warnings.append("HIGH_FEE")
                        else:
                            # Missing input data
                            pass
                    
                    if rbf and not is_coinbase:
                        if "RBF_SIGNALING" not in warnings: warnings.append("RBF_SIGNALING")

                    # Locktime
                    lt_type = "none"
                    if tx.locktime > 0:
                        lt_type = "block_height" if tx.locktime < 500000000 else "unix_timestamp"

                    # Segwit savings
                    segwit_savings = None
                    if tx.is_segwit and not is_coinbase:
                         weight_legacy = len(tx.serialize(include_witness=False)) * 4
                         savings = weight_legacy - tx.weight
                         pct = (savings / weight_legacy) * 100
                         segwit_savings = {
                             "witness_bytes": tx.size_bytes - len(tx.serialize(include_witness=False)),
                             "non_witness_bytes": len(tx.serialize(include_witness=False)),
                             "total_bytes": tx.size_bytes,
                             "weight_actual": tx.weight,
                             "weight_if_legacy": weight_legacy,
                             "savings_sats": int(savings / 4 * fee_rate) if fee_rate else 0,
                             "savings_pct": round(pct, 2)
                         }

                    tx_obj = {
                        "txid": tx.txid,
                        "wtxid": tx.wtxid,
                        "version": tx.version,
                        "size_bytes": tx.size_bytes,
                        "vbytes": tx.vbytes,
                        "weight": tx.weight,
                        "total_input_sats": total_in,
                        "total_output_sats": total_out,
                        "fee_sats": fee,
                        "fee_rate_sat_vb": round(fee_rate, 2),
                        "rbf_signaling": rbf,
                        "locktime_type": lt_type,
                        "locktime_value": tx.locktime,
                        "vin": input_details,
                        "vout": output_details,
                        "warnings": warnings,
                        "segwit_savings": segwit_savings
                    }
                    tx_list.append(tx_obj)
                
                # Coinbase extraction
                coinbase_tx = tx_list[0] if tx_list else None
                
                out_json = {
                    "ok": True,
                    "mode": "block",
                    "block_header": {
                        "hash": block.header.hash,
                        "prev_block_hash": block.header.prev_block_hash,
                        "merkle_root": block.header.merkle_root,
                        "timestamp": block.header.timestamp,
                        "bits": block.header.bits,
                        "nonce": block.header.nonce,
                        "valid_merkle_root": block.valid_merkle_root
                    },
                    "tx_count": block.tx_count,
                    "coinbase": coinbase_tx,
                    "transactions": tx_list,
                    "block_stats": block.stats
                }
                
                if not block.valid_merkle_root:
                    out_json["ok"] = False
                    out_json["error"] = {"code": "MERKLE_MISMATCH", "message": f"Calculated {block.calculated_merkle_root} != {block.header.merkle_root}"}

                # Write to file
                fname = f"out/{block.header.hash}.json"
                with open(fname, 'w') as f_out:
                    json.dump(out_json, f_out, indent=2)
                    
            return

        except Exception as e:
            import traceback
            traceback.print_exc()
            print(json.dumps({"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(e)}}))
            sys.exit(1)
        
    if not args.fixture:
        parser.print_help()
        sys.exit(1)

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
