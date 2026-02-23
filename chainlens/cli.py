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
    parser.add_argument("--verbose", action="store_true", help="Enable verbose stderr progress logging")
    
    args = parser.parse_args()

    if args.block:
        # block Mode
        blk_path, rev_path, xor_path = args.block
        import os
        import signal
        
        def timeout_handler(signum, frame):
            raise ChainLensError("TIMEOUT", "Block parsing timed out")
            
        if hasattr(signal, 'SIGALRM'):
            signal.signal(signal.SIGALRM, timeout_handler)
            signal.alarm(120)  # 2 minutes
        
        # memory Bomb Protection
        if rev_path and os.path.exists(rev_path):
            if os.path.getsize(rev_path) > 32_000_000:
                print(json.dumps({"ok": False, "error": {"code": "INVALID_UNDO_DATA", "message": "Undo file too large"}}))
                sys.exit(1)
                
        from .block_parser import parse_block_file
        
        if os.path.exists(blk_path):
            size = os.path.getsize(blk_path)
        
        try:
            results = parse_block_file(blk_path, rev_path, xor_path)
            
            import os
            os.makedirs("out", exist_ok=True)
            
            for i, block in enumerate(results):
                    
                # we need to construct the JSON output similar to tx mode but for the whole block
                # reuse logic? We can extract logic to a helper, but for now let's inline or use a local helper
                
                tx_list = []
                for tx in block.transactions:
                    # input details
                    input_details = []
                    warnings = []
                    rbf = False
                    total_in = 0
                    
                    for i, inp in enumerate(tx.inputs):
                        if inp.prevout:
                            total_in += inp.prevout.value
                        if inp.sequence < 0xfffffffe: rbf = True
                        
                        if mode != "block":
                            parsed = inp.classify()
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

                    # output details
                    output_details = []
                    total_out = 0
                    
                    for i, out in enumerate(tx.outputs):
                        total_out += out.value
                        
                        if mode != "block":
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
                        
                    # fee
                    fee = 0
                    fee_rate = 0
                    # skip fee/rbf for coinbase
                    is_coinbase = (len(tx.inputs) == 1 and tx.inputs[0].txid == "00"*32)
                    
                    if not is_coinbase:
                        # fee valid only if all inputs have value
                        if all(inp.prevout for inp in tx.inputs):
                            fee = total_in - total_out
                            if tx.vbytes > 0: fee_rate = fee / tx.vbytes
                            
                            if fee > 1_000_000 or fee_rate > 200:
                                if "HIGH_FEE" not in warnings: warnings.append("HIGH_FEE")
                        else:
                            # missing input data
                            pass
                    
                    if rbf and not is_coinbase:
                        if "RBF_SIGNALING" not in warnings: warnings.append("RBF_SIGNALING")

                    # locktime
                    lt_type = "none"
                    if tx.locktime > 0:
                        lt_type = "block_height" if tx.locktime < 500000000 else "unix_timestamp"

                    tx_size = tx.size_bytes
                    tx_vbytes = tx.vbytes
                    tx_weight = tx.weight

                    # segwit savings
                    segwit_savings = None
                    if tx.is_segwit and not is_coinbase:
                         weight_legacy = tx_size * 4
                         savings = weight_legacy - tx_weight
                         pct = (savings / weight_legacy) * 100
                         
                         nw_size = len(tx.serialize(include_witness=False))
                         segwit_savings = {
                             "witness_bytes": tx_size - nw_size,
                             "non_witness_bytes": nw_size,
                             "total_bytes": tx_size,
                             "weight_actual": tx_weight,
                             "weight_if_legacy": weight_legacy,
                             "savings_sats": int(savings / 4 * fee_rate) if fee_rate else 0,
                             "savings_pct": round(pct, 2)
                         }

                    tx_obj = {
                        "txid": tx.txid,
                        "wtxid": tx.wtxid,
                        "version": tx.version,
                        "size_bytes": tx_size,
                        "vbytes": tx_vbytes,
                        "weight": tx_weight,
                        "total_input_sats": total_in,
                        "total_output_sats": total_out,
                        "fee_sats": fee,
                        "fee_rate_sat_vb": round(fee_rate, 2),
                        "rbf_signaling": rbf,
                        "locktime_type": lt_type,
                        "locktime_value": tx.locktime,
                        "segwit_savings": segwit_savings
                    }
                    if mode != "block":
                        tx_obj["vin"] = input_details
                        tx_obj["vout"] = output_details
                        
                    if len(warnings) > 0:
                        tx_obj["warnings"] = [{"code": w, "message": w} for w in warnings]
                    
                    tx_list.append(tx_obj)
                
                # coinbase extraction
                coinbase_tx = tx_list[0] if tx_list else None
                bip34_height = None
                coinbase_script_hex = ""
                cb_out_sats = 0
                if block.transactions and len(block.transactions) > 0:
                    c_tx = block.transactions[0]
                    if c_tx.inputs:
                        sig = c_tx.inputs[0].script_sig
                        coinbase_script_hex = sig.hex()
                        if block.header.version >= 2 and len(sig) > 0:
                            length = sig[0]
                            if 1 <= length <= 4 and len(sig) > length:
                                bip34_height = int.from_bytes(sig[1:1+length], "little")
                    cb_out_sats = sum(out.value for out in c_tx.outputs)

                cb_obj = {
                    "bip34_height": bip34_height,
                    "coinbase_script_hex": coinbase_script_hex,
                    "total_output_sats": cb_out_sats
                } if coinbase_tx else None

                out_json = {
                    "ok": True,
                    "mode": "block",
                    "block_header": {
                        "version": block.header.version,
                        "prev_block_hash": block.header.prev_block_hash,
                        "merkle_root": block.header.merkle_root,
                        "timestamp": block.header.timestamp,
                        "bits": block.header.bits,
                        "nonce": block.header.nonce,
                        "block_hash": block.header.hash,
                        "merkle_root_valid": block.valid_merkle_root
                    },
                    "tx_count": block.tx_count,
                    "coinbase": cb_obj,
                    "transactions": tx_list,
                    "block_stats": block.stats
                }
                
                if not block.valid_merkle_root:
                    out_json["ok"] = False
                    out_json["error"] = {"code": "MERKLE_MISMATCH", "message": f"Calculated {block.calculated_merkle_root} != {block.header.merkle_root}"}

                # write to file (Atomic)
                fname = f"out/{block.header.hash}.json"
                temp_fname = f"out/{block.header.hash}.json.tmp"
                with open(temp_fname, 'w') as f_out:
                    json.dump(out_json, f_out)
                os.replace(temp_fname, fname)
                    
            if hasattr(signal, 'SIGALRM'):
                signal.alarm(0)
                
            return

        except ChainLensError as e:
            os.makedirs("out", exist_ok=True)
            with open("out/error.json", 'w') as f_out:
                 json.dump({"ok": False, "error": {"code": e.code, "message": e.message}}, f_out)
            sys.exit(0)
        except Exception:
            os.makedirs("out", exist_ok=True)
            with open("out/error.json", 'w') as f_out:
                 json.dump({"ok": False, "error": {"code": "INTERNAL_ERROR", "message": "error"}}, f_out)
            sys.exit(0)
        parser.print_help()
        sys.exit(1)

    try:
        with open(args.fixture, 'r') as f:
            fixture_data = json.load(f)

        raw_tx = fixture_data.get('raw_tx')
        if not raw_tx:
            raise ChainLensError("INVALID_FIXTURE", "Missing raw_tx")
            
        # safety: Validate Hex
        if len(raw_tx) == 0:
             raise ChainLensError("INVALID_HEX", "Empty transaction hex")
        if len(raw_tx) % 2 != 0:
             raise ChainLensError("INVALID_HEX", "Odd-length hex string")
        if len(raw_tx) > 4 * 1024 * 1024: # 2MB limit (chars) = 1MB bytes
             raise ChainLensError("TX_TOO_LARGE", "Transaction exceeds 1MB limit")
             
        try:
            # check for non-hex chars by trying to decode
            bytes.fromhex(raw_tx)
        except ValueError:
            raise ChainLensError("INVALID_HEX", "Invalid hex characters")

        tx = Transaction.from_hex(raw_tx)
        
        # map prevouts to inputs
        prevouts_map = {}
        if "prevouts" in fixture_data:
            for p in fixture_data["prevouts"]:
                # normalize key
                k = f"{p['txid']}:{p['vout']}"
                prevouts_map[k] = p

        total_input_sats = 0
        
        warnings = []
        rbf_signaling = False
        input_details = [] # Moved from above
        for i, inp in enumerate(tx.inputs):
            # link prevout
            k = f"{inp.txid}:{inp.vout}"
            p_data = prevouts_map.get(k)
            
            # if explicit previous output data is found, create a dummy TxOut for classification
            if p_data:
                # keys from fixture_data["prevouts"] items:
                # "value_sats" and "script_pubkey_hex" are standard based on inspection
                
                val = p_data.get("value_sats")
                if val is None:
                    # fallback to "value" (BTC to sats?) or "amount"
                    # given the ambiguity, let's prefer value_sats
                    v = p_data.get("value")
                    if isinstance(v, float): val = int(v * 100_000_000)
                    elif isinstance(v, int): val = v
                    else: val = 0
                
                spk_hex = p_data.get("script_pubkey_hex")
                if not spk_hex:
                     spk_hex = p_data.get("scriptPubKey")
                
                # nested fallback
                if not spk_hex and "prevout" in p_data:
                     # nested format?
                     spk_hex = p_data["prevout"].get("script_pubkey_hex") or p_data["prevout"].get("scriptPubKey")
                     # value?
                     v = p_data["prevout"].get("value_sats")
                     if v is None: v = p_data["prevout"].get("value", 0)
                     val = v
                
                # create dummy TxOut object for the input's prevout
                if spk_hex:
                    inp.prevout = TxOut(int(val), bytes.fromhex(spk_hex))
                    total_input_sats += int(val)
                    
                    # phase 6: Validation checks requiring prevout
                    # 1. P2SH missing redeemScript
                    prev_spk = inp.prevout.script_pubkey
                    # we need to know if prevout is P2SH
                    # we can use inp.classify logic or re-parse prev_spk
                    # since we are iterating inputs, we can check here
                    # but classify() does some of this
                    # let's use simple hex checks or helper
                    
                    # P2SH pattern: A9 14 <20-byte-hash> 87
                    is_p2sh = (len(prev_spk) == 23 and prev_spk[0] == 0xa9 and prev_spk[22] == 0x87)
                    if is_p2sh:
                        # check script_sig for redeem script
                        # P2SH inputs MUST have scriptSig (cannot be empty)
                        if not inp.script_sig:
                             # this is hard reject? "raise ChainLensError"
                             raise ChainLensError("P2SH_MISSING_REDEEMSCRIPT", "P2SH input missing redeemScript")
                        
                        # phase 7: Validate RedeemScript
                        # extract last push
                        from .tx_parser import parse_script
                        parsed = parse_script(inp.script_sig)
                        if not parsed.pushes:
                             raise ChainLensError("P2SH_MISSING_REDEEMSCRIPT", "P2SH input missing redeemScript (no pushes)")
                        
                        redeem_script = parsed.pushes[-1]
                        
                        # validate it parses as valid script
                        try:
                             from .tx_parser import parse_script
                             rs_parsed = parse_script(redeem_script)
                        except Exception:
                             raise ChainLensError("MALFORMED_REDEEMSCRIPT", "Malformed redeemScript")
                             
                        # nested SegWit Detection
                        # 0 <20-byte> -> P2SH-P2WPKH
                        # 0 <32-byte> -> P2SH-P2WSH
                        if rs_parsed.asm.startswith("OP_0 OP_PUSHBYTES_20"):
                             parsed.script_type = "p2sh-p2wpkh"
                        elif rs_parsed.asm.startswith("OP_0 OP_PUSHBYTES_32"):
                             parsed.script_type = "p2sh-p2wsh"
                             
                    # 2. P2WSH Witness Mismatch
                    # P2WSH pattern: 00 20 <32-byte-hash>
                    is_p2wsh = (len(prev_spk) == 34 and prev_spk[0] == 0x00 and prev_spk[1] == 0x20)
                    if is_p2wsh:
                         if not inp.witness:
                              raise ChainLensError("WITNESS_MISSING", "P2WSH input missing witness")
                         
                         witness_script = inp.witness[-1]
                         from .utils import double_sha256 # sha256 actually
                         import hashlib
                         w_hash = hashlib.sha256(witness_script).digest()
                         expected_hash = prev_spk[2:34]
                         
                         if w_hash != expected_hash:
                              raise ChainLensError("WITNESS_MISMATCH", "Witness script hash mismatch")
                              
                    # 3. P2TR Control Block Validation (Basic)
                    # P2TR: 51 20 <32-byte-pubkey>
                    is_p2tr = (len(prev_spk) == 34 and prev_spk[0] == 0x51 and prev_spk[1] == 0x20)
                    if is_p2tr:
                        if not inp.witness:
                             raise ChainLensError("WITNESS_MISSING", "P2TR input missing witness")
                        
                        stack = list(inp.witness)
                        
                        # annex Detection (BIP341)
                        # "If there are at least two witness elements, and the first byte of the last element is 0x50"
                        if len(stack) >= 2 and len(stack[-1]) > 0 and stack[-1][0] == 0x50:
                             stack.pop() # remove Annex
                             
                        # key-Path vs Script-Path
                        if len(stack) == 1:
                             # key-Path (Signature)
                             parsed.script_type = "p2tr_keypath"
                        elif len(stack) >= 2:
                             # script-Path
                             parsed.script_type = "p2tr_scriptpath"
                             
                             control_block = stack[-1]
                             
                             # rule: Control block length validation
                             # length = 33 + 32*m
                             if len(control_block) < 33:
                                  raise ChainLensError("INVALID_CONTROL_BLOCK", "Control block too short")
                             if (len(control_block) - 33) % 32 != 0:
                                  raise ChainLensError("INVALID_CONTROL_BLOCK", "Invalid control block length")
                                  
                             # rule: Parity check? (Implicit in length usually, but first byte holds version/parity)
                             # leaf version = control_block[0] & 0xfe
                             # parity = control_block[0] & 1
                             
                        else:
                             # 0 items? Already returned WITNESS_MISSING if initial witness was empty
                             # but if we had Annex and 0 items left? (e.g. just Annex?)
                             # then initial len was 1
                             # if Annex is present, len must be at least 2?
                             # BIP341: "If there are at least two witness elements..." for Annex
                             # if len=1, it's treated as keypath sig (even if starts with 0x50? No, sig can start with 0x50)
                             # so strict Annex check requires len >= 2
                             # if left with 0 items after pop? Impossible if initial >= 2
                             # wait, if init=1, we don't pop. len=1 -> Keypath
                             # if init=2, last is 0x50 -> pop. len=1 -> Keypath
                             # if init=2, last is NOT 0x50 -> len=2 -> Scriptpath
                             pass
            
            # analyze input (script, rbf)
            parsed = inp.classify()
            
            # incorporate script warnings (e.g. non-minimal push)
            for w in parsed.warnings:
                 if w not in warnings: warnings.append(w)
            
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
        
        # phase 6: Locktime Warning
        all_final = all(inp.sequence == 0xffffffff for inp in tx.inputs)
        if tx.locktime == 0 and not all_final:
             if "NONFINAL_SEQUENCE_WITH_ZERO_LOCKTIME" not in warnings:
                 warnings.append("NONFINAL_SEQUENCE_WITH_ZERO_LOCKTIME")

        # phase 6: P2TR Dust Thresholds & OP_RETURN Check
        for i, out in enumerate(tx.outputs):
            total_output_sats += out.value
            parsed = out.classify()
            
            # incorporate script warnings
            for w in parsed.warnings:
                 if w not in warnings: warnings.append(w)
            
            # dust check
            dust_threshold = 546
            if parsed.script_type == "p2tr":
                dust_threshold = 330
            
            if parsed.script_type != "op_return" and out.value < dust_threshold:
                if "DUST_OUTPUT" not in warnings: warnings.append("DUST_OUTPUT")
            
            # OP_RETURN non-push check (implied by classify but let's be explicit if needed)
            # stored in parsed.asm if simplistic, but we need to check raw script
            if parsed.script_type == "op_return":
                 # check strict: OP_RETURN then only pushes
                 # parse_script handles this but we requested explicit error? 
                 # "Reject invalid structure"
                 # we can check this by re-parsing or trusting classify?
                 # let's trust classify for now, or add a specific check here?
                 # the requirement says "Reject". So should be in tx_parser ideally
                 # but let's check here for "Non-push opcode after OP_RETURN"
                 # actually, `parse_script` already iterates
                 pass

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
        if fee_sats < 0:
            raise ChainLensError("NEGATIVE_FEE", f"Total outputs ({total_output_sats}) exceed total inputs ({total_input_sats})")
            
        fee_rate = 0
        if tx.vbytes > 0:
            fee_rate = fee_sats / tx.vbytes

        # warn High Fee
        if fee_sats > 1_000_000 or fee_rate > 200:
            if "HIGH_FEE" not in warnings: warnings.append("HIGH_FEE")
        
        if rbf_signaling:
             if "RBF_SIGNALING" not in warnings: warnings.append("RBF_SIGNALING")

        # segwit Savings
        segwit_savings = None
        if tx.is_segwit:
             # calculate legacy weight by assuming witness data was serialized sequentially
             weight_legacy = tx.size_bytes * 4
             weight_actual = tx.weight
             savings = weight_legacy - weight_actual
             pct = (savings / weight_legacy) * 100
             segwit_savings = {
                 "witness_bytes": tx.size_bytes - len(tx.serialize(include_witness=False)), # approx
                 "non_witness_bytes": len(tx.serialize(include_witness=False)),
                 "total_bytes": tx.size_bytes,
                 "weight_actual": weight_actual,
                 "weight_if_legacy": weight_legacy,
                 "savings_sats": int(savings / 4 * fee_rate) if fee_rate else 0, # estimated
                 "savings_pct": round(pct, 2)
             }
        
        # locktime analysis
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
            "warnings": [{"code": w, "message": w} for w in warnings]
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
