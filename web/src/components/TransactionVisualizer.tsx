import React, { useState } from 'react';

// use a simplified type structure for now
interface Props {
    data: any; // full tx object or result object
    embedded?: boolean;
}

const TransactionVisualizer: React.FC<Props> = ({ data, embedded = false }) => {
    const tx = data.txid ? data : (data.transactions ? data.transactions[0] : null);
    const [showTech, setShowTech] = useState(false);

    if (!tx) return <div>No transaction data</div>;

    const isCoinbase = tx.vin && tx.vin.length === 1 && tx.vin[0].coinbase; // adjust check logic based on API

    // calculate inputs total
    const totalIn = tx.total_input_sats || 0;
    const totalOut = tx.total_output_sats || 0;
    const fee = tx.fee_sats || 0;

    // check RBF
    const isRBF = tx.rbf_signaling;

    return (
        <div className={!embedded ? "card" : ""}>
            {!embedded && <h2>Transaction Details</h2>}

            {/* Section 1: Summary */}
            <div style={{ marginBottom: '20px' }}>
                <div style={{ fontSize: '1.2em', fontWeight: 'bold', wordBreak: 'break-all', color: 'var(--secondary-color)' }}>
                    {tx.txid}
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '15px', marginTop: '10px' }}>
                    {isCoinbase && <Badge label="Coinbase" color="#6610f2" title="Coinbase: The first transaction in a block, creating new bitcoin." />}
                    <Badge label={tx.segwit_savings ? "SegWit" : "Legacy"} color="#007bff" title="SegWit: Segregated Witness separates signature data to save block space." />
                    <Badge label={`Fee: ${fee.toLocaleString()} sats`} color="#f7931a" title="fee: The amount claimed by the miner (total inputs minus outputs)." />
                    <Badge label={`${tx.fee_rate_sat_vb} sat/vB`} color="#28a745" title="vbytes: Virtual bytes (vB) calculate transaction weight for fees per BIP141." />
                    <Badge label={`${tx.vin.length} Inputs`} color="#6c757d" title="input: The existing UTXOs being spent in this transaction." />
                    <Badge label={`${tx.vout.length} Outputs`} color="#6c757d" title="output: The newly created UTXOs receiving funds." />
                </div>
                {isRBF && <div style={{ color: '#856404', backgroundColor: '#fff3cd', padding: '10px', borderRadius: '4px', marginTop: '10px' }}>
                    ⚠ This transaction is replaceable (RBF enabled).
                </div>}
                {tx.locktime > 0 && <div style={{ color: '#004085', backgroundColor: '#cce5ff', padding: '10px', borderRadius: '4px', marginTop: '10px' }}>
                    ⏳ Locktime: {tx.locktime} ({tx.locktime_type})
                </div>}
            </div>

            {/* Section 2: Value Flow Diagram */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', borderTop: '1px solid #eee', paddingTop: '20px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                    <div style={{ flex: 1 }}>
                        <h4 style={{ margin: '0 0 10px 0' }}>Inputs ({totalIn.toLocaleString()} sats)</h4>
                        {tx.vin.map((inp: any, idx: number) => (
                            <div key={idx} className="flow-item input">
                                <div className="flow-amount">{inp.prevout?.value_sats?.toLocaleString() || "???"} sats</div>
                                <div className="flow-address">{inp.prevout ? (inp.prevout.address || "Unknown") : "Coinbase/Unknown"}</div>
                                <div className="flow-type">{inp.script_type || "Standard"}</div>
                            </div>
                        ))}
                    </div>

                    <div style={{ width: '50px', display: 'flex', alignItems: 'center', justifyContent: 'center', alignSelf: 'stretch' }}>
                        <div style={{ fontSize: '2em', color: '#ccc' }}>➔</div>
                    </div>

                    <div style={{ flex: 1 }}>
                        <h4 style={{ margin: '0 0 10px 0' }}>Outputs ({totalOut.toLocaleString()} sats)</h4>
                        {tx.vout.map((out: any, idx: number) => (
                            <div key={idx} className="flow-item output">
                                <div className="flow-amount">{out.value_sats.toLocaleString()} sats</div>
                                <div className="flow-address">{out.address || "Unknown"}</div>
                                <div className="flow-type">{out.script_type}</div>
                                {out.op_return_data_utf8 && <div className="flow-opreturn" title="OP_RETURN: A script type used to store arbitrary data on the blockchain.">Matches: {out.op_return_data_utf8}</div>}
                            </div>
                        ))}
                        {fee > 0 && <div className="flow-item fee">
                            <div className="flow-amount">{fee.toLocaleString()} sats</div>
                            <div className="flow-address">Miner Fee</div>
                        </div>}
                    </div>
                </div>
            </div>

            {/* Section 4: SegWit Discount */}
            {tx.segwit_savings && (
                <div style={{ marginTop: '20px', borderTop: '1px solid #eee', paddingTop: '20px' }}>
                    <h4>SegWit Savings</h4>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <div style={{ flex: 1 }}>
                            <div className="bar-label">Actual Weight: {tx.segwit_savings.weight_actual} wu</div>
                            <div className="bar-container">
                                <div className="bar filled" style={{ width: '60%' }}></div>
                            </div>
                        </div>
                        <div style={{ flex: 1 }}>
                            <div className="bar-label">Legacy Equivalent: {tx.segwit_savings.weight_if_legacy} wu</div>
                            <div className="bar-container">
                                <div className="bar ghost" style={{ width: '100%' }}></div>
                            </div>
                        </div>
                    </div>
                    <p style={{ color: 'green', fontWeight: 'bold' }}>Success! You saved {tx.segwit_savings.savings_pct}% on fees.</p>
                </div>
            )}

            {/* Section 7: Advanced Tech/Debug */}
            <div style={{ marginTop: '20px' }}>
                <button onClick={() => setShowTech(!showTech)} style={{ background: 'none', color: '#666', border: '1px solid #ccc' }}>
                    {showTech ? "Hide Technical Details" : "Show Technical Details"}
                </button>
                {showTech && (
                    <div className="tech-details" style={{ marginTop: '10px', background: '#f8f9fa', padding: '10px', borderRadius: '4px', overflowX: 'auto' }}>
                        <pre>{JSON.stringify(tx, null, 2)}</pre>
                    </div>
                )}
            </div>

            <style>{`
                .flow-item {
                    border: 1px solid #ddd;
                    border-radius: 4px;
                    padding: 8px;
                    margin-bottom: 8px;
                    background: white;
                    border-left: 4px solid #ccc;
                }
                .flow-item.input { border-left-color: #007bff; }
                .flow-item.output { border-left-color: #28a745; }
                .flow-item.fee { border-left-color: #f7931a; background: #fffbf2; }
                
                .flow-amount { font-weight: bold; }
                .flow-address { font-size: 0.8em; color: #666; word-break: break-all; }
                .flow-type { font-size: 0.7em; text-transform: uppercase; background: #eee; padding: 2px 4px; border-radius: 4px; display: inline-block; margin-top: 4px; }
                .flow-opreturn { font-size: 0.8em; color: #555; font-style: italic; margin-top: 4px; }

                .bar-container { height: 20px; background: #eee; border-radius: 4px; overflow: hidden; margin-top: 5px; }
                .bar.filled { height: 100%; background: #28a745; }
                .bar.ghost { height: 100%; background: #ccc; }
                
                .badge { padding: 4px 8px; border-radius: 12px; color: white; font-size: 0.8em; font-weight: bold; }
            `}</style>
        </div>
    );
};

const Badge = ({ label, color, title }: { label: string, color: string, title?: string }) => (
    <span className="badge" style={{ backgroundColor: color }} title={title}>{label}</span>
);

export default TransactionVisualizer;
