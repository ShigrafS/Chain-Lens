import React, { useState } from 'react';
import TransactionVisualizer from './TransactionVisualizer.tsx';

type InputMode = 'fixture' | 'rawhex';

interface PrevoutInput {
    txid: string;
    vout: number;
    value_sats: number;
    script_pubkey_hex: string;
}

const TransactionView: React.FC = () => {
    const [mode, setMode] = useState<InputMode>('rawhex');

    // fixture mode state
    const [fixtureJson, setFixtureJson] = useState('');

    // raw Hex mode state
    const [rawTx, setRawTx] = useState('');
    const [prevouts, setPrevouts] = useState<PrevoutInput[]>([]);

    // result & UI state
    const [result, setResult] = useState<any>(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        if (!file) return;

        const reader = new FileReader();
        reader.onload = (event) => {
            try {
                const content = event.target?.result as string;
                // parse it just to validate JSON structure
                JSON.parse(content);
                setFixtureJson(content);
                setError(null);
            } catch (err) {
                setError("Invalid JSON file uploaded");
            }
        };
        reader.readAsText(file);
    };

    const handleAddPrevout = () => {
        setPrevouts([...prevouts, { txid: '', vout: 0, value_sats: 0, script_pubkey_hex: '' }]);
    };

    const handleUpdatePrevout = (index: number, field: keyof PrevoutInput, value: any) => {
        const newPrevouts = [...prevouts];
        newPrevouts[index] = { ...newPrevouts[index], [field]: value };
        setPrevouts(newPrevouts);
    };

    const handleRemovePrevout = (index: number) => {
        setPrevouts(prevouts.filter((_, i) => i !== index));
    };

    const handleAnalyze = async () => {
        setLoading(true);
        setError(null);
        setResult(null);

        try {
            let payloadRawTx = "";
            let payloadPrevouts = [];

            if (mode === 'fixture') {
                try {
                    const parsed = JSON.parse(fixtureJson);
                    if (!parsed.raw_tx) throw new Error("Fixture must contain 'raw_tx'");
                    payloadRawTx = parsed.raw_tx;
                    payloadPrevouts = parsed.prevouts || [];
                } catch (e: any) {
                    throw new Error("Invalid Fixture JSON: " + e.message);
                }
            } else {
                payloadRawTx = rawTx;
                payloadPrevouts = prevouts.map(p => ({
                    txid: p.txid,
                    vout: Number(p.vout),
                    value_sats: Number(p.value_sats),
                    script_pubkey_hex: p.script_pubkey_hex
                }));
            }

            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ raw_tx: payloadRawTx, prevouts: payloadPrevouts })
            });

            const data = await response.json();
            if (!data.ok) {
                let errMsg = "Analysis failed";
                if (data.error) {
                    errMsg = typeof data.error === 'string' ? data.error : (data.error.message || data.error.code || errMsg);
                }
                throw new Error(errMsg);
            }

            setResult(data);
        } catch (err: any) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    };

    const handleLoadSample = () => {
        if (mode === 'rawhex') {
            setRawTx("02000000000101595895ea20179de87052b40466e359483783d47065935520264d8735974c0000000000fdffffff02983a000000000000160014022b39dd7eb2699e909a366b0a6838843936306e00ca9a3b00000000160014a0ad402324dc254477c72db7b46949019cf354e30247304402203e29f3d65b0981d72379532587747e9098b0f80a42407511677353406a64426502207185eb457639556272545561563255666759885859591245842101");
            setPrevouts([{
                txid: "00004c9735874d262055936570d483374859e36604b45270e89d1720ea955859",
                vout: 0,
                value_sats: 1000050000,
                script_pubkey_hex: "0014d85c2b71d0060b09c9886aeb815e50991312217c"
            }]);
        } else {
            setFixtureJson(JSON.stringify({
                network: "mainnet",
                raw_tx: "02000000000101595895ea20179de87052b40466e359483783d47065935520264d8735974c0000000000fdffffff02983a000000000000160014022b39dd7eb2699e909a366b0a6838843936306e00ca9a3b00000000160014a0ad402324dc254477c72db7b46949019cf354e30247304402203e29f3d65b0981d72379532587747e9098b0f80a42407511677353406a64426502207185eb457639556272545561563255666759885859591245842101",
                prevouts: [{
                    txid: "00004c9735874d262055936570d483374859e36604b45270e89d1720ea955859",
                    vout: 0,
                    value_sats: 1000050000,
                    script_pubkey_hex: "0014d85c2b71d0060b09c9886aeb815e50991312217c"
                }]
            }, null, 2));
        }
    };

    return (
        <div className="transaction-view">
            <div className="card">
                <h2>Analyze Transaction</h2>

                <div style={{ marginBottom: '20px', display: 'flex', gap: '10px' }}>
                    <button
                        className={mode === 'fixture' ? 'primary' : ''}
                        onClick={() => setMode('fixture')}
                    >
                        Paste Fixture JSON
                    </button>
                    <button
                        className={mode === 'rawhex' ? 'primary' : ''}
                        onClick={() => setMode('rawhex')}
                    >
                        Paste Raw Hex
                    </button>
                </div>

                {mode === 'fixture' && (
                    <div style={{ marginBottom: '15px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '5px' }}>
                            <label style={{ display: 'block' }}>Fixture JSON</label>
                            <input
                                type="file"
                                accept=".json"
                                onChange={handleFileUpload}
                                style={{ fontSize: '0.9em' }}
                            />
                        </div>
                        <textarea
                            value={fixtureJson}
                            onChange={(e) => {
                                setFixtureJson(e.target.value);
                                setError(null);
                            }}
                            placeholder='{"raw_tx": "...", "prevouts": [...]}'
                            rows={8}
                        />
                    </div>
                )}

                {mode === 'rawhex' && (
                    <>
                        <div style={{ marginBottom: '15px' }}>
                            <label style={{ display: 'block', marginBottom: '5px' }}>Raw Transaction (Hex)</label>
                            <textarea
                                value={rawTx}
                                onChange={(e) => setRawTx(e.target.value)}
                                placeholder="Paste raw transaction hex here..."
                                rows={4}
                            />
                        </div>

                        <div style={{ marginBottom: '15px' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
                                <label style={{ margin: 0 }}>Previous Outputs</label>
                                <button className="small" onClick={handleAddPrevout} style={{ padding: '4px 8px', fontSize: '0.8em' }}>+ Add Prevout</button>
                            </div>

                            {prevouts.length === 0 ? (
                                <div style={{ padding: '10px', background: '#f8f9fa', borderRadius: '4px', textAlign: 'center', color: '#6c757d' }}>
                                    No prevouts added. If required for fee calculation, add them above.
                                </div>
                            ) : (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                                    {prevouts.map((p, idx) => (
                                        <div key={idx} style={{ padding: '10px', border: '1px solid #ddd', borderRadius: '4px', display: 'grid', gridTemplateColumns: 'minmax(100px, 1fr) 80px 120px minmax(100px, 1fr) auto', gap: '10px', alignItems: 'center' }}>
                                            <input
                                                type="text"
                                                placeholder="TXID"
                                                value={p.txid}
                                                onChange={(e) => handleUpdatePrevout(idx, 'txid', e.target.value)}
                                                title="TXID"
                                            />
                                            <input
                                                type="number"
                                                placeholder="Vout"
                                                value={p.vout}
                                                onChange={(e) => handleUpdatePrevout(idx, 'vout', e.target.value)}
                                                title="Vout"
                                            />
                                            <input
                                                type="number"
                                                placeholder="Sats"
                                                value={p.value_sats}
                                                onChange={(e) => handleUpdatePrevout(idx, 'value_sats', e.target.value)}
                                                title="Value (Sats)"
                                            />
                                            <input
                                                type="text"
                                                placeholder="ScriptPubKey Hex"
                                                value={p.script_pubkey_hex}
                                                onChange={(e) => handleUpdatePrevout(idx, 'script_pubkey_hex', e.target.value)}
                                                title="ScriptPubKey Hex"
                                            />
                                            <button onClick={() => handleRemovePrevout(idx)} style={{ padding: '4px 8px', background: '#dc3545', color: 'white', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>X</button>
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>
                    </>
                )}

                <div style={{ display: 'flex', gap: '10px', marginTop: '20px' }}>
                    <button className="primary" onClick={handleAnalyze} disabled={loading}>
                        {loading ? 'Analyzing...' : 'Analyze Transaction'}
                    </button>
                    <button onClick={handleLoadSample}>Load Sample</button>
                </div>
                {error && <div style={{ color: 'red', marginTop: '10px' }}>Error: {error}</div>}
            </div>

            {result && <TransactionVisualizer data={result} />}
        </div>
    );
};

export default TransactionView;
