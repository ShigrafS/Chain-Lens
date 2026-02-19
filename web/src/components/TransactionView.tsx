import React, { useState } from 'react';
import TransactionVisualizer from './TransactionVisualizer.tsx';

const TransactionView: React.FC = () => {
    const [rawTx, setRawTx] = useState('');
    const [prevouts, setPrevouts] = useState('');
    const [result, setResult] = useState<any>(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const handleAnalyze = async () => {
        setLoading(true);
        setError(null);
        setResult(null);

        try {
            let parsedPrevouts = [];
            if (prevouts) {
                try {
                    parsedPrevouts = JSON.parse(prevouts);
                } catch (e) {
                    throw new Error("Invalid JSON in Prevouts field");
                }
            }

            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ raw_tx: rawTx, prevouts: parsedPrevouts })
            });

            const data = await response.json();
            if (!data.ok) {
                throw new Error(data.error || "Analysis failed");
            }

            setResult(data);
        } catch (err: any) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    };

    const handleLoadFixture = () => {
        // Sample fixture or instructions
        setRawTx("02000000000101595895ea20179de87052b40466e359483783d47065935520264d8735974c0000000000fdffffff02983a000000000000160014022b39dd7eb2699e909a366b0a6838843936306e00ca9a3b00000000160014a0ad402324dc254477c72db7b46949019cf354e30247304402203e29f3d65b0981d72379532587747e9098b0f80a42407511677353406a64426502207185eb457639556272545561563255666759885859591245842101");
        setPrevouts(JSON.stringify([{
            txid: "00004c9735874d262055936570d483374859e36604b45270e89d1720ea955859",
            vout: 0,
            value_sats: 1000050000,
            script_pubkey_hex: "0014d85c2b71d0060b09c9886aeb815e50991312217c"
        }], null, 2));
    };

    return (
        <div className="transaction-view">
            <div className="card">
                <h2>Analyze Transaction</h2>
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
                    <label style={{ display: 'block', marginBottom: '5px' }}>Previous Outputs (JSON) [Optional]</label>
                    <textarea
                        value={prevouts}
                        onChange={(e) => setPrevouts(e.target.value)}
                        placeholder='[{"txid": "...", "vout": 0, "value_sats": 1000, "script_pubkey_hex": "..."}]'
                        rows={4}
                    />
                </div>
                <div style={{ display: 'flex', gap: '10px' }}>
                    <button className="primary" onClick={handleAnalyze} disabled={loading}>
                        {loading ? 'Analyzing...' : 'Analyze Transaction'}
                    </button>
                    <button onClick={handleLoadFixture}>Load Sample</button>
                </div>
                {error && <div style={{ color: 'red', marginTop: '10px' }}>Error: {error}</div>}
            </div>

            {result && <TransactionVisualizer data={result} />}
        </div>
    );
};

export default TransactionView;
