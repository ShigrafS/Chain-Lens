import React, { useState } from 'react';
import TransactionVisualizer from './TransactionVisualizer.tsx';

const BlockView: React.FC = () => {
    const [blkFile, setBlkFile] = useState<File | null>(null);
    const [revFile, setRevFile] = useState<File | null>(null);
    const [xorFile, setXorFile] = useState<File | null>(null);
    const [result, setResult] = useState<any>(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const handleAnalyzeBlock = async () => {
        if (!blkFile) {
            setError("Block file (.dat) is required");
            return;
        }

        setLoading(true);
        setError(null);
        setResult(null);

        const formData = new FormData();
        formData.append('blk', blkFile);
        if (revFile) formData.append('rev', revFile);
        if (xorFile) formData.append('xor', xorFile);

        try {
            const response = await fetch('/api/analyze-block', {
                method: 'POST',
                body: formData
            });

            const data = await response.json();
            if (!data.ok) {
                throw new Error(data.error || "Block analysis failed");
            }

            const jobId = data.jobId;

            const pollJob = async () => {
                try {
                    const pollRes = await fetch(`/api/jobs/${jobId}`);

                    if (!pollRes.ok) {
                        const errData = await pollRes.json().catch(() => ({}));
                        throw new Error(errData.error || "Job polling failed");
                    }

                    const pollData = await pollRes.json();

                    if (pollData && pollData.status === 'processing') {
                        setTimeout(pollJob, 3000);
                    } else if (pollData && pollData.block_header) {
                        setResult(pollData);
                        setLoading(false);
                    } else {
                        throw new Error("Unexpected response during polling");
                    }
                } catch (err: any) {
                    setError(err.message);
                    setLoading(false);
                }
            };

            // start polling
            pollJob();

        } catch (err: any) {
            setError(err.message);
            setLoading(false);
        }
    };

    return (
        <div className="block-view">
            <div className="card">
                <h2>Analyze Block</h2>
                <div style={{ marginBottom: '15px' }}>
                    <label style={{ display: 'block', marginBottom: '5px' }}>Block File (.blk*.dat / .gz)</label>
                    <input type="file" onChange={(e) => setBlkFile(e.target.files?.[0] || null)} />
                </div>
                <div style={{ marginBottom: '15px' }}>
                    <label style={{ display: 'block', marginBottom: '5px' }}>Undo File (.rev*.dat / .gz) [Optional]</label>
                    <input type="file" onChange={(e) => setRevFile(e.target.files?.[0] || null)} />
                </div>
                <div style={{ marginBottom: '15px' }}>
                    <label style={{ display: 'block', marginBottom: '5px' }}>XOR Key (xor.dat) [Optional]</label>
                    <input type="file" onChange={(e) => setXorFile(e.target.files?.[0] || null)} />
                </div>
                <button className="primary" onClick={handleAnalyzeBlock} disabled={loading}>
                    {loading ? 'Analyzing...' : 'Analyze Block'}
                </button>
                {error && <div style={{ color: 'red', marginTop: '10px' }}>Error: {error}</div>}
            </div>

            {result && (
                <div className="card">
                    <h3>Block Results</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
                        <div>
                            <p><strong>Hash:</strong> <span style={{ fontSize: '0.9em', wordBreak: 'break-all' }}>{result.block_header.hash}</span></p>
                            <p><strong>Tx Count:</strong> {result.tx_count}</p>
                            <p><strong>Timestamp:</strong> {new Date(result.block_header.timestamp * 1000).toLocaleString()}</p>
                            <p><strong>Valid Merkle Root:</strong> {result.block_header.valid_merkle_root ? '✅ Yes' : '❌ No'}</p>
                        </div>
                        <div>
                            <p><strong>Total Fees:</strong> {result.block_stats.total_fees_sats.toLocaleString()} sats</p>
                            <p><strong>Total Weight:</strong> {result.block_stats.total_weight.toLocaleString()} wu</p>
                            <p><strong>Avg Fee Rate:</strong> {result.block_stats.avg_fee_rate_sat_vb} sat/vB</p>
                        </div>
                    </div>

                    <h4>Transactions</h4>
                    <p>First 5 transactions shown:</p>
                    {result.transactions.slice(0, 5).map((tx: any) => (
                        <div key={tx.txid} style={{ border: '1px solid #eee', padding: '10px', marginBottom: '10px', borderRadius: '4px' }}>
                            <TransactionVisualizer data={tx} embedded={true} />
                        </div>
                    ))}
                    {result.transactions.length > 5 && <p>... and {result.transactions.length - 5} more.</p>}
                </div>
            )}
        </div>
    );
};

export default BlockView;
