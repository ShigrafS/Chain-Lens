import React, { useState } from 'react';
import './App.css';

// Components
import Header from './components/Header';
import ModeSelector from './components/ModeSelector';
import TransactionView from './components/TransactionView';
import BlockView from './components/BlockView';

function App() {
    const [mode, setMode] = useState<'transaction' | 'block'>('transaction');

    return (
        <div className="app-container">
            <Header />
            <main className="main-content">
                <ModeSelector currentMode={mode} onModeChange={setMode} />

                {mode === 'transaction' ? (
                    <TransactionView />
                ) : (
                    <BlockView />
                )}
            </main>
        </div>
    );
}

export default App;
