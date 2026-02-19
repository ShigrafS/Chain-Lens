import { useState } from 'react';
import './App.css';

// Components
import Header from './components/Header.tsx';
import ModeSelector from './components/ModeSelector.tsx';
import TransactionView from './components/TransactionView.tsx';
import BlockView from './components/BlockView.tsx';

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
