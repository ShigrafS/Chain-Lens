import React from 'react';

interface ModeSelectorProps {
    currentMode: 'transaction' | 'block';
    onModeChange: (mode: 'transaction' | 'block') => void;
}

const ModeSelector: React.FC<ModeSelectorProps> = ({ currentMode, onModeChange }) => {
    return (
        <div className="mode-selector card" style={{ display: 'flex', gap: '10px' }}>
            <button
                className={currentMode === 'transaction' ? 'primary' : ''}
                onClick={() => onModeChange('transaction')}
            >
                Transaction Analysis
            </button>
            <button
                className={currentMode === 'block' ? 'primary' : ''}
                onClick={() => onModeChange('block')}
            >
                Block Analysis
            </button>
        </div>
    );
};

export default ModeSelector;
