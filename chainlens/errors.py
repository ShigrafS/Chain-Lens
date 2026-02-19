class ChainLensError(Exception):
    """Base exception for Chain Lens."""
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)

class InvalidTransactionError(ChainLensError):
    def __init__(self, message: str):
        super().__init__("INVALID_TX", message)

class InvalidBlockError(ChainLensError):
    def __init__(self, message: str):
        super().__init__("INVALID_BLOCK", message)
