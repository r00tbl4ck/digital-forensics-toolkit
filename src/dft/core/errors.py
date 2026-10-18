class DFTError(Exception):
    """Base error for the toolkit."""


class EvidenceIntegrityError(DFTError):
    """Raised when evidence hashes do not match recorded values."""


class PathSecurityError(DFTError):
    """Raised when a path escapes its permitted base directory."""


class DependencyMissing(DFTError):
    """Raised when an optional dependency needed by a module is not installed."""


class AnalysisCancelled(DFTError):
    """Raised inside an analysis when the user cancelled it."""


class ValidationError(DFTError):
    """Raised for invalid user input."""
