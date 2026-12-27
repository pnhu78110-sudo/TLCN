"""Errors shared by the scanner adapters and scan orchestration."""


class ScannerError(RuntimeError):
    """A scanner could not produce trustworthy JSON output."""


class ScanStopped(Exception):
    """The user requested a stop; the current tool did not produce a report."""


class ScanStopUnconfirmed(ScannerError):
    """The scanner or its process tree could not be confirmed stopped."""
