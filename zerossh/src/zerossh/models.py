from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple, Union

__version__ = "0.1.0"


@dataclass(frozen=True)
class CommandResult:
    """The local SSH status and the streams it produced."""

    host: str
    command: Union[str, Tuple[str, ...]]
    returncode: int
    stdout: Optional[Union[str, bytes]]
    stderr: Optional[Union[str, bytes]]
    elapsed: float


@dataclass(frozen=True)
class TransferResult:
    host: str
    direction: str
    source: str
    destination: str
    bytes_transferred: int
    elapsed: float


@dataclass(frozen=True)
class HostOutcome:
    index: int
    host: str
    result: Optional[CommandResult] = None
    error: Optional[Exception] = None


class ZeroSSHError(Exception):
    """A failed operation can carry a partial result with raw bytes."""

    def __init__(self, message, result=None):
        super().__init__(message)
        self.result = result
        self.outcome_unknown = False


class ConfigError(ZeroSSHError, ValueError):
    """A caller supplied an invalid setting or argument."""


class PrerequisiteError(ZeroSSHError):
    """The platform or an executable is unavailable."""


class ProcessError(ZeroSSHError):
    """A local process or I/O operation failed."""


class AuthenticationError(ZeroSSHError):
    """The local password helper could not supply the credential."""


class CommandError(ZeroSSHError):
    def __init__(self, result):
        super().__init__("SSH exited with status %d" % result.returncode, result)


class OperationTimeout(ZeroSSHError):
    """The local deadline expired."""


class OperationCancelled(ZeroSSHError):
    """The caller cancelled the operation."""


class OutputLimitError(ZeroSSHError):
    """A captured stream exceeded its byte limit."""


class DecodeError(ZeroSSHError):
    """The result contains the original bytes for both captured streams."""


class TransferError(ZeroSSHError):
    def __init__(self, message, result=None, *, outcome_unknown=False):
        super().__init__(message, result)
        self.outcome_unknown = outcome_unknown
