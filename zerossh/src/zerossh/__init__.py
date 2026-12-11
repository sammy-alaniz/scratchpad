"""ZeroSSH runs Linux commands and transfers files through OpenSSH."""
from .models import (
    __version__, AuthenticationError, CommandError, CommandResult, ConfigError,
    DecodeError, HostOutcome, OperationCancelled, OperationTimeout, OutputLimitError,
    PrerequisiteError, ProcessError, TransferError, TransferResult, ZeroSSHError,
)
from .client import Client
from .parallel import run_many
from .cli import main

__all__ = [
    "__version__", "Client", "run_many", "CommandResult", "TransferResult",
    "HostOutcome", "ZeroSSHError", "ConfigError", "PrerequisiteError",
    "ProcessError", "AuthenticationError", "CommandError", "OperationTimeout",
    "OperationCancelled", "OutputLimitError", "DecodeError", "TransferError",
]
