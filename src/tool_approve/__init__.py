"""tool-approve: human approval for AI agent tool calls, with signed approval tokens. Zero dependencies."""

from tool_approve._version import __version__
from tool_approve.channels import Channel, ConsoleChannel, FunctionChannel, WebhookChannel
from tool_approve.gate import ApprovalGate
from tool_approve.model import (
    Answer,
    Approval,
    ApprovalDenied,
    ApprovalRequest,
    TokenError,
    args_digest,
    sign_token,
    verify_token,
)

__all__ = [
    "Answer",
    "Approval",
    "ApprovalDenied",
    "ApprovalGate",
    "ApprovalRequest",
    "Channel",
    "ConsoleChannel",
    "FunctionChannel",
    "TokenError",
    "WebhookChannel",
    "__version__",
    "args_digest",
    "sign_token",
    "verify_token",
]
