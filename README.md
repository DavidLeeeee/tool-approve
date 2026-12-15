# tool-approve

**Human approval for AI agent tool calls.** Risky calls wait for a person to say yes. Each approval is checked (who approved, their role, not the caller themselves, still valid, optional re-authentication) and kept as an HMAC-signed token bound to the exact tool and arguments. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/tool-approve)](https://pypi.org/project/tool-approve/)
[![Python](https://img.shields.io/pypi/pyversions/tool-approve)](https://pypi.org/project/tool-approve/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install tool-approve
```

Part of the [tooljigi](https://github.com/DavidLeeeee/tooljigi) family; works on its own.

## Quick start (terminal)

```python
from tool_approve import ApprovalGate, ApprovalDenied

approvals = ApprovalGate(token_key=TOKEN_KEY)   # 16+ bytes from your secret store; signs approval tokens

@approvals.required                       # asks in the terminal, then runs
def delete_user(user_id: str) -> None: ...

with approvals.caller("alice"):
    delete_user("7")                      # raises ApprovalDenied if not approved
```

```text
[tool-approve] alice wants to run 'delete_user' (approval_required)
  arguments: {"user_id": "7"}
  expires in 300s
Approve? [y/N]:
```

## Webhook (Slack bot, internal approval page, ...)

```python
from tool_approve import ApprovalGate, WebhookChannel

approvals = ApprovalGate(
    WebhookChannel("https://approvals.internal/hook", secret=WEBHOOK_SECRET, retries=3),
    approver_roles=["manager"],           # only managers may approve
    token_key=TOKEN_KEY,
    on_record=lambda r: audit.write("approval", r["tool"], r),   # e.g. tool-logger
)
```

The webhook receives the request as JSON, signed in `X-Tool-Approve-Signature: sha256=<hex>`. It either answers at once in the response body, or later from your handler:

```python
approvals.resolve(request_id, {"approved": True, "approver": "kim", "roles": ["manager"]})
```

`approvals.pending()` lists open requests for an approval page.

The webhook is not followed through redirects. It is retried (`retries`, with backoff) only when the request surely did not arrive or the server asks for it: a connection failure, HTTP 429 or 5xx. A 4xx answer or a timeout while waiting for the response is not retried, because the request may have arrived; every attempt carries `Idempotency-Key: <request id>` so your handler can ignore repeats.

## Rules

A call runs only if all of these hold, otherwise `ApprovalDenied.reason` says why:

| Check | Reason when it fails |
| --- | --- |
| The answer arrived, and re-authentication finished, before `timeout` (300 s) | `approval_expired` |
| The approver said yes | `approval_denied` |
| The approver is not the caller (`allow_self_approval=False`) | `approval_invalid: self_approval` |
| The approver has one of `approver_roles` | `approval_invalid: approver_role` |
| `reauth(request, answer)` returned True, for `reauth_tools` | `reauth_failed` |
| The request could be delivered | `approval_unreachable` |
| Fewer than `max_pending` requests are waiting | `approval_busy` |
| `on_record` stored the approval | `approval_record_failed` |

Approvers see the arguments with secrets redacted; the token binds the **exact** arguments through `args_digest`, so an approval cannot be reused for other arguments. The digest keeps types apart (`b"x"` and `"b'x'"`, `(1, 2)` and `[1, 2]`, `1` and `1.0` differ); an argument that is not a plain value is digested by its type and `repr`. If the caller stops waiting (an async task is cancelled), the request is withdrawn: a later "yes" approves nothing. Check a token later:

```bash
tool-approve verify-token "<token>" --key-env TOOL_APPROVE_KEY --tool delete_user
```

Re-authentication is a hook: plug in a passkey (WebAuthn) or certificate check for high-risk tools.

## With tooljigi (0.2 or later)

```toml
# tooljigi.toml
[approve]
require = ["delete_*", "refund_*"]
channel = "webhook"                       # or "cli"
webhook_url = "https://approvals.internal/hook"
webhook_secret_env = "APPROVE_WEBHOOK_SECRET"
approver_roles = ["manager"]
token_key_env = "TOOL_APPROVE_KEY"
timeout = 300
```

```python
from tooljigi import Jigi
from tool_approve import ApprovalGate

jigi = Jigi.from_file("tooljigi.toml", gates=[..., ApprovalGate])
```

The gate asks for the tools in `require`, and tooljigi uses it to answer **every** `ask`, including ones from other gates such as tool-budget. In an async server, waiting does not block the event loop.

## Notes

- Your channel decides who the approver is; tool-approve checks the role and records it.
- Without `token_key`, tokens use a temporary key and cannot be checked after a restart.
- **Several processes.** An answer can arrive at a different worker than the one waiting (a webhook callback). Use `SQLitePendingStore("approvals.sqlite")` (`pending_store = "approvals.sqlite"` in `[approve]`) so every process on the machine sees it, and set `token_key` (`token_key_env`) so they all sign with the same key. For several machines, implement `PendingStore` on a shared database.
- In an async app, waiting for a human holds no thread: many approvals can wait at once.
- The terminal channel is for development and local agents. Its approver id is `console:<os user>` (or the `approver=` you give), so a local user approving their own agent is not refused as self-approval.

OWASP Top 10 for Agentic Applications: **ASI02** (tool misuse) and **ASI09** (human-agent trust exploitation: approvers see the real call, bound by digest).

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `[approve]` section, the request, answer and token formats, and the `PendingStore` protocol. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](SECURITY.md)). Reason codes (the part of a reason before `:` or ` (`) are part of the API; the details after them are not.

## License

[Apache-2.0](LICENSE)
