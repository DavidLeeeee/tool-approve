# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [1.0.0] - 2026-12-15

### Security

- A caller that stopped waiting (a cancelled async task) left its request pending; a later "yes"
  produced an approved record and token for a call that never ran. The request is now withdrawn,
  also when the task is cancelled while the request is still being sent.
- Expiry was checked before re-authentication: a slow re-authentication approved after the request
  had expired (token `iat` later than `exp`). It is checked again afterwards.
- The webhook followed redirects (to an address the URL check refuses, whose answer could approve)
  and retried after 4xx answers and read timeouts, sending the same request up to four times. Redirects
  are refused; only connection failures, 429 and 5xx are retried; every attempt carries
  `Idempotency-Key`.
- `args_digest` mixed up types (`b"x"` and `"b'x'"`, tuples and lists, `1` and `1.0`). It now uses a
  typed canonical form; tokens carry `"v": 2`. Tokens issued by 0.x do not verify against 1.0 digests.

### Fixed

- The webhook closes an HTTP error response (a refused redirect, 4xx, 5xx) instead of leaving it to the
  garbage collector, which Python 3.14 reports as a `ResourceWarning`.
- A truncated token signature raised `binascii.Error` instead of `TokenError`.
- The terminal channel's approver was the OS user name, so a local user approving their own agent
  was refused as self-approval. It is now `console:<os user>`.
- With several worker processes, an answer delivered to another worker (a webhook callback) was lost
  and the call expired.
- In an event loop every waiting approval held a thread for up to `timeout`; 100 pending approvals
  exhausted the default thread pool. Waiting now polls without a thread (tested with 200 approvals
  waiting on 4 threads).
- `pending()` lists only unanswered, unexpired requests; a failed delivery leaves nothing behind.

### Added

- `PendingStore` protocol, `MemoryPendingStore` (default) and `SQLitePendingStore` (standard library;
  `pending_store = "approvals.sqlite"` in `[approve]`): an answer delivered to any process on the
  machine reaches the process that waits for it.
- `ApprovalRequest.from_json()`.

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README. SECURITY.md: the previous minor release also gets security fixes for six months; deprecation and Python support rules are written down. Reason codes are part of the API.

## [0.1.1] - 2026-12-15

### Changed

- `ApprovalGate.caller()` uses one module-level ContextVar instead of one per gate.
- With tooljigi 0.3+, the request a human approves carries the final arguments (after any `modify`),
  and the signed token covers exactly those: what is approved is what runs. No change needed here.

## [0.1.0] - 2026-12-14

### Added

- `ApprovalGate`: a gate that asks for approval for the tools in `require`, and an approver that tooljigi
  uses for every `ask` verdict.
- Approval requests with expiry, redacted arguments and an argument digest; answers arriving at once or later
  through `resolve()`.
- Checks: approver role, no self-approval, re-authentication hook for high-risk tools.
- HMAC-signed approval tokens bound to the tool and exact arguments; `verify_token()` and
  `tool-approve verify-token`.
- Channels: terminal (`ConsoleChannel`), webhook with signed body and retries (`WebhookChannel`), your own
  function (`FunctionChannel`).
- `on_record` hook for audit logs; an approval that cannot be recorded is refused.

[Unreleased]: https://github.com/DavidLeeeee/tool-approve/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/DavidLeeeee/tool-approve/compare/v0.1.1...v1.0.0
[0.1.1]: https://github.com/DavidLeeeee/tool-approve/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/DavidLeeeee/tool-approve/releases/tag/v0.1.0
