# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [1.0.0rc1] - 2026-12-15

Release candidate for 1.0.0 (install with `pip install --pre`).

### Added

- `PendingStore` protocol, `MemoryPendingStore` (default) and `SQLitePendingStore` (standard library;
  `pending_store = "approvals.sqlite"` in `[approve]`): an answer delivered to any process on the
  machine reaches the process that waits for it.
- `ApprovalRequest.from_json()`.

### Fixed

- With several worker processes, an answer delivered to another worker (a webhook callback) was lost
  and the call expired.
- In an event loop every waiting approval held a thread for up to `timeout`; 100 pending approvals
  exhausted the default thread pool. Waiting now polls without a thread (tested with 200 approvals
  waiting on 4 threads).
- `pending()` lists only unanswered, unexpired requests; a failed delivery leaves nothing behind.

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README.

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

[Unreleased]: https://github.com/DavidLeeeee/tool-approve/compare/v1.0.0rc1...HEAD
[1.0.0rc1]: https://github.com/DavidLeeeee/tool-approve/compare/v0.1.1...v1.0.0rc1
[0.1.1]: https://github.com/DavidLeeeee/tool-approve/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/DavidLeeeee/tool-approve/releases/tag/v0.1.0
