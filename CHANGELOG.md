# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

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

[Unreleased]: https://github.com/DavidLeeeee/tool-approve/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/DavidLeeeee/tool-approve/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/DavidLeeeee/tool-approve/releases/tag/v0.1.0
