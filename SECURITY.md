# Security policy

tool-approve decides whether a human said yes: a bug that runs a call without a valid approval is a security vulnerability.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include, if you can: the tool-approve version and Python version, the configuration involved, code that
reproduces the problem, and what you expected.

You will get a first answer within 7 days. Fixes are released as a patch version of the latest minor
release, with a GitHub Security Advisory (and a CVE when appropriate). Reporters are credited unless they
ask not to be.

## Supported versions

Only the latest minor release receives security fixes.

## Scope

In scope: a call that runs without an approval, after expiry, approved by the caller themselves, by an approver without the required role, or with arguments other than the ones shown; a forged or reused approval token that verifies; secrets shown to approvers.

Out of scope (documented limitations): who an approver is (your channel authenticates them); a compromised token key; the console channel used in production.
