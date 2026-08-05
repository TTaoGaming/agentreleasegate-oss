# Security policy

## Supported version

The `quorum/` package is an alpha proof artifact. Only the latest commit on the
default branch is supported; no production assurance or compatibility warranty
is implied.

## Report a vulnerability

Please report security issues privately to **hello@agentreleasegate.com** with
the repository path, affected commit, reproduction steps, and expected impact.
Do not include API keys, private artifacts, customer data, or other secrets in
an issue, log, receipt, handoff, or email.

The offline controller is designed to perform no provider calls. The separate
OpenRouter MCP can make one explicitly authorized request and reads its key only
from `OPENROUTER_API_KEY`. A hash stamp is `HASHED_NOT_SIGNED`; it is not a
cryptographic signature or an identity guarantee.
