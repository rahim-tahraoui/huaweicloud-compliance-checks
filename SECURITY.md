# Security policy

## Reporting a vulnerability
Please **do not open a public issue** for security problems. Use GitHub's private reporting:
**Security -> Report a vulnerability** on this repository.
Include the affected version/commit, impact, and reproduction steps. Do not include real credentials or customer data.

## Scope
- Bugs that could make the scanner write to a cloud account, leak credentials/secrets (logs, outputs), or execute untrusted input.
- Incorrect results that give a false sense of security (e.g. a PASS when data could not be read).

## Handling credentials
Credentials are read from environment variables only and must never be committed. Scan outputs contain account IDs and resource
names: keep them out of version control.
