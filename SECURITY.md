# Security policy

pq-embed parses untrusted firmware images and can run as an MCP server for AI agents, so parser and file-access bugs are security bugs.

## Reporting a vulnerability

Please report privately through GitHub: **Security > Report a vulnerability** on this repository. Do not open a public issue.

Include the version or commit, the input that triggers the problem (a minimal image or request is ideal) and what you observed. We aim to acknowledge reports within 5 working days.

## In scope

- Panics, hangs or excessive memory use on any input file or tool argument.
- Reading files outside the MCP server's `--root`, or any write by the MCP server.
- Output that overstates the security of a device (for example `pass` or a low risk level that the evidence does not support).

## Out of scope

- Weaknesses in the cryptographic libraries or bootloaders pq-embed analyses; report those upstream.
- The streamable HTTP transport being reachable when you bind it to a non-loopback address; it has no authentication by design (see [docs/security/review-2026-12.md](docs/security/review-2026-12.md)).
