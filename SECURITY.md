# Security Policy — ZREA by SONNEV

## Security Architecture & Default Protections
- **Localhost Loopback Binding:** The shared cache daemon (`LocalDaemonServer`), optional HTTP MCP mode, and generated mock servers bind strictly to `127.0.0.1`.
- **Mandatory Local Redaction:** Enabled by default across `probe`, `query`, and `trace` to prevent JWTs, API keys, cookies, `Authorization` headers, private keys, and PII from leaking into LLM contexts or logs.
- **Command-Injection Resistance:** External engine wrappers execute via `child_process.execFile` with explicit argument arrays and strict timeouts—never shell-interpolated strings.
- **Scope Allowlist & Denylist:** Users can enforce path and URL policies in `~/.zrea/config.json`.
- **Lawful Interoperability:** ZREA is designed strictly for authorized analysis, security auditing of owned/permitted artifacts, interoperability research, and two-stage clean-room reimplementation.

## Reporting a Vulnerability
Please report security vulnerabilities responsibly through SONNEV's centralized security portal:
- **Security Portal:** https://contact.sonnev.com/security
- **Email:** security@sonnev.com

Do not open public GitHub issues for undisclosed security vulnerabilities. We acknowledge reports promptly and coordinate fixes with maintainer `some1-ops`.
