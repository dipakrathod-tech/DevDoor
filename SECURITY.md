# Security Policy

DevDoor manages local TLS Root CAs, hosts entries, OS firewall port-forwarding rules, OAuth/API credentials, and outbound public tunnels. We take security reports seriously and appreciate responsible disclosure.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them using one of the following private channels:

1. **GitHub Private Security Advisories (Preferred):**  
   Open an advisory at https://github.com/dipakrathod-tech/DevDoor/security/advisories/new
2. **Direct Email:**  
   Send details to `dipakrathod.tech@gmail.com` with the subject `[SECURITY] DevDoor: <short summary>`

### What to Include

- DevDoor version (`devdoor version`) and operating system / Python version
- Component affected (local HTTPS proxy, Root CA/trust store, platform firewall rules, tunnel client, inspector/replay, or CLI auth)
- Clear step-by-step reproduction instructions or proof-of-concept
- Potential impact (e.g., privilege escalation, credential disclosure, SSRF, cross-visitor cookie/header leak)

## Response & Disclosure Process

- We aim to acknowledge receipt of your report within **72 hours**.
- After triage, we will keep you updated as we verify the root cause, develop a fix, and prepare an advisory.
- Please allow reasonable time for a patched release before publishing details publicly. We are happy to credit reporters in release notes and the security advisory unless you prefer to remain anonymous.
