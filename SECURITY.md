# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the default branch.

| Version | Supported |
| ------- | --------- |
| Latest release | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting:** Use the **Report a vulnerability** button under the **Security** tab of the repository (`https://github.com/dominikschulz/vboxadm-go/security/advisories/new`).
2. **Email:** Send details to `dominik.schulz@gauner.org` with the subject `[SECURITY] vboxadm-go: <short summary>`.

Please include as much of the following information as possible to help us reproduce and assess the issue quickly:

- Affected component or endpoint (e.g., web UI, OIDC IdP, Dovecot HTTP auth, Postfix SQL map, CLI, vacation pipe)
- Steps to reproduce or proof-of-concept
- Expected vs. actual behavior and potential impact
- Any suggested remediation (optional)

## Disclosure Process

- We aim to acknowledge receipt within **72 hours**.
- Once confirmed, we will work on a fix and coordinate a release and advisory publication with you.
- Please allow reasonable time to develop and publish a fix before public disclosure.

## Operational Security Reminders

- Keep `server.auth_addr` bound strictly to loopback (`127.0.0.1:9091`, enforced at startup) and never expose `/internal/dovecot/*` over the network; keep `server.management_addr` (`/metrics`, e.g. `127.0.0.1:9090` or a private monitoring interface) firewalled from the public internet.
- Keep `auth.cookie_secure: true` behind a TLS-terminating reverse proxy and restrict `server.trusted_proxies` to your proxy IP/CIDR.
- Restrict `/etc/vboxadm/config.yml` (`0640 root:vboxadm`), `/var/lib/vboxadm/oidc-es256.pem` (`0600 vboxadm:vboxadm`), and `/etc/dovecot/auth-vboxadm.lua` (`0600 dovecot:dovecot`).
