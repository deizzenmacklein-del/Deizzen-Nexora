# DEIZZEN NEXORA

**DEIZZEN NEXORA** is a developing Ubuntu VPS management project intended to manage SSH accounts and proxy protocols from one command-line interface.

> **Development status: prototype / not production-ready.** The current source has passed local Python compilation and limited isolated unit checks. It has **not** been validated on a clean Ubuntu 24.04 VPS, and real SSH, WebSocket, TLS, or proxy-client connections have not been demonstrated. Do not install it on a production server yet.

## Intended capabilities

- Managed Linux SSH accounts with expiry dates.
- SSH over WebSocket bridge for HTTP Custom-style WebSocket connections.
- Nginx reverse proxy and Let's Encrypt TLS setup.
- Xray-backed Trojan, VLESS and VMess client management.
- Account listing and scheduled expiry processing.

## Repository layout

```text
DEIZZEN-NEXORA/
├── nexora.py                 # Main Python management program
├── install.sh                # Root-checked installer entry point
├── requirements.txt          # Python dependency declaration (stdlib only)
├── config/                   # Safe example configuration templates
├── systemd/                  # Service templates/documentation
├── docs/                     # Architecture, testing and deployment notes
└── tests/                    # Local non-destructive tests
```

## Requirements (target environment)

- Ubuntu Server 24.04 LTS, x86-64 or ARM64 (architecture validation still required).
- A VPS with root access or a sudo-capable administrator.
- systemd as PID 1.
- A domain whose DNS A/AAAA records point to the VPS for TLS and domain-based WebSocket/proxy routes.
- Inbound TCP reachability for the SSH port and, when those services are enabled, TCP 80, 443 and 8443.

## Local checks (safe; no server changes)

```bash
python3 -m py_compile nexora.py
python3 nexora.py --self-test
```

These checks are not a substitute for integration testing with the real Xray binary, OpenSSH, Nginx, Certbot and compatible client applications.

## Installation status

The installer entry point is included for development and review. **Do not run it on a production VPS until the outstanding items in `docs/TEST_STATUS.md` have been closed and a clean Ubuntu 24.04 integration test has passed.**

When approved for testing on a disposable VPS, the intended command is:

```bash
sudo bash install.sh
```

## Security

- Never commit VPS passwords, private SSH keys, API tokens, real account databases, TLS private keys, or server backups.
- Keep test credentials synthetic.
- The public repository should contain source and documentation only.
- Review every change before running it with root privileges.

## License

No license has been selected yet. Until one is added, do not assume others have permission to reuse or redistribute this project.
