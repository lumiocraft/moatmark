# lumio-sysguard

**A read-only security hardening auditor for Linux and macOS.**

One Python file, standard library only. Point it at a running server, a mounted root, or a
container filesystem: it checks SSH configuration, account hygiene, file permissions, sysctl
network hardening, firewall state and password policy, then hands you a hardening index and a
prioritized fix list. It never changes anything on the system.

```sh
curl -LO https://github.com/lumiocraft/lumio-sysguard/releases/latest/download/lumio-sysguard.pyz && chmod +x lumio-sysguard.pyz
./lumio-sysguard.pyz    # needs only Python 3.9+
```

![sysguard audit of a deliberately insecure demo server](docs/audit.png)

[![CI](https://github.com/lumiocraft/lumio-sysguard/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/lumio-sysguard/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/lumio-sysguard)](https://github.com/lumiocraft/lumio-sysguard/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org)

## Why sysguard

Inspired by [Lynis](https://github.com/CISOfy/lynis) (13k+ stars), the standard for host
hardening audits. sysguard is the same idea rebuilt as a single dependency-free file you can
drop into a rescue shell, a Docker build, or a CI job, with a few opinions Lynis leaves to
plugins:

| | Lynis | lumio-sysguard |
|---|---|---|
| Runtime | shell + many helpers | one Python file, stdlib only |
| Auditing mounted/container roots | limited | first-class (`--root /mnt/image`) |
| Output | log + report files | terminal report or JSON in one pass |
| CI gate | via wrappers | built-in (`--pass-score`, exit codes) |
| System changes | none | none (read-only by design) |

## Install

```sh
curl -LO https://github.com/lumiocraft/lumio-sysguard/releases/latest/download/lumio-sysguard.pyz
chmod +x lumio-sysguard.pyz
./lumio-sysguard.pyz
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/lumio-sysguard/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `sysguard.py` onto the box. It is the whole program.

## Usage

```sh
sysguard                       # audit this machine
sudo sysguard                  # more files become readable, fewer skipped checks
sysguard --root /mnt/debian    # audit a mounted root or container filesystem
sysguard --json                # machine-readable findings
sysguard --min-severity medium # hide the low-severity noise
sysguard --pass-score 90       # exit 1 below 90 (CI gate)
```

Exit codes: `0` at or above `--pass-score` (default 80), `1` below it, `--no-fail` to always
pass. A broken or unreadable check is reported as skipped, never as a crash.

## What it checks

- **SSH**: root login, password auth, empty passwords, auth tries, X11 forwarding
  (with correct first-value-wins and `Match`-block semantics).
- **Accounts**: non-root UID 0 accounts, empty password hashes.
- **Permissions**: `/etc/passwd` / `/etc/shadow` modes, world-writable files in system
  directories, home directory and `.ssh` permissions.
- **Network/sysctl**: IP forwarding, SYN cookies, ICMP redirect acceptance.
- **Firewall**: ufw, firewalld, iptables and pf detection with active-state verification.
- **Policy**: password aging (`login.defs`), SUID core dumps.

## Development

```sh
python3 -m unittest discover -s tests   # 25 tests, no root needed, fixture roots
python3 scripts/make_demo.py            # regenerate docs/ captures
```

The screenshot and GIF in `docs/` are renders of a real `sysguard` run against the
deliberately insecure fixture built by `scripts/make_demo.py`.

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).
