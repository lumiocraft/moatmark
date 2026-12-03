# moatmark

**A read-only security hardening auditor for Linux and macOS.**

One Python file, standard library only. Point it at a running server, a mounted root, or a
container filesystem: it checks SSH configuration, account hygiene, file permissions, sysctl
network hardening, firewall state and password policy, then hands you a hardening index and a
prioritized fix list. It never changes anything on the system.

```sh
curl -LO https://github.com/lumiocraft/moatmark/releases/latest/download/moatmark.pyz && chmod +x moatmark.pyz
./moatmark.pyz    # needs only Python 3.9+
```

**1. The problem: a server image with weak settings** (the demo root built by `scripts/make_demo.py`, weak lines in red)

![the audited demo root: passwd, shadow and sshd_config with weak settings marked](docs/1-input.png)

**2. Run it**

![moatmark audit of a deliberately insecure demo server](docs/audit.png)

**3. Use the result in CI** (exit 1 below `--pass-score`, `--json` for scripts, `--no-fail` to only report)

![moatmark --pass-score, --json and --no-fail](docs/3-result.png)

[![CI](https://github.com/lumiocraft/moatmark/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/moatmark/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/moatmark?color=d97706)](https://github.com/lumiocraft/moatmark/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-d97706.svg)](https://www.python.org)

## Why moatmark

Inspired by [Lynis](https://github.com/CISOfy/lynis) (13k+ stars), the standard for host
hardening audits. moatmark is the same idea rebuilt as a single dependency-free file you can
drop into a rescue shell, a Docker build, or a CI job, with a few opinions Lynis leaves to
plugins:

| | Lynis | moatmark |
|---|---|---|
| Runtime | shell + many helpers | one Python file, stdlib only |
| Auditing mounted/container roots | limited | first-class (`--root /mnt/image`) |
| Output | log + report files | terminal report or JSON in one pass |
| CI gate | via wrappers | built-in (`--pass-score`, exit codes) |
| System changes | none | none (read-only by design) |

## Install

```sh
curl -LO https://github.com/lumiocraft/moatmark/releases/latest/download/moatmark.pyz
chmod +x moatmark.pyz
./moatmark.pyz
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/moatmark/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `moatmark.pyz` onto the box. It is the whole program.

## Usage

```sh
moatmark                       # audit this machine
sudo moatmark                  # more files become readable, fewer skipped checks
moatmark --root /mnt/debian    # audit a mounted root or container filesystem
moatmark --json                # machine-readable findings
moatmark --min-severity medium # hide the low-severity noise
moatmark --pass-score 90       # exit 1 below 90 (CI gate)
moatmark --strict              # exit 2 if any check was skipped or errored
```

Exit codes: `0` at or above `--pass-score` (default 80), `1` below it, `--no-fail` to always
pass. Exit `2` means the audit itself did not run cleanly: an invalid `--root`, zero
evaluable checks, or any skipped/errored check under `--strict`.

### Mounted roots and skipped checks

A check that cannot inspect its data is reported as **NOT CHECKED** and never counted as
passed: the hardening index covers only the checks that actually evaluated, and the report
says how many did. In JSON, `checks.not_checked` lists each skipped check with its reason,
so a CI gate can tell "90/100 with everything evaluated" from "90/100 with half the audit
missing". Use `--strict` to fail the gate whenever anything was skipped.

`--root` is validated (it must be a directory containing `etc/`) and confined: absolute
symlinks inside a mounted image re-anchor to the image like a chroot, `..` cannot climb out,
and world-writable scans never follow symlinks onto the host. When coverage is incomplete
the headline says so: an `INCOMPLETE` marker sits next to the score even when the evaluated
checks score 100, and the no-findings message never claims a full match.

Known limits of the analysis:

- **Match blocks.** sshd's global configuration ends at the first `Match` block, and
  moatmark reads only that global scope (sshd's first-effective-value semantics). A
  permissive setting inside a conditional `Match User/Group/Address` block is not
  evaluated, so review those blocks by hand.
- **Ownership on extracted images.** Ownership checks read the numeric uid/gid recorded on
  disk. If an image was extracted without preserving ownership (for example `tar` as a
  non-root user), every file reports the extracting user's uid and ownership findings
  describe the extraction, not the image. Mount the image, or extract with
  `tar --same-owner` as root, for meaningful ownership results.

## What it checks

- **SSH**: root login, password auth, empty passwords, auth tries, X11 forwarding
  (with correct first-value-wins and `Match`-block semantics).
- **Accounts**: non-root UID 0 accounts, empty password hashes.
- **Permissions**: `/etc/passwd` / `/etc/shadow` modes, world-writable files in system
  directories, home directory and `.ssh` permissions.
- **Network/sysctl**: IP forwarding, SYN cookies, ICMP redirect acceptance.
- **Firewall**: ufw, firewalld, iptables and pf detection with active-state verification.
- **Policy**: password aging (`login.defs`), SUID core dumps.

## Changes in v1.0.2

Second review round:

- **Incomplete coverage is headlined.** An `INCOMPLETE` marker appears next to the score
  whenever any check was skipped or errored, even when the evaluated subset scores 100, and
  the "matches every check" message is only printed for full-coverage audits. JSON gains
  `checks.complete`.
- **SSH parser forms.** `Keyword=value`, `Keyword = value` and double-quoted values are now
  parsed, closing false negatives where a hardened (or dangerous) setting written in those
  forms was silently missed.

## Changes in v1.0.1

Accuracy fixes found in review:

- An invalid, nonexistent or empty `--root` used to score 100/GOOD with exit 0. It now
  fails with exit 2, and an audit where no check could evaluate refuses to print a score.
- `/etc/shadow` at the standard `0640 root:shadow` was falsely flagged by the same check
  whose fix text recommends that mode. Ownership- and group-aware logic now accepts
  `root:shadow 640` and `root:root 640/600`, and still flags world/group readability,
  group write, a non-root owner and a wrong group.
- Symlinks inside a mounted `--root` could escape onto the host (absolute links and `..`
  climbs). Path resolution is now chroot-style: links re-anchor to the root and climbs are
  clamped, so an image never leaks host data into its report.
- Checks whose data is missing (unreadable `shadow`, absent `sshd_config`, firewall state
  on a mounted root, ...) used to pass silently; they are now reported as NOT CHECKED and
  excluded from the score. New `--strict` flag turns any skipped check into exit 2.
- SSH audit now honors `Include` drop-in files and treats a default `PermitRootLogin`
  (prohibit-password) correctly.

Known limitation of v1.0.0: it can score 100 on an empty or invalid `--root` and falsely
flags standard `0640 root:shadow` permissions, so its CI gate is not reliable. Use v1.0.1
for gating.

## Development

```sh
python3 -m unittest discover -s tests   # 57 tests, no root needed, fixture roots
python3 scripts/make_demo.py            # regenerate docs/ captures
```

The screenshot and GIF in `docs/` are renders of a real `moatmark` run against the
deliberately insecure fixture built by `scripts/make_demo.py`.

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).

---

Made by Lumiocraft - https://github.com/lumiocraft
