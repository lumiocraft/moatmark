#!/usr/bin/env python3
"""lumio-sysguard: a read-only security hardening auditor for Linux and macOS.

Audits SSH configuration, account hygiene, file permissions, sysctl network
hardening, firewall presence and password policy, then scores the system
0-100 and prints prioritized findings with remediations. Never changes
anything: audit only. Standard library only, Python 3.9+.
"""
import argparse
import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, field, asdict

VERSION = "1.0.2"

SEVERITIES = ("low", "medium", "high")
SEVERITY_COST = {"high": 10, "medium": 4, "low": 1}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


class Skip(Exception):
    """Raised by a check that could not look at what it audits.

    A skipped check is reported as "not checked" and never counts as passed."""


@dataclass
class Finding:
    id: str
    category: str
    severity: str
    title: str
    detail: str
    fix: str


# ------------------------------------------------------------------ probe

class Probe:
    """Everything a check needs to know about the system under audit.

    root lets you audit a mounted filesystem (or a test fixture) instead of
    the live system. Commands are only consulted when auditing the live root.
    """

    def __init__(self, root="/"):
        self.root = os.path.abspath(root)

    def path(self, p):
        """Map an in-image path to a real path, resolving symlinks as a chroot would.

        On a mounted root, an absolute symlink such as /etc/shadow -> /host/shadow
        points inside the image, never at the machine running the audit, and ".."
        cannot climb above the root."""
        if self.is_live():
            return os.path.join(self.root, p.lstrip("/"))
        resolved = []
        queue = [c for c in p.split("/") if c]
        links = 0
        while queue:
            comp = queue.pop(0)
            if comp == ".":
                continue
            if comp == "..":
                if resolved:
                    resolved.pop()
                continue
            candidate = os.path.join(self.root, *resolved, comp)
            if os.path.islink(candidate):
                links += 1
                if links > 40:
                    return os.path.join(self.root, ".sysguard-symlink-loop")
                target = os.readlink(candidate)
                if target.startswith("/"):
                    resolved = []
                queue = [c for c in target.split("/") if c] + queue
                continue
            resolved.append(comp)
        return os.path.join(self.root, *resolved)

    def read(self, p):
        try:
            with open(self.path(p), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except (OSError, UnicodeError):
            return None

    def exists(self, p):
        return os.path.exists(self.path(p))

    def mode(self, p):
        try:
            return stat.S_IMODE(os.stat(self.path(p)).st_mode)
        except OSError:
            return None

    def owner(self, p):
        try:
            st = os.stat(self.path(p))
            return st.st_uid, st.st_gid
        except OSError:
            return None, None

    def is_live(self):
        return self.root == "/"

    def which(self, cmd):
        return shutil.which(cmd) if self.is_live() else None

    def command(self, argv):
        if not self.is_live():
            return None
        try:
            out = subprocess.run(argv, capture_output=True, text=True, timeout=5)
            if out.returncode != 0:
                return None  # could not query (often: not root); never read as "off"
            return out.stdout
        except (OSError, subprocess.SubprocessError):
            return None

    def sysctl(self, key):
        rel = key.replace(".", "/")
        text = self.read(os.path.join("/proc/sys", rel))
        if text is not None:
            return text.strip()
        if self.is_live():
            out = self.command(["sysctl", "-n", key])
            if out:
                return out.strip()
        return None

    def listdir(self, p):
        try:
            return os.listdir(self.path(p))
        except OSError:
            return []

    def walk_files(self, p, limit):
        base = self.path(p)
        seen = 0
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    continue
                yield full
                seen += 1
                if seen >= limit:
                    return


# ------------------------------------------------------------------ parsers

def parse_sshd_config(text):
    """Return {keyword: value} with sshd's first-effective-value semantics."""
    conf = {}
    if not text:
        return conf
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # sshd accepts `Keyword value`, `Keyword=value` and `Keyword = value`;
        # arguments may be double-quoted.
        m = re.match(r"^([A-Za-z0-9]+)\s*(?:=\s*|\s+)(.+)$", line)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).strip().replace('"', "")
        if key == "match":
            break  # Match blocks are conditional; global config ends here
        conf.setdefault(key, value)
    return conf


def parse_passwd(text):
    users = []
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            users.append({
                "name": parts[0], "uid": int(parts[2]) if parts[2].isdigit() else -1,
                "gid": parts[3], "home": parts[5], "shell": parts[6],
            })
    return users


def parse_shadow(text):
    entries = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            entries[parts[0]] = parts[1]
    return entries


def parse_login_defs(text):
    defs = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            defs[parts[0]] = parts[1].strip()
    return defs


# ------------------------------------------------------------------ checks
# Each check returns a list of Finding, or raises Skip when it cannot look.

def read_sshd(probe, path="/etc/ssh/sshd_config", depth=0):
    """sshd_config text with Include lines expanded in place (globs resolved inside the root)."""
    text = probe.read(path)
    if text is None:
        return None
    if depth >= 4:
        return text
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*Include\s+(.+)$", line, re.I)
        if not m:
            out.append(line)
            continue
        for pattern in m.group(1).split():
            full = pattern if pattern.startswith("/") else os.path.join("/etc/ssh", pattern)
            folder, glob = os.path.split(full)
            for name in sorted(probe.listdir(folder)):
                if fnmatch.fnmatch(name, glob):
                    inc = read_sshd(probe, os.path.join(folder, name), depth + 1)
                    if inc:
                        out.append(inc)
    return "\n".join(out)


def sshd_conf(probe):
    text = read_sshd(probe)
    if text is None:
        raise Skip("no readable /etc/ssh/sshd_config")
    return parse_sshd_config(text)


def check_ssh_root_login(probe):
    conf = sshd_conf(probe)
    value = conf.get("permitrootlogin", "prohibit-password").lower()  # OpenSSH 7.0+ default
    if value == "yes":
        return [Finding("ssh-root-login", "ssh", "high",
                        "SSH permits direct root login",
                        "PermitRootLogin is 'yes' in sshd_config",
                        "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd")]
    if value == "prohibit-password":
        return [Finding("ssh-root-keyonly", "ssh", "low",
                        "Root login allowed with keys only",
                        "PermitRootLogin is 'prohibit-password'",
                        "Prefer 'PermitRootLogin no' and use sudo from a named account")]
    return []


def check_ssh_password_auth(probe):
    conf = sshd_conf(probe)
    value = conf.get("passwordauthentication", "yes").lower()
    if value == "yes":
        return [Finding("ssh-password-auth", "ssh", "medium",
                        "SSH password authentication is enabled",
                        "PasswordAuthentication is 'yes'; keys resist brute force better",
                        "Set 'PasswordAuthentication no' once key login works for every admin")]
    return []


def check_ssh_max_auth_tries(probe):
    conf = sshd_conf(probe)
    raw = conf.get("maxauthtries")
    try:
        tries = int(raw) if raw is not None else 6
    except ValueError:
        tries = 6
    if tries > 4:
        return [Finding("ssh-max-auth-tries", "ssh", "low",
                        "SSH allows many auth attempts per connection",
                        "MaxAuthTries is %d (default 6)" % tries,
                        "Set 'MaxAuthTries 3' in sshd_config")]
    return []


def check_ssh_empty_passwords(probe):
    conf = sshd_conf(probe)
    if conf.get("permitemptypasswords", "no").lower() == "yes":
        return [Finding("ssh-empty-passwords", "ssh", "high",
                        "SSH permits empty passwords",
                        "PermitEmptyPasswords is 'yes'",
                        "Set 'PermitEmptyPasswords no' immediately")]
    return []


def check_ssh_x11(probe):
    conf = sshd_conf(probe)
    if conf.get("x11forwarding", "no").lower() == "yes":
        return [Finding("ssh-x11", "ssh", "low",
                        "X11 forwarding enabled on SSH server",
                        "X11Forwarding is 'yes'; servers rarely need it",
                        "Set 'X11Forwarding no' unless you run remote X apps")]
    return []


def need(probe, path, why=None):
    text = probe.read(path)
    if text is None:
        raise Skip(why or "no readable %s" % path)
    return text


def check_uid0_accounts(probe):
    users = parse_passwd(need(probe, "/etc/passwd"))
    extra = [u["name"] for u in users if u["uid"] == 0 and u["name"] != "root"]
    if extra:
        return [Finding("uid0-accounts", "accounts", "high",
                        "Non-root accounts with UID 0: %s" % ", ".join(extra),
                        "UID 0 means full root privileges regardless of the name",
                        "Inspect /etc/passwd and remove or reassign these accounts")]
    return []


def check_empty_password_hashes(probe):
    shadow = parse_shadow(need(probe, "/etc/shadow", "/etc/shadow not readable (run as root)"))
    empty = [name for name, hashv in shadow.items() if hashv == ""]
    if empty:
        return [Finding("empty-passwords", "accounts", "high",
                        "Accounts with empty passwords: %s" % ", ".join(empty),
                        "An empty shadow hash lets anyone log in with no password",
                        "Run 'passwd -l' on these accounts or set real passwords")]
    return []


def group_name(probe, gid):
    for line in (probe.read("/etc/group") or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == str(gid):
            return parts[0]
    return None


def check_passwd_perms(probe):
    findings = []
    pmode = probe.mode("/etc/passwd")
    smode = probe.mode("/etc/shadow")
    if pmode is None and smode is None:
        raise Skip("/etc/passwd and /etc/shadow not found")
    if pmode is not None:
        if pmode & 0o002:
            findings.append(Finding("passwd-world-writable", "permissions", "high",
                                    "/etc/passwd is world-writable",
                                    "mode is %o; anyone can add a root account" % pmode,
                                    "chmod 644 /etc/passwd"))
        elif pmode & 0o020:
            findings.append(Finding("passwd-group-writable", "permissions", "medium",
                                    "/etc/passwd is group-writable",
                                    "mode is %o" % pmode,
                                    "chmod 644 /etc/passwd"))
    if smode is not None:
        uid, gid = probe.owner("/etc/shadow")
        gname = group_name(probe, gid) if gid is not None else None
        problems = []
        if smode & 0o007:
            problems.append("readable or writable by everyone (mode %o)" % smode)
        if smode & 0o020:
            problems.append("group-writable (mode %o)" % smode)
        if smode & 0o040 and gname not in ("root", "shadow"):
            problems.append("readable by group %s (mode %o); only root or shadow should read it" %
                            (gname if gname else "gid %s" % gid, smode))
        if uid not in (None, 0):
            problems.append("owned by uid %s, not root" % uid)
        if problems:
            findings.append(Finding("shadow-readable", "permissions", "high",
                                    "/etc/shadow has unsafe permissions",
                                    "; ".join(problems),
                                    "chown root:shadow /etc/shadow && chmod 640 /etc/shadow "
                                    "(or chown root:root and chmod 600 where there is no shadow group)"))
    return findings


def check_world_writable(probe, scan_dirs=("/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"),
                         limit=4000):
    if not any(probe.exists(d) for d in scan_dirs):
        raise Skip("none of %s exist" % ", ".join(scan_dirs))
    bad = []
    scanned = 0
    for d in scan_dirs:
        if not probe.exists(d):
            continue
        for path in probe.walk_files(d, limit):
            scanned += 1
            try:
                mode = stat.S_IMODE(os.lstat(path).st_mode)
            except OSError:
                continue
            if mode & 0o002:
                bad.append(os.path.relpath(path, probe.root))
                if len(bad) >= 5:
                    break
        if len(bad) >= 5:
            break
    if scanned == 0:
        raise Skip("no files found under %s" % ", ".join(scan_dirs))
    if bad:
        return [Finding("world-writable-system", "permissions", "medium",
                        "World-writable files in system dirs",
                        ", ".join(bad[:5]),
                        "chmod o-w these files; system files should not be writable by all")]
    return []


def check_home_perms(probe, and_dot_ssh=True):
    findings = []
    users = parse_passwd(need(probe, "/etc/passwd"))
    open_homes = []
    bad_ssh = []
    for u in users:
        if u["uid"] < 1000 or u["name"] == "nobody":
            continue
        home = u["home"]
        mode = probe.mode(home)
        if mode is not None and mode & 0o004:
            open_homes.append(home)
        ssh_mode = probe.mode(os.path.join(home, ".ssh"))
        if ssh_mode is not None and ssh_mode & 0o077:
            bad_ssh.append(os.path.join(home, ".ssh"))
        ak = os.path.join(home, ".ssh", "authorized_keys")
        ak_mode = probe.mode(ak)
        if ak_mode is not None and ak_mode & 0o077:
            bad_ssh.append(ak)
    if open_homes:
        findings.append(Finding("home-world-readable", "permissions", "medium",
                                "Home directories readable by everyone",
                                ", ".join(open_homes[:5]),
                                "chmod 750 (or 700) user home directories"))
    if bad_ssh:
        findings.append(Finding("ssh-dir-perms", "permissions", "medium",
                                "Loose permissions on .ssh files",
                                ", ".join(bad_ssh[:5]),
                                "chmod 700 ~/.ssh and 600 ~/.ssh/authorized_keys"))
    return findings


def check_ip_forward(probe):
    value = probe.sysctl("net.ipv4.ip_forward")
    if value is None:
        raise Skip("net.ipv4.ip_forward not readable")
    if value == "1":
        return [Finding("ip-forward", "network", "low",
                        "IPv4 forwarding is enabled",
                        "net.ipv4.ip_forward=1 turns the host into a router",
                        "Set net.ipv4.ip_forward=0 in /etc/sysctl.conf unless routing")]
    return []


def check_syncookies(probe):
    value = probe.sysctl("net.ipv4.tcp_syncookies")
    if value is None:
        raise Skip("net.ipv4.tcp_syncookies not readable")
    if value == "0":
        return [Finding("syncookies", "network", "medium",
                        "TCP SYN cookies disabled",
                        "net.ipv4.tcp_syncookies=0 weakens SYN-flood resistance",
                        "Set net.ipv4.tcp_syncookies=1")]
    return []


def check_icmp_redirects(probe):
    value = probe.sysctl("net.ipv4.conf.all.accept_redirects")
    if value is None:
        raise Skip("net.ipv4.conf.all.accept_redirects not readable")
    if value == "1":
        return [Finding("icmp-redirects", "network", "medium",
                        "ICMP redirects accepted",
                        "net.ipv4.conf.all.accept_redirects=1 enables route injection",
                        "Set net.ipv4.conf.all.accept_redirects=0")]
    return []


def check_firewall(probe):
    if not probe.is_live():
        raise Skip("firewall state cannot be read from a mounted root")
    present, unreadable = None, []
    probes = (
        ("ufw", ["ufw", "status"], lambda o: "Status: active" in o),
        ("firewall-cmd", ["firewall-cmd", "--state"], lambda o: "running" in o),
        ("iptables", ["iptables", "-L", "-n"], lambda o: "DROP" in o or "REJECT" in o),
        ("pfctl", ["pfctl", "-s", "info"], lambda o: "Status: Enabled" in o),
    )
    for name, argv, active in probes:
        if not probe.which(name):
            continue
        present = present or name
        out = probe.command(argv)
        if out is None:
            unreadable.append(name)
            continue
        if active(out):
            return []
    if present is None:
        return [Finding("firewall-missing", "network", "medium",
                        "No firewall tool found",
                        "ufw, firewalld, iptables and pf are all absent",
                        "Install and enable a host firewall")]
    if unreadable and len(unreadable) == sum(1 for n, _, _ in probes if probe.which(n)):
        raise Skip("%s installed but its state needs root to read" % ", ".join(unreadable))
    return [Finding("firewall-inactive", "network", "medium",
                    "Firewall installed but not active",
                    "%s is present but does not report an active ruleset" % present,
                    "Enable and configure the firewall (e.g. 'ufw enable')")]


def check_password_policy(probe):
    defs = parse_login_defs(need(probe, "/etc/login.defs"))
    if not defs:
        raise Skip("/etc/login.defs has no settings")
    raw = defs.get("PASS_MAX_DAYS")
    try:
        days = int(raw) if raw is not None else None
    except ValueError:
        days = None
    if days is None or days > 365 or days == 99999:
        return [Finding("password-max-days", "policy", "low",
                        "Passwords never (or almost never) expire",
                        "PASS_MAX_DAYS is %s in login.defs" % (raw or "unset"),
                        "Set PASS_MAX_DAYS to 90-365 for human accounts")]
    return []


def check_core_dumps(probe):
    value = probe.sysctl("fs.suid_dumpable")
    if value is None:
        raise Skip("fs.suid_dumpable not readable")
    if value != "0":
        return [Finding("suid-dumps", "system", "low",
                        "SUID core dumps enabled",
                        "fs.suid_dumpable=%s can leak secrets via core files" % value,
                        "Set fs.suid_dumpable=0")]
    return []


ALL_CHECKS = [
    check_ssh_root_login, check_ssh_password_auth, check_ssh_max_auth_tries,
    check_ssh_empty_passwords, check_ssh_x11,
    check_uid0_accounts, check_empty_password_hashes,
    check_passwd_perms, check_world_writable, check_home_perms,
    check_ip_forward, check_syncookies, check_icmp_redirects,
    check_firewall, check_password_policy, check_core_dumps,
]


# ------------------------------------------------------------------ audit

def run_audit(probe, checks=ALL_CHECKS):
    """Return (findings, errors, skipped). skipped is [(check_name, reason)]: those checks
    could not look at their target and are neither passed nor failed."""
    findings, errors, skipped = [], [], []
    for check in checks:
        name = check.__name__.replace("check_", "")
        try:
            findings.extend(check(probe))
        except Skip as why:
            skipped.append((name, str(why)))
        except Exception as exc:  # a broken check must never kill the audit
            errors.append("%s: %s" % (name, exc))
    return findings, errors, skipped


def hardening_score(findings):
    score = 100
    for f in findings:
        score -= SEVERITY_COST.get(f.severity, 0)
    return max(0, score)


# ------------------------------------------------------------------ output

class Palette:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, t):
        return "\x1b[%sm%s\x1b[0m" % (code, t) if self.enabled else t

    def red(self, t): return self._w("31", t)
    def yellow(self, t): return self._w("33", t)
    def green(self, t): return self._w("32", t)
    def cyan(self, t): return self._w("36", t)
    def dim(self, t): return self._w("90", t)
    def bold(self, t): return self._w("1", t)


def score_bar(score, width=30, pal=None):
    filled = int(round(width * score / 100.0))
    bar = "#" * filled + "-" * (width - filled)
    if pal:
        color = pal.green if score >= 80 else (pal.yellow if score >= 60 else pal.red)
        return color("[" + bar + "]")
    return "[" + bar + "]"


def render_report(findings, score, errors, pal, root, skipped=(), total=None):
    lines = []
    lines.append(pal.bold("lumio-sysguard audit") + pal.dim("  ·  root %s" % root))
    lines.append("")
    badge = pal.green("GOOD") if score >= 80 else (pal.yellow("FAIR") if score >= 60 else pal.red("AT RISK"))
    if skipped or errors:
        badge += "  " + pal.yellow("INCOMPLETE")
    lines.append("Hardening index: %s %s/100  %s" % (score_bar(score, pal=pal), score, badge))
    if total:
        evaluated = total - len(skipped) - len(errors)
        note = "%d of %d checks evaluated" % (evaluated, total)
        if skipped or errors:
            note += "; the score covers only those"
        lines.append(pal.dim(note))
    lines.append("")
    if not findings:
        if skipped or errors:
            lines.append(pal.green("No findings in the evaluated checks.") +
                         pal.dim(" Coverage is incomplete; see NOT CHECKED below."))
        else:
            lines.append(pal.green("No findings. This system matches every sysguard check."))
    else:
        bands = (("high", pal.red("HIGH SEVERITY")),
                 ("medium", pal.yellow("MEDIUM SEVERITY")),
                 ("low", pal.dim("LOW SEVERITY")))
        tag = {"high": pal.red("[HIGH]  "), "medium": pal.yellow("[MED]   "),
               "low": pal.dim("[LOW]   ")}
        for band, header in bands:
            mine = [f for f in findings if f.severity == band]
            if not mine:
                continue
            lines.append(header)
            for f in sorted(mine, key=lambda f: (f.category, f.id)):
                lines.append("  %s %s  %s" % (tag[f.severity], f.title,
                                              pal.dim("(%s)" % f.category)))
                lines.append("           %s" % pal.dim(f.detail))
                lines.append("           fix: %s" % f.fix)
    if skipped:
        lines.append("")
        lines.append(pal.yellow("NOT CHECKED") + pal.dim(" (not counted as passed)"))
        for name, why in skipped:
            lines.append("  %s  %s" % (name.ljust(22), pal.dim(why)))
    if errors:
        lines.append("")
        lines.append(pal.dim("checks that crashed: %s" % "; ".join(errors)))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    lines.append("")
    lines.append("%d findings: %s high, %s medium, %s low" %
                 (len(findings), pal.red(str(counts["high"])),
                  pal.yellow(str(counts["medium"])), pal.dim(str(counts["low"]))))
    return "\n".join(lines)


# ------------------------------------------------------------------ cli

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="sysguard",
        description="Read-only security hardening auditor for Linux and macOS.")
    p.add_argument("--version", action="version", version="sysguard " + VERSION)
    p.add_argument("--root", default="/",
                   help="filesystem root to audit (default: /; use a mounted root "
                        "for containers/images). Symlinks resolve inside this root.")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="only show findings at or above this severity")
    p.add_argument("--pass-score", type=int, default=80,
                   help="exit 1 when the hardening index is below this (default: 80)")
    p.add_argument("--strict", action="store_true",
                   help="exit 2 if any check could not be evaluated (recommended for CI)")
    p.add_argument("--no-fail", action="store_true", help="always exit 0 (except bad usage)")
    p.add_argument("--no-color", dest="color", action="store_false")
    args = p.parse_args(argv)

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print("sysguard: --root %s is not a directory" % args.root, file=sys.stderr)
        return 2
    if not os.path.isdir(os.path.join(root, "etc")):
        print("sysguard: %s has no etc/ directory, so it does not look like a root filesystem" % args.root,
              file=sys.stderr)
        return 2

    probe = Probe(root)
    findings, errors, skipped = run_audit(probe)
    total = len(ALL_CHECKS)
    evaluated = total - len(skipped) - len(errors)
    if evaluated == 0:
        print("sysguard: none of the %d checks could be evaluated against %s; refusing to report a score" %
              (total, args.root), file=sys.stderr)
        return 2
    cutoff = SEVERITY_RANK[args.min_severity]
    shown = [f for f in findings if SEVERITY_RANK[f.severity] <= cutoff]
    score = hardening_score(findings)

    if args.json:
        print(json.dumps({
            "version": VERSION,
            "root": probe.root,
            "score": score,
            "checks": {"total": total, "evaluated": evaluated,
                       "complete": not (skipped or errors),
                       "not_checked": [{"check": n, "reason": r} for n, r in skipped]},
            "findings": [asdict(f) for f in shown],
            "errors": errors,
        }, indent=2))
    else:
        tty = sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else False
        pal = Palette(args.color and (tty or os.environ.get("SYSGUARD_FORCE_COLOR") == "1"))
        print(render_report(shown, score, errors, pal, args.root, skipped, total))

    if args.no_fail:
        return 0
    if args.strict and (skipped or errors):
        return 2
    return 0 if score >= args.pass_score else 1


if __name__ == "__main__":
    sys.exit(main())
