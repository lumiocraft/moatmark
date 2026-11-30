#!/usr/bin/env python3
"""lumio-sysguard: a read-only security hardening auditor for Linux and macOS.

Audits SSH configuration, account hygiene, file permissions, sysctl network
hardening, firewall presence and password policy, then scores the system
0-100 and prints prioritized findings with remediations. Never changes
anything: audit only. Standard library only, Python 3.9+.
"""
import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, field, asdict

VERSION = "1.0.0"

SEVERITIES = ("low", "medium", "high")
SEVERITY_COST = {"high": 10, "medium": 4, "low": 1}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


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
        return os.path.join(self.root, p.lstrip("/"))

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
                yield os.path.join(dirpath, name)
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
        m = re.match(r"^([A-Za-z0-9]+)\s+(.+)$", line)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).strip()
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
# Each check returns a list of Finding.

def check_ssh_root_login(probe):
    conf = parse_sshd_config(probe.read("/etc/ssh/sshd_config"))
    if not conf:
        return []
    value = conf.get("permitrootlogin", "yes").lower()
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
    conf = parse_sshd_config(probe.read("/etc/ssh/sshd_config"))
    if not conf:
        return []
    value = conf.get("passwordauthentication", "yes").lower()
    if value == "yes":
        return [Finding("ssh-password-auth", "ssh", "medium",
                        "SSH password authentication is enabled",
                        "PasswordAuthentication is 'yes'; keys resist brute force better",
                        "Set 'PasswordAuthentication no' once key login works for every admin")]
    return []


def check_ssh_max_auth_tries(probe):
    conf = parse_sshd_config(probe.read("/etc/ssh/sshd_config"))
    if not conf:
        return []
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
    conf = parse_sshd_config(probe.read("/etc/ssh/sshd_config"))
    if not conf:
        return []
    if conf.get("permitemptypasswords", "no").lower() == "yes":
        return [Finding("ssh-empty-passwords", "ssh", "high",
                        "SSH permits empty passwords",
                        "PermitEmptyPasswords is 'yes'",
                        "Set 'PermitEmptyPasswords no' immediately")]
    return []


def check_ssh_x11(probe):
    conf = parse_sshd_config(probe.read("/etc/ssh/sshd_config"))
    if not conf:
        return []
    if conf.get("x11forwarding", "no").lower() == "yes":
        return [Finding("ssh-x11", "ssh", "low",
                        "X11 forwarding enabled on SSH server",
                        "X11Forwarding is 'yes'; servers rarely need it",
                        "Set 'X11Forwarding no' unless you run remote X apps")]
    return []


def check_uid0_accounts(probe):
    users = parse_passwd(probe.read("/etc/passwd"))
    extra = [u["name"] for u in users if u["uid"] == 0 and u["name"] != "root"]
    if extra:
        return [Finding("uid0-accounts", "accounts", "high",
                        "Non-root accounts with UID 0: %s" % ", ".join(extra),
                        "UID 0 means full root privileges regardless of the name",
                        "Inspect /etc/passwd and remove or reassign these accounts")]
    return []


def check_empty_password_hashes(probe):
    shadow = parse_shadow(probe.read("/etc/shadow"))
    empty = [name for name, hashv in shadow.items() if hashv == ""]
    if empty:
        return [Finding("empty-passwords", "accounts", "high",
                        "Accounts with empty passwords: %s" % ", ".join(empty),
                        "An empty shadow hash lets anyone log in with no password",
                        "Run 'passwd -l' on these accounts or set real passwords")]
    return []


def check_legacy_shells(probe):
    users = parse_passwd(probe.read("/etc/passwd"))
    bad = [u["name"] for u in users
           if u["uid"] >= 1000 and u["shell"] in ("", "/bin/false") and u["name"] != "nobody"]
    return []  # informational checks like this are skipped; placeholder for parity


def check_passwd_perms(probe):
    findings = []
    mode = probe.mode("/etc/passwd")
    if mode is not None:
        if mode & 0o002:
            findings.append(Finding("passwd-world-writable", "permissions", "high",
                                    "/etc/passwd is world-writable",
                                    "mode is %o; anyone can add a root account" % mode,
                                    "chmod 644 /etc/passwd"))
        elif mode & 0o020:
            findings.append(Finding("passwd-group-writable", "permissions", "medium",
                                    "/etc/passwd is group-writable",
                                    "mode is %o" % mode,
                                    "chmod 644 /etc/passwd"))
    mode = probe.mode("/etc/shadow")
    if mode is not None and (mode & 0o077):
        findings.append(Finding("shadow-readable", "permissions", "high",
                                "/etc/shadow is readable beyond root",
                                "mode is %o; password hashes should stay root-only" % mode,
                                "chmod 600 /etc/shadow (or 640 root:shadow)"))
    return findings


def check_world_writable(probe, scan_dirs=("/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"),
                         limit=4000):
    bad = []
    for d in scan_dirs:
        if not probe.exists(d):
            continue
        for path in probe.walk_files(d, limit):
            try:
                mode = stat.S_IMODE(os.stat(path).st_mode)
            except OSError:
                continue
            if mode & 0o002:
                bad.append(os.path.relpath(path, probe.root))
                if len(bad) >= 5:
                    break
        if len(bad) >= 5:
            break
    if bad:
        return [Finding("world-writable-system", "permissions", "medium",
                        "World-writable files in system dirs",
                        ", ".join(bad[:5]),
                        "chmod o-w these files; system files should not be writable by all")]
    return []


def check_home_perms(probe, and_dot_ssh=True):
    findings = []
    users = parse_passwd(probe.read("/etc/passwd"))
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
    if value == "1":
        return [Finding("ip-forward", "network", "low",
                        "IPv4 forwarding is enabled",
                        "net.ipv4.ip_forward=1 turns the host into a router",
                        "Set net.ipv4.ip_forward=0 in /etc/sysctl.conf unless routing")]
    return []


def check_syncookies(probe):
    value = probe.sysctl("net.ipv4.tcp_syncookies")
    if value == "0":
        return [Finding("syncookies", "network", "medium",
                        "TCP SYN cookies disabled",
                        "net.ipv4.tcp_syncookies=0 weakens SYN-flood resistance",
                        "Set net.ipv4.tcp_syncookies=1")]
    return []


def check_icmp_redirects(probe):
    value = probe.sysctl("net.ipv4.conf.all.accept_redirects")
    if value == "1":
        return [Finding("icmp-redirects", "network", "medium",
                        "ICMP redirects accepted",
                        "net.ipv4.conf.all.accept_redirects=1 enables route injection",
                        "Set net.ipv4.conf.all.accept_redirects=0")]
    return []


def check_firewall(probe):
    if not probe.is_live():
        return []
    for cmd in ("ufw", "firewall-cmd", "iptables", "pfctl"):
        if probe.which(cmd):
            if cmd == "ufw":
                out = probe.command(["ufw", "status"])
                if out and "Status: active" in out:
                    return []
            elif cmd == "firewall-cmd":
                out = probe.command(["firewall-cmd", "--state"])
                if out and "running" in out:
                    return []
            elif cmd == "iptables":
                out = probe.command(["iptables", "-L", "-n"])
                if out and ("DROP" in out or "REJECT" in out):
                    return []
            else:
                out = probe.command(["pfctl", "-s", "info"])
                if out and "Status: Enabled" in out:
                    return []
            return [Finding("firewall-inactive", "network", "medium",
                            "Firewall installed but not active",
                            "%s is present but does not report an active ruleset" % cmd,
                            "Enable and configure the firewall (e.g. 'ufw enable')")]
    return [Finding("firewall-missing", "network", "medium",
                    "No firewall tool found",
                    "ufw, firewalld, iptables and pf are all absent",
                    "Install and enable a host firewall")]


def check_password_policy(probe):
    defs = parse_login_defs(probe.read("/etc/login.defs"))
    if not defs:
        return []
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
    if value is not None and value != "0":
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
    findings = []
    errors = []
    for check in checks:
        try:
            findings.extend(check(probe))
        except Exception as exc:  # a broken check must never kill the audit
            errors.append("%s: %s" % (check.__name__, exc))
    return findings, errors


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


def render_report(findings, score, errors, pal, root):
    lines = []
    lines.append(pal.bold("lumio-sysguard audit") + pal.dim("  ·  root %s" % root))
    lines.append("")
    badge = pal.green("GOOD") if score >= 80 else (pal.yellow("FAIR") if score >= 60 else pal.red("AT RISK"))
    lines.append("Hardening index: %s %s/100  %s" % (score_bar(score, pal=pal), score, badge))
    lines.append("")
    if not findings:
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
    if errors:
        lines.append("")
        lines.append(pal.dim("skipped checks (errors): %s" % "; ".join(errors)))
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
                        "for containers/images)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="only show findings at or above this severity")
    p.add_argument("--pass-score", type=int, default=80,
                   help="exit 1 when the hardening index is below this (default: 80)")
    p.add_argument("--no-fail", action="store_true", help="always exit 0")
    p.add_argument("--no-color", dest="color", action="store_false")
    args = p.parse_args(argv)

    probe = Probe(args.root)
    findings, errors = run_audit(probe)
    cutoff = SEVERITY_RANK[args.min_severity]
    shown = [f for f in findings if SEVERITY_RANK[f.severity] <= cutoff]
    score = hardening_score(findings)

    if args.json:
        print(json.dumps({
            "version": VERSION,
            "root": probe.root,
            "score": score,
            "findings": [asdict(f) for f in shown],
            "errors": errors,
        }, indent=2))
    else:
        tty = sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else False
        pal = Palette(args.color and (tty or os.environ.get("SYSGUARD_FORCE_COLOR") == "1"))
        print(render_report(shown, hardening_score(shown), errors, pal, args.root))

    if args.no_fail:
        return 0
    return 0 if score >= args.pass_score else 1


if __name__ == "__main__":
    sys.exit(main())
