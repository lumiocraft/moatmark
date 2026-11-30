import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sysguard


def make_root(files):
    """files: {relpath: (content, mode or None)} -> temp dir acting as fs root."""
    root = tempfile.mkdtemp()
    for rel, spec in files.items():
        content, mode = spec if isinstance(spec, tuple) else (spec, None)
        path = os.path.join(root, rel.lstrip("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(path, mode)
    return root


GOOD_SSHD = """PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 3
PermitEmptyPasswords no
X11Forwarding no
"""

BAD_SSHD = """# bad config
PermitRootLogin yes
PasswordAuthentication yes
MaxAuthTries 10
PermitEmptyPasswords yes
X11Forwarding yes
"""


class TestParsers(unittest.TestCase):
    def test_sshd_first_value_wins(self):
        conf = sysguard.parse_sshd_config("PermitRootLogin no\nPermitRootLogin yes\n")
        self.assertEqual(conf["permitrootlogin"], "no")

    def test_sshd_match_block_ends_global(self):
        conf = sysguard.parse_sshd_config("PasswordAuthentication no\nMatch user bob\n  PasswordAuthentication yes\n")
        self.assertEqual(conf["passwordauthentication"], "no")

    def test_sshd_comments_and_blank(self):
        conf = sysguard.parse_sshd_config("# hi\n\n  \nPort 22\n")
        self.assertEqual(conf, {"port": "22"})
        self.assertEqual(sysguard.parse_sshd_config(None), {})

    def test_passwd_and_shadow(self):
        users = sysguard.parse_passwd("root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/zsh\nbad-line\n")
        self.assertEqual(len(users), 2)
        self.assertEqual(users[1]["uid"], 1000)
        shadow = sysguard.parse_shadow("root:$6$xyz:1:2\nbob::\n")
        self.assertEqual(shadow["bob"], "")

    def test_login_defs(self):
        defs = sysguard.parse_login_defs("# c\nPASS_MAX_DAYS   90\nPASS_MIN_DAYS 1\n")
        self.assertEqual(defs["PASS_MAX_DAYS"], "90")


class TestSshChecks(unittest.TestCase):
    def test_bad_sshd_flags_five(self):
        root = make_root({"/etc/ssh/sshd_config": BAD_SSHD})
        probe = sysguard.Probe(root)
        ids = set()
        for check in (sysguard.check_ssh_root_login, sysguard.check_ssh_password_auth,
                      sysguard.check_ssh_max_auth_tries, sysguard.check_ssh_empty_passwords,
                      sysguard.check_ssh_x11):
            ids.update(f.id for f in check(probe))
        self.assertEqual(ids, {"ssh-root-login", "ssh-password-auth",
                               "ssh-max-auth-tries", "ssh-empty-passwords", "ssh-x11"})

    def test_good_sshd_is_clean(self):
        probe = sysguard.Probe(make_root({"/etc/ssh/sshd_config": GOOD_SSHD}))
        for check in (sysguard.check_ssh_root_login, sysguard.check_ssh_password_auth,
                      sysguard.check_ssh_max_auth_tries, sysguard.check_ssh_empty_passwords,
                      sysguard.check_ssh_x11):
            self.assertEqual(check(probe), [])

    def test_missing_sshd_skips_quietly(self):
        probe = sysguard.Probe(make_root({}))
        self.assertEqual(sysguard.check_ssh_root_login(probe), [])

    def test_prohibit_password_is_low(self):
        probe = sysguard.Probe(make_root({"/etc/ssh/sshd_config": "PermitRootLogin prohibit-password\n"}))
        findings = sysguard.check_ssh_root_login(probe)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")


class TestAccountChecks(unittest.TestCase):
    def test_uid0_and_empty_passwords(self):
        root = make_root({
            "/etc/passwd": "root:x:0:0:r:/root:/bin/bash\nevil:x:0:0::/home/evil:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
            "/etc/shadow": "root:$6$xx:1:2\nbob::\n",
        })
        probe = sysguard.Probe(root)
        f1 = sysguard.check_uid0_accounts(probe)
        self.assertEqual(len(f1), 1)
        self.assertIn("evil", f1[0].title)
        f2 = sysguard.check_empty_password_hashes(probe)
        self.assertEqual(len(f2), 1)
        self.assertIn("bob", f2[0].title)

    def test_clean_accounts(self):
        root = make_root({
            "/etc/passwd": "root:x:0:0:r:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
            "/etc/shadow": "root:$6$xx:1:2\nbob:$6$yy:1:2\n",
        })
        probe = sysguard.Probe(root)
        self.assertEqual(sysguard.check_uid0_accounts(probe), [])
        self.assertEqual(sysguard.check_empty_password_hashes(probe), [])


class TestPermissionChecks(unittest.TestCase):
    def test_etc_perms(self):
        root = make_root({
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o666),
            "/etc/shadow": ("root:x:1:2\n", 0o644),
        })
        probe = sysguard.Probe(root)
        findings = sysguard.check_passwd_perms(probe)
        ids = {f.id for f in findings}
        self.assertEqual(ids, {"passwd-world-writable", "shadow-readable"})

    def test_good_etc_perms(self):
        root = make_root({
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o644),
            "/etc/shadow": ("root:x:1:2\n", 0o600),
        })
        probe = sysguard.Probe(root)
        self.assertEqual(sysguard.check_passwd_perms(probe), [])

    def test_world_writable_scan(self):
        root = make_root({
            "/etc/clean.conf": ("a=1\n", 0o644),
            "/etc/dirty.conf": ("a=1\n", 0o666),
        })
        probe = sysguard.Probe(root)
        findings = sysguard.check_world_writable(probe, scan_dirs=("/etc",))
        self.assertEqual(len(findings), 1)
        self.assertIn("etc/dirty.conf", findings[0].detail)

    def test_home_and_dotssh_perms(self):
        root = make_root({
            "/etc/passwd": "root:x:0:0:r:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
            "/home/bob/.keep": ("", None),
            "/home/bob/.ssh/authorized_keys": ("ssh-ed25519 AAAA\n", 0o644),
        })
        os.chmod(os.path.join(root, "home/bob"), 0o755)
        os.chmod(os.path.join(root, "home/bob/.ssh"), 0o755)
        probe = sysguard.Probe(root)
        findings = sysguard.check_home_perms(probe)
        ids = {f.id for f in findings}
        self.assertEqual(ids, {"home-world-readable", "ssh-dir-perms"})


class TestNetworkChecks(unittest.TestCase):
    def sysctl_root(self, values):
        files = {}
        for key, val in values.items():
            files["/proc/sys/" + key.replace(".", "/")] = str(val) + "\n"
        return make_root(files)

    def test_bad_sysctls(self):
        probe = sysguard.Probe(self.sysctl_root({
            "net.ipv4.ip_forward": 1,
            "net.ipv4.tcp_syncookies": 0,
            "net.ipv4.conf.all.accept_redirects": 1,
            "fs.suid_dumpable": 2,
        }))
        self.assertEqual(len(sysguard.check_ip_forward(probe)), 1)
        self.assertEqual(len(sysguard.check_syncookies(probe)), 1)
        self.assertEqual(len(sysguard.check_icmp_redirects(probe)), 1)
        self.assertEqual(len(sysguard.check_core_dumps(probe)), 1)

    def test_good_sysctls(self):
        probe = sysguard.Probe(self.sysctl_root({
            "net.ipv4.ip_forward": 0,
            "net.ipv4.tcp_syncookies": 1,
            "net.ipv4.conf.all.accept_redirects": 0,
            "fs.suid_dumpable": 0,
        }))
        self.assertEqual(sysguard.check_ip_forward(probe), [])
        self.assertEqual(sysguard.check_syncookies(probe), [])
        self.assertEqual(sysguard.check_icmp_redirects(probe), [])
        self.assertEqual(sysguard.check_core_dumps(probe), [])

    def test_firewall_skipped_off_root(self):
        probe = sysguard.Probe(make_root({}))
        self.assertEqual(sysguard.check_firewall(probe), [])


class TestPolicyAndScoring(unittest.TestCase):
    def test_password_policy(self):
        probe = sysguard.Probe(make_root({"/etc/login.defs": "PASS_MAX_DAYS 99999\n"}))
        self.assertEqual(len(sysguard.check_password_policy(probe)), 1)
        probe = sysguard.Probe(make_root({"/etc/login.defs": "PASS_MAX_DAYS 90\n"}))
        self.assertEqual(sysguard.check_password_policy(probe), [])

    def test_score(self):
        f = [sysguard.Finding("a", "x", "high", "t", "d", "f"),
             sysguard.Finding("b", "x", "medium", "t", "d", "f"),
             sysguard.Finding("c", "x", "low", "t", "d", "f")]
        self.assertEqual(sysguard.hardening_score(f), 100 - 10 - 4 - 1)
        self.assertEqual(sysguard.hardening_score([f[0]] * 20), 0)
        self.assertEqual(sysguard.hardening_score([]), 100)

    def test_score_bar(self):
        self.assertIn("###", sysguard.score_bar(50))
        self.assertIn("\x1b[31m", sysguard.score_bar(10, pal=sysguard.Palette(True)))


class TestCli(unittest.TestCase):
    def build_insecure_root(self):
        root = make_root({
            "/etc/ssh/sshd_config": BAD_SSHD,
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\nevil:x:0:0::/e:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n", 0o666),
            "/etc/shadow": ("root::\n", 0o644),
            "/etc/login.defs": "PASS_MAX_DAYS 99999\n",
        })
        return root

    def test_json_output_and_exit_code(self):
        root = self.build_insecure_root()
        rc = sysguard.main(["--root", root, "--json"])
        self.assertEqual(rc, 1)  # insecure fixture must fail the default bar
        rc = sysguard.main(["--root", root, "--json", "--no-fail"])
        self.assertEqual(rc, 0)
        rc = sysguard.main(["--root", root, "--json", "--pass-score", "0"])
        self.assertEqual(rc, 0)

    def test_min_severity_filter(self):
        root = self.build_insecure_root()
        findings, errors = sysguard.run_audit(sysguard.Probe(root))
        self.assertTrue(any(f.severity == "high" for f in findings))
        rc = sysguard.main(["--root", root, "--min-severity", "high", "--no-color",
                            "--no-fail"])
        self.assertEqual(rc, 0)

    def test_clean_root_scores_high(self):
        root = make_root({
            "/etc/ssh/sshd_config": GOOD_SSHD,
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o644),
            "/etc/shadow": ("root:$6$x:1:2\n", 0o600),
            "/etc/login.defs": "PASS_MAX_DAYS 90\n",
        })
        rc = sysguard.main(["--root", root, "--no-color"])
        self.assertEqual(rc, 0)

    def test_report_rendering(self):
        findings = [sysguard.Finding("a", "ssh", "high", "T", "D", "F")]
        pal = sysguard.Palette(True)
        text = sysguard.render_report(findings, 90, [], pal, "/demo")
        self.assertIn("\x1b[31m", text)
        self.assertIn("(ssh)", text)
        self.assertIn("HIGH SEVERITY", text)
        self.assertIn("90/100", text)


if __name__ == "__main__":
    unittest.main()
