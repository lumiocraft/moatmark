import json
import os
import re
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import moatmark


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


def root_owned(probe, gid=0):
    """Fixture files are owned by whoever runs the tests; pretend they are root-owned."""
    probe.owner = lambda p: (0, gid)
    return probe


class TestParsers(unittest.TestCase):
    def test_sshd_first_value_wins(self):
        conf = moatmark.parse_sshd_config("PermitRootLogin no\nPermitRootLogin yes\n")
        self.assertEqual(conf["permitrootlogin"], "no")

    def test_sshd_match_block_ends_global(self):
        conf = moatmark.parse_sshd_config("PasswordAuthentication no\nMatch user bob\n  PasswordAuthentication yes\n")
        self.assertEqual(conf["passwordauthentication"], "no")

    def test_sshd_comments_and_blank(self):
        conf = moatmark.parse_sshd_config("# hi\n\n  \nPort 22\n")
        self.assertEqual(conf, {"port": "22"})
        self.assertEqual(moatmark.parse_sshd_config(None), {})

    def test_passwd_and_shadow(self):
        users = moatmark.parse_passwd("root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/zsh\nbad-line\n")
        self.assertEqual(len(users), 2)
        self.assertEqual(users[1]["uid"], 1000)
        shadow = moatmark.parse_shadow("root:$6$xyz:1:2\nbob::\n")
        self.assertEqual(shadow["bob"], "")

    def test_login_defs(self):
        defs = moatmark.parse_login_defs("# c\nPASS_MAX_DAYS   90\nPASS_MIN_DAYS 1\n")
        self.assertEqual(defs["PASS_MAX_DAYS"], "90")


class TestSshChecks(unittest.TestCase):
    def test_bad_sshd_flags_five(self):
        root = make_root({"/etc/ssh/sshd_config": BAD_SSHD})
        probe = moatmark.Probe(root)
        ids = set()
        for check in (moatmark.check_ssh_root_login, moatmark.check_ssh_password_auth,
                      moatmark.check_ssh_max_auth_tries, moatmark.check_ssh_empty_passwords,
                      moatmark.check_ssh_x11):
            ids.update(f.id for f in check(probe))
        self.assertEqual(ids, {"ssh-root-login", "ssh-password-auth",
                               "ssh-max-auth-tries", "ssh-empty-passwords", "ssh-x11"})

    def test_good_sshd_is_clean(self):
        probe = moatmark.Probe(make_root({"/etc/ssh/sshd_config": GOOD_SSHD}))
        for check in (moatmark.check_ssh_root_login, moatmark.check_ssh_password_auth,
                      moatmark.check_ssh_max_auth_tries, moatmark.check_ssh_empty_passwords,
                      moatmark.check_ssh_x11):
            self.assertEqual(check(probe), [])

    def test_missing_sshd_is_skipped_not_passed(self):
        probe = moatmark.Probe(make_root({}))
        with self.assertRaises(moatmark.Skip):
            moatmark.check_ssh_root_login(probe)

    def test_prohibit_password_is_low(self):
        probe = moatmark.Probe(make_root({"/etc/ssh/sshd_config": "PermitRootLogin prohibit-password\n"}))
        findings = moatmark.check_ssh_root_login(probe)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")


class TestAccountChecks(unittest.TestCase):
    def test_uid0_and_empty_passwords(self):
        root = make_root({
            "/etc/passwd": "root:x:0:0:r:/root:/bin/bash\nevil:x:0:0::/home/evil:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
            "/etc/shadow": "root:$6$xx:1:2\nbob::\n",
        })
        probe = moatmark.Probe(root)
        f1 = moatmark.check_uid0_accounts(probe)
        self.assertEqual(len(f1), 1)
        self.assertIn("evil", f1[0].title)
        f2 = moatmark.check_empty_password_hashes(probe)
        self.assertEqual(len(f2), 1)
        self.assertIn("bob", f2[0].title)

    def test_clean_accounts(self):
        root = make_root({
            "/etc/passwd": "root:x:0:0:r:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
            "/etc/shadow": "root:$6$xx:1:2\nbob:$6$yy:1:2\n",
        })
        probe = moatmark.Probe(root)
        self.assertEqual(moatmark.check_uid0_accounts(probe), [])
        self.assertEqual(moatmark.check_empty_password_hashes(probe), [])


class TestPermissionChecks(unittest.TestCase):
    def test_etc_perms(self):
        root = make_root({
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o666),
            "/etc/shadow": ("root:x:1:2\n", 0o644),
        })
        probe = root_owned(moatmark.Probe(root))
        findings = moatmark.check_passwd_perms(probe)
        ids = {f.id for f in findings}
        self.assertEqual(ids, {"passwd-world-writable", "shadow-readable"})

    def test_good_etc_perms(self):
        root = make_root({
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o644),
            "/etc/shadow": ("root:x:1:2\n", 0o600),
        })
        probe = root_owned(moatmark.Probe(root))
        self.assertEqual(moatmark.check_passwd_perms(probe), [])

    def test_world_writable_scan(self):
        root = make_root({
            "/etc/clean.conf": ("a=1\n", 0o644),
            "/etc/dirty.conf": ("a=1\n", 0o666),
        })
        probe = moatmark.Probe(root)
        findings = moatmark.check_world_writable(probe, scan_dirs=("/etc",))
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
        probe = moatmark.Probe(root)
        findings = moatmark.check_home_perms(probe)
        ids = {f.id for f in findings}
        self.assertEqual(ids, {"home-world-readable", "ssh-dir-perms"})


class TestNetworkChecks(unittest.TestCase):
    def sysctl_root(self, values):
        files = {}
        for key, val in values.items():
            files["/proc/sys/" + key.replace(".", "/")] = str(val) + "\n"
        return make_root(files)

    def test_bad_sysctls(self):
        probe = moatmark.Probe(self.sysctl_root({
            "net.ipv4.ip_forward": 1,
            "net.ipv4.tcp_syncookies": 0,
            "net.ipv4.conf.all.accept_redirects": 1,
            "fs.suid_dumpable": 2,
        }))
        self.assertEqual(len(moatmark.check_ip_forward(probe)), 1)
        self.assertEqual(len(moatmark.check_syncookies(probe)), 1)
        self.assertEqual(len(moatmark.check_icmp_redirects(probe)), 1)
        self.assertEqual(len(moatmark.check_core_dumps(probe)), 1)

    def test_good_sysctls(self):
        probe = moatmark.Probe(self.sysctl_root({
            "net.ipv4.ip_forward": 0,
            "net.ipv4.tcp_syncookies": 1,
            "net.ipv4.conf.all.accept_redirects": 0,
            "fs.suid_dumpable": 0,
        }))
        self.assertEqual(moatmark.check_ip_forward(probe), [])
        self.assertEqual(moatmark.check_syncookies(probe), [])
        self.assertEqual(moatmark.check_icmp_redirects(probe), [])
        self.assertEqual(moatmark.check_core_dumps(probe), [])

    def test_firewall_skipped_off_root(self):
        probe = moatmark.Probe(make_root({}))
        with self.assertRaises(moatmark.Skip):
            moatmark.check_firewall(probe)


class TestPolicyAndScoring(unittest.TestCase):
    def test_password_policy(self):
        probe = moatmark.Probe(make_root({"/etc/login.defs": "PASS_MAX_DAYS 99999\n"}))
        self.assertEqual(len(moatmark.check_password_policy(probe)), 1)
        probe = moatmark.Probe(make_root({"/etc/login.defs": "PASS_MAX_DAYS 90\n"}))
        self.assertEqual(moatmark.check_password_policy(probe), [])

    def test_score(self):
        f = [moatmark.Finding("a", "x", "high", "t", "d", "f"),
             moatmark.Finding("b", "x", "medium", "t", "d", "f"),
             moatmark.Finding("c", "x", "low", "t", "d", "f")]
        self.assertEqual(moatmark.hardening_score(f), 100 - 10 - 4 - 1)
        self.assertEqual(moatmark.hardening_score([f[0]] * 20), 0)
        self.assertEqual(moatmark.hardening_score([]), 100)

    def test_score_bar(self):
        self.assertIn("###", moatmark.score_bar(50))
        self.assertIn("\x1b[31m", moatmark.score_bar(10, pal=moatmark.Palette(True)))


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
        rc = moatmark.main(["--root", root, "--json"])
        self.assertEqual(rc, 1)  # insecure fixture must fail the default bar
        rc = moatmark.main(["--root", root, "--json", "--no-fail"])
        self.assertEqual(rc, 0)
        rc = moatmark.main(["--root", root, "--json", "--pass-score", "0"])
        self.assertEqual(rc, 0)

    def test_min_severity_filter(self):
        root = self.build_insecure_root()
        findings, errors, skipped = moatmark.run_audit(moatmark.Probe(root))
        self.assertTrue(any(f.severity == "high" for f in findings))
        rc = moatmark.main(["--root", root, "--min-severity", "high", "--no-color",
                            "--no-fail"])
        self.assertEqual(rc, 0)

    def test_clean_root_scores_high(self):
        root = make_root({
            "/etc/ssh/sshd_config": GOOD_SSHD,
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o644),
            "/etc/shadow": ("root:$6$x:1:2\n", 0o600),
            "/etc/login.defs": "PASS_MAX_DAYS 90\n",
        })
        rc = moatmark.main(["--root", root, "--no-color"])
        self.assertEqual(rc, 0)

    def test_report_rendering(self):
        findings = [moatmark.Finding("a", "ssh", "high", "T", "D", "F")]
        pal = moatmark.Palette(True)
        text = moatmark.render_report(findings, 90, [], pal, "/demo")
        self.assertIn("\x1b[31m", text)
        self.assertIn("(ssh)", text)
        self.assertIn("HIGH SEVERITY", text)
        self.assertIn("90/100", text)


class TestShadowPermissions(unittest.TestCase):
    def shadow(self, mode, gid=0, group_file=None, uid=0):
        files = {"/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o644),
                 "/etc/shadow": ("root:$6$x:1:2\n", mode)}
        if group_file:
            files["/etc/group"] = group_file
        probe = moatmark.Probe(make_root(files))
        probe.owner = lambda p: (uid, gid)
        return [f.id for f in moatmark.check_passwd_perms(probe)]

    def test_debian_standard_0640_root_shadow_is_clean(self):
        self.assertEqual(self.shadow(0o640, gid=42, group_file="root:x:0:\nshadow:x:42:\n"), [])

    def test_0640_root_root_and_0600_and_0000_are_clean(self):
        self.assertEqual(self.shadow(0o640, gid=0, group_file="root:x:0:\n"), [])
        self.assertEqual(self.shadow(0o600), [])
        self.assertEqual(self.shadow(0o000), [])

    def test_group_readable_by_another_group_is_flagged(self):
        self.assertEqual(self.shadow(0o640, gid=50, group_file="staff:x:50:\n"), ["shadow-readable"])

    def test_world_readable_and_group_writable_are_flagged(self):
        self.assertEqual(self.shadow(0o644), ["shadow-readable"])
        self.assertEqual(self.shadow(0o660, gid=42, group_file="shadow:x:42:\n"), ["shadow-readable"])

    def test_not_owned_by_root_is_flagged(self):
        self.assertEqual(self.shadow(0o600, uid=1000), ["shadow-readable"])

    def test_suggested_fix_mode_is_itself_accepted(self):
        probe = moatmark.Probe(make_root({"/etc/passwd": ("r:x:0:0:r:/r:/bin/sh\n", 0o644),
                                          "/etc/shadow": ("r:x:1:2\n", 0o644),
                                          "/etc/group": "shadow:x:42:\n"}))
        probe.owner = lambda p: (0, 42)
        self.assertEqual([f.id for f in moatmark.check_passwd_perms(probe)], ["shadow-readable"])
        os.chmod(probe.path("/etc/shadow"), 0o640)  # what the fix text says to do
        self.assertEqual(moatmark.check_passwd_perms(probe), [])


class TestRootValidationAndCoverage(unittest.TestCase):
    def run_cli(self, argv):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = moatmark.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_nonexistent_root_is_an_error_not_a_perfect_score(self):
        rc, out, err = self.run_cli(["--root", "/definitely/not/here", "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("not a directory", err)

    def test_file_as_root_is_an_error(self):
        f = make_root({"x": "y"})
        rc, _, _ = self.run_cli(["--root", os.path.join(f, "x")])
        self.assertEqual(rc, 2)

    def test_empty_directory_is_not_a_root_filesystem(self):
        rc, _, err = self.run_cli(["--root", tempfile.mkdtemp()])
        self.assertEqual(rc, 2)
        self.assertIn("etc/", err)

    def test_root_with_nothing_readable_refuses_a_score(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "etc"))
        rc, out, err = self.run_cli(["--root", d, "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("none of the", err)

    def test_partial_root_reports_not_checked_and_strict_fails(self):
        root = make_root({"/etc/ssh/sshd_config": GOOD_SSHD})
        rc, out, _ = self.run_cli(["--root", root, "--json", "--pass-score", "0"])
        data = json.loads(out)
        self.assertEqual(rc, 0)
        names = {c["check"] for c in data["checks"]["not_checked"]}
        self.assertIn("empty_password_hashes", names)
        self.assertIn("firewall", names)
        # 5 ssh checks + world-writable scan (one real file exists to scan)
        self.assertEqual(data["checks"]["evaluated"], 6)
        rc, _, _ = self.run_cli(["--root", root, "--pass-score", "0", "--strict", "--no-color"])
        self.assertEqual(rc, 2)

    def test_text_report_lists_not_checked(self):
        root = make_root({"/etc/ssh/sshd_config": GOOD_SSHD})
        _, out, _ = self.run_cli(["--root", root, "--no-color", "--no-fail"])
        self.assertIn("NOT CHECKED", out)
        self.assertIn("checks evaluated", out)

    def test_score_is_same_regardless_of_min_severity_filter(self):
        root = make_root({
            "/etc/ssh/sshd_config": BAD_SSHD,
            "/etc/passwd": ("root:x:0:0:r:/root:/bin/bash\n", 0o666),
        })
        _, a, _ = self.run_cli(["--root", root, "--json", "--no-fail"])
        _, b, _ = self.run_cli(["--root", root, "--json", "--no-fail", "--min-severity", "high"])
        self.assertEqual(json.loads(a)["score"], json.loads(b)["score"])
        _, text, _ = self.run_cli(["--root", root, "--no-color", "--no-fail", "--min-severity", "high"])
        self.assertIn("%d/100" % json.loads(a)["score"], text)


class TestSymlinkConfinement(unittest.TestCase):
    def setUp(self):
        self.host = tempfile.mkdtemp()  # stands in for the machine running the audit
        with open(os.path.join(self.host, "passwd"), "w") as fh:
            fh.write("evil:x:0:0::/:/bin/sh\nroot:x:0:0::/root:/bin/sh\n")
        self.root = make_root({"/etc/hostname": "image\n"})

    def test_absolute_symlink_stays_inside_root(self):
        os.symlink(os.path.join(self.host, "passwd"), os.path.join(self.root, "etc/passwd"))
        probe = moatmark.Probe(self.root)
        self.assertIsNone(probe.read("/etc/passwd"))  # target is re-anchored under the root: absent
        with self.assertRaises(moatmark.Skip):
            moatmark.check_uid0_accounts(probe)

    def test_absolute_symlink_resolves_to_image_copy_like_chroot(self):
        make = os.path.join(self.root, "real/passwd")
        os.makedirs(os.path.dirname(make))
        with open(make, "w") as fh:
            fh.write("root:x:0:0::/root:/bin/sh\n")
        os.symlink("/real/passwd", os.path.join(self.root, "etc/passwd"))
        probe = moatmark.Probe(self.root)
        self.assertIn("root:x:0:0", probe.read("/etc/passwd"))

    def test_dotdot_cannot_climb_out_of_root(self):
        os.symlink("../../../../../../../" + self.host.lstrip("/") + "/passwd",
                   os.path.join(self.root, "etc/passwd"))
        self.assertIsNone(moatmark.Probe(self.root).read("/etc/passwd"))

    def test_directory_symlink_escape_is_confined(self):
        os.symlink(self.host, os.path.join(self.root, "etc/ssh"))
        with open(os.path.join(self.host, "sshd_config"), "w") as fh:
            fh.write("PermitRootLogin yes\n")
        with self.assertRaises(moatmark.Skip):
            moatmark.check_ssh_root_login(moatmark.Probe(self.root))

    def test_symlink_loop_does_not_hang(self):
        os.symlink("loop", os.path.join(self.root, "etc/loop"))
        self.assertIsNone(moatmark.Probe(self.root).read("/etc/loop"))

    def test_world_writable_scan_ignores_symlinked_files(self):
        outside = os.path.join(self.host, "open")
        with open(outside, "w") as fh:
            fh.write("x")
        os.chmod(outside, 0o666)
        os.makedirs(os.path.join(self.root, "usr/bin"))
        os.symlink(outside, os.path.join(self.root, "usr/bin/tool"))
        self.assertEqual(moatmark.check_world_writable(moatmark.Probe(self.root)), [])


class TestSshdDefaultsAndInclude(unittest.TestCase):
    def test_default_permit_root_login_is_not_high(self):
        probe = moatmark.Probe(make_root({"/etc/ssh/sshd_config": "Port 22\n"}))
        ids = [f.id for f in moatmark.check_ssh_root_login(probe)]
        self.assertNotIn("ssh-root-login", ids)

    def test_include_dropin_takes_precedence(self):
        probe = moatmark.Probe(make_root({
            "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
            "/etc/ssh/sshd_config.d/50-hardening.conf": "PasswordAuthentication no\n",
        }))
        self.assertEqual(moatmark.check_ssh_password_auth(probe), [])

    def test_relative_include(self):
        probe = moatmark.Probe(make_root({
            "/etc/ssh/sshd_config": "Include extra.conf\n",
            "/etc/ssh/extra.conf": "PermitRootLogin yes\n",
        }))
        self.assertEqual([f.id for f in moatmark.check_ssh_root_login(probe)], ["ssh-root-login"])


class NoBlueFamilyColorTest(unittest.TestCase):
    """Blue, purple, magenta and cyan ANSI codes are never used."""

    def test_palette_has_no_cyan_and_source_has_no_blue_family_codes(self):
        self.assertFalse(hasattr(moatmark.Palette, "cyan"))
        with open(moatmark.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIsNone(re.search(r'_w\("(?:34|35|36|94|95|96)"', src))


if __name__ == "__main__":
    unittest.main()


class TestSshdEqualsAndQuotedForms(unittest.TestCase):
    """sshd_config also accepts `Keyword=value`, `Keyword = value` and quoted values."""

    def root_login_finding(self, text):
        probe = moatmark.Probe(make_root({"/etc/ssh/sshd_config": text}))
        return moatmark.check_ssh_root_login(probe)

    def test_equals_sign_without_spaces(self):
        self.assertEqual(self.root_login_finding("PermitRootLogin=no\n"), [])

    def test_equals_sign_with_spaces(self):
        self.assertEqual(self.root_login_finding("PermitRootLogin = no\n"), [])

    def test_quoted_value(self):
        self.assertEqual(self.root_login_finding('PermitRootLogin "no"\n'), [])

    def test_equals_form_still_flags_yes(self):
        findings = self.root_login_finding("PermitRootLogin=yes\n")
        self.assertEqual([f.id for f in findings], ["ssh-root-login"])

    def test_quoted_yes_is_flagged(self):
        findings = self.root_login_finding('PermitRootLogin "yes"\n')
        self.assertEqual([f.id for f in findings], ["ssh-root-login"])

    def test_quoted_password_auth_flagged(self):
        probe = moatmark.Probe(make_root({"/etc/ssh/sshd_config": 'PasswordAuthentication="yes"\n'}))
        findings = moatmark.check_ssh_password_auth(probe)
        self.assertEqual([f.id for f in findings], ["ssh-password-auth"])


class TestIncompleteCoverage(unittest.TestCase):
    class P:
        def __getattr__(self, name):
            return lambda t: t

    def render(self, findings, skipped=(), errors=(), total=16):
        return moatmark.render_report(findings, 100, errors, self.P(), "/x",
                                      skipped=skipped, total=total)

    def test_perfect_score_with_gaps_says_incomplete_not_matched(self):
        out = self.render([], skipped=(("firewall", "state unreadable"),))
        self.assertIn("INCOMPLETE", out)
        self.assertIn("15 of 16 checks evaluated", out)
        self.assertNotIn("matches every moatmark check", out)
        self.assertIn("No findings in the evaluated checks.", out)

    def test_full_coverage_keeps_the_full_claim(self):
        out = self.render([])
        self.assertNotIn("INCOMPLETE", out)
        self.assertIn("No findings. This system matches every moatmark check.", out)

    def test_crashed_checks_also_mark_incomplete(self):
        out = self.render([], errors=("boom",))
        self.assertIn("INCOMPLETE", out)

    def test_json_reports_complete_flag(self):
        import io
        from contextlib import redirect_stdout
        root = make_root({"/etc/ssh/sshd_config": GOOD_SSHD})
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = moatmark.main(["--root", root, "--json", "--pass-score", "0"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["score"], 100)
        self.assertFalse(data["checks"]["complete"])
        self.assertGreater(len(data["checks"]["not_checked"]), 0)
