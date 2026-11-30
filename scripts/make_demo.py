"""Build a deliberately insecure fixture root and capture a real audit."""
import os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def w(root, rel, content, mode=None):
    path = os.path.join(root, rel.lstrip("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)
    if mode is not None:
        os.chmod(path, mode)

def main():
    root = tempfile.mkdtemp(prefix="sysguard-demo-")
    w(root, "/etc/ssh/sshd_config",
      "PermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 10\n"
      "PermitEmptyPasswords yes\nX11Forwarding yes\n")
    w(root, "/etc/passwd",
      "root:x:0:0:root:/root:/bin/bash\nbackup:x:0:0::/home/backup:/bin/bash\n"
      "deploy:x:1000:1000::/home/deploy:/bin/bash\n", 0o666)
    w(root, "/etc/shadow", "root:$6$rounds=5000$x:1:2\ndeploy::\n", 0o644)
    w(root, "/etc/login.defs", "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\n")
    w(root, "/etc/nginx/nginx.conf", "worker_processes 1;\n", 0o666)
    w(root, "/home/deploy/.ssh/authorized_keys", "ssh-ed25519 AAAA demo\n", 0o644)
    os.chmod(os.path.join(root, "home/deploy"), 0o755)
    os.chmod(os.path.join(root, "home/deploy/.ssh"), 0o755)
    w(root, "/proc/sys/net/ipv4/ip_forward", "1\n")
    w(root, "/proc/sys/net/ipv4/tcp_syncookies", "0\n")
    w(root, "/proc/sys/net/ipv4/conf/all/accept_redirects", "1\n")
    w(root, "/proc/sys/fs/suid_dumpable", "2\n")
    env = dict(os.environ, SYSGUARD_FORCE_COLOR="1")
    out = subprocess.run([sys.executable, os.path.join(ROOT, "sysguard.py"),
                          "--root", root, "--no-fail"],
                         env=env, capture_output=True, text=True)
    with open(os.path.join(ROOT, "docs", "audit.txt"), "w") as fh:
        fh.write(out.stdout)
    print("captured, exit", out.returncode)

if __name__ == "__main__":
    main()
