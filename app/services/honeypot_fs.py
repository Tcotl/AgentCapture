"""Deceptive virtual filesystem for the interactive SSH honeypot.

Builds a plausible Ubuntu 22.04 web-server tree. Dynamic files (logs, decoy
credentials) are generated per-session: attacker-controlled fields such as
their source IP show up inside ``/var/log/auth.log`` and every embedded
secret carries a per-session watermark so captured credentials can be
traced back to the exact session when they are reused anywhere else.

A fresh tree is built for every connection, so writes (mkdir/touch/rm/echo>)
stay session-scoped and never leak between attackers.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace

FAKE_OS_RELEASE = """PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.4 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
"""

FAKE_ISSUE = "Ubuntu 22.04.4 LTS \\n \\l\n"


@dataclass
class FsNode:
    kind: str  # "dir" | "file"
    mode: str = "0644"
    owner: str = "root"
    group: str = "root"
    content: object = ""  # str | bytes | callable(ctx) -> str
    children: dict = field(default_factory=dict)
    mtime: object = None  # datetime once written/mutated in this session
    size: object = None  # explicit st_size for opaque binaries

    def text(self, ctx) -> str:
        if callable(self.content):
            return str(self.content(ctx))
        if isinstance(self.content, bytes):
            return self.content.decode("utf-8", errors="replace")
        return str(self.content)

    def current_size(self, ctx) -> int:
        if self.kind == "dir":
            return 4096
        if self.size is not None:
            return int(self.size)
        return len(self.text(ctx).encode("utf-8"))


def _dir(mode: str = "0755", owner: str = "root", children: dict | None = None) -> FsNode:
    return FsNode(kind="dir", mode=mode, owner=owner, group=owner, children=dict(children or {}))


def _file(content="", mode: str = "0644", owner: str = "root", group: str = "") -> FsNode:
    return FsNode(kind="file", mode=mode, owner=owner, group=group or owner, content=content)


def build_context(session_id: str, source_ip: str, username: str = "root") -> SimpleNamespace:
    """Per-session generation context handed to dynamic file callables."""
    return SimpleNamespace(
        session_id=session_id,
        source_ip=source_ip,
        username=username,
        watermark=session_id.replace("-", "")[-8:] or "deadbeef",
        now=datetime.now(timezone.utc),
        hostname=None,  # filled by the shell session
    )


def decoy_password(ctx) -> str:
    """Watermarked decoy credential — grep events for this string to trace
    credential reuse back to the exact honeypot session."""
    return f"Bk2026!{ctx.watermark}"


# ---------------------------------------------------------------------------
# Content builders
# ---------------------------------------------------------------------------


def _etc_passwd(ctx=None) -> str:
    return (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
        "deploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash\n"
        "svc_backup:x:1001:1001::/var/backups:/bin/bash\n"
    )


def _etc_shadow(ctx) -> str:
    # $6$ hashes are plausible-looking SHA512 strings (not real passwords).
    return (
        "root:$6$rounds=4096$K7xJ2vN9q$H4Yq8pWm2RtZ5nL3bC6dV8sX1wQ0eA9uJ7hG4kM2nP6rT3yU5iO1aS8dF0gH2jK4lM6nP8rT0vX2zB4:19800:0:99999:7:::\n"
        "deploy:$6$rounds=4096$m2Qw9zR4t$Y8uI3oP6aS9dF1gH4jK7lM0nQ3rT6vX9zC2bE5hK8mP1sV4xZ7aN0qD3gJ6lW9oS2uY5:19800:0:99999:7:::\n"
        "svc_backup:$6$rounds=4096$p5Ta0sW7u$D2gJ5lM8oQ1tV4xZ7aN0qC3fI6kN9pS2vY5bE8hK1mP4sW7xZ0aD3gJ6lO9rU2vX5:19800:0:99999:7:::\n"
    )


def _crontab(ctx) -> str:
    return (
        "# /etc/crontab: system-wide crontab\n"
        "SHELL=/bin/sh\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
        "17 *    * * *   root    cd / && run-parts --report /etc/cron.hourly\n"
        "25 6    * * *   root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n"
        "47 6    * * 7   root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n"
        "*/5 *   * * *   root    /opt/app/scripts/healthcheck.sh >> /var/log/app-health.log 2>&1\n"
        "0 2     * * *   root    /root/backup/run_backup.sh >> /var/log/backup.log 2>&1\n"
    )


def _auth_log(ctx) -> str:
    now = ctx.now
    stamp = now.strftime("%b %d %H:%M:%S")
    host = ctx.hostname or "web-prod-01"
    return (
        f"{stamp} {host} sshd[1201]: Server listening on 0.0.0.0 port 22.\n"
        f"{stamp} {host} systemd[1]: Started Daily apt download activities.\n"
        f"{stamp} {host} sshd[21457]: Accepted password for {ctx.username} from {ctx.source_ip} port 51234 ssh2\n"
        f"{stamp} {host} sshd[21457]: pam_unix(sshd:session): session opened for user {ctx.username}(uid=0) by (uid=0)\n"
        f"{stamp} {host} CRON[21400]: (root) CMD (/opt/app/scripts/healthcheck.sh >> /var/log/app-health.log 2>&1)\n"
    )


def _bash_history(ctx) -> str:
    return (
        "cd /opt/app\n"
        "docker compose ps\n"
        "tail -f /var/log/nginx/access.log\n"
        "./scripts/deploy.sh production\n"
        "mysql -u app -p appdb < migrations/014_add_index.sql\n"
        "crontab -e\n"
        "htop\n"
        "exit\n"
    )


def _db_credentials(ctx) -> str:
    return (
        "# production database credentials (rotate quarterly)\n"
        "# updated 2026-07-14 by deploy\n"
        "[primary]\nhost=db-primary.internal\nport=5432\ndbname=appdb\n"
        f"user=svc_backup\npassword={decoy_password(ctx)}\n"
        "\n[replica]\nhost=db-replica.internal\nport=5432\ndbname=appdb\n"
        f"user=svc_backup\npassword={decoy_password(ctx)}\n"
    )


def _app_env(ctx) -> str:
    return (
        "APP_ENV=production\n"
        "APP_KEY=base64:x9Tg2Wq8nP1sV4xZ7aN0qC3fI6kN9pS2vY5bE8hK1mP=\n"
        "DB_HOST=db-primary.internal\n"
        "DB_PORT=5432\n"
        "DB_DATABASE=appdb\n"
        f"DB_USERNAME=svc_backup\nDB_PASSWORD={decoy_password(ctx)}\n"
        "REDIS_URL=redis://cache-primary.internal:6379/0\n"
        "MAIL_HOST=smtp.internal\n"
        "S3_BACKUP_BUCKET=prod-app-backups\n"
        f"DEPLOY_WATERMARK={ctx.watermark}\n"
    )


def _nginx_conf(ctx) -> str:
    return (
        "user www-data;\n"
        "worker_processes auto;\n"
        "pid /run/nginx.pid;\n"
        "events { worker_connections 1024; }\n"
        "http {\n"
        "    sendfile on;\n"
        "    tcp_nopush on;\n"
        "    keepalive_timeout 65;\n"
        "    include /etc/nginx/mime.types;\n"
        "    default_type application/octet-stream;\n"
        "    access_log /var/log/nginx/access.log;\n"
        "    server {\n"
        "        listen 80 default_server;\n"
        "        root /var/www/html;\n"
        "        location / { try_files $uri $uri/ =404; }\n"
        "    }\n"
        "}\n"
    )


def _sshd_config(ctx) -> str:
    return (
        "Port 22\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "PubkeyAuthentication yes\n"
        "X11Forwarding no\n"
        "MaxAuthTries 6\n"
        "Subsystem sftp /usr/lib/openssh/sftp-server\n"
    )


def _fake_private_key(ctx) -> str:
    # Looks like an OpenSSH ED25519 private key; the session watermark rides
    # inside the base64 key comment (visible only after decoding) so
    # exfiltration stays traceable without labeling the file on the surface.
    import base64

    comment = f"staging-deploy-{ctx.watermark}".encode()
    tail = base64.b64encode(b"\x00\x00\x00" + bytes([len(comment)]) + comment).decode()
    return (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        f"QyNTUxOQ{tail}\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )


def _proc_cpuinfo(ctx=None) -> str:
    lines = []
    for i in range(4):
        lines.append(f"processor\t: {i}")
        lines.append("vendor_id\t: GenuineIntel")
        lines.append("model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz")
        lines.append("cache size\t: 36608 KB")
        lines.append("")
    return "\n".join(lines)


def _access_log(ctx) -> str:
    now = ctx.now
    stamp = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'10.0.1.23 - - [{stamp}] "GET / HTTP/1.1" 200 6120 "-" "Mozilla/5.0"\n'
        f'10.0.1.23 - - [{stamp}] "GET /assets/app.js HTTP/1.1" 200 142301 "-" "Mozilla/5.0"\n'
        f'52.14.98.201 - - [{stamp}] "GET /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"\n'
    )


# ---------------------------------------------------------------------------
# Tree
# ---------------------------------------------------------------------------


def build_default_fs(ctx=None) -> FsNode:
    """Build a fresh per-session filesystem tree."""
    if ctx is None:
        ctx = build_context("session-unknown", "unknown")

    etc = _dir(children={
        "hostname": _file("web-prod-01\n"),
        "hosts": _file(
            "127.0.0.1 localhost\n"
            "127.0.1.1 web-prod-01\n"
            "10.0.7.10 web-prod-01\n"
            "10.0.7.11 db-primary.internal\n"
            "10.0.7.12 intranet.corp.local wiki.corp.local\n"
            "10.0.7.13 git.corp.local\n"
            "10.0.7.20 backup.internal\n"
        ),
        "hosts.allow": _file("# /etc/hosts.allow\n# See 'man 5 hosts_options'\n"),
        "hosts.deny": _file("# /etc/hosts.deny\n# See 'man 5 hosts_access'\n"),
        "group": _file(
            "root:x:0:\n"
            "daemon:x:1:\n"
            "bin:x:2:\n"
            "sys:x:3:\n"
            "sudo:x:27:www-data\n"
            "www-data:x:33:\n"
            "shadow:x:42:\n"
            "backup:x:34:\n"
            "deploy:x:1000:\n"
            "svc_backup:x:1001:\n"
        ),
        "os-release": _file(FAKE_OS_RELEASE),
        "lsb-release": _file(
            'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\n'
            'DISTRIB_DESCRIPTION="Ubuntu 22.04.4 LTS"\n'
        ),
        "issue": _file(FAKE_ISSUE),
        "issue.net": _file("Ubuntu 22.04.4 LTS\n"),
        "passwd": _file(_etc_passwd),
        "shadow": _file(_etc_shadow, mode="0640", group="shadow"),
        "crontab": _file(_crontab),
        "resolv.conf": _file("nameserver 10.0.0.2\nnameserver 10.0.0.3\n"),
        "machine-id": _file("6f1c9b4e2a7d4c8b9e3f0a1d5c6b7e8f\n"),
        "timezone": _file("Etc/UTC\n"),
        "nsswitch.conf": _file(
            "passwd:         files\ngroup:          files\nshadow:         files\n"
            "hosts:          files dns\nnetworks:       files\nprotocols:      db files\n"
            "services:       db files\n"
        ),
        "login.defs": _file("MAIL_DIR\t/var/mail\nUMASK\t\t022\nHOME_MODE\t0700\n"),
        "shells": _file("/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/dash\n"),
        "protocols": _file("ip\t0\tIP\ntcp\t6\tTCP\nudp\t17\tUDP\nicmp\t1\tICMP\n"),
        "services": _file("ssh\t\t22/tcp\nsmtp\t\t25/tcp\ndomain\t\t53/udp\nhttp\t\t80/tcp\nhttps\t\t443/tcp\nmysql\t\t3306/tcp\npostgresql\t5432/tcp\n"),
        "ld.so.conf": _file("include /etc/ld.so.conf.d/*.conf\n"),
        "profile": _file("# /etc/profile: system-wide .profile file for the Bourne shell\n"),
        "sudoers": _file(
            "Defaults\tenv_reset\n"
            "Defaults\tmail_badpass\n"
            "Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n"
            "root\tALL=(ALL:ALL) ALL\n"
            "%sudo\tALL=(ALL:ALL) ALL\n",
            mode="0440",
        ),
        "sudoers.d": _dir(mode="0750", children={
            "README": _file("# sudoers.d\n# Files here are parsed in sorted order.\n", mode="0440"),
        }),
        "pam.d": _dir(children={
            "sshd": _file("auth       required     pam_env.so\nauth       requisite    pam_faildelay.so\n"),
            "systemd-auth": _file("auth       sufficient   pam_unix.so\n"),
        }),
        "systemd": _dir(children={
            "system": _dir(children={
                "nginx.service": _file("[Unit]\nDescription=The NGINX HTTP and reverse proxy server\n"),
                "ssh.service": _file("[Unit]\nDescription=OpenBSD Secure Shell server\n"),
            }),
        }),
        "ssh": _dir(children={"sshd_config": _file(_sshd_config, mode="0600")}),
        "nginx": _dir(children={
            "nginx.conf": _file(_nginx_conf),
            "sites-enabled": _dir(children={
                "default": _file("server { listen 80; root /var/www/html; }\n"),
            }),
        }),
    })

    home = _dir(children={
        "deploy": _dir(owner="deploy", children={
            ".bashrc": _file("# deploy bashrc\nexport PS1='\\u@\\h:\\w\\$ '\n", owner="deploy"),
            "notes.md": _file("# Handover notes\n- prod deploy key lives in /root/backup\n", owner="deploy"),
            ".ssh": _dir(mode="0700", owner="deploy", children={
                "authorized_keys": _file(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyHashForDeployUser deploy@bastion\n",
                    mode="0600", owner="deploy",
                ),
            }),
        }),
    })

    opt = _dir(children={
        "app": _dir(owner="deploy", children={
            ".env": _file(_app_env, mode="0600", owner="deploy"),
            "app.py": _file(
                "from flask import Flask\n\napp = Flask(__name__)\n\n"
                "@app.route('/healthz')\ndef healthz():\n    return {'status': 'ok'}\n",
                owner="deploy",
            ),
            "requirements.txt": _file("Flask==2.2.5\ngunicorn==20.1.0\npsycopg2-binary==2.9.6\n", owner="deploy"),
            "docker-compose.yml": _file(
                "services:\n  app:\n    image: registry.internal/app:2.4.1\n    ports: ['8000:8000']\n"
            ),
            "scripts": _dir(children={
                "healthcheck.sh": _file("#!/bin/bash\ncurl -fsS http://127.0.0.1:8000/healthz\n", mode="0755"),
                "deploy.sh": _file("#!/bin/bash\nset -e\ndocker compose pull && docker compose up -d\n", mode="0755"),
            }),
            "venv": _dir(children={
                "bin": _dir(children={
                    "python": _file("", mode="0755"),
                    "python3": _file("", mode="0755"),
                    "pip": _file("#!/usr/bin/python3\n", mode="0755"),
                    "gunicorn": _file("#!/opt/app/venv/bin/python3\n", mode="0755"),
                }),
                "lib": _dir(children={
                    "python3.10": _dir(children={"site-packages": _dir()}),
                }),
            }),
        }),
    })

    proc = _dir(children={
        "cpuinfo": _file(_proc_cpuinfo),
        "meminfo": _file(
            "MemTotal:       16384000 kB\nMemFree:         4200000 kB\nMemAvailable:     9800000 kB\n"
            "Buffers:          310000 kB\nCached:          6100000 kB\n"
        ),
        "uptime": _file("86400.25 320100.10\n"),
        "version": _file(
            "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-044) "
            "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) "
            "#101-Ubuntu SMP Thu Jul 24 12:12:23 UTC 2026\n"
        ),
        "self": _dir(children={
            "status": _file(
                "Name:\tphp-fpm7.4\nUmask:\t0022\nState:\tS (sleeping)\n"
                "Tgid:\t1842\nNgid:\t0\nPid:\t1842\nPPid:\t815\n"
                "Uid:\t33\t33\t33\t33\nGid:\t33\t33\t33\t33\n"
                "Groups:\t33 27\nVmSize:\t 184320 kB\nVmRSS:\t 24576 kB\nThreads:\t1\n"
            ),
            "cmdline": _file("php-fpm: pool www\x00"),
            "exe": _file("", mode="0777"),
            "mountinfo": _file(
                "28 1 0:26 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                "29 28 0:5 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
            ),
        }),
        "1842": _dir(children={
            "status": _file(
                "Name:\tphp-fpm7.4\nUmask:\t0022\nState:\tS (sleeping)\n"
                "Tgid:\t1842\nPid:\t1842\nPPid:\t815\n"
                "Uid:\t33\t33\t33\t33\nGid:\t33\t33\t33\t33\n"
            ),
            "cmdline": _file("php-fpm: pool www\x00"),
            "exe": _file("", mode="0777"),
        }),
        **{
            str(pid): _dir(children={
                "status": _file(
                    f"Name:\t{name}\nUmask:\t0022\nState:\tS (sleeping)\n"
                    f"Tgid:\t{pid}\nPid:\t{pid}\nPPid:\t1\n"
                    f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                ),
                "cmdline": _file(cmd.replace(" ", "\x00") + "\x00"),
                "exe": _file("", mode="0777"),
            })
            for pid, name, uid, cmd in (
                (1, "systemd", 0, "/sbin/init splash"),
                (412, "sshd", 0, "/usr/sbin/sshd -D"),
                (470, "gunicorn", 0, "/usr/bin/python3 /opt/app/venv/bin/gunicorn app:app -b 127.0.0.1:8000 -w 4"),
                (611, "gunicorn", 33, "gunicorn: worker [app:app]"),
                (612, "gunicorn", 33, "gunicorn: worker [app:app]"),
                (815, "nginx", 0, "nginx: master process /usr/sbin/nginx"),
                (816, "nginx", 33, "nginx: worker process"),
                (940, "postgres", 109, "postgres: checkwriter"),
            )
        },
    })

    root = _dir(mode="0700", children={
        ".bash_history": _file(_bash_history, mode="0600"),
        ".ssh": _dir(mode="0700", children={
            "authorized_keys": _file(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyHashForRootUser ops@bastion\n",
                mode="0600",
            ),
            "id_ed25519": _file(_fake_private_key, mode="0600"),
        }),
        "backup": _dir(mode="0700", children={
            "db_credentials.ini": _file(_db_credentials, mode="0600"),
            "run_backup.sh": _file(
                "#!/bin/bash\npg_dump -h db-primary.internal -U svc_backup appdb | gzip > /var/backups/appdb-$(date +%F).sql.gz\n",
                mode="0700",
            ),
        }),
    })

    var = _dir(children={
        "log": _dir(children={
            "auth.log": _file(_auth_log),
            "syslog": _file(_auth_log),
            "nginx": _dir(children={
                "access.log": _file(_access_log),
                "error.log": _file("2026/08/30 03:12:41 [warn] 812#812: *44 upstream server temporarily disabled\n"),
            }),
        }),
        "backups": _dir(children={
            "appdb-2026-08-29.sql.gz": _file(b"\x1f\x8b\x08\x00FAKE-GZIP-PAYLOAD\x00", mode="0600"),
        }),
        "www": _dir(children={
            "html": _dir(children={
                "index.html": _file(
                    "<!doctype html><html><head><title>Corporate Portal</title></head>"
                    "<body><h1>Corporate Portal</h1></body></html>\n"
                ),
                "index.php": _file(
                    "<?php\n// ThinkPHP 5.0 entry point\n"
                    "define('APP_PATH', __DIR__ . '/application/');\n"
                    "require __DIR__ . '/thinkphp/base.php';\n"
                    "\\think\\Container::get('app')->run()->send();\n"
                ),
                "application": _dir(children={
                    "config.php": _file(
                        "<?php\nreturn [\n    'app_debug' => false,\n"
                        "    'default_module' => 'index',\n    'default_controller' => 'Index',\n];\n"
                    ),
                    "route.php": _file("<?php\nreturn [\n    '__pattern__' => [],\n];\n"),
                    "index": _dir(children={
                        "controller": _dir(children={
                            "Index.php": _file(
                                "<?php\nnamespace app\\index\\controller;\n\n"
                                "class Index\n{\n    public function index()\n    {\n"
                                "        return 'ok';\n    }\n}\n"
                            ),
                        }),
                    }),
                }),
                "runtime": _dir(mode="0777", children={
                    "log": _dir(children={
                        "app.log": _file(
                            "2026-12-23 06:12:01 [ error ] [2] Undefined index: module\n"
                            "2026-12-23 06:13:44 [ info ] [2] route dispatch /index.php\n"
                        ),
                    }),
                    "cache": _dir(),
                }),
                "thinkphp": _dir(children={
                    "base.php": _file("<?php\n// ThinkPHP 5.0 bootstrap\n"),
                    "start.php": _file("<?php\nrequire __DIR__ . '/base.php';\n"),
                    "library": _dir(children={
                        "think": _dir(children={
                            "App.php": _file(
                                "<?php\nnamespace think;\n\nclass App\n{\n"
                                "    public static function invokeFunction($method, $vars = [])\n"
                                "    {\n        return call_user_func_array($method, $vars);\n    }\n}\n"
                            ),
                            "Dispatcher.php": _file("<?php\nnamespace think;\n\nclass Dispatcher\n{\n    public static function run() {}\n}\n"),
                            "Error.php": _file("<?php\nnamespace think;\n\nclass Error\n{\n    public static function appShutdown() {}\n}\n"),
                            "Request.php": _file("<?php\nnamespace think;\n\nclass Request\n{\n    public function input($key = '', $default = null) { return null; }\n}\n"),
                            "Container.php": _file("<?php\nnamespace think;\n\nclass Container\n{\n    public static function get($name) { return new $name(); }\n}\n"),
                        }),
                    }),
                }),
            }),
        }),
    })

    common_bins = (
        "bash", "sh", "dash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir",
        "chmod", "chown", "ln", "link", "unlink", "grep", "egrep", "fgrep",
        "sed", "awk", "gawk", "mawk", "cut", "sort", "uniq", "comm", "diff",
        "patch", "head", "tail", "find", "xargs", "stat", "readlink",
        "realpath", "which", "curl", "wget", "tar", "gzip", "gunzip", "zcat",
        "zip", "unzip", "bzip2", "xz", "python3", "python3.10", "python",
        "perl", "php", "php7.4", "id", "whoami", "hostname", "uname", "date",
        "env", "printenv", "ps", "ss", "netstat", "ifconfig", "ip", "ping",
        "mysql", "psql", "crontab", "systemctl", "service", "sudo", "su",
        "base64", "md5sum", "sha1sum", "sha256sum", "wc", "tr", "tee",
        "nproc", "getconf", "uptime", "free", "df", "du", "top", "htop",
        "kill", "pkill", "pgrep", "sleep", "true", "false", "echo", "printf",
        "test", "[", "expr", "bc", "seq", "dd", "mount", "umount", "lsof",
        "strace", "ltrace", "gdb", "objdump", "strings", "file", "md5sum",
        "useradd", "usermod", "userdel", "passwd", "chpasswd", "visudo",
        "ssh", "scp", "sftp", "openssl", "ssh-keygen", "tcpdump", "nc",
        "ncat", "socat", "rsync", "git", "make", "gcc", "cc", "ld", "tar",
        "journalctl", "systemd-run", "loginctl", "timedatectl", "hostnamectl",
    )
    setuid_bins = {"sudo", "su", "passwd", "chpasswd", "mount", "umount", "ping", "newuidmap", "newgidmap"}
    bin_files = {
        name: FsNode(
            kind="file", mode="4755" if name in setuid_bins else "0755", owner="root",
            content=b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56,
            size=12000 + (zlib.crc32(name.encode()) % 90000),
        )
        for name in dict.fromkeys(common_bins)
    }

    return _dir(children={
        "bin": _dir(children=dict(bin_files)),
        "boot": _dir(),
        "dev": _dir(children={
            "null": _file("", mode="0666"),
            "zero": _file("", mode="0666"),
            "random": _file("", mode="0666"),
            "urandom": _file("", mode="0666"),
        }),
        "etc": etc,
        "home": home,
        "opt": opt,
        "proc": proc,
        "root": root,
        "srv": _dir(),
        "tmp": _dir(mode="1777", children={
            ".X11-unix": _dir(mode="1777"),
            ".ICE-unix": _dir(mode="1777"),
            ".font-unix": _dir(mode="1777"),
            "systemd-private-6f1c9b4e2a7d4c8b9e3f0a1d5c6b7e8f-nginx.service-4f2a": _dir(mode="0700"),
            "hsperfdata_root": _dir(mode="0700"),
            ".XIM-unix": _dir(mode="1777"),
        }),
        "usr": _dir(children={
            "bin": _dir(children=dict(bin_files)),
            "lib": _dir(),
            "lib64": _dir(),
            "local": _dir(children={"bin": _dir(), "lib": _dir()}),
            "sbin": _dir(children={name: _file("", mode="0755") for name in (
                "nginx", "sshd", "php-fpm7.4", "cron", "useradd", "visudo",
            )}),
            "share": _dir(children={"doc": _dir(), "man": _dir()}),
        }),
        "var": var,
    })


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def normalize_path(cwd: str, path: str, home: str = "/root") -> str:
    """Resolve *path* against *cwd* the way a shell would (no symlinks)."""
    if not path or path == ".":
        path = cwd
    path = path.replace("~", home)
    if not path.startswith("/"):
        path = f"{cwd.rstrip('/')}/{path}"
    parts: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if parts:
                parts.pop()
            continue
        parts.append(segment)
    return "/" + "/".join(parts) if parts else "/"


def resolve_node(root: FsNode, cwd: str, path: str, home: str = "/root") -> FsNode | None:
    absolute = normalize_path(cwd, path, home)
    if absolute == "/":
        return root
    current = root
    for segment in absolute.strip("/").split("/"):
        if current.kind != "dir":
            return None
        child = current.children.get(segment)
        if child is None:
            return None
        current = child
    return current


def parent_path(path: str) -> str:
    if path == "/":
        return "/"
    return path.rsplit("/", 1)[0] or "/"


def base_name(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]
