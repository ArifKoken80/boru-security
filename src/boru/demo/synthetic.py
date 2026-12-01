"""Deterministic synthetic log generator.

ALL DATA PRODUCED HERE IS SYNTHETIC. No real users, hosts or organisations.

Address plan:
- Internal hosts use 10.20.0.0/16 (RFC 1918 private space).
- External hosts use the RFC 5737 documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24), which are reserved and never routed on the
  public Internet, so no real third party is ever referenced.

The generator produces a week of baseline ("normal") activity plus a set of
injected scenarios. Scenario ground truth is written to ``scenarios.json`` and is
never embedded in the logs themselves, so detection logic cannot "cheat", while
tests can still verify that each scenario is detected.

The same seed always produces byte-identical output.
"""

from __future__ import annotations

import csv
import json
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_SEED = 42
DEFAULT_START = datetime(2026, 11, 23, tzinfo=UTC)  # a Monday
DEFAULT_DAYS = 7
WEB_LOCAL_TZ = timezone(timedelta(hours=3))  # the web gateway logs in local time (UTC+3)

USERS = (
    "ayse.yilmaz",
    "mehmet.demir",
    "zeynep.kara",
    "can.ozturk",
    "elif.sahin",
    "burak.celik",
    "selin.aydin",
    "emre.arslan",
    "deniz.kaya",
    "ece.demir",
    "mert.aksoy",
    "irem.koc",
)
SERVICE_ACCOUNT = "svc.backup"
ADMIN_USER = "admin.ops"

WORKSTATION_IP = {u: f"10.20.1.{10 + i}" for i, u in enumerate(USERS)}
AUTH_SERVER = ("srv-auth-01", "10.20.0.10")
WEB_SERVER_IP = "10.20.0.20"
DB_SERVER_IP = "10.20.0.30"
FILE_SERVER = ("srv-files-01", "10.20.0.40")
DNS_SERVER_IP = "10.20.0.53"
ADMIN_HOST = ("adm-jump-01", "10.20.5.9")
WINDOWS_DC = "dc-01.corp.example"  # .example is reserved (RFC 2606)
BASTION_HOST = "bastion-01"
SSH_SCAN_USERS = ("oracle", "ubnt", "pi", "git", "postgres")
ROUTINE_SUDO = (
    "/usr/bin/systemctl status nginx",
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/journalctl -u nginx --since today",
    "/usr/bin/apt-get update",
)
EXTERNAL_SITES = tuple(f"198.51.100.{n}" for n in range(100, 140))
BACKGROUND_SCANNERS = tuple(f"203.0.113.{n}" for n in range(150, 200))

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BoruSynthetic/1.0"
SCANNER_UA = "BoruSynthetic-Scanner/1.0"

PORTAL_PATHS = (
    "/",
    "/dashboard",
    "/reports",
    "/reports/weekly",
    "/profile",
    "/api/v1/tickets",
    "/api/v1/tickets/{id}",
    "/static/app.js",
    "/static/style.css",
    "/logout",
)
SCAN_PATHS = (
    "/.env",
    "/.git/config",
    "/wp-admin/",
    "/wp-login.php",
    "/admin",
    "/admin/login",
    "/administrator/",
    "/phpmyadmin/",
    "/server-status",
    "/config.php",
    "/config.json",
    "/backup.zip",
    "/backup.sql",
    "/db.sql",
    "/.aws/credentials",
    "/api/v1/users",
    "/api/v1/admin",
    "/actuator/health",
    "/actuator/env",
    "/console",
    "/manager/html",
    "/cgi-bin/test.cgi",
    "/.DS_Store",
    "/debug",
    "/swagger.json",
    "/graphql",
    "/login.jsp",
    "/old/",
    "/test/",
    "/tmp/",
    *(f"/backup/{year}.tar.gz" for year in range(2016, 2026)),
    *(f"/uploads/file{n}.php" for n in range(1, 21)),
)
ADMIN_PATHS = (
    "/admin",
    "/admin/users",
    "/admin/settings",
    "/admin/audit",
    "/admin/roles",
    "/admin/export",
)

FIREWALL_COLUMNS = (
    "timestamp",
    "action",
    "protocol",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "rule_id",
)

INVALID_AUTH_LINES = (
    '{"ts": "2026-11-24T09:00:00Z", "action": "login", "outcome": "success", '
    '"user": "ayse.yilmaz", "src_ip": "10.20.1.10", "host": "srv-auth-01"}',
    '{"ts": "2026-11-24T09:01:00Z", "action": "login", "src_ip": "10.20.1.11"',
    "",
    '["not", "an", "object"]',
    '{"action": "login", "outcome": "success", "user": "mehmet.demir", "src_ip": "10.20.1.11"}',
    '{"ts": "yesterday", "action": "login", "user": "zeynep.kara", "src_ip": "10.20.1.12"}',
    '{"ts": "2026-11-24T09:00:00Z", "action": "login", "outcome": "success", '
    '"user": "ayse.yilmaz", "src_ip": "10.20.1.10", "host": "srv-auth-01"}',
    '{"ts": "2026-11-24 09:05:00", "action": "logout", "outcome": "success", '
    '"user": "can.ozturk", "src_ip": "10.20.1.13", "host": "srv-auth-01"}',
)


@dataclass
class SyntheticDataset:
    """Events keep their time in ``_t`` (UTC datetime) until they are written."""

    auth: list[dict[str, Any]] = field(default_factory=list)
    firewall: list[dict[str, Any]] = field(default_factory=list)
    web: list[dict[str, Any]] = field(default_factory=list)
    windows: list[dict[str, Any]] = field(default_factory=list)
    syslog: list[dict[str, Any]] = field(default_factory=list)
    scenarios: list[dict[str, Any]] = field(default_factory=list)


class _Generator:
    def __init__(self, seed: int, start: datetime, days: int) -> None:
        self.rng = random.Random(seed)
        # Separate stream for the Windows mirror, so adding that source does not shift
        # the random draws (and therefore the IDs) of the other sources and scenarios.
        self.win_rng = random.Random(f"{seed}:windows")
        self.sys_rng = random.Random(f"{seed}:syslog")
        self.start = start
        self.days = days
        self.ds = SyntheticDataset()

    # ---- helpers -------------------------------------------------------------
    def at(self, day: int, hour: int, minute: int = 0, second: int = 0) -> datetime:
        return self.start + timedelta(days=day, hours=hour, minutes=minute, seconds=second)

    def later(self, t: datetime, low: int, high: int) -> datetime:
        return t + timedelta(seconds=self.rng.randint(low, high))

    def port(self) -> int:
        return self.rng.randint(49152, 65535)

    def auth(
        self,
        t: datetime,
        action: str,
        src_ip: str,
        *,
        user: str | None = None,
        outcome: str | None = None,
        detail: str | None = None,
        target_user: str | None = None,
    ) -> datetime:
        record = {
            "_t": t,
            "action": action,
            "outcome": outcome,
            "user": user,
            "src_ip": src_ip,
            "host": AUTH_SERVER[0],
            "detail": detail,
            "target_user": target_user,
        }
        self.ds.auth.append({k: v for k, v in record.items() if v is not None})
        return t

    def fw(self, t: datetime, action: str, proto: str, src: str, dst: str, dport: int, rule: str):
        self.ds.firewall.append(
            {
                "_t": t,
                "action": action,
                "protocol": proto,
                "src_ip": src,
                "src_port": self.port(),
                "dst_ip": dst,
                "dst_port": dport,
                "rule_id": rule,
            }
        )

    def web(
        self,
        t: datetime,
        ip: str,
        method: str,
        path: str,
        status: int,
        user: str | None = None,
        ua: str = BROWSER_UA,
    ) -> None:
        size = self.rng.randint(180, 900) if status >= 400 else self.rng.randint(1_500, 60_000)
        self.ds.web.append(
            {
                "_t": t,
                "client_ip": ip,
                "user": user or "-",
                "method": method,
                "path": path,
                "status": status,
                "bytes": size,
                "user_agent": ua,
            }
        )

    def scenario(self, sid: str, name: str, description: str, times: list[datetime], **extra):
        self.ds.scenarios.append(
            {
                "id": sid,
                "name": name,
                "description": description,
                "window_start": min(times).isoformat(),
                "window_end": max(times).isoformat(),
                **extra,
            }
        )

    # ---- baseline ------------------------------------------------------------
    def baseline(self) -> None:
        for day in range(self.days):
            weekday = (self.start + timedelta(days=day)).weekday() < 5
            for user in USERS:
                if weekday or self.rng.random() < 0.15:
                    self._user_day(day, user, weekday)
            self._service_account(day)
            if weekday:
                self._admin_routine(day)
            self._background_noise(day)

    def _user_day(self, day: int, user: str, weekday: bool) -> None:
        ip = WORKSTATION_IP[user]
        login = self.later(self.at(day, 8 if weekday else 12, 30), 0, 3600)
        if self.rng.random() < 0.10:  # an honest typo before a successful login
            self.auth(
                login - timedelta(seconds=self.rng.randint(5, 40)),
                "login",
                ip,
                user=user,
                outcome="failure",
                detail="invalid password",
            )
        self.auth(login, "login", ip, user=user, outcome="success")
        end = self.later(
            login, 8 * 3600 if weekday else 2 * 3600, (8 if weekday else 2) * 3600 + 5400
        )
        self.auth(end, "logout", ip, user=user, outcome="success")
        span = int((end - login).total_seconds()) - 120

        for _ in range(self.rng.randint(8, 16) if weekday else self.rng.randint(2, 5)):
            t = self.later(login, 60, span)
            roll = self.rng.random()
            if roll < 0.6:
                self.fw(t, "ALLOW", "TCP", ip, self.rng.choice(EXTERNAL_SITES), 443, "FW-OUT-WEB")
            elif roll < 0.75:
                self.fw(t, "ALLOW", "UDP", ip, DNS_SERVER_IP, 53, "FW-INT-DNS")
            else:
                self.fw(t, "ALLOW", "TCP", ip, FILE_SERVER[1], 445, "FW-INT-SMB")

        for _ in range(self.rng.randint(10, 20) if weekday else self.rng.randint(1, 4)):
            path = self.rng.choice(PORTAL_PATHS).format(id=self.rng.randint(1000, 1999))
            post = path.startswith("/api") and self.rng.random() < 0.3
            roll = self.rng.random()
            status = 404 if roll < 0.03 else 403 if roll < 0.04 else 201 if post else 200
            self.web(self.later(login, 60, span), ip, "POST" if post else "GET", path, status, user)

    def _service_account(self, day: int) -> None:
        t = self.later(self.at(day, 1), 0, 120)
        self.auth(t, "login", FILE_SERVER[1], user=SERVICE_ACCOUNT, outcome="success")
        self.fw(
            self.later(t, 5, 30), "ALLOW", "TCP", FILE_SERVER[1], DB_SERVER_IP, 1433, "FW-INT-SQL"
        )
        self.auth(
            self.later(t, 1800, 3000),
            "logout",
            FILE_SERVER[1],
            user=SERVICE_ACCOUNT,
            outcome="success",
        )

    def _admin_routine(self, day: int) -> None:
        ip = ADMIN_HOST[1]
        t = self.auth(
            self.later(self.at(day, 10), 0, 5 * 3600),
            "login",
            ip,
            user=ADMIN_USER,
            outcome="success",
        )
        for _ in range(self.rng.randint(1, 2)):
            t = self.later(t, 60, 600)
            self.auth(
                t,
                self.rng.choice(("password_reset", "user_modified")),
                ip,
                user=ADMIN_USER,
                outcome="success",
                target_user=self.rng.choice(USERS),
                detail="helpdesk ticket",
            )
        self.auth(self.later(t, 300, 1800), "logout", ip, user=ADMIN_USER, outcome="success")

    def _background_noise(self, day: int) -> None:
        """Internet background radiation: scattered denies at the perimeter."""
        for _ in range(self.rng.randint(6, 14)):
            self.fw(
                self.later(self.at(day, 0), 0, 86_399),
                "DENY",
                "TCP",
                self.rng.choice(BACKGROUND_SCANNERS),
                WEB_SERVER_IP,
                self.rng.choice((22, 23, 445, 3389, 8080)),
                "FW-IN-DEFAULT-DENY",
            )

    # ---- windows security log (domain controller) ---------------------------
    def win(self, t: datetime, event_id: int, **event_data: Any) -> datetime:
        data = {k: v for k, v in event_data.items() if v is not None}
        self.ds.windows.append({"_t": t, "EventID": event_id, "EventData": data})
        return t

    # ---- linux syslog (bastion host) ------------------------------------------
    def sys(self, t: datetime, program: str, message: str, pid: int | None = None) -> datetime:
        self.ds.syslog.append({"_t": t, "program": program, "pid": pid, "message": message})
        return t

    def _sys_later(self, t: datetime, low: int, high: int) -> datetime:
        return t + timedelta(seconds=self.sys_rng.randint(low, high))

    def syslog_baseline(self) -> None:
        """Routine admin SSH sessions on weekdays, plus Internet background SSH noise.

        Uses its own random stream so adding this source leaves the other files unchanged.
        """
        rng = self.sys_rng
        for day in range(self.days):
            weekday = (self.start + timedelta(days=day)).weekday() < 5
            if weekday:
                pid = rng.randint(2000, 30000)
                t = self._sys_later(self.at(day, 10), 0, 5 * 3600)
                self.sys(
                    t,
                    "sshd",
                    f"Accepted publickey for {ADMIN_USER} from {ADMIN_HOST[1]} "
                    f"port {rng.randint(49152, 65535)} ssh2",
                    pid,
                )
                for _ in range(rng.randint(1, 3)):
                    t = self._sys_later(t, 30, 600)
                    self.sys(
                        t,
                        "sudo",
                        f"{ADMIN_USER} : TTY=pts/0 ; PWD=/home/{ADMIN_USER} ; "
                        f"USER=root ; COMMAND={rng.choice(ROUTINE_SUDO)}",
                    )
                self.sys(
                    self._sys_later(t, 300, 1800),
                    "sshd",
                    f"pam_unix(sshd:session): session closed for user {ADMIN_USER}",
                    pid,
                )
            # Internet background: single, scattered attempts against non-existent accounts.
            for _ in range(rng.randint(2, 4)):
                t = self._sys_later(self.at(day, 0), 0, 86_000)
                ip, user = rng.choice(BACKGROUND_SCANNERS), rng.choice(SSH_SCAN_USERS)
                port, pid = rng.randint(1024, 65535), rng.randint(2000, 30000)
                self.sys(t, "sshd", f"Invalid user {user} from {ip} port {port}", pid)
                self.sys(
                    self._sys_later(t, 1, 3),
                    "sshd",
                    f"Failed password for invalid user {user} from {ip} port {port} ssh2",
                    pid,
                )

    def ssh_compromise(self, day: int = 5) -> None:
        """S9: SSH brute force that succeeds, then privilege escalation and persistence."""
        rng = self.sys_rng
        ip, user, t, times = "198.51.100.200", "deploy", self.at(day, 23, 5), []
        pid = rng.randint(2000, 30000)
        for _ in range(12):
            t = self._sys_later(t, 10, 25)
            times.append(
                self.sys(
                    t,
                    "sshd",
                    f"Failed password for {user} from {ip} port {rng.randint(1024, 65535)} ssh2",
                    pid,
                )
            )
        t = self._sys_later(t, 20, 60)
        times.append(
            self.sys(
                t,
                "sshd",
                f"Accepted password for {user} from {ip} port {rng.randint(1024, 65535)} ssh2",
                pid,
            )
        )
        prefix = f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND="
        t = self._sys_later(t, 60, 180)
        times.append(self.sys(t, "sudo", prefix + f"/usr/sbin/usermod -aG sudo {user}"))
        t = self._sys_later(t, 30, 90)
        times.append(self.sys(t, "sudo", prefix + "/usr/sbin/useradd -m -s /bin/bash sysupdate"))
        times.append(
            self.sys(
                self._sys_later(t, 600, 1200),
                "sshd",
                f"pam_unix(sshd:session): session closed for user {user}",
                pid,
            )
        )
        self.scenario(
            "S9",
            "SSH brute force, then privilege escalation",
            "Twelve failed SSH passwords for one account from an external IP, a successful "
            "login, then sudo to join the sudo group and create a new account (Saturday night).",
            times,
            source_ip=ip,
            users=[user, "sysupdate"],
            expected_signal="brute force, failures followed by success, privileged changes",
        )

    def windows_mirror(self) -> None:
        """Mirror baseline authentication on the domain controller.

        In a real network the same logon is seen by several sources (the application
        and the domain controller). Mirroring the *baseline* only keeps every injected
        scenario confined to the source that carries it.
        """
        admin_ids = {"password_reset": 4724, "user_modified": 4738}
        for e in list(self.ds.auth):
            t = e["_t"] + timedelta(seconds=self.win_rng.randint(1, 3))
            user, ip = e.get("user"), e.get("src_ip")
            if e["action"] == "login":
                logon_type = 5 if user == SERVICE_ACCOUNT else 3
                if e.get("outcome") == "success":
                    self.win(
                        t,
                        4624,
                        TargetUserName=user,
                        TargetDomainName="CORP",
                        IpAddress=ip,
                        LogonType=logon_type,
                    )
                else:
                    self.win(
                        t,
                        4625,
                        TargetUserName=user,
                        TargetDomainName="CORP",
                        IpAddress=ip,
                        LogonType=logon_type,
                        Status="0xC000006D",
                        SubStatus="0xC000006A",
                    )
            elif e["action"] == "logout":
                self.win(t, 4634, TargetUserName=user, TargetDomainName="CORP", LogonType=3)
            elif e["action"] in admin_ids:
                self.win(
                    t,
                    admin_ids[e["action"]],
                    SubjectUserName=user,
                    TargetUserName=e.get("target_user"),
                    TargetDomainName="CORP",
                )

    # ---- injected scenarios --------------------------------------------------
    def scenarios(self) -> None:
        self._web_scan(day=0)
        self._brute_force(day=1)
        self._password_spray(day=2)
        self._unusual_login_time(day=3)
        self._deny_then_success(day=3)
        self._off_hours_admin(day=4)
        self._access_denied_anomaly(day=4)
        self._rdp_failures_then_success(day=4)

    def _web_scan(self, day: int) -> None:
        ip, t, times = "203.0.113.99", self.at(day, 11, 20), []
        self.fw(t, "ALLOW", "TCP", ip, WEB_SERVER_IP, 443, "FW-IN-WEB")
        paths = list(SCAN_PATHS)
        self.rng.shuffle(paths)
        for path in paths:
            t = self.later(t, 2, 6)
            status = 403 if path.startswith(("/admin", "/server-status", "/actuator/env")) else 404
            self.web(t, ip, "GET", path, status, ua=SCANNER_UA)
            times.append(t)
        self.scenario(
            "S5",
            "Web path enumeration",
            f"{len(paths)} distinct non-existent or forbidden paths requested in minutes.",
            times,
            source_ip=ip,
            expected_signal="repeated access to different resources",
        )

    def _brute_force(self, day: int) -> None:
        ip, user, t, times = "203.0.113.45", SERVICE_ACCOUNT, self.at(day, 2, 14, 7), []
        for attempt in range(1, 41):
            t = self.later(t, 5, 15)
            detail = "invalid password" if attempt <= 10 else "account locked"
            times.append(self.auth(t, "login", ip, user=user, outcome="failure", detail=detail))
            if attempt == 10:
                t = self.later(t, 1, 2)
                times.append(
                    self.auth(
                        t, "account_lockout", ip, user=user, detail="lockout threshold exceeded"
                    )
                )
        self.scenario(
            "S1",
            "Brute force against a single account",
            "40 failed logins against one account from one external IP; lockout after 10.",
            times,
            source_ip=ip,
            users=[user],
            expected_signal="repeated failed authentication",
        )

    def _password_spray(self, day: int) -> None:
        ip, t, times = "198.51.100.23", self.at(day, 14, 5), []
        targets = [*self.rng.sample(USERS, 12), "admin", "guest", "test"]
        self.rng.shuffle(targets)
        for user in targets:
            for _ in range(2 if self.rng.random() < 0.5 else 1):
                t = self.later(t, 20, 90)
                detail = "invalid password" if user in USERS else "unknown user"
                times.append(self.auth(t, "login", ip, user=user, outcome="failure", detail=detail))
        self.scenario(
            "S2",
            "Password spraying",
            "A few failed logins each against many different accounts from one IP.",
            times,
            source_ip=ip,
            users=sorted(targets),
            expected_signal="multiple account failures from the same source IP",
        )

    def _unusual_login_time(self, day: int) -> None:
        user = "ece.demir"
        ip = WORKSTATION_IP[user]
        t = self.auth(
            self.later(self.at(day, 3, 5), 0, 60), "login", ip, user=user, outcome="success"
        )
        end = self.auth(self.later(t, 1200, 1800), "logout", ip, user=user, outcome="success")
        self.scenario(
            "S6",
            "Login outside the user's normal hours",
            "Successful login at ~03:00 UTC by a user who normally logs in 08:30-09:30.",
            [t, end],
            source_ip=ip,
            users=[user],
            expected_signal="unusual login time",
        )

    def _deny_then_success(self, day: int) -> None:
        ip, user, t, times = "192.0.2.77", "deniz.kaya", self.at(day, 22, 30), []
        for port in (22, 3389, 445, 22, 3389, 5985, 22, 445):
            t = self.later(t, 20, 60)
            self.fw(t, "DENY", "TCP", ip, AUTH_SERVER[1], port, "FW-IN-DEFAULT-DENY")
            times.append(t)
        t = self.later(t, 180, 300)
        times.append(
            self.auth(t, "login", ip, user=user, outcome="success", detail="remote access")
        )
        self.fw(self.later(t, 1, 5), "ALLOW", "TCP", ip, AUTH_SERVER[1], 443, "FW-IN-VPN")
        self.scenario(
            "S3",
            "Denied probes followed by successful login",
            "Firewall denies from an external IP, then a successful login from the same IP.",
            times,
            source_ip=ip,
            users=[user],
            expected_signal="access denial followed by successful authentication",
        )

    def _off_hours_admin(self, day: int) -> None:
        ip, t = ADMIN_HOST[1], self.at(day, 3, 40)
        times = [self.auth(t, "login", ip, user=ADMIN_USER, outcome="success")]
        for action, detail in (
            ("user_created", None),
            ("privilege_change", "added to group: Domain Admins"),
            ("password_reset", None),
        ):
            t = self.later(t, 45, 180)
            times.append(
                self.auth(
                    t,
                    action,
                    ip,
                    user=ADMIN_USER,
                    outcome="success",
                    target_user="tmp.support",
                    detail=detail,
                )
            )
        times.append(
            self.auth(self.later(t, 120, 300), "logout", ip, user=ADMIN_USER, outcome="success")
        )
        self.scenario(
            "S4",
            "Off-hours administrative activity",
            "New account created and added to a privileged group at ~03:40 UTC.",
            times,
            source_ip=ip,
            users=[ADMIN_USER, "tmp.support"],
            expected_signal="unusual administrative activity",
        )

    def _access_denied_anomaly(self, day: int) -> None:
        user = "mert.aksoy"
        ip, t, times = WORKSTATION_IP[user], self.at(day, 15, 10), []
        for _ in range(25):
            t = self.later(t, 10, 40)
            self.web(t, ip, "GET", self.rng.choice(ADMIN_PATHS), 403, user)
            times.append(t)
        self.scenario(
            "S7",
            "Repeated access denials for one user",
            "25 HTTP 403 responses on admin pages for a regular user within minutes.",
            times,
            source_ip=ip,
            users=[user],
            expected_signal="access denial anomaly",
        )

    def _rdp_failures_then_success(self, day: int) -> None:
        ip, user, t, times = "203.0.113.77", "selin.aydin", self.at(day, 19, 50), []
        self.fw(t, "ALLOW", "TCP", ip, AUTH_SERVER[1], 3389, "FW-IN-RDP-EXCEPTION")
        for _ in range(6):
            t = self.later(t, 20, 60)
            times.append(
                self.win(
                    t,
                    4625,
                    TargetUserName=user,
                    TargetDomainName="CORP",
                    IpAddress=ip,
                    LogonType=10,
                    Status="0xC000006D",
                    SubStatus="0xC000006A",
                )
            )
        t = self.later(t, 30, 90)
        times.append(
            self.win(
                t, 4624, TargetUserName=user, TargetDomainName="CORP", IpAddress=ip, LogonType=10
            )
        )
        self.win(
            self.later(t, 1200, 1800),
            4634,
            TargetUserName=user,
            TargetDomainName="CORP",
            LogonType=10,
        )
        self.scenario(
            "S8",
            "Failed RDP logins followed by success",
            "Six failed Remote Desktop logons from an external IP, then a successful one, "
            "seen only in the Windows Security log.",
            times,
            source_ip=ip,
            users=[user],
            expected_signal="failed logins followed by successful login",
        )


def generate_dataset(
    seed: int = DEFAULT_SEED, start: datetime = DEFAULT_START, days: int = DEFAULT_DAYS
) -> SyntheticDataset:
    if start.tzinfo is None:
        raise ValueError("start must be timezone-aware")
    if days < 6:
        raise ValueError("days must be >= 6 so every scenario fits in the window")
    gen = _Generator(seed, start.astimezone(UTC), days)
    gen.baseline()
    gen.windows_mirror()
    gen.scenarios()
    gen.syslog_baseline()
    gen.ssh_compromise()
    for events in (gen.ds.auth, gen.ds.firewall, gen.ds.web, gen.ds.windows, gen.ds.syslog):
        events.sort(key=lambda e: e["_t"])
    gen.ds.scenarios.sort(key=lambda s: s["id"])
    return gen.ds


def write_dataset(dataset: SyntheticDataset, out_dir: Path) -> dict[str, Path]:
    """Write each source in its native format. Returns ``{name: path}``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "auth": out_dir / "auth.jsonl",
        "firewall": out_dir / "firewall.csv",
        "web": out_dir / "web_access.json",
        "windows": out_dir / "windows_security.jsonl",
        "syslog": out_dir / "linux_auth.log",
        "auth_invalid": out_dir / "auth_invalid.jsonl",
        "scenarios": out_dir / "scenarios.json",
    }

    with paths["auth"].open("w", encoding="utf-8", newline="\n") as fh:
        for e in dataset.auth:
            record = {"ts": e["_t"].strftime("%Y-%m-%dT%H:%M:%SZ")}
            record.update({k: v for k, v in e.items() if k != "_t"})
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    with paths["firewall"].open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIREWALL_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for e in dataset.firewall:
            # This firewall logs naive timestamps (no offset); the device clock is UTC.
            writer.writerow(
                {
                    "timestamp": e["_t"].strftime("%Y-%m-%d %H:%M:%S"),
                    **{k: v for k, v in e.items() if k != "_t"},
                }
            )

    web_doc = {
        "log_source": "web-gateway",
        "synthetic": True,
        "events": [
            {
                "time": e["_t"].astimezone(WEB_LOCAL_TZ).isoformat(timespec="seconds"),
                **{k: v for k, v in e.items() if k != "_t"},
            }
            for e in dataset.web
        ],
    }
    paths["web"].write_text(
        json.dumps(web_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    with paths["windows"].open("w", encoding="utf-8", newline="\n") as fh:
        for e in dataset.windows:
            stamp = e["_t"].isoformat(timespec="milliseconds").replace("+00:00", "Z")
            record = {
                "TimeCreated": stamp,
                "EventID": e["EventID"],
                "Channel": "Security",
                "Computer": WINDOWS_DC,
                "EventData": e["EventData"],
            }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    with paths["syslog"].open("w", encoding="utf-8", newline="\n") as fh:
        for e in dataset.syslog:
            # rsyslog high-precision format: ISO 8601 with microseconds and offset.
            stamp = e["_t"].isoformat(timespec="microseconds")
            tag = f"{e['program']}[{e['pid']}]" if e["pid"] else e["program"]
            fh.write(f"{stamp} {BASTION_HOST} {tag}: {e['message']}\n")

    paths["auth_invalid"].write_text(
        "\n".join(INVALID_AUTH_LINES) + "\n", encoding="utf-8", newline="\n"
    )

    scenario_doc = {
        "note": "Ground truth for testing. Not visible to the detection engine.",
        "scenarios": dataset.scenarios,
    }
    paths["scenarios"].write_text(
        json.dumps(scenario_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return paths
