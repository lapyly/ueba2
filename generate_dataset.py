"""Synthetic UEBA dataset generator for SOC PoC.
+
+Generates authentication, network and file activity logs with labelled anomalies
+covering multiple UEBA scenarios. Output is produced in NDJSON format and sized
+close to a configurable target using an automatic scaling mechanism.
+"""
from __future__ import annotations

import argparse
import json
import random
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

rom zoneinfo import ZoneInfo

# ----------------------------------------------------------------------------
# Constants and configuration
# ----------------------------------------------------------------------------

TZ = ZoneInfo("America/Argentina/Buenos_Aires")
DEFAULT_SEED = 1337
BASE_DAILY_COUNTS = {
    "auth": 50_000,
    "net": 300_000,
    "files": 5_000,
}
BASE_ROLES = {
    "admin": 12,
    "finanzas": 32,
    "ventas": 60,
    "IT": 36,
    "soporte": 40,
}
AUTH_METHODS = ["kerberos", "ldap", "oauth"]
DEVICES = ["desktop", "laptop", "mobile"]
AUTH_ACTIONS = ["login", "logout"]
AUTH_RESULTS = ["success", "failure"]
NETWORK_PROTOCOLS = ["TCP", "UDP", "ICMP"]
NETWORK_APPS = ["http", "https", "rdp", "smb", "dns", "smtp", "ssh", "custom"]
FILE_ACTIONS = ["read", "write", "copy", "upload", "email"]
FILE_MIMES = [
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "text/csv",
    "application/zip",
    "application/json",
    "image/png",
]
GEO_NORMAL = [
    ("AR", "Buenos Aires"),
    ("AR", "Córdoba"),
    ("AR", "Rosario"),
    ("AR", "Mendoza"),
    ("UY", "Montevideo"),
    ("CL", "Santiago"),
]
GEO_REMOTE = [
    ("US", "New York"),
    ("ES", "Madrid"),
    ("NL", "Amsterdam"),
    ("JP", "Tokyo"),
]

NOISE_PROBABILITY = 0.02
MAX_NOISE_OFFSET_MINUTES = 3

# ----------------------------------------------------------------------------
# Data classes
# ----------------------------------------------------------------------------


@dataclass
class User:
    user_id: str
    role: str
    workstation: str
    device: str


@dataclass
class Session:
    user: str
    role: str
    host: str
    src_ip: str
    start: datetime
    end: datetime


@dataclass
class Context:
    users: List[User]
    user_map: Dict[str, User]
    host_ips: Dict[str, str]
    servers: List[str]
    beacon_hosts: List[str]
    beacon_destinations: Dict[str, str]
    user_roles: Dict[str, str]


# ----------------------------------------------------------------------------
# Helper functions
# ----------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Synthetic UEBA dataset generator")
    parser.add_argument("--start-date", type=str, default=None,
                        help="Fecha inicial en formato YYYY-MM-DD (default: hoy-14 días)")
    parser.add_argument("--days", type=int, default=14, help="Cantidad de días consecutivos")
    parser.add_argument("--target-mb", type=float, default=300.0, help="Tamaño objetivo total en MB")
    parser.add_argument("--scale", type=str, default="auto",
                        help="Factor de escala (auto para ajustar a objetivo)")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Semilla de aleatoriedad")
    parser.add_argument("--outdir", type=str, default="./", help="Directorio de salida")
    return parser.parse_args()


def determine_start_date(days: int, start_date_str: Optional[str]) -> datetime:
    if start_date_str:
        return datetime.strptime(start_date_str, "%Y-%m-%d").replace(tzinfo=TZ)
    today = datetime.now(tz=TZ).replace(hour=0, minute=0, second=0, microsecond=0)
    return today - timedelta(days=days)


def setup_random(seed: int) -> random.Random:
    rng = random.Random(seed)
    return rng


def build_hosts(rng: random.Random) -> Tuple[List[str], List[str], Dict[str, str]]:
    workstations = [f"ws-{i:04d}" for i in range(1, 201)]
    servers = [f"srv-{i:03d}" for i in range(1, 21)]
    all_hosts = workstations + servers

    host_ips: Dict[str, str] = {}
    base_ip = 10 << 24
    for idx, host in enumerate(all_hosts, start=1):
        octet2 = (idx // 65536) % 256
        octet3 = (idx // 256) % 256
        octet4 = idx % 256
        host_ips[host] = f"10.{octet2}.{octet3}.{octet4}"
    return workstations, servers, host_ips


def assign_users(rng: random.Random, workstations: List[str]) -> List[User]:
    users: List[User] = []
    ws_pool = workstations.copy()
    rng.shuffle(ws_pool)
    idx = 0
    for role, count in BASE_ROLES.items():
        for _ in range(count):
            idx += 1
            user_id = f"u{idx:04d}"
            workstation = ws_pool[(idx - 1) % len(ws_pool)]
            device = rng.choice(DEVICES if role != "IT" else ["desktop", "laptop"])
            users.append(User(user_id=user_id, role=role, workstation=workstation, device=device))
    return users


def build_context(rng: random.Random) -> Context:
    workstations, servers, host_ips = build_hosts(rng)
    users = assign_users(rng, workstations)
    user_map = {u.user_id: u for u in users}
    user_roles = {u.user_id: u.role for u in users}
    beacon_hosts = rng.sample(workstations, 10)
    beacon_destinations = {
        host: f"198.51.100.{50 + idx}" for idx, host in enumerate(beacon_hosts, start=1)
    }
    return Context(
        users=users,
        user_map=user_map,
        host_ips=host_ips,
        servers=servers,
        beacon_hosts=beacon_hosts,
        beacon_destinations=beacon_destinations,
        user_roles=user_roles,
    )


def estimate_event_sizes() -> Dict[str, float]:
    sample_auth = {
        "@timestamp": "2025-01-01T00:00:00-03:00",
        "user": "u0001",
        "src_ip": "10.0.0.1",
        "host": "ws-0001",
        "action": "login",
        "result": "success",
        "method": "kerberos",
        "geo": "AR/Buenos Aires",
        "device": "laptop",
        "label": "normal",
        "anomaly_type": None,
    }
    sample_net = {
        "@timestamp": "2025-01-01T00:00:00-03:00",
        "user": "u0001",
        "host": "ws-0001",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.1.10",
        "src_port": 12345,
        "dst_port": 80,
        "protocol": "TCP",
        "bytes_in": 2048,
        "bytes_out": 1024,
        "outcome": "allowed",
        "app": "https",
        "label": "normal",
        "anomaly_type": None,
    }
    sample_file = {
        "@timestamp": "2025-01-01T00:00:00-03:00",
        "user": "u0001",
        "host": "ws-0001",
        "file_path": "/home/u0001/report.docx",
        "mime": "application/pdf",
        "bytes": 102400,
        "action": "read",
        "dst_ip": "10.0.0.10",
        "label": "normal",
        "anomaly_type": None,
    }
    sizes = {
        "auth": len(json.dumps(sample_auth, separators=(",", ":"))) + 1,
        "net": len(json.dumps(sample_net, separators=(",", ":"))) + 1,
        "files": len(json.dumps(sample_file, separators=(",", ":"))) + 1,
    }
    return sizes


def determine_scale(days: int, target_mb: float, scale_arg: str) -> float:
    if scale_arg != "auto":
        try:
            scale = float(scale_arg)
            if scale <= 0:
                raise ValueError
            return scale
        except ValueError as exc:
            raise SystemExit(f"--scale debe ser 'auto' o un número positivo: {scale_arg}") from exc

    sizes = estimate_event_sizes()
    target_bytes = target_mb * 1024 * 1024
    scale = 1.0
    for _ in range(4):
        estimated_total = 0.0
        for log_type, base in BASE_DAILY_COUNTS.items():
            estimated_total += sizes[log_type] * base * days * scale
        if estimated_total <= 0:
            break
        adjustment = target_bytes / estimated_total
        scale *= adjustment
        if abs(estimated_total - target_bytes) / target_bytes < 0.1:
            break
    return scale


def round_counts(days: int, scale: float) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for key, base in BASE_DAILY_COUNTS.items():
        per_day = max(1, int(round(base * scale)))
        counts[key] = per_day
    return counts


def isoformat(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def working_window(role: str) -> Tuple[int, int]:
    if role == "admin":
        return 7, 21
    return 8, 19


def random_time_within_day(rng: random.Random, day_start: datetime) -> datetime:
    seconds = rng.randint(0, 86399)
    return day_start + timedelta(seconds=seconds)


def clamp(value: float, min_value: float, max_value: float) -> float:
    return max(min_value, min(value, max_value))


def maybe_apply_noise(rng: random.Random, event: Dict[str, object], event_type: str) -> None:
    if rng.random() < NOISE_PROBABILITY:
        # Slight timestamp offset
        offset_minutes = rng.randint(-MAX_NOISE_OFFSET_MINUTES, MAX_NOISE_OFFSET_MINUTES)
        if offset_minutes != 0:
            dt = datetime.fromisoformat(str(event["@timestamp"]))
            dt += timedelta(minutes=offset_minutes)
            event["@timestamp"] = isoformat(dt)
    if rng.random() < NOISE_PROBABILITY:
        removable_fields = {
            "auth": ["geo", "device"],
            "net": ["app", "user"],
            "files": ["mime", "dst_ip", "dst_service"],
        }
        candidates = [field for field in removable_fields.get(event_type, []) if field in event]
        if candidates:
            field = rng.choice(candidates)
            event.pop(field, None)


# ----------------------------------------------------------------------------
# Session and anomaly planning
# ----------------------------------------------------------------------------


def generate_sessions_for_day(
    context: Context,
    day_start: datetime,
    rng: random.Random,
) -> List[Session]:
    sessions: List[Session] = []
    for user in context.users:
        start_hour, end_hour = working_window(user.role)
        start_offset = rng.randint(-30, 45)  # minutes around start
        duration_hours = clamp(rng.normalvariate(8.5, 1.0), 6.0, 11.0)
        start_time = day_start + timedelta(hours=start_hour) + timedelta(minutes=start_offset)
        end_time = start_time + timedelta(hours=duration_hours)
        end_time = min(end_time, day_start + timedelta(hours=23, minutes=59))
        sessions.append(
            Session(
                user=user.user_id,
                role=user.role,
                host=user.workstation,
                src_ip=context.host_ips[user.workstation],
                start=start_time,
                end=end_time,
            )
        )
    return sessions


def plan_off_hours_auth(
    context: Context,
    sessions: List[Session],
    day_start: datetime,
    rng: random.Random,
    count: int,
) -> List[Dict[str, object]]:
    events: List[Dict[str, object]] = []
    for _ in range(count):
        session = rng.choice(sessions)
        start_hour, end_hour = working_window(session.role)
        if rng.random() < 0.5:
            hour = rng.randint(0, start_hour - 1 if start_hour > 0 else 1)
        else:
            hour = rng.randint(end_hour + 1, 23)
        minute = rng.randint(0, 59)
        timestamp = day_start + timedelta(hours=hour, minutes=minute)
        country, city = rng.choice(GEO_NORMAL)
        event = {
            "@timestamp": isoformat(timestamp),
            "user": session.user,
            "src_ip": session.src_ip,
            "host": session.host,
            "action": "login",
            "result": "success",
            "method": rng.choice(AUTH_METHODS),
            "geo": f"{country}/{city}",
            "device": context.user_map[session.user].device,
            "label": "anomaly",
            "anomaly_type": "off_hours",
        }
        events.append(event)
    return events


def plan_brute_force_auth(
    context: Context,
    sessions: List[Session],
    day_start: datetime,
    rng: random.Random,
    campaigns: int,
) -> List[Dict[str, object]]:
    events: List[Dict[str, object]] = []
    for _ in range(campaigns):
        session = rng.choice(sessions)
        base_time = day_start + timedelta(hours=rng.randint(5, 22), minutes=rng.randint(0, 59))
        src_ip = f"10.{rng.randint(200, 254)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for attempt in range(6):
            timestamp = base_time + timedelta(seconds=attempt * 20)
            event = {
                "@timestamp": isoformat(timestamp),
                "user": session.user,
                "src_ip": src_ip,
                "host": session.host,
                "action": "login",
                "result": "failure",
                "method": rng.choice(AUTH_METHODS),
                "geo": "AR/Buenos Aires",
                "device": context.user_map[session.user].device,
                "label": "anomaly",
                "anomaly_type": "brute_force",
            }
            events.append(event)
        success_time = base_time + timedelta(seconds=6 * 20)
        success_event = {
            "@timestamp": isoformat(success_time),
            "user": session.user,
            "src_ip": src_ip,
            "host": session.host,
            "action": "login",
            "result": "success",
            "method": rng.choice(AUTH_METHODS),
            "geo": "AR/Buenos Aires",
            "device": context.user_map[session.user].device,
            "label": "anomaly",
            "anomaly_type": "brute_force",
        }
        events.append(success_event)
    return events


def plan_impossible_travel(
    context: Context,
    sessions: List[Session],
    day_start: datetime,
    rng: random.Random,
    cases: int,
) -> List[Dict[str, object]]:
    events: List[Dict[str, object]] = []
    for _ in range(cases):
        session = rng.choice(sessions)
        first_time = day_start + timedelta(hours=rng.randint(8, 17), minutes=rng.randint(0, 59))
        second_time = first_time + timedelta(minutes=rng.randint(5, 45))
        geo1 = rng.choice(GEO_NORMAL)
        geo2 = rng.choice(GEO_REMOTE)
        first_event = {
            "@timestamp": isoformat(first_time),
            "user": session.user,
            "src_ip": session.src_ip,
            "host": session.host,
            "action": "login",
            "result": "success",
            "method": rng.choice(AUTH_METHODS),
            "geo": f"{geo1[0]}/{geo1[1]}",
            "device": context.user_map[session.user].device,
            "label": "anomaly",
            "anomaly_type": "impossible_travel",
        }
        second_event = {
            "@timestamp": isoformat(second_time),
            "user": session.user,
            "src_ip": f"10.{rng.randint(150, 199)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
            "host": session.host,
            "action": "login",
            "result": "success",
            "method": rng.choice(AUTH_METHODS),
            "geo": f"{geo2[0]}/{geo2[1]}",
            "device": context.user_map[session.user].device,
            "label": "anomaly",
            "anomaly_type": "impossible_travel",
        }
        events.extend([first_event, second_event])
    return events


def plan_lateral_movement(
    context: Context,
    sessions: List[Session],
    day_start: datetime,
    rng: random.Random,
    count: int,
) -> List[Dict[str, object]]:
    events: List[Dict[str, object]] = []
    for _ in range(count):
        session = rng.choice(sessions)
        target_host = rng.choice(context.servers)
        timestamp = day_start + timedelta(hours=rng.randint(9, 20), minutes=rng.randint(0, 59))
        event = {
            "@timestamp": isoformat(timestamp),
            "user": session.user,
            "host": session.host,
            "src_ip": session.src_ip,
            "dst_ip": context.host_ips[target_host],
            "src_port": rng.randint(1000, 65000),
            "dst_port": rng.choice([3389, 445]),
            "protocol": "TCP",
            "bytes_in": rng.randint(1024, 4096),
            "bytes_out": rng.randint(2048, 8192),
            "outcome": "allowed",
            "app": rng.choice(["rdp", "smb"]),
            "label": "anomaly",
            "anomaly_type": "lateral_movement",
        }
        events.append(event)
    return events


def plan_beaconing(
    context: Context,
    day_start: datetime,
    rng: random.Random,
) -> List[Dict[str, object]]:
    events: List[Dict[str, object]] = []
    for host in context.beacon_hosts:
       user_candidates = [u for u in context.users if u.workstation == host]
        if not user_candidates:
            continue
        user = user_candidates[0]
        dst_ip = context.beacon_destinations[host]
        base_time = day_start + timedelta(minutes=rng.randint(0, 30))
        for interval in range(0, 24, 2):
            timestamp = base_time + timedelta(hours=interval) + timedelta(minutes=rng.randint(0, 5))
            event = {
                "@timestamp": isoformat(timestamp),
                "user": user.user_id,
                "host": host,
                "src_ip": context.host_ips[host],
                "dst_ip": dst_ip,
                "src_port": rng.randint(1000, 65000),
                "dst_port": 443,
                "protocol": "TCP",
                "bytes_in": rng.randint(100, 400),
                "bytes_out": rng.randint(100, 400),
+                "outcome": "allowed",
                "app": "https",
                "label": "anomaly",
                "anomaly_type": "beaconing",
            }
            events.append(event)
+    return events


def plan_exfiltration(
    context: Context,
    sessions: List[Session],
+    day_start: datetime,
    rng: random.Random,
    count: int,
) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    net_events: List[Dict[str, object]] = []
+    file_events: List[Dict[str, object]] = []
+    for _ in range(count):
+        session = rng.choice(sessions)
+        timestamp = day_start + timedelta(hours=rng.randint(15, 22), minutes=rng.randint(0, 59))
+        dst_ip = f"203.0.113.{rng.randint(10, 200)}"
+        bytes_out = rng.randint(50_000_000, 150_000_000)
+        net_event = {
+            "@timestamp": isoformat(timestamp + timedelta(minutes=5)),
+            "user": session.user,
+            "host": session.host,
+            "src_ip": session.src_ip,
+            "dst_ip": dst_ip,
+            "src_port": rng.randint(2000, 65000),
+            "dst_port": rng.choice([443, 8443]),
+            "protocol": "TCP",
+            "bytes_in": rng.randint(1_000_000, 5_000_000),
+            "bytes_out": bytes_out,
+            "outcome": "allowed",
+            "app": "https",
+            "label": "anomaly",
+            "anomaly_type": "exfiltration",
+        }
+        net_events.append(net_event)
+
+        file_event = {
+            "@timestamp": isoformat(timestamp),
+            "user": session.user,
+            "host": session.host,
+            "file_path": f"/home/{session.user}/projects/archive_{rng.randint(100,999)}.zip",
+            "mime": "application/zip",
+            "bytes": bytes_out,
+            "action": "upload",
+            "dst_service": "cloud-storage",
+            "label": "anomaly",
+            "anomaly_type": "exfiltration",
+        }
+        file_events.append(file_event)
+
+        # Preceding large read event (normal)
+        read_event = {
+            "@timestamp": isoformat(timestamp - timedelta(minutes=10)),
+            "user": session.user,
+            "host": session.host,
+            "file_path": f"/home/{session.user}/sensitive/report_{rng.randint(100,999)}.pdf",
+            "mime": "application/pdf",
+            "bytes": rng.randint(20_000_000, 80_000_000),
+            "action": "read",
+            "dst_ip": context.host_ips.get(session.host, session.src_ip),
+            "label": "normal",
+            "anomaly_type": None,
+        }
+        file_events.append(read_event)
+    return net_events, file_events
+
+
+def plan_privilege_misuse(
+    context: Context,
+    sessions: List[Session],
+    day_start: datetime,
+    rng: random.Random,
+    count: int,
+) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
+    admin_sessions = [s for s in sessions if context.user_roles[s.user] == "admin"]
+    if not admin_sessions:
+        return [], []
+    net_events: List[Dict[str, object]] = []
+    file_events: List[Dict[str, object]] = []
+    for _ in range(count):
+        session = rng.choice(admin_sessions)
+        timestamp = day_start + timedelta(hours=rng.choice([5, 23]), minutes=rng.randint(0, 59))
+        target_host = rng.choice(context.servers)
+        net_event = {
+            "@timestamp": isoformat(timestamp),
+            "user": session.user,
+            "host": session.host,
+            "src_ip": session.src_ip,
+            "dst_ip": context.host_ips[target_host],
+            "src_port": rng.randint(2000, 65000),
+            "dst_port": rng.choice([22, 3306, 1521]),
+            "protocol": "TCP",
+            "bytes_in": rng.randint(5_000, 50_000),
+            "bytes_out": rng.randint(20_000, 200_000),
+            "outcome": "allowed",
+            "app": rng.choice(["ssh", "custom"]),
+            "label": "anomaly",
+            "anomaly_type": "privilege_misuse",
+        }
+        net_events.append(net_event)
+
+        file_event = {
+            "@timestamp": isoformat(timestamp + timedelta(minutes=3)),
+            "user": session.user,
+            "host": session.host,
+            "file_path": f"/srv/{target_host}/conf/privileged_{rng.randint(100,999)}.cfg",
+            "mime": "application/json",
+            "bytes": rng.randint(500_000, 5_000_000),
+            "action": "write",
+            "dst_ip": context.host_ips[target_host],
+            "label": "anomaly",
+            "anomaly_type": "privilege_misuse",
+        }
+        file_events.append(file_event)
+    return net_events, file_events
+
+
+# ----------------------------------------------------------------------------
+# Normal event generators
+# ----------------------------------------------------------------------------
+
+
+def make_login_event(
+    context: Context,
+    session: Session,
+    timestamp: datetime,
+    result: str,
+    rng: random.Random,
+) -> Dict[str, object]:
+    user = context.user_map[session.user]
+    return {
+        "@timestamp": isoformat(timestamp),
+        "user": session.user,
+        "src_ip": session.src_ip,
+        "host": session.host,
+        "action": "login",
+        "result": result,
+        "method": rng.choice(AUTH_METHODS),
+        "geo": "AR/Buenos Aires",
+        "device": user.device,
+        "label": "normal",
+        "anomaly_type": None,
+    }
+
+def make_logout_event(
+    context: Context,
+    session: Session,
+    timestamp: datetime,
+    rng: random.Random,
+) -> Dict[str, object]:
+    user = context.user_map[session.user]
+    return {
+        "@timestamp": isoformat(timestamp),
+        "user": session.user,
+        "src_ip": session.src_ip,
+        "host": session.host,
+        "action": "logout",
+        "result": "success",
+        "method": rng.choice(AUTH_METHODS),
+        "geo": "AR/Buenos Aires",
+        "device": user.device,
+        "label": "normal",
+        "anomaly_type": None,
+    }
+
+
+def random_time_in_session(session: Session, rng: random.Random) -> datetime:
+    delta = session.end - session.start
+    seconds = max(1, int(delta.total_seconds()))
+    offset = rng.randint(0, max(0, seconds))
+    return session.start + timedelta(seconds=offset)
+
+
+def choose_app_details(rng: random.Random) -> Tuple[str, str, int]:
+    app = rng.choice(NETWORK_APPS)
+    if app == "http":
+        protocol = "TCP"
+        port = rng.choice([80, 8080, 8000])
+    elif app == "https":
+        protocol = "TCP"
+        port = rng.choice([443, 8443])
+    elif app == "rdp":
+        protocol = "TCP"
+        port = 3389
+    elif app == "smb":
+        protocol = "TCP"
+        port = 445
+    elif app == "dns":
+        protocol = "UDP"
+        port = 53
+    elif app == "smtp":
+        protocol = "TCP"
+        port = 25
+    elif app == "ssh":
+        protocol = "TCP"
+        port = 22
+    else:
+        protocol = rng.choice(NETWORK_PROTOCOLS)
+        port = rng.randint(1024, 65535)
+    return app, protocol, port
+
+
+def random_file_path(user: str, rng: random.Random) -> Tuple[str, str]:
+    folders = ["docs", "reports", "finance", "sales", "it", "support", "projects"]
+    extensions = {
+        "application/pdf": "pdf",
+        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
+        "text/csv": "csv",
+        "application/zip": "zip",
+        "application/json": "json",
+        "image/png": "png",
+    }
+    mime = rng.choice(FILE_MIMES)
+    ext = extensions[mime]
+    folder = rng.choice(folders)
+    name = f"file_{rng.randint(1000, 9999)}.{ext}"
+    return f"/home/{user}/{folder}/{name}", mime
+
+
+def generate_normal_auth_event(
+    context: Context,
+    sessions: List[Session],
+    day_start: datetime,
+    rng: random.Random,
+) -> Dict[str, object]:
+    if rng.random() < 0.7:
+        session = rng.choice(sessions)
+        timestamp = random_time_in_session(session, rng)
+        result = "success"
+        action = "login"
+        device = context.user_map[session.user].device
+        geo_country, geo_city = rng.choices(GEO_NORMAL, weights=[0.5, 0.15, 0.15, 0.1, 0.05, 0.05])[0]
+        geo = f"{geo_country}/{geo_city}"
+        method = rng.choice(AUTH_METHODS)
+        event = {
+            "@timestamp": isoformat(timestamp),
+            "user": session.user,
+            "src_ip": session.src_ip,
+            "host": session.host,
+            "action": action,
+            "result": result,
+            "method": method,
+            "geo": geo,
+            "device": device,
+            "label": "normal",
+            "anomaly_type": None,
+        }
+        return event
+    elif rng.random() < 0.5:
+        session = rng.choice(sessions)
+        timestamp = session.end - timedelta(minutes=rng.randint(0, 30))
+        device = context.user_map[session.user].device
+        event = {
+            "@timestamp": isoformat(timestamp),
+            "user": session.user,
+            "src_ip": session.src_ip,
+            "host": session.host,
+            "action": "logout",
+            "result": "success",
+            "method": rng.choice(AUTH_METHODS),
+            "geo": "AR/Buenos Aires",
+            "device": device,
+            "label": "normal",
+            "anomaly_type": None,
+        }
+        return event
+    else:
+        user = rng.choice(context.users)
+        timestamp = random_time_within_day(rng, day_start)
+        event = {
+            "@timestamp": isoformat(timestamp),
+            "user": user.user_id,
+            "src_ip": f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
+            "host": user.workstation,
+            "action": "login",
+            "result": "failure",
+            "method": rng.choice(AUTH_METHODS),
+            "geo": "AR/Buenos Aires",
+            "device": user.device,
+            "label": "normal",
+            "anomaly_type": None,
+        }
+        return event
+
+
+def generate_normal_net_event(
+    context: Context,
+    sessions: List[Session],
+    day_start: datetime,
+    rng: random.Random,
+) -> Dict[str, object]:
+    if rng.random() < 0.85 and sessions:
+        session = rng.choice(sessions)
+        timestamp = random_time_in_session(session, rng)
+        src_ip = session.src_ip
+        host = session.host
+        user = session.user
+    else:
+        host = rng.choice(list(context.host_ips.keys()))
+        src_ip = context.host_ips[host]
+        user = None
+        timestamp = random_time_within_day(rng, day_start)
+    app, protocol, dst_port = choose_app_details(rng)
+    outcome = "allowed" if rng.random() < 0.92 else "blocked"
+    if rng.random() < 0.7:
+        dst_host = rng.choice(context.servers)
+        dst_ip = context.host_ips[dst_host]
+    else:
+        dst_ip = f"203.0.113.{rng.randint(1, 200)}" if rng.random() < 0.2 else f"10.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
+    bytes_out = rng.randint(500, 200_000)
+    bytes_in = rng.randint(500, 150_000)
+    if outcome == "blocked":
+        bytes_out = rng.randint(50, 5000)
+        bytes_in = rng.randint(0, 500)
+    event = {
+        "@timestamp": isoformat(timestamp),
+        "user": user,
+        "host": host,
+        "src_ip": src_ip,
+        "dst_ip": dst_ip,
+        "src_port": rng.randint(1024, 65535),
+        "dst_port": dst_port,
+        "protocol": protocol,
+        "bytes_in": bytes_in,
+        "bytes_out": bytes_out,
+        "outcome": outcome,
+        "app": app,
+        "label": "normal",
+        "anomaly_type": None,
+    }
+    return event
+
+
+def generate_normal_file_event(
+    context: Context,
+    sessions: List[Session],
+    day_start: datetime,
+    rng: random.Random,
+) -> Dict[str, object]:
+    session = rng.choice(sessions)
+    timestamp = random_time_in_session(session, rng)
+    file_path, mime = random_file_path(session.user, rng)
+    action = rng.choices(FILE_ACTIONS, weights=[0.35, 0.25, 0.15, 0.15, 0.10])[0]
+    base_bytes = int(abs(rng.normalvariate(80_000, 40_000))) + 512
+    event: Dict[str, object] = {
+        "@timestamp": isoformat(timestamp),
+        "user": session.user,
+        "host": session.host,
+        "file_path": file_path,
+        "mime": mime,
+        "bytes": base_bytes,
+        "action": action,
+        "label": "normal",
+        "anomaly_type": None,
+    }
+    if action in {"upload", "email"}:
+        event["dst_service"] = rng.choice(["sharepoint", "cloud-storage", "email", "sftp"])
+    else:
+        event["dst_ip"] = context.host_ips.get(rng.choice(context.servers), context.host_ips[session.host])
+    return event
+
+
+def write_event(
+    file_handle,
+    event: Dict[str, object],
+    log_type: str,
+    day_idx: int,
+    metrics: Dict[str, object],
+    rng: random.Random,
+    context: Context,
+) -> None:
+    maybe_apply_noise(rng, event, log_type)
+    line = json.dumps(event, separators=(",", ":"))
+    file_handle.write(line)
+    file_handle.write("\n")
+    metrics["line_counts"][log_type] += 1
+    if event.get("label") == "anomaly":
+        anomaly_type = event.get("anomaly_type") or "unknown"
+        metrics["anomaly_counts"][anomaly_type] += 1
+    user = event.get("user")
+    if isinstance(user, str) and user in context.user_roles:
+        role = context.user_roles[user]
+        metrics["role_day_matrix"][role][day_idx] += 1
+    metrics["per_day_counts"][day_idx][log_type] += 1
+
+
+def emit_events_for_day(
+    file_handle,
+    log_type: str,
+    total_target: int,
+    baseline_events: List[Dict[str, object]],
+    anomaly_events: List[Dict[str, object]],
+    generator,
+    day_idx: int,
+    metrics: Dict[str, object],
+    rng: random.Random,
+    context: Context,
+) -> None:
+    written = 0
+    for event in baseline_events:
+        write_event(file_handle, event, log_type, day_idx, metrics, rng, context)
+        written += 1
+    remaining = max(0, total_target - written)
+    if remaining == 0:
+        return
+    anomalies = list(anomaly_events)
+    rng.shuffle(anomalies)
+    if anomalies and len(anomalies) > remaining:
+        print(f"[WARN] Día {day_idx}: se recortan {len(anomalies) - remaining} anomalías por límite de eventos")
+        anomalies = anomalies[:remaining]
+    if anomalies:
+        if len(anomalies) == remaining:
+            positions = deque(range(remaining))
+        else:
+            positions = deque(sorted(rng.sample(range(remaining), len(anomalies))))
+        anomaly_queue = deque(anomalies)
+    else:
+        positions = deque()
+        anomaly_queue = deque()
+    for idx in range(remaining):
+        if positions and idx == positions[0]:
+            positions.popleft()
+            event = anomaly_queue.popleft()
+        else:
+            event = generator()
+        write_event(file_handle, event, log_type, day_idx, metrics, rng, context)
+    if anomaly_queue:
+        print(f"[WARN] Día {day_idx}: anomalías descartadas por límite de eventos ({len(anomaly_queue)})")
+
+
+def main() -> None:
+    args = parse_args()
+    start_date = determine_start_date(args.days, args.start_date)
+    rng = setup_random(args.seed)
+    context = build_context(rng)
+    scale = determine_scale(args.days, args.target_mb, args.scale)
+    counts = round_counts(args.days, scale)
+    outdir = Path(args.outdir)
+    outdir.mkdir(parents=True, exist_ok=True)
+
+    auth_path = outdir / "auth.ndjson"
+    net_path = outdir / "net.ndjson"
+    files_path = outdir / "files.ndjson"
+
+    metrics: Dict[str, object] = {
+        "line_counts": Counter(),
+        "anomaly_counts": Counter(),
+        "role_day_matrix": {role: [0 for _ in range(args.days)] for role in BASE_ROLES},
+        "per_day_counts": [Counter() for _ in range(args.days)],
+    }
+
+    print(f"SCALE ajustado: {scale:.4f}")
+    print(f"Eventos diarios estimados: auth={counts['auth']}, net={counts['net']}, files={counts['files']}")
+
+    with (
+        open(auth_path, "w", encoding="utf-8") as auth_f,
+        open(net_path, "w", encoding="utf-8") as net_f,
+        open(files_path, "w", encoding="utf-8") as files_f,
+    ):
+        for day_idx in range(args.days):
+            day_start = start_date + timedelta(days=day_idx)
+            print(f"Generando día {day_idx + 1}/{args.days}: {day_start.date()}")
+            sessions = generate_sessions_for_day(context, day_start, rng)
+
+            baseline_auth = []
+            for session in sessions:
+                baseline_auth.append(make_login_event(context, session, session.start, "success", rng))
+                baseline_auth.append(make_logout_event(context, session, session.end, rng))
+
+            off_hours = plan_off_hours_auth(context, sessions, day_start, rng, count=25)
+            brute_force = plan_brute_force_auth(context, sessions, day_start, rng, campaigns=8)
+            impossible = plan_impossible_travel(context, sessions, day_start, rng, cases=rng.choice([1, 2]))
+            auth_anomalies = off_hours + brute_force + impossible
+
+            def auth_generator() -> Dict[str, object]:
+                return generate_normal_auth_event(context, sessions, day_start, rng)
+
+            emit_events_for_day(
+                auth_f,
+                "auth",
+                counts["auth"],
+                baseline_auth,
+                auth_anomalies,
+                auth_generator,
+                day_idx,
                metrics,
                rng,
                context,
            )

            lateral = plan_lateral_movement(context, sessions, day_start, rng, count=20)
            beacon = plan_beaconing(context, day_start, rng)
            exfil_net, exfil_file = plan_exfiltration(context, sessions, day_start, rng, count=5)
            priv_net, priv_file = plan_privilege_misuse(context, sessions, day_start, rng, count=3)
            net_anomalies = lateral + beacon + exfil_net + priv_net

            def net_generator() -> Dict[str, object]:
                return generate_normal_net_event(context, sessions, day_start, rng)

            emit_events_for_day(
                net_f,
                "net",
                counts["net"],
                [],
                net_anomalies,
                net_generator,
                day_idx,
                metrics,
                rng,
                context,
            )

            file_baseline = exfil_file + priv_file

            def file_generator() -> Dict[str, object]:
                return generate_normal_file_event(context, sessions, day_start, rng)

            emit_events_for_day(
                files_f,
                "files",
                counts["files"],
                file_baseline,
                [],
                file_generator,
                day_idx,
                metrics,
                rng,
                context,
            )

    sizes = {"auth": auth_path.stat().st_size, "net": net_path.stat().st_size, "files": files_path.stat().st_size}
    total_size = sum(sizes.values())

    print("\nResumen de generación:")
    for log_type, size in sizes.items():
        print(f"  {log_type}: líneas={metrics['line_counts'][log_type]:,} tamaño={size / (1024 * 1024):.2f} MB")
    print(f"  Total: {total_size / (1024 * 1024):.2f} MB")

    print("\nAnomalías por tipo:")
    for anomaly, count in metrics["anomaly_counts"].most_common():
        print(f"  {anomaly}: {count:,}")

    print("\nDistribución por rol y día:")
    for role, counts_per_day in metrics["role_day_matrix"].items():
        formatted = ", ".join(f"día{idx+1}:{count}" for idx, count in enumerate(counts_per_day))
        print(f"  {role}: {formatted}")

    print("\nEventos por día y tipo:")
    for idx, counter in enumerate(metrics["per_day_counts"]):
        formatted = ", ".join(f"{k}={counter[k]}" for k in ["auth", "net", "files"])
        day = (start_date + timedelta(days=idx)).date()
        print(f"  {day}: {formatted}")

if __name__ == "__main__":
    main()
 
EOF
)