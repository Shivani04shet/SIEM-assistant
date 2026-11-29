#!/usr/bin/env python3
"""
Sample security log generator for the Conversational SIEM Assistant.

Outputs:
  logs.json          - list of events (Wazuh/Elastic-like flat JSON)
  ground_truth.json  - expected answers computed from the data (for evaluation)

Usage:
  python generate_logs.py
"""
import json
import random
from collections import Counter, defaultdict
from datetime import datetime, timedelta

random.seed(42)  # reproducible dataset

START = datetime(2026, 3, 10, 8, 0, 0)  # start of the log window
EVENTS = []

# ---------- helpers ----------
def add(ts, host, user, src_ip, event_type, status, message):
    EVENTS.append({
        "timestamp": ts.isoformat() + "Z",
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "event_type": event_type,
        "status": status,
        "message": message,
    })

def login_fail(ts, host, user, ip):
    add(ts, host, user, ip, "authentication_failed", "failure",
        f"Failed password for {user} from {ip} port {random.randint(30000, 65000)} ssh2")

def login_ok(ts, host, user, ip):
    add(ts, host, user, ip, "authentication_success", "success",
        f"Accepted password for {user} from {ip} port {random.randint(30000, 65000)} ssh2")

# ---------- background noise (normal activity) ----------
USERS = ["alice", "bob", "carol", "dave", "erin"]
HOSTS = ["web-server-01", "db-server-01", "app-server-01"]
INTERNAL_IPS = [f"10.0.1.{i}" for i in range(10, 40)]
FILES = ["/var/www/index.html", "/etc/app/config.yml", "/home/shared/report.xlsx",
         "/var/log/app.log", "/opt/app/data.db"]

for _ in range(300):
    ts = START + timedelta(seconds=random.randint(0, 8 * 3600))
    host, user, ip = random.choice(HOSTS), random.choice(USERS), random.choice(INTERNAL_IPS)
    kind = random.choices(["login_ok", "file_access", "typo_fail"], weights=[5, 4, 1])[0]
    if kind == "login_ok":
        login_ok(ts, host, user, ip)
    elif kind == "file_access":
        f = random.choice(FILES)
        add(ts, host, user, ip, "file_access", "success", f"User {user} accessed {f}")
    else:  # occasional legit typo (1 failure, then success)
        login_fail(ts, host, user, ip)
        login_ok(ts + timedelta(seconds=15), host, user, ip)

# ---------- Scenario 1: SSH brute force (one IP, one user, many failures) ----------
BF_IP, BF_HOST, BF_USER = "185.220.101.45", "web-server-01", "admin"
bf_start = START + timedelta(hours=3, minutes=12)
for i in range(60):
    login_fail(bf_start + timedelta(seconds=i * 5), BF_HOST, BF_USER, BF_IP)

# ---------- Scenario 2: compromise (success right after the brute force) ----------
compromise_ts = bf_start + timedelta(seconds=60 * 5 + 20)
login_ok(compromise_ts, BF_HOST, BF_USER, BF_IP)
add(compromise_ts + timedelta(seconds=45), BF_HOST, BF_USER, BF_IP, "sudo_command",
    "success", "admin : COMMAND=/bin/cat /etc/shadow")
add(compromise_ts + timedelta(seconds=90), BF_HOST, BF_USER, BF_IP, "file_access",
    "success", "User admin accessed /opt/app/data.db")

# ---------- Scenario 3: password spraying (one IP, many users, few tries each) ----------
SPRAY_IP, SPRAY_HOST = "203.0.113.77", "db-server-01"
spray_users = ["root", "admin", "alice", "bob", "carol", "dave", "oracle", "postgres"]
spray_start = START + timedelta(hours=5, minutes=40)
for round_ in range(2):
    for j, u in enumerate(spray_users):
        login_fail(spray_start + timedelta(minutes=round_ * 10, seconds=j * 20),
                   SPRAY_HOST, u, SPRAY_IP)

# ---------- Scenario 4: low-and-slow noise from another external IP (should NOT be flagged) ----------
for k in range(4):
    login_fail(START + timedelta(hours=1 + 2 * k), "app-server-01", "erin", "198.51.100.23")

EVENTS.sort(key=lambda e: e["timestamp"])

with open("logs.json", "w") as f:
    json.dump(EVENTS, f, indent=2)

# ---------- Ground truth (computed from data) ----------
fails = [e for e in EVENTS if e["event_type"] == "authentication_failed"]
fails_by_ip = Counter(e["src_ip"] for e in fails)
users_by_ip = defaultdict(set)
for e in fails:
    users_by_ip[e["src_ip"]].add(e["user"])

truth = {
    "total_events": len(EVENTS),
    "total_failed_logins": len(fails),
    "top_5_ips_by_failed_logins": fails_by_ip.most_common(5),
    "brute_force_ips": [ip for ip, n in fails_by_ip.items()
                        if n >= 20 and len(users_by_ip[ip]) <= 2],
    "password_spraying_ips": [ip for ip in users_by_ip if len(users_by_ip[ip]) >= 5],
    "possible_compromise": {
        "user": BF_USER, "host": BF_HOST, "src_ip": BF_IP,
        "success_time": compromise_ts.isoformat() + "Z",
    },
    "failed_logins_for_admin": sum(1 for e in fails if e["user"] == "admin"),
    "failed_logins_on_db_server_01": sum(1 for e in fails if e["host"] == "db-server-01"),
}
with open("ground_truth.json", "w") as f:
    json.dump(truth, f, indent=2)

print(f"Wrote {len(EVENTS)} events to logs.json")
print("Ground truth saved to ground_truth.json")
print(json.dumps(truth, indent=2))
