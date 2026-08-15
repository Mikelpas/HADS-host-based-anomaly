#!/usr/bin/env python3
"""
HADS - Host-based Anomaly Detection System
Entry point implementing:
  - Process lineage baselining/monitoring (psutil)
  - File integrity monitoring (hash-based polling of sensitive paths)
  - Network connection correlation (flags interpreters/shells with
    unexpected outbound connections)
  - SQLite-backed baseline + alert storage

Usage:
  python3 main.py --learn --duration 600
  sudo python3 main.py --monitor
  sudo python3 main.py --monitor --interval 5 --threshold 40
"""

import argparse
import hashlib
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone

try:
    import psutil
except ImportError:
    print("ERROR: psutil is required. Install with: pip install psutil", file=sys.stderr)
    sys.exit(1)


DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hads.db")

# Paths worth watching for integrity changes. Extend as needed.
SENSITIVE_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/ld.so.preload",
    os.path.expanduser("~/.ssh/authorized_keys"),
    os.path.expanduser("~/.bashrc"),
]

# Processes where an unexpected child shell/interpreter is highly suspicious
# (classic "webshell" / RCE pattern: service spawns a shell).
WATCHED_PARENTS = {
    "nginx", "apache2", "httpd", "php-fpm", "mysqld", "postgres",
    "java", "gunicorn", "uwsgi", "node", "sshd",
}
SUSPICIOUS_CHILDREN = {
    "sh", "bash", "dash", "zsh", "python3", "python", "perl", "nc", "ncat",
    "curl", "wget", "socat", "powershell",
}

# Weights used by the correlation/scoring engine
WEIGHTS = {
    "new_process_pair": 15,
    "suspicious_parent_child": 40,
    "file_integrity_change": 30,
    "unexpected_network_shell": 35,
    "new_listening_port": 10,
}


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS baseline_pairs (
            parent TEXT NOT NULL,
            child TEXT NOT NULL,
            PRIMARY KEY (parent, child)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS file_hashes (
            path TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            category TEXT NOT NULL,
            score INTEGER NOT NULL,
            details TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn


def log_alert(conn, category, score, details):
    ts = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO alerts (ts, category, score, details) VALUES (?, ?, ?, ?)",
        (ts, category, score, details),
    )
    conn.commit()
    print(f"[ALERT] {ts} | {category} | score={score} | {details}")


# --------------------------------------------------------------------------
# Process lineage monitoring
# --------------------------------------------------------------------------

def iter_process_pairs():
    """Yield (parent_name, child_name) for currently running processes."""
    procs = {}
    for p in psutil.process_iter(attrs=["pid", "ppid", "name"]):
        try:
            procs[p.info["pid"]] = p.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    for pid, info in procs.items():
        ppid = info.get("ppid")
        parent_info = procs.get(ppid)
        if not parent_info:
            continue
        parent_name = (parent_info.get("name") or "").lower()
        child_name = (info.get("name") or "").lower()
        if parent_name and child_name:
            yield parent_name, child_name


def learn_baseline(conn, duration, interval=2):
    print(f"[*] Learning baseline for {duration}s (sampling every {interval}s)...")
    end = time.time() + duration
    seen = set()
    while time.time() < end:
        for parent, child in iter_process_pairs():
            seen.add((parent, child))
        time.sleep(interval)

    conn.executemany(
        "INSERT OR IGNORE INTO baseline_pairs (parent, child) VALUES (?, ?)",
        list(seen),
    )
    conn.commit()
    print(f"[*] Learned {len(seen)} unique parent->child process pairs.")


def check_process_lineage(conn):
    baseline = {(r[0], r[1]) for r in conn.execute("SELECT parent, child FROM baseline_pairs")}
    score = 0
    for parent, child in iter_process_pairs():
        pair = (parent, child)
        if parent in WATCHED_PARENTS and child in SUSPICIOUS_CHILDREN:
            log_alert(
                conn, "suspicious_parent_child", WEIGHTS["suspicious_parent_child"],
                f"{parent} spawned {child} (classic RCE/webshell pattern)"
            )
            score += WEIGHTS["suspicious_parent_child"]
        elif baseline and pair not in baseline:
            log_alert(
                conn, "new_process_pair", WEIGHTS["new_process_pair"],
                f"unseen process relationship: {parent} -> {child}"
            )
            score += WEIGHTS["new_process_pair"]
    return score


# --------------------------------------------------------------------------
# File integrity monitoring
# --------------------------------------------------------------------------

def hash_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (FileNotFoundError, PermissionError, IsADirectoryError):
        return None


def check_file_integrity(conn):
    score = 0
    known = {r[0]: r[1] for r in conn.execute("SELECT path, sha256 FROM file_hashes")}
    for path in SENSITIVE_PATHS:
        if os.path.isdir(path):
            targets = [os.path.join(path, f) for f in os.listdir(path)] if os.path.exists(path) else []
        else:
            targets = [path]

        for t in targets:
            digest = hash_file(t)
            if digest is None:
                continue
            prev = known.get(t)
            if prev is None:
                conn.execute(
                    "INSERT OR REPLACE INTO file_hashes (path, sha256, updated_at) VALUES (?, ?, ?)",
                    (t, digest, datetime.now(timezone.utc).isoformat()),
                )
            elif prev != digest:
                log_alert(
                    conn, "file_integrity_change", WEIGHTS["file_integrity_change"],
                    f"{t} changed (hash mismatch)"
                )
                score += WEIGHTS["file_integrity_change"]
                conn.execute(
                    "UPDATE file_hashes SET sha256 = ?, updated_at = ? WHERE path = ?",
                    (digest, datetime.now(timezone.utc).isoformat(), t),
                )
    conn.commit()
    return score


# --------------------------------------------------------------------------
# Network correlation
# --------------------------------------------------------------------------

def check_network(conn):
    score = 0
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return score  # needs root on most systems

    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED or not c.pid:
            continue
        try:
            proc = psutil.Process(c.pid)
            pname = proc.name().lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

        if pname in SUSPICIOUS_CHILDREN and c.raddr:
            log_alert(
                conn, "unexpected_network_shell", WEIGHTS["unexpected_network_shell"],
                f"{pname} (pid={c.pid}) has outbound connection to {c.raddr.ip}:{c.raddr.port}"
            )
            score += WEIGHTS["unexpected_network_shell"]
    return score


# --------------------------------------------------------------------------
# Main monitor loop
# --------------------------------------------------------------------------

def monitor(conn, interval, threshold):
    print(f"[*] Monitoring started (interval={interval}s, alert threshold={threshold}).")
    print("[*] Press Ctrl+C to stop.")
    try:
        while True:
            total = 0
            total += check_process_lineage(conn)
            total += check_file_integrity(conn)
            total += check_network(conn)
            if total >= threshold:
                print(f"[!] Combined anomaly score this cycle: {total} (>= threshold {threshold})")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] Monitoring stopped.")


def main():
    parser = argparse.ArgumentParser(description="HADS - Host-based Anomaly Detection System")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--learn", action="store_true", help="Learn a baseline of normal process behavior")
    mode.add_argument("--monitor", action="store_true", help="Run continuous monitoring against the baseline")

    parser.add_argument("--duration", type=int, default=600, help="Seconds to spend learning (with --learn)")
    parser.add_argument("--interval", type=int, default=5, help="Seconds between monitor cycles")
    parser.add_argument("--threshold", type=int, default=46, help="Combined score that triggers a cycle warning")
    args = parser.parse_args()

    conn = get_db()

    if args.learn:
        learn_baseline(conn, duration=args.duration)
    elif args.monitor:
        if os.geteuid() != 0:
            print("[!] Warning: not running as root — some processes/paths may be inaccessible.", file=sys.stderr)
        monitor(conn, interval=args.interval, threshold=args.threshold)

    conn.close()


if __name__ == "__main__":
    main()
