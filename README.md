# HADS — Host-based Anomaly Detection System

HADS is a lightweight Linux host intrusion detection tool that correlates
**process lineage**, **file integrity**, and **network connections** to catch
suspicious behavior that signature-based tools typically miss — for example,
a web server process spawning a shell, or a cron file being modified right
before an unusual process launches.

Unlike simple log parsers or port scanners, HADS builds a **behavioral
baseline** of normal parent → child process relationships on your system,
then flags deviations from that baseline in real time, correlating them
against file-integrity events and outbound network connections to reduce
false positives.

---

## Features

- **Process lineage monitoring** — learns normal parent/child process pairs, then alerts on anomalous spawns (e.g. `nginx → bash`)
- **File integrity monitoring** — watches sensitive paths (`/etc/passwd`, `/etc/cron.d`, `~/.ssh/authorized_keys`, etc.) for changes via `inotify`
- **Network correlation** — flags processes with unexpected outbound connections, especially shells or interpreters
- **Persistence detection** — monitors common persistence vectors (systemd units, cron, shell rc files, `LD_PRELOAD`)
- **SQLite-backed alerting** — all baselines and alerts are stored locally for later review
- **auditd integration** — optional syscall-level visibility via Linux Audit Framework

---

## Architecture

┌─────────────────┐ ┌──────────────────┐ ┌───────────────────┐
│ Process Monitor │ │ File Integrity │ │ Network Monitor │
│ (psutil + procfs)│ │ Monitor (inotify) │ │ (psutil.net_conns) │
└────────┬─────────┘ └────────┬─────────┘ └─────────┬──────────┘
│ │ │
└──────────────┬───────┴────────────┬───────────┘
▼ ▼
┌──────────────────────────────┐
│ Correlation & Scoring Engine │
└──────────────┬────────────────┘
▼
┌─────────────────┐
│ Alerting (SQLite,│
│ syslog, Slack) │
└─────────────────┘

---

## Requirements

- Linux (tested on Ubuntu/Debian)
- Python 3.9+
- Root privileges (for `auditd` rules and monitoring system-owned files)

---

## Installation

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv auditd audispd-plugins inotify-tools

git clone https://github.com/Mikelpas/HADS-host-based-anomaly.git
cd HADS-host-based-anomaly

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Configuring auditd (optional but recommended)

```bash
sudo systemctl enable --now auditd

sudo tee -a /etc/audit/rules.d/hads.rules <<'AUDITEOF'
-a always,exit -F arch=b64 -S execve -k proc_exec
-w /etc/passwd -p wa -k passwd_watch
-w /etc/shadow -p wa -k shadow_watch
-w /etc/cron.d/ -p wa -k cron_watch
-w /root/.ssh/authorized_keys -p wa -k ssh_key_watch
AUDITEOF

sudo augenrules --load
sudo auditctl -l
```

---

## Usage

```bash
python3 main.py --learn --duration 600
sudo python3 main.py --monitor
```

Alerts are stored in `hads.db`:

```bash
sqlite3 hads.db "SELECT * FROM alerts ORDER BY ts DESC LIMIT 20;"
```

---

## Running as a systemd service

```bash
sudo tee /etc/systemd/system/hads.service <<'SERVICEEOF'
[Unit]
Description=Host Anomaly Detection System
After=network.target

[Service]
ExecStart=/path/to/hads/venv/bin/python3 /path/to/hads/main.py --monitor
Restart=always
User=root

[Install]
WantedBy=multi-user.target
SERVICEEOF

sudo systemctl daemon-reload
sudo systemctl enable --now hads.service
sudo systemctl status hads.service
```

---

## Roadmap

- [ ] Weighted scoring engine
- [ ] Slack/webhook alerting
- [ ] Grafana/Elastic dashboard integration
- [ ] Direct `audit.log` parsing via `ausearch`

---

## Disclaimer

HADS is a defensive research/educational tool. Test it in a lab or VM
before deploying on production systems.

## License

MIT
