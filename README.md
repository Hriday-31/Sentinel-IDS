# Sentinel IDS

A Python-based network intrusion detection system (IDS) for learning network security, packet analysis, rule-based detection and security monitoring. Sentinel captures IPv4 traffic on a Windows host, evaluates packets against configurable rules, and presents alerts and traffic statistics through a Flask dashboard.

> Educational security project. Sentinel is a passive monitor, not a firewall or an intrusion prevention system. Use only on systems and networks you own or are authorized to monitor.

## Features

- Raw IPv4 socket capture with TCP, UDP and ICMP header parsing.
- Configurable, time-window-based detection of port scans, SYN-only traffic bursts, ICMP echo floods and UDP floods.
- Case-insensitive payload signature matching for selected suspicious byte patterns.
- Severity-based alerts, duplicate-alert cooldowns and local packet/alert logging.
- Web dashboard with packet counts, protocol breakdown, recent alerts, traffic summaries and top source IPs.
- Manual simulated alert for checking the dashboard without generating network test traffic.

## Architecture

```mermaid
flowchart TD
    A[Raw IPv4 socket] --> B[TCP / UDP / ICMP parsing]
    B --> C[Normalized packet metadata]
    C --> D[Detection engine]
    C --> E[Packet statistics and logs]
    D --> F[Threshold and signature rules]
    F --> G[Alerts and cooldowns]
    G --> H[Alert logs and memory buffer]
    E --> I[Flask JSON API]
    H --> I
    I --> J[Web dashboard]
```

| Module | Responsibility |
| --- | --- |
| `main.py` | Interface selection, raw socket capture and packet dispatch |
| `tcp_parse.py`, `udp_parse.py`, `icmp_parse.py` | Transport and ICMP header parsing |
| `detection_engine.py`, `rules.py` | Stateful threshold checks and signature matching |
| `alert.py`, `logger.py` | Alert generation, bounded recent-event buffers, counters and disk logging |
| `config.py` | Rule thresholds, log filenames and dashboard configuration |
| `web_dashboard.py`, `templates/index.html` | Flask API and monitoring interface |
| `test_ids.py` | Local lab traffic generator (not an automated unit-test suite) |

## Getting started

**Requirements:** Windows, Python 3, Flask, and administrator privileges for live raw-socket capture. The other Python imports are standard-library modules. The dashboard uses browser-loaded Chart.js, fonts and icons.

```powershell
git clone https://github.com/Hriday-31/Sentinel-IDS.git
cd Sentinel-IDS
python -m pip install flask
```

For a local-only lab, change the following setting in `config.py` **before starting the dashboard**:

```python
WEB_HOST = "127.0.0.1"
```

The current default is `0.0.0.0`. The Flask dashboard has no authentication, so do not expose it to other devices or the internet.

Open an administrator PowerShell terminal in the project directory and run:

```powershell
python web_dashboard.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). Use the dashboard's test-alert button to verify the display. To run only the terminal-based packet sniffer, use `python main.py`.

## Verification and limitations

- The repository includes a local traffic generator for an authorized isolated lab; it is not a unit-test suite. Live capture depends on interface selection, OS permissions and network configuration.
- Rules use heuristic thresholds and simple byte matching; false positives and false negatives are possible. They do not reassemble TCP streams or decrypt encrypted traffic.
- The prototype observes traffic available to its selected host interface, not an entire switched network.
- Recent packet and alert buffers are bounded, but per-source tracking structures and disk logs are not fully bounded or rotated.
- The Flask development server and unauthenticated dashboard are intended for local demonstration only.

Generated logs, packet captures and Python cache files are excluded by `.gitignore`. Never publish private network traffic or credentials.

## What this project demonstrates

Python networking and socket programming, IPv4 protocol analysis, SOC-style alert triage, stateful detection logic, event logging, thread-safe shared metrics and an interactive web-based monitoring interface.
