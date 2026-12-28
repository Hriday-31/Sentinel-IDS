# IDS Configuration Settings

# --- Detection Thresholds ---
# Port Scan Detection: Number of unique destination ports accessed from a single IP within window
PORT_SCAN_THRESHOLD = 10
PORT_SCAN_WINDOW = 5.0  # seconds

# SYN Flood Detection: Number of SYN-only packets from a source IP to target within window
SYN_FLOOD_THRESHOLD = 20
SYN_FLOOD_WINDOW = 3.0  # seconds

# ICMP Flood Detection: Number of ICMP Echo Requests from a source IP within window
ICMP_FLOOD_THRESHOLD = 15
ICMP_FLOOD_WINDOW = 3.0  # seconds

# UDP Flood Detection: Number of UDP packets from a source IP within window
UDP_FLOOD_THRESHOLD = 30
UDP_FLOOD_WINDOW = 3.0  # seconds

# Payload Signature Inspection: Known attack strings
SUSPICIOUS_PAYLOAD_PATTERNS = [
    b"UNION SELECT",
    b"OR '1'='1'",
    b"OR 1=1",
    b"<script>",
    b"javascript:",
    b"/etc/passwd",
    b"cmd.exe",
    b"powershell",
    b"eval(",
    b"base64_decode"
]

# --- Logging & Dashboard Settings ---
WEB_HOST = "0.0.0.0"
WEB_PORT = 5000

LOG_PACKETS_FILE = "ids_packets.log"
LOG_ALERTS_FILE = "ids_alerts.log"

MAX_MEMORY_ALERTS = 100
MAX_MEMORY_PACKETS = 200
