import time
from collections import deque
import threading
import logger
import config

# In-memory buffer for real-time web dashboard & stats
recent_alerts = deque(maxlen=config.MAX_MEMORY_ALERTS)
recent_packets = deque(maxlen=config.MAX_MEMORY_PACKETS)

stats_lock = threading.Lock()
stats = {
    "total_packets": 0,
    "tcp_count": 0,
    "udp_count": 0,
    "icmp_count": 0,
    "other_count": 0,
    "alert_count": 0,
    "critical_count": 0,
    "top_talkers": {}  # src_ip -> count
}

sniffer_status = {
    "active": False,
    "error": None,
    "bound_ip": None
}

# ANSI Colors for terminal output
COLOR_RESET = "\033[0m"
COLOR_RED = "\033[91m"
COLOR_YELLOW = "\033[93m"
COLOR_CYAN = "\033[96m"
COLOR_GREEN = "\033[92m"


def set_status(active, error=None, bound_ip=None):
    """Set global sniffer status for Web UI banner."""
    with stats_lock:
        sniffer_status["active"] = active
        sniffer_status["error"] = error
        if bound_ip:
            sniffer_status["bound_ip"] = bound_ip


def trigger_alert(rule_name, src_ip, dst_ip=None, severity="WARNING", details=""):
    """
    Creates an alert, prints to terminal, logs to disk, and pushes to memory buffer for Web UI.
    """
    alert_time = time.strftime("%Y-%m-%d %H:%M:%S")
    timestamp = time.time()

    alert_data = {
        "timestamp": timestamp,
        "time_str": alert_time,
        "rule": rule_name,
        "src_ip": src_ip,
        "dst_ip": dst_ip or "N/A",
        "severity": severity,
        "details": details
    }

    # Store in memory queue and update global stats
    with stats_lock:
        recent_alerts.appendleft(alert_data)
        stats["alert_count"] += 1
        if severity == "CRITICAL":
            stats["critical_count"] += 1

    # Console formatting
    color = COLOR_RED if severity == "CRITICAL" else COLOR_YELLOW
    print(f"{color}[ALERT - {severity}] [{alert_time}] Rule: {rule_name} | Src: {src_ip} | Details: {details}{COLOR_RESET}")

    # Disk logging
    logger.log_alert(alert_data)


def record_packet(packet_dict):
    """
    Record packet in memory for live web dashboard streaming and update counters.
    """
    proto = packet_dict.get("protocol_name", "OTHER")
    src_ip = packet_dict.get("src_ip", "0.0.0.0")
    dst_ip = packet_dict.get("dst_ip", "0.0.0.0")
    timestamp = packet_dict.get("timestamp", time.time())
    payload = packet_dict.get("payload", b"")

    summary = {
        "timestamp": timestamp,
        "time_str": time.strftime("%H:%M:%S", time.localtime(timestamp)),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol_name": proto,
        "src_port": packet_dict.get("src_port", 0),
        "dst_port": packet_dict.get("dst_port", 0),
        "syn": packet_dict.get("syn", 0),
        "ack": packet_dict.get("ack", 0),
        "fin": packet_dict.get("fin", 0),
        "rst": packet_dict.get("rst", 0),
        "payload_len": len(payload) if payload else 0
    }

    with stats_lock:
        recent_packets.appendleft(summary)
        stats["total_packets"] += 1
        if proto == "TCP":
            stats["tcp_count"] += 1
        elif proto == "UDP":
            stats["udp_count"] += 1
        elif proto == "ICMP":
            stats["icmp_count"] += 1
        else:
            stats["other_count"] += 1

        stats["top_talkers"][src_ip] = stats["top_talkers"].get(src_ip, 0) + 1

    logger.log_packet(packet_dict)


def get_dashboard_data():
    """Return a thread-safe JSON-serializable snapshot for the Web Dashboard."""
    with stats_lock:
        sorted_talkers = sorted(
            stats["top_talkers"].items(),
            key=lambda item: item[1],
            reverse=True
        )[:5]

        return {
            "status": dict(sniffer_status),
            "stats": {
                "total_packets": stats["total_packets"],
                "tcp_count": stats["tcp_count"],
                "udp_count": stats["udp_count"],
                "icmp_count": stats["icmp_count"],
                "other_count": stats["other_count"],
                "alert_count": stats["alert_count"],
                "critical_count": stats["critical_count"],
                "top_talkers": [{"ip": ip, "count": count} for ip, count in sorted_talkers]
            },
            "recent_alerts": list(recent_alerts),
            "recent_packets": list(recent_packets)[:50]
        }
