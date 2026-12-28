import time
import alert
import config

# Trackers for threshold / stateful rules
scan_tracker = {}        # src_ip -> list of (dst_port, timestamp)
syn_tracker = {}         # src_ip -> list of timestamps
icmp_tracker = {}        # src_ip -> list of timestamps
udp_tracker = {}         # src_ip -> list of timestamps
alert_cooldowns = {}     # (src_ip, rule_name) -> last_alert_time


def is_on_cooldown(src_ip, rule_name, cooldown_seconds=5.0):
    """Prevents continuous duplicate alerts for the same source within cooldown period."""
    key = (src_ip, rule_name)
    now = time.time()
    if key in alert_cooldowns and (now - alert_cooldowns[key]) < cooldown_seconds:
        return True
    alert_cooldowns[key] = now
    return False


def detect_port_scan(packet):
    """
    Detects if a source IP attempts to connect to many different destination ports
    within PORT_SCAN_WINDOW seconds.
    """
    if packet.get("protocol_name") != "TCP":
        return

    src_ip = packet.get("src_ip")
    dst_port = packet.get("dst_port")
    dst_ip = packet.get("dst_ip")
    current_time = packet.get("timestamp", time.time())

    if not src_ip or not dst_port:
        return

    if src_ip not in scan_tracker:
        scan_tracker[src_ip] = []

    scan_tracker[src_ip].append((dst_port, current_time))

    # Retain only entries within time window
    scan_tracker[src_ip] = [
        (port, ts) for port, ts in scan_tracker[src_ip]
        if (current_time - ts) <= config.PORT_SCAN_WINDOW
    ]

    unique_ports = {port for port, ts in scan_tracker[src_ip]}

    if len(unique_ports) >= config.PORT_SCAN_THRESHOLD:
        if not is_on_cooldown(src_ip, "Port Scan"):
            alert.trigger_alert(
                rule_name="Port Scan Detected",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity="WARNING",
                details=f"Probed {len(unique_ports)} unique destination ports in {config.PORT_SCAN_WINDOW}s"
            )
        scan_tracker[src_ip] = []


def detect_syn_flood(packet):
    """
    Detects high-rate SYN-only TCP packets from a single source IP
    within SYN_FLOOD_WINDOW seconds.
    """
    if packet.get("protocol_name") != "TCP":
        return

    if not (packet.get("syn") == 1 and packet.get("ack") == 0):
        return

    src_ip = packet.get("src_ip")
    dst_ip = packet.get("dst_ip")
    current_time = packet.get("timestamp", time.time())

    if not src_ip:
        return

    if src_ip not in syn_tracker:
        syn_tracker[src_ip] = []

    syn_tracker[src_ip].append(current_time)
    syn_tracker[src_ip] = [
        ts for ts in syn_tracker[src_ip]
        if (current_time - ts) <= config.SYN_FLOOD_WINDOW
    ]

    if len(syn_tracker[src_ip]) >= config.SYN_FLOOD_THRESHOLD:
        if not is_on_cooldown(src_ip, "SYN Flood"):
            alert.trigger_alert(
                rule_name="SYN Flood Detected",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity="CRITICAL",
                details=f"Received {len(syn_tracker[src_ip])} SYN-only packets in {config.SYN_FLOOD_WINDOW}s"
            )
        syn_tracker[src_ip] = []


def detect_icmp_flood(packet):
    """
    Detects ICMP Echo Request (type 8) flood attacks from a single source IP
    within ICMP_FLOOD_WINDOW seconds.
    """
    if packet.get("protocol_name") != "ICMP" or packet.get("icmp_type") != 8:
        return

    src_ip = packet.get("src_ip")
    dst_ip = packet.get("dst_ip")
    current_time = packet.get("timestamp", time.time())

    if not src_ip:
        return

    if src_ip not in icmp_tracker:
        icmp_tracker[src_ip] = []

    icmp_tracker[src_ip].append(current_time)
    icmp_tracker[src_ip] = [
        ts for ts in icmp_tracker[src_ip]
        if (current_time - ts) <= config.ICMP_FLOOD_WINDOW
    ]

    if len(icmp_tracker[src_ip]) >= config.ICMP_FLOOD_THRESHOLD:
        if not is_on_cooldown(src_ip, "ICMP Flood"):
            alert.trigger_alert(
                rule_name="ICMP Echo Flood Detected",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity="WARNING",
                details=f"Received {len(icmp_tracker[src_ip])} ICMP Echo Requests in {config.ICMP_FLOOD_WINDOW}s"
            )
        icmp_tracker[src_ip] = []


def detect_udp_flood(packet):
    """
    Detects high-rate UDP traffic bursts from a single source IP
    within UDP_FLOOD_WINDOW seconds.
    """
    if packet.get("protocol_name") != "UDP":
        return

    src_ip = packet.get("src_ip")
    dst_ip = packet.get("dst_ip")
    current_time = packet.get("timestamp", time.time())

    if not src_ip:
        return

    if src_ip not in udp_tracker:
        udp_tracker[src_ip] = []

    udp_tracker[src_ip].append(current_time)
    udp_tracker[src_ip] = [
        ts for ts in udp_tracker[src_ip]
        if (current_time - ts) <= config.UDP_FLOOD_WINDOW
    ]

    if len(udp_tracker[src_ip]) >= config.UDP_FLOOD_THRESHOLD:
        if not is_on_cooldown(src_ip, "UDP Flood"):
            alert.trigger_alert(
                rule_name="UDP Flood Detected",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity="WARNING",
                details=f"Received {len(udp_tracker[src_ip])} UDP packets in {config.UDP_FLOOD_WINDOW}s"
            )
        udp_tracker[src_ip] = []


def detect_suspicious_payload(packet):
    """
    Performs case-insensitive byte signature matching against known attack payloads.
    """
    payload = packet.get("payload", b"")
    if not payload:
        return

    src_ip = packet.get("src_ip", "Unknown IP")
    dst_ip = packet.get("dst_ip")
    payload_upper = payload.upper()

    for pattern in config.SUSPICIOUS_PAYLOAD_PATTERNS:
        if pattern.upper() in payload_upper:
            if not is_on_cooldown(src_ip, "Suspicious Payload"):
                alert.trigger_alert(
                    rule_name="Suspicious Payload Signature",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    severity="CRITICAL",
                    details=f"Matched signature pattern: {pattern.decode('utf-8', errors='ignore')}"
                )
            break
