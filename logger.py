import logging
import os
import config

# Setup Packet Logger
packet_logger = logging.getLogger("IDSPacketLogger")
packet_logger.setLevel(logging.INFO)
p_handler = logging.FileHandler(config.LOG_PACKETS_FILE, encoding='utf-8')
p_handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
if not packet_logger.handlers:
    packet_logger.addHandler(p_handler)

# Setup Alert Logger
alert_logger = logging.getLogger("IDSAlertLogger")
alert_logger.setLevel(logging.WARNING)
a_handler = logging.FileHandler(config.LOG_ALERTS_FILE, encoding='utf-8')
a_handler.setFormatter(logging.Formatter('%(asctime)s - [%(levelname)s] - %(message)s'))
if not alert_logger.handlers:
    alert_logger.addHandler(a_handler)


def log_packet(packet_dict):
    """Log concise packet summary to packet log file."""
    proto = packet_dict.get("protocol_name", "UNKNOWN")
    src = packet_dict.get("src_ip", "?")
    dst = packet_dict.get("dst_ip", "?")
    src_p = packet_dict.get("src_port", "")
    dst_p = packet_dict.get("dst_port", "")
    
    src_str = f"{src}:{src_p}" if src_p != "" else src
    dst_str = f"{dst}:{dst_p}" if dst_p != "" else dst
    
    msg = f"{proto} | {src_str} -> {dst_str} | Payload Len: {len(packet_dict.get('payload', b''))} bytes"
    packet_logger.info(msg)


def log_alert(alert_dict):
    """Log security alert to alert log file."""
    severity = alert_dict.get("severity", "WARNING").upper()
    rule_name = alert_dict.get("rule", "Unknown Rule")
    src = alert_dict.get("src_ip", "Unknown IP")
    details = alert_dict.get("details", "")
    
    msg = f"[{rule_name}] Source: {src} | Details: {details}"
    if severity == "CRITICAL":
        alert_logger.critical(msg)
    else:
        alert_logger.warning(msg)
