from rules import (
    detect_port_scan,
    detect_syn_flood,
    detect_icmp_flood,
    detect_udp_flood,
    detect_suspicious_payload
)

def analyze_packet(packet):
    """
    Executes security rules against the decoded packet.
    """
    detect_port_scan(packet)
    detect_syn_flood(packet)
    detect_icmp_flood(packet)
    detect_udp_flood(packet)
    detect_suspicious_payload(packet)
