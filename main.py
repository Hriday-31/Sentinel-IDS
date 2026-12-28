import socket
import struct
import sys
import time
import ctypes
import os

from tcp_parse import parse_tcp_packet
from udp_parse import parse_udp_packet
from icmp_parse import parse_icmp_packet
import detection_engine
import alert


def is_admin():
    """Check if the script is running with administrative privileges on Windows."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def get_best_host_ip():
    """Select active non-loopback network interface IP for raw socket capture."""
    try:
        hostname = socket.gethostname()
        all_ips = socket.gethostbyname_ex(hostname)[2]
        for ip in all_ips:
            if not ip.startswith("127."):
                return ip
        return socket.gethostbyname(hostname)
    except Exception:
        return "127.0.0.1"


def start_sniffer(run_web_ui=False):
    """
    Main Packet Sniffer Loop using Raw IPv4 Socket.
    """
    if os.name == 'nt' and not is_admin():
        err_msg = "Administrator privileges required on Windows! Please run terminal as Administrator."
        print(f"\n[!] WARNING: {err_msg}\n")
        alert.set_status(False, error=err_msg)

    host = get_best_host_ip()
    print(f"[*] Initializing IDS Raw Socket on host interface: {host}")

    try:
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sniffer.bind((host, 0))
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

        # Enable promiscuous mode on Windows
        if os.name == 'nt':
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            
        alert.set_status(True, bound_ip=host)
        print(f"[+] Sniffer started successfully. Bound to {host}. Listening for packets...")
        print("[+] Press Ctrl+C to stop.\n")

    except PermissionError:
        err_msg = "Permission Denied (WinError 10013): Raw socket requires Administrator privileges. Right-click terminal -> 'Run as administrator'."
        print(f"\n[X] ERROR: {err_msg}\n")
        alert.set_status(False, error=err_msg, bound_ip=host)
        return
    except Exception as e:
        err_msg = f"Failed to create raw socket on {host}: {e}"
        print(f"\n[X] ERROR: {err_msg}\n")
        alert.set_status(False, error=err_msg, bound_ip=host)
        return

    try:
        while True:
            raw_data, addr = sniffer.recvfrom(65535)
            timestamp = time.time()

            if len(raw_data) < 20:
                continue

            ver_ihl = raw_data[0]
            ip_hdr_len = (ver_ihl & 0x0F) * 4

            ip_header = raw_data[:20]
            unpacked_data = struct.unpack('!BBHHHBBH4s4s', ip_header)

            src_ip = socket.inet_ntoa(unpacked_data[8])
            dest_ip = socket.inet_ntoa(unpacked_data[9])
            protocol = unpacked_data[6]

            packet_dict = {
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dest_ip,
                "protocol": protocol,
                "protocol_name": "OTHER",
                "src_port": 0,
                "dst_port": 0,
                "syn": 0, "ack": 0, "fin": 0, "rst": 0, "psh": 0, "urg": 0,
                "icmp_type": None, "icmp_code": None,
                "payload": b""
            }

            if protocol == 1:
                packet_dict["protocol_name"] = "ICMP"
                icmp_type, code, checksum, payload = parse_icmp_packet(raw_data, ip_hdr_len)
                packet_dict["icmp_type"] = icmp_type
                packet_dict["icmp_code"] = code
                packet_dict["payload"] = payload
                print(f"ICMP | {src_ip} -> {dest_ip} | Type:{icmp_type} Code:{code}")

            elif protocol == 6:
                packet_dict["protocol_name"] = "TCP"
                src_port, dest_port, syn, ack, fin, rst, psh, urg, payload = parse_tcp_packet(raw_data, ip_hdr_len)
                packet_dict["src_port"] = src_port
                packet_dict["dst_port"] = dest_port
                packet_dict["syn"] = syn
                packet_dict["ack"] = ack
                packet_dict["fin"] = fin
                packet_dict["rst"] = rst
                packet_dict["psh"] = psh
                packet_dict["urg"] = urg
                packet_dict["payload"] = payload
                print(f"TCP  | {src_ip}:{src_port} -> {dest_ip}:{dest_port} | SYN:{syn} ACK:{ack}")

            elif protocol == 17:
                packet_dict["protocol_name"] = "UDP"
                src_port, dest_port, length, payload = parse_udp_packet(raw_data, ip_hdr_len)
                packet_dict["src_port"] = src_port
                packet_dict["dst_port"] = dest_port
                packet_dict["payload"] = payload
                print(f"UDP  | {src_ip}:{src_port} -> {dest_ip}:{dest_port} | Length:{length}")

            else:
                print(f"OTHER | Proto:{protocol} | {src_ip} -> {dest_ip}")

            # Record packet statistics and history
            alert.record_packet(packet_dict)

            # Analyze packet with IDS rules
            detection_engine.analyze_packet(packet_dict)

    except KeyboardInterrupt:
        print("\n[*] Stopping sniffer...")
    finally:
        alert.set_status(False)
        if os.name == 'nt' and 'sniffer' in locals():
            try:
                sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                sniffer.close()
            except Exception:
                pass
        print("[+] Sniffer cleanup complete.")


if __name__ == "__main__":
    start_sniffer()
