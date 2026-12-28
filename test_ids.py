import socket
import time
import sys
import urllib.request


def get_target_ip():
    """Detect active network IP address to ensure packets cross raw socket driver."""
    try:
        hostname = socket.gethostname()
        all_ips = socket.gethostbyname_ex(hostname)[2]
        for ip in all_ips:
            if not ip.startswith("127."):
                return ip
        return socket.gethostbyname(hostname)
    except Exception:
        return "127.0.0.1"


TARGET_HOST = get_target_ip()


def simulate_port_scan():
    print(f"[*] Simulating Port Scan attack against {TARGET_HOST}...")
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 8080, 3306, 5432]
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.1)
            s.connect_ex((TARGET_HOST, port))
            s.close()
        except Exception:
            pass
        time.sleep(0.03)
    print("[+] Port Scan simulation finished.\n")


def simulate_udp_burst():
    print(f"[*] Simulating UDP Flood burst against {TARGET_HOST}...")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(40):
        try:
            s.sendto(b"SYNTHETIC_UDP_FLOOD_PAYLOAD_TEST", (TARGET_HOST, 9999))
        except Exception:
            pass
        time.sleep(0.01)
    s.close()
    print("[+] UDP Flood simulation finished.\n")


def simulate_sqli_payload():
    print(f"[*] Simulating SQL Injection malicious payload request...")
    try:
        req = urllib.request.Request(f"http://{TARGET_HOST}:5000/?query=UNION+SELECT+*+FROM+users")
        urllib.request.urlopen(req, timeout=1)
    except Exception:
        pass
    print("[+] SQL Injection simulation request sent.\n")


if __name__ == "__main__":
    print("=========================================")
    print("  Sentinel IDS Test Traffic Generator")
    print(f"  Target Network Interface: {TARGET_HOST}")
    print("=========================================\n")

    simulate_port_scan()
    simulate_udp_burst()
    simulate_sqli_payload()

    print("[+] All traffic simulations complete. Check your IDS Web UI / log files!")
