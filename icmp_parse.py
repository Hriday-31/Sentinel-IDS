import struct

def parse_icmp_packet(raw_data, ip_hdr_len=20):
    """
    Parses ICMP header starting at byte offset ip_hdr_len.
    Returns: (icmp_type, code, checksum, payload)
    """
    if len(raw_data) < ip_hdr_len + 8:
        return 0, 0, 0, b""

    icmp_header = raw_data[ip_hdr_len : ip_hdr_len + 8]

    icmp_unpacked = struct.unpack('!BBHHH', icmp_header)

    icmp_type = icmp_unpacked[0]
    code = icmp_unpacked[1]
    checksum = icmp_unpacked[2]

    payload = raw_data[ip_hdr_len + 8 :]

    return icmp_type, code, checksum, payload
