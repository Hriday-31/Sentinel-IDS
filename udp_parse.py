import struct

def parse_udp_packet(raw_data, ip_hdr_len=20):
    """
    Parses UDP header starting at byte offset ip_hdr_len.
    Returns: (src_port, dest_port, length, payload)
    """
    if len(raw_data) < ip_hdr_len + 8:
        return 0, 0, 0, b""

    udp_header = raw_data[ip_hdr_len : ip_hdr_len + 8]

    udp_unpacked = struct.unpack('!HHHH', udp_header)

    src_port = udp_unpacked[0]
    dest_port = udp_unpacked[1]
    length = udp_unpacked[2]

    payload = raw_data[ip_hdr_len + 8 :]

    return src_port, dest_port, length, payload
