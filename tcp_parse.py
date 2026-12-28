import struct

def parse_tcp_packet(raw_data, ip_hdr_len=20):
    """
    Parses TCP header starting at byte offset ip_hdr_len.
    Returns: (src_port, dest_port, syn, ack, fin, rst, psh, urg, payload)
    """
    if len(raw_data) < ip_hdr_len + 20:
        return 0, 0, 0, 0, 0, 0, 0, 0, b""

    tcp_header = raw_data[ip_hdr_len : ip_hdr_len + 20]

    tcp_unpacked = struct.unpack('!HHLLBBHHH', tcp_header)

    src_port = tcp_unpacked[0]
    dest_port = tcp_unpacked[1]
    data_offset_reserved = tcp_unpacked[4]
    
    tcp_hdr_len = (data_offset_reserved >> 4) * 4
    flags = tcp_unpacked[5]

    urg = (flags & 32) >> 5
    ack = (flags & 16) >> 4
    psh = (flags & 8) >> 3
    rst = (flags & 4) >> 2
    syn = (flags & 2) >> 1
    fin = flags & 1

    payload_offset = ip_hdr_len + tcp_hdr_len
    payload = raw_data[payload_offset:]

    return (
        src_port,
        dest_port,
        syn,
        ack,
        fin,
        rst,
        psh,
        urg,
        payload
    )
