from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

log_file = "packets.txt"

def get_protocol(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "OTHER"

def process_packet(packet):
    if packet.haslayer(IP):
        ip_layer = packet[IP]

        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol = get_protocol(packet)

        src_port = ""
        dst_port = ""

        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        log = f"""
Time: {datetime.now()}
Source IP: {src_ip}
Destination IP: {dst_ip}
Protocol: {protocol}
Source Port: {src_port}
Destination Port: {dst_port}
----------------------------------------
"""

        print(log)

        with open(log_file, "a") as f:
            f.write(log)

print("🚀 Starting Packet Sniffer... Press CTRL+C to stop\n")

sniff(prn=process_packet, store=False)