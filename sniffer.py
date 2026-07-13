from scapy.all import sniff, IP, TCP, UDP, ICMP
import argparse


def packet_callback(packet):
    """Called for each captured packet."""
    
    # Only process IP packets
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto
        
        # Determine protocol name
        if protocol == 6:
            proto_name = "TCP"
        elif protocol == 17:
            proto_name = "UDP"
        elif protocol == 1:
            proto_name = "ICMP"
        else:
            proto_name = f"Other({protocol})"
        
        print(f"{src_ip} -> {dst_ip} [{proto_name}]")
        
        # If TCP, show ports
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            print(f"  TCP {src_port} -> {dst_port}")
        
        # If UDP, show ports
        if UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"  UDP {src_port} -> {dst_port}")


def start_sniffer(interface, packet_count=0):
    """Start packet sniffing on the given interface.
    
    Args:
        interface: Network interface name (e.g., 'en0')
        packet_count: Number of packets to capture (0 = unlimited)
    """
    print(f"[*] Starting packet sniffer on {interface}...")
    print(f"[*] Capturing packets (Ctrl+C to stop)\n")
    
    try:
        sniff(
            iface=interface,
            prn=packet_callback,
            count=packet_count,
            store=False
        )
    except PermissionError:
        print("[!] Error: Need root/sudo for packet capture")
        print("    Try: sudo python sniffer.py --interface en0")
    except Exception as e:
        print(f"[!] Error: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Basic Packet Sniffer")
    parser.add_argument("--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0=unlimited)")
    args = parser.parse_args()
    
    start_sniffer(args.interface, args.count)