import json
import argparse
from datetime import datetime
from scapy.all import sniff, IP, TCP
from ids import IDSEngine


def start_monitoring(interface, output_file=None, packet_count=0):
    """Start IDS monitoring on the given interface."""
    
    print(f"[*] Network IDS Starting")
    print(f"[*] Interface: {interface}")
    print(f"[*] Monitoring for suspicious activity (Ctrl+C to stop)\n")
    
    ids = IDSEngine(time_window=60)
    packet_count_actual = 0
    
    def packet_handler(packet):
        """Handle each packet."""
        nonlocal packet_count_actual
        packet_count_actual += 1
        
        if not IP in packet:
            return
        
        # Process through IDS
        ids.process_packet(packet)
    
    try:
        sniff(
            iface=interface,
            prn=packet_handler,
            count=packet_count,
            store=False
        )
    except PermissionError:
        print("[!] Need sudo: sudo python monitor.py --interface en0")
        return
    except KeyboardInterrupt:
        pass
    
    # Always save summary
    summary = ids.get_alert_summary()
    
    print(f"\n[*] Monitoring stopped")
    print(f"[*] Packets captured: {packet_count_actual}")
    print(f"[*] Total alerts: {summary['total_alerts']}")
    
    if output_file:
        result = {
            "timestamp": datetime.now().isoformat(),
            "interface": interface,
            "packets_captured": packet_count_actual,
            "total_alerts": summary['total_alerts'],
            "alerts": summary['alerts']
        }
        with open(output_file, 'w') as f:
            json.dump(result, f, indent=2)
        print(f"[*] Results saved to: {output_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network IDS Monitor")
    parser.add_argument("--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--output", help="Save results to JSON file")
    parser.add_argument("--count", type=int, default=0, help="Packet count (0=unlimited)")
    args = parser.parse_args()
    
    start_monitoring(args.interface, args.output, args.count)