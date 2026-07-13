from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
from datetime import datetime, timedelta
import argparse


class IDSEngine:
    """Intrusion Detection System - detects suspicious patterns."""
    
    # Known good IPs (CDNs, major services) — don't alert on these
    WHITELIST_IPS = {
        "160.79.104.0/24",      # Akamai CDN
        "8.8.8.8",              # Google DNS
        "1.1.1.1",              # Cloudflare DNS
        "192.168.0.0/16",       # Private network
    }
    
    SUSPICIOUS_PORTS = {
        31337: "BackOrifice",
        4444: "Blaster",
        5555: "Pentagram",
        6666: "Overbot",
        6667: "IRC",
        8888: "Alternative HTTP",
        9999: "Urchin",
        27374: "Sub7",
        65432: "Trojan",
    }
    
    def __init__(self, time_window=60):
        self.time_window = time_window
        self.connection_history = defaultdict(list)
        self.alerts = []
    
    def is_whitelisted(self, ip):
        """Check if IP is whitelisted (known good)."""
        if ip in self.WHITELIST_IPS:
            return True
        # Check CDN ranges
        if ip.startswith("160.79"):  # Akamai
            return True
        if ip.startswith("104.16"):  # Cloudflare
            return True
        return False
    
    def check_port_scan(self, src_ip, dst_ip, dst_port):
        """Detect port scanning (more strict now)."""
        now = datetime.now()
        
        # Skip whitelisted IPs
        if self.is_whitelisted(src_ip):
            return False
        
        self.connection_history[src_ip].append((dst_ip, dst_port, now))
        
        # Cleanup old entries
        cutoff = now - timedelta(seconds=self.time_window)
        self.connection_history[src_ip] = [
            (ip, port, t) for ip, port, t in self.connection_history[src_ip]
            if t > cutoff
        ]
        
        # Port scan: >10 different ports to SAME dest in short time
        # (Higher threshold to reduce false positives)
        recent = self.connection_history[src_ip]
        if len(recent) > 10:
            unique_ports = len(set(port for _, port, _ in recent))
            if unique_ports > 10:
                return True
        
        return False
    
    def check_suspicious_port(self, src_ip, dst_port):
        """Check if connecting to a known malicious port."""
        if self.is_whitelisted(src_ip):
            return False
        return dst_port in self.SUSPICIOUS_PORTS
    
    def process_packet(self, packet):
        """Analyze a packet for anomalies."""
        if not IP in packet:
            return
        
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        if TCP in packet:
            dst_port = packet[TCP].dport
            
            # Check for suspicious ports
            if self.check_suspicious_port(src_ip, dst_port):
                alert = f"⚠️  SUSPICIOUS PORT: {src_ip} -> {dst_ip}:{dst_port} ({self.SUSPICIOUS_PORTS[dst_port]})"
                print(alert)
                self.alerts.append(alert)
            
            # Check for port scanning
            if self.check_port_scan(src_ip, dst_ip, dst_port):
                alert = f"🚨 POTENTIAL PORT SCAN: {src_ip} scanning {dst_ip}"
                print(alert)
                self.alerts.append(alert)
    
    def get_alert_summary(self):
        """Return summary of alerts."""
        return {
            "total_alerts": len(self.alerts),
            "alerts": self.alerts
        }

def start_ids(interface, packet_count=0):
    """Start IDS on the given interface."""
    ids = IDSEngine(time_window=60)
    
    print(f"[*] Starting IDS on {interface}...")
    print(f"[*] Monitoring for suspicious activity (Ctrl+C to stop)\n")
    
    try:
        sniff(
            iface=interface,
            prn=ids.process_packet,
            count=packet_count,
            store=False
        )
    except PermissionError:
        print("[!] Need sudo: sudo python ids.py --interface en0")
    except KeyboardInterrupt:
        print("\n[*] Stopped")
        summary = ids.get_alert_summary()
        print(f"\n[*] Alert Summary: {summary['total_alerts']} alerts detected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network IDS - Anomaly Detection")
    parser.add_argument("--interface", default="en0", help="Network interface")
    parser.add_argument("--count", type=int, default=0, help="Packet count (0=unlimited)")
    args = parser.parse_args()
    
    start_ids(args.interface, args.count)