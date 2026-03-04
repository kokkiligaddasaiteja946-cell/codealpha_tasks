from scapy.all import *
import sys
import threading
import time
from datetime import datetime
import argparse

class NetworkSniffer:
    def __init__(self, interface=None, filter_str="", count=0, verbose=True):
        self.interface = interface
        self.filter_str = filter_str
        self.count = count
        self.verbose = verbose
        self.packet_count = 0
        self.stats = {
            'tcp': 0, 'udp': 0, 'icmp': 0, 'arp': 0, 'dns': 0,
            'http': 0, 'https': 0, 'ssh': 0, 'total_bytes': 0
        }
        
    def print_header(self):
        print("=" * 80)
        print("🛡️  HACKERAI NETWORK SNIFFER  🛡️")
        print("=" * 80)
        print(f"Interface: {self.interface or 'default'}")
        print(f"Filter: {self.filter_str or 'all traffic'}")
        print(f"Capture limit: {self.count or 'infinite'}")
        print("=" * 80)
        print(f"{'#':<3} {'Time':<20} {'Proto':<6} {'Src > Dst':<35} {'Info':<40}")
        print("-" * 80)

    def dissect_packet(self, pkt):
        """Analyze and display packet information"""
        self.packet_count += 1
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto = pkt[IP].proto
            length = len(pkt)
            
            self.stats['total_bytes'] += length
            protocol_info = ""
            if TCP in pkt:
                self.stats['tcp'] += 1
                sport, dport = pkt[TCP].sport, pkt[TCP].dport
                flags = pkt[TCP].flags
                if sport == 80 or dport == 80:
                    self.stats['http'] += 1
                    protocol_info = f"HTTP/{'S' if TCP in pkt and pkt[TCP].dport == 443 else ''}"
                elif sport == 443 or dport == 443:
                    self.stats['https'] += 1
                    protocol_info = "HTTPS"
                elif sport == 22 or dport == 22:
                    self.stats['ssh'] += 1
                    protocol_info = "SSH"
                else:
                    protocol_info = f"TCP:{sport}->{dport} F:{flags}"
                    
            elif UDP in pkt:
                self.stats['udp'] += 1
                sport, dport = pkt[UDP].sport, pkt[UDP].dport
                if sport == 53 or dport == 53:
                    self.stats['dns'] += 1
                    protocol_info = "DNS"
                else:
                    protocol_info = f"UDP:{sport}->{dport}"
                    
            elif ICMP in pkt:
                self.stats['icmp'] += 1
                protocol_info = f"ICMP:{pkt[ICMP].type}"
            else:
                protocol_info = f"IP:{proto}"
            src_dst = f"{src_ip}:{pkt[IP].sport if TCP in pkt or UDP in pkt else ''} > {dst_ip}:{pkt[IP].dport if TCP in pkt or UDP in pkt else ''}"
            print(f"{self.packet_count:<3} {timestamp:<20} {protocol_info[:5]:<6} {src_dst:<35} {pkt.summary()[:35]:<40}")
            if self.verbose and (TCP in pkt or UDP in pkt) and len(pkt) > 40:
                payload = bytes(pkt[TCP].payload) if TCP in pkt else bytes(pkt[UDP].payload)
                if len(payload) > 0:
                    print(f"    Payload (first 50B): {payload[:50].hex()} | {self.payload_to_ascii(payload[:50])}")
        
        elif ARP in pkt:
            self.stats['arp'] += 1
            print(f"{self.packet_count:<3} {timestamp:<20} ARP  {<35} {pkt.summary()}")
    
    @staticmethod
    def payload_to_ascii(payload):
        """Convert hex payload to readable ASCII"""
        return ''.join(chr(b) if 32 <= b <= 126 else '.' for b in payload)

    def print_stats(self):
        """Display capture statistics"""
        print("\n" + "=" * 80)
        print("📊  CAPTURE STATISTICS  📊")
        print("=" * 80)
        print(f"Total packets: {self.packet_count}")
        print(f"Total bytes: {self.stats['total_bytes']:,}")
        print(f"TCP: {self.stats['tcp']} | UDP: {self.stats['udp']} | ICMP: {self.stats['icmp']} | ARP: {self.stats['arp']}")
        print(f"DNS: {self.stats['dns']} | HTTP: {self.stats['http']} | HTTPS: {self.stats['https']} | SSH: {self.stats['ssh']}")
        print("=" * 80)

    def sniff_callback(self, packet):
        """Packet capture callback"""
        self.dissect_packet(packet)
        if self.count > 0 and self.packet_count >= self.count:
            self.sniffer.stop()

    def run(self):
        """Start packet capture"""
        self.print_header()
        
        try:
            self.sniffer = sniff(
                iface=self.interface,
                filter=self.filter_str,
                prn=self.sniff_callback,
                store=0, 
                stop_filter=lambda x: self.count > 0 and self.packet_count >= self.count
            )
        except KeyboardInterrupt:
            print("\n\n[!] Capture stopped by user (Ctrl+C)")
        finally:
            self.print_stats()

def main():
    parser = argparse.ArgumentParser(description="HackerAI Network Sniffer")
    parser.add_argument("-i", "--interface", help="Network interface to sniff (e.g., eth0, wlan0)")
    parser.add_argument("-f", "--filter", help="BPF filter (e.g., 'tcp port 80', 'udp port 53')")
    parser.add_argument("-c", "--count", type=int, help="Number of packets to capture")
    parser.add_argument("-q", "--quiet", action="store_true", help="Quiet mode (less verbose)")
    
    args = parser.parse_args()
    
    if not args.interface:
        interfaces = get_if_list()
        print("Available interfaces:")
        for i, iface in enumerate(interfaces[:5], 1):  # Show first 5
            print(f"  {i}. {iface}")
        args.interface = input("\nSelect interface (or press Enter for default): ").strip() or interfaces[0]
    
    sniffer = NetworkSniffer(
        interface=args.interface,
        filter_str=args.filter or "",
        count=args.count or 0,
        verbose=not args.quiet
    )
    
    print(f"[+] Starting capture on {args.interface}...")
    sniffer.run()

if __name__ == "__main__":
    main()