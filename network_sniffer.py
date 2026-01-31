from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Check if the packet has an IP layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        # Determine protocol name
        protocol_name = ""
        if proto == 1:
            protocol_name = "ICMP"
        elif proto == 6:
            protocol_name = "TCP"
        elif proto == 17:
            protocol_name = "UDP"
        else:
            protocol_name = str(proto)

        print(f"[*] {protocol_name} Packet: {src_ip} -> {dst_ip}")

        # Try to print payload data if available
        if TCP in packet:
            payload = packet[TCP].payload
            if len(payload) > 0:
                print(f"    Payload (TCP): {bytes(payload)[:50]}...") # Print first 50 bytes
        elif UDP in packet:
            payload = packet[UDP].payload
            if len(payload) > 0:
                print(f"    Payload (UDP): {bytes(payload)[:50]}...")

def main():
    print("Starting Network Sniffer...")
    print("Press Ctrl+C to stop.")
    try:
        # sniff(prn=packet_callback, count=0) # count=0 means infinite
        sniff(prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print("\nStopping Sniffer.")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    main()
