from scapy.all import *

packets = rdpcap("/home/istam/xss_traffic.pcap")

print(f"Total packets: {len(packets)}\n")
print("="*60)
print("ANALYSIS OF XSS TRAFFIC")
print("="*60)

for i, pkt in enumerate(packets):
    if pkt.haslayer(Raw):
        payload = bytes(pkt[Raw].load)
        if b'alert' in payload or b'script' in payload or b'onerror' in payload:
            print(f"\n=== Packet #{i} ===")
            if payload.startswith(b'GET'):
                print("[*] HTTP GET REQUEST with XSS payload")
            elif payload.startswith(b'POST'):
                print("[*] HTTP POST REQUEST with XSS payload")
            elif payload.startswith(b'HTTP/'):
                print("[*] HTTP RESPONSE containing XSS payload")
            decoded = payload.decode('utf-8', errors='ignore')
            first_line = decoded.split('\r\n')[0]
            print(f"First line: {first_line}")
            if '\r\n\r\n' in decoded:
                body = decoded.split('\r\n\r\n', 1)[1]
                print(f"\nBody (first 800 chars):\n{body[:800]}")
            print("-"*60)
