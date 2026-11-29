from scapy.all import *
import zlib

def http_callback(packet):
    if packet.haslayer(TCP) and packet.haslayer(Raw):
        payload = bytes(packet[Raw].load)
        
        if payload.startswith((b'GET ', b'POST ', b'HTTP/')):
            print("\n" + "="*50)
            parts = payload.split(b'\r\n\r\n', 1)
            headers_raw = parts[0].decode('utf-8', errors='ignore')
            body = parts[1] if len(parts) > 1 else b''
            
            if payload.startswith(b'GET') or payload.startswith(b'POST'):
                print("[*] HTTP REQUEST")
                print(headers_raw.split('\r\n')[0])
            elif payload.startswith(b'HTTP/'):
                print("[*] HTTP RESPONSE")
                print(headers_raw.split('\r\n')[0])
                
                if 'Content-Encoding: gzip' in headers_raw:
                    try:
                        body = zlib.decompress(body, 16 + zlib.MAX_WBITS)
                        print("[+] Decompressed (gzip)")
                    except Exception as e:
                        print(f"[-] Decompression error: {e}")
                
                print("\n--- BODY (first 500 chars) ---")
                print(body.decode('utf-8', errors='ignore')[:500])
                print("--------------------------------")

print("[*] Sniffing on port 8008... Press Ctrl+C to stop")
packets = sniff(filter="tcp port 8008", prn=http_callback, store=True)
wrpcap("/home/istam/xss_traffic.pcap", packets)
print(f"\n[+] Saved {len(packets)} packets to /home/istam/xss_traffic.pcap")
