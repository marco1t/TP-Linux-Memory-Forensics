import dpkt
import socket

def mac_addr(address):
    return ':'.join('%02x' % b for b in address)

def inet_to_str(inet):
    try:
        return socket.inet_ntop(socket.AF_INET, inet)
    except ValueError:
        return socket.inet_ntop(socket.AF_INET6, inet)

def analyze_pcap(filename):
    print(f"Opening {filename}")
    with open(filename, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        
        target_mac = None
        target_ip = None
        
        # Pass 1: find willselfdestruct.com MAC address
        f.seek(0)
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP): continue
                ip = eth.data
                if not isinstance(ip.data, dpkt.tcp.TCP): continue
                tcp = ip.data
                if tcp.dport == 80 and len(tcp.data) > 0:
                    payload = tcp.data.decode('utf-8', errors='ignore')
                    if 'willselfdestruct.com' in payload and 'POST' in payload:
                        print(f"[{ts}] Found willselfdestruct.com POST from IP {inet_to_str(ip.src)}")
                        target_mac = eth.src
                        target_ip = ip.src
                        print(f"   MAC Address: {mac_addr(target_mac)}")
                        print(f"   Payload: {payload[:200]}")
                        break
            except Exception as e:
                continue

        if not target_mac:
            print("Could not find the willselfdestruct.com request.")
            return

        print("\n--- Pass 2: Finding other HTTP requests from this MAC address ---")
        f.seek(0)
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if eth.src == target_mac:
                    ip = eth.data
                    if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.tcp.TCP):
                        tcp = ip.data
                        if tcp.dport == 80 and len(tcp.data) > 0:
                            payload = tcp.data.decode('utf-8', errors='ignore')
                            if 'Host:' in payload:
                                lines = payload.split('\r\n')
                                host = next((line for line in lines if line.startswith('Host:')), '')
                                # check for common logins, webmails, or social media!
                                if 'login' in payload.lower() or 'mail' in host.lower() or 'yahoo' in host.lower() or 'facebook' in host.lower() or 'hotmail' in host.lower() or 'MSN' in host:
                                    print(f"[{ts}] HTTP Request to {host}")
                                    if 'POST' in payload:
                                        print(payload[:300])
                                        print("======")
            except Exception as e:
                continue

if __name__ == '__main__':
    analyze_pcap('nitroba.pcap')
