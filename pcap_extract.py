import dpkt
import socket
import re

def mac_addr(address):
    return ':'.join('%02x' % b for b in address)

def str_to_mac(mac_str):
    return bytes.fromhex(mac_str.replace(':', ''))

target_mac = str_to_mac('00:17:f2:e2:c0:ce')

def analyze_pcap(filename):
    with open(filename, 'rb') as f:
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
                            if 'POST ' in payload:
                                # Look for email parameters
                                emails = re.findall(r'[a-zA-Z0-9._%+-]+%40[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', payload)
                                unencoded = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', payload)
                                if emails or unencoded:
                                    print(f"Emails found in POST: {emails} {unencoded}")
                                    print(payload[:300])
                                    print("-" * 50)
                            if 'Cookie: ' in payload:
                                # Sometimes user info is in cookies
                                if 'login=' in payload or 'user=' in payload or 'c_user=' in payload:
                                    cookies = re.findall(r'(c_user=\d+|login=[^; \r\n]+|user=[^; \r\n]+)', payload)
                                    if cookies:
                                        print(f"Cookies found: {cookies}")
            except Exception as e:
                continue

if __name__ == '__main__':
    analyze_pcap('nitroba.pcap')
