def find_ips(file_path):
    import re
    with open(file_path, 'rb') as f:
        data = f.read()
    
    # search for address1=...
    idx = data.find(b'address1=')
    seen = set()
    while idx != -1:
        start = max(0, idx - 10)
        end = min(len(data), idx + 50)
        chunk = data[start:end]
        seen.add(chunk)
        idx = data.find(b'address1=', idx + 1)
        
    for s in seen:
        print(s.replace(b'\x00', b''))
        
    print("-----")
    # also search for /etc/netplan configurations
    idx2 = data.find(b'addresses: [')
    seen2 = set()
    while idx2 != -1:
        start = max(0, idx2)
        end = min(len(data), idx2 + 100)
        chunk = data[start:end]
        seen2.add(chunk)
        idx2 = data.find(b'addresses: [', idx2 + 1)
        
    for s in seen2:
        print(s.replace(b'\x00', b''))

if __name__ == '__main__':
    find_ips(r"C:\Users\roule\Desktop\TP_4_TP_5\memory\memory\memory.vmem")
