def search_ip_and_path(file_path):
    with open(file_path, 'rb') as f:
        data = f.read()
        
    for target in [b'/nettstat', b'inet 192.168.', b'inet 10.', b'inet 172.', b'inet addr:19', b'inet addr:10', b'inet addr:172']:
        idx = data.find(target)
        seen = set()
        while idx != -1:
            start = max(0, idx - 20)
            end = min(len(data), idx + 100)
            chunk = data[start:end]
            seen.add(chunk)
            if len(seen) > 20: # just get first 20 to avoid spam
                break
            idx = data.find(target, idx + 1)
            
        print(f"--- Results for {target} ---")
        for s in seen:
            print(s.replace(b'\x00', b''))

if __name__ == '__main__':
    search_ip_and_path(r"C:\Users\roule\Desktop\TP_4_TP_5\memory\memory\memory.vmem")
