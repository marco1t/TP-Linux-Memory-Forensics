def fast_search(file_path):
    target1 = b'youtube_downloader.elf'
    target2 = b':x:1001:1001:'
    
    with open(file_path, 'rb') as f:
        data = f.read()  # Load 4GB into RAM, hopefully we have enough memory
        
    print("Searching for strings...")
    
    idx = data.find(target1)
    seen_urls = set()
    while idx != -1:
        # extract window around it
        start = max(0, idx - 100)
        end = min(len(data), idx + 50)
        chunk = data[start:end]
        if b'http://' in chunk or b'wget ' in chunk or b'curl ' in chunk:
            seen_urls.add(chunk)
        idx = data.find(target1, idx + 1)
        
    print("Found context for youtube_downloader:")
    for url in seen_urls:
        print(url.replace(b'\x00', b''))
        
    idx2 = data.find(target2)
    seen_users = set()
    while idx2 != -1:
        start = max(0, idx2 - 50)
        end = min(len(data), idx2 + 20)
        chunk = data[start:end]
        seen_users.add(chunk)
        idx2 = data.find(target2, idx2 + 1)
        
    print("Found context for 1001:1001:")
    for user in seen_users:
        print(user.replace(b'\x00', b''))

if __name__ == '__main__':
    fast_search(r"C:\Users\roule\Desktop\TP_4_TP_5\memory\memory\memory.vmem")
