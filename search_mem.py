import re

def search_memory(file_path):
    # regexes to search
    # 1. UID 1001 in /etc/passwd format: username:x:1001:1001
    uid_regex = re.compile(b'([a-z_][a-z0-9_-]*):x:1001:1001:', re.IGNORECASE)
    # 2. IP address from which malicious file was downloaded (e.g. wget or curl followed by http/IP)
    url_regex = re.compile(b'(?:wget|curl) http://([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})[a-zA-Z0-9_\-\./\?=&]*', re.IGNORECASE)
    
    found_users = set()
    found_urls = set()
    
    chunk_size = 100 * 1024 * 1024 # 100 MB
    with open(file_path, 'rb') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            
            for match in uid_regex.findall(chunk):
                found_users.add(match)
            for match in url_regex.findall(chunk):
                found_urls.add(match)

    print("Found UID 1001 users:", found_users)
    print("Found download URLs/IPs:", found_urls)

if __name__ == '__main__':
    search_memory(r"C:\Users\roule\Desktop\TP_4_TP_5\memory\memory\memory.vmem")
