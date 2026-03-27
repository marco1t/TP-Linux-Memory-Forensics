import re

def search_pcap(filename, patterns):
    print("Reading", filename)
    with open(filename, 'rb') as f:
        data = f.read()
    
    print("Read", len(data), "bytes")
    
    for name, pattern in patterns.items():
        matches = list(re.finditer(pattern, data, re.IGNORECASE))
        if matches:
            print(f"--- MATCHES FOR {name}: {len(matches)} ---")
            for m in matches[:5]: # Show first 5
                start = max(0, m.start() - 50)
                end = min(len(data), m.end() + 100)
                try:
                    snippet = data[start:end].decode('utf-8', errors='replace')
                    snippet = snippet.replace('\r', ' ').replace('\n', ' ')
                    print(snippet)
                except:
                    pass

if __name__ == '__main__':
    patterns = {
        'amy smith': b'amy.*smith',
        'burt greedom': b'burt',
        'tuck gorge': b'gorge',
        'ava book': b'ava.*book',
        'johnny coach': b'johnny.*coach',
        'jeremy ledvkin': b'jeremy.*ledvkin',
        'nancy colburne': b'nancy.*colburne',
        'tamara perkins': b'tamara.*perkins',
        'esther pringle': b'esther.*pringle',
        'asar misrad': b'asar.*misrad',
        'jenny kant': b'jenny.*kant'
    }
    
    search_pcap('nitroba.pcap', patterns)
