import re

def extract_iocs(content):
    urls = re.findall(r'https?://[^\s]+', content)
    ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', content)

    return {
        "urls": urls,
        "ips": ips
    }