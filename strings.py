import re
import os
from typing import Dict, List, Set


def extract_printable_strings(filepath: str, min_length: int = 4) -> List[str]:
    """
    Extract printable ASCII and UTF-16LE strings directly from a binary file
    without using external CLI tools.
    """
    strings_found = set()
    if not os.path.isfile(filepath):
        return []

    try:
        with open(filepath, "rb") as f:
            data = f.read()

        # 1. ASCII String Extraction
        ascii_pattern = re.compile(rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}')
        for match in ascii_pattern.finditer(data):
            try:
                strings_found.add(match.group().decode('ascii'))
            except UnicodeDecodeError:
                pass

        # 2. UTF-16 LE String Extraction (common in Windows binaries)
        utf16_pattern = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + rb',}')
        for match in utf16_pattern.finditer(data):
            try:
                strings_found.add(match.group().decode('utf-16le'))
            except UnicodeDecodeError:
                pass

    except Exception as e:
        print(f"[-] Error reading file for string extraction: {e}")

    return list(strings_found)


def analyze_strings(filepath: str) -> Dict[str, List[str]]:
    """
    Extracts strings from the binary and parses them for Indicators of Compromise (IOCs):
    - IPv4 Addresses
    - Web URLs
    - Domain Names
    """
    extracted_strings = extract_printable_strings(filepath)

    # Regex Patterns
    ip_pattern = re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
    url_pattern = re.compile(r'https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[^\s"]*)?')
    domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|edu|gov|xyz|info|online|ru|cn)\b', re.IGNORECASE)

    found_ips: Set[str] = set()
    found_urls: Set[str] = set()
    found_domains: Set[str] = set()

    # Generic benign filter to reduce noise from Windows binaries
    ignored_ips = {"0.0.0.0", "255.255.255.255"}

    for s in extracted_strings:
        # Check IPs
        for ip in ip_pattern.findall(s):
            if ip not in ignored_ips:
                found_ips.add(ip)

        # Check URLs
        for url in url_pattern.findall(s):
            found_urls.add(url)

        # Check Domains
        for domain in domain_pattern.findall(s):
            found_domains.add(domain)

    return {
        "ips": sorted(list(found_ips)),
        "urls": sorted(list(found_urls)),
        "domains": sorted(list(found_domains)),
        "raw_count": len(extracted_strings)
    }
