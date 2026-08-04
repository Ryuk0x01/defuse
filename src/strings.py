import os
import re


def extract_ips(filepath):
    """Extract printable strings from executable and detect IPv4 addresses using regex."""
    if not os.path.isfile(filepath):
        return []

    try:
        with open(filepath, "rb") as f:
            data = f.read()

        strings = re.findall(rb"[\x20-\x7e]{4,}", data)
        text = "\n".join(s.decode("ascii", errors="ignore") for s in strings)

        ip_pattern = r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])"
        matches = re.findall(ip_pattern, text)

        valid_ips = []
        for ip in matches:
            parts = ip.split(".")
            if all(0 <= int(p) <= 255 for p in parts):
                if ip not in valid_ips:
                    valid_ips.append(ip)

        return valid_ips
    except Exception:
        return []
