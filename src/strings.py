import os
import re


def extract_ip(filepath):
    """Read printable ASCII and UTF-16LE strings from binary and return the first valid attacker IPv4 address."""
    if not filepath or not os.path.isfile(filepath):
        return "None"

    try:
        with open(filepath, "rb") as f:
            data = f.read()

        ascii_strings = [s.decode("ascii", errors="ignore") for s in re.findall(rb"[\x20-\x7e]{4,}", data)]
        utf16_strings = [s.decode("utf-16le", errors="ignore") for s in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)]
        all_text = "\n".join(ascii_strings + utf16_strings)

        ip_pattern = r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])"
        matches = re.findall(ip_pattern, all_text)

        ignored_ips = {"0.0.0.0", "255.255.255.255"}
        for ip in matches:
            parts = ip.split(".")
            if all(0 <= int(p) <= 255 for p in parts):
                if ip not in ignored_ips:
                    return ip

        return "None"
    except Exception:
        return "None"
