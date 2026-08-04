import os
from utils import normalize_name, get_malware_locations


def find_malware(target):
    """Search common malware locations for the malware executable."""
    if os.path.isfile(target):
        return os.path.abspath(target)

    target_norm = normalize_name(target)

    for location in get_malware_locations():
        try:
            for root, _, files in os.walk(location):
                for fname in files:
                    if normalize_name(fname) == target_norm:
                        return os.path.abspath(os.path.join(root, fname))
        except (PermissionError, OSError):
            continue

    return None
