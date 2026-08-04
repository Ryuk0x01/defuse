import os
from utils import normalize_name, get_all_drives


def find_malware(target):
    """Search every accessible directory on every drive to find the malware executable."""
    target_norm = normalize_name(target)

    if os.path.isfile(target):
        return os.path.abspath(target)

    for drive in get_all_drives():
        try:
            for root, dirs, files in os.walk(drive):
                for fname in files:
                    if normalize_name(fname) == target_norm:
                        return os.path.abspath(os.path.join(root, fname))
        except (PermissionError, OSError):
            continue

    return None
