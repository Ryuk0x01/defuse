import os
from utils import normalize_name, calculate_sha256, safe_delete_file, get_all_drives


def remove_files(target, target_hash=None):
    """Search every drive and delete files matching by SHA-256 hash or filename."""
    target_norm = normalize_name(target)
    deleted_count = 0

    for drive in get_all_drives():
        try:
            for root, dirs, files in os.walk(drive):
                for fname in files:
                    fpath = os.path.join(root, fname)

                    match = False

                    # Primary: SHA-256 hash match
                    if target_hash:
                        try:
                            file_hash = calculate_sha256(fpath)
                            if file_hash and file_hash == target_hash:
                                match = True
                        except Exception:
                            pass

                    # Fallback: filename/stem match
                    if not match and normalize_name(fname) == target_norm:
                        match = True

                    if match:
                        if safe_delete_file(fpath):
                            deleted_count += 1
        except (PermissionError, OSError):
            continue

    return deleted_count
