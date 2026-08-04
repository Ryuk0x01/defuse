import os
from utils import normalize_name, calculate_sha256, safe_delete_file, get_all_drives


def remove_files(sample_path, target_name):
    """Delete malware copies by SHA-256 hash or normalized filename matching across all drives."""
    target_norm = normalize_name(target_name)
    sample_hash = calculate_sha256(sample_path) if sample_path else None
    deleted_any = False

    for drive in get_all_drives():
        try:
            for root, dirs, files in os.walk(drive):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    match = False

                    if sample_hash:
                        try:
                            file_hash = calculate_sha256(fpath)
                            if file_hash and file_hash == sample_hash:
                                match = True
                        except Exception:
                            pass

                    if not match and normalize_name(fname) == target_norm:
                        match = True

                    if match:
                        if safe_delete_file(fpath):
                            deleted_any = True
        except (PermissionError, OSError):
            continue

    return deleted_any
