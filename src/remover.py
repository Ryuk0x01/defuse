import os
from utils import normalize_name, get_malware_locations, safe_delete_file


def remove_files(sample_path, target_name):
    """Delete malware files in common malware locations by normalized name matching."""
    target_norm = normalize_name(target_name)
    locations = get_malware_locations()
    deleted_any = False

    if sample_path and os.path.isfile(sample_path):
        if safe_delete_file(sample_path):
            print(f"  [+] Deleted file: {sample_path}")
            deleted_any = True

    for loc in locations:
        try:
            for root, _, files in os.walk(loc, topdown=False):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    fn_norm = normalize_name(fname)
                    fname_lower = fname.lower()

                    match = (
                        fn_norm == target_norm
                        or target_norm in fn_norm
                        or target_name.lower() in fname_lower
                    )

                    if match and os.path.isfile(fpath):
                        if safe_delete_file(fpath):
                            print(f"  [+] Deleted file: {fpath}")
                            deleted_any = True

                if root not in locations and os.path.isdir(root):
                    try:
                        if not os.listdir(root):
                            os.rmdir(root)
                            print(f"  [+] Removed empty directory: {root}")
                    except Exception:
                        pass
        except (PermissionError, OSError):
            continue

    return deleted_any
