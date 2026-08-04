import os
from utils import normalize_name, get_malware_locations, safe_delete_file


def remove_files(sample_path, target_name):
    """Delete malware files in common malware locations by normalized name matching."""
    target_norm = normalize_name(target_name)
    locations = get_malware_locations()
    deleted_any = False

    def check_and_remove_empty_parent(filepath):
        parent_dir = os.path.dirname(filepath)
        while parent_dir and parent_dir not in locations and os.path.isdir(parent_dir):
            try:
                if not os.listdir(parent_dir):
                    os.rmdir(parent_dir)
                    print(f"  [+] Removed empty directory: {parent_dir}")
                    parent_dir = os.path.dirname(parent_dir)
                else:
                    break
            except Exception:
                break

    if sample_path and os.path.isfile(sample_path):
        if safe_delete_file(sample_path):
            print(f"  [+] Deleted file: {sample_path}")
            deleted_any = True
            check_and_remove_empty_parent(sample_path)

    for loc in locations:
        try:
            for root, _, files in os.walk(loc):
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
                            check_and_remove_empty_parent(fpath)
        except (PermissionError, OSError):
            continue

    return deleted_any
