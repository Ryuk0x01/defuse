import os
from finder import get_search_locations
from utils import normalize_name, safe_delete_file


def remove_files(target):
    """Search common locations and delete every matching malware file and startup shortcut safely."""
    target_norm = normalize_name(target)
    startup_removed = False
    files_deleted = False

    for root_dir in get_search_locations():
        is_startup_dir = "startup" in root_dir.lower()
        for root, dirs, files in os.walk(root_dir):
            rel_path = os.path.relpath(root, root_dir)
            if rel_path != "." and rel_path.count(os.sep) >= 3:
                dirs.clear()
                continue

            for fname in files:
                if normalize_name(fname) == target_norm:
                    fpath = os.path.join(root, fname)
                    if safe_delete_file(fpath):
                        files_deleted = True
                        if is_startup_dir or "startup" in root.lower():
                            startup_removed = True

    return startup_removed, files_deleted
