import os
from finder import get_search_locations


def remove_files(target):
    """Delete files and startup shortcuts matching the malware filename or stem across common directories."""
    target_clean = target.strip().lower()
    target_stem = os.path.splitext(target_clean)[0]

    startup_removed = False
    files_deleted = False

    for root_dir in get_search_locations():
        is_startup = "startup" in root_dir.lower()
        for root, dirs, files in os.walk(root_dir):
            rel_path = os.path.relpath(root, root_dir)
            if rel_path != "." and rel_path.count(os.sep) >= 3:
                dirs.clear()
                continue

            for fname in files:
                fname_lower = fname.lower()
                fname_stem = os.path.splitext(fname_lower)[0]

                if (
                    fname_lower == target_clean
                    or fname_lower == f"{target_stem}.exe"
                    or fname_lower == f"{target_stem}.lnk"
                    or fname_stem == target_stem
                    or fname_stem.replace("-", "").replace("_", "") == target_stem.replace("-", "").replace("_", "")
                ):
                    fpath = os.path.join(root, fname)
                    try:
                        os.remove(fpath)
                        files_deleted = True
                        if is_startup or "startup" in root.lower():
                            startup_removed = True
                    except Exception:
                        pass

    return startup_removed, files_deleted
