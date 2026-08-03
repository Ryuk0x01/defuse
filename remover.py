import os
from typing import Dict, Any, List, Set
from utils import calculate_sha256, print_error


def get_search_directories() -> List[str]:
    """Build list of common writable Windows directories to hunt for malware copies."""
    search_dirs = set()

    userprofile = os.environ.get("USERPROFILE")
    if userprofile and os.path.isdir(userprofile):
        search_dirs.add(os.path.join(userprofile, "Documents"))
        search_dirs.add(os.path.join(userprofile, "Desktop"))
        search_dirs.add(os.path.join(userprofile, "Downloads"))

    appdata = os.environ.get("APPDATA")
    if appdata and os.path.isdir(appdata):
        search_dirs.add(appdata)
        search_dirs.add(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))

    localappdata = os.environ.get("LOCALAPPDATA")
    if localappdata and os.path.isdir(localappdata):
        search_dirs.add(localappdata)

    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp_dir and os.path.isdir(temp_dir):
        search_dirs.add(temp_dir)

    programdata = os.environ.get("PROGRAMDATA")
    if programdata and os.path.isdir(programdata):
        search_dirs.add(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

    return [d for d in search_dirs if os.path.exists(d)]


def remove_startup_persistence(target_info: Dict[str, Any]) -> int:
    """Scans Startup folders for matching shortcuts or binaries and deletes them."""
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_hash = target_info.get("sha256", "").lower()

    removed_count = 0

    startup_dirs = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        startup_dirs.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    programdata = os.environ.get("PROGRAMDATA")
    if programdata:
        startup_dirs.append(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

    for s_dir in startup_dirs:
        if os.path.isdir(s_dir):
            for filename in os.listdir(s_dir):
                file_path = os.path.join(s_dir, filename)
                if not os.path.isfile(file_path):
                    continue

                fname_lower = filename.lower()
                is_match = False

                if fname_lower in (target_name, f"{target_stem}.lnk", f"{target_stem}.exe"):
                    is_match = True
                elif target_hash and calculate_sha256(file_path) == target_hash:
                    is_match = True

                if is_match:
                    try:
                        os.remove(file_path)
                        removed_count += 1
                    except Exception as e:
                        print_error(f"Failed to remove startup file '{file_path}': {e}")

    return removed_count


def search_and_delete_copies(target_info: Dict[str, Any]) -> int:
    """Recursively scans target directories and deletes matching malware copies via hash or filename."""
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_hash = target_info.get("sha256", "").lower()

    search_dirs = get_search_directories()
    deleted_count = 0
    matched_dirs_to_clean: Set[str] = set()

    for root_dir in search_dirs:
        for root, dirs, files in os.walk(root_dir):
            rel_path = os.path.relpath(root, root_dir)
            if rel_path != "." and rel_path.count(os.sep) >= 3:
                dirs.clear()
                continue

            for fname in files:
                fpath = os.path.abspath(os.path.join(root, fname))
                fname_lower = fname.lower()
                is_match = False

                if target_hash and calculate_sha256(fpath) == target_hash:
                    is_match = True
                elif fname_lower == target_name or (target_stem and fname_lower == f"{target_stem}.exe"):
                    is_match = True

                if is_match:
                    try:
                        os.remove(fpath)
                        deleted_count += 1
                        matched_dirs_to_clean.add(root)
                    except Exception as e:
                        print_error(f"Failed to delete malware file '{fpath}': {e}")

    for folder in matched_dirs_to_clean:
        try:
            if os.path.isdir(folder) and not os.listdir(folder):
                os.rmdir(folder)
        except Exception:
            pass

    return deleted_count
