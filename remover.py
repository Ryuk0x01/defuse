import os
import shutil
from typing import Dict, Any, List, Set
from utils import print_info, print_success, print_warning, print_error, calculate_sha256


def get_search_directories() -> List[str]:
    """Dynamically build list of common writable Windows directories to hunt for malware copies."""
    search_dirs = set()

    # User Profile Root (e.g. C:\Users\<Username>)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile and os.path.isdir(userprofile):
        search_dirs.add(os.path.join(userprofile, "Documents"))
        search_dirs.add(os.path.join(userprofile, "Desktop"))
        search_dirs.add(os.path.join(userprofile, "Downloads"))

    # AppData Folders
    appdata = os.environ.get("APPDATA")
    if appdata and os.path.isdir(appdata):
        search_dirs.add(appdata)
        search_dirs.add(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))

    localappdata = os.environ.get("LOCALAPPDATA")
    if localappdata and os.path.isdir(localappdata):
        search_dirs.add(localappdata)

    # Temp Folders
    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp_dir and os.path.isdir(temp_dir):
        search_dirs.add(temp_dir)

    # System Common Startup Folder
    programdata = os.environ.get("PROGRAMDATA")
    if programdata and os.path.isdir(programdata):
        search_dirs.add(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

    return [d for d in search_dirs if os.path.exists(d)]


def remove_startup_persistence(target_info: Dict[str, Any]) -> int:
    """
    Scans Current User & Common Startup folders for matching shortcuts or binaries and deletes them.
    """
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_hash = target_info.get("sha256", "").lower()

    print_info("Scanning Windows Startup folders for persistence shortcuts/files...")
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
                        print_success(f"Removed Startup folder file: {file_path}")
                        removed_count += 1
                    except Exception as e:
                        print_error(f"Failed to remove startup file '{file_path}': {e}")

    if removed_count == 0:
        print_info("No malware files or shortcuts found in Startup folders.")

    return removed_count


def search_and_delete_copies(target_info: Dict[str, Any]) -> int:
    """
    Recursively scans common writable target directories (Documents, AppData, Temp, Desktop, Startup)
    and removes any matching malware binary copies identified via SHA-256 hash or filename/stem.
    """
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_path = os.path.abspath(target_info.get("path", "")).lower()
    target_hash = target_info.get("sha256", "").lower()

    print_info("Searching common directories for copied malware binaries...")
    search_dirs = get_search_directories()
    deleted_count = 0
    scanned_files = 0
    matched_dirs_to_clean: Set[str] = set()

    for root_dir in search_dirs:
        # Walk directories (shallow to medium depth to stay fast and avoid scanning entire drive)
        for root, dirs, files in os.walk(root_dir):
            # Limit depth to 3 levels max under root to prevent slow disk scans
            rel_path = os.path.relpath(root, root_dir)
            if rel_path != "." and rel_path.count(os.sep) >= 3:
                dirs.clear()  # Don't descend deeper
                continue

            for fname in files:
                scanned_files += 1
                fpath = os.path.abspath(os.path.join(root, fname))
                fpath_lower = fpath.lower()
                fname_lower = fname.lower()

                # Skip the original sample path if explicitly provided by user (or delete it if requested)
                is_match = False
                match_type = ""

                # 1. Match by SHA-256 binary hash
                if target_hash and calculate_sha256(fpath) == target_hash:
                    is_match = True
                    match_type = "SHA-256 Hash Match"
                # 2. Match by exact filename or stem in target path
                elif fname_lower == target_name or (target_stem and fname_lower == f"{target_stem}.exe"):
                    is_match = True
                    match_type = "Filename Match"

                if is_match:
                    try:
                        os.remove(fpath)
                        print_success(f"Deleted malware payload ({match_type}): {fpath}")
                        deleted_count += 1
                        matched_dirs_to_clean.add(root)
                    except Exception as e:
                        print_error(f"Failed to delete malware payload '{fpath}': {e}")

    # Remove empty directories created by malware (e.g., C:\Users\...\Documents\maltrack)
    for folder in matched_dirs_to_clean:
        try:
            if os.path.isdir(folder) and not os.listdir(folder):
                os.rmdir(folder)
                print_success(f"Removed empty malware directory: {folder}")
        except Exception as e:
            print_warning(f"Could not remove folder '{folder}': {e}")

    print_info(f"Scanned {scanned_files} files across {len(search_dirs)} target locations.")
    if deleted_count == 0:
        print_info("No secondary malware binary copies were found.")
    else:
        print_success(f"Total malware payload copies deleted: {deleted_count}")

    return deleted_count
