import os
from typing import List, Optional


def get_search_locations() -> List[str]:
    """Build list of common Windows system directories to locate target malware executable."""
    search_dirs = set()

    # 1. Current Working Directory
    search_dirs.add(os.getcwd())

    # 2. User Profile Folders
    userprofile = os.environ.get("USERPROFILE")
    if userprofile and os.path.isdir(userprofile):
        search_dirs.add(os.path.join(userprofile, "Desktop"))
        search_dirs.add(os.path.join(userprofile, "Documents"))
        search_dirs.add(os.path.join(userprofile, "Downloads"))

    # 3. AppData Folders
    appdata = os.environ.get("APPDATA")
    if appdata and os.path.isdir(appdata):
        search_dirs.add(appdata)
        search_dirs.add(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))

    localappdata = os.environ.get("LOCALAPPDATA")
    if localappdata and os.path.isdir(localappdata):
        search_dirs.add(localappdata)

    # 4. Temp Folders
    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp_dir and os.path.isdir(temp_dir):
        search_dirs.add(temp_dir)

    # 5. All Users Startup Folder
    programdata = os.environ.get("PROGRAMDATA")
    if programdata and os.path.isdir(programdata):
        search_dirs.add(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

    return [d for d in search_dirs if os.path.exists(d)]


def find_malware_sample(target_query: str) -> Optional[str]:
    """Search common Windows locations for a malware binary matching target name/stem."""
    query_clean = target_query.strip().lower()
    if query_clean.endswith(".exe") or query_clean.endswith(".py"):
        stem = os.path.splitext(query_clean)[0]
    else:
        stem = query_clean

    candidate_names = {
        query_clean,
        f"{stem}.exe",
        f"{stem}.py",
        stem,
        stem.replace("-", ""),
        f"{stem.replace('-', '')}.exe",
        stem.replace("_", ""),
        f"{stem.replace('_', '')}.exe",
    }

    # First check: If query is a valid file path directly
    if os.path.isfile(target_query):
        return os.path.abspath(target_query)

    # Second check: Walk search locations
    search_locations = get_search_locations()
    for root_dir in search_locations:
        for root, dirs, files in os.walk(root_dir):
            rel_path = os.path.relpath(root, root_dir)
            if rel_path != "." and rel_path.count(os.sep) >= 3:
                dirs.clear()
                continue

            for filename in files:
                fname_lower = filename.lower()
                fname_stem = os.path.splitext(fname_lower)[0]

                if fname_lower in candidate_names or fname_stem == stem or fname_stem == stem.replace("-", ""):
                    full_path = os.path.abspath(os.path.join(root, filename))
                    if os.path.isfile(full_path):
                        return full_path

    return None
