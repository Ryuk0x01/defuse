import os


def get_search_locations():
    """Return common Windows search locations for locating the target binary."""
    locations = set()
    locations.add(os.getcwd())

    userprofile = os.environ.get("USERPROFILE")
    if userprofile and os.path.isdir(userprofile):
        locations.add(os.path.join(userprofile, "Desktop"))
        locations.add(os.path.join(userprofile, "Documents"))
        locations.add(os.path.join(userprofile, "Downloads"))

    appdata = os.environ.get("APPDATA")
    if appdata and os.path.isdir(appdata):
        locations.add(appdata)
        locations.add(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))

    localappdata = os.environ.get("LOCALAPPDATA")
    if localappdata and os.path.isdir(localappdata):
        locations.add(localappdata)

    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp_dir and os.path.isdir(temp_dir):
        locations.add(temp_dir)

    programdata = os.environ.get("PROGRAMDATA")
    if programdata and os.path.isdir(programdata):
        locations.add(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

    return [loc for loc in locations if os.path.exists(loc)]


def find_malware(target):
    """Find malware binary by filename or stem across common Windows directories and return its full path."""
    target_clean = target.strip().lower()
    target_stem = os.path.splitext(target_clean)[0]

    if os.path.isfile(target):
        return os.path.abspath(target)

    for root_dir in get_search_locations():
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
                    or fname_stem == target_stem
                    or fname_stem.replace("-", "").replace("_", "") == target_stem.replace("-", "").replace("_", "")
                ):
                    return os.path.abspath(os.path.join(root, fname))

    return None
