import os
import tempfile
from utils import normalize_name


def get_search_locations():
    """Return common Windows search locations for locating the target binary."""
    locations = set()
    locations.add(os.getcwd())

    userprofile = os.environ.get("USERPROFILE") or os.environ.get("HOME")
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

    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir()
    if temp_dir and os.path.isdir(temp_dir):
        locations.add(temp_dir)

    programdata = os.environ.get("PROGRAMDATA")
    if programdata and os.path.isdir(programdata):
        locations.add(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

    return [loc for loc in locations if os.path.exists(loc)]


def find_malware(target):
    """Find malware binary by filename or stem across common Windows locations and return its full path."""
    target_norm = normalize_name(target)

    if os.path.isfile(target):
        return os.path.abspath(target)

    for root_dir in get_search_locations():
        for root, dirs, files in os.walk(root_dir):
            rel_path = os.path.relpath(root, root_dir)
            if rel_path != "." and rel_path.count(os.sep) >= 3:
                dirs.clear()
                continue

            for fname in files:
                if normalize_name(fname) == target_norm:
                    return os.path.abspath(os.path.join(root, fname))

    return None
