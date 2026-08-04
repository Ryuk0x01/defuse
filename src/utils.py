import os
import stat
import tempfile


def normalize_name(name):
    """Normalize file name or stem for comparison (lowercase, strip extensions and separators)."""
    if not name:
        return ""
    base = os.path.basename(str(name)).lower()
    for ext in [".exe", ".py", ".lnk", ".dll", ".bat"]:
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base.replace("-", "").replace("_", "")


def get_malware_locations():
    """Return common malware search directories (Desktop, Documents, Downloads, AppData, Temp, Startup)."""
    home = os.path.expanduser("~")
    appdata = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    local_appdata = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")

    locations = [
        os.path.join(home, "Desktop"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Downloads"),
        appdata,
        local_appdata,
        tempfile.gettempdir(),
        os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"),
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
    ]
    unique_locations = []
    for loc in locations:
        if loc and os.path.exists(loc) and loc not in unique_locations:
            unique_locations.append(loc)
    return unique_locations


def safe_delete_file(filepath):
    """Clear Read-Only attribute and delete file."""
    try:
        if not os.path.isfile(filepath):
            return False
        os.chmod(filepath, stat.S_IWRITE)
        os.remove(filepath)
        return True
    except Exception:
        return False
