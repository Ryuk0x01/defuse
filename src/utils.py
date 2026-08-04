import ctypes
import hashlib
import os
import stat
import string


def is_admin():
    """Check if script runs with admin rights on Windows."""
    if os.name == "nt":
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return False


def normalize_name(name):
    """Normalize file name or stem for comparison (lowercase, strip extensions and separators)."""
    if not name:
        return ""
    base = os.path.basename(name).lower()
    for ext in [".exe", ".py", ".lnk", ".dll", ".bat"]:
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base.replace("-", "").replace("_", "")


def calculate_sha256(filepath):
    """Calculate SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest().lower()
    except Exception:
        return None


def get_all_drives():
    """Return a list of all available drive roots on Windows (e.g. C:\\, D:\\)."""
    drives = []
    if os.name == "nt":
        for letter in string.ascii_uppercase:
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                drives.append(drive)
    else:
        drives.append("/")
    return drives


def safe_delete_file(filepath):
    """Clear Read-Only attribute, delete file, and remove parent directory if empty."""
    try:
        if not os.path.isfile(filepath):
            return False
        os.chmod(filepath, stat.S_IWRITE)
        os.remove(filepath)

        parent_dir = os.path.dirname(filepath)
        if parent_dir and os.path.isdir(parent_dir) and not os.listdir(parent_dir):
            try:
                os.rmdir(parent_dir)
            except Exception:
                pass
        return True
    except Exception:
        return False
