import ctypes
import os
import stat


def is_admin():
    """Check if script runs with admin rights on Windows."""
    if os.name == "nt":
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return False


def normalize_name(name):
    """Normalize file name or stem for comparison (lowercase, strip common extensions and separators)."""
    if not name:
        return ""
    base = os.path.basename(name).lower()
    for ext in [".exe", ".py", ".lnk", ".dll", ".bat"]:
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base.replace("-", "").replace("_", "")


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
