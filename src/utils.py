import ctypes
import os


def is_admin():
    """Check if the script is running with administrative privileges."""
    if os.name == "nt":
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return False
