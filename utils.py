import os
import ctypes
import hashlib
from typing import Dict, Any, Optional


def is_admin() -> bool:
    """Check if current process has administrative privileges on Windows."""
    if os.name == 'nt':
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return False


def calculate_sha256(filepath: str) -> Optional[str]:
    """Calculate SHA-256 hash of a file."""
    if not os.path.isfile(filepath):
        return None
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest().lower()
    except Exception:
        return None


def get_file_info(filepath: str) -> Optional[Dict[str, Any]]:
    """Inspect target binary and return metadata dictionary."""
    abs_path = os.path.abspath(filepath)
    if not os.path.isfile(abs_path):
        return None

    filename = os.path.basename(abs_path)
    stem, ext = os.path.splitext(filename)
    file_size = os.path.getsize(abs_path)
    sha256_hash = calculate_sha256(abs_path)

    return {
        "path": abs_path,
        "filename": filename,
        "stem": stem,
        "ext": ext,
        "size": file_size,
        "sha256": sha256_hash
    }


def print_success(message: str):
    """Print success message."""
    print(f"[+] {message}")


def print_error(message: str):
    """Print error message."""
    print(f"[-] {message}")
