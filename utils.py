import sys
import os
import ctypes
import hashlib
from typing import Dict, Any, Optional


def is_admin() -> bool:
    """Check if the current process has administrative privileges on Windows."""
    if os.name == 'nt':
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return False


def calculate_sha256(filepath: str) -> Optional[str]:
    """Calculate the SHA-256 hash of a given file."""
    if not os.path.isfile(filepath):
        return None
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest().lower()
    except Exception as e:
        print_error(f"Failed to calculate SHA-256 for {filepath}: {e}")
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


def print_header(title: str):
    """Print a clean visual section header."""
    print("\n" + "=" * 50)
    print(f"  {title}")
    print("=" * 50)


def print_info(message: str):
    """Print an informational message."""
    print(f"[*] {message}")


def print_success(message: str):
    """Print a success message."""
    print(f"[+] {message}")


def print_warning(message: str):
    """Print a warning message."""
    print(f"[!] {message}")


def print_error(message: str):
    """Print an error message."""
    print(f"[-] {message}")


def display_iocs(iocs: Dict[str, Any]):
    """Display extracted attacker C2 IP, URL, and Domain information."""
    print_header("EXTRACTED C2 ATTACKER INFORMATION & IOCS")
    ips = iocs.get("ips", [])
    urls = iocs.get("urls", [])
    domains = iocs.get("domains", [])

    if ips:
        print(f"[!] Detected Attacker IP Address(es) : {', '.join(ips)}")
    else:
        print(f"[!] Detected Attacker IP Address(es) : None found in binary strings")

    if urls:
        print(f"[!] Detected C2 Web URLs           : {', '.join(urls)}")
    if domains:
        print(f"[!] Detected Domain Names           : {', '.join(domains)}")

    print(f"[*] Total Printable Strings Analyzed : {iocs.get('raw_count', 0)}")
    print("=" * 50 + "\n")
