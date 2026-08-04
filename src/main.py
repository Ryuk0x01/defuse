import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from finder import find_malware
from process import terminate_process
from registry import clean_registry
from remover import remove_files
from strings import extract_ip


def main():
    """CLI entry point for Defuse malware remediation tool."""
    if len(sys.argv) < 2:
        print("Usage: python main.py <malware_name>")
        sys.exit(1)

    target_input = sys.argv[1]

    sample_path = find_malware(target_input)
    if not sample_path:
        print(f"[-] Malware sample '{target_input}' not found.")
        sys.exit(1)

    target_name = os.path.basename(sample_path)

    print("========================================")
    print("                DEFUSE")
    print("========================================")
    print()
    print(f"Target: {target_name}")
    print()
    print("[+] Malware found")

    attacker_ip = extract_ip(sample_path)
    print(f"[+] Attacker IP: {attacker_ip}")

    proc_ok = terminate_process(target_input)
    if proc_ok:
        print("[+] Process terminated")
    else:
        print("[-] No running process found")

    reg_ok = clean_registry(target_input)
    if reg_ok:
        print("[+] Registry persistence removed")
    else:
        print("[-] No registry persistence found")

    files_ok = remove_files(sample_path, target_input)
    if files_ok:
        print("[+] Malware files deleted")
    else:
        print("[-] No malware files deleted")

    print()
    print("========================================")
    print("                Summary")
    print("========================================")
    print(f"Process  : {'OK' if proc_ok else 'None'}")
    print(f"Registry : {'OK' if reg_ok else 'None'}")
    print(f"Files    : {'OK' if files_ok else 'None'}")
    print(f"IP       : {attacker_ip}")


if __name__ == "__main__":
    main()
