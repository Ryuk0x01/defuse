import os
import sys

# Ensure src directory is in sys.path for direct imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from finder import find_malware
from strings import extract_ips
from process import terminate_process
from registry import clean_registry
from remover import remove_files
from utils import calculate_sha256


def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py <malware_name>")
        sys.exit(1)

    target_input = sys.argv[1]

    # 1. Locate malware executable
    sample_path = find_malware(target_input)
    if not sample_path:
        print(f"[-] Malware sample matching '{target_input}' was not found.")
        sys.exit(1)

    target_name = os.path.basename(sample_path)
    target_hash = calculate_sha256(sample_path)

    print("====================================")
    print("DEFUSE")
    print("====================================")
    print()
    print(f"Target : {target_name}")
    print()
    print("[+] Malware found")

    # 2. Extract attacker IP addresses from binary
    ips = extract_ips(sample_path)
    attacker_ip = ", ".join(ips) if ips else "None"
    print(f"[+] Attacker IP : {attacker_ip}")

    # 3. Terminate active malware processes
    proc_ok = terminate_process(target_input)
    if proc_ok:
        print("[+] Process terminated")
    else:
        print("[-] No running process found")

    # 4. Remove registry autostart persistence
    reg_ok = clean_registry(target_input)
    if reg_ok:
        print("[+] Registry persistence removed")
    else:
        print("[-] No registry persistence found")

    # 5. Search every drive and delete all matching malware copies
    deleted = remove_files(target_input, target_hash)
    if deleted > 0:
        print("[+] Malware files deleted")
    else:
        print("[-] No malware files deleted")

    # Summary block
    print()
    print("====================================")
    print("             Summary")
    print("====================================")
    print(f"Process : {'OK' if proc_ok else 'None'}")
    print(f"Registry : {'OK' if reg_ok else 'None'}")
    print(f"Files : {'OK' if deleted > 0 else 'None'}")
    print(f"IP : {attacker_ip}")


if __name__ == "__main__":
    main()
