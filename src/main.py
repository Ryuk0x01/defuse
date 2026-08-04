import os
import sys

# Ensure src directory is in sys.path for direct imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from finder import find_malware
from strings import extract_ip
from process import terminate_process
from registry import clean_registry
from remover import remove_files


def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py <malware_name>")
        sys.exit(1)

    target_input = sys.argv[1]

    # 1. Locate malware executable
    sample_path = find_malware(target_input)
    if not sample_path:
        print(f"[-] Malware sample '{target_input}' not found.")
        sys.exit(1)

    target_name = os.path.basename(sample_path)

    print("====================================")
    print("DEFUSE")
    print("====================================")
    print()
    print(f"Target : {target_name}")
    print()
    print("[+] Malware found")

    # 2. Extract attacker IP
    attacker_ip = extract_ip(sample_path)
    print(f"[+] Attacker IP : {attacker_ip}")

    # 3. Terminate matching processes
    proc_ok = terminate_process(target_input)
    if proc_ok:
        print("[+] Process terminated")
    else:
        print("[-] No running process found")

    # 4. Remove registry persistence
    reg_ok = clean_registry(target_input)
    if reg_ok:
        print("[+] Registry persistence removed")
    else:
        print("[-] No registry persistence found")

    # 5. Delete malware files
    files_ok = remove_files(sample_path, target_input)
    if files_ok:
        print("[+] Malware files deleted")
    else:
        print("[-] No malware files deleted")

    # Summary block
    print()
    print("====================================")
    print("Summary")
    print("====================================")
    print(f"Process  : {'OK' if proc_ok else 'None'}")
    print(f"Registry : {'OK' if reg_ok else 'None'}")
    print(f"Files    : {'OK' if files_ok else 'None'}")
    print(f"IP       : {attacker_ip}")


if __name__ == "__main__":
    main()
