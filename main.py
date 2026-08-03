import sys
import os

from utils import is_admin, get_file_info, print_error
from finder import find_malware_sample
from strings import analyze_strings
from process import terminate_malware_processes
from registry import clean_registry_persistence
from remover import remove_startup_persistence, search_and_delete_copies


def print_banner():
    print("========================================")
    print("          DEFUSE")
    print("========================================\n")


def print_usage():
    print_banner()
    print("Usage: python main.py <malware_filename_or_stem>")


def main():
    if len(sys.argv) < 2:
        print_error("Missing malware target argument.")
        print_usage()
        sys.exit(1)

    target_query = sys.argv[1]

    # 1. Locate Malware Sample
    sample_path = find_malware_sample(target_query)
    if not sample_path:
        print_error(f"Malware sample matching '{target_query}' was not found.")
        sys.exit(1)

    target_info = get_file_info(sample_path)
    if not target_info:
        print_error(f"Could not inspect sample binary at '{sample_path}'.")
        sys.exit(1)

    print_banner()
    print(f"Target: {target_info['filename']}\n")

    # 2. Extract IOCs / Attacker C2 IP
    iocs = analyze_strings(target_info['path'])
    ips = iocs.get('ips', [])
    attacker_ip = ", ".join(ips) if ips else "None"
    print(f"[+] Attacker IP: {attacker_ip}")

    # 3. Process Termination
    procs_killed = terminate_malware_processes(target_info)
    if procs_killed > 0:
        print("[+] Malware process terminated.")
    else:
        print("[-] No running malware process found.")

    # 4. Registry Persistence Cleanup
    reg_cleaned = clean_registry_persistence(target_info)
    if reg_cleaned > 0:
        print("[+] Registry persistence removed.")
    else:
        print("[-] No registry persistence found.")

    # 5. Startup Folder Cleanup
    startup_cleaned = remove_startup_persistence(target_info)
    if startup_cleaned > 0:
        print("[+] Startup persistence removed.")
    else:
        print("[-] No startup persistence found.")

    # 6. Payload Hunting & File Deletion
    copies_deleted = search_and_delete_copies(target_info)
    if copies_deleted > 0 or startup_cleaned > 0:
        print("[+] Malware files deleted.")
    else:
        print("[-] No malware files deleted.")

    # 7. Summary
    print("\n========================================")
    print("Summary")
    print("========================================")
    print(f"Process terminated : {'Yes' if procs_killed > 0 else 'No'}")
    print(f"Registry cleaned   : {'Yes' if reg_cleaned > 0 else 'No'}")
    print(f"Files deleted      : {'Yes' if (copies_deleted > 0 or startup_cleaned > 0) else 'No'}")
    print(f"Attacker IP        : {attacker_ip}")


if __name__ == "__main__":
    main()
