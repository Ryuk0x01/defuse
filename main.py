import sys
import os

from utils import (
    is_admin,
    get_file_info,
    print_header,
    print_info,
    print_success,
    print_warning,
    print_error,
    display_iocs,
)
from finder import find_malware_sample
from strings import analyze_strings
from process import terminate_malware_processes
from registry import clean_registry_persistence
from remover import remove_startup_persistence, search_and_delete_copies


def print_banner():
    print("""
==================================================
   DEFUSE - AUTOMATED MALWARE REMOVAL TOOL
   Dynamic Sample Discovery & Threat Eradication
==================================================
""")


def print_usage():
    print_banner()
    print("Usage:")
    print("  python main.py <malware_filename_or_stem>\n")
    print("Examples:")
    print("  python main.py mal-track")
    print("  python main.py maltrack")
    print("  python main.py mal-track.exe\n")


def main():
    if len(sys.argv) < 2:
        print_error("Missing required malware filename/stem argument.")
        print_usage()
        sys.exit(1)

    target_query = sys.argv[1]
    print_banner()

    # 1. Automatically locate malware executable across system directories
    sample_path = find_malware_sample(target_query)
    if not sample_path:
        print_error(f"Eradication halted: Malware sample matching '{target_query}' was not found.")
        sys.exit(1)

    # 2. Build target metadata & calculate SHA-256 binary hash
    target_info = get_file_info(sample_path)
    if not target_info:
        print_error(f"Failed to inspect located sample binary at '{sample_path}'.")
        sys.exit(1)

    print_header("TARGET MALWARE METADATA")
    print(f"[*] Discovered Sample Path: {target_info['path']}")
    print(f"[*] Filename              : {target_info['filename']}")
    print(f"[*] Filename Stem         : {target_info['stem']}")
    print(f"[*] File Size             : {target_info['size']} bytes")
    print(f"[*] SHA-256 Hash          : {target_info['sha256']}")
    print("=" * 50 + "\n")

    # 3. Check Administrator Privileges
    if os.name == 'nt' and not is_admin():
        print_warning("Warning: Program is running without Administrator privileges!")
        print_warning("HKLM registry cleanup and system startup scanning may be restricted.")
        print_warning("For full system eradication, re-run in CMD/PowerShell as Administrator.\n")

    # 4. Step 1: Extract Strings & Discover Attacker C2 IP/IOCs
    print_header("STEP 1: BINARY STRING EXTRACTION & IOC DISCOVERY")
    print_info(f"Extracting printable strings from discovered binary: {target_info['filename']}...")
    iocs = analyze_strings(target_info['path'])
    display_iocs(iocs)

    # 5. Step 2: Detect & Terminate Running Malware Process
    print_header("STEP 2: PROCESS TERMINATION")
    procs_killed = terminate_malware_processes(target_info)

    # 6. Step 3: Remove Registry Autostart Persistence
    print_header("STEP 3: REGISTRY PERSISTENCE CLEANUP")
    reg_cleaned = clean_registry_persistence(target_info)

    # 7. Step 4: Remove Startup Folder Persistence
    print_header("STEP 4: STARTUP FOLDER PERSISTENCE CLEANUP")
    startup_cleaned = remove_startup_persistence(target_info)

    # 8. Step 5: Search & Delete Copied Malware Binaries
    print_header("STEP 5: PAYLOAD HUNTING & FILE ERADICATION")
    copies_deleted = search_and_delete_copies(target_info)

    # 9. Final Eradication Summary
    print_header("DEFUSE ERADICATION & MITIGATION SUMMARY")
    print(f"[+] Target Located & Analyzed   : {target_info['filename']}")
    print(f"[+] Attacker IP(s) Extracted    : {', '.join(iocs['ips']) if iocs['ips'] else 'None'}")
    print(f"[+] Active Processes Terminated : {procs_killed}")
    print(f"[+] Registry Persistence Cleared: {reg_cleaned}")
    print(f"[+] Startup Shortcuts Removed   : {startup_cleaned}")
    print(f"[+] Malware Payload Copies Erased: {copies_deleted}")
    print("=" * 50)
    print_success("Automated malware discovery, neutralization, and remediation complete!\n")


if __name__ == "__main__":
    main()
