import os
import subprocess
from typing import Dict, Any
from utils import print_info, print_success, print_warning, print_error, calculate_sha256

try:
    import psutil
except ImportError:
    psutil = None


def terminate_malware_processes(target_info: Dict[str, Any]) -> int:
    """
    Dynamically search for and terminate all active malware processes matching the target
    executable's name, path, stem, or SHA-256 hash.
    """
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_path = target_info.get("path", "").lower()
    target_hash = target_info.get("sha256", "").lower()

    print_info(f"Searching for running processes matching target '{target_name}'...")
    terminated_count = 0

    if psutil:
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
            try:
                p_name = (proc.info['name'] or "").lower()
                p_exe = (proc.info['exe'] or "").lower()
                p_cmdline = " ".join(proc.info['cmdline'] or []).lower()

                is_match = False
                match_reason = ""

                # 1. Match by exact path or process executable name/stem
                if p_exe and p_exe == target_path:
                    is_match = True
                    match_reason = "executable path match"
                elif p_name and (p_name == target_name or target_stem in p_name):
                    is_match = True
                    match_reason = f"process name match '{p_name}'"
                elif target_stem and target_stem in p_cmdline:
                    is_match = True
                    match_reason = "command-line match"

                # 2. Match by file SHA-256 hash if executable file exists on disk
                if not is_match and p_exe and os.path.isfile(p_exe) and target_hash:
                    proc_hash = calculate_sha256(p_exe)
                    if proc_hash and proc_hash == target_hash:
                        is_match = True
                        match_reason = "SHA-256 hash match"

                if is_match:
                    pid = proc.info['pid']
                    print_warning(f"Found malware process PID {pid} ('{p_name}') via {match_reason}. Terminating...")
                    proc.kill()
                    proc.wait(timeout=3)
                    print_success(f"Terminated process PID {pid} ('{p_name}').")
                    terminated_count += 1

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as e:
                print_error(f"Error terminating process PID {proc.info.get('pid')}: {e}")
    else:
        # Fallback using Windows taskkill if psutil is unavailable
        names_to_kill = set(filter(None, [target_name, f"{target_stem}.exe"]))
        for pname in names_to_kill:
            try:
                cmd = f"taskkill /F /IM {pname}"
                res = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if res.returncode == 0:
                    print_success(f"Terminated process '{pname}' using taskkill.")
                    terminated_count += 1
            except Exception as e:
                print_error(f"Error executing taskkill for '{pname}': {e}")

    if terminated_count == 0:
        print_info("No running malware processes were detected.")
    else:
        print_success(f"Total malware processes terminated: {terminated_count}")

    return terminated_count
