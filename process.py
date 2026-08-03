import os
import subprocess
from typing import Dict, Any
from utils import calculate_sha256, print_error

try:
    import psutil
except ImportError:
    psutil = None


def terminate_malware_processes(target_info: Dict[str, Any]) -> int:
    """Terminate active malware processes matching target name, path, stem, or SHA-256 hash."""
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_path = target_info.get("path", "").lower()
    target_hash = target_info.get("sha256", "").lower()

    terminated_count = 0

    if psutil:
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
            try:
                p_name = (proc.info['name'] or "").lower()
                p_exe = (proc.info['exe'] or "").lower()
                p_cmdline = " ".join(proc.info['cmdline'] or []).lower()

                is_match = False

                if p_exe and p_exe == target_path:
                    is_match = True
                elif p_name and (p_name == target_name or target_stem in p_name):
                    is_match = True
                elif target_stem and target_stem in p_cmdline:
                    is_match = True

                if not is_match and p_exe and os.path.isfile(p_exe) and target_hash:
                    proc_hash = calculate_sha256(p_exe)
                    if proc_hash and proc_hash == target_hash:
                        is_match = True

                if is_match:
                    proc.kill()
                    proc.wait(timeout=3)
                    terminated_count += 1

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as e:
                print_error(f"Error terminating process PID {proc.info.get('pid')}: {e}")
    else:
        names_to_kill = set(filter(None, [target_name, f"{target_stem}.exe"]))
        for pname in names_to_kill:
            try:
                cmd = f"taskkill /F /IM {pname}"
                res = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if res.returncode == 0:
                    terminated_count += 1
            except Exception as e:
                print_error(f"Error executing taskkill for '{pname}': {e}")

    return terminated_count
