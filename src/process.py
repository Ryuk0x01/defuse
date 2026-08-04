import os
from utils import normalize_name

try:
    import psutil
except ImportError:
    psutil = None


def terminate_process(target):
    """Find and terminate all running processes matching target name, path, or command line."""
    if not psutil:
        return False

    target_norm = normalize_name(target)
    current_pid = os.getpid()
    terminated = False

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            if proc.pid == current_pid:
                continue

            p_name = proc.info.get("name") or ""
            p_exe = proc.info.get("exe") or ""
            cmdline_list = proc.info.get("cmdline") or []
            p_cmd = " ".join(cmdline_list)

            p_name_norm = normalize_name(p_name)
            if p_name_norm in ("python", "python3", "pythonw"):
                continue

            p_exe_norm = normalize_name(p_exe)
            p_cmd_norm = p_cmd.lower().replace("-", "").replace("_", "")

            match = (
                target_norm == p_name_norm
                or target_norm == p_exe_norm
                or target_norm in p_cmd_norm
            )

            if match:
                proc.kill()
                proc.wait(timeout=3)
                print(f"  [+] Terminated process: {p_name} (PID: {proc.pid})")
                terminated = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, psutil.TimeoutExpired):
            continue
        except Exception:
            continue

    return terminated
