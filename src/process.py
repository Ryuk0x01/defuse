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
    terminated = False

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            p_name = proc.info.get("name") or ""
            p_exe = proc.info.get("exe") or ""
            cmdline_list = proc.info.get("cmdline") or []
            p_cmd = " ".join(cmdline_list)

            match = (
                target_norm == normalize_name(p_name)
                or target_norm == normalize_name(p_exe)
                or target_norm in normalize_name(p_cmd)
                or normalize_name(p_name) in target_norm
            )

            if match:
                proc.kill()
                proc.wait(timeout=3)
                terminated = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception:
            continue

    return terminated
