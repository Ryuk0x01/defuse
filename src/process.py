import os

try:
    import psutil
except ImportError:
    psutil = None


def terminate_process(target):
    """Find and terminate running processes matching malware filename or stem."""
    if not psutil:
        return False

    target_clean = target.strip().lower()
    target_stem = os.path.splitext(target_clean)[0]

    terminated = False
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            p_name = (proc.info["name"] or "").lower()
            p_cmd = " ".join(proc.info["cmdline"] or []).lower()
            p_stem = os.path.splitext(p_name)[0]

            if (
                target_clean in p_name
                or target_stem == p_stem
                or target_stem in p_cmd
                or target_stem.replace("-", "") in p_stem.replace("-", "")
            ):
                proc.kill()
                proc.wait(timeout=3)
                terminated = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception:
            continue

    return terminated
