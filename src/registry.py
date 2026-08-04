import os
from utils import normalize_name

try:
    import winreg
except ImportError:
    winreg = None


def clean_registry(target):
    """Search Run and RunOnce registry keys under HKCU and HKLM and delete values matching target."""
    if not winreg:
        return False

    target_norm = normalize_name(target)

    keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]

    removed = False

    for hive, subkey in keys:
        try:
            key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
        except Exception:
            continue

        idx = 0
        values_to_delete = []
        while True:
            try:
                val_name, val_data, _ = winreg.EnumValue(key, idx)
                name_norm = normalize_name(val_name)
                data_norm = normalize_name(str(val_data))

                if (
                    target_norm in name_norm
                    or name_norm in target_norm
                    or target_norm in data_norm
                ):
                    values_to_delete.append(val_name)
                idx += 1
            except OSError:
                break

        for val_name in values_to_delete:
            try:
                winreg.DeleteValue(key, val_name)
                removed = True
            except Exception:
                pass

        winreg.CloseKey(key)

    return removed
