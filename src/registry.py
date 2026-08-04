import os

try:
    import winreg
except ImportError:
    winreg = None


def clean_registry(target):
    """Remove registry autostart persistence entries referencing the malware filename or stem."""
    if not winreg:
        return False

    target_clean = target.strip().lower()
    target_stem = os.path.splitext(target_clean)[0]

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
                name_lower = val_name.lower()
                data_lower = str(val_data).lower()

                if (
                    target_clean in name_lower
                    or target_stem in name_lower
                    or target_clean in data_lower
                    or target_stem in data_lower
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
