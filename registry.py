import os
from typing import Dict, Any
from utils import print_error

try:
    import winreg
except ImportError:
    winreg = None


def clean_registry_persistence(target_info: Dict[str, Any]) -> int:
    """Scans and removes registry persistence entries pointing to the malware from HKCU/HKLM autostart keys."""
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_path = target_info.get("path", "").lower()

    if not winreg:
        return 0

    registry_targets = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]

    removed_count = 0

    for hive_name, hive_key, subkey_path in registry_targets:
        try:
            key = winreg.OpenKey(hive_key, subkey_path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
        except FileNotFoundError:
            continue
        except PermissionError:
            print_error(f"Permission denied accessing {hive_name}\\{subkey_path}. Run as Administrator.")
            continue
        except Exception:
            continue

        idx = 0
        values_to_delete = []
        while True:
            try:
                val_name, val_data, val_type = winreg.EnumValue(key, idx)
                val_name_lower = val_name.lower()
                val_data_lower = str(val_data).lower()

                name_match = (target_name and target_name in val_name_lower) or (target_stem and target_stem in val_name_lower)
                data_match = (target_name and target_name in val_data_lower) or (target_stem and target_stem in val_data_lower) or (target_path and target_path in val_data_lower)

                if name_match or data_match:
                    values_to_delete.append(val_name)

                idx += 1
            except OSError:
                break

        for val_name in values_to_delete:
            try:
                winreg.DeleteValue(key, val_name)
                removed_count += 1
            except Exception as e:
                print_error(f"Failed to delete registry value '{val_name}': {e}")

        winreg.CloseKey(key)

    return removed_count
