import os
from typing import Dict, Any
from utils import print_info, print_success, print_warning, print_error

try:
    import winreg
except ImportError:
    winreg = None


def clean_registry_persistence(target_info: Dict[str, Any]) -> int:
    """
    Dynamically scans and removes registry persistence entries pointing to the malware
    from HKCU and HKLM Run/RunOnce autostart keys.
    """
    target_name = target_info.get("filename", "").lower()
    target_stem = target_info.get("stem", "").lower()
    target_path = target_info.get("path", "").lower()

    print_info("Scanning Windows Registry autostart keys for target persistence...")

    if not winreg:
        print_warning("winreg module is not available on non-Windows platforms. Skipping live registry scan.")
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
            print_error(f"Permission denied accessing {hive_name}\\{subkey_path}. Run as Administrator for HKLM.")
            continue
        except Exception as e:
            print_error(f"Could not open {hive_name}\\{subkey_path}: {e}")
            continue

        idx = 0
        values_to_delete = []
        while True:
            try:
                val_name, val_data, val_type = winreg.EnumValue(key, idx)
                val_name_lower = val_name.lower()
                val_data_lower = str(val_data).lower()

                # Dynamic criteria matching target malware name, stem, or file path
                name_match = (target_name and target_name in val_name_lower) or (target_stem and target_stem in val_name_lower)
                data_match = (target_name and target_name in val_data_lower) or (target_stem and target_stem in val_data_lower) or (target_path and target_path in val_data_lower)

                if name_match or data_match:
                    values_to_delete.append((val_name, val_data))

                idx += 1
            except OSError:
                break  # Reached end of registry values

        # Remove matched persistence keys
        for val_name, val_data in values_to_delete:
            try:
                winreg.DeleteValue(key, val_name)
                print_success(f"Removed Registry Persistence: {hive_name}\\{subkey_path} -> '{val_name}' ({val_data})")
                removed_count += 1
            except Exception as e:
                print_error(f"Failed to delete registry value '{val_name}' in {hive_name}\\{subkey_path}: {e}")

        winreg.CloseKey(key)

    if removed_count == 0:
        print_info("No malware persistence entries were found in the registry.")
    else:
        print_success(f"Total registry persistence entries removed: {removed_count}")

    return removed_count
