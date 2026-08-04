# Defuse

## Project Overview
**Defuse** is an automated malware discovery, IOC extraction, and threat eradication tool written in Python. Designed to run in isolated Windows environments, Defuse requires only the malware filename or stem (e.g. `mal-track` or `maltrack`). It searches common system locations to find the target executable, extracts attacker C2 IP addresses from binary strings, terminates active processes, removes registry and startup autostart entries, and deletes malware files.

---

## Features
- **Automatic Malware Discovery**: Searches system locations to locate target binaries by filename or stem.
- **Binary String & IP Extraction**: Reads binary contents to detect printable strings and IPv4 addresses using regex.
- **Process Neutralization**: Terminates matching active processes using `psutil`.
- **Registry Cleanup**: Removes autostart values from HKCU/HKLM `Run` and `RunOnce` keys.
- **File Deletion**: Removes malware payload copies and startup shortcuts across common directories.

---

## Requirements
- Python 3.x
- Windows OS (or Virtual Machine)
- Administrator Privileges (for HKLM registry & system folder access)
- `psutil` package

---

## Project Structure

```text
Defuse/
│── images/
├── src/
│   ├── main.py
│   ├── finder.py
│   ├── strings.py
│   ├── process.py
│   ├── registry.py
│   ├── remover.py
│   └── utils.py
│
├── requirements.txt
└── README.md
```

---

## Usage Instructions

```bash
python src/main.py <malware_filename_or_stem>
```

### Examples:

```bash
python src/main.py mal-track
# or
python src/main.py maltrack
# or
python src/main.py malware.exe
```

---

## Output Example

```text
====================================
DEFUSE
====================================

Target : mal-track.exe

[+] Malware found
[+] Attacker IP : 127.0.0.1
[+] Process terminated
[+] Registry persistence removed
[+] Startup persistence removed
[+] Malware files deleted

====================================
Summary
====================================
Process : OK
Registry : OK
Files : OK
IP : 127.0.0.1
```
