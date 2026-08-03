# Defuse

## Project Overview
**Defuse** is an automated malware discovery, IOC extraction, and threat eradication tool developed in Python. Designed for cybersecurity analysts operating inside Windows Virtual Machines, Defuse requires only the malware filename or name stem (e.g. `mal-track` or `maltrack`). The framework automatically searches system directories to locate the binary payload, extracts Indicators of Compromise (IOCs) such as C2 attacker IPs and web URLs, kills active processes, strips registry and startup autostart mechanisms, and erases payload copies via SHA-256 hash matching.

---

## Features
- **Automatic Malware Discovery**: Dynamically searches system directories to locate target binaries by filename or stem.
- **String Extraction**: Reads raw binary data to extract printable ASCII and UTF-16LE strings without external utilities.
- **IOC Extraction**: Extracts C2 attacker IP addresses and web URLs from binary strings using regular expressions.
- **Process Termination**: Detects and force-kills active malware processes matching target PID, name, command line, or hash.
- **Registry Persistence Removal**: Cleans autostart entries in HKCU and HKLM `Run` and `RunOnce` registry keys.
- **Startup Folder Cleanup**: Removes malicious shortcuts and executable copies from User and System Startup directories.
- **Malware File Deletion**: Recursively sweeps system locations to erase dropped payload binaries.
- **SHA-256 Based Payload Matching**: Computes file hashes to accurately identify and erase identical binary copies.

---

## Requirements
- **Python 3.x**
- **Windows 10 Virtual Machine** (isolated environment)
- **Administrator Privileges** (required for HKLM registry and system folder cleanup)
- **psutil** dependency (for process detection and termination)

---

## Installation
```bash
# Clone repository
git clone https://learn.zone01oujda.ma/git/sohachimi/defuse

# Navigate into project directory
cd defuse

# Install dependencies
pip install -r requirements.txt
```

---

## Usage Instructions

```bash
python main.py <malware_filename_or_stem>
```

### Examples:

```bash
python main.py mal-track
# or
python main.py maltrack
# or
python main.py mal-track.exe
```

The user never needs to provide a full file path — `Defuse` discovers the executable path automatically.

---

## Example Output

```text
========================================
          DEFUSE
========================================

Target: mal-track.exe

[+] Attacker IP: 127.0.0.1
[+] Malware process terminated.
[+] Registry persistence removed.
[+] Startup persistence removed.
[+] Malware files deleted.

========================================
Summary
========================================
Process terminated : Yes
Registry cleaned   : Yes
Files deleted      : Yes
Attacker IP        : 127.0.0.1
```

---

## Malware Analysis

During dynamic analysis of the sample `mal-track.exe` within an isolated Windows 10 VM, the following behavioral traits were documented:

* **Original Executable**: `mal-track.exe`
* **Copied Payload Location**: `C:\Users\sohachimi\Documents\maltrack\maltrack.exe`
* **Active Execution Name**: `maltrack.exe`
* **Attacker C2 IP Address**: `127.0.0.1` (discovered dynamically via binary string extraction & network traffic monitoring)
* **Autostart Persistence Mechanisms**:
  * Autostart registry entries configured under:
    * `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
    * `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
    * `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
    * `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
  * Startup shortcuts dropped inside User and System Startup folders.

---

## Program Explanation

The `Defuse` framework consists of seven modular Python files:

```
Defuse/
│
├── main.py           # CLI entry point accepting malware filename or stem argument
├── finder.py         # Automated sample locator across common Windows directories
├── strings.py        # Binary string extractor & regex IPv4/URL/Domain parser
├── process.py        # Process detector & process killer (via psutil / taskkill)
├── registry.py       # Windows Registry autostart persistence cleaner
├── remover.py        # Startup shortcut & payload copy hunter (hash/name match)
├── utils.py          # SHA-256 hash calculator, admin check, & CLI logging
├── requirements.txt  # Project dependencies (psutil)
└── README.md         # Detailed project documentation and report
```

### Function Breakdown

#### 1. `main.py`
* `main()`: Accepts target filename/stem (`sys.argv[1]`), invokes `finder.py` to discover the sample path, builds binary metadata (SHA-256 hash, size), extracts C2 IPs, terminates matching processes, clears registry autostart keys, removes startup shortcuts, and deletes matching payload copies.
* `print_banner()` & `print_usage()`: Displays visual headers and argument usage syntax.

#### 2. `finder.py`
* `find_malware_sample(target_query)`: Searches common Windows locations (Current Directory, Desktop, Documents, Downloads, AppData, Temp, Startup folders) for an executable binary matching the given filename or stem.
* `get_search_locations()`: Constructs system search directories dynamically.

#### 3. `strings.py`
* `extract_printable_strings(filepath, min_length=4)`: Reads raw binary data to extract printable ASCII and UTF-16LE strings without using external tools (`strings.exe`).
* `analyze_strings(filepath)`: Uses regular expressions to extract IPv4 addresses (`r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'`), web URLs (`r'https?://...'`), and domain names.

#### 4. `process.py`
* `terminate_malware_processes(target_info)`: Searches running processes using `psutil`, matching target filename, stem, command-line parameters, or SHA-256 binary hash, force-killing matching PIDs.

#### 5. `registry.py`
* `clean_registry_persistence(target_info)`: Inspects `HKCU` and `HKLM` hives (`Run` and `RunOnce` keys), matching target filename/stem/path dynamically, and deletes autostart values.

#### 6. `remover.py`
* `remove_startup_persistence(target_info)`: Scans User and System Startup folders for files/shortcuts matching target name, stem, or SHA-256 hash, and deletes them.
* `search_and_delete_copies(target_info)`: Recursively scans common writable Windows directories (`Documents`, `AppData`, `Temp`, `Desktop`, `Startup`) and deletes any file matching the malware's SHA-256 hash or filename/stem.

#### 7. `utils.py`
* `calculate_sha256(filepath)`: Computes the SHA-256 digest of any file.
* `get_file_info(filepath)`: Inspects target executable to construct metadata dictionary (path, filename, stem, extension, size, SHA-256).
* `is_admin()`: Checks Windows administrator privileges using `ctypes.windll.shell32.IsUserAnAdmin()`.
* `display_iocs(iocs)`: Formats and displays discovered C2 IPs and URLs.
* `print_info()`, `print_success()`, `print_warning()`, `print_error()`: Standardized console loggers.

---

## Walkthrough

1. **Sample Discovery**:
   * Executed: `python main.py mal-track`.
   * `finder.py` searched system locations and located `mal-track.exe`.

2. **Automated Analysis & IOC Extraction**:
   * Calculated target SHA-256 hash and file size.
   * `strings.py` parsed binary data and extracted the C2 IP address: `127.0.0.1`.

3. **Process Detection & Neutralization**:
   * `process.py` scanned active processes and terminated `maltrack.exe`.

4. **Persistence & Payload Cleanup**:
   * `registry.py` located autostart entries in `HKCU\...\Run` matching `maltrack` and deleted them.
   * `remover.py` cleared startup shortcuts and swept `Documents`, `AppData`, and `Temp` folders, deleting matching binary copies.

---

## Proof of Mitigation

### Malware Payload Copy
![Payload Copy](images/doc-2.png)

The malware copied itself to `C:\Users\sohachimi\Documents\maltrack\maltrack.exe`, confirming successful payload deployment.

### Active Process Execution
![Active Process Execution](images/procExpl-2.png)

Process Explorer confirms the malware process (`maltrack.exe`) is actively executing on the system.

### Process Monitor System Operations
![Process Monitor System Operations](images/procMon-2.png)

Process Monitor records the malware dropping payload files and creating registry entries to establish persistence.

### Registry Autostart Persistence
![Registry Autostart Persistence](images/registr-2.png)

The Windows Registry displays a persistence value added under the Run autostart key for `maltrack.exe`.

### Command and Control (C2) Traffic
![Command and Control Traffic](images/wireshark-2.png)

Wireshark captures network traffic originating from the malware to the C2 IP address (`127.0.0.1`).

---

## Remediation

To prevent malware infection and persistence:

1. **Principle of Least Privilege (PoLP)**: Standard user accounts must not possess local administrator rights, preventing modification of system-wide registry hives (`HKLM`).
2. **Endpoint Protection & Behavioral Auditing**: Deploy EDR solutions configured to alert on unauthorized binary execution originating from user directories (`Documents`, `AppData`, `Temp`).
3. **Application Control (AppLocker / WDAC)**: Enforce software restriction rules that block untrusted executables from running outside `%ProgramFiles%`.
4. **Registry Integrity Monitoring**: Monitor key autostart registry locations for unexpected value modifications.

---

## Ethical Hacking Report

### 1. Importance of a Controlled Environment for Malware Testing
Malware analysis must always take place inside isolated Virtual Machines (e.g., VirtualBox with Host-Only networking). Isolation guarantees malicious code cannot exfiltrate data, spread across the host network, or compromise production machines.

### 2. Legal and Ethical Boundaries of Malware Analysis
Security professionals must operate strictly within legal permissions and ethical frameworks. Analyzing malware is legal and necessary for defense when performed inside authorized lab environments. Reverse engineering proprietary software without authorization or using malware techniques offensively violates computer crime laws.

### 3. Risks of Executing Malware Outside of Isolated Environments
Executing live malware on non-isolated systems can cause irreversible data destruction, ransomware encryption, unauthorized remote access, lateral network movement, and accidental damage to enterprise systems.

---

## Malware Mitigation Report Email

```text
To: security@zone01.com
Subject: Malware Analysis Report: Mitigation of maltrack

Dear Security Team,

I am writing to report the successful analysis and mitigation of maltrack identified during an educational malware analysis exercise. Below are the details:

Summary:
The malware exhibited persistence mechanisms by adding to the Windows startup registry and communicating with a remote server. It was also running a process under the name maltrack.exe.

Proof of Mitigation:
The malware process was successfully terminated, and its persistence mechanisms were removed. Additionally, its file was deleted from the system.

Attacker Information:
The malware communicated with the following IP address: 127.0.0.1.

Please feel free to reach out for further clarification or additional details.

Best regards,
sohachimi
sohachimi.dev@gmail.com
```
