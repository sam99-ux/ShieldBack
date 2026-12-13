# In-Depth Security & Architecture Documentation
## Ransomware Early Warning & Recovery System (REWARS)

This document provides a rigorous, mathematically and architecturally detailed analysis of the Ransomware Early Warning & Recovery System (REWARS). It describes the core threat detection, active containment, recovery mechanisms, and the cloud-ready distributed telemetry architecture.

---

## Table of Contents
1. [Mathematical Foundations of Entropy-Based Detection](#1-mathematical-foundations-of-entropy-based-detection)
   - 1.1 Shannon Entropy Formula
   - 1.2 Byte Probability Distribution
   - 1.3 Threshold Selection Rationale
   - 1.4 Distinguishing Encryption from Compression
2. [Behavioral Analysis via Sliding-Window Event Tracking](#2-behavioral-analysis-via-sliding-window-event-tracking)
   - 2.1 Sliding Window Design
   - 2.2 Time and Memory Complexity
   - 2.3 Threshold Settings
3. [Canary Honeypot Injection (Deception-Based Defense)](#3-canary-honeypot-injection-deception-based-defense)
   - 3.1 Alphabetic Sort Traversal Baiting
   - 3.2 Win32 Kernel API Integration (`SetFileAttributesW`)
   - 3.3 Honeypot Trigger Flow
4. [Active Containment & Mitigation Strategies](#4-active-containment-mitigation-strategies)
   - 4.1 Process Handle Mapping via `psutil`
   - 4.2 Non-Blocking User-Filter Strategy
   - 4.3 Low-Level Windows Access Control Lists (ACLs) via `icacls`
5. [Secure Recovery Vault & Restoration Model](#5-secure-recovery-vault-restoration-model)
   - 5.1 System-Hidden Directory Attributes
   - 5.2 Microsecond Temporal Keying
   - 5.3 Metadata and File Integrity Retention
6. [Agent-Server Telemetry & Command Protocol](#6-agent-server-telemetry-command-protocol)
   - 6.1 Multi-Threaded Agent Architecture
   - 6.2 Telemetry API Contracts
   - 6.3 Dynamic Hot-Swapping Watch Directories
7. [Database Schema & Scalability Patterns](#7-database-schema-scalability-patterns)
   - 7.1 Entity Relationship Diagram & Models
   - 7.2 Database Engine Abstraction (SQLite to PostgreSQL)
   - 7.3 Stateless Cloud Hostability (WSGI, Heroku, Render)

---

## 1. Mathematical Foundations of Entropy-Based Detection

Ransomware alters files by encrypting their plaintext headers and bodies, changing structured patterns into high-entropy, pseudorandom byte streams. REWARS uses information theory to identify this change.

### 1.1 Shannon Entropy Formula
Entropy, in the context of information theory, measures the level of uncertainty or randomness in a set of data. The Shannon entropy $H(X)$ of a discrete random variable $X$ (where the variable represents a byte value from the file) is defined as:

$$H(X) = -\sum_{i=0}^{255} P(x_i) \log_2 P(x_i)$$

Where:
*   $x_i$ represents the $i$-th possible byte value (ranging from $0x00$ to $0xFF$).
*   $P(x_i)$ is the empirical probability of occurrence of the byte value $x_i$ within the file, calculated as:

$$P(x_i) = \frac{\text{Count}(x_i)}{\text{Total Bytes}}$$

*   $\log_2$ is the base-2 logarithm, representing the information content in bits.

### 1.2 Byte Probability Distribution
The byte distribution of a typical file varies based on its format:
*   **Plaintext/Code (e.g., `.txt`, `.py`, `.json`):** Highly structured. Common ASCII characters (like spaces `0x20`, lowercase `e`, `t`, `a`) occur frequently, while non-printable characters have a count of zero. This skewed probability distribution yields low entropy (typically $3.5$ to $5.0$).
*   **Encrypted Files (e.g., AES-256, ChaCha20 ciphertexts):** The output of modern symmetric ciphers is designed to be indistinguishable from a random oracle. Every byte value from $0x00$ to $0xFF$ has an approximately equal probability of occurrence ($P(x_i) \approx \frac{1}{256}$). When evaluated:

$$H(X) \approx -\sum_{i=0}^{255} \left( \frac{1}{256} \right) \log_2 \left( \frac{1}{256} \right) = -256 \times \left( \frac{1}{256} \times (-8) \right) = 8.0\text{ bits}$$

### 1.3 Threshold Selection Rationale
REWARS configures its detection threshold at $H(X) \ge 7.5$.
*   **Why 7.5?** Plaintext files rarely exceed $6.5$. A threshold of $7.5$ acts as a guardrail that ignores standard structured files while catching high-density scrambled data.
*   **Execution Efficiency:** Reading large files in their entirety to calculate entropy can cause high disk I/O latency. To mitigate this, the entropy calculator (`agent/entropy.py`) reads data in sequential chunks of $8192$ bytes. This provides a balance between calculation accuracy and system performance.

### 1.4 Distinguishing Encryption from Compression
Both encrypted files and compressed archives (e.g., `.zip`, `.gz`, `.png`) exhibit high entropy ($>7.5$) because compression algorithms remove redundant data. To prevent false positives:
*   **Pre-existing Extensions:** The file monitor ignores high entropy on files that are created with compressed extensions unless the behavior analyzer registers a high frequency of modifications.
*   **Delta Analysis:** The entropy metric is evaluated during `MODIFIED` events. If a file transition goes from low entropy (e.g., $4.2$) to high entropy (e.g., $7.8$) during a single write, it indicates encryption rather than normal compression.

---

## 2. Behavioral Analysis via Sliding-Window Event Tracking

Ransomware must encrypt user files quickly to complete its routine before being stopped by security tools. A single high-entropy file write might be a user saving a zip file, but dozens of writes across different files in a few seconds indicates an ongoing threat.

### 2.1 Sliding Window Design
REWARS uses a time-series sliding window to track file events. The system tracks file actions within a moving temporal boundary:

```
Timeline: -----[t - 10s]=====================[Current Time (t)]----->
                          Active Event Window (Counts events)
```

1.  Each file system event (CREATED, MODIFIED, DELETED, RENAMED) triggers `BehaviorAnalyzer.analyze_event()`.
2.  The current epoch timestamp is appended to an in-memory sequence: `self.event_timestamps.append(time.time())`.
3.  An eviction process removes all entries older than the window limit:

$$T_{\text{evict}} = t_{\text{current}} - \Delta t_{\text{window}}$$

### 2.2 Time and Memory Complexity
*   **Time Complexity:** Eviction and evaluation run in $O(N)$ time, where $N$ is the number of events in the window. Because $N$ is capped by the alarm threshold (typically 5), this is effectively $O(1)$ overhead per file event.
*   **Memory Safety:** Traditional event trackers can leak memory if they log events indefinitely. REWARS prevents this by running the eviction method (`_clean_old_events`) on every event. The array size is bounded by the maximum activity rate, preventing memory leaks during periods of high file system activity.

### 2.3 Threshold Settings
The default settings are:
*   `time_window = 10` seconds
*   `max_modifications = 5` actions
This combination is sensitive enough to catch automated scripting attacks while preventing false positives from normal typing or file saves.

---

## 3. Canary Honeypot Deception

Canary files (honeypots) act as a passive defense mechanism. They are placed in directories to attract ransomware before it reaches actual user data.

### 3.1 Alphabetic Sort Traversal Baiting
Most ransomware traverses directories alphabetically to ensure thorough encryption. REWARS exploits this behavior by naming its canary files with prefixes that sort to the top of alphabetical indexes:
*   `~$finance_passwords.xlsx`
*   `~secret_backup.dat`
*   `~$important_keys.txt`

When a traversal loop queries a folder (using system commands like `FindFirstFileW`/`FindNextFileW` on Windows), these canary files are processed first, triggering an early alert and lockdown.

### 3.2 Win32 Kernel API Integration (`SetFileAttributesW`)
To prevent users from accidentally modifying or deleting the canaries, the files must be hidden from normal view. This is achieved by calling the Windows Kernel API directly using Python's `ctypes` library:

```python
import ctypes
# 2 represents FILE_ATTRIBUTE_HIDDEN
success = ctypes.windll.kernel32.SetFileAttributesW(file_path, 2)
```

This updates the file's metadata record within the Master File Table (MFT) of the NTFS file system, hiding it from default directory listings.

```
+-----------------------------------------------------------------+
| NTFS Master File Table (MFT) Record                             |
|   - Filename: ~$finance_passwords.xlsx                          |
|   - Attributes: 0x00000002 (FILE_ATTRIBUTE_HIDDEN)             |
+-----------------------------------------------------------------+
```

### 3.3 Honeypot Trigger Flow
If a process modifies, renames, or deletes a canary file, `CanaryManager.is_canary()` registers the action. Because users do not see these files, any access is treated as a high-confidence indicator of a traversal attack, bypassing the sliding-window threshold checks to trigger an immediate lockdown.

---

## 4. Active Containment & Mitigation Strategies

When a threat is confirmed, the agent must contain the process and protect the remaining files.

```
       [Threat Detected]
               |
      +--------+--------+
      |                 |
      v                 v
[Lockdown Dir]   [Kill Process]
(icacls Deny)    (psutil Lookup)
```

### 4.1 Process Handle Mapping via `psutil`
To stop the encryption process, the agent must identify which process is modifying the file. The system checks active processes for open file handles:
1.  Iterates through active processes using `psutil.process_iter()`.
2.  Queries open file descriptors with `proc.open_files()`.
3.  Compares file paths to find the process holding the active write lock.

### 4.2 Non-Blocking User-Filter Strategy
Running `open_files()` on every process can cause performance issues or hang the system when querying elevated or SYSTEM-owned processes. To prevent this:
*   **User Isolation:** The agent queries the username of its own process (`psutil.Process().username()`) and only scans processes running under that same user context.
*   **Asynchronous Threading:** Process termination is executed in a background thread:
    ```python
    threading.Thread(target=mitigator.kill_suspect_process, args=(path,), daemon=True).start()
    ```
    This prevents the main file-event loop from blocking while waiting for OS process handles to resolve.

### 4.3 Low-Level Windows Access Control Lists (ACLs) via `icacls`
If process termination is delayed or if the ransomware spawns new processes, the agent applies a directory lockdown using the Windows Access Control List utility `icacls`.

The agent runs the following command:
```bash
icacls <target_directory> /deny Everyone:(OI)(CI)(W,D)
```

#### ACL Parameters Explained
*   `/deny Everyone`: Adds an explicit Deny Access Control Entry (ACE) to the DACL for the "Everyone" security group. In Windows security, an explicit deny takes precedence over any allow permissions.
*   `(OI)` (Object Inherit): Subfolders and files created within this directory inherit this ACE.
*   `(CI)` (Container Inherit): Directories created within this directory inherit this ACE.
*   `(W,D)` (Write, Delete): Explicitly blocks the Write Data/Add File (`W`) and Delete (`D`) permissions.

This command blocks all write operations, preventing the ransomware from encrypting or deleting files within the directory.

---

## 5. Secure Recovery Vault & Restoration Model

Ransomware often targets backups before encrypting the primary files. REWARS uses a local recovery vault to store copies of files as they are modified.

### 5.1 System-Hidden Directory Attributes
The recovery vault is located at `C:\.ransom_recovery_vault`. It is hidden using a combination of Windows file attributes:

```python
# FILE_ATTRIBUTE_HIDDEN = 0x02
# FILE_ATTRIBUTE_SYSTEM = 0x04
ctypes.windll.kernel32.SetFileAttributesW(self.recovery_dir, 0x02 | 0x04)
```

*   **FILE_ATTRIBUTE_SYSTEM:** Tells Windows that the folder is used by the operating system.
*   **Result:** The folder is hidden from standard users and standard scripts, even if "Show hidden files and folders" is enabled, unless "Hide protected operating system files" is unchecked in Windows Explorer settings.

### 5.2 Microsecond Temporal Keying
To prevent file collisions and version conflicts when a file is modified repeatedly, the vault names files using a temporal keying scheme:

```
Format:  [YYYYMMDD]_[HHMMSS]_[Microseconds]_[Original_Filename]
Example: 20260604_143817_102938_confidential_plan.docx
```

This prevents the vault from overwriting earlier backups of the same file.

### 5.3 Metadata and File Integrity Retention
The vault uses `shutil.copy2()` to copy files, which copies both the file contents and the original metadata:
*   Original Creation Time
*   Last Modified Time
*   File Permission Flags
This metadata is preserved to assist with forensic investigations and file restoration.

---

## 6. Agent-Server Telemetry & Command Protocol

The system uses a distributed architecture, running a local agent for detection and containment, and a central server for monitoring and administration.

```
+------------------+                   +--------------------+
|  Endpoint Agent  |                   | Central Management |
|  (Local Client)  |                   |   Server (Flask)   |
+------------------+                   +--------------------+
         |                                       |
         | ---- Register (POST /api/register) -> |
         | <--- Status/Confirmation (200 OK) --- |
         |                                       |
         | -- Heartbeat (POST /api/heartbeat) -> | (Every 60s)
         |                                       |
         | ---- Alert (POST /api/alert) -------> | (On Threat)
         |                                       |
         | -- Commands (POST /api/commands) ---> | (Every 5s)
         | <--- Response (Unlock/Directory) ---- |
```

### 6.1 Multi-Threaded Agent Architecture
The agent runs three concurrent loops to manage tasks:
1.  **Main Watchdog Thread:** Monitors the file system, processes file events, calculates entropy, and evaluates threat rules.
2.  **Heartbeat Thread:** Runs in the background and sends a ping to the server every 60 seconds to report that the agent is online.
3.  **Command Polling Thread:** Queries the server every 5 seconds for administrator commands (such as unlocking a directory or changing the watch path).

### 6.2 Telemetry API Contracts
All telemetry data is sent as JSON over HTTP/S, secured by an API key in the request headers:

#### 1. Agent Registration (`POST /api/register`)
Sent when the agent starts up to register the host with the management server.
*   **Payload:**
    ```json
    {
      "agent_id": "9f9b9a67-c6b2-4d2c-8067-85b5d12ef322",
      "hostname": "PROD-WS-09"
    }
    ```

#### 2. Threat Alerts (`POST /api/alert`)
Sent immediately when a threat is identified.
*   **Payload:**
    ```json
    {
      "agent_id": "9f9b9a67-c6b2-4d2c-8067-85b5d12ef322",
      "alert_type": "CRITICAL_RANSOMWARE_BEHAVIOR",
      "severity": "CRITICAL",
      "description": "Threat detected: High Entropy (7.85) - Possible Encryption, Folder locked down",
      "file_path": "C:\\Users\\HP\\Documents\\financials.xlsx",
      "entropy": 7.8543
    }
    ```

#### 3. Command Polling (`POST /api/commands`)
Sent periodically to report local lock status and check for pending command queues.
*   **Payload:**
    ```json
    {
      "agent_id": "9f9b9a67-c6b2-4d2c-8067-85b5d12ef322",
      "folder_locked": true
    }
    ```
*   **Response:**
    ```json
    {
      "commands": ["unlock"],
      "watch_directory": "C:\\Users\\HP\\OneDrive\\Desktop\\TestFolder"
    }
    ```

### 6.3 Dynamic Hot-Swapping Watch Directories
When the agent polls for commands, it receives the configured target directory from the server. If this directory differs from the current active watch path:
1.  The agent stops the current watchdog observer.
2.  It creates the new target directory if it does not exist.
3.  It updates the path variables for the watchdog, canary manager, and mitigator.
4.  It deploys new canary files in the new directory.
5.  It starts the watchdog observer on the new path.
This design allows administrators to update agent configurations remotely without restarting the agent process.

---

## 7. Database Schema & Scalability Patterns

The server stores telemetry, logs, and system states to support central monitoring and analytics.

### 7.1 Entity Relationship Diagram & Models
The database uses three main tables to store agent states and alert records:

```mermaid
erDiagram
    AGENTS ||--o{ EVENT_LOGS : logs
    AGENTS ||--o{ ALERTS : triggers
    
    AGENTS {
        string id PK "UUID"
        string hostname
        string ip_address
        string status
        datetime last_seen
        boolean folder_locked
        boolean pending_unlock
        string watch_directory
    }
    
    EVENT_LOGS {
        integer id PK
        string agent_id FK
        text file_path
        string event_type
        float entropy
        datetime timestamp
    }
    
    ALERTS {
        integer id PK
        string agent_id FK
        string alert_type
        string severity
        text description
        boolean resolved
        datetime timestamp
    }
```

### 7.2 Database Engine Abstraction (SQLite to PostgreSQL)
The backend uses SQLAlchemy ORM to decouple application logic from the database engine.
*   **Development:** Uses SQLite for local testing, storing data in a local file (`ransomware.db`).
*   **Production:** Uses PostgreSQL. The transition is configured via environment variables:
    ```python
    app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///ransomware.db')
    ```
SQLAlchemy translates the Python model calls into the appropriate SQL dialect for the configured database.

### 7.3 Stateless Cloud Hostability (WSGI, Heroku, Render)
To ensure the server can scale in cloud environments (such as Heroku, Render, or AWS ECS):
*   **Stateless Operation:** The server does not store session states, generated reports, or temporary files on local disk. Instead, files like incident reports are generated in memory using `io.BytesIO` streams and served directly to the client over HTTP:
    ```python
    pdf_buffer = generate_incident_report(alert)
    return send_file(pdf_buffer, mimetype='application/pdf', as_attachment=True)
    ```
*   **WSGI Gateway:** The project includes a `Procfile` configuring `gunicorn` (Green Unicorn) to manage application processes:
    ```
    web: gunicorn "app:create_app()"
    ```
    This configuration prepares the system for production deployment behind reverse proxies like Nginx.
