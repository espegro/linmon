# LinMon Monitoring Guide

This guide provides practical examples for monitoring, analyzing, and alerting on LinMon events.

## Table of Contents
- [Quick Start Queries](#quick-start-queries)
- [Event Types](#event-types)
- [Common Analysis Patterns](#common-analysis-patterns)
- [Integration with Monitoring Systems](#integration-with-monitoring-systems)
- [Alerting Examples](#alerting-examples)
- [Performance Monitoring](#performance-monitoring)
- [Troubleshooting](#troubleshooting)

## Quick Start Queries

All queries assume logs are at `/var/log/linmon/events.json` in JSON Lines format.

### View Last 10 Events
```bash
tail -10 /var/log/linmon/events.json | jq
```

### Follow Events in Real-Time
```bash
tail -f /var/log/linmon/events.json | jq
```

### Count Events by Type
```bash
cat /var/log/linmon/events.json | jq -r '.type' | sort | uniq -c | sort -rn
```

### Find All sudo Usage
```bash
grep '"type":"priv_sudo"' /var/log/linmon/events.json | jq
```

### Show All Process Executions by User
```bash
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r '[.timestamp, .username, .cmdline] | @tsv' | column -t
```

### Track User Activity Across sudo
```bash
# Show all activity by a user (including commands run via sudo)
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq 'select(.uid == 1000 or .sudo_uid == 1000)'

# List commands run as root by each sudo user
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r 'select(.sudo_uid) | [.timestamp, .sudo_user, .cmdline] | @tsv' | column -t
```

## Event Types

The examples show selected fields. Optional fields depend on configuration and available metadata.

### Process Events
- `process_exec` - Process execution (exec)
- `process_exit` - Process termination

**Fields**:
```json
{
  "timestamp": "2024-11-30T10:15:30.123Z",
  "type": "process_exec",
  "pid": 12345,
  "ppid": 1234,
  "uid": 0,
  "username": "root",
  "sudo_uid": 1000,
  "sudo_user": "alice",
  "comm": "bash",
  "filename": "/usr/bin/bash",
  "cmdline": "/bin/bash -c ls",
  "sha256": "abc123...",
  "package": "bash"
}
```

**Package Verification Fields** (requires `verify_packages = true`):
- `package` - Package name if binary belongs to system package (dpkg/rpm), or `null` if not from a package
- `pkg_modified` - Only present and `true` if file was modified since package installation

#### Process termination

Enable both `monitor_processes` and `monitor_process_exit`. Since 1.11.1,
`exit_code` is the decoded exit status. A process killed by a signal has
a numeric `signal` instead. Older versions logged the raw wait status.
Daemon lifecycle records use a signal name and a separate `signal_num`.

```json
{"type":"process_exit","pid":12345,"comm":"bash","exit_code":2}
```

```json
{"type":"process_exit","pid":12346,"comm":"sleep","signal":15}
```

### Network Events
- `net_connect_tcp` - Outbound TCP connection
- `net_accept_tcp` - Inbound TCP connection accepted
- `net_send_udp` - UDP packet sent
- `net_recv_udp` - Successful UDP receive, with peer/local endpoints and byte count
- `net_vsock_connect` - vsock (VM/container) connection (requires `monitor_vsock=true`)

Use `type` to distinguish TCP, UDP and vsock. The network logger omits
`family` and `protocol`. The IPv4 exclusion list accepts up to 16 CIDRs and
applies to TCP peer addresses and UDP send destinations. UDP receive,
IPv6 and vsock events do not use that list.

**Fields (TCP/UDP)**
```json
{
  "timestamp": "2024-11-30T10:15:30.123Z",
  "type": "net_connect_tcp",
  "pid": 12345,
  "uid": 1000,
  "username": "alice",
  "comm": "curl",
  "saddr": "192.168.1.100",
  "daddr": "1.1.1.1",
  "sport": 54321,
  "dport": 443
}
```

`net_recv_udp` records metadata only; it does not capture payload. Its `saddr`
and `sport` identify the sender when available, while `daddr` and `dport` identify
the local socket endpoint. `bytes_received` is the receive syscall's return value.
`peer_known` is false when the socket/API did not expose a remote endpoint.

```json
{"type":"net_recv_udp","saddr":"192.0.2.10","sport":53,"daddr":"192.0.2.20","dport":54000,"bytes_received":86,"peer_known":true}
```

**Fields (vsock)**
```json
{
  "timestamp": "2024-12-28T19:15:42.123Z",
  "type": "net_vsock_connect",
  "pid": 5432,
  "uid": 1000,
  "username": "alice",
  "comm": "vm_app",
  "saddr": "3",
  "daddr": "2",
  "sport": 12345,
  "dport": 2049
}
```

> **Note**: vsock events use CIDs (Context IDs) instead of IP addresses. CID 2 is typically the host, CID 3+ are VMs/containers.

### File Events
- `file_create`, `file_modify`, `file_delete` - File-operation attempts observed at syscall entry
- `fd_write` - `write()` or `pwrite64()` returned; includes requested bytes, result, bytes written, and descriptor

`operation_phase: "attempt"` means LinMon observed an operation before the kernel
returned its result. It does not prove that the operation succeeded. `fd_write`
is emitted at syscall exit and reports `outcome`, `result` (negative values are
`-errno`), and `bytes_written`. The descriptor may refer to a regular file, pipe,
or socket; LinMon does not resolve it to a path. Vectored writes, memory-mapped
writes, and writes through other syscall interfaces are not covered by `fd_write`.
Legacy direct `open()` and `creat()` are included in the open-attempt coverage.

**Fields**:
```json
{
  "timestamp": "2024-11-30T10:15:30.123Z",
  "type": "file_create",
  "pid": 12345,
  "uid": 1000,
  "username": "alice",
  "comm": "vim",
  "filename": "/home/alice/document.txt",
  "flags": 577,
  "operation_phase": "attempt"
}
```

Example descriptor-write event:
```json
{
  "type": "fd_write",
  "pid": 12345,
  "comm": "app",
  "fd": 4,
  "requested_bytes": 128,
  "result": 128,
  "bytes_written": 128,
  "outcome": "success"
}
```

### Privilege Events
- `priv_setuid` - UID change (e.g., su, sudo)
- `priv_setgid` - GID change
- `priv_sudo` - Execution of sudo, su or pkexec

**Fields**:
```json
{
  "timestamp": "2024-11-30T10:15:30.123Z",
  "type": "priv_sudo",
  "pid": 12345,
  "old_uid": 1000,
  "old_username": "alice",
  "new_uid": 0,
  "new_username": "root",
  "old_gid": 1000,
  "new_gid": 0,
  "comm": "sudo",
  "target": "/usr/bin/sudo"
}
```

For `priv_sudo`, `target` is the launcher filename. The event alone does
not establish that authentication succeeded. Inspect subsequent `process_exec`
records for the actual command and effective context.

### Security Events (MITRE ATT&CK)

LinMon detects various attack techniques mapped to the MITRE ATT&CK framework.
Syscall-entry detections include `operation_phase: "attempt"`. Ptrace, module
loading, and BPF events are correlated with syscall exit and include `result`
and `outcome` (`success` or `failure`).

#### Credential File Access (T1003.008, T1552.004, T1098.004)
- `security_cred_read` - Suspicious read/write of authentication/authorization files

Monitors access to sensitive files by non-whitelisted processes:
- `/etc/shadow`, `/etc/gshadow` - Password hashes
- `/etc/sudoers`, `/etc/sudoers.d/*` - Sudo configuration
- `/etc/ssh/*` - SSH system configuration, host keys
- `/etc/pam.d/*` - PAM authentication configuration
- `~/.ssh/id_*` - SSH private keys (T1552.004 - Private Keys)
- `~/.ssh/authorized_keys` - SSH authorized keys (T1098.004 - SSH Backdoor)
- `~/.ssh/config` - SSH user configuration (ProxyCommand abuse)

**Fields**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_cred_read",
  "pid": 12345,
  "uid": 1000,
  "username": "attacker",
  "comm": "cat",
  "cred_file": "shadow",
  "path": "/etc/shadow",
  "open_flags": 0
}
```

**cred_file values**: `shadow`, `gshadow`, `sudoers`, `ssh_config`, `pam_config`, `ssh_private_key`, `ssh_authorized_keys`, `ssh_user_config`

**Example - SSH Private Key Theft**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_cred_read",
  "pid": 12346,
  "uid": 1001,
  "username": "attacker",
  "comm": "cat",
  "cred_file": "ssh_private_key",
  "path": "/home/alice/.ssh/id_rsa",
  "open_flags": 0
}
```

**Example - SSH Backdoor (authorized_keys write)**:
```json
{
  "timestamp": "2024-12-23T10:15:31.456Z",
  "type": "security_cred_read",
  "pid": 12347,
  "uid": 1001,
  "username": "attacker",
  "comm": "echo",
  "cred_file": "ssh_authorized_keys",
  "path": "/home/alice/.ssh/authorized_keys",
  "open_flags": 577
}
```

**Known Limitations**:

Due to BPF verifier complexity limits, SSH key and user persistence detection has path length constraints:

- **SSH keys** (`~/.ssh/*`): Only detected if `/.ssh/` occurs within first 22 characters of path
  - ✓ Covers: `/root/.ssh/*`, `/home/<user>/.ssh/` (username ≤ 10 chars) - **95%+ of systems**
  - ✗ Misses: `/home/very_long_username/.ssh/*` (username > 10 chars)
  - ✗ Misses: Custom paths like `/data/users/alice/.ssh/*`

- **Shell profiles** (`~/.bashrc`, etc.): Only detected if pattern occurs within first 38 characters
  - ✓ Covers: `/root/.bashrc`, `/home/<user>/.bashrc` (username ≤ 16 chars) - **95%+ of systems**
  - ✗ Misses: Very long usernames or custom home directory structures

- **System paths always detected**: All `/etc/*` and `/var/*` paths have no limitations

**Workaround**: Enable `monitor_files = true` for 100% coverage (warning: high event volume).

#### Credential File Writes (T1098.001)
- `security_cred_write` - Account manipulation via credential file modification

Detects WRITE operations to authentication/authorization files:
- `/etc/shadow`, `/etc/gshadow` - Password hash modification
- `/etc/sudoers`, `/etc/sudoers.d/*` - Sudo privilege escalation
- `/etc/ssh/*` - SSH system configuration tampering
- `/etc/pam.d/*` - PAM authentication backdoors
- `~/.ssh/id_*` - SSH private key replacement
- `~/.ssh/authorized_keys` - SSH backdoor installation (T1098.004)
- `~/.ssh/config` - SSH configuration hijacking

**Fields**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_cred_write",
  "pid": 12345,
  "uid": 1001,
  "username": "attacker",
  "comm": "echo",
  "cred_file": "ssh_authorized_keys",
  "path": "/home/alice/.ssh/authorized_keys",
  "open_flags": 577
}
```

**cred_file values**: Same as `security_cred_read`: `shadow`, `gshadow`, `sudoers`, `ssh_config`, `pam_config`, `ssh_private_key`, `ssh_authorized_keys`, `ssh_user_config`

**Example - SSH Backdoor Installation**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_cred_write",
  "pid": 12345,
  "uid": 1001,
  "username": "attacker",
  "comm": "bash",
  "cred_file": "ssh_authorized_keys",
  "path": "/root/.ssh/authorized_keys",
  "open_flags": 577
}
```

**Example - Password Hash Modification**:
```json
{
  "timestamp": "2024-12-23T10:15:31.456Z",
  "type": "security_cred_write",
  "pid": 12346,
  "uid": 0,
  "username": "root",
  "comm": "vi",
  "cred_file": "shadow",
  "path": "/etc/shadow",
  "open_flags": 2
}
```

#### LD_PRELOAD Hijacking (T1574.006)
- `security_ldpreload` - Write attempt to /etc/ld.so.preload

**Fields**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_ldpreload",
  "pid": 12345,
  "uid": 0,
  "comm": "malware",
  "path": "/etc/ld.so.preload",
  "open_flags": 577
}
```

#### Log File Tampering (T1070.001)
- `security_log_tamper` - Log clearing / anti-forensics detection

Detects attempts to cover tracks by deleting or truncating log files in `/var/log/*`:
- Truncation: `> /var/log/auth.log` (O_TRUNC flag)
- Deletion: `rm /var/log/secure`, `unlink(/var/log/...)`

**Smart Filtering**: Whitelists legitimate log managers (logrotate, rsyslogd, systemd-journal, syslog-ng, auditd, linmond) to avoid false positives.

**Fields**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_log_tamper",
  "pid": 12345,
  "uid": 1001,
  "username": "attacker",
  "comm": "bash",
  "tamper_type": "truncate",
  "path": "/var/log/auth.log",
  "open_flags": 577
}
```

**Tamper types** include `truncate`, `delete` and `rename`.

**Example - Log Truncation**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_log_tamper",
  "pid": 12345,
  "uid": 0,
  "username": "root",
  "comm": "bash",
  "tamper_type": "truncate",
  "path": "/var/log/auth.log",
  "open_flags": 577
}
```

**Example - Log Deletion**:
```json
{
  "timestamp": "2024-12-23T10:15:31.456Z",
  "type": "security_log_tamper",
  "pid": 12346,
  "uid": 1001,
  "username": "attacker",
  "comm": "rm",
  "tamper_type": "delete",
  "path": "/var/log/secure"
}
```

**Note**: Operations by whitelisted log managers (logrotate, rsyslogd, systemd-journal, syslog-ng, auditd, linmond) are NOT logged as security events - eligible file operations may appear when file monitoring is enabled.

#### Persistence Mechanism Detection (T1053, T1547)
- `security_persistence` - Write attempts to persistence locations

**Detects writes to:**
- **Cron**: `/etc/cron.d/*`, `/var/spool/cron/*`
- **Systemd**: `/etc/systemd/system/*`, `/usr/lib/systemd/system/*`
- **Shell profiles**: `~/.bashrc`, `~/.profile`, `~/.bash_profile`, `~/.zshrc`
- **Init scripts**: `/etc/rc.local`, `/etc/init.d/*`
- **Autostart**: `~/.config/autostart/*`

**Fields**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_persistence",
  "pid": 12345,
  "uid": 1001,
  "username": "attacker",
  "comm": "echo",
  "path": "/etc/cron.d/backdoor",
  "persistence_type": "cron",
  "open_flags": 577
}
```

**persistence_type values**: `cron`, `systemd`, `shell_profile`, `init`, `autostart`

**Example - Cron Persistence**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_persistence",
  "pid": 12345,
  "uid": 0,
  "username": "root",
  "comm": "echo",
  "path": "/etc/cron.d/backdoor",
  "persistence_type": "cron",
  "open_flags": 577
}
```

**Example - Shell Profile Persistence**:
```json
{
  "timestamp": "2024-12-23T10:15:31.456Z",
  "type": "security_persistence",
  "pid": 12346,
  "uid": 1000,
  "username": "alice",
  "comm": "echo",
  "path": "/home/alice/.bashrc",
  "persistence_type": "shell_profile",
  "open_flags": 577
}
```

**Example - Systemd Persistence**:
```json
{
  "timestamp": "2024-12-23T10:15:32.789Z",
  "type": "security_persistence",
  "pid": 12347,
  "uid": 0,
  "username": "root",
  "comm": "vi",
  "path": "/etc/systemd/system/backdoor.service",
  "persistence_type": "systemd",
  "open_flags": 577
}
```

#### SUID/SGID Manipulation (T1548.001)
- `security_suid` - chmod operations that set SUID or SGID bits

**Fields**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_suid",
  "pid": 12345,
  "uid": 0,
  "username": "root",
  "comm": "chmod",
  "path": "/tmp/exploit",
  "mode": 35309,
  "suid": true,
  "sgid": false
}
```

**Field descriptions**:
- `mode` - Full mode bits (e.g., 35309 = 0100755 with SUID bit 04000)
- `suid` - Boolean, true if SUID bit (04000) is set
- `sgid` - Boolean, true if SGID bit (02000) is set

**Example - SUID Binary Creation**:
```json
{
  "timestamp": "2024-12-23T10:15:30.123Z",
  "type": "security_suid",
  "pid": 12345,
  "uid": 0,
  "username": "root",
  "comm": "chmod",
  "path": "/tmp/backdoor",
  "mode": 35309,
  "suid": true,
  "sgid": false
}
```

**Use case**: Detect attackers creating SUID binaries for persistent root access after initial compromise.

#### Other Security Events
- `security_ptrace` - T1055 Process Injection (debugger attachment)
- `security_module_load` - T1547.006 Kernel Module Loading
- `security_memfd_create` - T1620 Fileless Malware (anonymous memory execution)
- `security_bind` - T1571 Bind Shell / C2 Server Detection
- `security_unshare` - T1611 Container Escape (namespace manipulation)
- `security_execveat` - T1620 Fileless Execution (fd-based exec)
- `security_bpf` - T1014 eBPF Rootkit Detection

### Process Masquerading Detection Fields

LinMon adds two security-focused fields to detect suspicious process behavior:

#### comm_mismatch
**Type**: boolean (only present when true)
**Event types**: network events, privilege events, security events
**Description**: Detects when a process changes its comm name to masquerade as another program

**Detection method**:
- Compares kernel comm name (from `task_struct->comm`) with actual executable path
- Reads `/proc/<pid>/exe` symlink to get real executable basename
- Smart prefix matching: handles 15-char TASK_COMM_LEN truncation
- Only logged when mismatch detected

**Example**:
```json
{
  "type": "net_connect_tcp",
  "comm": "systemd",
  "process_name": "backdoor",
  "comm_mismatch": true,
  "daddr": "198.51.100.1"
}
```

**SIEM query** (Elasticsearch/Splunk):
```
comm_mismatch:true AND (filename:/tmp/* OR filename:/dev/shm/* OR package:null)
```

#### deleted_executable
**Type**: boolean (only present when true)
**Event types**: network events, privilege events, security events
**Description**: Detects when a process executable has been deleted from disk

**Detection method**:
- Reads `/proc/<pid>/exe` symlink marked with ` (deleted)` suffix
- Indicates fileless execution or post-exploitation cleanup
- Only logged when detected

**Example**:
```json
{
  "type": "net_connect_tcp",
  "comm": "malware",
  "process_name": "malware",
  "deleted_executable": true,
  "daddr": "198.51.100.1"
}
```

**SIEM query** (Elasticsearch/Splunk):
```
deleted_executable:true
```

**Note**: Process exec events (`process_exec`) already have `filename` and `process_name` fields from eBPF capture at exec time. These new fields apply to post-exec events (network, privilege, security) where the process name must be read from `/proc`.

## Common Analysis Patterns

### Security Monitoring

#### Detect Privilege Escalation
```bash
# All sudo usage
grep '"type":"priv_sudo"' /var/log/linmon/events.json | \
  jq -r '[.timestamp, .old_username, .target] | @tsv'

# Failed sudo attempts (requires auditd integration)
# Look for sudo exec followed by immediate exit
```

#### Suspicious Network Connections
```bash
# Connections to non-standard ports
grep '"type":"net_connect_tcp"' /var/log/linmon/events.json | \
  jq 'select(.dport != 80 and .dport != 443 and .dport != 22)'

# Connections from unexpected processes
grep '"type":"net_connect_tcp"' /var/log/linmon/events.json | \
  jq 'select(.comm | test("curl|wget|python|perl|nc"))'
```

#### Suspicious Process Execution
```bash
# Processes with "password" in command line (despite redaction)
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq 'select(.cmdline | test("password|token|secret"; "i"))'

# Shells spawned by web servers
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq 'select(.comm | test("sh|bash") and (.filename | test("apache|nginx|php")))'
```

#### Binary Integrity Monitoring
```bash
# Track unique binaries executed by hash
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r 'select(.sha256) | [.filename, .sha256] | @tsv' | \
  sort -u > known_binaries.txt

# Alert on unknown binaries
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r 'select(.sha256) | [.filename, .sha256] | @tsv' | \
  grep -v -F -f known_binaries.txt
```

#### Untrusted/Unpackaged Binary Detection
```bash
# Find binaries NOT from system packages (requires verify_packages = true)
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq 'select(.package == null)'

# List all unpackaged binaries by path
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r 'select(.package == null) | .filename' | sort -u

# Detect modified package files (potential tampering)
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq 'select(.pkg_modified == true)'

# Summary: trusted vs untrusted binaries
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r 'if .package then "packaged" else "unpackaged" end' | \
  sort | uniq -c
```

#### Credential File Access Detection
```bash
# All credential file access attempts
grep '"type":"security_cred_read"' /var/log/linmon/events.json | jq

# Shadow file reads (password hash theft)
grep '"type":"security_cred_read"' /var/log/linmon/events.json | \
  jq 'select(.cred_file == "shadow")'

# SSH config reconnaissance
grep '"type":"security_cred_read"' /var/log/linmon/events.json | \
  jq 'select(.cred_file == "ssh_config")'

# Sudoers file access (privilege escalation recon)
grep '"type":"security_cred_read"' /var/log/linmon/events.json | \
  jq 'select(.cred_file == "sudoers")'
```

#### Credential File Write Detection (Account Manipulation)
```bash
# All credential file write attempts
grep '"type":"security_cred_write"' /var/log/linmon/events.json | jq

# SSH authorized_keys backdoor installation
grep '"type":"security_cred_write"' /var/log/linmon/events.json | \
  jq 'select(.cred_file == "ssh_authorized_keys")'

# Password hash modification
grep '"type":"security_cred_write"' /var/log/linmon/events.json | \
  jq 'select(.cred_file == "shadow" or .cred_file == "gshadow")'

# Sudoers privilege escalation
grep '"type":"security_cred_write"' /var/log/linmon/events.json | \
  jq 'select(.cred_file == "sudoers")'
```

#### Log File Tampering Detection (Anti-Forensics)
```bash
# All log tampering attempts
grep '"type":"security_log_tamper"' /var/log/linmon/events.json | jq

# Log truncation (> /var/log/...)
grep '"type":"security_log_tamper"' /var/log/linmon/events.json | \
  jq 'select(.tamper_type == "truncate")'

# Log deletion (rm /var/log/...)
grep '"type":"security_log_tamper"' /var/log/linmon/events.json | \
  jq 'select(.tamper_type == "delete")'

# High-priority logs (auth, secure, audit)
grep '"type":"security_log_tamper"' /var/log/linmon/events.json | \
  jq 'select(.path | test("/var/log/(auth|secure|audit)"))'
```

#### Rootkit Detection
```bash
# LD_PRELOAD hijacking attempts
grep '"type":"security_ldpreload"' /var/log/linmon/events.json | jq

# Kernel module loading (rootkit installation)
grep '"type":"security_module_load"' /var/log/linmon/events.json | jq

# eBPF program loading (potential eBPF rootkit)
grep '"type":"security_bpf"' /var/log/linmon/events.json | jq
```

#### Fileless Malware Detection
```bash
# memfd_create usage (in-memory execution)
grep '"type":"security_memfd_create"' /var/log/linmon/events.json | jq

# execveat usage (fd-based execution)
grep '"type":"security_execveat"' /var/log/linmon/events.json | jq

# Correlation: memfd followed by execveat (fileless attack chain)
grep -E '"type":"security_(memfd|execveat)"' /var/log/linmon/events.json | \
  jq -r '[.timestamp, .type, .pid, .comm] | @tsv'
```

#### Persistence Detection
```bash
# All persistence mechanism writes
grep '"type":"security_persistence"' /var/log/linmon/events.json | jq

# Cron job persistence
grep '"type":"security_persistence"' /var/log/linmon/events.json | \
  jq 'select(.persistence_type == "cron")'

# Systemd service persistence
grep '"type":"security_persistence"' /var/log/linmon/events.json | \
  jq 'select(.persistence_type == "systemd")'

# Shell profile persistence (auto-execution on login)
grep '"type":"security_persistence"' /var/log/linmon/events.json | \
  jq 'select(.persistence_type == "shell_profile")'

# Summary: persistence attempts by type
grep '"type":"security_persistence"' /var/log/linmon/events.json | \
  jq -r '.persistence_type' | sort | uniq -c

# Timeline of persistence changes
grep '"type":"security_persistence"' /var/log/linmon/events.json | \
  jq -r '[.timestamp, .persistence_type, .path, .username] | @tsv' | column -t
```

#### SUID/SGID Manipulation Detection
```bash
# All SUID/SGID changes
grep '"type":"security_suid"' /var/log/linmon/events.json | jq

# Only SUID bit changes (exclude SGID-only)
grep '"type":"security_suid"' /var/log/linmon/events.json | \
  jq 'select(.suid == true)'

# SUID changes in suspicious locations
grep '"type":"security_suid"' /var/log/linmon/events.json | \
  jq 'select(.path | test("/tmp/|/dev/shm/|/home/"))'

# List all SUID binaries created
grep '"type":"security_suid"' /var/log/linmon/events.json | \
  jq -r 'select(.suid == true) | [.timestamp, .path, .username] | @tsv' | column -t

# Both SUID and SGID set (rare, very suspicious)
grep '"type":"security_suid"' /var/log/linmon/events.json | \
  jq 'select(.suid == true and .sgid == true)'
```

### User Activity Tracking

#### User Session Timeline
```bash
# All activity for user "alice"
grep '"username":"alice"' /var/log/linmon/events.json | \
  jq -r '[.timestamp, .type, .comm, .cmdline // .filename // ""] | @tsv' | \
  column -t
```

#### Most Active Users
```bash
jq -r '.username // "unknown"' /var/log/linmon/events.json | \
  sort | uniq -c | sort -rn | head -10
```

#### Login Detection
```bash
# SSH logins (look for sshd accepting connections then spawning shell)
grep '"comm":"sshd"' /var/log/linmon/events.json | \
  grep '"type":"net_accept_tcp"'
```

### Performance & Debugging

#### Event Volume Over Time
```bash
# Events per hour
jq -r '.timestamp[:13]' /var/log/linmon/events.json | \
  sort | uniq -c | sort
```

#### Noisiest Processes
```bash
jq -r '.comm' /var/log/linmon/events.json | \
  sort | uniq -c | sort -rn | head -20
```

#### Network Bandwidth Estimation
```bash
# TCP connections per minute
grep '"type":"net_connect_tcp"' /var/log/linmon/events.json | \
  jq -r '.timestamp[:16]' | sort | uniq -c
```

## Integration with Monitoring Systems

### Elasticsearch / ELK Stack

**Filebeat configuration** (`/etc/filebeat/filebeat.yml`):
```yaml
filebeat.inputs:
- type: log
  enabled: true
  paths:
    - /var/log/linmon/events.json
  json.keys_under_root: true
  json.add_error_key: true
  fields:
    log_type: linmon

output.elasticsearch:
  hosts: ["localhost:9200"]
  index: "linmon-%{+yyyy.MM.dd}"

setup.template.name: "linmon"
setup.template.pattern: "linmon-*"
```

**Kibana queries**:
```
# Privilege escalation
type:priv_sudo

# Suspicious network activity
type:net_connect_tcp AND NOT dport:(80 OR 443 OR 22)

# Binary changes
type:process_exec AND sha256:*
```

### Grafana / Prometheus

LinMon doesn't expose metrics directly. Use a log-to-metrics exporter:

**Example with mtail** (`/etc/mtail/linmon.mtail`):
```python
counter linmon_events_total by type
counter linmon_process_execs by comm
counter linmon_network_connections by dport

/type":"([^"]+)"/ {
  linmon_events_total[$1]++
}

/type":"process_exec".*"comm":"([^"]+)"/ {
  linmon_process_execs[$1]++
}

/type":"net_connect_tcp".*"dport":(\d+)/ {
  linmon_network_connections[$1]++
}
```

**Grafana dashboard queries**:
```promql
# Events per second
rate(linmon_events_total[5m])

# Top processes by execution count
topk(10, rate(linmon_process_execs[5m]))

# Network connections by port
sum by (dport) (rate(linmon_network_connections[5m]))
```

### Splunk

**inputs.conf**:
```ini
[monitor:///var/log/linmon/events.json]
disabled = false
sourcetype = linmon:json
index = security
```

**Example queries**:
```spl
# Privilege escalation timeline
index=security sourcetype=linmon:json type=priv_sudo
| timechart count by old_username

# Suspicious network connections
index=security sourcetype=linmon:json type=net_connect_tcp
| where dport!=80 AND dport!=443 AND dport!=22
| stats count by comm daddr dport

# Binary execution frequency
index=security sourcetype=linmon:json type=process_exec
| stats count by filename sha256
| sort -count
```

## Alerting Examples

### systemd Journal Alerts

Monitor for specific patterns in real-time:

```bash
#!/bin/bash
# /usr/local/bin/linmon-alerter.sh

tail -F /var/log/linmon/events.json | while read -r line; do
    # Alert on sudo to root
    if echo "$line" | jq -e '.type == "priv_sudo" and .new_uid == 0' >/dev/null; then
        user=$(echo "$line" | jq -r .old_username)
        target=$(echo "$line" | jq -r .target)
        logger -t linmon-alert "ALERT: User $user launched $target"
    fi

    # Alert on SSH from unexpected IPs
    if echo "$line" | jq -e '.comm == "sshd" and .type == "net_accept_tcp"' >/dev/null; then
        saddr=$(echo "$line" | jq -r .saddr)
        if ! echo "$saddr" | grep -q '^192\.168\.'; then
            logger -t linmon-alert "ALERT: SSH connection from external IP: $saddr"
        fi
    fi
done
```

### Email Alerts (with mail)

```bash
#!/bin/bash
# /usr/local/bin/linmon-email-alert.sh

ALERT_EMAIL="admin@example.com"
ALERT_THRESHOLD=10  # Alert if >10 sudo in 5 minutes

while true; do
    count=$(grep '"type":"priv_sudo"' /var/log/linmon/events.json | \
            tail -n 100 | \
            jq -r '.timestamp' | \
            awk -v cutoff="$(date -d '5 minutes ago' -Iseconds)" '$1 > cutoff' | \
            wc -l)

    if [ "$count" -gt "$ALERT_THRESHOLD" ]; then
        echo "Alert: $count sudo commands in last 5 minutes" | \
            mail -s "LinMon Alert: High sudo activity" "$ALERT_EMAIL"
    fi

    sleep 60
done
```

### Slack Webhook

```bash
#!/bin/bash
# /usr/local/bin/linmon-slack.sh

SLACK_WEBHOOK="https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

send_slack() {
    local message="$1"
    curl -X POST -H 'Content-type: application/json' \
        --data "{\"text\":\"$message\"}" \
        "$SLACK_WEBHOOK"
}

tail -F /var/log/linmon/events.json | while read -r line; do
    # Alert on new binary execution
    if echo "$line" | jq -e '.type == "process_exec" and .sha256' >/dev/null; then
        filename=$(echo "$line" | jq -r .filename)
        sha256=$(echo "$line" | jq -r .sha256)
        user=$(echo "$line" | jq -r .username)

        send_slack "🔍 New binary executed: \`$filename\` by $user (SHA256: ${sha256:0:16}...)"
    fi
done
```

## Performance Monitoring

### Check LinMon Health

```bash
#!/bin/bash
# /usr/local/bin/linmon-health.sh

# Check if daemon is running
if ! systemctl is-active --quiet linmond; then
    echo "ERROR: LinMon daemon not running"
    exit 1
fi

# Check log file is being written
if [ ! -f /var/log/linmon/events.json ]; then
    echo "ERROR: Log file missing"
    exit 1
fi

# Check last event timestamp
last_event=$(tail -1 /var/log/linmon/events.json | jq -r .timestamp)
last_epoch=$(date -d "$last_event" +%s 2>/dev/null || echo 0)
now_epoch=$(date +%s)
age=$((now_epoch - last_epoch))

if [ "$age" -gt 300 ]; then
    echo "WARNING: Last event is $age seconds old"
    exit 1
fi

echo "OK: LinMon healthy, last event $age seconds ago"
exit 0
```

### Log Volume Monitoring

```bash
# Events per second (last minute)
events_per_sec=$(tail -n 1000 /var/log/linmon/events.json | \
    jq -r '.timestamp' | \
    awk -v cutoff="$(date -d '1 minute ago' -Iseconds)" '$1 > cutoff' | \
    wc -l)
echo "Events/sec: $((events_per_sec / 60))"

# Log file growth rate
current_size=$(stat -f%z /var/log/linmon/events.json)
sleep 60
new_size=$(stat -f%z /var/log/linmon/events.json)
growth=$((new_size - current_size))
echo "Log growth: $((growth / 1024)) KB/min"
```

### Kernel eBPF Stats

```bash
# Check BPF program stats (requires root)
sudo bpftool prog show | grep linmon

# Check BPF map stats
sudo bpftool map show | grep -A5 linmon
```

## Troubleshooting

### No Events Being Logged

```bash
# 1. Check daemon is running
sudo systemctl status linmond

# 2. Check for errors
sudo journalctl -u linmond -n 50 --no-pager

# 3. Test with known activity
ls /tmp
grep "$(whoami)" /var/log/linmon/events.json | tail -5

# 4. Check UID filtering
id  # Check your UID
sudo grep min_uid /etc/linmon/linmon.conf  # Should be <= your UID
```

### Too Many Events

```bash
# 1. Identify noisy processes
jq -r '.comm' /var/log/linmon/events.json | \
  sort | uniq -c | sort -rn | head -20

```

Review `ignore_processes` and `ignore_threads` using the
[configuration update procedure](INSTALL.md#1-configure-linmon).
Edit the existing setting once and validate before reloading.

### Log Rotation Issues

```bash
mode=$(sudo /usr/local/sbin/linmond --print-log-rotation -c /etc/linmon/linmon.conf)
echo "$mode"
sudo ls -la /var/log/linmon/
if [ "$mode" = external ]; then
    sudo logrotate -d /etc/logrotate.d/linmond
fi
```

In internal mode, check `log_rotate_size` and `log_rotate_count`.
A custom external rule covering the same file can cause double rotation.
In external mode, verify that the rule sends SIGHUP after rotating.

### High CPU Usage

```bash
sudo tail -n 0 -F /var/log/linmon/events.json | pv -l -i 1 > /dev/null
```

Review event volume, file monitoring and binary hashing. The ordinary event
quota is 200 events per second per UID with a burst of 50. Separate limits
apply to security events. Check the journal for telemetry loss.

### Disk Full

Inspect `sudo du -sh /var/log/linmon/`. For internal rotation adjust
`log_rotate_count` and `log_rotate_size`. For external rotation review the
`rotate` count in the logrotate rule. Both counts refer to archived files.
Review existing archives separately when reducing retention.

## Best Practices

1. **Start with minimal monitoring**, then expand:
   - Begin with `monitor_processes=true`, everything else `false`
   - Enable features incrementally based on needs

2. **Use filtering aggressively**:
   - Set `min_uid=1000` to ignore system users
   - Use `ignore_processes` for noisy applications
   - Enable `ignore_threads=true` to reduce browser/GUI noise

3. **Monitor the monitor**:
   - Set up health checks for LinMon itself
   - Alert on log file growth anomalies
   - Track events/sec metrics

4. **Secure the logs**:
   - Logs contain sensitive data (command lines, network activity)
   - Restrict access: `chmod 640 /var/log/linmon/events.json`
   - Consider encrypting archived logs

5. **Regular analysis**:
   - Review top processes weekly
   - Establish baseline for normal activity
   - Alert on deviations from baseline

6. **Integration**:
   - Send logs to SIEM (Splunk, ELK, etc.)
   - Create dashboards for visibility
   - Set up automated alerts for security events

## Example Dashboards

### Simple Bash Dashboard

```bash
#!/bin/bash
# /usr/local/bin/linmon-dashboard.sh

clear
echo "=== LinMon Dashboard ==="
echo "Time: $(date)"
echo

echo "Events (last hour):"
jq -r '.timestamp[:13]' /var/log/linmon/events.json | \
  tail -n 10000 | sort | uniq -c | tail -5

echo
echo "Top Processes:"
jq -r '.comm' /var/log/linmon/events.json | \
  tail -n 1000 | sort | uniq -c | sort -rn | head -10

echo
echo "Active Users:"
jq -r '.username // "system"' /var/log/linmon/events.json | \
  tail -n 1000 | sort | uniq -c | sort -rn | head -10

echo
echo "Recent Privilege Escalations:"
grep '"type":"priv_sudo"' /var/log/linmon/events.json | \
  tail -5 | jq -r '[.timestamp, .old_username, .target] | @tsv' | column -t
```

Run with: `watch -n 5 /usr/local/bin/linmon-dashboard.sh`
