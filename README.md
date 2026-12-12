<img width="800" alt="image" src="https://github.com/user-attachments/assets/e09e12a0-79e3-4d12-aa75-7a5eb81e195f" />

# LinMon - Linux Activity Monitor

LinMon is a system monitoring service for Linux (Ubuntu/RHEL) that logs interactive user activity, similar to Sysmon for Windows. It uses eBPF (Extended Berkeley Packet Filter) to instrument the kernel with minimal overhead.

## Features

### Core Monitoring
- **Process Monitoring**: Track execution and termination with optional best-effort command-line capture
- **Network Monitoring**: TCP connections (connect/accept), UDP traffic with IPv4/IPv6 support, and vsock (VM/container) communication
- **File Monitoring**: Track create, modify and delete attempts and descriptor write results
- **Privilege Escalation**: Detect setuid, setgid, and sudo usage

### Container Support
- **Container Detection**: Automatic detection of Docker, Podman, Kubernetes, containerd, LXC, systemd-nspawn
- **Runtime Identification**: Identifies container runtime from cgroup parsing
- **Container ID Extraction**: Full 64-char container IDs for Docker/Podman, pod UUIDs for Kubernetes
- **Namespace Tracking**: Logs PID, mount, and network namespace inodes for escape detection
- **Sparse Fields**: Zero JSON overhead for host processes, only containerized processes include metadata
- **Correlation**: Namespace inodes enable tracking processes across container boundaries

### Advanced Filtering
- **UID filtering** applies a configurable range. The production profile starts at UID 0.
- **TTY Filtering**: Optional filtering to only log interactive terminal sessions
- **Process Filtering**: Whitelist/blacklist by process name
- **Network CIDR filtering** excludes selected IPv4 TCP peers and UDP send destinations in the kernel.
- **File Path Filtering**: Ignore /tmp, /proc, /sys by prefix matching
- **Thread Filtering**: Optionally ignore threads, only log main processes
- **Rate Limiting**: Token bucket algorithm (50 burst, 200 events/sec per UID) prevents flooding

### Security & Privacy
- **Sensitive Data Redaction**: Automatically redact passwords, tokens, API keys from command lines
- **Binary Hashing**: Optional SHA256 hashing of executed binaries for integrity monitoring
- **Package Verification**: Check if binaries belong to system packages (dpkg/rpm) with persistent cache
- **Privilege Dropping**: Daemon runs as dedicated `linmon` system user after BPF load and, by default, clears all runtime capabilities
- **Symlink Attack Prevention**: All file operations use `O_NOFOLLOW` to prevent symlink attacks
- **Process Masquerading Detection**: Detects when processes impersonate other programs via prctl() comm name changes
- **Deleted Executable Detection**: Identifies fileless malware and post-exploitation cleanup patterns
- **Hardened systemd**: Full security hardening with seccomp, ProtectSystem, PrivateTmp
- **Config Validation**: Path traversal protection, permission checks, integer overflow prevention
- **Tamper Detection**: Daemon lifecycle events logged to syslog/journald with signal sender info

### Performance & Reliability
- **eBPF/CO-RE**: Compile once, run everywhere (kernel >= 5.8)
- **Low Overhead**: Efficient kernel-space filtering minimizes performance impact
- **Username Resolution**: Cached UID→username lookups (256 entry cache)
- **File Hash Caching**: Cache (10,000 entries by default) for binary hashes
- **Package Cache**: Persistent disk cache (10k entries) for package lookups
- **Log Rotation**: Built-in rotation (100MB, 10 files) or external logrotate support
- **Config Reload**: SIGHUP support for live config updates without restart

## Architecture

LinMon consists of two main components:

1. **eBPF Programs** (`bpf/`): Kernel-space programs that attach to various kernel tracepoints and kprobes to capture events
2. **Userspace Daemon** (`src/`): Service that loads eBPF programs, collects events, and writes structured logs

### Core vs Optional Features

LinMon writes JSON directly to disk. The packaged daemon uses shared
[libraries](#runtime-requirements-deployed-binary) and systemd. Log forwarding is optional.

**Optional enhancements** are available in the `extras/` directory:
- **LKRG integration** - Rootkit prevention and kernel integrity checking (requires `lkrg-dkms` package)
- **SIEM integrations** - Vector.dev, Filebeat, ClickHouse configurations for multi-host deployments
- **Remote syslog** - Tamper-resistant audit trail forwarding

See **[extras/README.md](extras/README.md)** for optional feature documentation.

## Installation

### Prerequisites

- Linux kernel >= 5.8 with BTF support
- Root access (for installation and BPF loading)

**Note**: The installation creates a dedicated `linmon` system user for privilege isolation. This user is automatically created by `install.sh` or `make install`. Existing installations will be automatically migrated from the previous `nobody` user.

### Pre-built Binaries (Recommended)

Choose one x86-64 asset from the [latest release](https://github.com/espegro/linmon/releases/latest).

| Host | Archive |
|---|---|
| Ubuntu 24.04 | `linmond-ubuntu-24.04-amd64.tar.gz` |
| Ubuntu 26.04 | `linmond-ubuntu-26.04-amd64.tar.gz` |
| RHEL / Rocky Linux 9 | `linmond-rhel9-x86_64.tar.gz` |
| RHEL / Rocky Linux 10 | `linmond-rhel10-x86_64.tar.gz` |

Install the [runtime dependencies](#runtime-requirements-deployed-binary) first.
Run these commands as a regular user, substituting the archive for your host.
Each archive contains files at the top level, so extract into an empty directory.

```bash
archive=linmond-ubuntu-24.04-amd64.tar.gz
mkdir linmon-release && cd linmon-release &&
  curl -fLO "https://github.com/espegro/linmon/releases/latest/download/$archive" &&
  tar -xzf "$archive" &&
  ./linmond --version
```

**For v1.11.1**, follow the [manual installation steps](https://github.com/espegro/linmon/blob/main/INSTALL.md#method-3-manual-installation)
from the extracted directory. That release ships only the example configuration
and lacks the installer. For an upgrade from an existing source installation,
use the source installer to preserve the active configuration.

**For archives containing `install.sh`**, run the installer from the extracted
directory and accept the prompt to start the service on a new host.

```bash
sudo ./install.sh
sudo systemctl status linmond --no-pager
```

### Build from Source

**Quick Start**:
```bash
# Install dependencies (Ubuntu)
sudo apt-get install -y build-essential clang llvm libbpf-dev libelf-dev \
    zlib1g-dev libssl-dev libcap-dev linux-tools-generic

# Build and install
make
sudo ./install.sh
```

For detailed installation instructions including RHEL/Rocky setup, manual installation, and troubleshooting, see **[INSTALL.md](INSTALL.md)**.

## Requirements

### Runtime Requirements (Deployed Binary)
Use Linux 5.8 or newer with BTF and systemd. The x86-64 binaries link to
glibc, libbpf.so.1, libcrypto.so.3 and libcap.so.2. The RHEL builds also
link directly to libelf.so.1 and libz.so.1.

```bash
# Ubuntu 24.04 or 26.04
sudo apt-get install libbpf1 libssl3t64 libcap2 libcap2-bin e2fsprogs curl

# RHEL / Rocky Linux 9 or 10
sudo dnf install libbpf openssl-libs libcap elfutils-libelf zlib e2fsprogs curl
```

### Build Dependencies (Compile from Source)

Compiling the eBPF program and daemon also requires a compiler, bpftool and development headers.

See **[INSTALL.md](INSTALL.md)** for complete dependency lists for Ubuntu and RHEL.

## Configuration

Validate configuration without loading any eBPF programs:

```bash
sudo /usr/local/sbin/linmond --check-config -c /etc/linmon/linmon.conf
```

Parsing is fail-closed: malformed lines, unknown keys, and invalid values
reject the configuration. The supplied production configuration also sets
`allow_degraded_monitoring = false`, so requested monitoring cannot silently
start with missing BPF attachments.

The supplied configuration also sets `retain_sys_ptrace = false`. Process
names are cached from exec events; the legacy capability can be enabled for
best-effort enrichment of processes that predate daemon startup.

### Quick Start with Example Configurations

The installer uses `linmon.conf` on a new host and preserves an existing
configuration. The reference `linmon.conf.example` enables process exit events,
leaves the IPv4 exclusion list empty and disables several optional security
monitors that the production profile enables. Review the differences before
switching profiles.

| Configuration | Intended use |
|---|---|
| `desktop.conf` | Workstation, UID threshold 1000 |
| `bastion.conf` | SSH jump server, internal TCP visibility |
| `server.conf` | Application host, reduced file noise |
| `container-host.conf` | Container host, namespace and vsock monitoring |
| `paranoid.conf` | Short-term investigation, high event volume |

See the [profile guide](examples/configs/README.md) and the
[configuration update procedure](INSTALL.md#1-configure-linmon) for validating
a profile and safely replacing an immutable configuration.

### Manual Configuration

Key configuration options:
- `min_uid=1000` - Only log users with UID >= 1000 (ignore system users)
- `max_uid=0` - Maximum UID to log (0 = no limit)
- `monitor_process_exit=true` - With process monitoring enabled, normal exits report `exit_code` and signal deaths report `signal`.
- `ignore_networks=` - Up to 16 comma-separated IPv4 CIDRs. Spaces around commas are optional.
- `monitor_vsock=false` - Monitor vsock (VM/container communication) - disabled by default
- `capture_cmdline=true` - Capture full command-line arguments
- `redact_sensitive=true` - Redact passwords/tokens from command lines
- `hash_binaries=true` - Add SHA256 hash of executed binaries
- `verify_packages=false` - Check if binaries belong to system packages (dpkg/rpm)
- `ignore_processes=` - Comma-separated blacklist (e.g., `systemd,cron`)
- `only_processes=` - Comma-separated whitelist (empty = log all)
- `log_rotate=true` - Built-in log rotation (disable for external logrotate)
- `log_rotate_size=100M` - Max file size before rotation (K/M/G suffixes)
- `log_rotate_count=10` - Number of rotated files to keep
- `log_to_syslog=false` - Also log all events to syslog/journald (for SIEM integration)
- `allow_degraded_monitoring=false` - Abort if a required BPF monitor cannot attach
- `retain_sys_ptrace=false` - Clear all capabilities after startup (recommended)

## Logs

Events are logged to `/var/log/linmon/events.json` in JSON Lines format (one JSON object per line).

### Example Log Output

Examples show selected fields. A `priv_sudo` record identifies the launcher.
Use related `process_exec` events to investigate which command ran.

#### Process Execution (Interactive Shell)
```json
{
  "timestamp": "2024-12-22T14:30:15.123Z",
  "hostname": "webserver01",
  "type": "process_exec",
  "pid": 12345,
  "ppid": 1000,
  "sid": 1000,
  "pgid": 12345,
  "uid": 1000,
  "username": "alice",
  "tty": "pts/0",
  "comm": "git",
  "filename": "/usr/bin/git",
  "process_name": "git",
  "sha256": "abc123...",
  "package": "git",
  "cmdline": "git status"
}
```

#### Process Execution via sudo (with session tracking)
```json
{
  "timestamp": "2024-12-22T14:30:16.456Z",
  "hostname": "webserver01",
  "type": "process_exec",
  "pid": 5678,
  "ppid": 1234,
  "sid": 5678,
  "pgid": 5678,
  "uid": 0,
  "username": "root",
  "sudo_uid": 1000,
  "sudo_user": "alice",
  "tty": "",
  "comm": "systemctl",
  "filename": "/usr/bin/systemctl",
  "process_name": "systemctl",
  "sha256": "def456...",
  "cmdline": "systemctl restart nginx"
}
```

> **Note**: `sudo_uid` and `sudo_user` fields are automatically added when a process is running via sudo, enabling you to track user activity across privilege escalation.

#### Network Connection (TCP)
```json
{
  "timestamp": "2024-12-22T14:30:17.789Z",
  "hostname": "webserver01",
  "type": "net_connect_tcp",
  "pid": 12346,
  "uid": 1000,
  "username": "alice",
  "comm": "curl",
  "saddr": "192.168.1.100",
  "daddr": "142.250.74.110",
  "sport": 54321,
  "dport": 443
}
```

#### vsock Connection (VM/Container Communication)
```json
{
  "timestamp": "2024-12-28T19:15:42.123Z",
  "hostname": "vmhost01",
  "type": "net_vsock_connect",
  "pid": 5432,
  "ppid": 1234,
  "sid": 5432,
  "pgid": 5432,
  "uid": 1000,
  "username": "alice",
  "tty": "",
  "comm": "vm_app",
  "process_name": "vm_application",
  "saddr": "3",
  "daddr": "2",
  "sport": 12345,
  "dport": 2049
}
```

> **Note**: vsock (Virtual Socket) events use CIDs (Context IDs) instead of IP addresses. CID 2 is typically the host, CID 3+ are VMs/containers. This example shows a VM (CID 3) connecting to the host (CID 2) on port 2049. Enable with `monitor_vsock=true` in config.

#### Privilege Escalation (sudo)
```json
{
  "timestamp": "2024-12-22T14:30:18.012Z",
  "hostname": "webserver01",
  "type": "priv_sudo",
  "pid": 12347,
  "old_uid": 1000,
  "new_uid": 0,
  "comm": "sudo",
  "target": "/usr/bin/sudo"
}
```

#### Security Event - Bind Shell Detection (T1571)
```json
{
  "timestamp": "2024-12-22T14:30:19.345Z",
  "hostname": "webserver01",
  "type": "security_bind",
  "pid": 9999,
  "uid": 1000,
  "username": "attacker",
  "comm": "nc",
  "port": 4444,
  "family": 2,
  "fd": 3
}
```

#### Security Event - Container Escape (T1611)
```json
{
  "timestamp": "2024-12-22T14:30:20.678Z",
  "hostname": "webserver01",
  "type": "security_unshare",
  "pid": 8888,
  "uid": 1000,
  "username": "user",
  "comm": "unshare",
  "unshare_flags": 268435456
}
```

#### Security Event - Fileless Malware (T1620)
```json
{
  "timestamp": "2024-12-22T14:30:21.901Z",
  "hostname": "webserver01",
  "type": "security_memfd_create",
  "pid": 7777,
  "uid": 1000,
  "username": "user",
  "comm": "python3",
  "memfd_name": "jit-code",
  "memfd_flags": 1
}
```

#### Daemon Shutdown (Tamper Detection)
```json
{
  "timestamp": "2024-12-22T14:30:22.123Z",
  "type": "daemon_shutdown",
  "signal": "SIGTERM",
  "signal_num": 15,
  "sender_pid": 1234,
  "sender_uid": 0,
  "message": "LinMon terminated by signal"
}
```

### Key Fields

| Field | Description |
|-------|-------------|
| `timestamp` | ISO 8601 timestamp with millisecond precision (UTC) |
| `hostname` | Hostname of the system that generated the event (for multi-host SIEM) |
| `type` | Event type (e.g., `process_exec`, `net_connect_tcp`, `security_ptrace`) |
| `sid` | Session ID - groups all processes from same login session |
| `pgid` | Process Group ID - for job control (pipes, etc.) |
| `tty` | Terminal name (e.g., "pts/0") - empty for background processes |
| `username` | Resolved username (requires `resolve_usernames = true`) |
| `comm` | Process name from kernel (max 16 chars, can be modified by process) |
| `filename` | Full path to executable (e.g., `/usr/bin/google-chrome-stable`) - only in process_exec events |
| `process_name` | Basename of executable (e.g., `google-chrome-stable`) - always present in process_exec, best-effort in other events* |

\* **Note on `process_name` availability**: This field is always present in `process_exec` events (from eBPF). For network, privilege, and security events, LinMon uses `readlink()` on `/proc/<pid>/exe` symlink to get the actual executable path. This may fail if:
- `/proc` is mounted with `hidepid` option (restricts visibility of other users' processes)
- The process has already terminated when the event is logged
- SELinux/AppArmor policies block `/proc` access

In these cases, the `process_name` field will be omitted from the JSON event (the event is still logged with `comm` field).

### Filtering Interactive vs Background

```bash
# Only interactive commands (with TTY)
jq 'select(.tty != "")' /var/log/linmon/events.json

# Only background processes (no TTY)
jq 'select(.tty == "")' /var/log/linmon/events.json

# All activity from one SSH session
jq 'select(.sid == 1000)' /var/log/linmon/events.json
```

### Event Types

**Core Monitoring:**
- `process_exec`, `process_exit` - Process execution and termination
- `net_connect_tcp`, `net_accept_tcp` - TCP connections
- `net_send_udp` - UDP traffic
- `net_recv_udp` - Incoming UDP metadata and received byte count (no payload)
- `net_vsock_connect` - vsock (VM/container) communication
- `file_create`, `file_delete`, `file_modify` - File operation attempts (syscall entry)
- `fd_write` - `write()`/`pwrite64()` result and byte count (descriptor may be file, pipe, or socket)
- `priv_setuid`, `priv_setgid`, `priv_sudo` - Privilege escalation

**Security Monitoring (MITRE ATT&CK):**
- `security_cred_read` - T1003.008, T1552.004 Credential File Access (shadow, sudoers, ssh keys, pam)
- `security_cred_write` - T1098.001, T1098.004 Account Manipulation (shadow, sudoers, ssh backdoors)
- `security_log_tamper` - T1070.001 Log Clearing / Anti-Forensics (truncate, delete, or rename `/var/log/*`)
- `security_persistence` - T1053, T1547 Persistence (cron, systemd, shell profiles, init scripts)
- `security_suid` - T1548.001 SUID/SGID Manipulation (chmod +s)
- `security_ldpreload` - T1574.006 LD_PRELOAD Hijacking
- `security_ptrace` - T1055 Process Injection
- `security_module_load` - T1547.006 Kernel Module Loading
- `security_memfd_create` - T1620 Fileless Malware
- `security_bind` - T1571 Bind Shell / C2 Server
- `security_unshare` - T1611 Container Escape
- `security_execveat` - T1620 Fileless Execution
- `security_bpf` - T1014 eBPF Rootkit
- `raw_disk_access` - T1561.001/002 Disk Wipe (raw block device write access)

**Daemon Lifecycle (Tamper Detection):**
- `daemon_start` - LinMon monitoring started
- `daemon_reload` - Configuration reload (SIGHUP) with sender PID/UID
- `daemon_shutdown` - Daemon terminated with signal and sender PID/UID

**Log Rotation**: LinMon includes built-in log rotation that is **on by default**:
- Rotates when file reaches 100MB (configurable via `log_rotate_size`)
- Keeps 10 rotated files (configurable via `log_rotate_count`)
- Pattern: `events.json` → `events.json.1` → `events.json.2` → ...
- For external rotation, set `log_rotate = false` and install `linmond.logrotate` in `/etc/logrotate.d/linmond`. The source installer selects the configured mode at installation time.
- When disabled, LinMon still handles SIGHUP for log file reopening

## Monitoring & Analysis

### Quick Start Queries

```bash
# View last 10 events
tail -10 /var/log/linmon/events.json | jq

# Follow events in real-time
tail -f /var/log/linmon/events.json | jq

# Find all sudo usage
grep '"type":"priv_sudo"' /var/log/linmon/events.json | jq

# Show process executions by user
grep '"type":"process_exec"' /var/log/linmon/events.json | \
  jq -r '[.timestamp, .username, .cmdline] | @tsv' | column -t

# Detect suspicious network connections
grep '"type":"net_connect_tcp"' /var/log/linmon/events.json | \
  jq 'select(.dport != 80 and .dport != 443 and .dport != 22)'
```

### Integration with Monitoring Systems

LinMon integrates with SIEM and log aggregation platforms for multi-host deployments. The Vector example adds a hostname to records that lack one, including daemon lifecycle events.

**Ready-to-use integrations** (see `extras/` directory):
- **Vector.dev + ClickHouse** (recommended): High-performance data pipeline with columnar OLAP storage
- **Filebeat + Elasticsearch**: ELK stack integration with full **ECS (Elastic Common Schema)** support
- **Vector.dev + Elasticsearch**: High-performance alternative to Filebeat
- **Splunk HEC**: Commercial SIEM integration (coming soon)

**Vector and ClickHouse for a new database**

For an existing table, [apply the migration](extras/README.md#option-1-vectordev--clickhouse-recommended)
before switching Vector configurations.
```bash
# Install Vector and ClickHouse
curl -sSfL https://sh.vector.dev | bash -s -- -y
sudo apt-get install clickhouse-server clickhouse-client

# Create database schema
clickhouse-client --multiquery < extras/clickhouse/schema.sql

# Start Vector pipeline
vector --config extras/vector/vector.toml
```

See **[extras/README.md](extras/README.md)** for:
- Complete integration setup guides
- ClickHouse schema and example queries
- Vector.dev and Filebeat configurations
- Performance comparison of different stacks

See **[MONITORING.md](MONITORING.md)** for:
- Complete query examples
- Security detection patterns
- Alerting examples (email, Slack, systemd)
- Performance monitoring
- Troubleshooting guide

## Operational Tasks

### Health Check
```bash
# Check daemon status
sudo systemctl status linmond

# View recent logs
sudo journalctl -u linmond -n 50

# Verify events are being logged
tail -5 /var/log/linmon/events.json
```

### Tamper Detection (Syslog/Journal)

LinMon logs daemon lifecycle events to both JSON log and syslog/journald. This provides tamper detection - even if an attacker deletes the JSON log, the journal entries remain.

```bash
# View daemon lifecycle events
sudo journalctl -t linmond --since "1 hour ago"

# Example output:
# linmond[1234]: daemon_start: version=1.10.0 daemon_sha256=abc123... config_sha256=def456... - LinMon monitoring started
# linmond[1234]: checkpoint: version=1.10.0 seq=12345 events=12345 uptime=1800 daemon_sha256=abc123... config_sha256=def456...
# linmond[1234]: daemon_reload: signal=1 sender_pid=5678 sender_uid=0 version=1.10.0 daemon_sha256=abc123... config_sha256=789abc... - Configuration reload requested
# linmond[1234]: daemon_shutdown: signal=15 sender_pid=9012 sender_uid=0 version=1.10.0 daemon_sha256=abc123... config_sha256=def456... - LinMon terminated by signal

# Check who stopped LinMon (signal sender info)
sudo journalctl -t linmond | grep daemon_shutdown
```

Daemon events include:
- **Signal number**: SIGTERM (15), SIGINT (2), SIGHUP (1)
- **Sender PID**: Which process sent the signal
- **Sender UID**: Which user sent the signal (0 = root)
- **Version**: LinMon daemon version
- **daemon_sha256**: SHA256 hash of linmond binary (detects binary replacement)
- **config_sha256**: SHA256 hash of config file (detects unauthorized config changes)

Periodic checkpoints (default: every 30 minutes) include:
- **seq**: Current sequence number (gaps indicate deleted events)
- **events**: Total event count (mismatch with JSON log = deleted events)
- **uptime**: Daemon uptime in seconds (gaps in checkpoints = daemon interruptions)

#### Remote Syslog Forwarding

For enhanced security, configure remote syslog forwarding so journal entries are stored off-host:

```bash
# Copy the example configuration
sudo cp extras/rsyslog-remote.conf /etc/rsyslog.d/10-linmon-remote.conf

# Edit to set your remote syslog server
sudo vi /etc/rsyslog.d/10-linmon-remote.conf
# Replace: @@remote-syslog-server.example.com:514
# With your actual server and port

# Restart rsyslog
sudo systemctl restart rsyslog
```

See **[extras/rsyslog-remote.conf](extras/rsyslog-remote.conf)** for:
- Complete configuration examples (TCP, UDP, TLS)
- Tamper detection strategies
- Example queries for integrity verification
- Security hardening recommendations

### Full Syslog Integration

To log **all** events to syslog (in addition to the JSON file), enable `log_to_syslog` using the [configuration update procedure](INSTALL.md#1-configure-linmon).

```bash
# View all events in journald
sudo journalctl -t linmond -f
```

When enabled, all events (process, network, file, privilege, security) are logged to syslog with priority INFO or WARNING. This is useful for:
- **Central log management**: Forward to remote syslog server
- **SIEM integration**: Ingest events into Splunk, Elasticsearch, etc.
- **Audit compliance**: Meet regulatory requirements for log retention

**Note**: This can generate significant syslog volume on busy systems.

### Reload Configuration

[Validate the candidate and check the immutable flag](INSTALL.md#1-configure-linmon) before replacing the active file.

```bash
# After editing /etc/linmon/linmon.conf
sudo systemctl reload linmond

# Or send SIGHUP directly
sudo pkill -HUP linmond
```

### Troubleshooting

**No events logged**:
```bash
# Check UID filtering
id  # Your UID should be >= min_uid in config
sudo grep min_uid /etc/linmon/linmon.conf

# Test with known activity
ls /tmp
sudo grep "$(whoami)" /var/log/linmon/events.json | tail -5
```

**Too many events**:
```bash
# Find noisy processes
sudo jq -r '.comm' /var/log/linmon/events.json | sort | uniq -c | sort -rn | head -20

# Add to ignore_processes in config
# Use the configuration update procedure above to set ignore_processes = chrome,firefox
```

See **[MONITORING.md](MONITORING.md)** for complete troubleshooting guide.

## Documentation

### Core Documentation
- **[README.md](README.md)** - This file: overview, quick start, configuration
- **[INSTALL.md](INSTALL.md)** - Installation guide: dependencies, build, troubleshooting
- **[MONITORING.md](MONITORING.md)** - Monitoring guide: queries, alerts, integrations
- **[SECURITY.md](SECURITY.md)** - Security features and hardening details
- **[CLAUDE.md](CLAUDE.md)** - Development guide: architecture, building, contributing

### Optional Features
- **[extras/README.md](extras/README.md)** - Optional integrations: LKRG, SIEM, remote syslog
- **[extras/lkrg/README.md](extras/lkrg/README.md)** - Rootkit prevention with LKRG (optional)

## Development

See **[CLAUDE.md](CLAUDE.md)** for:
- Detailed architecture documentation
- Build system internals
- Adding new event types
- eBPF development guidelines
- Code style and security considerations
