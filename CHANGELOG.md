# Changelog

All notable changes to LinMon are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Include the installer, rotation helper, production defaults and profile
  examples in binary releases. Preserve the top-level `linmond` path.
- Document the manual v1.11.1 installation and validated config replacement.
- Align log examples and the Vector/ClickHouse pipeline with process signals,
  descriptor write results and UDP receives. Apply
  `extras/clickhouse/upgrade-1.11.sql` to existing tables before updating Vector.
- Check shipped profiles, example records and binary archive contents in CI.

## [1.11.1] - 2026-12-12

### Fixed

- Match IPv4 CIDRs in network byte order. A filter for `10.0.0.0/8` now
  matches `10.1.2.3` and leaves `192.0.2.10` visible.
- Check enabled process, file and network monitors before charging the shared
  per-user event quota. Read-only opens no longer consume that quota. Log
  deletion alerts remain independent of regular file monitoring.
- Parse complete comma-separated lists, including spaces after commas.
  Reject malformed IPv4 CIDRs, lists over 16 networks, overlong values,
  and invalid or overflowing rotation sizes during configuration validation.
- Preserve valid UTF-8 in JSON, replace invalid bytes with U+FFFD and avoid
  splitting escape sequences or multibyte characters when buffers fill.
- Respect `log_rotate` during installation. With built-in rotation enabled,
  remove only matching installer-managed logrotate rules. Preserve local edits.
- Allow `make test` and `make clean` to run without bpftool.

### Upgrade notes

- Process exit records now report the decoded `exit_code` for normal exits
  or the terminating `signal` for signal deaths in both JSON and syslog.
  Update consumers that previously decoded the raw wait status.
- Run `linmond --check-config -c /etc/linmon/linmon.conf` with the new binary
  before a manual upgrade. Review any custom logrotate rule if built-in
  rotation is enabled.

## [1.11.0] - 2026-12-04

### Added

- Log optional UDP receive metadata, peer information when available, and the
  number of bytes returned by receive calls. Packet payloads are not logged.
- Mark syscall-entry file and security events as attempts; report syscall return
  values for ptrace, module loading, BPF operations, write, and pwrite64.
- Monitor direct `open()` and `creat()` calls and log descriptor write byte counts.

## [1.10.1] - 2026-09-06

### Fixed

- Redact complete credential arguments before flattening command lines, including
  passwords containing spaces and values beginning with a dash.
- Validate cached hashes using nanosecond mtime and ctime; always recompute
  daemon and configuration integrity hashes from file contents.
- Preserve logging when rotation fails and retry on subsequent events. Rotate
  only between complete JSON records.
- Track header dependencies when building the daemon and tests.
- Add regression coverage for credential redaction, persistent hash validation,
  production log rotation failures, and write-error recovery.

## [1.10.0] - 2026-08-21

### Security

- Made configuration parsing fail closed for malformed lines, unknown keys,
  invalid booleans, and missing configuration files.
- Added strict BPF attachment mode, event-loss telemetry, and broader syscall
  coverage for `openat2`, unlink, chmod, truncate, and rename variants.
- Disabled runtime `CAP_SYS_PTRACE` in supplied configurations, added an
  exec-event process-name cache, and tightened the systemd syscall policy.
- Added `--check-config` and pre-deployment validation to the installer.

## [1.9.2] - 2026-08-12

### Fixed

- Pre-opened critical authentication files before privilege dropping so periodic
  integrity checks can hash execute-only and root-readable files without adding
  broad runtime filesystem capabilities or changing file permissions.
- Detected deletion and atomic replacement of pre-opened authentication files by
  comparing pathname and descriptor device/inode identity.
- Forced content hashing for every authentication check, preventing metadata-
  preserving changes from being hidden by the ordinary hash cache.
- Performed the initial authentication and package verification pass before
  privilege dropping while restricting package-manager helpers to only the DAC
  override capability needed for protected files.

## [1.9.1] - 2026-08-12

### Fixed

- Verified package-owned authentication files against installed `dpkg`/`rpm`
  checksums instead of treating package ownership as proof of integrity.
- Added persistent first-seen baselines for authentication configuration and
  manually installed binaries, preventing false critical alerts for legitimate
  local configuration while still reporting subsequent changes. Package-owned
  authentication binaries remain checksum-verified on first inspection.
- Made configuration reload transactional for eBPF settings and CIDR filters,
  removed stale CIDR map entries, and reconfigured enrichment caches and auth checks.
- Emitted timestamps marked with `Z` in UTC rather than local time.
- Isolated security detections from ordinary telemetry rate limiting.
- Rebuilt daemon objects when `VERSION` changes and tested JSON escaping against
  its production implementation.

## [1.9.0] - 2026-08-12

### Fixed

- Made signal handling async-signal-safe by deferring logging to the main loop.
- Applied updated log rotation settings during configuration reload.
- Rejected symlinked and non-regular hash/package cache files when loading.
- Escaped authentication-integrity fields before writing JSON logs.
- Updated installation and security documentation for the dedicated `linmon` account.

## [1.8.8] - 2026-05-14

### Fixed

- Fixed logger initialization under systemd hardening when the log file is owned by `linmon`.
- Ensured installation creates `/var/log/linmon/events.json` with `linmon:linmon` ownership and `0640` permissions before daemon restart.

## [1.8.7] - 2026-05-14

### Fixed

- Fixed RHEL 9 systemd startup after ownership migration by allowing root to open linmon-owned log/cache paths before privilege dropping.
- Restricted the post-drop runtime capability set to only `CAP_SYS_PTRACE`, preventing startup-only capabilities from remaining after switching to the `linmon` user.

## [1.8.6] - 2026-05-14

### Fixed

- Fixed RHEL 9 syscall tracepoint fallback handling so kprobe fallbacks read syscall arguments correctly on syscall-wrapper kernels.
- Reduced noisy expected libbpf tracepoint permission messages and added explicit fallback attach logging.
- Added missing raw disk access monitor attachment.
- Updated systemd capability bounding set documentation and service unit for the daemon's BPF load and privilege-drop flow.
- Fixed unit-test regressions around `UID_NO_LIMIT` and `/proc/<pid>/cmdline` buffer termination.

## [1.8.5] - 2026-05-03

### Fixed

- **CRITICAL**: Fixed UID filtering bug where `max_uid=0` filtered out all non-root users
  - **Root cause**: Incomplete refactoring in v1.8.2 security audit commit
  - Config parsing was updated to use `UID_NO_LIMIT` sentinel, but BPF map update was not
  - `update_bpf_config()` sent raw `max_uid=0` to eBPF instead of `0xFFFFFFFF`
  - eBPF check `if (max_uid < 0xFFFFFFFF && uid > max_uid)` filtered all UIDs > 0
  - **Impact**: Users with default config (`max_uid=0`) saw NO events from non-root users
  - **Fix**: Convert `max_uid=0` to `UID_NO_LIMIT` (0xFFFFFFFF) in `update_bpf_config()`
  - **File**: `src/main.c:515`

- Fixed missing `uid` field in privilege events (priv_setuid, priv_setgid, priv_sudo)
  - Events only had `old_uid`/`new_uid`, breaking consistency with other event types
  - Added `uid` and `username` fields (using `old_uid` as canonical user)
  - Improves SIEM parsing and jq queries (`select(.uid == 1000)` now works for all events)
  - **File**: `src/logger.c:1245-1260`

### Added

- Integration test `tests/test_uid_filtering.sh` to prevent UID filtering regressions
  - Verifies `max_uid=0` does not filter non-root users
  - Verifies privilege events have `uid` field
  - Verifies root events are captured
  - Added to test suite in `tests/run_all_tests.sh`

### Technical Details

**Why this wasn't caught earlier:**
- Unit tests only verify config **parsing**, not BPF map communication
- No integration tests verified actual eBPF filtering behavior
- Bug introduced by incomplete refactoring across 3 files in one commit

**Affected versions:**
- v1.8.2 through v1.8.4 (3 weeks, 2026-04-23 to 2026-05-03)
- v1.8.0 and v1.8.1 NOT affected (used old `max_uid > 0` logic)
- All versions before v1.8.0 NOT affected

**Upgrade notes:**
- Existing installations with `max_uid=0` will immediately start logging non-root events after upgrade
- This is expected behavior - no config changes needed
- If you were working around the bug by setting `max_uid=4294967295`, you can now use `max_uid=0`

## [1.8.4] - 2026-04-25

### Added

- Added Ubuntu 26.04 LTS release build in GitHub Actions
  - Release workflow now builds and publishes `linmond-ubuntu-26.04-amd64.tar.gz`
  - Provides native binary for Ubuntu 26.04 (Resolute) with kernel 7.0.0+
  - All four release targets now available: Ubuntu 24.04, Ubuntu 26.04, RHEL 9, RHEL 10

## [1.8.3] - 2026-04-25

### Changed

- Verified compatibility with Ubuntu 26.04 LTS (Resolute) with Linux kernel 7.0.0
  - All eBPF programs load successfully (23/24 - vsock requires module load)
  - Full tracepoint support with modern eBPF verifier
  - Confirmed process execution, network, privilege, and security event monitoring
  - Production-ready on Ubuntu 26.04 with kernel 7.0.0-14-generic

## [1.8.2] - 2026-04-23

### Security

- Fixed CIDR parsing undefined behavior for `/32` prefix edge case
  - Added explicit handling to prevent undefined bit shift behavior
  - Ensures stable network filtering for single-host CIDR blocks

- Replaced magic value `0` with explicit `UID_NO_LIMIT` sentinel for UID ranges
  - `max_uid` now uses `UINT_MAX` instead of `0` for "no limit" semantics
  - Eliminates ambiguity between `min_uid=0` (monitor root) and `max_uid=0` (unlimited)
  - Improves configuration clarity and prevents misinterpretation

- Added truncation tracking to syslog event formatting
  - Appends `[TRUNCATED]` marker when syslog buffer overflows
  - Ensures operators can detect incomplete security event logs
  - Previously silent truncation now explicitly flagged

- Fixed off-by-one error in eBPF persistence type validation
  - Correctly validates full range `[0-5]` instead of `[1-5]`
  - Prevents rejection of valid `persistence_type=0` events

## [1.8.1] - 2026-04-17

### Added

- Added official RHEL 10 / Rocky Linux 10 release builds in GitHub Actions
  - Release workflow now builds and publishes `linmond-rhel10-x86_64.tar.gz`
  - README and installation guidance updated to include the new download target

### Fixed

- Fixed the Rocky Linux 10 workflow container image
  - Switched from the non-existent `rockylinux:10` image to `rockylinux/rockylinux:10-ubi`
  - Validated that the RHEL 10 build job completes successfully in GitHub Actions

## [1.8.0] - 2026-04-17

### Security

- Fixed config loading to open and validate the same file descriptor with `O_NOFOLLOW`
  - Removes the check-then-open race window for privileged config reads
  - Rejects symlinked and non-regular config paths explicitly
  - Added regression coverage for symlink rejection in unit tests

- Fixed retained `CAP_SYS_PTRACE` leaking into package-manager helper processes
  - `dpkg`/`rpm` child processes now clear ambient and active capabilities before `execve()`
  - Child helpers also set `PR_SET_NO_NEW_PRIVS` before execution

- Hardened log file reopening and creation
  - Log targets are now verified as regular files after opening
  - Existing log files are forced to mode `0640` with `fchmod()`

### Changed

- Updated runtime config permission model to `root:linmon 0640`
  - Keeps config root-owned and not group-writable
  - Allows the daemon to reload config safely after dropping privileges
  - Installation and security documentation updated to match runtime behavior

- Updated unit test build rules for the new secure file-opening helper dependency

## [1.7.7] - 2026-03-12

### Security

**CRITICAL FIXES**:

- **Symlink Attack Prevention**: Fixed TOCTOU vulnerability in file creation
  - **CVE Impact**: Attacker could truncate arbitrary files (e.g., /etc/passwd)
  - **Fix**: Replaced direct fopen() with safe_fopen() (O_NOFOLLOW) in 3 locations
  - **Detection**: Symlink attempts now logged to syslog with SECURITY prefix
  - **Files**: main.c:1102 (alert file), logger.c:268 (rotation), logger.c:1790 (recovery)
  - **Credit**: Security code audit finding

**MEDIUM SEVERITY**:

- **Race Condition in Sequence Numbers**: Fixed non-atomic increment in authcheck
  - **Impact**: Auth integrity violations could have duplicate sequence numbers
  - **Fix**: New logger_get_next_sequence() API with mutex protection
  - **Files**: authcheck.c:447, logger.c (new API), logger.h (declaration)

- **Uninitialized Memory in Syslog**: Fixed potential stack memory leak
  - **Impact**: Syslog could contain garbage data or leak sensitive stack contents
  - **Fix**: Initialize all char arrays with = {0} (defensive programming)
  - **Files**: logger.c (all event logging functions)
  - **Detection**: Valgrind memcheck verified

### Changed

- **Logger API Enhancement**: Added logger_get_next_sequence() for thread-safe sequence increment
  - Public API for subsystems needing atomic sequence numbers
  - Deprecation note: logger_get_sequence() should not be used for write operations

### Known Limitations

- **Package Integrity Verification**: The pkg_info.modified field currently only detects
  package ownership changes, NOT file content modification. Real cryptographic verification
  against package database (dpkg --verify / rpm -V) is planned for v1.8.0.

  Current behavior:
  - modified=true: Package name changed OR file lost package ownership
  - modified=false: Package ownership unchanged (even if content trojaned)

  Mitigation: authcheck still detects files not from packages (from_package=false)

## [1.7.6] - 2026-02-20

### Security

**CRITICAL FIXES**:

- **Symlink Attack Prevention**: Replaced `fopen()` with `safe_fopen()` wrapper using `O_NOFOLLOW`
  - Prevents attackers from using symlinks to manipulate arbitrary files
  - Affects: logger.c, filehash.c, pkgcache.c
  - Detection: Symlink attempts logged to syslog with `SECURITY:` prefix
  - Impact: Daemon refuses to start if symlink detected in /var/log/linmon or /var/cache/linmon

- **Dedicated System User**: Replaced shared `nobody` (UID 65534) with dedicated `linmon` user
  - Provides isolation from other system services
  - Prevents DoS attacks from compromised containers/services
  - Migration: install.sh automatically creates user and migrates file ownership
  - Impact: Existing installations upgraded seamlessly on `sudo make install`

- **Signal Sender Validation**: Only root may send SIGHUP/SIGTERM to daemon
  - Prevents unauthorized config reloads and service stops
  - Unauthorized attempts logged with sender UID/PID for forensics
  - Impact: Compromised services can no longer tamper with monitoring

**LOW SEVERITY**:

- **Grep Injection Fix**: Added `--` separator to `linmon-query.sh` search function
  - Prevents option injection attacks (e.g., `-f /etc/shadow`)
  - Impact: Query script (local admin tool only)

### Changed

- **install.sh**: Now creates `linmon` system user and performs automatic migration
  - Stops daemon → creates user → migrates ownership → restarts
  - Idempotent: safe to run multiple times
  - SELinux: Restores file contexts after ownership change (RHEL/Rocky)

- **Privilege Drop**: Changed from `setuid(65534)` to `getpwnam("linmon")`
  - Requires `sudo make install` to create user before daemon runs
  - Helpful error if linmon user missing

### Added

- **src/utils.c**: New `safe_fopen()` utility with O_NOFOLLOW protection
  - Unit tests: 4 tests covering regular files, append, symlinks, invalid modes
  - Documentation: Attack scenarios and mitigation strategy in SECURITY.md

## [1.7.5] - 2026-02-08

### Fixed
- **MEDIUM: Insecure log file permissions on SIGHUP reload**
  - Log files created during config reload lacked proper permission settings
  - Vulnerability: New files could be created with process umask (potentially world-readable)
  - Impact: Sensitive security event data could be exposed to unprivileged users
  - Fix: Created `logger_open_file_secure()` helper that sets umask(0077) and chmod(0640)
  - Applied to both `logger_init()` and SIGHUP reload path for consistent security

- **MEDIUM: Weak config file ownership validation (privilege escalation vector)**
  - Non-root owned config files only generated warnings, did not abort
  - Vulnerability: Config is read as root and controls log file path (opened/chmod'd as root)
  - Impact: Attacker controlling non-root config could set arbitrary log_file path for privilege escalation
  - Fix: Changed to hard failure (-EPERM) on non-root ownership or group-writable permissions
  - Production requirement: Config must be root:root with mode 0600

### Added
- **Test mode for unit tests**: `LINMON_TEST_MODE` environment variable
  - Allows unit tests to use temporary non-root config files
  - Production mode (default) enforces strict ownership validation
  - Makefile sets test mode automatically when running `make test`

### Changed
- **Security hardening**: Config file validation now strictly enforced
  - Config must be owned by root (uid=0)
  - Config must not be group-writable
  - Config must not be world-writable
  - Violations result in immediate abort with clear remediation instructions

## [1.7.4] - 2026-02-06

### Fixed
- **CRITICAL: Command injection vulnerability in linmon-report.sh**
  - Added input validation for `--limit` parameter to prevent arbitrary command execution
  - Vulnerability: Unsanitized user input (`--limit '10; rm -rf /'`) was interpolated into shell commands
  - Impact: High - script is used with sudo in examples and documentation
  - Fix: Validate `--limit` is numeric before using in `head -n $LIMIT` command

- **HIGH: Raw disk access events silently dropped (security blind spot)**
  - Added `EVENT_RAW_DISK_ACCESS` to case labels in `handle_event()` switch statement
  - Vulnerability: Events were checked for config flag but never reached logger (unreachable code path)
  - Impact: `monitor_raw_disk_access` feature completely non-functional, defeating T1006 detection
  - Fix: Include event type in case labels so events reach `logger_log_security_event()`

- **MEDIUM: Insecure temporary directory in release signing script**
  - Replaced predictable `/tmp/linmon-release-$$` with `mktemp -d`
  - Vulnerability: Predictable temp directory enables symlink race attacks in shared environments
  - Impact: Potential compromise of release signing process
  - Fix: Use secure `mktemp -d` for atomic temporary directory creation

### Changed
- **Documentation: Clarified CAP_SYS_PTRACE security trade-off**
  - Updated code comments and CLAUDE.md to accurately reflect capability permissions
  - Acknowledged that CAP_SYS_PTRACE does permit ptrace(2) syscalls if daemon is compromised
  - Documented security mitigations: daemon runs as UID 65534 (nobody), minimal attack surface
  - Explained why capability is necessary: required for masquerading detection (T1036.004)
  - Note: No code change, documentation only - clarifies existing security model

## [1.7.3] - 2026-01-29

### Added
- **Enriched syslog format** for all event types with comprehensive security context
  - Added sequence number (`seq`) for tamper detection correlation
  - Added hostname for multi-host environments
  - Added username resolution (not just UID)
  - Added sudo user tracking (`sudo=user(uid)`)
  - Added process hierarchy (`ppid`, `sid`)
  - Added full executable path
  - Added package name and verification status
  - Added SHA256 hash (abbreviated, first 16 chars)
  - Added container runtime and ID information
  - Example: `process_exec: seq=142 host=server01 user=alice(1000) sudo=bob(1000) tty=pts/1 pid=12345 ppid=12300 sid=12345 comm=bash file=/usr/bin/bash pkg=bash sha256=a1b2c3d4e5f6g7h8 cmd="/bin/bash -i"`
- **Security event syslog enrichment**
  - Prefix: `SECURITY:` for high-visibility filtering
  - Event-specific critical fields (memfd name, credential files, target PIDs, etc.)
  - Credential file type mapping for T1003/T1098 events
- **Network and privilege event enrichment**
  - Network: Shows connection endpoints with context
  - Privilege: Shows UID transitions with usernames

### Fixed
- **CRITICAL: Buffer overflow protection** in syslog formatting code
  - **Security Issue**: `pos += snprintf()` pattern could cause integer overflow
  - **Impact**: When formatted string exceeds buffer size, `sizeof(buf) - pos` wraps around (unsigned math) → buffer overflow vulnerability
  - **Fix**: Implemented safe `syslog_append()` helper function with proper bounds checking
  - **Mitigation**: Position tracking uses `size_t`, checks buffer space before each append, guarantees NULL termination
  - **Testing**: Verified with Valgrind (0 errors, 0 leaks), AddressSanitizer (no violations)
- Added `<stdarg.h>` include for variadic function support

### Security
- All syslog code paths now protected against buffer overflow
- Safe string append with truncation detection
- Position tracking prevents unsigned integer wraparound
- Comprehensive memory safety testing passed

### Updated
- **ClickHouse schema** (`extras/clickhouse/schema.sql`) updated with all v1.3.0-1.7.1 fields:
  - Event sequence number (`seq`)
  - Sudo user tracking (`sudo_uid`, `sudo_user`)
  - Process security flags (`comm_mismatch`, `deleted_executable`, `process_name`)
  - Container metadata (runtime, ID, pod ID, namespace inodes)
  - Authentication integrity fields (`auth_file_path`, `auth_verdict`, `auth_modified`)
  - Added example queries for containers, sudo tracking, masquerading, and auth integrity
- **Monitoring dashboard** (`scripts/linmon-monitor.py`) updated for v1.7.1:
  - Added `auth_integrity_violation` event type
  - Fixed event type handling (uses string types from JSON, not numeric IDs)
  - All event categories updated with new security events

## [1.7.2] - 2026-01-29

### Fixed
- **C99/C11 compliance**: Fixed eBPF code label syntax (label followed by declaration)
  - Added empty statement after `regular_file_delete` label in `bpf/linmon.bpf.c`
  - Eliminates C23 extension warning from Clang compiler
  - Improves portability across different compiler versions

### Quality Assurance
- **Comprehensive code analysis** performed with multiple tools:
  - **Valgrind**: 0 memory leaks, 0 errors (tested with `--leak-check=full`)
  - **AddressSanitizer**: No memory corruption, use-after-free, or buffer overflows detected
  - **UndefinedBehaviorSanitizer**: No undefined behavior detected
  - **Cppcheck**: Static analysis passed (no real issues found)
  - **Clang-tidy**: Linting passed (warnings are false positives for C11 Annex K)
  - **GCC warnings**: Compiles cleanly with `-Wall -Wextra`
- **Memory management verified**:
  - All heap allocations properly freed (30 allocs, 30 frees in config test)
  - No leaks in version check, config parsing, or daemon initialization
  - Balanced allocation/deallocation confirmed across all code paths

## [1.7.1] - 2026-01-22

### Added

#### Authentication File Integrity Monitoring (T1556.003/T1556.004 - Modify Authentication Process)
- **Periodic validation of critical authentication files** to detect trojaned binaries and backdoored configurations
- **Monitored files** (9 critical authentication components):
  - **Binaries**: `/usr/sbin/sshd`, `/usr/bin/sudo`, `/bin/login`, `/usr/local/sbin/linmond` (self-check)
  - **PAM configs**: `/etc/pam.d/sshd`, `/etc/pam.d/sudo`, `/etc/pam.d/common-auth` (Ubuntu), `/etc/pam.d/system-auth` (RHEL)
  - **SSH config**: `/etc/ssh/sshd_config`
  - **Sudo config**: `/etc/sudoers`
- **Validation mechanism**:
  - SHA256 hash calculation for each file
  - Package manager verification (dpkg/rpm) to detect modifications
  - Validates against package database expected hash
  - Only logs violations (sparse events - high signal-to-noise)
- **Detection criteria**:
  - File not from package manager → `verdict: "not_in_package_database"` (CRITICAL)
  - File modified since package install → `verdict: "modified_after_install"` (CRITICAL)
  - Hash mismatch with package database → `verdict: "hash_mismatch"` (WARNING)
- **Event type**: `auth_integrity_violation`
- **Event fields**: `file_path`, `verdict`, `package`, `modified`, `sha256`, `attack_technique` (T1556.003/T1556.004)
- **Performance**: Single `fstat()` + 9 SHA256 hashes every 30 minutes (default) = <20ms overhead per interval
- **Configuration**:
  - `monitor_auth_integrity = true` (default: enabled)
  - `auth_integrity_interval = 30` (minutes, default: 30, range: 0-1440)
  - Requires `verify_packages = true` for full validation
- **Logging**:
  - Dual logging: Syslog (persistent, harder to delete) + JSON (structured)
  - Violations logged immediately when detected
  - No logging for clean files (sparse events)

**Example violation event**:
```json
{
  "seq": 4521,
  "timestamp": "2026-01-22T16:30:12.456Z",
  "hostname": "server01",
  "type": "auth_integrity_violation",
  "severity": "CRITICAL",
  "attack_technique": "T1556.003/T1556.004",
  "attack_name": "Modify Authentication Process",
  "file_path": "/usr/sbin/sshd",
  "verdict": "modified_after_install",
  "package": "openssh-server",
  "modified": true,
  "sha256": "a1b2c3d4e5f6..."
}
```

**Attack scenarios detected**:
- Trojaned SSH daemon (T1556.004 - Modify System Image: Backdoor sshd binary)
- PAM backdoor modules (T1556.003 - PAM configuration to allow authentication bypass)
- Modified sudo binary (privilege escalation persistence)
- Malicious PAM configs (`pam_permit.so` added to allow passwordless login)
- Replaced authentication binaries not from package manager

**Security impact**:
- Detects post-compromise persistence via authentication backdoors
- Complements runtime `monitor_cred_write` (detects modifications AS they happen)
- Periodic validation catches modifications made while LinMon was stopped
- Raises bar for attackers - must modify files AND evade package database
- Provides forensic evidence of compromise timeline

**Performance characteristics**:
- Negligible overhead: 9 files × 30 min interval = ~18ms per 30 minutes
- Uses existing filehash cache (no redundant hashing)
- Uses existing pkgcache (package verification infrastructure)
- Scales well: O(n) where n = number of files (hardcoded to 9)

**Implementation notes**:
- New module: `src/authcheck.c` + `src/authcheck.h`
- Integration point: Main event loop periodic check (similar to checkpoint)
- Config handling: `src/config.c` + `src/config.h`
- Thread-safe: Uses logger mutex for JSON writes
- Distro-aware: Handles Ubuntu-specific (`/etc/pam.d/common-auth`) vs RHEL-specific (`/etc/pam.d/system-auth`) files

**Upgrade recommendation**: Recommended for all production deployments. Significantly improves detection of authentication backdoors installed while system was offline or LinMon was stopped.

**Future enhancements** (not in v1.7.1):
- PAM module validation (`/usr/lib/*/security/pam_*.so`)
- Smart PAM module detection (parse configs to find active modules)
- Baseline establishment on first run (detect ANY change, not just package violations)

## [1.7.0] - 2026-01-22

### Added

#### Own Log File Deletion Detection (T1070.001 - Indicator Removal)
- **Detects when LinMon's own log file is deleted** to identify anti-forensics attacks attempting to erase audit trails
- **Detection mechanism**:
  - Periodic check using `fstat()` to detect deleted-but-open files (`st_nlink == 0`)
  - 10-second detection interval in main event loop
  - Runs continuously during normal operation with negligible overhead
- **Recovery process**:
  - Dual logging: Critical alert to syslog/journald (cannot be easily deleted)
  - Automatic reopening of new log file
  - Atomic file pointer replacement to avoid race conditions
  - Recovery event written to new file with forensic gap tracking
- **Forensic tracking**:
  - `last_seq_before_deletion`: Last sequence number in deleted file
  - `events_lost`: Total event count that was lost
  - `seq_gap`: Sequence number gap for SIEM analysis
  - Enables precise quantification of data loss
- **Event type**: `log_tamper_recovery`
- **Event fields**: `last_seq_before_deletion`, `events_lost`, `recovery_seq`, `seq_gap`, `attack_technique` (T1070.001)
- **Security impact**:
  - Raises the bar for attackers attempting log deletion
  - Provides defense-in-depth with syslog backup logging
  - Enables SIEM detection of log tampering attempts
  - Documents exact data loss in forensic trail
- **Thread safety**: Proper mutex ordering prevents deadlocks, atomic operations prevent race conditions
- **Performance**: Single `fstat()` syscall every 10 seconds (negligible overhead)

**Example recovery event**:
```json
{
  "seq": 1042,
  "timestamp": "2026-01-22T15:30:45.123Z",
  "hostname": "server01",
  "type": "log_tamper_recovery",
  "severity": "CRITICAL",
  "attack_technique": "T1070.001",
  "attack_name": "Indicator Removal: Clear Linux Logs",
  "message": "Log file was deleted - sequence gap detected",
  "last_seq_before_deletion": 1035,
  "events_lost": 1035,
  "recovery_seq": 1042,
  "seq_gap": 7
}
```

**Use cases**:
- Attacker deletes `/var/log/linmon/events.json` to hide traces
- Ransomware anti-forensics phase (erase evidence before encryption)
- Insider threat cleanup attempts
- Accidental deletion detection (alerts on operational issues)

**Related detections**: LinMon already monitors deletion of OTHER log files in `/var/log/*` (T1070.001), this extends protection to LinMon's own audit trail.

**Upgrade recommendation**: Recommended for all production deployments. Significantly improves resilience against anti-forensics attacks.

## [1.6.3] - 2026-01-20

### Fixed

#### Critical Security Fixes - Memory Safety and Error Handling

- **Fixed array bounds vulnerability in persistence event logging** (`src/logger.c`)
  - `logger_log_persistence_event()` now validates `persistence_type` before array access
  - **Issue**: `persistence_type` from eBPF was used directly as array index without bounds checking
  - **Impact**: Out-of-bounds read could cause memory disclosure, crashes, or potential code execution
  - **Fix**: Added bounds check (0-5 range validation) with fallback to "unknown" for invalid values
  - **Severity**: CRITICAL - Prevents undefined behavior from malformed eBPF data

- **Fixed integer underflow in cmdline parsing** (`src/procfs.c`)
  - `procfs_read_cmdline()` now guards against underflow when `bytes_read` is 0
  - **Issue**: Expression `bytes_read - 1` could underflow to large value, causing buffer over-read
  - **Impact**: Potential crash or memory corruption on empty `/proc/<pid>/cmdline` files
  - **Fix**: Added explicit check `if (bytes_read > 1)` before loop
  - **Severity**: HIGH - Prevents crash on edge-case process states

- **Improved fprintf error handling in all logger functions**
  - All `logger_log_*()` functions now check critical fprintf() calls
  - **Issue**: Initial JSON header write failures went undetected, causing corrupted events
  - **Impact**: Silent data loss on disk full or I/O errors, breaks JSON parsing
  - **Fix**: Added error checking on JSON header fprintf with early return on failure
  - **Functions affected**: `logger_log_process_event()`, `logger_log_file_event()`,
    `logger_log_network_event()`, `logger_log_privilege_event()`,
    `logger_log_security_event()`, `logger_log_persistence_event()`
  - **Severity**: MEDIUM - Prevents corrupted JSON in log files

**Security Audit**: Comprehensive code review identified memory safety issues in event logging path

**Upgrade recommendation**: **CRITICAL for all users** - Fixes prevent potential crashes and memory corruption

## [1.6.2] - 2026-01-10

### Fixed

#### Security Hardening - Error Handling and Input Validation
- **Fixed missing error handling in file hash cache persistence** (`src/filehash.c`)
  - `fprintf()` calls in `filehash_save()` now check return values
  - Prevents corrupted cache file if disk is full or I/O errors occur
  - Properly cleans up (unlock mutex, close file, unlink temp) on write failure
  - **Severity**: HIGH - Could cause cache corruption on disk full conditions

- **Fixed insufficient input validation in SUDO_UID parsing** (`src/procfs.c`)
  - `strtoul()` conversion in `procfs_read_sudo_info()` now validates with `endptr`
  - Prevents accepting invalid data like `SUDO_UID=garbage` as UID 0
  - Checks that entire string was converted successfully
  - **Severity**: MEDIUM - Could allow privilege escalation tracking bypass

- **Added NULL pointer protection in process filtering** (`src/filter.c`)
  - `filter_should_log_process()` now checks for NULL `comm` parameter
  - Returns `false` safely instead of potential segfault
  - Defensive programming against caller errors
  - **Severity**: MEDIUM - Prevents crash on malformed input

- **Improved getpwuid_r() buffer handling** (`src/userdb.c`)
  - Increased buffer size from 2048 to 4096 bytes for systems with many groups
  - Added ERANGE error detection with warning message
  - Graceful fallback to `UID_XXX` format on buffer overflow
  - **Severity**: LOW - Improves compatibility on edge-case systems

**Credits**: Security audit findings from external code scanner (qwen2.5-coder:32b)

**Upgrade recommendation**: Recommended for all users. Fixes improve robustness and prevent edge-case failures.

## [1.6.1] - 2026-01-09

### Fixed

#### Critical Buffer Over-Read in Raw Disk Access Detection
- **Fixed buffer over-read vulnerability** in `is_raw_block_device()` eBPF function
- **Issue**: Array indices were accessed without verifying null-byte termination
  - Reading `path[6]`, `path[7]` without checking if string was long enough
  - Could read uninitialized stack memory for short paths like `/dev/s`
  - Would cause BPF verifier rejection in strict environments
- **Impact**:
  - Critical security fix - prevents undefined behavior in kernel space
  - Eliminates risk of BPF program load failures
  - Required for production deployment
- **Fix details**:
  - Added null-byte checks before all array index accesses
  - Validates string length incrementally before reading each character
  - BPF verifier now accepts program without issues
- **Files changed**: `bpf/linmon.bpf.c` (51 insertions, 15 deletions)

#### Improved Device Path Validation
- **Enhanced validation** to prevent false positives from invalid device paths
- **Previous behavior**: `/dev/sdFOOBAR` would incorrectly match as valid disk
- **Fixed validation** for all device types:
  - SCSI/SATA (`/dev/sd*`): Verify next char is null-terminator or partition digit
  - NVMe (`/dev/nvme*`): Check minimum length and validate `nvme[0-9]n[0-9]` format
  - Virtio (`/dev/vd*`): Validate partition number suffix
  - Xen (`/dev/xvd*`): Check string length before accessing drive letter
  - MMC/SD (`/dev/mmcblk*`): Verify all required characters exist before access
  - Device Mapper (`/dev/dm-*`): Null-check before device number validation
  - Loop devices (`/dev/loop*`): Validate length before accessing device number
- **Result**: More precise detection, eliminates false positives

**Upgrade recommendation**: All v1.6.0 users should upgrade immediately to fix buffer over-read.

## [1.6.0] - 2026-01-08

### Added

#### Raw Disk Access Detection (T1561.001/002 - Disk Wipe)
- **Detects write access to raw block devices** to identify disk wipe attacks, ransomware destructive payloads, and anti-forensics activity
- **Monitored device types**:
  - SCSI/SATA disks: `/dev/sd*` (whole disks and partitions)
  - NVMe disks: `/dev/nvme*`
  - Virtio block devices: `/dev/vd*`
  - Xen virtual block devices: `/dev/xvd*`
  - MMC/SD cards: `/dev/mmcblk*`
  - Software RAID: `/dev/md*`
  - Device mapper (LVM, LUKS): `/dev/dm-*`
  - Loop devices: `/dev/loop*`
- **Implementation**:
  - eBPF `openat()` syscall monitoring for `O_WRONLY`/`O_RDWR` flags
  - Pattern matching in kernel space using `is_raw_block_device()` helper
  - Both tracepoint and kprobe versions for RHEL compatibility
  - Rate limiting and UID filtering applied
- **Configuration**: `monitor_raw_disk_access = true` (enabled by default)
- **Event type**: `raw_disk_access`
- **Event fields**: `device` (path), `open_flags`, `write_access` (boolean)
- **Use cases**:
  - Ransomware final stage: Wiping MBR/GPT to prevent recovery
  - Sabotage: `dd if=/dev/zero of=/dev/sda`
  - Anti-forensics: `shred /dev/nvme0n1`
  - Destructive malware: Disk wipers in targeted attacks
- **Performance**: Low noise - legitimate writes to raw devices are rare (disk imaging, installers, encryption setup)

**Example event**:
```json
{
  "type": "raw_disk_access",
  "pid": 12345,
  "uid": 0,
  "comm": "dd",
  "device": "/dev/sda",
  "open_flags": 2,
  "write_access": true
}
```

### Changed

#### Security Hardening: Eliminated Shell Injection Risks in Package Queries
- **Replaced `popen()` with `fork()+execve()`** for all package manager queries
- **Security improvement**: Completely eliminates shell injection attack surface
- **Implementation details**:
  - Direct `execve()` calls with argument arrays (no shell interpretation)
  - Pipe-based IPC for parent-child communication
  - Proper process cleanup with `waitpid()`
  - Exit status validation before trusting output
- **Affected code**: `src/pkgcache.c` - Package verification cache
- **Tested with**: dpkg (Debian/Ubuntu) and rpm (RHEL/Rocky) package managers
- **Impact**: No functional changes, purely security improvement
- **Technical note**: Follows principle of least authority - never invoke shell when direct syscalls suffice

## [1.5.0] - 2026-01-08

### Added

#### Example Configurations for Common Use Cases
- **Five pre-configured examples** in `examples/configs/` directory
- `desktop.conf`: Personal laptop/desktop (50-200 events/day, <1% CPU)
  - Monitors only logged-in user (UID >= 1000)
  - Filters browser/IDE thread noise
  - Selective security detections (excludes debuggers)
- `bastion.conf`: SSH bastion/jump server (200-1000 events/day, 1-3% CPU)
  - Monitors ALL users including root
  - Comprehensive credential theft detection
  - Extended log retention (30 days)
- `server.conf`: Web/app/database server (200-500 events/day, 0.5-2% CPU)
  - Balanced security with low noise
  - Thread filtering for multi-threaded apps
  - Optimized for production workloads
- `container-host.conf`: Docker/Kubernetes host (500-2000 events/day, 2-5% CPU)
  - Container metadata capture enabled
  - vsock and namespace manipulation monitoring
  - Kubernetes pod-level correlation support
- `paranoid.conf`: Maximum security/forensics (5000-50000+ events/day, 5-20% CPU)
  - ALL monitoring enabled (processes, files, network, UDP)
  - NO filtering (maximum visibility)
  - For incident response and high-security environments
- **Comprehensive README** in `examples/configs/README.md` with selection guide and tuning tips

#### Container Awareness and Metadata Enrichment
- **Container runtime detection** from namespace inodes and cgroup parsing
- Automatic detection of: Docker, Podman, Kubernetes, containerd, LXC, systemd-nspawn
- **Sparse field logging**: Container metadata only added when process is containerized
  - Host processes: Zero JSON overhead (only 16 bytes in ring buffer)
  - Container processes: +150 bytes avg with full metadata
- **Event fields added**:
  - `container.runtime`: Runtime type (docker, podman, kubernetes, etc.)
  - `container.id`: Full container ID (64-char hex for Docker/Podman)
  - `container.pod_id`: Kubernetes pod UUID (if applicable)
  - `container.ns_pid`: PID namespace inode (for correlation)
  - `container.ns_mnt`: Mount namespace inode
  - `container.ns_net`: Network namespace inode
- **eBPF implementation**:
  - Added namespace inode fields to all event structures
  - New `FILL_NAMESPACE_INFO()` macro reads pid_ns, mnt_ns, net_ns from task->nsproxy
  - Applied to all 30+ event handlers (process, file, network, privilege, security)
- **Userspace implementation**:
  - `containerinfo.c`: Parses `/proc/<pid>/cgroup` for runtime and container ID
  - Pattern matching for multiple cgroup formats (systemd, cgroupsv2, legacy)
  - `containerinfo_is_in_container()`: Fast inline check comparing namespace inodes
  - Integrated into all logger functions with fail-safe error handling
- **Configuration**: `capture_container_metadata = true` (enabled by default)
- **Performance**: ~0.1ms overhead per containerized event, zero for host processes
- **Use cases**:
  - Container escape detection (process starts in container, later in host namespace)
  - Lateral movement tracking across container boundaries
  - Kubernetes pod-level correlation of security events
  - SIEM enrichment for multi-container environments

**Example event**:
```json
{
  "type": "process_exec",
  "comm": "curl",
  "filename": "/usr/bin/curl",
  "container": {
    "runtime": "docker",
    "id": "73d7126417b3d3c070cacf2be27eb576620365c8545c73b7b4aa63760be0b586",
    "ns_pid": 4026534902,
    "ns_mnt": 4026534899,
    "ns_net": 4026534904
  }
}
```

### Fixed

#### Security Hardening of Container Detection Code
- **NULL pointer dereference** (HIGH): Fixed unsafe pointer arithmetic in `extract_container_id()`
  - Replaced `strchr()` chain with safe parsing and length validation
  - Separate handling for `/docker-` and `/docker/` patterns
- **Buffer overflow** (CRITICAL): Increased cgroup buffer from 512 to PATH_MAX (4096 bytes)
  - Kubernetes cgroup paths can exceed 512 bytes
  - Prevents truncation and parsing errors
- **fprintf() validation** (MEDIUM): Added error checking to all fprintf() calls in `log_container_info()`
  - Uses existing `check_fprintf_result()` helper
  - Graceful degradation on write failures (attempts to close JSON object)
- **Minimum ID length validation** (MEDIUM): Reject container IDs shorter than 12 hex chars
  - Prevents false positives from short pattern matches
  - Docker/Podman IDs are 64 chars, accept >= 12 for short ID support
- **Namespace inode validation** (MEDIUM): Added zero-check in `containerinfo_is_in_container()`
  - Detects corrupted or invalid eBPF data
  - Returns false if any namespace inode is zero
- **containerd fallback logic** (LOW): Fixed runtime detection when container ID unavailable
  - Now returns true when containerd detected even without extractable ID
  - Consistent with other runtime detection behaviors
- **Dead code removal** (LOW): Removed unreachable duplicated condition in `containerinfo_get()`
  - Cleaned up `if (!found && !found)` logic error

### Technical Details

**eBPF Changes**:
- Added namespace constants to `bpf/common.h`: PROC_PID_INIT_INO (4026531836), PROC_MNT_INIT_INO (4026531840), PROC_NET_INIT_INO (4026531841)
- Added namespace fields to all event structures: `__u32 pid_ns, mnt_ns, net_ns`
- Macro `FILL_NAMESPACE_INFO()` reads from `task->nsproxy` using CO-RE for kernel portability
- Initializes to init namespace values, then reads actual values if nsproxy exists

**Userspace Changes**:
- New files: `src/containerinfo.c`, `src/containerinfo.h`
- Updated: `src/logger.c` (added `log_container_info()`), `src/config.c`, `src/main.c`
- Container detection only attempted if namespace differs from init (performance optimization)
- Pattern matching supports:
  - Docker: `/docker-<id>` or `/docker/<id>`
  - Podman: `/libpod-<id>`
  - Kubernetes: `/kubepods.../pod<uuid>/.../cri-containerd-<id>`
  - containerd: `/containerd.service/...`
  - LXC: `/lxc/<name>`
  - systemd-nspawn: `/machine-<name>`

**Configuration**:
- Added to `linmon.conf` and `linmon.conf.example`
- Default enabled (essential for container environments)
- Can be disabled for non-containerized hosts to save minimal overhead

## [1.4.2] - 2026-01-06

### Fixed

**Critical bugfix: Credential read detection false positives**
- Fixed excessive `security_cred_read` events for non-credential files
- Bug: Missing `cred_type == 0` check in credential READ section (bpf/linmon.bpf.c:2259)
- Impact: ALL non-write-only file opens were logged with `"cred_file":"unknown"`
  - `/etc/ld.so.cache`, shared libraries, locale files, `/proc/*/cmdline`, etc.
  - Generated thousands of false positive events per hour
- Root cause: Credential READ handler checked operation flags but not file type
- Fix: Added 4-line check matching existing pattern used by credential WRITE handler
- After fix: Zero false positives, only actual credential file access logged
- Code review: Verified all other security handlers have correct file type checks

**Details:**
```diff
+ // Only monitor actual credential files
+ if (cred_type == 0)
+     return 0;  // Not a credential file
+
  // We want to detect READs - any open that's not purely write
  if ((flags & O_WRONLY) && !(flags & O_RDWR))
      return 0;  // Write-only, not interesting for credential theft
```

The bug was introduced in v1.4.1 when credential WRITE detection was added. The READ section was updated to detect both reads and writes but lost the file type validation check.

## [1.4.1] - 2026-01-06

### Added

#### Credential File WRITE Detection (T1098.001 - Account Manipulation)
- New event type: `EVENT_SECURITY_CRED_WRITE` (26)
- Detects writes to authentication/authorization files
- Config flag: `monitor_cred_write = true` (enabled by default)
- Monitored files:
  - `/etc/shadow`, `/etc/gshadow` - Password hash modification
  - `/etc/sudoers`, `/etc/sudoers.d/*` - Sudo privilege escalation
  - `/etc/ssh/*` - SSH system configuration tampering
  - `/etc/pam.d/*` - PAM authentication backdoors
  - `~/.ssh/id_*` - SSH private key replacement
  - `~/.ssh/authorized_keys` - SSH backdoor installation (T1098.004)
  - `~/.ssh/config` - SSH configuration hijacking
- Event fields:
  - cred_file: File type (shadow, gshadow, sudoers, ssh_authorized_keys, etc.)
  - path: Full file path
  - open_flags: File open flags (O_WRONLY, O_RDWR, O_CREAT, O_TRUNC)
- Use case: Detect account manipulation, password changes, SSH backdoors

#### Log File Tampering Detection (T1070.001 - Log Clearing / Anti-Forensics)
- New event type: `EVENT_SECURITY_LOG_TAMPER` (27)
- Detects attempts to cover tracks by deleting or truncating log files
- Config flag: `monitor_log_tamper = true` (enabled by default)
- Detection methods:
  - **Truncation**: Detects O_TRUNC flag on `/var/log/*` files (e.g., `> /var/log/auth.log`)
  - **Deletion**: Detects unlink/rm operations on `/var/log/*` files
- Smart filtering: Whitelists legitimate log managers to avoid false positives
  - logrotate, rsyslogd, systemd-journal, syslog-ng, auditd, linmond
- Event fields:
  - tamper_type: "truncate" or "delete"
  - path: Log file path
  - open_flags: File open flags (for truncate events)
- Use case: Detect attackers covering their tracks after compromise

### Technical Details

**eBPF Implementation:**
- Credential write detection: Extended `handle_security_openat()` to detect writes before reads
- Log tampering detection:
  - Truncate: Checks O_TRUNC flag in `handle_security_openat()`
  - Delete: Monitors unlink in `handle_unlinkat_common()`
  - Helper functions: `is_log_file()`, `is_legit_log_manager()` for whitelist filtering
- Both features use existing `struct security_event` with `extra` field for sub-types
- No new BPF maps required - leverages existing infrastructure

**Userspace:**
- Logger: Added JSON formatting for `security_cred_write` and `security_log_tamper` events
- Config: Added `monitor_cred_write` and `monitor_log_tamper` flags (default: true)
- Documentation: Updated MONITORING.md and SECURITY.md

### Changed

**MITRE ATT&CK Coverage:**
- Increased from ~92% to ~95% of post-exploitation techniques
- Added T1098.001 (Account Manipulation: /etc/shadow)
- Added T1098.004 (SSH Authorized Keys Backdoor)
- Added T1070.001 (Indicator Removal: Clear Linux Logs)
- Updated "Enabled by Default" coverage from ~40% to ~45%

**Configuration:**
- Both new features enabled by default due to:
  - Very low false positive rate
  - High security value
  - Whitelisting of legitimate system processes
  - Minimal performance overhead

### Known Limitations

- **Path traversal**: `/etc/../etc/shadow` bypasses detection (syscall-level monitoring limitation)
- **Symlinks**: Symlinks to credential/log files bypass detection
- These are documented trade-offs for eBPF syscall monitoring vs LSM hooks

## [1.4.0] - 2026-01-06

### Added

#### User SSH Keys Detection (T1552.004, T1098.004)
- Extended credential monitoring to detect ~/.ssh/* access
  - Private key reads: ~/.ssh/id_rsa, ~/.ssh/id_ed25519, ~/.ssh/id_ecdsa
  - Authorized keys backdoor: ~/.ssh/authorized_keys (write access)
  - SSH config hijacking: ~/.ssh/config (ProxyCommand abuse)
- Uses existing `monitor_cred_read = true` flag (no new config needed)
- Extends `EVENT_SECURITY_CRED_READ` with new cred_file types:
  - ssh_private_key (type 6)
  - ssh_authorized_keys (type 7)
  - ssh_user_config (type 8)
- Critical for bastion/jump host security

#### SUID/SGID Manipulation Detection (T1548.001)
- New event type: `EVENT_SECURITY_SUID` (25)
- Detects chmod operations that set SUID (04000) or SGID (02000) bits
- Monitors fchmodat syscall for privilege escalation setup
- Config flag: `monitor_suid = false` (opt-in)
- Event fields:
  - path: File being modified
  - mode: Full mode bits
  - suid: Boolean (true if SUID bit set)
  - sgid: Boolean (true if SGID bit set)
- Use case: Detect attackers creating SUID binaries for persistent root access

#### Persistence Mechanism Detection (T1053, T1547)
- New event type: `EVENT_SECURITY_PERSISTENCE` (24)
- Dedicated detection for persistence locations (separate from general file monitoring)
- Config flag: `monitor_persistence = false` (opt-in)
- Detects writes to:
  - **Cron** (type 1): /etc/cron.d/*, /var/spool/cron/*
  - **Systemd** (type 2): /etc/systemd/system/*, /usr/lib/systemd/system/*
  - **Shell profiles** (type 3): ~/.bashrc, ~/.profile, ~/.bash_profile, ~/.zshrc
  - **Init scripts** (type 4): /etc/rc.local, /etc/init.d/*
  - **Autostart** (type 5): ~/.config/autostart/*
- Event fields:
  - path: File being written
  - persistence_type: cron, systemd, shell_profile, init, autostart
  - open_flags: File open flags
- Low noise: Only logs specific persistence paths (not all file activity)

### Technical Details

**eBPF Implementation:**
- SSH key detection: Extended `get_cred_file_type()` with /.ssh/ substring scanning
- SUID detection: Monitors fchmodat syscall, filters on mode & 06000 (S_ISUID | S_ISGID)
- Persistence detection: `get_persistence_type()` with character-by-character path matching
  - Prefix matching for /etc/*, /var/*, /usr/* paths
  - Substring scanning for shell profiles (handles varying home directories)
  - #pragma unroll loop for BPF verifier compatibility

**Userspace:**
- Added `logger_log_persistence_event()` with persistence_type name mapping
- Extended security_event logger with SUID mode bit decoding
- Config validation and default values (both persistence and SUID default to false)

**Documentation:**
- linmon.conf.example: Detailed descriptions with use cases and recommendations
- All three features documented with MITRE ATT&CK technique IDs

### Security Impact

**Overall Coverage:**
- Extends MITRE ATT&CK coverage from ~87% to ~92% of post-exploitation techniques
- Addresses key gaps in persistence and privilege escalation detection
- Complements existing credential monitoring with SSH-specific detection

**Detection Scenarios:**
1. **SSH Key Theft**: Attacker reads ~/.ssh/id_rsa for lateral movement
2. **SSH Backdoor**: Attacker writes ~/.ssh/authorized_keys for persistent access
3. **Cron Persistence**: Attacker creates /etc/cron.d/backdoor for scheduled execution
4. **Systemd Persistence**: Attacker installs malicious systemd service
5. **Shell Profile Persistence**: Attacker modifies ~/.bashrc for auto-execution on login
6. **SUID Escalation**: Attacker runs `chmod +s /tmp/backdoor` for persistent root

### Example Events

**SSH Private Key Read:**
```json
{
  "type": "security_cred_read",
  "cred_file": "ssh_private_key",
  "path": "/home/alice/.ssh/id_rsa",
  "uid": 1001,
  "username": "attacker",
  "comm": "cat"
}
```

**Cron Persistence:**
```json
{
  "type": "security_persistence",
  "persistence_type": "cron",
  "path": "/etc/cron.d/backdoor",
  "uid": 0,
  "username": "root",
  "comm": "echo",
  "open_flags": 577
}
```

**SUID Manipulation:**
```json
{
  "type": "security_suid",
  "path": "/tmp/exploit",
  "mode": 35309,
  "suid": true,
  "sgid": false,
  "uid": 0,
  "username": "root",
  "comm": "chmod"
}
```

## [1.3.3] - 2026-01-06

### Added
- Process masquerading detection - New comm_mismatch field
  - Detects when processes change comm name via prctl() to impersonate other programs
  - Smart prefix matching handles TASK_COMM_LEN truncation (15 char max)
  - Compares kernel comm name vs actual executable from /proc/<pid>/exe
  - Only logged when mismatch detected (sparse field for efficiency)
  - Works across all event types: network, privilege, security events

- Deleted executable detection - New deleted_executable field
  - Detects when process executable is deleted while running
  - Indicator of fileless malware or post-exploitation cleanup
  - Reads from /proc/<pid>/exe symlink marked with (deleted) suffix
  - Only logged when detected (sparse field)

### Changed
- CAP_SYS_PTRACE capability now retained after privilege drop
  - Enables reading /proc/<pid>/exe for processes across all users
  - Required for masquerading detection in network/privilege/security events
  - Uses ambient capabilities (kernel >= 4.3) for UID transition
  - SECBIT_NO_SETUID_FIXUP + SECBIT_KEEP_CAPS prevent capability clearing
  - CAP_SETUID and CAP_SETGID explicitly dropped after UID change
  - Security verification ensures cannot regain root privileges

### Technical Details
- Smart comm matching: prefix-match for names > 15 chars, full match otherwise
- Ambient capability requires PERMITTED + EFFECTIVE + INHERITABLE sets
- Securebits locked with _LOCKED variants to prevent modification
- Detection works on: net_connect_tcp, net_accept_tcp, net_send_udp, net_vsock_connect, priv_setuid, priv_setgid, priv_sudo, all security_* events
- Process exec events continue to use filename field (already available at exec time)

### Security Impact
- Medium severity enhancement: Detects process impersonation attacks
- Examples: malware masquerading as systemd, Chrome, or other trusted processes
- Combines with existing package verification and binary hashing for defense-in-depth
- CAP_SYS_PTRACE addition: minimal attack surface (read-only /proc access)
- Extensive testing: verified capability setup, UID drop, and regain-root prevention

### Example Detection
```json
{
  "type": "net_connect_tcp",
  "comm": "systemd",
  "process_name": "malware",
  "comm_mismatch": true,
  "daddr": "192.0.2.1"
}
```

## [1.3.2] - 2026-01-05

### Added
- **BPF load failure logging** - Enhanced detection of rootkit interference
  - Logs to syslog with `LOG_CRIT` priority when BPF programs fail to load
  - Creates persistent alert file: `/var/log/linmon/CRITICAL_BPF_LOAD_FAILED`
  - Detailed stderr output with troubleshooting steps
  - Explicitly mentions "Singularity" rootkit in error messages
  - Success path logs: "BPF programs loaded successfully (no interference detected)"
  - Enables detection when rootkits block `bpf()` syscall (e.g., Singularity)

- **Core vs Extras architecture** - Clear separation of required vs optional features
  - Created `extras/` directory for optional integrations
  - Moved LKRG integration scripts to `extras/lkrg/`
  - Added comprehensive `extras/lkrg/README.md` with installation and usage
  - LKRG is now clearly documented as optional (not required for core functionality)

### Changed
- **Zero runtime dependencies** - Documentation now emphasizes LinMon core has no external dependencies
  - Updated README.md with "Core vs Optional Features" section
  - Updated ROOTKIT_PREVENTION.md to separate core (Layers 1-5) from optional (Layer 6: LKRG)
  - Updated scripts/README.md to clearly mark LKRG as optional
  - All monitoring and detection works standalone without LKRG

### Technical Details
- BPF load failure creates forensic evidence that survives daemon exit
- Alert file includes timestamp, hostname, kernel version, and investigation steps
- Uses `gethostname()` and `uname()` for system information (no config struct dependency)
- Syslog logging ensures tamper-resistant audit trail
- LKRG scripts in `extras/lkrg/`: `linmon-enable-lockdown.sh`, `linmon-check-lockdown.sh`, `setup-failure-alerting.sh`, `linmon-failure-alert.sh`

### Security Impact
- **High severity enhancement**: Detects when rootkits prevent LinMon from loading
- Provides forensic evidence for incident response
- Makes rootkit interference immediately visible in syslog/journald
- Complements LKRG's optional runtime protection with core detection capability

## [1.3.1] - 2025-12-28

### Fixed
- **Package cache TTL** - Added 24-hour time-to-live for cache entries
  - Prevents stale package information after legitimate upgrades
  - Cache entries now expire after 24 hours and are re-queried
  - Existing detection (inode/mtime change) still works for immediate invalidation
  - Backward compatible with v1 cache format (auto-upgrades to v2)

### Technical Details
- Added `cached_at` timestamp to cache entries
- Cache lookup checks: `(now - cached_at) > 24h` for expiration
- Cache file format upgraded to v2 with backward compatibility
- Old v1 cache files are automatically migrated on load

### Impact
- **Medium severity bugfix**: Eliminates false positives after package upgrades
- Improves reliability of package verification feature
- No performance impact (queries only happen on cache miss or expiration)

## [1.3.0] - 2025-12-28

### Added
- **vsock monitoring support** - Monitor VM-to-host and container-to-host communication via Virtual Sockets
  - New config option: `monitor_vsock` (default: false)
  - Detects communication between VMs/containers and host system
  - Critical for detecting container escape attempts (MITRE ATT&CK T1611)
  - Useful for detecting VM-based C2 communication and lateral movement
  - New event type: `net_vsock_connect` with CID (Context ID) and port information

### Technical Details
- Added `AF_VSOCK` constant and `EVENT_NET_VSOCK_CONNECT` event type
- Implemented eBPF kprobe on `vsock_connect()` kernel function
- Reuses existing `network_event` structure (CIDs stored in address fields)
- Logger handles AF_VSOCK family to format CIDs as decimal numbers
- Conditional probe attachment based on `monitor_vsock` config option

### Security Use Cases
- **Container escape detection**: Detect unauthorized vsock communication from containers
- **VM-to-host monitoring**: Track which VMs communicate with host services
- **Lateral movement**: Identify suspicious cross-VM communication patterns
- **C2 detection**: Detect malware using vsock for command and control

### Event Example
```json
{
  "type": "net_vsock_connect",
  "pid": 1234,
  "ppid": 1000,
  "uid": 1000,
  "comm": "suspicious_app",
  "saddr": "3",
  "daddr": "2",
  "sport": 12345,
  "dport": 2049,
  "family": 40
}
```

In this example, a process in VM with CID 3 is connecting to host (CID 2) on port 2049.

### Configuration
Add to `/etc/linmon/linmon.conf` to enable:
```
monitor_vsock = true
```

## [1.2.7] - 2025-12-28

### Added
- **Process context fields for all event types** - Added `ppid`, `sid`, `pgid`, `tty` to file, network, privilege, and security events
  - File events: Now include parent PID, session ID, process group ID, TTY
  - Network events: Now include parent PID, session ID, process group ID, TTY
  - Privilege events: Now include parent PID, session ID, process group ID, TTY
  - Security events: Now include parent PID, session ID, process group ID, TTY
  - Enables better SIEM correlation and incident response
  - Consistent event schema across all event types

### Changed
- All event types now have consistent process context matching `process_event`
- JSON schema is now uniform - all events have same baseline fields

### Technical Details
- Added `FILL_PROCESS_CONTEXT` macro in eBPF for code reuse
- Modified all event structures in `bpf/common.h` to include new fields
- Updated all eBPF event handlers to populate process context
- Updated all logger functions in `src/logger.c` to output new fields in JSON

### Benefits
- **Easier SIEM analysis**: Directly see parent process, session, process group for all events
- **Better incident response**: Track process hierarchies without additional lookups
- **Improved alerting**: Correlate network activity with parent processes
- **Consistent schema**: Same fields across all event types simplifies parsing

### Example
```json
{
  "type": "net_connect_tcp",
  "pid": 12346,
  "ppid": 12345,
  "sid": 12345,
  "pgid": 12345,
  "tty": "pts/0",
  "comm": "curl",
  "daddr": "1.2.3.4",
  "dport": 443
}
```

Now you can see that curl (PID 12346) was started by bash (PPID 12345) in session 12345.

## [1.2.6] - 2025-12-28

### Fixed
- **Package verification false positives on UsrMerge systems** - Fixed package detection for hardlinked binaries
  - Modern Ubuntu/Debian use UsrMerge: `/bin` → `/usr/bin` symlinks
  - Package manifests only list canonical paths (e.g., `/bin/ss`)
  - Hardlinks to `/usr/bin/ss` were incorrectly reported as `"package":null`
  - Implemented UsrMerge-aware path normalization with 3-tier fallback:
    1. Try normalized path (`/usr/bin/foo` → `/bin/foo`)
    2. Try original path (for non-UsrMerge systems)
    3. Try realpath (handles symlinks and hardlinks)
  - Eliminates false positives for bastion host monitoring

### Technical Details
- Added `detect_usrmerge()` to check if system uses UsrMerge
- Added `normalize_usrmerge_path()` for path translation
- Refactored `query_package_manager()` with `try_package_query()` helper
- Handles `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64` conversions
- Example: `/usr/bin/ss` now correctly reports `"package":"iproute2"`

## [1.2.5] - 2025-12-27

### Fixed
- **JSON schema consistency** - `process_name` field is now always present in all event types
  - Previously omitted entirely when `readlink(/proc/<pid>/exe)` failed
  - Now outputs `"process_name":null` when unavailable (consistent schema)
  - Affects: network, privilege, and security events
  - Fixes JSON parser compatibility issues

### Technical Details
- Short-lived processes (curl, grep) often exit before event is logged
- Race condition: eBPF event fires → daemon reads /proc → process already gone
- Field is now: `"process_name":"value"` or `"process_name":null`
- process_exec events always have process_name (from eBPF filename field)

## [1.2.4] - 2025-12-27

### Fixed
- **Critical bugfix: process_name extraction** - Fixed `process_name` showing "exe" for processes with manipulated argv[0]
  - Switched from reading `/proc/<pid>/cmdline` to `readlink(/proc/<pid>/exe)`
  - Chrome child processes now correctly show `"google-chrome-stable"` instead of `"exe"`
  - `readlink()` returns actual executable path (not manipulable argv[0])
  - Works without CAP_SYS_PTRACE (only needs symlink read permission)

### Changed
- Updated documentation to reflect readlink-based implementation (README.md, CLAUDE.md)

## [1.2.3] - 2025-12-26

### Added
- **process_name field** - Added to all event types (process, network, file, privilege, security)
  - Always available for process_exec/process_exit events (from eBPF filename field)
  - Best-effort for network/privilege/security events (reads /proc/<pid>/exe)
  - Provides full executable basename without 16-char comm truncation
  - Fail-safe design: field omitted if unavailable (no crashes or corrupt data)
- **SELinux support for RHEL/Rocky** - Pre-built binaries now work out-of-the-box
  - `install.sh` auto-detects SELinux and runs `restorecon` on binaries and directories
  - Sets correct contexts: `bin_t` for executable, proper log/cache directory contexts
  - Added comprehensive SELinux troubleshooting guide to INSTALL.md

### Technical
- `src/logger.c`: Added `get_process_name_from_proc()` function for /proc reading
- Hidepid detection at startup warns if process_name may be unavailable
- All logger functions include process_name where applicable

## [1.2.2] - 2025-12-26

### Added
- **Tamper detection and integrity monitoring**
  - Event sequence numbers (`seq` field) on all events to detect deleted events
  - Periodic checkpoints every 30 min with daemon SHA256, config SHA256, uptime
  - Checkpoints logged to both JSON and syslog/journald (harder to tamper)
  - Detects: deleted events (seq gaps), binary replacement, config tampering
- **Integrity hashing**
  - Daemon binary SHA256 calculated at startup (detects binary replacement)
  - Config file SHA256 tracked and logged at checkpoints and SIGHUP reload
  - Recalculated at each checkpoint to detect silent config changes

### Changed
- All events now include monotonic `seq` field for tamper detection
- Daemon lifecycle events include integrity hashes (daemon_start, daemon_reload, daemon_shutdown)
- SIGHUP reload now logs config hash before/after (audit trail)

### Technical
- `src/logger.c`: Added event_sequence counter and event_count tracking
- `src/main.c`: Checkpoint logic, daemon/config hash calculation
- `src/config.c`: Added `checkpoint_interval` option (default: 30 minutes)

## [1.1.2] - 2025-12-25

### Fixed
- **Event dropping under load** - Increased rate limiting thresholds to prevent event loss
  - Token bucket burst: 20 → 50 events
  - Refill rate: 100 → 200 events/sec
  - Ring buffer: 256KB → 1MB
- UID 0 (root) events were being dropped due to shared token bucket across system processes

## [1.1.1] - 2025-12-25

### Added
- **Sudo session tracking** - `sudo_uid` and `sudo_user` fields in process_exec events
- eBPF-based environment scanning to detect SUDO_UID (no capabilities required)
- Enables tracking user activity across sudo privilege escalation

### Technical
- Scans up to 4KB of process environment at exec time
- Uses bounded loops with #pragma unroll for BPF verifier compatibility
- Works with large LS_COLORS environment variables

## [1.1.0] - 2025-12-25

### Added
- CHANGELOG.md following Keep a Changelog format
- VERSION file as single source of truth for version number
- Shutdown statistics logging (cache hits/misses, events processed)

### Changed
- Improved default configuration for better security:
  - `min_uid = 0` (monitor all users including root)
  - `monitor_process_exit = false` (reduce noise)
  - `monitor_modules = true` (high-value security events)
  - `monitor_bpf = true` (detect eBPF rootkits)
  - Added common private network ranges to `ignore_networks`

### Fixed
- Package cache directory now properly created during installation
- Systemd service now has write access to `/var/cache/linmon`

## [1.0.17] - 2025-12-25

### Added
- Persistent SHA256 hash cache that survives daemon restarts
- Configurable cache options: `hash_cache_file`, `hash_cache_size`, `cache_save_interval`
- Periodic cache saves (default: every 5 minutes)
- Cache saved on SIGHUP config reload

### Fixed
- Package cache not writing due to systemd `ProtectSystem=strict`

## [1.0.16] - 2025-12-24

### Added
- Security hardening: privilege dropping after BPF load
- Drops to UID/GID 65534 (nobody) after initialization
- Clears all capabilities after BPF programs attached
- Supplementary group dropping for defense-in-depth

### Security
- Daemon runs with zero capabilities after startup
- Cannot regain root privileges after dropping

## [1.0.15] - 2025-12-24

### Added
- Full syslog support for all events via `log_to_syslog` config option
- Events logged to both JSON file and syslog/journald when enabled
- Daemon lifecycle events always logged to syslog for tamper detection

### Changed
- Syslog integration now optional (off by default for normal events)

## [1.0.14] - 2025-12-24

### Added
- Tamper detection: daemon lifecycle events logged to syslog/journal
- Signal sender information captured (PID, UID) for shutdown/reload events
- `daemon_start`, `daemon_shutdown`, `daemon_reload` events

### Security
- Attackers stopping linmond will be logged to system journal

## [1.0.13] - 2025-12-23

### Added
- Hostname field in all events for multi-host deployments
- SIEM integration examples in `extras/` directory:
  - Vector configuration for log shipping
  - ClickHouse schema for analytics
  - Filebeat configuration
  - Splunk integration

## [1.0.12] - 2025-12-23

### Security
- Fixed multiple pkgcache vulnerabilities
- Input validation for package names
- Protection against path traversal

### Added
- Comprehensive installation guide (INSTALL.md)

## [1.0.11] - 2025-12-23

### Security
- Fixed command injection vulnerability in package lookup
- Package names now validated before shell execution

## [1.0.10] - 2025-12-22

### Added
- Package verification for executed binaries
- `verify_packages` config option
- `package` and `pkg_modified` fields in process events
- Detects if binary was modified since package installation

## [1.0.9] - 2025-12-22

### Added
- Credential file monitoring (`monitor_cred_read`)
- Detects reads of /etc/shadow, /etc/sudoers, SSH configs, PAM configs
- Smart whitelisting of legitimate auth processes

## [1.0.8] - 2025-12-21

### Added
- Credential theft detection (T1003.008)
- LD_PRELOAD rootkit detection (T1574.006)
- `security_cred_read` and `security_ldpreload` event types

## [1.0.7] - 2025-12-21

### Added
- Session tracking with session ID field
- Extended security monitoring options
- Built-in log rotation (configurable size and count)
- `log_rotate`, `log_rotate_size`, `log_rotate_count` options

## [1.0.6] - 2025-12-20

### Added
- MITRE ATT&CK security monitoring:
  - T1055: Process Injection (ptrace monitoring)
  - T1547.006: Kernel Module Loading
  - T1620: Fileless Malware (memfd_create)
  - T1571: Bind Shell Detection
  - T1611: Container Escape (unshare)
  - T1014: eBPF Rootkit Detection

### Changed
- All security monitors use tracepoint with kprobe fallback for RHEL 9

## [1.0.5] - 2025-12-19

### Added
- Comprehensive monitoring documentation (MONITORING.md)
- Query tools and examples for log analysis
- Security event correlation examples

### Fixed
- Critical security bugs in input validation
- Improved robustness of event handling

## [1.0.4] - 2025-12-18

### Fixed
- Config file path: `linmond.conf` renamed to `linmon.conf`
- Logrotate integration: Added ExecReload to systemd service
- Repository URL in systemd service file

## [1.0.3] - 2025-12-17

### Added
- Runtime fallback from tracepoint to kprobe for RHEL 9 compatibility
- Automatic detection of blocked syscall tracepoints

### Fixed
- BPF verifier infinite loop on RHEL 9 (kernel 5.14)
- Manual loop unrolling for CIDR filtering

## [1.0.2] - 2025-12-16

### Fixed
- Disabled problematic syscall tracepoints on RHEL 9
- File and privilege monitoring graceful degradation

## [1.0.1] - 2025-12-15

### Fixed
- RHEL/Rocky Linux compatibility: correct group name detection
- Debian uses `nogroup`, RHEL uses `nobody` for group

## [1.0.0] - 2025-12-15

### Added
- Initial release of LinMon
- eBPF-based system monitoring for Linux
- Process execution and exit monitoring
- File operation monitoring (create, modify, delete)
- TCP/UDP network monitoring with IPv4/IPv6 support
- Privilege escalation detection (setuid, setgid, sudo)
- UID/GID filtering with configurable ranges
- TTY requirement for interactive session focus
- Thread filtering to reduce noise
- Rate limiting (token bucket algorithm)
- CIDR network filtering
- Process name whitelist/blacklist
- Sensitive data redaction (passwords, tokens, API keys)
- Username resolution with caching
- SHA256 binary hashing
- JSON logging format
- Systemd service integration
- SIGHUP config reload support

[Unreleased]: https://github.com/espegro/linmon/compare/v1.11.1...HEAD
[1.11.1]: https://github.com/espegro/linmon/compare/v1.11.0...v1.11.1
[1.4.2]: https://github.com/espegro/linmon/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/espegro/linmon/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/espegro/linmon/compare/v1.3.3...v1.4.0
[1.3.3]: https://github.com/espegro/linmon/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/espegro/linmon/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/espegro/linmon/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/espegro/linmon/compare/v1.2.7...v1.3.0
[1.2.7]: https://github.com/espegro/linmon/compare/v1.2.6...v1.2.7
[1.2.6]: https://github.com/espegro/linmon/compare/v1.2.5...v1.2.6
[1.2.5]: https://github.com/espegro/linmon/compare/v1.2.4...v1.2.5
[1.2.4]: https://github.com/espegro/linmon/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/espegro/linmon/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/espegro/linmon/compare/v1.1.2...v1.2.2
[1.1.2]: https://github.com/espegro/linmon/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/espegro/linmon/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/espegro/linmon/compare/v1.0.17...v1.1.0
[1.0.17]: https://github.com/espegro/linmon/compare/v1.0.16...v1.0.17
[1.0.16]: https://github.com/espegro/linmon/compare/v1.0.15...v1.0.16
[1.0.15]: https://github.com/espegro/linmon/compare/v1.0.14...v1.0.15
[1.0.14]: https://github.com/espegro/linmon/compare/v1.0.13...v1.0.14
[1.0.13]: https://github.com/espegro/linmon/compare/v1.0.12...v1.0.13
[1.0.12]: https://github.com/espegro/linmon/compare/v1.0.11...v1.0.12
[1.0.11]: https://github.com/espegro/linmon/compare/v1.0.10...v1.0.11
[1.0.10]: https://github.com/espegro/linmon/compare/v1.0.9...v1.0.10
[1.0.9]: https://github.com/espegro/linmon/compare/v1.0.8...v1.0.9
[1.0.8]: https://github.com/espegro/linmon/compare/v1.0.7...v1.0.8
[1.0.7]: https://github.com/espegro/linmon/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/espegro/linmon/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/espegro/linmon/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/espegro/linmon/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/espegro/linmon/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/espegro/linmon/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/espegro/linmon/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/espegro/linmon/releases/tag/v1.0.0
