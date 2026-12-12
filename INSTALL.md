# LinMon Installation Guide

This guide explains how to build and install LinMon from source. It covers dependencies, build process, installation steps, and system configuration.

## Table of Contents
- [System Requirements](#system-requirements)
- [Dependencies](#dependencies)
- [Building from Source](#building-from-source)
- [Installation Methods](#installation-methods)
- [Post-Installation](#post-installation)
- [Uninstallation](#uninstallation)
- [Troubleshooting](#troubleshooting)

## System Requirements

### Kernel Requirements
LinMon requires a modern Linux kernel with eBPF/CO-RE support:

- **Minimum**: Linux 5.8
- **Recommended**: Linux 5.14+ (RHEL 9) or 6.8+ (Ubuntu 24.04)
- **Required kernel features**:
  - `CONFIG_DEBUG_INFO_BTF=y` (BTF support for CO-RE)
  - `CONFIG_BPF=y` and `CONFIG_BPF_SYSCALL=y`
  - `CONFIG_BPF_JIT=y` (for performance)

**Verify BTF support**:
```bash
ls -l /sys/kernel/btf/vmlinux
# Should show a file. If missing, your kernel lacks BTF support.
```

### Supported Distributions

Binary archives target Ubuntu 24.04 and 26.04 on amd64 and RHEL-compatible
9 and 10 on x86-64. For other hosts build from source and check kernel support.
See [runtime libraries and package names](README.md#runtime-requirements-deployed-binary)
before installing a binary archive. Source builds also need the tools below.

## Dependencies

### Ubuntu / Debian

**Install all build dependencies**:
```bash
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    clang \
    llvm \
    gcc \
    make \
    linux-tools-generic \
    libbpf-dev \
    libelf-dev \
    zlib1g-dev \
    libssl-dev \
    libcap-dev \
    linux-headers-$(uname -r)
```

**Package breakdown**:
- `clang`, `llvm`: eBPF bytecode compilation
- `gcc`, `make`: Userspace daemon compilation
- `linux-tools-generic`: Provides `bpftool` for skeleton generation
- `libbpf-dev`: BPF loading and CO-RE support
- `libelf-dev`: ELF file parsing
- `zlib1g-dev`: Compression support
- `libssl-dev`: SHA256 hashing (binary integrity)
- `libcap-dev`: Capability management (privilege dropping)
- `linux-headers-$(uname -r)`: Kernel headers for BTF

### RHEL / Rocky Linux / AlmaLinux

**Enable CodeReady Builder (CRB) repository**:
```bash
# RHEL 9:
sudo subscription-manager repos --enable codeready-builder-for-rhel-9-$(arch)-rpms

# RHEL 10:
sudo subscription-manager repos --enable codeready-builder-for-rhel-10-$(arch)-rpms

# Rocky/AlmaLinux 9+:
sudo dnf config-manager --set-enabled crb

# Rocky 8 (if applicable):
sudo dnf config-manager --set-enabled powertools
```

**Install all build dependencies**:
```bash
sudo dnf install -y \
    gcc \
    make \
    clang \
    llvm \
    bpftool \
    libbpf-devel \
    elfutils-libelf-devel \
    zlib-devel \
    openssl-devel \
    libcap-devel \
    kernel-devel
```

**Package breakdown**:
- `clang`, `llvm`: eBPF bytecode compilation
- `gcc`, `make`: Userspace daemon compilation
- `bpftool`: Skeleton generation (different package than Ubuntu)
- `libbpf-devel`: BPF loading and CO-RE support
- `elfutils-libelf-devel`: ELF file parsing
- `zlib-devel`: Compression support
- `openssl-devel`: SHA256 hashing
- `libcap-devel`: Capability management
- `kernel-devel`: Kernel headers for BTF

## Building from Source

### Download Source

**Option 1: Git clone**:
```bash
git clone https://github.com/espegro/linmon.git
cd linmon
```

**Option 2: Release tarball**:
```bash
# Pin a source release, for example v1.11.1
VERSION=v1.11.1
curl -L -O https://github.com/espegro/linmon/archive/refs/tags/${VERSION}.tar.gz
tar xzf ${VERSION}.tar.gz
cd linmon-${VERSION#v}
```

### Build

```bash
make
```

**What happens during build**:

1. **eBPF compilation** (`bpf/*.bpf.c` → `build/bpf/*.bpf.o`):
   - Compiled with `clang -target bpf`
   - Debug symbols stripped with `llvm-strip`
   - Creates BPF bytecode

2. **Skeleton generation** (`.bpf.o` → `src/*.skel.h`):
   - Uses `bpftool gen skeleton`
   - Creates C headers with BPF loading boilerplate
   - Auto-detects `bpftool` location (Ubuntu vs RHEL)

3. **Userspace compilation** (`src/*.c` → `build/linmond`):
   - Compiles daemon with `gcc`
   - Links against libbpf, libelf, zlib, pthread, libcrypto, libcap

**Verify build**:
```bash
./build/linmond --version
# Should output: LinMon version X.Y.Z (matching VERSION file)
```

### Build Troubleshooting

**Error: "bpftool not found"**:
- Ubuntu: `sudo apt-get install linux-tools-generic`
- RHEL: `sudo dnf install bpftool`

**Error: "vmlinux.h not found" or BTF errors**:
```bash
# Check BTF support
ls /sys/kernel/btf/vmlinux
# If missing, upgrade kernel or use a distribution with BTF enabled
```

**Error: "libbpf not found"**:
- Ubuntu: `sudo apt-get install libbpf-dev`
- RHEL: `sudo dnf install libbpf-devel` (may need CRB repo)

## Installation Methods

### Method 1: Automated Installation (Recommended)

Run this from the source tree after `make` or from a binary archive containing
the installer. The v1.11.1 binary archives require [manual installation](#method-3-manual-installation).

```bash
sudo ./install.sh
```

**What `install.sh` does**:

1. **Service account**:
   - Creates/uses the dedicated `linmon` system user and group

2. **Creates directories**:
   - `/var/log/linmon` - Log directory (owner: `linmon:linmon`, mode: `0750`)
   - `/var/cache/linmon` - Cache directory (owner: `linmon:linmon`, mode: `0750`)
   - `/etc/linmon` - Config directory (owner: `root:root`)

3. **Installs files**:
   - `/usr/local/sbin/linmond` - Binary (mode: `0755`)
   - `/etc/linmon/linmon.conf` - Config (mode: `0640`, owner/group: `root:linmon`, only if doesn't exist)
   - `/etc/systemd/system/linmond.service` - Systemd unit
   - Selects built-in rotation by default and installs an external rule when `log_rotate = false`

4. **Security verification**:
   - Checks config file permissions (must be `0640`)
   - Checks config owner/group (must be `root:linmon`)
   - Rejects configurations that are not root-owned or are group/world-writable
   - Validates the complete configuration before stopping an active daemon

5. **Optional post-install**:
   - Restarts a previously active service or prompts to enable and start a new one

### Method 2: Makefile Installation

```bash
sudo make install
```

**What `make install` does**:
- Runs `install.sh` with the same service startup prompt
- Creates all directories with proper permissions
- Installs binary, config, and systemd service; built-in rotation is enabled by default
- Uses the dedicated `linmon` system user and group
- Runs `systemctl daemon-reload`

An active service is restarted. On a new host you can decline the startup prompt.

### Method 3: Manual Installation

Use these steps for a **new installation**. For upgrades, use the installer
from a current source checkout. It checks the old configuration before stopping
the service and handles immutable files. Run the following blocks in one shell.

#### 1. Select the binary and configuration

```bash
binary=./linmond
if [ -f Makefile ]; then binary=./build/linmond; fi
profile=linmon.conf
if [ ! -f "$profile" ]; then profile=linmon.conf.example; fi
"$binary" --version
```

The v1.11.1 archives contain `linmon.conf.example` only. Review its defaults
before proceeding. Newer packages with the installer also include `linmon.conf`.

#### 2. Create the service account and directories

```bash
getent group linmon >/dev/null || sudo groupadd --system linmon
id -u linmon >/dev/null 2>&1 || sudo useradd --system -g linmon --no-create-home --shell /usr/sbin/nologin linmon
sudo install -d -o root -g root -m 0755 /etc/linmon
sudo install -d -o linmon -g linmon -m 0750 /var/log/linmon /var/cache/linmon
```

#### 3. Install the binary and validate the configuration

```bash
sudo install -D -o root -g root -m 0755 "$binary" /usr/local/sbin/linmond
if ! sudo test -e /etc/linmon/linmon.conf; then
    sudo install -o root -g linmon -m 0640 "$profile" /etc/linmon/linmon.conf
fi
sudo /usr/local/sbin/linmond --check-config -c /etc/linmon/linmon.conf
```

Stop if validation fails. The service needs group read access for reloads.

#### 4. Install and start the service

```bash
sudo install -m 0644 linmond.service /etc/systemd/system/linmond.service
if command -v restorecon >/dev/null; then
    sudo restorecon -Rv /usr/local/sbin/linmond /etc/linmon /var/log/linmon /var/cache/linmon
fi
sudo systemctl daemon-reload
sudo systemctl enable --now linmond
sudo systemctl status linmond --no-pager
```

#### 5. Log Rotation

Linmond rotates its own log files by default. Set `log_rotate`, `log_rotate_size`,
and `log_rotate_count` in `/etc/linmon/linmon.conf` to control it. The installer
reads `log_rotate` from the active configuration. When enabled, the installer removes an exact
match of its old or current managed external rule. When disabled, it installs
`linmond.logrotate` if no rule exists. In either mode, customized
`/etc/logrotate.d/linmond` files are preserved. Use external rotation only with
`log_rotate = false` so both mechanisms do not act on the same files.

#### 6. SELinux Configuration (RHEL/Rocky only)

**IMPORTANT**: The `install.sh` script automatically fixes SELinux contexts using `restorecon` on RHEL/Rocky/Fedora systems. This is usually sufficient.

**If you encounter SELinux denials**, you have two options:

**Option 1: Manual Context Restoration** (Recommended for pre-built binaries):
```bash
# Fix SELinux contexts manually
sudo restorecon -Rv /usr/local/sbin/linmond
sudo restorecon -Rv /var/log/linmon
sudo restorecon -Rv /var/cache/linmon

# Verify contexts
ls -Z /usr/local/sbin/linmond
# Should show: bin_t or similar executable type
```

**Option 2: Install SELinux Policy Module** (For advanced users):
```bash
cd selinux
sudo ./install-selinux.sh
```

**What the policy module does**:
- Compiles and installs SELinux policy module
- Allows `linmond` to use eBPF for system monitoring
- Required only if `restorecon` is not sufficient

**Check for SELinux denials**:
```bash
ausearch -m avc -ts recent | grep linmond

# Alternative:
sudo journalctl -t audit | grep linmond
```

**Common denial: eBPF loading blocked**:
```bash
# If you see "bpf denied" in audit logs:
# 1. Verify daemon is running with correct binary
ls -Z /usr/local/sbin/linmond
# 2. Check if binary has executable context (bin_t)
# 3. If not, run: sudo restorecon -v /usr/local/sbin/linmond
```

## Post-Installation

### 1. Configure LinMon

The installer attempts to set the immutable flag on the live configuration.
Stage a separate, root-owned candidate first. Run the blocks in the same shell.
For a profile change set `source_file=examples/configs/server.conf` instead.

```bash
config=/etc/linmon/linmon.conf
source_file=$config
sudo install -o root -g linmon -m 0640 "$source_file" "$config.new"
sudoedit "$config.new"
sudo /usr/local/sbin/linmond --check-config -c "$config.new"
```

Only proceed if validation succeeds. The following block checks the candidate
again, keeps a backup and restores the original immutable setting. If
`lsattr` is unsupported, check the filesystem's protection mechanism first.

```bash
(
    set -e
    sudo /usr/local/sbin/linmond --check-config -c "$config.new"
    sudo cp -p "$config" "$config.bak"
    attrs=$(sudo lsattr -d "$config")
    if [[ ${attrs%% *} == *i* ]]; then
        sudo chattr -i "$config"
        trap 'sudo chattr +i "$config"' EXIT
    fi
    sudo mv -f "$config.new" "$config"
)
```

After a successful replacement, [reload and verify](#5-reload-configuration).
Changing the rotation mechanism also requires updating the external rule.
Restart the daemon for startup-only settings such as `retain_sys_ptrace`.

**Key settings to review**:
```ini
# Choose the minimum UID independently of the TTY filter.
min_uid = 0          # 0 = all users, 1000 = include UIDs 1000 and above

# Capture command-line arguments?
capture_cmdline = true

# Hash binaries for integrity monitoring?
hash_binaries = true

# Verify package ownership (requires dpkg/rpm)?
verify_packages = false

# Built-in log rotation?
log_rotate = true
log_rotate_size = 100M
log_rotate_count = 10
```

See `linmon.conf.example` for detailed option descriptions.

### 2. Enable and Start Service

```bash
# Enable service to start on boot
sudo systemctl enable linmond

# Start service now
sudo systemctl start linmond

# Check status
sudo systemctl status linmond
```

### 3. Verify Installation

**Check daemon is running**:
```bash
sudo systemctl status linmond
# Should show "active (running)"
```

**Check BPF programs are loaded**:
```bash
sudo journalctl -b -u linmond --no-pager | grep -E "bpf_attach|monitoring started"
```

**Generate test activity and check logs**:
```bash
# Generate some activity
ls /tmp
ps aux | head

# Check logs (wait a few seconds)
sudo tail -10 /var/log/linmon/events.json

# Or follow in real-time with jq
sudo tail -F /var/log/linmon/events.json | jq
```

**Check systemd logs for errors**:
```bash
sudo journalctl -u linmond -n 50 --no-pager
```

### 4. Test Log Rotation

With built-in rotation (`log_rotate = true`, the default):
```bash
# Monitor rotation (happens when file reaches log_rotate_size)
ls -lh /var/log/linmon/
```

If you have a customized external rule, disable it before enabling built-in
rotation so the same files are not rotated twice.

### 5. Reload Configuration

After [validating and installing the candidate](#1-configure-linmon), reload the running service.

```bash
# Reload (sends SIGHUP to daemon)
sudo systemctl reload linmond

# Verify reload
sudo journalctl -u linmond | tail -5
```

## Uninstallation

### Method 1: Using Makefile

```bash
sudo make uninstall
```

**What this does**:
- Stops and disables systemd service
- Removes binary (`/usr/local/sbin/linmond`)
- Removes systemd service file
- Removes `/etc/logrotate.d/linmond`
- Runs `systemctl daemon-reload`

**Note**: Does NOT remove logs, cache, or config. Remove manually if needed:
```bash
sudo rm -rf /var/log/linmon
sudo rm -rf /var/cache/linmon
sudo rm -rf /etc/linmon
```

### Method 2: Manual Uninstallation

```bash
# Stop and disable service
sudo systemctl stop linmond
sudo systemctl disable linmond

# Clear installer protection where applicable
sudo chattr -i /usr/local/sbin/linmond /etc/linmon/linmon.conf
sudo rm /usr/local/sbin/linmond
sudo rm /etc/systemd/system/linmond.service
# Only remove the rule if managed by LinMon
sudo rm -f /etc/logrotate.d/linmond

# Reload systemd
sudo systemctl daemon-reload

# Optional: Remove data directories
sudo rm -rf /var/log/linmon
sudo rm -rf /var/cache/linmon
sudo rm -rf /etc/linmon
```

### SELinux Cleanup (RHEL/Rocky)

If you installed the SELinux policy:
```bash
sudo semodule -r linmond
```

## Troubleshooting

### Build Issues

**Problem**: `make` fails with "bpftool not found"

**Solution**:
```bash
# Ubuntu
sudo apt-get install linux-tools-generic
which bpftool  # Should show /usr/lib/linux-tools/.../bpftool

# RHEL/Rocky
sudo dnf install bpftool
which bpftool  # Should show /usr/sbin/bpftool or /usr/bin/bpftool
```

**Problem**: "BTF: .tmp_vmlinux.btf: pahole (pahole) is not available"

**Solution**: Your kernel doesn't have BTF support. Upgrade to a newer kernel or use a distribution with BTF enabled (Ubuntu 20.04+, RHEL 9+).

**Problem**: `libbpf` not found

**Solution**:
```bash
# Ubuntu
sudo apt-get install libbpf-dev

# RHEL/Rocky (may need CRB repo)
sudo dnf config-manager --set-enabled crb
sudo dnf install libbpf-devel
```

### Runtime Issues

**Problem**: Daemon fails to start with "Permission denied"

**Solution**: Check if you're running as root:
```bash
sudo systemctl start linmond
```

**Problem**: "Failed to increase RLIMIT_MEMLOCK"

**Solution**: This requires root/CAP_SYS_RESOURCE. Make sure systemd service has:
```ini
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_FOWNER CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_SYS_PTRACE
```

**Problem**: No events logged

**Solutions**:
1. Check UID filtering:
   ```bash
   id  # Your UID should be >= min_uid in config
   grep min_uid /etc/linmon/linmon.conf
   ```

2. Check monitoring is enabled:
   ```bash
   grep "monitor_processes\|monitor_tcp" /etc/linmon/linmon.conf
   ```

3. Generate test activity:
   ```bash
   ls /tmp
   sleep 1
   sudo tail /var/log/linmon/events.json
   ```

**Problem**: SELinux denials (RHEL/Rocky)

**Solution**:
```bash
# Check for denials
ausearch -m avc -ts recent | grep linmond

# Install SELinux policy
cd selinux
sudo ./install-selinux.sh

# If still denied, generate custom policy
ausearch -m avc -ts recent | audit2allow -M linmond_extra
sudo semodule -i linmond_extra.pp
```

### Performance Issues

**Problem**: High CPU usage

**Solutions**:
1. Check event rate:
   ```bash
   sudo tail -f /var/log/linmon/events.json | pv -l -i 1 > /dev/null
   ```

2. Reduce noise with filters:
   ```bash
   # Follow the candidate validation procedure in section 1 before reloading.
   # Add: ignore_processes = chrome,firefox,systemd
   # Or: min_uid = 1000  # Ignore system users
   sudo systemctl reload linmond
   ```

3. Disable expensive features:
   ```bash
   # In config:
   hash_binaries = false
   verify_packages = false
   ```

**Problem**: Large log files

**Solutions**:
1. Enable log rotation:
   ```bash
   log_rotate = true
   log_rotate_size = 50M
   log_rotate_count = 5
   ```

2. Add more aggressive filters:
   ```bash
   ignore_processes = browser,editor,ide
   ignore_file_paths = /tmp/,/proc/,/sys/
   ```

## Additional Resources

- **[README.md](README.md)**: Overview and quick start
- **[MONITORING.md](MONITORING.md)**: Query examples and monitoring guides
- **[SECURITY.md](SECURITY.md)**: Security architecture and hardening
- **[CLAUDE.md](CLAUDE.md)**: Development guide and architecture details
- **[linmon.conf.example](linmon.conf.example)**: Full configuration reference

## Support

For issues and questions:
- GitHub Issues: https://github.com/espegro/linmon/issues
- Check existing documentation above
- Search closed issues for solutions
