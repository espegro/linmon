// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Espen Grøndahl <espegro@usit.uio.no>
// Configuration management implementation

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <limits.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <stdint.h>
#include "../bpf/common.h"

#include "config.h"
#include "utils.h"

int parse_cidr(const char *cidr, struct network_cidr *out)
{
    char buf[64], *slash, *end;
    struct in_addr addr;
    unsigned long prefix;
    uint32_t mask;
    if (!cidr || !out || strlen(cidr) >= sizeof(buf)) return -EINVAL;
    strcpy(buf, cidr);
    slash = strchr(buf, '/');
    if (!slash || slash == buf || strchr(slash + 1, '/')) return -EINVAL;
    *slash++ = '\0';
    if (!isdigit((unsigned char)*slash)) return -EINVAL;
    errno = 0;
    prefix = strtoul(slash, &end, 10);
    if (errno || end == slash || *end || prefix > 32) return -EINVAL;
    if (inet_pton(AF_INET, buf, &addr) != 1) return -EINVAL;
    mask = prefix == 0 ? 0U : htonl(UINT32_MAX << (32 - prefix));
    out->mask = mask;
    out->addr = addr.s_addr & mask;
    return 0;
}

static char *trim(char *s)
{
    char *end;
    while (isspace((unsigned char)*s)) s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) *--end = '\0';
    return s;
}

// Validate each entry while compacting the list in place.
static int normalize_cidrs(char *list)
{
    unsigned int count = 0;
    char *dst = list;
    char *token;
    while ((token = strsep(&list, ",")) != NULL) {
        struct network_cidr block;
        token = trim(token);
        if (++count > MAX_NETWORK_CIDRS || parse_cidr(token, &block))
            return -EINVAL;
        if (count > 1)
            *dst++ = ',';
        size_t len = strlen(token);
        memmove(dst, token, len);
        dst += len;
    }
    *dst = '\0';
    return 0;
}

static int parse_bool_value(const char *value, bool *result)
{
    if (strcmp(value, "true") == 0) {
        *result = true;
        return 0;
    }
    if (strcmp(value, "false") == 0) {
        *result = false;
        return 0;
    }
    return -EINVAL;
}

#define PARSE_BOOL_FIELD(field) do {                                      \
    bool parsed_value;                                                    \
    if (parse_bool_value(value, &parsed_value) != 0) {                    \
        fprintf(stderr, "Invalid boolean for %s on line %u: %s "         \
                        "(expected true or false)\n",                    \
                key, line_number, value);                                \
        parse_error = -EINVAL;                                            \
        goto out;                                                         \
    }                                                                     \
    config->field = parsed_value;                                         \
} while (0)

// Default configuration
static void set_defaults(struct linmon_config *config)
{
    config->log_file = NULL;
    config->log_to_syslog = false;
    config->allow_degraded_monitoring = true;
    config->retain_sys_ptrace = true;

    // Built-in log rotation defaults
    config->log_rotate = true;                  // On by default
    config->log_rotate_size = 100 * 1024 * 1024; // 100MB
    config->log_rotate_count = 10;              // Keep 10 files

    config->monitor_processes = true;
    config->monitor_process_exit = true;  // Default: log exit events
    config->monitor_files = false;
    config->monitor_tcp = true;
    config->monitor_udp = false;  // Default: off (can be very noisy)
    config->monitor_vsock = false;  // Default: off (VM/container communication)
    config->verbosity = 1;
    config->min_uid = 0;          // Default: monitor all users including root
    config->max_uid = UID_NO_LIMIT;  // Explicit sentinel: no upper limit (not magic 0)
    config->require_tty = false;       // Default: log all processes (GUI + terminal)
    config->ignore_threads = false;    // Default: log both processes and threads
    config->capture_cmdline = true;
    config->redact_sensitive = true;
    config->resolve_usernames = true;       // Default: resolve UIDs
    config->hash_binaries = true;           // Default: hash for security monitoring
    config->verify_packages = false;        // Default: off (requires dpkg/rpm)
    config->capture_container_metadata = true;  // Default: on (parse container ID from cgroups)

    // Cache settings
    config->hash_cache_file = NULL;    // Use default path
    config->hash_cache_size = 10000;   // Default: 10k entries
    config->pkg_cache_file = NULL;     // Use default path
    config->pkg_cache_size = 10000;    // Default: 10k entries
    config->cache_save_interval = 5;   // Default: save every 5 minutes
    config->checkpoint_interval = 30;  // Default: checkpoint every 30 minutes

    // Authentication integrity monitoring
    config->monitor_auth_integrity = true;   // Default: enabled
    config->auth_integrity_interval = 30;    // Default: check every 30 minutes

    config->ignore_processes = NULL;
    config->only_processes = NULL;
    config->ignore_networks = NULL;
    config->ignore_file_paths = NULL;
    // Security monitoring defaults (opt-in, disabled by default)
    config->monitor_ptrace = false;
    config->monitor_modules = false;
    config->monitor_memfd = false;
    config->monitor_bind = false;
    config->monitor_unshare = false;
    config->monitor_execveat = false;
    config->monitor_bpf = false;
    config->monitor_cred_read = true;   // Default: on (low noise, high value)
    config->monitor_ldpreload = true;   // Default: on (critical detection)
    config->monitor_persistence = false; // Default: off (opt-in)
    config->monitor_suid = false;       // Default: off (opt-in)
    config->monitor_cred_write = true;  // Default: on (critical detection)
    config->monitor_log_tamper = true;  // Default: on (critical detection)
    config->monitor_raw_disk_access = true;  // Default: on (critical detection)
}

// Load and validate configuration from file
//
// SECURITY DESIGN:
// This function is security-critical because it controls daemon behavior and must
// prevent configuration-based attacks. Security measures implemented:
//
// 1. FILE PERMISSION VALIDATION:
//    - ABORT if world-writable (ANY user could modify config)
//    - ABORT if not root-owned (untrusted user owns config)
//    - ABORT if group-writable (group members could modify)
//    Rationale: Config controls security monitoring - compromised config = blind daemon
//
// 2. PATH TRAVERSAL PREVENTION:
//    - log_file must be absolute path (prevents relative path tricks)
//    - log_file cannot contain ".." (prevents directory traversal)
//    Example attack: log_file = "../../../tmp/fake.log" → writes to /tmp instead of /var/log
//
// 3. BOUNDS VALIDATION:
//    - UID ranges checked for overflow (strtoul validates, ULONG_MAX checked)
//    - Size limits validated (min/max ranges enforced)
//    - Integer overflow protection on multipliers (K/M/G suffixes)
//
// PARSING FORMAT:
// Simple key-value pairs: "key = value"
// - Lines starting with # are comments
// - Whitespace around = is optional
// - No quotes needed for strings
// - Boolean values: "true" or "false" (case-sensitive)
// - Numeric values: integers, optional K/M/G suffix for sizes
//
// Returns: 0 on success, -errno on error
//          -ENOENT if file not found
//          -EPERM if file has insecure permissions
int load_config(struct linmon_config *config, const char *config_file)
{
    FILE *fp;
    char line[512];  // Room for 16 full IPv4 CIDRs and separators.
    struct stat st;
    unsigned int line_number = 0;
    int parse_error = 0;

    set_defaults(config);

    // SECURITY: Check config file permissions BEFORE opening
    // This prevents TOCTOU race (check-then-open) but we accept the risk since
    // an attacker who can modify config can already compromise the system.
    // Test builds may skip root ownership checks for temporary fixtures.  Never
    // let an environment variable weaken validation in a production binary.
#ifdef LINMON_TEST_BUILD
    bool test_mode = getenv("LINMON_TEST_MODE") != NULL;
#else
    const bool test_mode = false;
#endif

    fp = safe_fopen_readonly(config_file, &st);
    if (!fp) {
        return -errno;
    }

    if (!S_ISREG(st.st_mode)) {
        fclose(fp);
        fprintf(stderr, "CRITICAL: Config path is not a regular file: %s\n", config_file);
        return -EPERM;
    }

    // CRITICAL: Abort if world-writable (any user could modify config)
    if (st.st_mode & S_IWOTH) {
        fclose(fp);
        fprintf(stderr, "CRITICAL: Config file is world-writable: %s\n", config_file);
        return -EPERM;  // Permission denied - refuse to use insecure config
    }

    if (!test_mode) {
        // CRITICAL: Abort if not root-owned
        // Config is read before privilege drop and can control log file path,
        // which is opened/chmod'd as root. Non-root ownership is privilege escalation vector.
        if (st.st_uid != 0) {
            fclose(fp);
            fprintf(stderr, "CRITICAL: Config file not owned by root (uid=%d): %s\n",
                    st.st_uid, config_file);
            fprintf(stderr, "Fix with: chown root:linmon %s\n", config_file);
            return -EPERM;
        }

        // CRITICAL: Abort if group-writable
        // Group-writable config allows any group member to modify settings.
        // Since config controls log file path and is read as root, this is unsafe.
        if (st.st_mode & S_IWGRP) {
            fclose(fp);
            fprintf(stderr, "CRITICAL: Config file is group-writable: %s\n", config_file);
            fprintf(stderr, "Fix with: chmod 0640 %s\n", config_file);
            return -EPERM;
        }
    }

    // Parse config file line by line
    // Format: key = value, with optional surrounding whitespace.
    while (fgets(line, sizeof(line), fp)) {
        line_number++;
        // Reject overlong lines instead of silently parsing a truncated prefix.
        if (!strchr(line, '\n') && !feof(fp)) {
            fprintf(stderr, "Configuration line %u is too long\n", line_number);
            parse_error = -EINVAL;
            goto out;
        }
        char *whole = trim(line);
        if (*whole == '#' || *whole == '\0')
            continue;
        char *equals = strchr(whole, '=');
        if (!equals) {
            fprintf(stderr, "Malformed configuration line %u\n", line_number);
            parse_error = -EINVAL;
            goto out;
        }
        *equals++ = '\0';
        char *key = trim(whole), *value = trim(equals);
        for (char *c = value; *c; c++) {
            if (*c == '#' && (c == value || isspace((unsigned char)c[-1]))) {
                *c = '\0';
                value = trim(value);
                break;
            }
        }
        if (!*key || strlen(key) > 63 ||
            (strcmp(key, "ignore_networks") != 0 && strlen(value) > 191)) {
            fprintf(stderr, "Invalid key or overlong value on line %u\n", line_number);
            parse_error = -EINVAL;
            goto out;
        }

        if (strcmp(key, "log_file") == 0) {
            // SECURITY: Validate log file path to prevent path traversal attacks
            //
            // Attack scenario: Attacker modifies config to write logs to /tmp or /dev/null,
            // bypassing monitoring or filling disk. Path validation prevents:
            // - Relative paths: "../../tmp/fake.log" → must be absolute
            // - Directory traversal: "/var/log/../../tmp/fake.log" → reject ".."
            // - Symlink attacks: Not prevented here (would need realpath() check)
            //
            // Why absolute path required:
            // Daemon may change working directory, so relative paths are ambiguous
            if (value[0] != '/') {
                fprintf(stderr, "Security: log_file must be absolute path: %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            // Why ".." rejected:
            // Prevents directory traversal even with absolute paths
            // Example: /var/log/linmon/../../tmp/evil.log → /tmp/evil.log
            if (strstr(value, "..") != NULL) {
                fprintf(stderr, "Security: log_file cannot contain '..': %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->log_file = strdup(value);
            if (!config->log_file) {
                fprintf(stderr, "Error: Failed to allocate memory for log_file\n");
                fclose(fp);
                return -ENOMEM;
            }
        } else if (strcmp(key, "log_to_syslog") == 0) {
            PARSE_BOOL_FIELD(log_to_syslog);
        } else if (strcmp(key, "allow_degraded_monitoring") == 0) {
            PARSE_BOOL_FIELD(allow_degraded_monitoring);
        } else if (strcmp(key, "retain_sys_ptrace") == 0) {
            PARSE_BOOL_FIELD(retain_sys_ptrace);
        } else if (strcmp(key, "log_rotate") == 0) {
            PARSE_BOOL_FIELD(log_rotate);
        } else if (strcmp(key, "log_rotate_size") == 0) {
            char *end;
            errno = 0;
            unsigned long val = strtoul(value, &end, 10);
            unsigned long scale = 1;
            switch (tolower((unsigned char)*end)) {
            case 'k': scale = 1024UL; break;
            case 'm': scale = 1024UL * 1024; break;
            case 'g': scale = 1024UL * 1024 * 1024; break;
            case '\0': break;
            default: scale = 0; break;
            }
            if (errno || !isdigit((unsigned char)value[0]) || !scale ||
                (*end && end[1]) || val > ULONG_MAX / scale || val * scale < 1024 * 1024) {
                fprintf(stderr, "Invalid log_rotate_size on line %u (minimum 1M): %s\n",
                        line_number, value);
                parse_error = -EINVAL;
                goto out;
            }
            config->log_rotate_size = val * scale;
        } else if (strcmp(key, "log_rotate_count") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 1 || val > 100) {
                fprintf(stderr, "Invalid log_rotate_count (1-100): %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->log_rotate_count = (int)val;
        } else if (strcmp(key, "monitor_processes") == 0) {
            PARSE_BOOL_FIELD(monitor_processes);
        } else if (strcmp(key, "monitor_process_exit") == 0) {
            PARSE_BOOL_FIELD(monitor_process_exit);
        } else if (strcmp(key, "monitor_files") == 0) {
            PARSE_BOOL_FIELD(monitor_files);
        } else if (strcmp(key, "monitor_tcp") == 0) {
            PARSE_BOOL_FIELD(monitor_tcp);
        } else if (strcmp(key, "monitor_udp") == 0) {
            PARSE_BOOL_FIELD(monitor_udp);
        } else if (strcmp(key, "monitor_vsock") == 0) {
            PARSE_BOOL_FIELD(monitor_vsock);
        } else if (strcmp(key, "monitor_network") == 0) {
            // Legacy support: monitor_network sets both TCP and UDP
            bool parsed_value;
            if (parse_bool_value(value, &parsed_value) != 0) {
                fprintf(stderr, "Invalid boolean for %s on line %u: %s (expected true or false)\n",
                        key, line_number, value);
                parse_error = -EINVAL;
                goto out;
            }
            config->monitor_tcp = parsed_value;
            config->monitor_udp = parsed_value;
        } else if (strcmp(key, "verbosity") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 0 || val > 2) {
                fprintf(stderr, "Invalid verbosity value: %s (must be 0-2)\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->verbosity = (int)val;
        } else if (strcmp(key, "min_uid") == 0) {
            // Parse UID with overflow protection
            //
            // SECURITY: UID parsing must prevent integer overflow attacks
            // Example attack: min_uid = 4294967296 (2^32) wraps to 0 on 32-bit
            //
            // Protection:
            // 1. strtoul() returns ULONG_MAX on overflow (detected by endptr check)
            // 2. Explicit check: val > UINT_MAX rejects values exceeding UID range
            // 3. Safe cast: (unsigned int)val only after validation
            //
            // Why this matters:
            // If attacker sets min_uid > max_uid via overflow, eBPF filtering breaks
            char *endptr;
            unsigned long val = strtoul(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val > UINT_MAX) {
                fprintf(stderr, "Invalid min_uid value: %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->min_uid = (unsigned int)val;
        } else if (strcmp(key, "max_uid") == 0) {
            // Parse max_uid with same overflow protection as min_uid
            // See min_uid comment for detailed security rationale
            char *endptr;
            unsigned long val = strtoul(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val > UINT_MAX) {
                fprintf(stderr, "Invalid max_uid value: %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->max_uid = (unsigned int)val;
        } else if (strcmp(key, "require_tty") == 0) {
            PARSE_BOOL_FIELD(require_tty);
        } else if (strcmp(key, "ignore_threads") == 0) {
            PARSE_BOOL_FIELD(ignore_threads);
        } else if (strcmp(key, "capture_cmdline") == 0) {
            PARSE_BOOL_FIELD(capture_cmdline);
        } else if (strcmp(key, "redact_sensitive") == 0) {
            PARSE_BOOL_FIELD(redact_sensitive);
        } else if (strcmp(key, "resolve_usernames") == 0) {
            PARSE_BOOL_FIELD(resolve_usernames);
        } else if (strcmp(key, "hash_binaries") == 0) {
            PARSE_BOOL_FIELD(hash_binaries);
        } else if (strcmp(key, "verify_packages") == 0) {
            PARSE_BOOL_FIELD(verify_packages);
        } else if (strcmp(key, "capture_container_metadata") == 0) {
            PARSE_BOOL_FIELD(capture_container_metadata);
        } else if (strcmp(key, "pkg_cache_file") == 0) {
            // Validate cache file path
            if (value[0] != '/') {
                fprintf(stderr, "Security: pkg_cache_file must be absolute path: %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            if (strstr(value, "..") != NULL) {
                fprintf(stderr, "Security: pkg_cache_file cannot contain '..': %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->pkg_cache_file = strdup(value);
            if (!config->pkg_cache_file) {
                fprintf(stderr, "Error: Failed to allocate memory for pkg_cache_file\n");
                fclose(fp);
                return -ENOMEM;
            }
        } else if (strcmp(key, "pkg_cache_size") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 100 || val > 1000000) {
                fprintf(stderr, "Invalid pkg_cache_size (100-1000000): %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->pkg_cache_size = (int)val;
        } else if (strcmp(key, "hash_cache_file") == 0) {
            // Validate cache file path
            if (value[0] != '/') {
                fprintf(stderr, "Security: hash_cache_file must be absolute path: %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            if (strstr(value, "..") != NULL) {
                fprintf(stderr, "Security: hash_cache_file cannot contain '..': %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->hash_cache_file = strdup(value);
            if (!config->hash_cache_file) {
                fprintf(stderr, "Error: Failed to allocate memory for hash_cache_file\n");
                fclose(fp);
                return -ENOMEM;
            }
        } else if (strcmp(key, "hash_cache_size") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 100 || val > 1000000) {
                fprintf(stderr, "Invalid hash_cache_size (100-1000000): %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->hash_cache_size = (int)val;
        } else if (strcmp(key, "cache_save_interval") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 0 || val > 60) {
                fprintf(stderr, "Invalid cache_save_interval (0-60 minutes): %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->cache_save_interval = (int)val;
        } else if (strcmp(key, "checkpoint_interval") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 0 || val > 1440) {  // 0 to 1440 minutes (24 hours)
                fprintf(stderr, "Invalid checkpoint_interval (0-1440 minutes): %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->checkpoint_interval = (int)val;
        } else if (strcmp(key, "monitor_auth_integrity") == 0) {
            PARSE_BOOL_FIELD(monitor_auth_integrity);
        } else if (strcmp(key, "auth_integrity_interval") == 0) {
            char *endptr;
            long val = strtol(value, &endptr, 10);
            if (endptr == value || *endptr != '\0' || val < 0 || val > 1440) {  // 0 to 1440 minutes (24 hours)
                fprintf(stderr, "Invalid auth_integrity_interval (0-1440 minutes): %s\n", value);
                parse_error = -EINVAL;
                goto out;
            }
            config->auth_integrity_interval = (int)val;
        } else if (strcmp(key, "ignore_processes") == 0) {
            if (strlen(value) > 0) {
                config->ignore_processes = strdup(value);
                if (!config->ignore_processes) {
                    fprintf(stderr, "Error: Failed to allocate memory for ignore_processes\n");
                    fclose(fp);
                    return -ENOMEM;
                }
            }
        } else if (strcmp(key, "only_processes") == 0) {
            if (strlen(value) > 0) {
                config->only_processes = strdup(value);
                if (!config->only_processes) {
                    fprintf(stderr, "Error: Failed to allocate memory for only_processes\n");
                    fclose(fp);
                    return -ENOMEM;
                }
            }
        } else if (strcmp(key, "ignore_networks") == 0) {
            if (*value && normalize_cidrs(value)) {
                fprintf(stderr, "Invalid IPv4 CIDR list on line %u (maximum %d)\n",
                        line_number, MAX_NETWORK_CIDRS);
                parse_error = -EINVAL;
                goto out;
            }
            free(config->ignore_networks);
            config->ignore_networks = *value ? strdup(value) : NULL;
            if (*value && !config->ignore_networks) {
                parse_error = -ENOMEM;
                goto out;
            }
        } else if (strcmp(key, "ignore_file_paths") == 0) {
            if (strlen(value) > 0) {
                config->ignore_file_paths = strdup(value);
                if (!config->ignore_file_paths) {
                    fprintf(stderr, "Error: Failed to allocate memory for ignore_file_paths\n");
                    fclose(fp);
                    return -ENOMEM;
                }
            }
        // Security monitoring (MITRE ATT&CK detection)
        } else if (strcmp(key, "monitor_ptrace") == 0) {
            PARSE_BOOL_FIELD(monitor_ptrace);
        } else if (strcmp(key, "monitor_modules") == 0) {
            PARSE_BOOL_FIELD(monitor_modules);
        } else if (strcmp(key, "monitor_memfd") == 0) {
            PARSE_BOOL_FIELD(monitor_memfd);
        } else if (strcmp(key, "monitor_bind") == 0) {
            PARSE_BOOL_FIELD(monitor_bind);
        } else if (strcmp(key, "monitor_unshare") == 0) {
            PARSE_BOOL_FIELD(monitor_unshare);
        } else if (strcmp(key, "monitor_execveat") == 0) {
            PARSE_BOOL_FIELD(monitor_execveat);
        } else if (strcmp(key, "monitor_bpf") == 0) {
            PARSE_BOOL_FIELD(monitor_bpf);
        } else if (strcmp(key, "monitor_cred_read") == 0) {
            PARSE_BOOL_FIELD(monitor_cred_read);
        } else if (strcmp(key, "monitor_ldpreload") == 0) {
            PARSE_BOOL_FIELD(monitor_ldpreload);
        } else if (strcmp(key, "monitor_persistence") == 0) {
            PARSE_BOOL_FIELD(monitor_persistence);
        } else if (strcmp(key, "monitor_suid") == 0) {
            PARSE_BOOL_FIELD(monitor_suid);
        } else if (strcmp(key, "monitor_cred_write") == 0) {
            PARSE_BOOL_FIELD(monitor_cred_write);
        } else if (strcmp(key, "monitor_log_tamper") == 0) {
            PARSE_BOOL_FIELD(monitor_log_tamper);
        } else if (strcmp(key, "monitor_raw_disk_access") == 0) {
            PARSE_BOOL_FIELD(monitor_raw_disk_access);
        } else {
            fprintf(stderr, "Unknown configuration key on line %u: %s\n",
                    line_number, key);
            parse_error = -EINVAL;
            goto out;
        }
    }

    if (ferror(fp))
        parse_error = -EIO;
out:
    fclose(fp);
    if (parse_error != 0)
        free_config(config);
    return parse_error;
}

void free_config(struct linmon_config *config)
{
    if (config->log_file) {
        free(config->log_file);
        config->log_file = NULL;
    }
    if (config->ignore_processes) {
        free(config->ignore_processes);
        config->ignore_processes = NULL;
    }
    if (config->only_processes) {
        free(config->only_processes);
        config->only_processes = NULL;
    }
    if (config->ignore_networks) {
        free(config->ignore_networks);
        config->ignore_networks = NULL;
    }
    if (config->ignore_file_paths) {
        free(config->ignore_file_paths);
        config->ignore_file_paths = NULL;
    }
    if (config->pkg_cache_file) {
        free(config->pkg_cache_file);
        config->pkg_cache_file = NULL;
    }
    if (config->hash_cache_file) {
        free(config->hash_cache_file);
        config->hash_cache_file = NULL;
    }
}
