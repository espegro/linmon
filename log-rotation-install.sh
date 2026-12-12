#!/bin/bash

# SHA-256 of the previous installer-managed /etc/logrotate.d/linmond file.
# The original installed rule is in tests/fixtures/legacy-linmond.logrotate.
LINMON_LEGACY_LOGROTATE_SHA256=b9477ef6fda53b8a5eccee2d2cc283097f3d765a5cfb394463be381c906a41f8

linmon_configure_log_rotation() {
    local mode=$1 rule_path=$2 template_path=$3
    local current_hash

    case "$mode" in
        internal|external) ;;
        *) echo "Unknown log rotation mode: $mode" >&2; return 2 ;;
    esac

    if [ "$mode" = internal ]; then
        if [ ! -f "$rule_path" ]; then
            echo "Using linmond built-in log rotation"
            return 0
        fi

        current_hash=$(sha256sum "$rule_path" | awk '{print $1}')
        if [ "$current_hash" = "$LINMON_LEGACY_LOGROTATE_SHA256" ] || cmp -s "$rule_path" "$template_path"; then
            rm -f "$rule_path"
            echo "Removed installer-managed external logrotate rule; using built-in rotation"
        else
            echo "Preserving customized $rule_path; disable it to avoid rotating LinMon logs twice" >&2
        fi
        return 0
    fi

    if [ ! -f "$rule_path" ]; then
        install -m 0644 "$template_path" "$rule_path"
        echo "Installed external logrotate rule because log_rotate=false"
    else
        echo "Preserving existing external logrotate rule"
    fi
}
