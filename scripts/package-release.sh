#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
output=${1:?Usage: scripts/package-release.sh OUTPUT.tar.gz}
binary=${2:-build/linmond}
test -x "$binary"
tar -czf "$output" install.sh log-rotation-install.sh linmon.conf linmon.conf.example \
    linmond.service linmond.logrotate README.md INSTALL.md MONITORING.md LICENSE \
    examples/configs extras SECURITY.md CLAUDE.md selinux -C "$(dirname "$binary")" linmond
