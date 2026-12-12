#!/bin/bash
set -euo pipefail

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
source "$repo_dir/log-rotation-install.sh"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
template="$repo_dir/linmond.logrotate"

# Built-in mode removes the exact legacy installer-managed rule.
managed="$tmpdir/managed"
install -m 0644 "$repo_dir/tests/fixtures/legacy-linmond.logrotate" "$managed"
linmon_configure_log_rotation internal "$managed" "$template"
test ! -e "$managed"

# It also removes a rule installed from the current template.
managed_current="$tmpdir/managed-current"
install -m 0644 "$template" "$managed_current"
linmon_configure_log_rotation internal "$managed_current" "$template"
test ! -e "$managed_current"

# Built-in mode preserves a customized rule.
custom="$tmpdir/custom"
printf 'custom rule\n' > "$custom"
linmon_configure_log_rotation internal "$custom" "$template"
test "$(cat "$custom")" = 'custom rule'

# External mode installs the packaged rule when none exists.
new_rule="$tmpdir/new-rule"
linmon_configure_log_rotation external "$new_rule" "$template"
cmp "$template" "$new_rule"

# External mode preserves a customized rule.
external_custom="$tmpdir/external-custom"
printf 'custom external rule\n' > "$external_custom"
linmon_configure_log_rotation external "$external_custom" "$template"
test "$(cat "$external_custom")" = 'custom external rule'

echo 'Log rotation installer tests passed'
