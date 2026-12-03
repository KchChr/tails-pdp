#!/usr/bin/env bash
# Test-ID: E2E-08
set -Eeuo pipefail

readonly SCENARIO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCENARIO_DIR/lib.sh"
require_e2e_environment

step "[E2E-08] Ungültiges Update lässt die letzte gültige Generation aktiv"
install_policy "60-rollback" <<EOF
policy "e2e rollback deny"
deny
    action == "file_open";
    resource.path == "$TARGET_FILE";
EOF
wait_for_access deny "gültige Rollback-Ausgangspolicy"

# The missing semicolon makes the update invalid. The previously active deny
# generation must stay in effect, and the runtime must keep running.
install_policy "60-rollback" <<EOF
policy "e2e rollback invalid"
deny
    action == "file_open"
    resource.path == "$TARGET_FILE";
EOF
wait_for_log "previous generation remains active" "Rollback nach ungültiger Policy"
wait_for_access deny "letzte gültige Generation nach Parserfehler"
remove_policy_and_wait "60-rollback"
wait_for_access allow "Entfernen des ungültigen Policy-Stands"
