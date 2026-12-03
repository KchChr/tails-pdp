#!/usr/bin/env bash

# Reproducible checks for the entire prototype.
#
# Rust checks run with the invoking user's permissions. The script uses sudo
# to obtain root privileges for the kernel, attach, enforcement, and evaluation
# scenarios. These tests temporarily modify pinned maps under /sys/fs/bpf/tails-pdp.
# Run them only on the dedicated Linux test system.

# -E inherits the ERR trap in functions, and -e exits on the first error.
# -u treats unset variables as errors, and pipefail exposes pipeline failures.
set -Eeuo pipefail

# Always work from the repository root, regardless of the starting directory.
readonly PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$PROJECT_ROOT"

# A separate run directory protects previous evidence. The outer process
# waits for tee to finish writing the log before returning.
if [[ "${TAILS_PDP_TEST_LOGGED:-0}" != 1 ]]; then
    mkdir -p "$PROJECT_ROOT/test-results"
    TAILS_PDP_TEST_RESULTS_DIR="$(mktemp -d "$PROJECT_ROOT/test-results/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
    export TAILS_PDP_TEST_RESULTS_DIR
    {
        printf 'Started (UTC): %s\n' "$(date -u +%FT%TZ)"
        printf 'Commit: %s\n' "$(git rev-parse HEAD)"
        printf 'System: %s\n' "$(uname -a)"
        printf '\nWorking tree:\n'
        git status --short
    } >"$TAILS_PDP_TEST_RESULTS_DIR/metadata.txt"
    git diff HEAD -- >"$TAILS_PDP_TEST_RESULTS_DIR/source.diff"
    printf 'step\texit_status\n' >"$TAILS_PDP_TEST_RESULTS_DIR/steps.tsv"

    set +e
    TAILS_PDP_TEST_LOGGED=1 bash "$PROJECT_ROOT/scripts/test.sh" "$@" 2>&1 \
        | tee "$TAILS_PDP_TEST_RESULTS_DIR/console.log"
    pipeline_status=("${PIPESTATUS[@]}")
    set -e
    status="${pipeline_status[0]}"
    # A failed attempt to write the log must also fail the run.
    if [[ "$status" -eq 0 && "${pipeline_status[1]}" -ne 0 ]]; then
        status="${pipeline_status[1]}"
    fi
    printf '%s\n' "$status" >"$TAILS_PDP_TEST_RESULTS_DIR/exit-status.txt"
    {
        printf '\nExitstatus: %s\n' "$status"
        printf 'Ergebnisse und Konsolenmitschnitt: %s\n' "$TAILS_PDP_TEST_RESULTS_DIR"
    } | tee -a "$TAILS_PDP_TEST_RESULTS_DIR/console.log"
    printf 'Finished (UTC): %s\n' "$(date -u +%FT%TZ)" >>"$TAILS_PDP_TEST_RESULTS_DIR/metadata.txt"
    exit "$status"
fi

printf 'Ergebnisverzeichnis: %s\n' "$TAILS_PDP_TEST_RESULTS_DIR"

# Aya and the userspace components use Linux-specific APIs. Run the full
# suite on the Linux target system.
if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Fehler: Die vollständige tails-pdp Testsuite benötigt Linux." >&2
    exit 1
fi

readonly -a WORKSPACE_PACKAGES=(
    tails-pdp
    tails-pdp-admintool
    tails-pdp-attribute-loader
    tails-pdp-common
    tails-pdp-policy-loader
    tails-pdp-userspace-common
    tails-pdp-userspace-pep
)

# scripts/tests/test-e2e.sh already runs E2E-11 through E2E-19. This list
# contains only the remaining privileged evaluation scenarios.
readonly -a EVALUATION_SCENARIOS=(
    COMP-04
    CHAR-01
    RACE-01
    PERF-01
    PERF-02
    PERF-03
    LOAD-01
    STAB-01
)

# Explicit --package arguments keep Cargo from running the no_std eBPF crate
# as a userspace test. The eBPF crate is built for BPF later by build.rs.
package_arguments=()
for package in "${WORKSPACE_PACKAGES[@]}"; do
    package_arguments+=(--package "$package")
done

run_step() {
    local description="$1"
    shift

    echo
    echo "==> $description"
    local status=0
    "$@" || status=$?
    printf '%s\t%s\n' "$description" "$status" >>"$TAILS_PDP_TEST_RESULTS_DIR/steps.tsv"
    return "$status"
}

run_privileged_step() {
    local description="$1"
    shift

    if [[ "${EUID}" -eq 0 ]]; then
        run_step "$description" "$@"
    else
        run_step "$description" \
            sudo --preserve-env=TAILS_PDP_BIN,ADM_TOOL_BIN,E2E_TIMEOUT_SECONDS,EVAL_TIMEOUT,EVAL_REPEATS,EVAL_STAB_CYCLES,TAILS_PDP_TEST_RESULTS_DIR,DEMO_TIMEOUT_SECONDS,DEMO_TEST_TIMEOUT_SECONDS,NIX_PATH \
            "$@"
    fi
}

if [[ "${EUID}" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    echo "Fehler: Für die privilegierten Systemtests wird sudo benötigt." >&2
    exit 1
fi

# Check formatting without modifying files.
run_step "Formatierung prüfen" \
    cargo fmt --all -- --check

run_step "Atomare Konfigurationsveröffentlichung prüfen" \
    bash "$PROJECT_ROOT/scripts/tests/test-publish-config.sh"

run_step "Demo-Skripte syntaktisch prüfen" \
    bash -c 'for script; do bash -n "$script" || exit; done' bash \
    "$PROJECT_ROOT/scripts/demo.sh" "$PROJECT_ROOT/scripts/demo/runner.sh" \
    "$PROJECT_ROOT/scripts/demo/chapters.sh" \
    "$PROJECT_ROOT/scripts/demo/dependencies.sh" "$PROJECT_ROOT/scripts/demo/build.sh" \
    "$PROJECT_ROOT/scripts/demo/pane.sh" "$PROJECT_ROOT/scripts/demo/fd-observer.sh" \
    "$PROJECT_ROOT/scripts/demo/time-observer.sh" "$PROJECT_ROOT"/scripts/demo/cases/*.sh

run_step "Demo-Start, Isolation und Syscall-Helfer prüfen" \
    env PYTHONDONTWRITEBYTECODE=1 python3 "$PROJECT_ROOT/scripts/tests/test_demo.py"

# `.cargo/config.toml` configures `sudo -E` as the global runner. Unit tests
# need no privileges and should leave no root-owned artifacts, so this step
# uses `env` instead. --locked keeps the test run from changing Cargo.lock
# or the resolved dependency versions.
run_step "Alle automatisierten Unit- und Komponententests ausführen" \
    cargo test --locked "${package_arguments[@]}" --all-targets \
    --config 'target."cfg(all())".runner="env"'

# Checks rejection of incomplete measurements and measurements contaminated by residual events.
run_step "PERF-03-Messauswertung prüfen" \
    env PYTHONDONTWRITEBYTECODE=1 python3 "$PROJECT_ROOT/scripts/tests/evaluation/test_perf03.py"

# Clippy checks production, test, and binary targets. -D warnings treats every warning as an error.
run_step "Clippy ohne Warnungen ausführen" \
    cargo clippy --locked "${package_arguments[@]}" --all-targets -- -D warnings

# Building the main program also builds the release eBPF object through
# tails-pdp/build.rs. This checks compilation for BPF. Kernel verifier checks require loading it.
run_step "Release-Binaries einschließlich eBPF-Objekt bauen" \
    cargo build --locked --release --bin tails-pdp --bin tails-pdp-admintool

# Runs E2E-01 through E2E-19. E2E-11 through E2E-19 each use an isolated runtime.
run_privileged_step "Alle privilegierten End-to-End-Tests ausführen" \
    bash "$PROJECT_ROOT/scripts/tests/test-e2e.sh"

# Adds real map, boundary, performance, load, and stability checks to the end-to-end suite.
run_privileged_step "Ergänzende Evaluationsszenarien ausführen" \
    bash "$PROJECT_ROOT/scripts/tests/test-evaluation.sh" "${EVALUATION_SCENARIOS[@]}"

run_privileged_step "Vollständige tmux-Demo automatisch vorführen und prüfen" \
    env "PATH=$PATH" PYTHONDONTWRITEBYTECODE=1 python3 "$PROJECT_ROOT/scripts/tests/test_demo_live.py"

echo
echo "Alle automatisierten Tests, Qualitätsprüfungen und Evaluationsszenarien waren erfolgreich."
