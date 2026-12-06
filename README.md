# tails-pdp

## Documentation

See the [documentation overview](docs/README.md) for the installation and programming
manuals, the Rustdoc reference, and the commands to generate and check API documentation.

## Prerequisites

1. Userspace Rust toolchain: the exact version in `nix-config/rust-toolchain` must be installed locally.
1. eBPF Rust toolchain: the exact version in `nix-config/ebpf-toolchain`, including `rust-src`, must be installed locally. The current Aya eBPF build still requires nightly; a Stable-only source build is not implemented. The Nix environment uses LLVM 21. `scripts/demo.sh` does not download or install toolchains.
1. (if cross-compiling to Intel/AMD Linux) rustup target: `rustup target add x86_64-unknown-linux-musl`
1. (if cross-compiling to ARM64 Linux) rustup target: `rustup target add aarch64-unknown-linux-musl`
1. (if cross-compiling) LLVM: (e.g.) `brew install llvm` (on macOS)
1. (if cross-compiling) C toolchain: (e.g.) [`brew install filosottile/musl-cross/musl-cross`](https://github.com/FiloSottile/homebrew-musl-cross) (on macOS)
1. bpf-linker 0.9.15 with LLVM 21 and its system libraries must be available locally for the demo build.

Cargo uses the checked-in `vendor/` sources with networking disabled. The demo
source build additionally uses `--frozen`. A regular checkout requires a
[prepared build environment](scripts/demo/README.md). The [demo ISO](demo/README.md)
already includes the build tools.

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
cargo run --locked --release --bin tails-pdp
```

Cargo build scripts are used to automatically build the eBPF correctly and include it in the
program.

## Running On The Target System

The repository contains a simple helper script for the target machine:

```shell
./scripts/run.sh
```

This currently does:

```shell
cargo build --locked --bin tails-pdp-admintool --release
cargo run --locked --bin tails-pdp --release
```

The helper runs from the repository root regardless of the calling directory. Update the
checkout separately with `git pull` when needed.

## Tests

Run the complete test and evaluation chain on the dedicated Linux target with:

```shell
./scripts/test.sh
```

The script runs formatting, unit tests, demo regression checks, Clippy, and the release build first.
It then requests root privileges for the verifier, LSM attach, enforcement, performance, capacity,
stability tests, and a complete automatic tmux demo under a pseudoterminal.
Each invocation creates `test-results/<UTC timestamp>-<unique suffix>/` in the repository:

- `console.log`: combined standard output and standard error from the complete chain.
- `steps.tsv` and `exit-status.txt`: executed steps and their exit statuses, including failures.
- `metadata.txt` and `source.diff`: timestamps, commit, system, working-tree status and tracked changes.
- `e2e-shared/` and `evaluation/`: E2E fixtures, runtime logs, scenario reports and raw measurements.
- `demo/`: live-demo report, terminal recording and a copy of the complete demo fixture.

Results remain available after a failed run. E2E and evaluation fixture paths stay under `/tmp`
during execution and are copied afterwards, preserving the path lengths used by those tests.
The demo uses repository-local configuration directories and `demo/files/`, temporarily backs up
their previous contents and restores them afterwards. Logs remain under `demo/runs/` and are
also copied into the test report. Retain the complete run
directory when using its results as evidence for the thesis.
The individual privileged runners remain available for targeted repetitions:

```shell
sudo ./scripts/tests/test-e2e.sh
```

Run the additional functional, FD, performance, capacity, and stability scenarios
on the same dedicated target after building the release binaries:

```shell
sudo ./scripts/tests/test-evaluation.sh
```

The full demo can also be tested separately after building the release binaries:

```shell
sudo env "PATH=$PATH" python3 scripts/tests/test_demo_live.py
```

This runs `scripts/demo.sh --auto` with real tmux and kernel enforcement, checks completion and
preservation of existing host pins, and archives failures as well as successful runs. The default
overall timeout is 300 seconds (`DEMO_TEST_TIMEOUT_SECONDS`). See the
[demo documentation](scripts/demo/README.md) for dependencies and individual chapters.

Individual IDs can be appended, for example `E2E-12 PERF-02`. Each scenario has its own Bash file;
`sudo ./scripts/tests/test-e2e.sh` runs E2E-01 through E2E-19. The runner preserves
all results and logs and returns a failure status for unmet expectations. See
[execution details](scripts/tests/evaluation/README.md) and the
[archived evaluation run](eval-tails-pdp/README.md) for the preserved run and its checksums.

The end-to-end test temporarily owns `/sys/fs/bpf/tails-pdp` and therefore refuses to run while
another `tails-pdp` process is active. It must not be used on a production host.

If pinned map layouts changed, remove the stale maps once before restarting:

```shell
sudo ./scripts/remove-maps.sh
```

## Admin Tool

Policies are no longer loaded through `tails-pdp-admintool`.

The runtime resolves `policies/` and `attributes/` relative to its working
directory. The userspace policy loader:

- loads all `.policy` files from `./policies` on startup
- watches atomic publications and removals with inotify, without a debounce timer
- translates the full directory contents into kernel-compatible map entries on change
- writes the validated policies to the inactive bank and then activates that bank
- keeps the last successfully applied policy generation if a changed file cannot be parsed or
  translated
- excludes deleted `.policy` files from the next active generation

Only files ending in `.policy` are loaded. The `examples/` directory is not loaded automatically.

## Policy Files

Each file contains exactly one ASBAC policy document:

```sapl
policy "deny cat on /home/hntr/test.txt for uid 1000"
deny
    action == "file_open";
    subject.uid == 1000;
    command == "cat";
    resource.path == "/home/hntr/test.txt";
```

Supported concepts:

- `policy "name"`
- entitlement `permit` or `deny`
- one `action == "file_open"` condition
- simple conjunction by writing multiple semicolon-terminated statements
- optional `subject.uid`
- optional `file_open` fields: `command`, `resource.path`
- stream conditions per policy:
  `environment.time % N <op> VALUE`
  `environment.utc.hour <op> VALUE`
  `environment.utc.minute <op> VALUE`
  `environment.utc.second <op> VALUE`
  `system.<attribute> <op> VALUE`
  `subject.<attribute> <op> VALUE`
  `resource.<attribute> <op> VALUE`

Stream policies may use the same static hook filters as static policies. Example: a `file_open`
stream policy may combine `command == "cat"` and `resource.path == "/home/hntr/test.txt"` with
`system.defcon <= 2`.

`system.<attribute>`, `subject.<attribute>`, and `resource.<attribute>` read external attributes
from `attributes/`. `system.attributes` contains global attributes. `subjects/<uid>.attributes` contains
attributes for a concrete UID. `resources/<path>.attributes` contains attributes for a concrete file
resource, where `<path>` is the absolute resource path without the leading `/`, plus a `.attributes`
suffix. For example, `/home/hntr/test.txt` is described by
`resources/home/hntr/test.txt.attributes`. The userspace process watches these files and writes valid
changes to the pinned `ATTRIBUTES` and `ATTRIBUTE_GENERATION` eBPF maps.

Example:

```ini
# attributes/system.attributes
defcon = 3

# attributes/subjects/1000.attributes
position = "engineer"
clearance = 2

# attributes/resources/home/hntr/test.txt.attributes
clearanceLevel = 3
classification = "internal"
```

The policy condition `subject.position == "engineer"` is resolved against the current request UID.
The condition `system.defcon <= 3` is resolved against the global attributes in
`system.attributes`.
The condition `resource.classification == "internal"` is resolved against the opened file resource
using its device and inode identity.

Attribute updates are validated against the pinned map's actual capacity before
replacing the inactive bank. A rejected update keeps the active generation and
the runtime running; a later file change can retry. Initial loading errors still
prevent startup.

Not supported:

- `import`
- `schema`
- `var`
- `obligation`
- `advice`
- `transform`
- `or`
- more than four dynamic `system.*`/`subject.*`/`resource.*` attribute conditions per policy

Complex disjunctions are intentionally expressed by multiple files. Example: “deny before 08:00 and
from 16:00 onwards” is represented by two policies.

Example modulo-based stream policy:

```sapl
policy "permit file_open on /home/hntr/test.txt for uid 1000 when time modulo matches"
permit
    action == "file_open";
    subject.uid == 1000;
    resource.path == "/home/hntr/test.txt";
    environment.time % 10 < 5;
```

Example workflow:

```shell
bash scripts/publish-config.sh examples/10-file-open-static-deny-cat-test.policy policies/10-file-open-static-deny-cat-test.policy
bash scripts/publish-config.sh examples/13-file-open-stream-deny-before-08.policy policies/13-file-open-stream-deny-before-08.policy
bash scripts/publish-config.sh examples/14-file-open-stream-deny-after-16.policy policies/14-file-open-stream-deny-after-16.policy
```

After publication, the loader validates the new directory contents and activates the
prepared map generation asynchronously. Check the runtime log or `show-active` before
relying on the new decision; no fixed activation deadline is guaranteed.

Example DEFCON workflow:

```shell
bash scripts/publish-config.sh examples/15-file-open-stream-deny-defcon-le-2.policy policies/15-file-open-stream-deny-defcon-le-2.policy
printf 'defcon = 5\n' > /tmp/tails-pdp-prepared.attributes
bash scripts/publish-config.sh /tmp/tails-pdp-prepared.attributes attributes/system.attributes
```

Confirm both activations with `show-active` or the runtime log, then run
`cat /home/hntr/test.txt` as UID 1000. To test the deny condition, publish the next value:

```shell
printf 'defcon = 2\n' > /tmp/tails-pdp-prepared.attributes
bash scripts/publish-config.sh /tmp/tails-pdp-prepared.attributes attributes/system.attributes
```

Confirm the attribute activation before running `cat /home/hntr/test.txt` again.
With the example policy active, DEFCON `5` does not trigger the deny condition. DEFCON `2` does.
The policy also contains `command == "cat"`, so another program name would not match it.

Example structured attribute workflow:

```shell
bash scripts/publish-config.sh examples/25-file-open-stream-deny-engineer-defcon-le-3.policy policies/25-file-open-stream-deny-engineer-defcon-le-3.policy
mkdir -p attributes/subjects
printf 'defcon = 3\n' > /tmp/tails-pdp-prepared.attributes
bash scripts/publish-config.sh /tmp/tails-pdp-prepared.attributes attributes/system.attributes
printf 'position = "engineer"\n' > /tmp/tails-pdp-prepared.attributes
bash scripts/publish-config.sh /tmp/tails-pdp-prepared.attributes attributes/subjects/1000.attributes
```

Confirm the activated policy and attribute values before running `cat /home/hntr/test.txt`
as UID 1000.

## Publishing configuration changes

While the runtime is running, prepare each complete policy or attribute file separately
and publish it using `bash scripts/publish-config.sh SOURCE DESTINATION`.
The helper creates a unique temporary file on the destination filesystem, closes it,
and atomically replaces the destination. Policy/attribute formats are unchanged.
There is no 100-ms debounce delay. Direct writes to active files are unsupported and
do not constitute publication events; ordinary editors must save through a prepared copy.
Deletion of an active file remains supported. A publication is asynchronous: check the
runtime log or `show-active` to confirm validation and activation. Invalid input retains
the previous generation. Prepare sources completely before publication and stop writing
them while the helper reads them.

Renames publish individual files only. A sequence of policy/attribute publications can
activate intermediate valid configurations and trigger several FD scans. Kernel map
banks still control activation of prepared generations. There is no cross-file or
policy/attribute transaction. The helper preserves existing destination permission bits,
but the new file is owned by the publishing process. It refuses symlink destinations
and does not guarantee power-loss durability.

## Examples

The repository ships example policies in `examples/`.

Current examples cover:

- `file_open` static deny for `cat`
- `file_open` modulo-based stream permit
- `file_open` deny before 08:00 UTC
- `file_open` deny from 16:00 UTC onwards
- `file_open` deny at DEFCON 2 or lower

## Admin Tool

The admin tool is now primarily an inspection/debugging tool for the pinned maps:

```shell
cargo build --bin tails-pdp-admintool --release
./target/release/tails-pdp-admintool --help
```

Typical read-only commands:

Show policy slots and attributes from the current banks:

```shell
sudo ./target/release/tails-pdp-admintool show
```

Hide disabled policy slots:

```shell
sudo ./target/release/tails-pdp-admintool show-active
```

Notes:

- commands require sufficient read permissions for the pinned maps; the examples use `sudo`
- the admin tool opens the pinned maps read-only
- static and stream policies use `FILE_OPEN_STATIC_POLICIES` and
  `FILE_OPEN_STREAM_POLICIES`
- policies and attributes are configured through `.policy` and `.attributes` files, published
  with `scripts/publish-config.sh`; the admin tool does not write or activate them
- `resource.path` in a policy is resolved by the loader to `device + inode`; the kernel
  matches the file identity rather than the path string
- time conditions use `environment.time` or `environment.utc.hour`, `.minute`, and `.second`;
  DEFCON is represented as the structured system attribute `system.defcon`
- `--policy-dir` and `--attributes-dir` select source directories for names shown by the admin
  tool; they do not change the runtime's configuration directories

## Userspace PEP

The eBPF LSM hook is the kernelspace PEP for new `file_open` operations. The userspace PEP
re-evaluates file descriptors that were already open when policies or attributes changed.
It is triggered only after a successful policy or attribute generation activation, or at a relevant
time-policy boundary; it does not periodically scan `/proc`.

It:

- maps file descriptors back to file `device + inode` identities
- evaluates the same policy logic as the eBPF side
- logs violations on the command line

For violations, the userspace PEP tries to close only the offending file descriptors in the affected
process. Event-triggered re-evaluation does not make this `ptrace`-based operation atomic or
race-free.

## FD schließen

```
sudo gdb -q -p <PID> \
  -ex 'call (int) close(<FD>)' \
  -ex detach \
  -ex quit
```

## Debugging

Userspace logging is controlled with `RUST_LOG`. Without `RUST_LOG`, `tails-pdp` defaults to `info`.

```shell
RUST_LOG=debug sudo -E ./target/release/tails-pdp
```

Kernel debug output from `bpf_printk!` is disabled by default. Enable it explicitly:

```shell
TAILS_PDP_EBPF_DEBUG=1 RUST_LOG=info sudo -E ./target/release/tails-pdp
```

`TAILS_PDP_EBPF_DEBUG=1` retains verbose logging, including permitted opens and
intermediate evaluation details. For the demo, use the reduced mode instead:

```shell
TAILS_PDP_EBPF_DEBUG=deny RUST_LOG=info sudo -E ./target/release/tails-pdp
```

This mode emits only final deny decisions and failed tail calls. Other messages
are suppressed in the eBPF program before calling `bpf_printk`, reducing pressure
on the trace buffer. `0` disables output. The runtime reads and logs the selected mode at startup.

Then inspect the kernel trace output in a second terminal:

```shell
sudo cat /sys/kernel/debug/tracing/trace_pipe
```

Useful checks during debugging:

Inode quickly:

```shell
ls -li /home/hntr/test.txt
```

Inode and raw device value:

```shell
stat -c 'inode=%i dev_dec=%d dev_hex=%D path=%n' /home/hntr/test.txt
```

Notes:

- `ls -li` is a quick way to see the inode.
- `stat -c 'inode=%i dev_dec=%d dev_hex=%D ...'` shows the inode and the raw device value from
  the shell.
- For policy matching, the important values are the resolved `device + inode` pair stored in the
  policy map and the same pair read by the eBPF hook.

You can compare the inode directly. For the device number, the loader converts
the userspace `dev_t` reported by `stat` into the kernel encoding stored in the
policy maps and read by the eBPF hook.

## Cross-compiling on macOS for Linux/NixOS

The Rust userspace target triple for the musl build depends on the destination
CPU architecture. Check it on the target machine:

```shell
uname -m
```

Typical mappings:

- `x86_64` -> `x86_64-unknown-linux-musl`
- `aarch64` or `arm64` -> `aarch64-unknown-linux-musl`

```shell
cargo build-linux-x86_64
```

This builds:

- `target/x86_64-unknown-linux-musl/release/tails-pdp`
- `target/x86_64-unknown-linux-musl/release/tails-pdp-admintool`

For ARM64 builds use the following command. Remote file-descriptor revocation
requires x86_64 Linux.

```shell
cargo build-linux-aarch64
```

If your local cross linker binary has a different name than the default musl-cross names, you can
override it per command:

```shell
cargo build --release --target x86_64-unknown-linux-musl \
  --config target.x86_64-unknown-linux-musl.linker=\"/path/to/your/linker\"
```

## License

With the exception of eBPF code, tails-pdp is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
