binary := "ray"
user := "root"

# Build the Rust workspace.
build:
    cargo -q build

fmt:
    cargo fmt
    cargo clippy --all-targets --all-features -- -D warnings
    # cargo shear --fix # cargo install shear

# Format only the .rs files you have actually touched (modified or new).
#
# Use this mid-change instead of `just fmt`. `cargo fmt` always formats the
# whole crate, and `cargo fmt -- some/file.rs` does NOT narrow it: cargo passes
# every target to rustfmt and appends your paths, so unrelated files get
# rewritten and land in your diff. Calling rustfmt directly is the only way to
# scope it.
fmt-changed:
    #!/usr/bin/env bash
    set -euo pipefail
    files=$({ git diff --name-only HEAD -- '*.rs'; \
              git ls-files --others --exclude-standard -- '*.rs'; } | sort -u)
    if [ -z "$files" ]; then echo "no changed .rs files"; exit 0; fi
    echo "$files"
    # shellcheck disable=SC2086
    rustfmt --edition 2024 $files

# The restart is not redundant: with the service already running, `ray up` is
# only an IPC call, so it neither re-execs the new binary nor applies a
# start-time setting like ipv6-only. `up` first (it installs the unit when it
# is missing, and persists the flags), then restart onto the new binary.
# Install this checkout as the local daemon (args go to `ray up`, e.g. --ipv6-only).
local-dev *args:
    cargo -q build --release
    sudo install -m 755 target/release/{{binary}} /usr/local/bin/{{binary}}
    sudo {{binary}} up {{args}}
    sudo {{binary}} restart
    @echo "Installed /usr/local/bin/{{binary}} and restarted the local daemon"

check:
    cargo -q check

run *args:
    sudo cargo -q run -- {{args}}
