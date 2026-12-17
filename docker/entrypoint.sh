#!/usr/bin/env bash
set -euo pipefail
umask 077
mkdir -p "$XDG_CONFIG_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME" "$CARGO_TARGET_DIR"
case "${1:-smoke}" in
  smoke)
    test "$(id -u)" != 0
    test ! -e /var/run/docker.sock
    test ! -e /workspace/.git
    test -w "$XDG_STATE_HOME"
    rustc --version
    cargo --version
    # Verify the toolchain without claiming application tests exist.
    printf 'fn main() { println!("toolchain smoke passed"); }\n' > /tmp/smoke.rs
    rustc /tmp/smoke.rs -o /tmp/smoke
    /tmp/smoke
    ;;
  check|run)
    if [[ ! -f Cargo.toml || ! -f Cargo.lock ]]; then
      printf 'Application not implemented: Cargo.toml and Cargo.lock required.\n' >&2
      exit 2
    fi
    if [[ "$1" == check ]]; then
      cargo fmt --check
      cargo clippy --offline --locked --all-targets -- -D warnings
      cargo test --offline --locked
    else
      shift
      cargo run --offline --locked --bin security -- "$@"
    fi
    ;;
  *) printf 'Unknown container action\n' >&2; exit 2 ;;
esac
