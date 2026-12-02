#!/bin/sh
set -eu

rust_workspace=$1
shift

# Pin the guest binary independently of the host's Oxide installation.
version=v0.4.0
case "$(uname -s):$(uname -m)" in
    Linux:aarch64|Linux:arm64)
        target=aarch64-unknown-linux-gnu
        checksum=6e2b1e884fa77c20abdbdcee07e5c3b50b7972bbb82e77874fc183f53a112d47
        ;;
    Linux:x86_64)
        target=x86_64-unknown-linux-gnu
        checksum=bce7ee30942e66c7b931f047257d2b759dff8f3e643ea90a678737f04d401582
        ;;
    *)
        printf '%s\n' 'Underlay workspace Rust workloads require a Linux arm64 or x86_64 guest.' >&2
        exit 1
        ;;
esac

bin_dir="${XDG_CACHE_HOME:-$HOME/.cache}/underlay/oxide/$version/$target"
mkdir -p "$bin_dir"
# The two panes share RUSTUP_HOME. Release the lock before starting
# either workload so their Rust builds and servers can run concurrently.
(
    flock -x 9
    if [ ! -x "$bin_dir/oxide" ]; then
        staging_dir=$(mktemp -d "$bin_dir/download.XXXXXX")
        trap 'rm -rf "$staging_dir"' EXIT
        archive="oxide-$version-$target.tar.gz"
        curl --fail --silent --show-error --location \
            --output "$staging_dir/$archive" \
            "https://github.com/inflatable-cookie/oxide/releases/download/$version/$archive"
        (cd "$staging_dir" && printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check)
        tar -xzf "$staging_dir/$archive" -C "$staging_dir" oxide
        test -x "$staging_dir/oxide"
        mv -f "$staging_dir/oxide" "$bin_dir/oxide"
        rm -rf "$staging_dir"
        trap - EXIT
    fi

    cd "$rust_workspace"
    rustup show >/dev/null
) 9>"$bin_dir/provision.lock"

export PATH="$bin_dir:$PATH"
exec effigy "$@"
