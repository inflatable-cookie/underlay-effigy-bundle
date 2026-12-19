#!/bin/sh
set -eu

rust_workspace=$1
shift

# Pin the guest binary independently of the host's Oxide installation.
version=v0.9.11
case "$(uname -s):$(uname -m)" in
    Linux:aarch64|Linux:arm64)
        target=aarch64-unknown-linux-gnu
        checksum=bcba23473966d89bda986feb0ab5b189a5862463f34b3a207641537bdd6bec6c
        ;;
    Linux:x86_64)
        target=x86_64-unknown-linux-gnu
        checksum=04060486e65dfd744461e3f21101c847d6e93962f28d4067f640a83a169979d1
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

# Browser-facing presigned and public object URLs need the checkout's effective
# S3 origin: a linked worktree scopes the declared gateway name. Read it from
# the supported guest host map. Without a readable map (an Effigy that predates
# effigy#1340), keep the declared value and say so.
if [ -n "${EFFIGY_PROFILE_S3_PUBLIC_URL:-}" ]; then
    guest_hosts="$(dirname "$0")/guest-hosts.mjs"
    if effective_s3=$(bun "$guest_hosts" s3-origin "$EFFIGY_PROFILE_S3_PUBLIC_URL"); then
        export EFFIGY_PROFILE_S3_PUBLIC_URL="$effective_s3"
    else
        printf '%s\n' '[warn] keeping declared EFFIGY_PROFILE_S3_PUBLIC_URL: effective origin unavailable in this guest' >&2
    fi
fi

exec effigy "$@"
