#!/bin/sh
# Container-mode front/admin dev pane: run the consumer's dev task with this
# checkout's effective app hostnames allowed by Vite.
#
#   guest-ui-dev.sh <selector> <declared-host>...
#
# A consumer's Vite config lists the declared hosts in server.allowedHosts, so a
# linked worktree's scoped names get a 403 from the dev server. Vite appends the
# comma-separated value of __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS to that list.
# Without a readable guest host map the pane starts unchanged and warns.
set -eu

selector=$1
shift
here=$(cd "$(dirname "$0")" && pwd -P)

if hosts=$(bun "$here/guest-hosts.mjs" hostnames "$@"); then
    export __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS="$hosts"
else
    printf '%s\n' '[warn] scoped hostnames unavailable in this guest; the dev server allows declared hosts only' >&2
fi

exec effigy "$selector"
