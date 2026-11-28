#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

reuse_lab_agent() {
    local public_key="$HOME/.ssh/id_ed25519_lab.pub" fingerprint socket
    [[ -r "$public_key" ]] || return 0
    fingerprint="$(ssh-keygen -lf "$public_key" 2>/dev/null | awk '{print $2}')" || return 0
    [[ -n "$fingerprint" ]] || return 0
    for socket in "${SSH_AUTH_SOCK:-/nonexistent}" /tmp/ssh-*/agent.* "$HOME"/.ssh/*agent*; do
        [[ -S "$socket" && -O "$socket" ]] || continue
        if SSH_AUTH_SOCK="$socket" ssh-add -l 2>/dev/null | awk '{print $2}' | grep -Fx "$fingerprint" >/dev/null; then
            export SSH_AUTH_SOCK="$socket"
            return 0
        fi
    done
}

reuse_lab_agent
exec python3 app.py "$@"
