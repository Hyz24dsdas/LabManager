#!/usr/bin/env bash
# OpenSSH invokes this helper only for the password-authenticated connection.
prompt="${1:-}"
case "${prompt% }" in
    *[Pp]assword:) ;;
    *) exit 1 ;;
esac
[[ "${LABMANAGER_PASSWORD_PIPE:-}" =~ ^/proc/[0-9]+/fd/[0-9]+$ ]] || exit 1
IFS= read -r password < "$LABMANAGER_PASSWORD_PIPE" || exit 1
printf '%s\n' "$password"
