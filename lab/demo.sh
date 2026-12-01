#!/bin/sh
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' 'SSH key management lab' > "$work/upload.txt"

sftp_as() {
    sftp -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/public/known_hosts \
        -i "/keys/$1" -b - "$2@sftp"
}

probe() {
    printf 'pwd\n' | sftp_as "$1" "$2"
    printf 'PASS: %s can log in to %s\n' "$1" "$2"
}

deny() {
    if printf 'pwd\n' | sftp_as "$1" "$2" > "$work/denied.log" 2>&1; then
        printf 'FAIL: %s still has access to %s\n' "$1" "$2" >&2
        exit 1
    fi
    if ! grep -Fq 'Permission denied (publickey)' "$work/denied.log"; then
        cat "$work/denied.log" >&2
        exit 1
    fi
    printf 'PASS: %s denied public-key authentication to %s\n' "$1" "$2"
}

sh lab/reconcile.sh initial
probe alice project_east
printf 'put %s/upload.txt smoke.txt\nget smoke.txt %s/download.txt\nrm smoke.txt\n' \
    "$work" "$work" | sftp_as alice project_west
cmp "$work/upload.txt" "$work/download.txt"
printf 'PASS: Alice uploaded and downloaded a file\n'

sh lab/reconcile.sh project-removed
deny alice project_west
probe alice project_east

if sh lab/reconcile.sh unavailable; then
    printf 'FAIL: reconciliation succeeded during a simulated Okta outage\n' >&2
    exit 1
fi
probe alice project_east

sh lab/reconcile.sh fully-revoked
deny alice project_east
deny alice project_west
probe bob project_east
probe bob project_west

sh lab/reconcile.sh fully-revoked
sh lab/reconcile.sh all-revoked
deny bob project_east
deny bob project_west
printf '\nPASS: SFTP reconciliation demo completed\n'
