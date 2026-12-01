#!/bin/sh
set -eu

state=$(mktemp)
trap 'rm -f "$state"' EXIT
python3 -m lab.render_state "${1:?Choose an Okta fixture profile}" > "$state"
shift
case "$#:${1:-}" in
    0:)
        ansible-playbook ansible/reconcile.yml -e "@$state"
        ansible-playbook ansible/verify.yml -e "@$state"
        ;;
    1:--check) ansible-playbook ansible/reconcile.yml -e "@$state" --check ;;
    *) printf 'Usage: reconcile.sh PROFILE [--check]\n' >&2; exit 2 ;;
esac
