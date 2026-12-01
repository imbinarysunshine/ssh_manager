#!/bin/sh
set -eu

umask 077
for identity in admin alice bob; do
    if [ ! -f "/keys/$identity" ]; then
        ssh-keygen -q -t ed25519 -N '' -C "lab-$identity" -f "/keys/$identity"
    fi
    ssh-keygen -y -f "/keys/$identity" > "/public/$identity.pub"
done
