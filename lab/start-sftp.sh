#!/bin/sh
set -eu

ssh-keygen -A
install -d -m 0755 /etc/ssh/authorized_keys
install -m 0600 /public/admin.pub /etc/ssh/authorized_keys/root
/usr/sbin/sshd -t
host=${SFTP_HOST_ALIAS:-sftp}
known_hosts=/public/known_hosts
if [ "$host" != sftp ]; then known_hosts=$known_hosts.$host; fi
awk -v host="$host" '{print host " " $1 " " $2}' /etc/ssh/ssh_host_ed25519_key.pub > "$known_hosts"
exec /usr/sbin/sshd -D -e
