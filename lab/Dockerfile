FROM debian:bookworm-slim AS controller
RUN apt-get update \
    && apt-get install -y --no-install-recommends ansible-core openssh-client \
    && rm -rf /var/lib/apt/lists/*

FROM debian:bookworm-slim AS server
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server python3 \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && groupadd sftpusers \
    && mkdir -p /run/sshd /srv/sftp \
    && for account in project_east project_west; do \
         useradd -M -d /upload -s /usr/sbin/nologin -g sftpusers "$account" \
         && install -d -m 0755 "/srv/sftp/$account" \
         && install -d -m 0750 -o "$account" -g sftpusers "/srv/sftp/$account/upload" \
         || exit 1; \
       done
COPY lab/sshd_config /etc/ssh/sshd_config
COPY lab/start-sftp.sh /usr/local/bin/start-sftp.sh
CMD ["sh", "/usr/local/bin/start-sftp.sh"]
