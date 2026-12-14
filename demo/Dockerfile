# A deliberately misconfigured Debian box to demo linaudit against.
#   docker build -f demo/Dockerfile -t linaudit-demo .
#   docker run --rm -it linaudit-demo
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server python3 \
    && rm -rf /var/lib/apt/lists/*

# --- Plant some problems -----------------------------------------------
# 1. Weak SSH settings (Debian's sshd_config includes sshd_config.d/*.conf)
COPY demo/50-insecure.conf /etc/ssh/sshd_config.d/50-insecure.conf
# 2. A SUID binary that can spawn a root shell
RUN chmod u+s /usr/bin/find
# 3. A world-writable config file and a shared directory without sticky bit
RUN touch /etc/app.conf && chmod 666 /etc/app.conf \
    && mkdir -p /srv/uploads && chmod 777 /srv/uploads
# 4. A backdoor account with UID 0, and a readable shadow file
RUN useradd -o -u 0 -g 0 -M -s /bin/bash toor && chmod 644 /etc/shadow
# 5. An account with no password
RUN useradd -M -s /bin/bash guest && passwd -d guest

COPY src /opt/linaudit/src
ENV PYTHONPATH=/opt/linaudit/src

# 6. Start a fake "Docker API" on all interfaces, then run the audit
CMD ["sh", "-c", "python3 -m http.server 2375 --bind 0.0.0.0 >/dev/null 2>&1 & sleep 1; python3 -m linaudit"]
