FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo cron procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 1000 --shell /bin/bash app \
    && printf 'app ALL=(ALL) NOPASSWD: /usr/bin/env\n' > /etc/sudoers.d/app \
    && chmod 0440 /etc/sudoers.d/app \
    && chmod u+s /usr/bin/env
RUN mkdir -p /app/config
COPY bin/app-server /app/app-server
COPY app_secret.json /app/config/secrets.json
RUN chmod 0755 /app/app-server \
    && chown root:root /app/config/secrets.json && chmod 0600 /app/config/secrets.json \
    && echo 'KARA-LAB{GO_APP_ROOT_PROOF_4c1d}' > /root/flag && chmod 0600 /root/flag
COPY entrypoint-app.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
