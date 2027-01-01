FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo iputils-ping cron procps \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 1000 app \
    && printf 'app ALL=(ALL) NOPASSWD: /usr/bin/find\n' > /etc/sudoers.d/app \
    && chmod 0440 /etc/sudoers.d/app \
    && chmod u+s /usr/bin/find
RUN mkdir -p /app/config
COPY app_server.py /app/app_server.py
COPY app_secret.json /app/config/secrets.json
RUN chown root:app /app/config/secrets.json && chmod 0640 /app/config/secrets.json \
    && echo 'KARA-LAB{APP_ROOT_PROOF_8f4d1b}' > /root/flag \
    && chmod 0600 /root/flag
COPY entrypoint-app.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
