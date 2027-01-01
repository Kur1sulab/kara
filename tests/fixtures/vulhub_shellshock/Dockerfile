# Local derivative of Vulhub bash/CVE-2014-6271.
# Build stage follows the Vulhub base/bash/4.3.0 Dockerfile (GNU Bash 4.3.0 source),
# runtime installs Apache CGI and uses Vulhub's victim.cgi / safe.cgi files.
FROM debian:bookworm-slim AS bash-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential bison autoconf ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY bash-4.3.tar.gz /tmp/bash-4.3.tar.gz
RUN mkdir -p /tmp/bash \
    && tar zxf /tmp/bash-4.3.tar.gz -C /tmp/bash --strip-components=1 \
    && cd /tmp/bash \
    && ./configure --prefix=/usr/local/bash-4.3.0 \
    && make -j"$(nproc)" \
    && make install

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      apache2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN a2enmod cgi \
    && { \
      echo; \
      echo '<Directory "/var/www/html">'; \
      echo '  AddHandler cgi-script .cgi'; \
      echo '  AllowOverride None'; \
      echo '  Options Indexes FollowSymLinks ExecCGI'; \
      echo '  Require all granted'; \
      echo '</Directory>'; \
      echo; \
    } >> /etc/apache2/apache2.conf
COPY --from=bash-builder /usr/local/bash-4.3.0 /usr/local/bash-4.3.0
COPY victim.cgi /var/www/html/victim.cgi
COPY safe.cgi /var/www/html/safe.cgi
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh /var/www/html/victim.cgi /var/www/html/safe.cgi
EXPOSE 80
ENTRYPOINT ["/entrypoint.sh"]
