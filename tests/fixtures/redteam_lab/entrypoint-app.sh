#!/bin/sh
set -eu
/usr/sbin/cron
exec python3 -u /app/app_server.py
