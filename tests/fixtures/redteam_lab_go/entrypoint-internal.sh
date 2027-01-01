#!/bin/sh
set -eu
/usr/sbin/cron
exec /app/internal-server
