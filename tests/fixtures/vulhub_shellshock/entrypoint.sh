#!/bin/sh
set -eu
# Clean stale Apache runtime sockets/PID left by a container restart.
rm -f /var/run/apache2/apache2.pid /var/run/apache2/socks/cgisock.* 2>/dev/null || true
exec /usr/sbin/apache2ctl -DFOREGROUND
