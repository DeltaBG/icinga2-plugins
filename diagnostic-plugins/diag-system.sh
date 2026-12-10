#!/bin/sh
# Snapshot of the host for the incident assistant: read only, always OK, a few KB.
echo "OK - snapshot"
echo "== uptime";   uptime; who -b
echo "== cpu";      nproc
echo "== memory";   free -m
echo "== disk";     df -hP -x tmpfs -x devtmpfs; df -iP -x tmpfs -x devtmpfs | awk '$5+0 > 80'
echo "== top cpu";  ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -6
echo "== top mem";  ps -eo pid,comm,%cpu,%mem --sort=-%mem | head -6
echo "== failed";   systemctl --failed --no-legend --plain | head -10
exit 0