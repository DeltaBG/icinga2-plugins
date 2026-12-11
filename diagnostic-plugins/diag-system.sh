#!/bin/sh
# Snapshot of the host for the incident assistant: read only, always OK, a few KB.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# The logs are root's and CloudLinux hides other users' processes (hidepid=2): run as root through sudo when
# /etc/sudoers.d/icinga allows this script, else with what the agent's user can see.
[ "$(id -u)" = 0 ] || ! sudo -n -l "$0" >/dev/null 2>&1 || exec sudo -n "$0"
echo "OK - snapshot"
[ "$(id -u)" = 0 ] || echo "(not root: only the agent's own processes may show)"
echo "== uptime";   uptime; who -b
echo "== cpu";      nproc
echo "== memory";   free -m
echo "== disk";     df -hP -x tmpfs -x devtmpfs; df -iP -x tmpfs -x devtmpfs | awk '$5+0 > 80'
echo "== top cpu";  ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -6
echo "== top mem";  ps -eo pid,comm,%cpu,%mem --sort=-%mem | head -6
echo "== failed";   systemctl --failed --no-legend --plain | head -10
exit 0