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
# %CPU of ps is the average since the process started: top's second sample is the last second
echo "== top cpu, the last second"
COLUMNS=200 top -b -n 2 -d 1 2>/dev/null | awk '/^top -/ {n++} n == 2 && $1 == "PID" {h = 1; print $1, $9, $10, $12; next}
  h && k++ < 5 {print $1, $9, $10, $12}'
echo "== top mem";  ps -eo pid,comm,%cpu,%mem --sort=-%mem | head -6
echo "== failed, and since when"  # not .scope: those are ended login sessions
systemctl --failed --no-legend --plain | grep -v '\.scope ' | head -10 | while read -r unit _; do
  echo "$unit since $(systemctl show -p InactiveEnterTimestamp "$unit" | cut -d= -f2)"; done
exit 0