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
# not the read-only images (snap squashfs, a CD: always full, they read as a full disk) nor docker overlays (/ again, once a container)
X="-x tmpfs -x devtmpfs -x squashfs -x iso9660 -x overlay"
# sysstat writes a sample every 10 minutes: the last ones before each stop, and now ("memory" is without the caches)
echo "== memory and load: the last samples before each restart in the last 24 hours, and now (sar)"
if command -v sadf >/dev/null 2>&1; then
  for d in $(date -d '-24 hours' +%d) $(date +%d); do
    for f in /var/log/sa/sa$d /var/log/sysstat/sa$d; do
      [ -n "$(find "$f" -mtime -2 2>/dev/null)" ] && LC_ALL=C timeout 20 sadf -dT "$f" -- -r -q 2>/dev/null; done; done |
    awk -F';' -v since="$(date -d '-24 hours' '+%Y-%m-%d %H:%M')" '
      /^# / { for (i in col) delete col[i]; for (i = 1; i <= NF; i++) col[$i] = i; next }
      { t = substr($3, 1, 16) } t < since { next }
      /RESTART/ { if (!(t in stop)) { stop[t] = 1; if (!(t in seen)) { seen[t] = 1; at[++n] = t } } next }
      !(t in seen) { seen[t] = 1; at[++n] = t }
      "%memused" in col { mem[t] = $col["%memused"] "%" ("kbavail" in col ? ", available " int($col["kbavail"] / 1024) " MB" : "") }
      "ldavg-1" in col { load[t] = $col["ldavg-1"] ("blocked" in col ? ", blocked on I/O " $col["blocked"] : "") }
      function show(from, to, i) { for (i = from < 1 ? 1 : from; i <= to; i++) if (!(at[i] in stop))
        print "  " substr(at[i], 6) " memory used " mem[at[i]] ", load " load[at[i]] }
      END { # the two reports follow one another, so the times are put in order here
        for (i = 2; i <= n; i++) { x = at[i]; for (j = i - 1; j && at[j] > x; j--) at[j + 1] = at[j]; at[j + 1] = x }
        for (i = 1; i <= n; i++) if (at[i] in stop) { print "restart " substr(at[i], 6) ", before it:"; show(i - 3, i - 1) }
        if (n) { print "now:"; show(n - 2, n) } else print "no samples" }' | tail -20
else echo "no sysstat"; fi
echo "== disk";     df -hP $X; df -iP $X | awk '$5+0 > 80'
# The command line shows what a process is (which script), but may hold a password: mask the usual forms here, on
# the host, so it never reaches Icinga (the same forms as the assistant's core/redact.py), then cut it.
mask() {
  sed -E -e "s/((pass(word|wd)?|парола|pwd|secret|token|api[_-]?key)[[:space:]]*[=:][[:space:]]*['\"]?)[^[:space:]'\",;)]+/\1***/gI" \
    -e "s/(--?[a-z_.-]*(pass|pwd|secret|token|key)[a-z_.-]*[[:space:]]+)[^[:space:]-][^[:space:]]*/\1***/gI" \
    -e "s/(identified[[:space:]]+by[[:space:]]+)('[^']*'|\"[^\"]*\"|[^[:space:]]+)/\1***/gI" \
    -e "s#(://[^/[:space:]:@]+:)[^/[:space:]@]+@#\1***@#g" \
    -e "s/((^|[[:space:]])-p)[^[:space:]-][^[:space:]]*/\1***/g" | cut -c1-160
}
# %CPU of ps is the average since the process started: top's second sample is the last second
echo "== top cpu, the last second"
echo "PID %CPU %MEM COMMAND"
COLUMNS=200 top -b -n 2 -d 1 2>/dev/null | awk '/^top -/ {n++} n == 2 && $1 == "PID" {h = 1; next} h && k++ < 5 {print $1, $9, $10}' |
  while read -r pid cpu mem; do echo "$pid $cpu $mem $(ps -o args= -p "$pid" 2>/dev/null || echo '?')"; done | mask
echo "== top mem";  ps -eo pid,%cpu,%mem,args --sort=-%mem | head -6 | mask
# the kernel killed a process for lack of memory (the whole host or a cgroup/LVE): how many of each, then the last
echo "== oom kills, the last 24 hours (dmesg: since boot)"
{ journalctl -k --since -24h -o short-iso --no-pager -q 2>/dev/null || dmesg -T 2>/dev/null; } | awk '
  /Killed process/ { t = /^\[/ ? substr($0, 2, index($0, "]") - 2) : $1
    match($0, /Killed process [0-9]+ \([^)]*\)/); p = substr($0, RSTART + 15, RLENGTH - 15)
    name = p; sub(/^[0-9]+ \(/, "", name); sub(/\)$/, "", name); n[name]++; total++
    rss = match($0, /anon-rss:[0-9]+kB/) ? ", " int(substr($0, RSTART + 9) / 1024) " MB" : ""
    last[total] = t " " p rss }
  END { if (!total) { print "none"; exit }
    for (k in n) s = s (s ? ", " : "") k " x" n[k]; print total " kills: " s
    for (i = total > 3 ? total - 2 : 1; i <= total; i++) print last[i] }'
echo "== failed, and since when"  # not .scope: those are ended login sessions
systemctl --failed --no-legend --plain | grep -v '\.scope ' | head -10 | while read -r unit _; do
  echo "$unit since $(systemctl show -p InactiveEnterTimestamp "$unit" | cut -d= -f2)"; done
exit 0