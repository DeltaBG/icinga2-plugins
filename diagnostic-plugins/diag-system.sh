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
# What takes a disk that is over 85% full: the folders with a tenth of it or more, without those that are almost only
# their one subfolder. du reads the folders, not the files, at idle priority and up to 8 s a disk; then it has only the
# folders it finished. Not on a host that is loaded already.
echo "== biggest folders on the disks over 85% full"
if [ "$(cut -d. -f1 /proc/loadavg)" -ge $((2 * $(nproc))) ]; then echo "not read: the host is loaded"
else
  # and what fills it now: the folders of the files written in the last 30 minutes. By ctime: a copy keeps the old mtime
  new=$(mktemp); mnt=$(df -lmP $X | awk 'NR > 1 && $5 + 0 >= 85 { print $6; exit }')
  [ -n "$mnt" ] && { timeout 6 nice -n 19 ionice -c 3 find "$mnt" -xdev \( -path /proc -o -path /home/virtfs \) -prune -o -type f -cmin -30 -printf '%s %h\n' 2>/dev/null
    [ $? = 124 ] && echo CUT; } | awk -v mnt="$mnt" '
    $0 == "CUT" { cut = 1; next }
    { s = $1; sub(/^[0-9]+ /, ""); k = split($0, a, "/"); d = ""; for (i = 2; i <= k && i <= 8; i++) d = d "/" a[i]; size[d] += s; n[d]++; all += s; files++ }
    END { printf "written on %s in the last 30 minutes: %d files, %d MB (a file that was only added to counts whole)%s\n", mnt, files, all / 1048576,
            (cut ? "; ONLY of the part of the disk that was looked at in 6 s, the rest is not known" : "")
      for (d in size) if (size[d] > 52428800) printf "  %d MB in %d files: %s\n", size[d] / 1048576, n[d], d | "sort -k1,1nr | head -5" }' > "$new" &
  df -lmP $X | awk 'NR > 1 && $5 + 0 >= 85 { print $6, $3 }' | head -2 | while read -r mnt used; do
    { timeout 8 nice -n 19 ionice -c 3 du -xm --max-depth=7 --exclude=/home/virtfs --exclude=/proc "$mnt" 2>/dev/null
      [ $? = 124 ] && echo CUT; } | awk -v mnt="$mnt" -v used="$used" '
      $0 == "CUT" { cut = 1; next }
      { s = $1; sub(/^[0-9]+[ \t]+/, ""); if (s * 10 >= used) { size[$0] = s; p = $0; sub(/\/[^\/]*$/, "", p); if (p == "") p = "/"
          if (s > big[p]) big[p] = s } }
      END { print mnt " (" int(used / 1024) " GB used)" (cut ? ": too many files for 8 s, only the folders that were counted by then" : "")
        for (d in size) if (d != mnt && big[d] < size[d] * 0.9) { print "  " int(size[d] / 1024 + 0.5) " GB " d | "sort -k1,1nr | head -8"; any = 1 }
        close("sort -k1,1nr | head -8"); if (!any) print "  " (cut ? "none of a tenth of it yet" : "no folder has a tenth of it") }'
  done | grep . || echo "no such disk"
  wait; cat "$new"; rm -f "$new"
  # a database is one folder of numbers: its own names, from the sizes of its files, only when a disk is that full
  if command -v psql >/dev/null 2>&1 && [ "$(id -u)" = 0 ] && df -P $X | awk 'NR > 1 && $5 + 0 >= 85 { f = 1 } END { exit !f }'; then
    pg() { PGOPTIONS='-c statement_timeout=5000' timeout 8 runuser -u postgres -- psql -XAt -d "$1" -c "$2" 2>/dev/null; }
    db=$(pg postgres "select datname from pg_database where datallowconn order by pg_database_size(oid) desc limit 1")
    [ -n "$db" ] && { echo "postgresql databases: $(pg postgres "select datname || ' ' || pg_size_pretty(pg_database_size(oid)) from pg_database order by pg_database_size(oid) desc limit 4" | paste -sd, - | sed 's/,/, /g')"
      echo "the biggest tables in $db, with their indexes: $(pg "$db" "select relname || ' ' || pg_size_pretty(pg_total_relation_size(oid)) from pg_class where relkind in ('r', 'm') order by pg_total_relation_size(oid) desc limit 5" | paste -sd, - | sed 's/,/, /g')"; }
  fi
fi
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
# the kernel's lines of the last $1 hours that match $2, as "2026-12-30T14:17:13+0200 host kernel: ...". `journalctl -k` and
# dmesg begin at the last start of the host: after a restart they miss what came before it (3514: MySQL killed 75
# minutes before). So only on a host that started within these hours: the journal kept on disk, else syslog's files
# (the last 200 MB: backup03 took 25 s to read 1 GB).
kernel_from() {
  if [ "$(cut -d. -f1 /proc/uptime)" -ge $(($1 * 3600)) ]; then echo running
  elif [ -d /var/log/journal ] && command -v journalctl >/dev/null; then echo journal
  elif [ -r /var/log/messages ]; then echo /var/log/messages
  elif [ -r /var/log/kern.log ]; then echo /var/log/kern.log
  else echo boot; fi
}
kernel_log() {
  case $(kernel_from "$1") in
  journal) timeout 20 journalctl _TRANSPORT=kernel --since "-$1h" -o short-iso --no-pager -q 2>/dev/null | grep -E "$2" ;;
  running | boot) { timeout 20 journalctl -k --since "-$1h" -o short-iso --no-pager -q 2>/dev/null || dmesg -T 2>/dev/null; } | grep -E "$2" ;;
  *) # "Dec 30 14:17:13 host kernel: ..." or already ISO; the files are written in the host's own zone
    f=$(kernel_from "$1"); k=$(mktemp) || return
    find "$f"* -mmin "-$(($1 * 60))" -printf '%T@ %p\n' 2>/dev/null | sort -n | cut -d' ' -f2 | while read -r l; do
      case $l in *.gz) timeout 10 nice zcat "$l" ;; *) timeout 10 nice tail -c 200000000 "$l" ;; esac; done 2>/dev/null | grep -aE "$2" | grep -a ' kernel: ' |
      sed -E 's/ kernel: \[ *[0-9.]+\] / kernel: /' | tail -20000 > "$k"
    y=$(date +%Y); [ "$(date +%m)" = 01 ] && y=$((y - 1)) # Dec read in January
    awk -v y="$y" -v now="$(date +%Y)" '{ print /^[A-Z]/ ? $1 " " $2 " " ($1 == "Dec" ? y : now) " " $3 : $1 }' "$k" |
      (unset TZ; date -f - +%Y-%m-%dT%H:%M:%S%z 2>/dev/null) > "$k.t"
    sed -E 's/^([A-Z][a-z]{2} +[0-9]+ [0-9:]+|[^ ]+) //' "$k" | paste -d ' ' "$k.t" - |
      awk -v since="$( (unset TZ; date -d "-$1 hours" +%Y-%m-%dT%H:%M:%S) )" 'substr($1, 1, 19) >= since' | sort
    rm -f "$k" "$k.t" ;;
  esac
}
# said in the title after a restart: whether "none" holds before it too
kernel_since() {
  case $(kernel_from "$1") in
    running) ;;
    boot) echo " (ONLY since the last start of the host, $(unset TZ; uptime -s): what came before it is not known)" ;;
    *) echo " (before the restart too)" ;;
  esac
}
# the kernel killed a process for lack of memory (the whole host or a cgroup/LVE): how many of each, then the last
echo "== oom kills, the last 24 hours$(kernel_since 24)"
K=$(kernel_log 24 'Killed process')
echo "$K" | awk '
  /Killed process/ { t = /^\[/ ? substr($0, 2, index($0, "]") - 2) : $1
    match($0, /Killed process [0-9]+ \([^)]*\)/); p = substr($0, RSTART + 15, RLENGTH - 15)
    name = p; sub(/^[0-9]+ \(/, "", name); sub(/\)$/, "", name); n[name]++; total++
    rss = match($0, /anon-rss:[0-9]+kB/) ? ", " int(substr($0, RSTART + 9) / 1024) " MB" : ""
    last[total] = t " " p rss }
  END { if (!total) { print "none"; exit }
    for (k in n) s = s (s ? ", " : "") k " x" n[k]; print total " kills: " s
    for (i = total > 3 ? total - 2 : 1; i <= total; i++) print last[i] }'
# the one killed is only the biggest; the kernel's table of the processes at that moment says who had the memory
[ -n "$K" ] && kernel_log 24 '\] +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ .*[^ ]$|invoked oom-killer|Killed process|CONSTRAINT_MEMCG|as a result of limit' | tail -4000 | awk '
  /invoked oom-killer/ { split("", mb); split("", n); rows = group = 0; next }
  /CONSTRAINT_MEMCG|as a result of limit/ { group = 1; next }
  /Killed process/ { if (rows) { split("", top); split("", many); for (k in mb) { top[k] = mb[k]; many[k] = n[k] }; limited = group; got = 1 } next }
  match($0, /\[ *[0-9]+\] +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ /) { split(substr($0, RSTART), a, /\] +/); split(a[2], f, / +/); mb[$NF] += f[4] * 4 / 1024; n[$NF]++; rows++ }
  END { if (!got) exit
    print "memory at the last kill, by process" (limited ? " (only of the account or group that was at its own limit)" : "") ":"
    for (k in top) if (top[k] >= 50) printf "  %d MB %d× %s\n", top[k], many[k], k | "sort -k1,1nr | head -5" }'
echo "== failed, and since when"  # not .scope: those are ended login sessions
systemctl --failed --no-legend --plain | grep -v '\.scope ' | head -10 | while read -r unit _; do
  echo "$unit since $(systemctl show -p InactiveEnterTimestamp "$unit" | cut -d= -f2)"; done
exit 0