#!/bin/sh
# What happened on a cPanel server in the last 24 hours, for the incident assistant: read only, always OK, a few KB.
# Counts by kind with the first and last time, from cPanel's own logs: chkservd (failed checks and restarts of
# services), the web server's error log (Apache or LiteSpeed, which on cPanel writes to Apache's error_log), its
# restarts and core dumps, php-fpm pools at max_children, fatal errors of the sites, JetBackup, CloudLinux LVE faults and OOM kills by account,
# Imunify360/ImunifyAV, exim and MySQL/MariaDB (locks, slow queries, MyISAM tables), who had the memory before a stop. Each part is skipped when the server does not have it.
# The logs are big (1 GB a day): fixed patterns through grep, the rest of the work on the last few MB only, at idle
# priority and with a timeout. cPanel users and site names leave the host, never addresses, IPs or paths in /home.
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/cpanel/3rdparty/bin
# the logs and the tools are root's: run as root through sudo when /etc/sudoers.d/icinga allows this script
[ "$(id -u)" = 0 ] || ! sudo -n -l "$0" >/dev/null 2>&1 || exec sudo -n "$0"
export LC_ALL=C
TOP=6
T=60  # seconds for one tool or one log
SINCE=$(date -d '-24 hours' '+%Y-%m-%d %H:%M')
HOUR=$(date -d '-1 hour' '+%Y-%m-%d %H:%M')
slow() { timeout "$T" nice -n 19 ionice -c 3 "$@" 2>/dev/null; }

# "count× what (first – last)" from lines "YYYY-MM-DD HH:MM<TAB>what", the most frequent first
kinds() {
  awk -F'\t' '{ n[$2]++; if (!($2 in f)) f[$2] = $1; l[$2] = $1 }
    END { for (k in n) printf "%d\t%s\t%s\t%s\n", n[k], f[k], l[k], k }' |
  sort -rn | head -"${1:-$TOP}" | awk -F'\t' '{ printf "%d× %s (%s – %s)\n", $1, $4, substr($2, 6), substr($3, 6) }'
}
# month names to numbers, for the logs that write "Dec 16" or "16-Dec-2026"
MONTHS='BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " "); for (i = 1; i <= 12; i++) mon[m[i]] = sprintf("%02d", i) }'
U=$(mktemp) || exit 3  # "uid name" of the users, for LVE ids and core dumps
M=$(mktemp) || exit 3  # the errors in MySQL's log
trap 'rm -f "$U" "$M" "$M.z"' EXIT
awk -F: '{ print $3, $1 }' /etc/passwd > "$U"

# a script of the host itself may be what restarts a service: those that root's cron runs, and the end of the log they write
services() {
  echo "== scripts in root's cron that restart or kill services"
  cat /var/spool/cron/root /var/spool/cron/crontabs/root /etc/crontab /etc/cron.d/* 2>/dev/null | grep -v '^[[:space:]]*#' | grep -oE '/[^ ;|&>"]+' |
    sort -u | grep -vE '^/(dev|proc|var|usr/local/cpanel|usr/share|opt/imunify360|etc/(cron|logrotate))' | head -100 | while read -r s; do
    [ -f "$s" ] && [ "$(stat -c %s "$s")" -lt 100000 ] && grep -qI . "$s" || continue
    w=$(grep -vE '^[[:space:]]*#' "$s" | grep -oiE '(restartsrv_|(restart|stop|kill|killall|pkill)[^;|&]{0,30})(mysql|mariadb|httpd|apache|php-fpm|lsphp|lsws|litespeed|nginx)[a-z_]*' | sort -u | head -4 | paste -sd, - | sed 's/,/, /g')
    [ -n "$w" ] || continue
    echo "$s: $w"
    for l in $(grep -oE '[A-Za-z0-9_.-]+\.log' "$s" | sort -u | head -2); do
      [ -f "/var/log/$l" ] && { echo "  /var/log/$l, written $(date -r "/var/log/$l" '+%m-%d %H:%M'), its end:"; tail -n 6 "/var/log/$l" | cut -c1-140 | sed 's/^/    /'; }; done
  done | grep . || echo "none"
}

mysql_part() {
if command -v mysqladmin >/dev/null 2>&1; then
  echo "== mysql"
  # when it started, so a restart can be set against the rest by its time
  up=$(slow mysqladmin status 2>/dev/null | awk '{ print $2 }')
  slow mysqladmin status variables extended-status | awk -F'|' -v start="$(date -d "-${up:-0} sec" '+%m-%d %H:%M')" '
    /^Uptime:/ { split($0, a, " "); up = a[2] }
    $2 ~ /^ max_connections / { max = $3 + 0 } $2 ~ /^ Max_used_connections / { used = $3 + 0 }
    $2 ~ /^ Table_locks_waited / { tw = $3 + 0 } $2 ~ /^ Table_locks_immediate / { ti = $3 + 0 }
    $2 ~ /^ Innodb_row_lock_waits / { rw = $3 + 0 } $2 ~ /^ Innodb_row_lock_time_max / { rm = $3 + 0 }
    $2 ~ /^ Innodb_row_lock_current_waits / { rn = $3 + 0 }
    $2 ~ /^ Threads_connected / { now = $3 + 0 } $2 ~ /^ Aborted_connects / { ab = $3 + 0 }
    END { if (up == "") { print "not read: mysqladmin could not log in or got no answer (this alone does not mean that MySQL is down)"; exit }
      printf "up %d h (started %s), connections now %d, the most since start %d of %d, refused or failed %d\n",
        up / 3600, start, now, used, max, ab
      printf "locks since start: a whole table waited for %d times of %d (%.1f%%), a row %d times, the longest %d ms, waiting now %d\n",
        tw, tw + ti, tw + ti ? 100 * tw / (tw + ti) : 0, rw, rm, rn }'
  echo "queries now, by user and state (not those that sleep):"
  slow mysql -NBe "select user, command, ifnull(state, ''), count(*), max(time) from information_schema.processlist
    where command not in ('Sleep', 'Daemon', 'Binlog Dump') and id <> connection_id() group by 1, 2, 3 order by 5 desc limit $TOP" |
    awk -F'\t' '{ printf "  %d× %s: %s %s, up to %d s\n", $4, $1, $2, $3, $5 } END { if (!NR) print "  none" }'
  slow mysql -NBe 'select @@datadir, @@slow_query_log, @@long_query_time, @@slow_query_log_file, @@log_error' > "$M"
  IFS="$(printf '\t')" read -r data on long log err < "$M"
  # a MyISAM table locks whole for every write, and is marked as crashed after a hard stop
  if [ -n "$data" ]; then
    slow find -L "$data" -mindepth 2 -maxdepth 2 -name '*.MYI' ! -path '*/mysql/*' -printf '%h\n' | sed 's#.*/##' | sort | uniq -c | sort -rn |
      awk -v top="$TOP" '{ all += $1; if (NR <= top) s = s (s ? ", " : "") $2 " " $1 }
        END { print all ? "MyISAM tables: " all " in " NR " databases: " s (NR > top ? ", …" : "") : "MyISAM tables: none" }'
    slow find -L "$data" -mindepth 2 -maxdepth 2 -name '*.MYD' ! -path '*/mysql/*' -mmin -1440 -printf '%s %h %f\n' | sort -rn | head -"$TOP" |
      awk '{ sub(/.*\//, "", $2); sub(/\.MYD$/, "", $3); s = s (s ? ", " : "") $2 "." $3 " " int($1 / 1048576) " MB" }
        END { if (s) print "  written in the last 24 hours, the biggest: " s }'
  fi
  # only the verb and the table of a query, never its values
  if [ "$on" = 1 ]; then
    case $log in /*) ;; *) log=$data$log ;; esac
    rows=$(slow tail -c 20000000 "$log" | cut -c1-600 | awk -v since="$(date -d "$SINCE" +%s)" '
      /^# User@Host:/ { u = $3; sub(/\[.*/, "", u); next }
      /^# Query_time:/ { q = $3; l = $5; if (t >= since) { all++; if (q < 0.1) fast++ } next }
      /^SET timestamp=/ { t = substr($2, 11) + 0; want = t >= since; next }
      /^#|^use / || !want { next }
      { want = 0; gsub(/\/\*[^*]*\*\//, ""); gsub(/`/, ""); v = toupper($1); sub(/[^A-Z].*/, "", v); x = ""
        for (i = 1; i < NF; i++) if (toupper($i) ~ /^(FROM|INTO|UPDATE|TABLE)$/ && $(i + 1) ~ /^[A-Za-z0-9_.]+[;,]?$/) { x = " " $(i + 1); sub(/[;,]$/, "", x); break }
        k = u ": " v x; n[k]++; if (!(k in f)) f[k] = t; e[k] = t; if (q > m[k]) m[k] = q; if (l > w[k]) w[k] = l }
      END { if (fast * 2 > all) printf "%d of the %d queries in the slow log took under 0.1 s: they are NOT slow. They are written and counted in Slow_queries only because log_queries_not_using_indexes is on, so its alarms do not mean slow queries\n", fast, all > "/dev/stderr"
        for (k in n) printf "%d\t%s\t%s\t%s\t%d\t%d\n", n[k], f[k], e[k], k, m[k], w[k] }' 2> "$M.z" | sort -rn | head -"$TOP" |
      while IFS="$(printf '\t')" read -r n first last what longest lock; do
        echo "$n× $([ -s "$M.z" ] && echo 'fast query without an index, of' || echo 'slow query of') $what, up to $longest s$([ "$lock" -gt 0 ] && echo ", waited for a lock up to $lock s") ($(date -d "@$first" '+%m-%d %H:%M') – $(date -d "@$last" '+%m-%d %H:%M'))"
      done)
    if [ -s "$M.z" ]; then cat "$M.z"; echo "by user, verb and table:"
    else echo "slow queries (over ${long%.*} s) by user, verb and table:"; fi
    echo "${rows:-  none}"
  elif [ -n "$data" ]; then echo "slow queries: not recorded (slow_query_log is off)"; fi
  case $err in /*) ;; ?*) err=$data/$err ;; esac
  e=$err; [ -f "$e" ] || e=$(ls -t /var/lib/mysql/*.err /var/log/mysqld.log /var/log/mariadb/mariadb.log 2>/dev/null | head -1)
  if [ -n "$e" ]; then
    # asked to stop (a person, a script, an update) or gone without it (killed, crashed, the host stopped)
    # "261230  7:04:01 [ERROR] mysqld got signal": the date of a crash is written the old way
    tail -c 20000000 "$e" | sed -E 's/^([0-9]{2})([0-9]{2})([0-9]{2}) +([0-9]+:)/20\1-\2-\3 \4/' > "$M.z"
    grep -aE 'Normal shutdown|Received SHUTDOWN|Shutdown complete|ready for connections' "$M.z" | grep -av 'X Plugin' | awk -v since="$SINCE" '
      { split($2, h, ":"); t = $1 ~ /T/ ? substr($1, 1, 10) " " substr($1, 12, 5) : sprintf("%s %02d:%s", $1, h[1], h[2]) }
      /[Ss]hutdown|SHUTDOWN/ { asked = 1; next }
      { if (t >= since) print t "\t" (asked ? "MySQL restarted by an order (normal shutdown)" : "MySQL started without a normal shutdown before it (killed, crashed or the host stopped)"); asked = 0 }' | kinds
    echo "error log $(du -h "$e" | cut -f1), errors and warnings by kind$(tail -1 "$e" | grep -qE '^[0-9-]+T[0-9:.]+Z' && echo ' (times in UTC)'):"
    # 2026-12-16  0:48:26 1436872 [ERROR] mariadbd: The table '(temporary)' is full
    # MySQL 8: 2026-12-16T00:48:26.123456Z 11 [ERROR] [MY-013132] [Server] ...
    # a table keeps its name ('./db/table': which one is crashed), anything else in quotes (users, hosts) does not
    awk -v since="$SINCE" '$3 ~ /^\[(ERROR|Warning)\]$/ || $4 ~ /^\[(ERROR|Warning)\]$/ {
        split($2, h, ":"); t = $1 ~ /T/ ? substr($1, 1, 10) " " substr($1, 12, 5) : sprintf("%s %02d:%s", $1, h[1], h[2])
        if (t < since) next
        sub(/^[^[]*/, ""); print t "\t" $0 }' "$M.z" |
      sed -E "s#'\./([^/']+)/([^']+)'#\1.\2#g; s/'[^']*'/Q/g; s/[0-9]{1,3}(\.[0-9]{1,3}){3}/IP/g; s/[0-9]{3,}/N/g; s/^N-/0000-/; s/connection N to db: Q user: Q host: Q/connection/" > "$M"
    # the crashed tables on one line: a crashed database has dozens
    awk -F'\t' '/marked as crashed/ { all++; if (!f) f = $1; l = $1; if (/repair failed/) failed++
        x = $2; sub(/.*[Tt]able /, "", x); sub(/ .*/, "", x); if (!n[x]++) name[++k] = x }
      END { if (!k) exit
        printf "%d× [ERROR] tables marked as crashed (%s – %s), %d tables%s: ", all, substr(f, 6), substr(l, 6), k, (failed ? ", automatic repair failed " failed " times" : "")
        for (i = 1; i <= k && i <= 20; i++) printf "%s%s ×%d", (i > 1 ? ", " : ""), name[i], n[name[i]]
        print (k > 20 ? ", …" : "") }' "$M"
    grep -v 'marked as crashed' "$M" | cut -c1-160 | kinds
  fi
fi
}

main() {
echo "OK - cpanel snapshot, the last 24 hours (since $SINCE)"
[ "$(id -u)" = 0 ] || echo "(not root: most logs and tools are not readable)"

echo "== cpanel"
echo "version v$(cat /usr/local/cpanel/version 2>/dev/null), $(grep -h '^CPANEL=' /etc/cpupdate.conf 2>/dev/null)"
u=$(ls -t /var/cpanel/updatelogs/update.*.log 2>/dev/null | head -1)
[ -n "$u" ] && echo "last update (upcp) $(date -r "$u" '+%F %R'): $(grep -q 'Completed all updates' "$u" && echo completed ||
  echo "NOT completed: $(grep -E '\[(E|ERROR)\]|[Ff]ailed' "$u" | tail -1 | cut -c1-160)")"

echo "== chkservd: services cPanel found down and restarted"
tail -c 8000000 /var/log/chkservd.log 2>/dev/null | awk -v since="$SINCE" '
  /^\[20[0-9][0-9]-/ { t = substr($0, 2, 16); on = t >= since; if (on && /Disk check/) disk = $0; next }
  !on { next }
  /^[a-z0-9_]+ \[\[/ { s = $1 }
  /:-\]/ && s { fail[s]++; if (!(s in f)) { f[s] = t; any++ } l[s] = t }
  match($0, /Restarting [a-z0-9_]+/) { r = substr($0, RSTART + 11, RLENGTH - 11); restart[r]++; if (!(r in f)) { f[r] = t; any++ } l[r] = t }
  match($0, /notify:failed service:[a-z0-9_]+/) { notified[substr($0, RSTART + 22, RLENGTH - 22)]++ }
  match($0, /notify:recovered service:[a-z0-9_]+/) { recovered[substr($0, RSTART + 25, RLENGTH - 25)]++ }
  END { for (s in f) printf "%d\t%s: %d failed checks, %d restarts, %d down notices, %d recovered (%s – %s)\n",
          fail[s] + restart[s], s, fail[s], restart[s], notified[s], recovered[s], substr(f[s], 6), substr(l[s], 6)
        if (!any) print "0\tnone"
        if (disk !~ /status:ok/ && disk) { gsub(/ \.\.\. /, " ", disk); print "0\tdisks: " substr(disk, index(disk, "Disk check") + 15, 200) } }' |
  sort -rn | head -$((TOP + 2)) | cut -f2-

# cPanel keeps the output of `top` every 5 minutes (dcpumon): who had the memory just before the host restarted.
# A gap alone does not count, dcpumon stops at times by itself: the uptime after it must be shorter than the gap
if [ -d /var/log/dcpumon ]; then
  echo "== memory before the last restarts (cPanel's top every 5 minutes), and now"
  find /var/log/dcpumon -name 'toplog.*' -mmin -1500 | sed -E 's/.*toplog\.([0-9]+).*/\1 &/' | sort -n |
    awk -v since="$(date -d "$SINCE" +%s)" '$1 >= since { t[++n] = $1; f[n] = $2 }
      function up(file, cmd, h, a) { cmd = "zcat -f " file; cmd | getline h; close(cmd)  # up 5 min, | up 1:42, | up 2 days, ...
        if (h !~ / up /) return 1e9
        sub(/.* up +/, "", h); split(h, a, /[ :,]+/); return h ~ /^[0-9]+ day/ ? 1e9 : h ~ /^[0-9]+ min/ ? a[1] * 60 : a[1] * 3600 + a[2] * 60 }
      END { for (i = 2; i <= n; i++) if (up(f[i]) < t[i] - t[i - 1]) gap[++g] = i
        for (k = g > 3 ? g - 2 : 1; k <= g; k++) { i = gap[k]; print "G", t[i - 1], t[i]
          for (j = i > 3 ? i - 3 : 1; j < i; j++) print "S", t[j], f[j] }
        if (n) { print "N"; print "S", t[n], f[n] } }' |
    while read -r kind at file; do
      case $kind in
        G) echo "restarted between $(date -d "@$at" '+%m-%d %H:%M') and $(date -d "@$file" '+%H:%M'), before it:" ;;
        N) echo "now:" ;;
        S) zcat -f "$file" | awk -v at="$(date -d "@$at" '+%m-%d %H:%M')" '
          function mb(x) { return x ~ /t$/ ? x * 1048576 : x ~ /g$/ ? x * 1024 : x ~ /m$/ ? x + 0 : x / 1024 }
          /^top - / { if (n++) exit; sub(/.*load average: /, ""); sub(/,.*/, ""); load = $0; next }
          / Mem *:/ { unit = $1 ~ /^K/ ? 1 / 1024 : $1 ~ /^G/ ? 1024 : 1; sub(/.*: */, ""); total = $1 * unit; free = $3 * unit; next }
          / Swap *:/ { unit = $1 ~ /^K/ ? 1 / 1024 : $1 ~ /^G/ ? 1024 : 1; sub(/.*: */, ""); swap = $5 * unit; if (match($0, /[0-9.]+ avail/)) avail = substr($0, RSTART) * unit; next }
          $NF ~ /^(php|lsphp)/ { php++; all += mb($6); if (mb($6) > big) big = mb($6) }
          $2 == "mysql" { sql += mb($6) }
          END { printf "  %s memory available %d of %d MB, free %d, swap used %d, load %s; php %d processes %d MB (the biggest %d), mysql %d MB\n",
                  at, avail, total, free, swap, load, php, all, big, sql }' ;;
      esac
    done
fi

# the web server's error log and those rotated out of it in the last 24 hours, oldest first: cPanel rotates it at
# 1 GB, a few times a day on a busy server (error_log.2026_12_15.01); the gzipped ones are older
LOGS=$(find /etc/apache2/logs/ -maxdepth 1 -name 'error_log*' ! -name '*.gz' -mmin -1500 -printf '%T@ %p\n' | sort -n | cut -d' ' -f2)
logs() { slow grep -hE "$1" $LOGS; }
echo "(error logs read: $(echo $LOGS | wc -w))"
if [ -d /usr/local/lsws ]; then
  echo "== litespeed $(cat /usr/local/lsws/VERSION 2>/dev/null): errors and warnings by kind (/etc/apache2/logs/error_log)"
  # 2026-12-16 16:33:58.123 [ERROR] [3422598] [T0] [ip:port:HTTP2-1#APVH_site:443] message
  logs '^20[0-9-]{8} [0-9:.]+ \[(ERROR|WARN|CRIT)\]' | awk -v since="$SINCE" 'substr($0, 1, 16) >= since' |
    sed -E 's/^(.{16})[^[]*\[(ERROR|WARN|CRIT)\] \[[0-9]+\] \[T[0-9]+\] /\1\t\2 /; s/\[[^]#]*#APVH_([^]:]*)[^]]*\]/[\1]/g
      s/APVH_//g; s/[0-9]{1,3}(\.[0-9]{1,3}){3}/IP/g; s/[0-9]{3,}/N/g; s/^N-/0000-/
      s/\t.*bot detected for vhost.*DetectByWAF.*/\tWAF of litespeed blocked bots (all sites)/
      s/\tWARN Worker Pid: N, possible disk I\/O blocking.*/\tWARN Worker Pid: N, possible disk I\/O blocking (a line a second while it hangs: see below)/' |
    cut -c1-140 | kinds 10
  # "Worker Pid: 3325028, possible disk I/O blocking, hanging for 344 seconds." every second while it hangs;
  # the watchdog ends it with "Pid: 3325028, not responding, send SIGABRT!"
  echo "== litespeed: workers that hung (disk I/O blocking), each from the first to the last line"
  logs 'I/O blocking|hanging for|not responding, send SIGABRT' | awk -v since="$SINCE" 'substr($0, 1, 16) >= since {
      t = substr($0, 6, 14); if (!match($0, /Pid: [0-9]+/)) next; p = substr($0, RSTART + 5, RLENGTH - 5)
      if (/not responding/) { killed[p] = 1; next }
      if (!(p in f)) { f[p] = t; order[++n] = p } l[p] = t; if (match($0, /for [0-9]+ seconds/)) s[p] = substr($0, RSTART + 4, RLENGTH - 12) }
    END { if (!n) { print "none"; exit } for (i = 1; i <= n; i++) if (order[i] in killed) k++
      print n " workers hung, " k + 0 " of them killed by the watchdog"
      for (i = n > 12 ? n - 11 : 1; i <= n; i++) { p = order[i]; printf "%s – %s worker %s, %s s%s\n", f[p], substr(l[p], 7), p, s[p], p in killed ? ", killed" : "" } }'
  echo "== litespeed: external apps it killed (extappkill: hung or over a limit), by program"
  logs 'sendKillCmdToWatchdog' | awk -v since="$SINCE" 'substr($0, 1, 16) >= since && match($0, /:[a-z_0-9]+.\.$/) {
      a = substr($0, RSTART + 1, RLENGTH - 3); n[a]++; if (!(a in f)) f[a] = substr($0, 6, 11); l[a] = substr($0, 6, 11) }
    END { for (a in n) print n[a] "× " a " (" f[a] " – " l[a] ")" }' | sort -rn | grep . || echo none
  echo "== litespeed: restarts (lsrestart.log; reload is cPanel applying a change)"
  tail -c 300000 /usr/local/lsws/logs/lsrestart.log 2>/dev/null | awk -v since="$SINCE" "$MONTHS"'
    /^[A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9]+ [0-9:]+ [A-Z]+ [0-9]{4}$/ { t = sprintf("%s-%s-%02d %s", $6, mon[$2], $3, substr($4, 1, 5)); next }
    /LSWS running/ && t >= since { a = $1; sub(/,$/, "", a); n[a]++; if (a !~ /reload|condrestart|status/) { last[++k] = substr(t, 6) " " a } }
    END { for (a in n) s = s (s ? ", " : "") a " " n[a]; print s ? s : "none"; for (i = k > 5 ? k - 4 : 1; i <= k; i++) print last[i] }'
else
  echo "== apache: errors by kind (/etc/apache2/logs/error_log)"
  # [Wed Dec 16 12:12:07.965543 2026] [proxy:error] [pid 1:tid 2] [client ip:port] AH01114: message
  logs '^\[[A-Z][a-z]{2} [A-Z][a-z]{2} [0-9 ][0-9] [0-9:.]+ [0-9]{4}\] \[[a-z_0-9]*:(error|crit|alert|emerg)\]' |
    awk -v since="$SINCE" "$MONTHS"'{ t = sprintf("%s-%s-%02d %s", substr($5, 1, 4), mon[$2], $3, substr($4, 1, 5))
      if (t >= since) { sub(/^\[[^]]*\] /, ""); print t "\t" $0 } }' |
    sed -E 's/\[pid [^]]*\] //; s/\[client [^]]*\] //; s/[0-9]{1,3}(\.[0-9]{1,3}){3}/IP/g; s/[0-9]{3,}/N/g; s/^N-/0000-/
      s/\t.*ModSecurity: Access denied.*/\tModSecurity blocked requests (all rules)/' | cut -c1-140 | kinds 10
fi
echo "== core dumps"
slow coredumpctl list --since=-24h --no-pager --no-legend | awk 'NR == FNR { u[$1] = $2; next }
  { exe = $10; sub(/.*\//, "", exe); k = exe " signal " $8 " (user " ($6 in u ? u[$6] : $6) ")"; n[k]++; if (!(k in f)) f[k] = $2 " " substr($3, 1, 5); l[k] = $2 " " substr($3, 1, 5) }
  END { for (k in n) printf "%d× %s (%s – %s)\n", n[k], k, substr(f[k], 6), substr(l[k], 6) }' "$U" - |
  sort -rn | head -$TOP | grep . || echo "systemd-coredump: none"
echo "by day, the last 7 days:"
slow coredumpctl list --since=-7d --no-pager --no-legend | awk '{ e = $10; sub(/.*\//, "", e); n[substr($2, 6) " " e]++ }
  END { for (k in n) print k " " n[k] }' | sort | tr '\n' ';' | sed 's/;$/\n/; s/;/; /g'
[ -d /tmp/lshttpd/bak_core ] && echo "litespeed bak_core: $(find /tmp/lshttpd/bak_core -type f -mmin -1440 | wc -l) new, $(du -sh /tmp/lshttpd/bak_core | cut -f1) in all"

echo "== php-fpm pools at max_children"
for f in /opt/cpanel/ea-php*/root/usr/var/log/php-fpm/error.log /opt/alt/php*/var/log/php-fpm.log; do [ -f "$f" ] && tail -c 2000000 "$f"; done |
  awk -v since="$SINCE" "$MONTHS"'/max_children/ { split(substr($1, 2), d, "-"); t = sprintf("%s-%s-%s %s", d[3], mon[d[2]], d[1], substr($2, 1, 5))
    if (t >= since && match($0, /\[pool [^]]*\].*setting \([0-9]+\)/)) { p = substr($0, RSTART + 6, RLENGTH - 6); sub(/\].*\(/, " (max ", p); print t "\t" p } }' | kinds |
  grep . || echo none

# which script holds a process: php-fpm writes it only when request_slowlog_timeout is set for the pool
echo "== php slow requests"
S=$(grep -lsE '^[[:space:]]*request_slowlog_timeout[[:space:]]*=[[:space:]]*[1-9]' /opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf |
  xargs -r sed -nE 's/^[[:space:]]*slowlog[[:space:]]*=[[:space:]]*//p' | sort -u)
if [ -n "$S" ]; then
  # [30-Dec-2026 08:24:01]  [pool x] pid 1 / script_filename = /home/x/index.php / [0x..] mysqli_query() /home/x/db.php:20
  for f in $S; do [ -f "$f" ] && tail -c 1000000 "$f"; done | awk -v since="$SINCE" "$MONTHS"'
    match($0, /\[pool [^]]*\] pid/) { split(substr($1, 2), d, "-"); t = sprintf("%s-%s-%s %s", d[3], mon[d[2]], d[1], substr($2, 1, 5))
      p = substr($0, RSTART + 6, RLENGTH - 11); first = 1; next }
    /^script_filename/ { s = $3; sub(/.*\//, "", s); next }
    /^\[0x/ && first { first = 0; f = $3; sub(/.*\//, "", f); if (t >= since) print t "\tslow php of " p ": " s " in " $2 " " f }' | kinds |
    grep . || echo none
else echo "not recorded (request_slowlog_timeout is not set for any pool)"; fi

# the web server says only "Primary script unknown" or 500: why php stopped is in the site's own log
echo "== php fatal errors of the sites"
{ sed -nE 's/^[[:space:]]*php_admin_value\[error_log\][[:space:]]*=[[:space:]]*//p' /opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf
  awk -F'==' '$5 ~ /^\/home/ { print $5 "/error_log" }' /etc/userdatadomains; } 2>/dev/null | sort -u | tr '\n' '\0' |
  xargs -0 -r sh -c 'find "$@" -maxdepth 0 -type f -mmin -1440 -printf "%T@ %p\n"' sh | sort -rn | head -8 | cut -d' ' -f2- |
  while read -r f; do
    # [30-Dec-2026 07:16:16 UTC] PHP Fatal error:  Uncaught Error: ... in /home/x/public_html/wp-content/themes/y/z.php:115
    site=$(echo "$f" | sed -E 's#.*/([^/]+)\.php\.error\.log$#\1#; s#.*/([^/]+)/error_log$#\1#')
    slow tail -c 20000000 "$f" | grep -aE '^\[[0-9]{2}-[A-Z][a-z]{2}-[0-9]{4} [0-9:]{8} [A-Za-z_/+-]+\] PHP (Fatal|Parse) error' | tail -5000 |
      sed -E "s#^\[([^ ]+) ([^ ]+) ([^]]+)\] PHP (Fatal|Parse) error: *#\1 \2\t\3\t$site: \4: #
        s#/home[^ ]*/wp-content/(plugin|theme)s/([^/ ]+)/([^ ]*/)?([^/ ]+)#\1 \2 \4#g; s#/home[^ ]*/([^/ ]+)#\1#g
        s/'[^']*'@'[^']*'/Q/g; s/(memory size of|allocate) [0-9]+/\1 N/g" | cut -c1-240
  done > "$M"
if [ -s "$M" ]; then
  # each line's zone is its own (php.ini): in the host's, a zone at a time
  cut -f2 "$M" | sort -u | while read -r zone; do
    awk -F'\t' -v z="$zone" '$2 == z { print $1 "\t" $3 }' "$M" > "$M.z"
    cut -f1 "$M.z" | sed "s#.*#TZ=\"$zone\" &#" | date -f - '+%F %R' | paste - "$M.z" | cut -f1,3; done |
    awk -v since="$SINCE" 'substr($0, 1, 16) >= since' | sort | kinds | grep . || echo none
else echo none; fi

if [ -d /usr/local/jetapps/var/log/jetbackup5/queue ]; then
  echo "== jetbackup: errors in the logs of its jobs"
  # [30/Dec/2026 22:00:02 +0000] [PID 1] [ERROR] Destination "x" disk space usage reached to the limit of 95%
  slow find /usr/local/jetapps/var/log/jetbackup5/queue -maxdepth 1 -name '*.log' -mmin -1440 -exec grep -ahE '^\[[^]]+\] \[PID [0-9]+\] \[ERROR\]' {} + | tr -d '\r' |
    sed -E 's/Retry [0-9]+\/[0-9]+ - //; s/ \(#[0-9a-f]+\)//; s#^\[([0-9]+)/([A-Z][a-z]+)/([0-9]+) ([0-9:]+) ([+-][0-9]+)\] \[PID [0-9]+\] \[ERROR\] *#\1 \2 \3 \4 \5\t#' | tail -5000 | cut -c1-220 > "$M"
  [ -s "$M" ] && cut -f1 "$M" | date -f - '+%F %R' | paste - "$M" | cut -f1,3 | awk -v since="$SINCE" 'substr($0, 1, 16) >= since' | sort | kinds | grep . || echo none
fi

if [ -f /etc/cloudlinux-release ]; then
  echo "== cloudlinux: accounts that hit their LVE limits (faults)"
  slow lveinfo --period=1d --by-fault=any --limit=$TOP --show-columns ID,EPf,PMemF,NprocF,IOf,IOPSf,CPUf --csv |
    awk -F, 'NR == FNR { split($0, a, " "); u[a[1]] = a[2]; next } FNR > 1 && $1 ~ /^[0-9]+$/ {
      s = ""; for (i = 2; i <= 7; i++) if ($i > 0) s = s (s ? ", " : "") h[i] " " $i; if (s) print ($1 in u ? u[$1] : "lve " $1) ": " s }
      FNR == 1 { for (i = 2; i <= 7; i++) h[i] = $i }' "$U" - | grep . || echo none
  echo "== cloudlinux: processes the kernel killed for an account's memory limit (LVE), and outside LVE"
  slow journalctl -k --since -24h --no-pager -q | awk 'NR == FNR { split($0, a, " "); u[a[1]] = a[2]; next }
    match($0, /oom_memcg=\/lve[0-9]+/) { id = substr($0, RSTART + 14, RLENGTH - 14); n[id in u ? u[id] : "lve " id]++ }
    /Out of memory: Killed process/ { out++ }
    END { for (k in n) print n[k] " " k | "sort -rn | head -'$TOP'"; close("sort -rn | head -'$TOP'")
      print "outside LVE (the whole server): " out + 0 }' "$U" -
fi

if command -v imunify360-agent >/dev/null 2>&1; then
  echo "== imunify"
  slow imunify360-agent malware malicious list --json --limit 1000 | tr '{' '\n' | awk '
    /"max_count"/ { match($0, /"max_count": [0-9]+/); total = substr($0, RSTART + 13, RLENGTH - 13) }
    match($0, /"username": "[^"]*"/) { n[substr($0, RSTART + 13, RLENGTH - 14)]++ }
    match($0, /"license_type": "[^"]*"/) { lic = substr($0, RSTART + 17, RLENGTH - 18) }
    END { print lic ": malicious files " total + 0; for (k in n) print n[k] " " k | "sort -rn | head -5 | sed \"s/^/  account: /\"" }'
  slow imunify360-agent get --period 1d --json --limit 5000 | tr '{' '\n' | grep -o '"name": "[^"]*"' |
    cut -d'"' -f4 | sort | uniq -c | sort -rn | head -$TOP | awk '{ c = $1; $1 = ""; print "incidents" $0 ": " c }'
fi

if command -v exim >/dev/null 2>&1; then
  echo "== exim"
  echo "queue $(slow exim -bpc), frozen $(slow exiqgrep -zc | awk '{print $1}')"
  [ -s /var/log/exim_paniclog ] && awk -v since="$SINCE" 'substr($0, 1, 16) >= since { n++; l = $0 }
    END { if (n) print "paniclog: " n " lines, the last: " substr(l, 21, 150) }' /var/log/exim_paniclog
  # who sends: U= a script of the account, A=dovecot_*: a mailbox logged in over SMTP, by its domain's account
  tail -c 30000000 /var/log/exim_mainlog 2>/dev/null | awk -v since="$SINCE" -v hour="$HOUR" '
    NR == FNR { sub(/:/, "", $1); d[$1] = $2; next }
    { t = substr($0, 1, 16) } t < since { next }
    / <= / && t >= hour { who = ""; if (match($0, / U=[^ ]+/)) who = substr($0, RSTART + 3, RLENGTH - 3) " (script)"
      else if (match($0, / A=dovecot_[a-z]+:[^ ]+/)) { a = substr($0, RSTART, RLENGTH); sub(/.*@/, "", a); who = (a in d ? d[a] : a) " (smtp login)" }
      if (who) n[who]++; all++ }
    /exceeded the max emails per hour/ && match($0, /Domain [^ ]+/) { a = substr($0, RSTART + 7, RLENGTH - 7); over[a in d ? d[a] : a]++ }
    /max defers and failures/ && match($0, /Domain [^ ]+/) { a = substr($0, RSTART + 7, RLENGTH - 7); defers[a in d ? d[a] : a]++ }
    END { print "sent in the last hour: " all + 0
      for (k in n) printf "%d %s\n", n[k], k | "sort -rn | head -5 | sed \"s/^/  /\""; close("sort -rn | head -5 | sed \"s/^/  /\"")
      for (k in over) print "over the max emails per hour (24 h): " k " " over[k]
      for (k in defers) print "over the max defers and failures (24 h): " k " " defers[k] }' /etc/userdomains -
fi

services
mysql_part

echo "== cphulk: logins blocked"
tail -c 2000000 /usr/local/cpanel/logs/cphulkd.log 2>/dev/null | awk -v since="$SINCE" '
  /Login Blocked/ && substr($0, 2, 16) >= since && match($0, /\[Service\]=\[[^]]*\]/) { n[substr($0, RSTART + 11, RLENGTH - 12)]++; all++ }
  END { for (s in n) r = r (r ? ", " : "") s " " n[s]; print all ? all " (" r ")" : "none" }'
}

# the check may be on every client host: MySQL and the cron scripts are worth reading without cPanel too
if [ ! -d /usr/local/cpanel ]; then
  # without root nothing of it can be read, and "none" would be a lie
  [ "$(id -u)" = 0 ] || { echo "OK - not a cPanel server"; exit 0; }
  main() { echo "OK - not a cPanel server: only its MySQL and cron scripts, the last 24 hours (since $SINCE)"; services; mysql_part; }
fi

# nothing that points at a person or a client leaves the host: addresses, IPs, files in the accounts
main 2>/dev/null | sed -E 's/[[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]{2,}/EMAIL/g
  s/\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b/IP/g; s#(/home[0-9]*/[^/ ]+)/[^] ,)]*#\1/…#g' | head -c 12000
exit 0
