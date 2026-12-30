#!/bin/sh
# Web traffic snapshot for the incident assistant: read only, always OK, a few KB however big the traffic.
# The last full minute of the access logs is counted here; only totals and the top 5 leave the host.
# Reads at most CAP bytes of logs in all, so a flood does not load the host further.
CAP=20000000
TOP=5
LOGS="/var/log/apache2/domlogs /usr/local/apache/domlogs /var/log/virtualmin /var/log/nginx /var/log/httpd /var/log/apache2"
PATH=/usr/sbin:/usr/bin:/sbin:/bin

# The logs are root's and CloudLinux hides other users' processes (hidepid=2): run as root through sudo when
# /etc/sudoers.d/icinga allows this script, else with what the agent's user can see.
[ "$(id -u)" = 0 ] || ! sudo -n -l "$0" >/dev/null 2>&1 || exec sudo -n "$0"
echo "OK - web snapshot"
[ "$(id -u)" = 0 ] || echo "(not root: no logs and only the agent's own processes)"

me=" $(hostname -I 2>/dev/null) 127.0.0.1 ::1 "   # this server's own addresses
logs() { find $LOGS -maxdepth 1 -type f ! -name '*.gz' ! -name '*bytes_log' ! -name '*error*' ! -name '*ftp*' \
  ! -name '*modsec*' ! -name 'suphp*' "$@" 2>/dev/null; }

echo "== listening on 80/443: waiting to be accepted of the limit"
ss -Hltn '( sport = :80 or sport = :443 )' 2>/dev/null | awk '!seen[$4]++ {
  printf "%s %d of %d%s\n", $4, $2, $3, ($3 && $2 * 2 > $3 ? " (full: the server is not taking new connections)" : "") }'
r=$(curl -sk -o /dev/null -m 5 -w '%{http_code} %{time_total}' http://127.0.0.1/robots.txt 2>/dev/null)
case "$r" in 000*) echo "a request from here to 127.0.0.1: failed after ${r#* } s (refused, reset or no answer)" ;;
  *) echo "a request from here to 127.0.0.1: ${r% *} in ${r#* } s" ;; esac

echo "== connections to 80/443"
ss -Htn state established '( sport = :80 or sport = :443 )' 2>/dev/null | awk -v top=$TOP -v me="$me" '
  { ip = $4; sub(/:[0-9]+$/, "", ip); gsub(/[][]/, "", ip); sub(/^::ffff:/, "", ip); if (!n[ip]++) ips++; all++ }
  END { printf "established %d from %d addresses\n", all, ips
        for (i in n) print n[i], i (index(me, " " i " ") ? " (this server)" : "") | "sort -rn | head -" top }'
echo "syn-recv $(ss -Htn state syn-recv 2>/dev/null | wc -l)"

# a site that calls itself or a neighbour over HTTP waits on the same web server: who holds such connections
echo "== requests from this server to its own 80/443"
{ ps -eo pid=,args= 2>/dev/null | sed 's/^ */P /'
  ss -Htnp state established '( dport = :80 or dport = :443 )' 2>/dev/null | sed 's/^/S /'; } | awk -v top=$TOP -v me="$me" '
  $1 == "P" { pid = $2; $1 = $2 = ""; sub(/^ +/, ""); cmd[pid] = substr($0, 1, 40); next }
  { ip = $5; port = ip; sub(/:[0-9]+$/, "", ip); sub(/.*:/, ":", port); gsub(/[][]/, "", ip); sub(/^::ffff:/, "", ip)
    pid = "?"; if (match($0, /pid=[0-9]+/)) pid = substr($0, RSTART + 4, RLENGTH - 4)
    c = pid in cmd ? cmd[pid] : "pid " pid
    if (!index(me, " " ip " ")) { if (c ~ /^(php-fpm: pool|lsphp)/) out[c " -> " port]++; next }
    # a proxy in front of the web server (Imunify360 WebShield, nginx, varnish, haproxy) passes on visitor
    # requests: its connections here are normal, not a site calling itself
    if (c ~ /im360|webshield|nginx|varnish|haproxy/) c = c " (proxy in front of the web server)"
    n[c " -> " port]++; all++ }
  END { if (!all) print "none"; for (k in n) print n[k], k | "sort -rn | head -" top; close("sort -rn | head -" top)
        for (k in out) { if (!o++) print "php that waits for or talks to another server:"; print "  " out[k], k | "sort -k1,1rn | head -" top } }'

for r in /tmp/lshttpd/.rtreport*; do
  [ -r "$r" ] || continue
  echo "== litespeed $r (per second)"
  grep -m1 '^REQ_RATE \[\]' "$r" | sed 's/, TOTAL_.*//; s/REQ_RATE \[\]: //'
  grep '^REQ_RATE \[[^]]' "$r" | sed -E 's/^REQ_RATE \[([^]]*)\]: REQ_PROCESSING: ([0-9]+), REQ_PER_SEC: ([0-9.]+).*/\3 \2 \1/' \
    | sort -rn | head -$TOP | awk '{print $1 " req/s, " $2 " in progress: " $3}'
done

echo "== php: processes of each pool of the limit, how long they have run, and its pm mode"
# a pool is its name and its PHP (www is in every version); with pm ondemand a process lives only while it
# works, so old ones are stuck in a request; with dynamic or static they live on and their age says nothing
{ grep -Hs -e '^\[' -e '^[[:space:]]*pm[[:space:]]*=' -e '^[[:space:]]*pm.max_children' -e '^[[:space:]]*pm.process_idle' \
    /opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf /etc/php/*/fpm/pool.d/*.conf /etc/php-fpm.d/*.conf \
    /etc/opt/remi/php*/php-fpm.d/*.conf | sed 's/^/C /'
  grep -Hs '^RssAnon' /proc/[0-9]*/status | sed -E 's#^/proc/([0-9]+)/status:RssAnon:#M \1#'
  ps -eo pid=,ppid=,etimes=,args= 2>/dev/null | sed 's/^ */P /'; } | awk -v ram="$(awk '/^MemTotal/ { print int($2 / 1024) }' /proc/meminfo)" '
  # the service to restart, from where the pool or its master is set up
  function service(f) {
    if (match(f, /ea-php[0-9]+/)) return substr(f, RSTART, RLENGTH) "-php-fpm"
    if (match(f, /\/etc\/php\/[0-9.]+\//)) return "php" substr(f, RSTART + 9, RLENGTH - 10) "-fpm"
    if (match(f, /remi\/php[0-9]+/)) return substr(f, RSTART + 5, RLENGTH - 5) "-php-fpm"
    return "php-fpm" }
  $1 == "C" { f = $2; sub(/:.*/, "", f); l = substr($0, length(f) + 4); v = l; sub(/.*=[ \t]*/, "", v)
              if (l ~ /^\[/) { gsub(/[][ \t]/, "", l); key[f] = l " (" service(f) ")" }
              else if (l ~ /max_children/) lim[key[f]] = v + 0
              else if (l ~ /idle/) idle[key[f]] = v
              else mode[key[f]] = v
              next }
  $1 == "M" { mem[$2] = $3 / 1024; next }  # its own memory, without what the processes share; not on old kernels
  $5 == "php-fpm:" && $6 == "master" { master[$2] = service($0); next }
  $5 == "php-fpm:" && $6 == "pool" { c++; name[c] = $7; parent[c] = $3; age[c] = $4 + 0; own[c] = mem[$2] }
  END { # a master may come after its pool in ps (pid numbers wrap), so they meet only here
        for (i = 1; i <= c; i++) { k = name[i] " (" master[parent[i]] ")"; n[k]++; t = age[i]
          mb[k] += own[i]; if (own[i] > big[k]) big[k] = own[i]
          if (!(k in old) || t > old[k]) old[k] = t; if (!(k in new) || t < new[k]) new[k] = t }
        for (k in n) printf "%d %d of %s fpm %s, running %d to %d s, pm %s%s\n", n[k], n[k],
                            (k in lim ? lim[k] : "?"), k, new[k], old[k],
                            (k in mode ? mode[k] : "?") (mode[k] == "ondemand" ? ", idle timeout " (k in idle ? idle[k] : "10s") : ""),
                            (k in lim && n[k] >= lim[k] && mode[k] != "static" ? " (full)" : "") \
                            (mb[k] ? sprintf(", memory %d MB, the biggest %d MB", mb[k], big[k]) \
                              (k in lim ? sprintf(", at the limit about %d of the %d MB of the host", lim[k] * mb[k] / n[k], ram) : "") : "") }' \
  | sort -rn | head -$TOP | cut -d" " -f2-
# LiteSpeed (lsphp) and Apache mod_fcgid/suexec (php74-cgi, php-cgi): no pools, processes of a user, that is of a
# site, which live on between requests, so their age says little; how many each user has says which site is busy
ps -eo user:32=,etimes=,comm= 2>/dev/null | awk '$3 == "lsphp" || $3 ~ /^php[0-9.]*-cgi$/ { k = $1 " " $3; n[k]++
    if (!(k in lo) || $2 < lo[k]) lo[k] = $2; if ($2 > hi[k]) hi[k] = $2 }
  END { for (k in n) { split(k, p, " "); print n[k], p[2], p[1] ", running", lo[k], "to", hi[k], "s" } }' |
  sort -rn | head -$TOP
# "server reached pm.max_children setting (20)": the pool and its limit, the last few times
tail -qn 300 /opt/cpanel/ea-php*/root/usr/var/log/php-fpm/error.log /var/log/php*-fpm.log /var/log/php-fpm/error.log \
  /var/opt/remi/php*/log/php-fpm/error.log 2>/dev/null | grep 'max_children' | tail -3 | cut -c1-160

minute=$(date -d '-1 min' '+%d/%b/%Y:%H:%M')
files=$(logs -mmin -2 | sort -u)
count=$(echo "$files" | grep -c .)
echo "== access logs, minute ${minute#*:} ($count logs written in the last 2 minutes)"
last=$(logs -printf '%T@\n' | sort -n | tail -1); last=${last%.*}
[ -n "$last" ] && echo "the last write to any access log: $(date -d @$last +%T), $(( $(date +%s) - last )) s ago"
[ "$count" -gt 0 ] || exit 0
per=$((CAP / count)); [ "$per" -gt 5000000 ] && per=5000000
for f in $files; do
  site=$(basename "$f" | sed -E 's/(-ssl_log|[._-]?access[._]log)$//; s/^$/main/')
  # the window is cut when even the first line read is already from this minute
  tail -c "$per" "$f" | awk -v s="$site" -v m="[$minute" 'NR == 2 && index($0, m) {print "CUT", s} index($0, m) {print s, $0}'
done | awk -v top=$TOP '
  $1 == "CUT" { cut[$2] = 1; next }
  { site = $1; ip = ""
    for (i = 2; i <= 4; i++) if ($i ~ /^[0-9a-f.:]+$/ && $i ~ /[.:]/) { ip = $i; break }
    split($0, q, "\""); split(q[2], r, " "); path = r[2]; sub(/\?.*/, "", path); split(q[3], st, " ")
    all++; s[site]++; a[ip]++; p[site " " substr(path, 1, 70)]++; u[substr(q[6], 1, 70)]++; c[substr(st[1], 1, 1) "xx"]++ }
  END {
    if (!all) { print "0\t0\tno requests in this minute"; exit }
    printf "0\t0\trequests %d from %d addresses\n", all, length(a)
    t = ""; for (k in c) t = t sprintf("%s %d (%d%%)  ", k, c[k], 100 * c[k] / all); print "1\t0\t" t
    for (k in s) print "2 site\t" s[k] "\t" s[k] " " k (k in cut ? " (and more: read limit)" : "")
    for (k in a) print "3 ip\t" a[k] "\t" a[k] " " int(100 * a[k] / all) "% " k
    for (k in p) print "4 path\t" p[k] "\t" p[k] " " k
    for (k in u) print "5 agent\t" u[k] "\t" u[k] " " k
  }' | sort -t "$(printf '\t')" -k1,1 -k2,2nr | awk -F '\t' -v top=$TOP '
  $1 ~ /^[01]$/ { print $3; next }
  { if ($1 != last) { last = $1; n = 0; sub(/^[0-9] /, "", $1); print "-- top " $1 } if (++n <= top) print "  " $3 }'
exit 0
