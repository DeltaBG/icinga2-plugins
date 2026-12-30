#!/bin/sh
# Web traffic snapshot for the incident assistant: read only, always OK, a few KB however big the traffic.
# The last full minute of the access logs is counted here; only totals and the top 5 leave the host.
# Reads at most CAP bytes of logs in all for it, so a flood does not load the host further.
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

# A check that gets no answer may still have reached the site: then it is not the network. The web server writes such a
# request with an empty answer (Apache, LiteSpeed) or 499 (nginx). The ends of the logs written in the last hour.
echo "== requests of the monitoring (check_http) and of the assistant that reached the sites here, the last hour"
files=$(logs -mmin -60 | sort -u); count=$(echo "$files" | grep -c .); per=$((60000000 / (count + 1))); [ "$per" -gt 5000000 ] && per=5000000
hours="$(date -d '-1 hour' '+%d/%b/%Y:%H') $(date '+%d/%b/%Y:%H')"
for f in $files; do
  site=$(basename "$f" | sed -E 's/(-ssl_log|[._-]?access[._]log)$//; s/^$/main/')
  tail -c "$per" "$f" | grep -aE '"GET .*(check_http|incident-assistant)' | sed "s|^|$site |"
done | awk -v hours="$hours" -v from="$(date -d '-1 hour' +%H:%M:%S)" -v old="$(date -d '-1 hour' +%d/%b/%Y:%H)" '
  { i = index($0, "["); t = substr($0, i + 13, 8); h = substr($0, i + 1, 14); if (!index(hours, h) || (h == old && t < from)) next
    split($0, q, "\""); split(q[3], st, " "); s = $1; n[s]++; last[s] = t
    if (st[1] == 499 || (st[1] == 200 && (st[2] == 0 || st[2] == "-"))) { e[s]++; when[s] = when[s] (when[s] ? ", " : "") t } }
  END { for (s in n) printf "%d\t%s: %d requests arrived, the last %s%s\n", e[s], s, n[s], last[s],
          (e[s] ? "; " e[s] " of them arrived but got no answer before the check gave up: the site was slow, not the network (" substr(when[s], 1, 100) ")" : "") }' |
  sort -t "$(printf '\t')" -k1,1nr -k2,2 | head -12 | cut -f2- | grep . || echo "none in the logs"

# The last 24 hours of the logs in which most was written: when the traffic changed, so that a flood which is over
# still shows. A log may be gigabytes, so it is not read: its lines are in order of time, so the place of every 10
# minutes is searched for (a few KB a step), and 32 KB of each 10 minutes give the length of a line and the addresses.
echo "== access logs, the last 24 hours, estimated from samples in steps of 10 minutes: requests an hour, how many of 100 are from different addresses"
command -v perl >/dev/null || echo "no perl"
command -v perl >/dev/null && logs -mmin -1440 -size +0 -printf '%s %p\n' | sort -rn | head -60 | cut -d' ' -f2- |
  timeout 20 nice -n 19 perl -MTime::Local -MPOSIX=strftime -e '
  my ($step, $many, $sites) = (600, 12, 2); my $now = time; my $from = $now - 86400;
  my %mon; @mon{qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec)} = 0 .. 11;
  sub when { $_[0] =~ m{\[(\d+)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)\]} && exists $mon{$2} or return;
    return timegm($6, $5, $4, $1, $mon{$2}, $3) - ($7 . "1") * ($8 * 3600 + $9 * 60) }
  # the time of the first whole line after a place in the file
  sub at { my ($f, $pos) = @_; seek $f, $pos, 0; <$f> if $pos; for (1 .. 5) { my $l = <$f>; defined $l or return; my $t = when($l); return $t if $t } return }
  sub place { my ($f, $t, $lo, $hi) = @_;
    while ($hi - $lo > 4096) { my $mid = int(($lo + $hi) / 2); my $x = at($f, $mid); if (defined $x && $x < $t) { $lo = $mid } else { $hi = $mid } }
    return $hi }
  my %site;
  while (my $p = <STDIN>) { chomp $p; open my $f, "<", $p or next; my $size = -s $f; my $first = at($f, 0) or next;
    my $start = $first >= $from ? 0 : place($f, $from, 0, $size);
    (my $s = $p) =~ s{.*/}{}; $s =~ s/[.-](\d+|bkup|bak|old|orig)$//;   # a log put aside is of the same site
    $s =~ s/(-ssl_log|[._-]?access[._]log)$//; $s = "main" if $s eq "";
    push @{$site{$s}{logs}}, [$f, $start, $size, $first]; $site{$s}{day} += $size - $start; $site{$s}{size} += $size;
    $site{$s}{since} = $first if !$site{$s}{since} || $first < $site{$s}{since} }
  my @top = sort { $site{$b}{day} <=> $site{$a}{day} } keys %site; splice @top, $sites if @top > $sites;
  @top = grep { $site{$_}{day} * 10 >= $site{$top[0]}{day} } @top;
  for my $s (@top) { my (@n, @seen, @ips, @bots); my $total = 0; my $slots = 86400 / $step;
    my $begin = $site{$s}{since} > $from ? int(($site{$s}{since} - $from) / $step) : 0;  # no log before it, not no traffic
    for my $log (@{$site{$s}{logs}}) { my ($f, $lo, $size) = @$log;
      for my $i (0 .. $slots - 1) { last if $lo >= $size;
        my $hi = $i == $slots - 1 ? $size : place($f, $from + ($i + 1) * $step, $lo, $size); $hi > $lo or next;
        my $take = $hi - $lo > 32768 ? 32768 : $hi - $lo; my $pos = $lo + int(($hi - $lo - $take) / 2);
        seek $f, $pos, 0; my $l; $l = <$f> if $pos; my ($lines, $bytes, %ip) = (0, 0);
        while (tell($f) < $pos + $take && defined($l = <$f>)) { $lines++; $bytes += length $l;
          my ($ip) = $l =~ /(?:^|\s)((?:\d+\.){3}\d+|[0-9a-f]+:[0-9a-f:]+)\s/; $ip{$ip // ""}++;
          $bots[$i]++ if $l =~ /bot|crawl|spider/i }
        if ($lines) { my $k = ($hi - $lo) * $lines / $bytes; $n[$i] += $k; $total += $k; $seen[$i] += $lines; $ips[$i] += keys %ip }
        $lo = $hi } }
    # neighbours with about the same traffic are one line (the 100: a small site is not cut into pieces);
    # fewer lines by a wider "about"
    my @r; for (my $far = 2; ; $far *= 1.4) { @r = ();
      for my $i ($begin .. $slots - 1) { my $x = $n[$i] // 0; my $last = $r[-1];
        my $mean = $last ? $last->{n} / ($last->{to} - $last->{from}) : 0; my ($a, $b) = ($x + 100, $mean + 100);
        if ($last && $a < $b * $far && $b < $a * $far) { $last->{to} = $i + 1 } else { push @r, $last = {from => $i, to => $i + 1} }
        $last->{n} += $x; $last->{seen} += $seen[$i] // 0; $last->{ips} += $ips[$i] // 0; $last->{bots} += $bots[$i] // 0 }
      last if @r <= $many }
    printf "%s: about %d requests; %d MB of logs since %s\n", $s, $total, $site{$s}{size} / 1048576, strftime("%m-%d %H:%M", localtime $site{$s}{since});
    for (@r) { my $h = ($_->{to} - $_->{from}) * $step / 3600;
      printf "  %s – %s: %d an hour", (map { strftime("%m-%d %H:%M", localtime($from + $_ * $step)) } $_->{from}, $_->{to}), $_->{n} / $h;
      printf ", %d of 100 from different addresses, %d of 100 say they are bots", 100 * $_->{ips} / $_->{seen}, 100 * $_->{bots} / $_->{seen} if $_->{seen};
      print "\n" } }'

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
