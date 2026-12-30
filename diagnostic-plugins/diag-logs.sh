#!/bin/sh
# The journal and the kernel of the last 48 hours for the incident assistant, by kind with the count and the first and
# last time: read only, always OK, a few KB. No parameters (Icinga runs it as is), so the assistant matches the times
# to the problem itself.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# times in UTC, whatever the host's zone: the assistant shows them in its own
TZ=UTC; export TZ
# The journal of other units needs root or the systemd-journal/adm group: run as root through sudo when
# /etc/sudoers.d/icinga allows this script, else with what the agent's user can see.
[ "$(id -u)" = 0 ] || ! sudo -n -l "$0" >/dev/null 2>&1 || exec sudo -n "$0"
echo "OK - logs, the last 48 hours, times in UTC"
[ "$(id -u)" = 0 ] || id -nG | grep -qwE 'systemd-journal|adm|wheel' ||
  echo "(not root and not in systemd-journal or adm: only the agent's own entries may show)"
# The output is seen in Icinga Web: mask passwords (the forms of the assistant's core/redact.py), addresses and
# e-mails here, on the host, then cut the line.
mask() {
  sed -E -e "s/((pass(word|wd)?|парола|pwd|secret|token|api[_-]?key)[[:space:]]*[=:][[:space:]]*['\"]?)[^[:space:]'\",;)]+/\1***/gI" \
    -e "s/(identified[[:space:]]+by[[:space:]]+)('[^']*'|\"[^\"]*\"|[^[:space:]]+)/\1***/gI" \
    -e "s#(://[^/[:space:]:@]+:)[^/[:space:]@]+@#\1***@#g" \
    -e "s/[[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]+/***@***/g" \
    -e "s/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/x.x.x.x/g" | cut -c1-220
}
# short-iso lines of the journal (or dmesg -T) → one line a kind: "x<count>  <first> – <last>  unit: an example",
# the times as "dd.mm HH:MM".
# The kind is the unit and the message with every e-mail as E and every number and id as N, so the same error counts
# once.
group() {
  out=$(awk -v skip="$2" '
    # a line of its own only: not the rest of an entry of many lines (the stack of a core dump)
    !/^[0-9][0-9][0-9][0-9]-/ && !/^\[/ { next }
    { if (substr($0, 1, 1) == "[") { t = substr($0, 2, index($0, "]") - 2); m = substr($0, index($0, "]") + 2)
        split(t, a, " "); t = sprintf("%02d.%02d %s", a[3], (index("JanFebMarAprMayJunJulAugSepOctNovDec", a[2]) + 2) / 3, substr(a[4], 1, 5))
        u = "kernel" }
      else { t = substr($1, 9, 2) "." substr($1, 6, 2) " " substr($1, 12, 5); u = $3
        sub(/\[[0-9]+\]/, "", u); sub(/:$/, "", u); m = $0; sub(/^[^ ]+ [^ ]+ [^ ]+ */, "", m) }
      if (u == skip) next
      k = m; gsub(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/, "E", k); gsub(/[0-9a-fA-F]*[0-9][0-9a-fA-F]*/, "N", k); k = u ": " k
      if (!(k in n)) { first[k] = t; example[k] = u ": " m }
      n[k]++; last[k] = t }
    END { for (k in n) printf "%d\t%s\t%s\t%s\n", n[k], first[k], last[k], example[k] }' |
    sort -t "$(printf '\t')" -k1,1nr | head -n "$1" |
    awk -F '\t' '{ print "x" $1 "  " ($2 == $3 ? $2 : $2 " – " $3) "  " $4 }' | mask)
  [ -n "$out" ] && echo "$out" || echo "none"
}
# "2026-12-30T14:17:13+0200 rest" → the same in UTC
utc() {
  u=$(mktemp) || return
  cat > "$u"
  if grep -q '^\[' "$u"; then cat "$u"  # dmesg -T
  else cut -d' ' -f1 "$u" | date -f - +%Y-%m-%dT%H:%M:%S%z | paste -d ' ' - "$u" | sed -E 's/^([^ ]+) [^ ]+ /\1 /'; fi
  rm -f "$u"
}
if command -v journalctl >/dev/null; then
  J="timeout 20 journalctl --since -48h -o short-iso --no-pager -q"
  echo "== errors by unit (count, first – last), without the kernel"
  $J -p err 2>/dev/null | group 20 kernel
  echo "== no space left on device, any level"
  # the journal filters it itself (5 s for 3 million lines on jump19, grep 47 s); an old journalctl cannot (no -g,
  # or built without pattern matching) and says so
  if [ -z "$(journalctl -q -n 1 -g x 2>&1 >/dev/null)" ]; then
    $J -g 'no space left on device' 2>/dev/null
  else
    $J 2>/dev/null | grep -i 'no space left on device'
  fi | group 10
  echo "== units that failed or restarted"
  $J _PID=1 2>/dev/null | grep -E 'Failed with result|Scheduled restart job|Main process exited' |
    grep -vE '\.scope|session-|user@' | group 10
fi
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
# the kernel: oom kills, disk and filesystem errors, crashes, tasks stuck on I/O
KERNEL='Killed process|Out of memory|I/O error|EXT4-fs error|XFS.*(error|[Cc]orrupt)|Remounting filesystem read-only|segfault|blocked for more than|nvme.*timeout|ata[0-9.]+:.*(failed|exception)'
echo "== kernel: oom kills, disk and filesystem errors, crashes, hung tasks$(kernel_since 48)"
kernel_log 48 "$KERNEL" | utc | group 10
exit 0
