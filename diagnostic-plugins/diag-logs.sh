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
  kernel=$($J -k 2>/dev/null)
fi
# the kernel: oom kills, disk and filesystem errors, crashes, tasks stuck on I/O (dmesg only since boot)
KERNEL='Killed process|Out of memory|I/O error|EXT4-fs error|XFS.*(error|[Cc]orrupt)|Remounting filesystem read-only|segfault|blocked for more than|nvme.*timeout|ata[0-9.]+:.*(failed|exception)'
if [ -n "$kernel" ]; then
  echo "== kernel: oom kills, disk and filesystem errors, crashes, hung tasks"
  echo "$kernel" | grep -E "$KERNEL" | group 10
else
  echo "== kernel: oom kills, disk and filesystem errors, crashes, hung tasks (dmesg: since boot)"
  dmesg -T 2>/dev/null | grep -E "$KERNEL" | group 10
fi
exit 0
