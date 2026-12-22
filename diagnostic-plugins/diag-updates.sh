#!/bin/sh
# Pending package updates of the host for the incident assistant, which picks the important ones for the host's
# role. The package cache as it is; with --refresh it first fetches fresh package lists, stopped after REFRESH
# seconds: apt-get update (apt writes a list only when it is whole, so a stop leaves the old one), yum/dnf makecache into
# a cache of its own (a stopped dnf leaves a repo without metadata: the host's cache is not touched). Nothing is
# installed. Always OK, a few KB.
# Lines of packages: "S name installed -> new [source]", S for a security update, "." for another; the source package
# only when it is another name.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "$#:$1" in 0:) refresh= ;; 1:--refresh) refresh=1 ;; *) echo "UNKNOWN - usage: $0 [--refresh]"; exit 3 ;; esac
# yum reads its cache only as root, and only root sees every process's old libraries (CloudLinux: hidepid=2)
[ "$(id -u)" = 0 ] || ! sudo -n -l "$0" "$@" >/dev/null 2>&1 || exec sudo -n "$0" "$@"
MAX=300     # package lines at most
REFRESH=180  # seconds for fresh lists (a CloudLinux host with cPanel: 160 s); with the two yum reads (45 s each) the check needs a timeout of 300 s
t=$(mktemp -d) || exit 3
trap 'rm -rf "$t"' EXIT
: > "$t/sec"

# fetch, or say why not: another apt/yum holds the lock (apt fails at once, yum waits), many or slow repos (the
# timeout stops it: TERM, after 5 s KILL), dead repos (CentOS 7), no network
fresh() {
  s=$(date +%s)
  timeout -k 5 "$REFRESH" "$@" > "$t/refresh" 2>&1
  rc=$?
  if [ $rc = 0 ]; then echo "refreshed now in $(( $(date +%s) - s )) s" > "$t/refreshed"
  elif [ $rc = 124 ] || [ $rc = 137 ]; then echo "NOT refreshed: stopped after $REFRESH s (another apt/yum holds the lock? slow repos?), the cache above as it was" > "$t/refreshed"
  else e=$(grep -v '^[[:space:]]*$' "$t/refresh"); e=$(printf '%s\n' "$e" | grep -iE '^(E:|Error|Cannot|Could not|Failed)' | head -1 || :)
    [ -n "$e" ] || e=$(grep -v '^[[:space:]]*$' "$t/refresh" | tail -1)
    echo "NOT refreshed (exit $rc): $(printf '%s' "$e" | cut -c1-200), the cache above as it was" > "$t/refreshed"
  fi
  return $rc
}
if command -v dpkg >/dev/null 2>&1 && command -v apt >/dev/null 2>&1; then
  [ -z "$refresh" ] || fresh apt-get -q update
  # apt update ran last (apt-daily writes the stamp; pkgcache.bin is rebuilt after every update)
  for f in /var/lib/apt/periodic/update-success-stamp /var/cache/apt/pkgcache.bin; do
    [ -e "$f" ] && cache=$(stat -c %Y "$f") && break
  done
  # "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.19 amd64 [upgradable from: 3.0.2-0ubuntu1.18]";
  # the security suite is "-security", on Debian 10 and older "<release>/updates"
  apt list --upgradable 2>/dev/null | awk '/upgradable from/ { old = $NF; sub(/\]$/, "", old); n = $1; sub(/\/.*/, "", n)
    print ($1 ~ /-security|\/updates/ ? "S" : "."), n, old, "->", $2 }' > "$t/up"
elif command -v rpm >/dev/null 2>&1; then
  y=$(command -v dnf || command -v yum)
  cache=$(find /var/cache/dnf /var/cache/yum -name repomd.xml -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1)
  c=  # the cache to read: the host's, or the fresh one
  # dnf keeps the repo keys it was told to trust (repo_gpgcheck: remi) in the cache: without them it asks, and gets a no
  [ -z "$refresh" ] || [ ! -d /var/cache/dnf ] || { mkdir "$t/cache"
    (cd /var/cache/dnf && find . -type d -name pubring -exec cp -a --parents {} "$t/cache" \;) 2>/dev/null; }
  if [ -n "$refresh" ] && fresh "$y" -q --setopt=cachedir="$t/cache" makecache; then
    c=--setopt=cachedir=$t/cache cache=$(date +%s)
  fi
  # -C: the cache only, no network; timeout: yum waits for its lock while another yum (upcp) runs
  timeout 45 "$y" -C -q $c check-update > "$t/new" 2> "$t/err"  # 100: there are updates
  rc=$?
  [ $rc = 124 ] && echo "timeout: $y waited 45 s (another yum holds the lock?)" >> "$t/err"
  [ $rc = 0 ] || [ $rc = 100 ] || echo unknown > "$t/fail"
  # "name.arch version repo"; yum wraps a long name onto a line of its own
  awk '/^Obsoleting/ { exit } { $0 = p $0; p = "" } NF > 0 && NF < 3 { p = $0 " "; next } NF == 3 && $1 ~ /\./ { print $1, $2 }' \
    "$t/new" > "$t/names"
  # every advisory for the pending updates, "RHSA-2024:1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64": the name is
  # the NEVRA without version-release.arch. None at all: the repos have no advisories (CloudLinux 8), so unknown.
  if [ ! -e "$t/fail" ] && timeout 45 "$y" -C -q $c updateinfo list > "$t/adv" 2>/dev/null && [ -s "$t/adv" ]; then
    awk '$2 ~ /Sec/ { n = $3; sub(/-[^-]+-[^-]+$/, "", n); print n }' "$t/adv" | sort -u > "$t/sec"
  else
    echo unknown > "$t/sec"
  fi
  if [ -s "$t/names" ]; then
    # shellcheck disable=SC2046
    rpm -q --qf '%{NAME}.%{ARCH} %{VERSION}-%{RELEASE}\n' $(cut -d' ' -f1 "$t/names") 2>/dev/null > "$t/old"
    awk 'FILENAME == ARGV[1] { s[$1] = 1; next } FILENAME == ARGV[2] { old[$1] = $2; next }
      { n = $1; sub(/\.[^.]*$/, "", n); print (n in s ? "S" : "."), n, (old[$1] ? old[$1] : "?"), "->", $2 }' \
      "$t/sec" "$t/old" "$t/names" > "$t/up"
  else
    : > "$t/up"
  fi
else
  echo "UNKNOWN - neither apt nor rpm"; exit 3
fi
# the source package after the line when it is another name ("S cpp-11 ... -> ... gcc-11"): the CVE data goes by it
if [ -s "$t/up" ]; then
  # shellcheck disable=SC2046
  if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package} ${source:Package}\n' $(cut -d' ' -f2 "$t/up")
  else rpm -q --qf '%{NAME} %{SOURCERPM}\n' $(cut -d' ' -f2 "$t/up") | sed 's/-[^-]*-[^-]*\.src\.rpm$//'
  fi 2>/dev/null > "$t/src"
  awk 'FILENAME == ARGV[1] { if ($2 != $1 && $2 ~ /^[a-zA-Z0-9]/) s[$1] = $2; next } { print $0 ($2 in s ? " " s[$2] : "") }' \
    "$t/src" "$t/up" > "$t/up2" && mv "$t/up2" "$t/up"
fi

pending=$(wc -l < "$t/up" | tr -d ' ')
security="$(grep -c '^S' "$t/up") security"
[ "$(cat "$t/sec")" = unknown ] && [ "$pending" -gt 0 ] && security="? security (no advisories in the repos)"
[ -e "$t/fail" ] && pending="?" && security="? security"
running=$(uname -r)
newest=$(ls /boot/vmlinuz-* 2>/dev/null | grep -v rescue | sed 's|^/boot/vmlinuz-||' | sort -V | tail -1)
[ -n "$newest" ] && [ "$newest" != "$running" ] && reboot=", reboot needed" || reboot=
[ -e /var/run/reboot-required ] && reboot=", reboot needed"

echo "OK - $pending pending, $security$reboot"
[ "$(id -u)" = 0 ] || echo "(not root: the yum cache and other users' processes may not show)"
echo "== os"
if [ -r /etc/os-release ]; then . /etc/os-release; echo "$ID $VERSION_ID ($PRETTY_NAME)"; else cat /etc/redhat-release 2>/dev/null; fi
echo "== package cache"
if [ -n "$cache" ]; then
  echo "updated $(date -d "@$cache" '+%Y-%m-%d %H:%M'), $(( ($(date +%s) - cache) / 3600 )) h ago"
else
  echo "none"
fi
[ -s "$t/refreshed" ] && cat "$t/refreshed"
[ -s "$t/err" ] && head -3 "$t/err"
echo "== kernel and boot"
echo "running $running, newest installed ${newest:-? (none in /boot)}, up since $(uptime -s 2>/dev/null || who -b)"
[ -e /var/run/reboot-required ] && echo "reboot-required by: $(sort -u /var/run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')"
# a process still maps a library or program that an update replaced: the old code runs until it restarts
echo "== processes on replaced libraries (service or process: count)"
for m in /proc/[0-9]*/maps; do
  grep -qE ' /(usr/)?(lib|lib64|libexec|bin|sbin)/[^ ]* \(deleted\)$' "$m" 2>/dev/null || continue
  p=${m%/maps}
  u=$(grep -o '[^/]*\.service' "$p/cgroup" 2>/dev/null | tail -1)
  echo "${u:-$(cat "$p/comm" 2>/dev/null)}"
done | sort | uniq -c | sort -rn | awk 'NR <= 20 { print $2 ": " $1 } END { if (NR == 0) print "none"; else if (NR > 20) print "(and " NR - 20 " more)" }'
echo "== listening tcp (process: ports)"
ss -ltnp 2>/dev/null | awk 'NR > 1 { n = split($4, a, ":"); name = "?"
    if (match($0, /users:\(\("[^"]+"/)) name = substr($0, RSTART + 9, RLENGTH - 10)
    gsub(/ /, "_", name); print name, a[n] }' | sort -k1,1 -k2,2n -u |
  awk '{ p[$1] = p[$1] (p[$1] ? "," : "") $2 } END { for (k in p) print k ": " p[k] }' | sort | head -20
echo "== pending: $pending"
sort -k1,1r -k2,2 "$t/up" | head -"$MAX"
[ "$pending" != "?" ] && [ "$pending" -gt "$MAX" ] && echo "(and $((pending - MAX)) more)"
exit 0
