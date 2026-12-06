#!/bin/sh
# Read-only FORWARD accounting. No ACCEPT/DROP/MARK targets or routing changes.
# Input: WLT admin devices JSON already pulled by the policy synchronizer.
set -eu
[ ! -f "${WLT_ROUTER_ENV:-/data/pbr/wlt-account.env}" ] || . "${WLT_ROUTER_ENV:-/data/pbr/wlt-account.env}"
LAN=${WLT_LAN_INTERFACE:-br-lan}
case "$LAN" in ''|*[!a-zA-Z0-9_.:@-]*) exit 1;; esac
DEVICES=${WLT_DEVICES:-/tmp/wlt-devices.json}
OUT=${WLT_DIRECT_SNAPSHOT:-/tmp/wlt-direct.json}
PREFIX=/tmp/wlt-direct
[ -s "$DEVICES" ] || exit 0
exec 8>"$PREFIX.lock"
flock -n 8 || exit 0
TMP=$(mktemp -d "$PREFIX.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
WAN4=$(ip -4 route show default | awk '{for(i=1;i<NF;i++)if($i=="dev"){print $(i+1);exit}}')
WAN6=$(ip -6 route show default | awk '{for(i=1;i<NF;i++)if($i=="dev"){print $(i+1);exit}}')
[ -n "$WAN4" ] || exit 1
[ -n "$WAN6" ] || WAN6=$WAN4
case "$WAN4$WAN6" in *[!a-zA-Z0-9_.:@-]*) exit 1;; esac
: > "$TMP/spec4"; : > "$TMP/spec6"
jsonfilter -i "$DEVICES" -e '@.devices[*]' | while IFS= read -r obj; do
 mac=$(jsonfilter -s "$obj" -e '@.mac')
 echo "$mac" | awk 'length($0)==17 && $0 !~ /[^0-9a-fA-F:]/ {ok=1} END {exit !ok}' || continue
 mac=$(echo "$mac" | tr A-F a-f)
 # Do not account the sidecar's own transports as client-direct traffic.
 [ "$mac" != "${WLT_SIDECAR_MAC:-}" ] || continue
 echo "up $mac '*'" >> "$TMP/spec4"
 echo "up $mac '*'" >> "$TMP/spec6"
 jsonfilter -s "$obj" -e '@.ipv4s[*]' | while IFS= read -r ip; do
  case "$ip" in ''|*[!0-9.]*) continue;; esac
  echo "down $mac $ip" >> "$TMP/spec4"
 done
 jsonfilter -s "$obj" -e '@.ipv6s[*]' | while IFS= read -r ip; do
  case "$ip" in ''|*[!0-9a-fA-F:]*) continue;; esac
  echo "down $mac $ip" >> "$TMP/spec6"
 done
done
now=$(date +%s)
collect() {
 family=$1; save=$2
 [ -s "$PREFIX.gen$family" ] || return 0
 read -r generation started < "$PREFIX.gen$family"
 "$save" -c -t filter | awk -v generation="$generation" -v started="$started" -v now="$now" '
 $2=="-A" && $3=="WLT_DIRECT" {
  raw=substr($1,2,length($1)-2);split(raw,counts,":")
  for(i=4;i<NF;i++)if($i=="--comment") {
   key=$(i+1);gsub(/"/,"",key)
   if(key ~ /^wltD[|]/) {split(key,p,"[|]");print generation"/"key,p[4],p[3],counts[2],started,now}
  }
 }'
}
apply() {
 family=$1; tool=$2; restore=$3; save=$4; wan=$5
 sort -u "$TMP/spec$family" > "$TMP/sorted$family"
 signature=$( { echo "$wan";cat "$TMP/sorted$family"; } | md5sum | awk '{print $1}')
 actual=$("$tool" -t filter -S WLT_DIRECT 2>/dev/null | awk '$1=="-A"{n++} END{print n+0}')
 expected=$(wc -l < "$TMP/sorted$family" | tr -d ' ')
 if [ "$signature" != "$(cat "$PREFIX.sig$family" 2>/dev/null || true)" ] || [ "$actual" != "$expected" ]; then
  collect "$family" "$save" > "$TMP/retire$family"
  {
   echo '*filter'
   echo ':WLT_DIRECT - [0:0]'
   echo '-F WLT_DIRECT'
   while read -r dir mac ip; do
    if [ "$dir" = up ]; then
     echo "-A WLT_DIRECT -i $LAN -o $wan -m mac --mac-source $mac -m comment --comment wltD|$family|up|$mac|all"
    else
     echo "-A WLT_DIRECT -i $wan -o $LAN -d $ip -m comment --comment wltD|$family|down|$mac|$ip"
    fi
   done < "$TMP/sorted$family"
   echo COMMIT
  } > "$TMP/restore$family"
  "$restore" -w 5 --noflush < "$TMP/restore$family"
  cat "$TMP/retire$family" >> "$PREFIX.retired"
  echo "$(cat /proc/sys/kernel/random/uuid) $now" > "$PREFIX.gen$family"
  echo "$signature" > "$PREFIX.sig$family"
 fi
 first=$("$tool" -t filter -S FORWARD | awk '$1=="-A"{print;exit}')
 if [ "$first" != "-A FORWARD -j WLT_DIRECT" ]; then
  while "$tool" -w 5 -t filter -D FORWARD -j WLT_DIRECT 2>/dev/null; do :; done
  "$tool" -w 5 -t filter -I FORWARD 1 -j WLT_DIRECT
 fi
}
apply 4 iptables iptables-restore iptables-save "$WAN4"
apply 6 ip6tables ip6tables-restore ip6tables-save "$WAN6"
[ -f "$PREFIX.retired" ] || touch "$PREFIX.retired"
awk -v cutoff=$((now-172800)) '$6>=cutoff' "$PREFIX.retired" > "$TMP/retired"
mv "$TMP/retired" "$PREFIX.retired"
{ cat "$PREFIX.retired"; collect 4 iptables-save; collect 6 ip6tables-save; } > "$TMP/counts"
{
 printf '{"timestamp":%s,"counters":[' "$now"
 awk 'NF>=5 {if(n++)printf ",";printf "{\"key\":\"%s\",\"mac\":\"%s\",\"direction\":\"%s\",\"bytes\":%s,\"started_at\":%s}",$1,$2,$3,$4,$5}' "$TMP/counts"
 printf ']}\n'
} > "$OUT.new"
chmod 644 "$OUT.new"
mv "$OUT.new" "$OUT"
