#!/bin/sh
# Passive gateway evidence; leases identify owners but never prove liveness.
set -eu
[ ! -f "${WLT_ROUTER_ENV:-/data/pbr/wlt-account.env}" ] || . "${WLT_ROUTER_ENV:-/data/pbr/wlt-account.env}"
LAN=${WLT_LAN_INTERFACE:-br-lan}
case "$LAN" in ''|*[!a-zA-Z0-9_.:@-]*) exit 1;; esac
OUT=${WLT_DISCOVERY_SNAPSHOT:-/tmp/wlt-neighbors.tsv}
TMP=$(mktemp -d /tmp/wlt-discovery.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
{ ip neigh show dev "$LAN";ip -6 neigh show dev "$LAN"; } > "$TMP/neigh"
now=$(date +%s)
awk -v now="$now" -v router="${WLT_ROUTER_IP:-192.168.1.1}" -v sidecar="${WLT_SIDECAR_IPV4:-192.168.1.2}" -v sidecar6="${WLT_SIDECAR_IPV6:-}" -v router6="${WLT_ROUTER_IPV6:-}" -v sidecar_mac="${WLT_SIDECAR_MAC:-}" -v prefix="${WLT_LAN_IPV4_PREFIX:-192.168.1.}" '
 FNR==NR {
  ip=$1;mac="";state="stale"
  if($0 ~ /REACHABLE/){state="reachable"}else if($0 ~ /FAILED/){state="failed"}
  for(i=2;i<NF;i++)if($i=="lladdr")mac=tolower($(i+1))
  status[ip]=state;if(mac!="")owner[ip]=mac;next
 }
 $1>now && NF>=3 {owner[$3]=tolower($2);if(!($3 in status))status[$3]="dhcp"}
 END {
  for(ip in owner)if(length(owner[ip])==17 && owner[ip] !~ /[^0-9a-f:]/ && ip!=router && ip!=sidecar && ip!=sidecar6 && ip!=router6 && ip!~/^fe80:/ && ip!~/^ff/ && owner[ip]!=sidecar_mac && (index(ip,prefix)==1 || ip~/:/))print owner[ip],ip,status[ip]
 }' "$TMP/neigh" /tmp/dhcp.leases | sort > "$TMP/rows"
{ echo "# timestamp $now";cat "$TMP/rows"; } > "$OUT.new"
chmod 644 "$OUT.new"
mv "$OUT.new" "$OUT"
