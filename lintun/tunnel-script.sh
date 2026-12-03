#!/bin/sh
# Lintun: openconnect --script wrapper for FortiGate SSL VPN and F5 BIG-IP.
#
# Runs as root. openconnect runs it through "/bin/sh -c" for each phase ($reason) with
# lintun-helper's fixed environment:
#   LINTUN_MODE      split | server | full   (which traffic uses the VPN)
#   LINTUN_NETWORKS  "10.20.0.0/16 fd00:1::/64"  (split mode: only these)
#   LINTUN_DNS       1 | 0                   (apply the VPN's DNS servers to the tunnel link)
#   LINTUN_ID        the profile id
# plus openconnect's vpnc-script variables (TUNDEV, INTERNAL_IP4_*, CISCO_*). Those come from
# the VPN server: they are data, validated before use, never evaluated.
#
# It rewrites the routing variables for the chosen mode, hides the DNS variables from the stock
# vpnc-script (which would otherwise rewrite /etc/resolv.conf), runs the stock script for the
# interface, MTU, gateway route and routes, then sets DNS on the tunnel link with resolvectl.
# On success it prints a marker line that lintun-helper uses as "connected".
#
# Part of Lintun - GPL-3.0-or-later.

set -f                  # no globbing of anything below
umask 077
IFS='
	 '
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
STOCK=/usr/share/vpnc-scripts/vpnc-script
RESOLVECTL=/usr/bin/resolvectl
IPCMD=ip
DNS_METRIC=51           # host routes to the VPN's DNS servers (lintun-helper uses the same)

log() { printf 'lintun-tunnel-script: %s\n' "$*" >&2; }
die() { log "$*"; exit 1; }

# ---------------------------------------------------------------- validators
is_uint() {
    case "$1" in ""|*[!0-9]*) return 1 ;; esac
    [ ${#1} -le 3 ]
}
is_ip4() {
    case "$1" in ""|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
    [ ${#1} -le 15 ] || return 1
    old_ifs=$IFS; IFS=.
    # shellcheck disable=SC2086
    set -- $1
    IFS=$old_ifs
    [ $# -eq 4 ] || return 1
    for octet in "$@"; do
        is_uint "$octet" && [ "$octet" -le 255 ] || return 1
        case "$octet" in 0?*) return 1 ;; esac      # no leading zeros
    done
    return 0
}
is_ip6() {
    case "$1" in ""|*[!0-9A-Fa-f:]*|*:::*) return 1 ;; *:*) ;; *) return 1 ;; esac
    [ ${#1} -le 39 ]
}
is_domain() {
    case "$1" in ""|-*|.*|*..*|*[!A-Za-z0-9.-]*) return 1 ;; esac
    [ ${#1} -le 253 ]
}
is_dev() {             # the names lintun-helper gives openconnect's tun devices
    case "$1" in tunlc[0-9][0-9]) return 0 ;; esac
    return 1
}
mask4() {              # prefix length -> dotted netmask
    left=$1; mask=""
    for k in 1 2 3 4; do
        if [ "$left" -ge 8 ]; then bits=8; else bits=$left; fi
        mask="$mask.$((256 - (1 << (8 - bits))))"
        left=$((left - bits))
    done
    printf '%s' "${mask#.}"
}

# ---------------------------------------------------------------- our own settings
[ -n "$reason" ] || die "must be run by openconnect"
case "$reason" in
    pre-init|connect|disconnect|attempt-reconnect|reconnect) ;;
    *) exit 0 ;;
esac
case "$LINTUN_ID" in ""|*[!A-Za-z0-9_-]*) die "invalid LINTUN_ID" ;; esac
[ ${#LINTUN_ID} -le 64 ] || die "invalid LINTUN_ID"
case "$LINTUN_MODE" in split|server|full) ;; *) die "invalid LINTUN_MODE" ;; esac
case "$LINTUN_DNS" in 0|1) ;; *) die "invalid LINTUN_DNS" ;; esac
is_dev "$TUNDEV" || die "invalid TUNDEV"

R4=""; R6=""; count=0
for net in $LINTUN_NETWORKS; do
    count=$((count + 1))
    [ $count -le 64 ] || die "too many networks"
    case "$net" in */*) ;; *) die "invalid network" ;; esac
    addr=${net%/*}; len=${net##*/}
    if is_ip4 "$addr" && is_uint "$len" && [ "$len" -le 32 ]; then
        R4="$R4 $addr/$len"
    elif is_ip6 "$addr" && is_uint "$len" && [ "$len" -le 128 ]; then
        R6="$R6 $addr/$len"
    else
        die "invalid network"
    fi
done
[ "$LINTUN_MODE" != split ] || [ -n "$R4$R6" ] || die "split mode without networks"
[ -x "$STOCK" ] || die "$STOCK is missing (install vpnc-scripts)"

# ---------------------------------------------------------------- server values, kept aside
SRV_DNS="$INTERNAL_IP4_DNS $INTERNAL_IP6_DNS"      # INTERNAL_IP4_DNS may hold IPv6 (and F5 WINS)
SRV_DOMS="$CISCO_DEF_DOMAIN $CISCO_SPLIT_DNS"
SRV_SPLIT=no
case "$CISCO_SPLIT_INC" in ""|0) ;; *) SRV_SPLIT=yes ;; esac
case "$CISCO_IPV6_SPLIT_INC" in ""|0) ;; *) SRV_SPLIT=yes ;; esac
ADDR4=""; is_ip4 "$INTERNAL_IP4_ADDRESS" && ADDR4=$INTERNAL_IP4_ADDRESS
a6=${INTERNAL_IP6_ADDRESS:-${INTERNAL_IP6_NETMASK%%/*}}
ADDR6=""; is_ip6 "$a6" && [ "$a6" != "::" ] && ADDR6=$a6
# The stock script must not touch DNS: without libnss-resolve it rewrites /etc/resolv.conf.
unset INTERNAL_IP4_DNS INTERNAL_IP6_DNS

unset_server_routes() {
    unset CISCO_SPLIT_INC CISCO_SPLIT_EXC CISCO_IPV6_SPLIT_INC CISCO_IPV6_SPLIT_EXC
    # Fortinet/F5 send netmask 0.0.0.0 when they want everything: a default route.
    unset INTERNAL_IP4_NETMASK INTERNAL_IP4_NETADDR INTERNAL_IP4_NETMASKLEN
}

case "$LINTUN_MODE" in
split)
    unset_server_routes
    n=0
    for r in $R4; do
        a=${r%/*}; l=${r#*/}
        export "CISCO_SPLIT_INC_${n}_ADDR=$a" "CISCO_SPLIT_INC_${n}_MASK=$(mask4 "$l")" \
               "CISCO_SPLIT_INC_${n}_MASKLEN=$l"
        n=$((n + 1))
    done
    export CISCO_SPLIT_INC=$n           # "0": the stock script adds no IPv4 default route
    n=0
    for r in $R6; do
        export "CISCO_IPV6_SPLIT_INC_${n}_ADDR=${r%/*}" "CISCO_IPV6_SPLIT_INC_${n}_MASKLEN=${r#*/}"
        n=$((n + 1))
    done
    export CISCO_IPV6_SPLIT_INC=$n      # "0": no IPv6 default route
    # No on-link route for the VPN's IPv6 pool: use the address alone (/128).
    if [ -n "$INTERNAL_IP6_NETMASK" ]; then
        unset INTERNAL_IP6_NETMASK
        if [ -n "$ADDR6" ]; then export INTERNAL_IP6_ADDRESS="$ADDR6"; else unset INTERNAL_IP6_ADDRESS; fi
    fi
    ;;
full)
    unset_server_routes                 # stock script: IPv4 default route via the tunnel
    # IPv6 default via the tunnel too, even without VPN IPv6: nothing may bypass it.
    export CISCO_IPV6_SPLIT_INC=1 CISCO_IPV6_SPLIT_INC_0_ADDR=:: CISCO_IPV6_SPLIT_INC_0_MASKLEN=0
    ;;
server)
    # F5 can send "use default gateway" together with split routes; trust the routes.
    if [ "$SRV_SPLIT" = yes ] && [ "$INTERNAL_IP4_NETMASK" = 0.0.0.0 ]; then
        unset INTERNAL_IP4_NETMASK INTERNAL_IP4_NETADDR INTERNAL_IP4_NETMASKLEN
    fi
    ;;
esac

"$STOCK"
rc=$?
[ $rc -eq 0 ] || log "vpnc-script failed (exit code $rc)"

# ---------------------------------------------------------------- DNS (systemd-resolved, per link)
is_special() {         # addresses a server-chosen host route must never take over
    case "$1" in
        0.*|127.*|169.254.*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*) return 0 ;;
        ::|::1|[Ff][Ee][89AaBb]?:*|[Ff][Ff]*) return 0 ;;
    esac
    return 1
}
# Split mode: route one VPN DNS server through the tunnel unless that could hijack
# traffic. Succeeds if the server is reachable through the tunnel afterwards.
dns_route() {
    s=$1
    case "$s" in *:*) fam=-6; host="$s/128" ;; *) fam=-4; host="$s/32" ;; esac
    if is_special "$s"; then log "VPN DNS server $s is a special address; not used"; return 1; fi
    if [ "$s" = "$VPNGATEWAY" ]; then log "VPN DNS server $s is the VPN gateway; not used"; return 1; fi
    path=$($IPCMD "$fam" -o route get "$s" 2>/dev/null) || path=""
    [ -n "$path" ] || { log "VPN DNS server $s has no route; not used"; return 1; }
    case " $path " in
        *" dev $TUNDEV "*) return 0 ;;                  # already through the tunnel
        " local "*|" broadcast "*|" multicast "*|" unreachable "*|" prohibit "*|" blackhole "*)
            log "VPN DNS server $s is a local or special address; not used"; return 1 ;;
        *" via "*) ;;
        *) log "VPN DNS server $s is on the local network; not used"; return 1 ;;
    esac
    if $IPCMD "$fam" route show 2>/dev/null | grep -q -F " via $s "; then
        log "VPN DNS server $s is a local gateway; not used"; return 1
    fi
    # "add", never "replace": an existing route (e.g. another VPN's) is left alone.
    $IPCMD "$fam" route add "$host" dev "$TUNDEV" proto static metric "$DNS_METRIC" && return 0
    log "could not route VPN DNS server $s through the tunnel; not used"
    return 1
}

apply_dns() {
    [ -x "$RESOLVECTL" ] || { log "resolvectl not found; VPN DNS not applied"; return 0; }
    servers=""; doms=""; ns=0; nd=0
    for s in $SRV_DNS; do
        [ $ns -lt 8 ] || break
        if is_ip4 "$s"; then
            [ -n "$ADDR4" ] || continue
        elif is_ip6 "$s"; then
            [ -n "$ADDR6" ] || [ "$LINTUN_MODE" = full ] || continue
        else
            continue
        fi
        case " $servers " in *" $s "*) continue ;; esac
        servers="$servers $s"; ns=$((ns + 1))
    done
    for d in $(printf '%s' "$SRV_DOMS" | tr ',;' '  '); do
        [ $nd -lt 32 ] || break
        is_domain "$d" || continue
        case " $doms " in *" $d "*) continue ;; esac
        doms="$doms $d"; nd=$((nd + 1))
    done
    [ -n "$servers" ] || return 0
    full=no
    case "$LINTUN_MODE" in
        full) full=yes ;;
        server) [ "$SRV_SPLIT" = no ] && full=yes ;;
    esac
    if [ "$LINTUN_MODE" = split ]; then
        # Only asked for the VPN's domains: without domains they are unused, so no routes.
        if [ -z "$doms" ]; then
            log "the VPN sent no DNS domains, so its DNS servers are not used"
            return 0
        fi
        # The DNS servers must be reachable through the tunnel.
        usable=""
        for s in $servers; do
            dns_route "$s" && usable="$usable $s"
        done
        servers=${usable# }
        [ -n "$servers" ] || { log "no VPN DNS server is reachable through the tunnel"; return 0; }
    fi
    # shellcheck disable=SC2086
    "$RESOLVECTL" dns "$TUNDEV" $servers || return 1
    if [ "$full" = yes ]; then
        # shellcheck disable=SC2086
        "$RESOLVECTL" domain "$TUNDEV" "~." $doms
        "$RESOLVECTL" default-route "$TUNDEV" yes
    else
        # shellcheck disable=SC2086
        [ -z "$doms" ] || "$RESOLVECTL" domain "$TUNDEV" $doms
        "$RESOLVECTL" default-route "$TUNDEV" no
        [ -n "$doms" ] || log "the VPN sent no DNS domains, so its DNS servers are not used"
    fi
    "$RESOLVECTL" flush-caches 2>/dev/null
    log "dns servers=${servers# } domains=${doms# }"
    return 0
}

case "$reason" in
connect)
    if [ $rc -eq 0 ]; then
        if [ "$LINTUN_DNS" = 1 ]; then apply_dns || log "DNS setup failed"; fi
        log "configured dev=$TUNDEV ip=$ADDR4 ip6=$ADDR6"
    fi
    ;;
reconnect)
    log "reconnected dev=$TUNDEV ip=$ADDR4 ip6=$ADDR6"
    ;;
disconnect)
    [ -x "$RESOLVECTL" ] && "$RESOLVECTL" revert "$TUNDEV" 2>/dev/null
    ;;
esac
exit $rc
