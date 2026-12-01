#!/bin/sh
# OpenVPN --up/--down helper: apply DNS servers and domains pushed by the VPN
# server to the tunnel link using systemd-resolved.
#
# Which queries go to the VPN's DNS servers:
#  * full tunnel (redirect-gateway): ALL queries ("~." routing domain), so they
#    do not leak to the local resolver;
#  * split tunnel with pushed domains: only names in those domains;
#  * split tunnel without domains: all queries, unless another VPN link already
#    takes them (several VPNs connected at once).
#
# Handles both the classic "dhcp-option DNS/DNS6/DOMAIN/DOMAIN-SEARCH" pushes
# (foreign_option_N) and the OpenVPN 2.6 "--dns" pushes (dns_server_N_address_M,
# dns_search_domain_N). Every server-supplied value is validated before use.
#
# Part of Lintun - GPL-3.0-or-later.

set -f            # no globbing of server-supplied words
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

RESOLVECTL=$(command -v resolvectl) || exit 0
[ -n "$dev" ] || exit 0
case "$dev" in *[!A-Za-z0-9_.-]*) exit 1 ;; esac

valid_ip() {
    case "$1" in
        ""|*[!0-9A-Fa-f:.%]*) return 1 ;;
    esac
    return 0
}
valid_domain() {
    case "$1" in
        ""|-*|*[!A-Za-z0-9.-]*) return 1 ;;
    esac
    return 0
}

valid_link() {
    case "$1" in
        ""|-*|*[!A-Za-z0-9_.-]*) return 1 ;;
    esac
    return 0
}
valid_routing_domain() {        # "~." or "~corp.example" or "corp.example"
    case "$1" in
        "~.") return 0 ;;
        "~"*) valid_domain "${1#\~}" ;;
        *) valid_domain "$1" ;;
    esac
}

# Where we remember which VPN gave up "all queries" (root-only, in /run).
STATE=/run/lintun/dns
state_dir() {
    [ -d "$STATE" ] || mkdir -p -m 700 "$STATE" 2>/dev/null
    [ -d "$STATE" ] && [ ! -L "$STATE" ]
}

# Other VPN links (tun*/tap*) that currently take all queries ("~."):
# prints "link domain..." per line.
other_vpn_links() {
    "$RESOLVECTL" domain 2>/dev/null | sed -n 's/^Link [0-9]* (\([^)]*\)):\(.*\)$/\1 \2/p' |
    while read -r link doms; do
        case "$link" in tun*|tap*) ;; *) continue ;; esac
        valid_link "$link" && [ "$link" != "$dev" ] || continue
        case " $doms " in *" ~. "*) printf '%s %s\n' "$link" "$doms" ;; esac
    done
}

# The domains of a link without "~." (validated).
without_catchall() {
    out=""
    for d in "$@"; do
        [ "$d" = "~." ] && continue
        valid_routing_domain "$d" && out="$out $d"
    done
    printf '%s' "$out"
}

case "$script_type" in
up)
    servers=""
    domains=""
    i=1
    while :; do
        eval "opt=\${foreign_option_$i:-}"
        [ -n "$opt" ] || break
        # shellcheck disable=SC2086
        set -- $opt
        if [ "$1" = "dhcp-option" ]; then
            case "$2" in
                DNS|DNS6) valid_ip "$3" && servers="$servers $3" ;;
                DOMAIN|DOMAIN-SEARCH|ADAPTER_DOMAIN_SUFFIX)
                    valid_domain "$3" && domains="$domains $3" ;;
            esac
        fi
        i=$((i + 1))
    done

    # OpenVPN 2.6 --dns option pushes
    n=0
    while [ $n -lt 16 ]; do
        m=0
        while [ $m -lt 16 ]; do
            eval "addr=\${dns_server_${n}_address_${m}:-}"
            [ -n "$addr" ] || break
            valid_ip "$addr" && servers="$servers $addr"
            m=$((m + 1))
        done
        eval "dom=\${dns_search_domain_${n}:-}"
        [ -n "$dom" ] && valid_domain "$dom" && domains="$domains $dom"
        n=$((n + 1))
    done

    # A reused device name must not inherit state from an earlier connection.
    rm -f "$STATE/$dev.demoted" "$STATE/$dev.deferred"
    [ -n "$servers" ] || exit 0

    # Full tunnel: OpenVPN sets redirect_gateway (non-zero) for redirect-gateway,
    # or the pushed routes cover the whole IPv4 space.
    full=no
    case "${redirect_gateway:-0}" in 0) ;; *) full=yes ;; esac
    i=1; lo=no; hi=no
    while :; do
        eval "net=\${route_network_$i:-}"; eval "mask=\${route_netmask_$i:-}"
        [ -n "$net" ] || break
        case "$net/$mask" in
            0.0.0.0/0.0.0.0) full=yes ;;
            0.0.0.0/128.0.0.0) lo=yes ;;
            128.0.0.0/128.0.0.0) hi=yes ;;
        esac
        i=$((i + 1))
    done
    [ "$lo$hi" = yesyes ] && full=yes

    catchall=yes
    if [ "$full" = yes ]; then
        # Take "all queries" away from split VPNs that had it; given back on down.
        other_vpn_links | while read -r link doms; do
            rest=$(without_catchall $doms)
            # shellcheck disable=SC2086
            "$RESOLVECTL" domain "$link" ${rest:-""} 2>/dev/null
            "$RESOLVECTL" default-route "$link" no 2>/dev/null
            state_dir && printf '%s\n' "$rest" > "$STATE/$link.demoted"
        done
    elif [ -n "$domains" ]; then
        catchall=no             # split tunnel: only its own domains
    elif [ -n "$(other_vpn_links)" ]; then
        catchall=no             # another VPN already takes all queries
        state_dir && : > "$STATE/$dev.deferred"
    fi

    # shellcheck disable=SC2086
    "$RESOLVECTL" dns "$dev" $servers || exit 1
    if [ "$catchall" = yes ]; then
        # shellcheck disable=SC2086
        "$RESOLVECTL" domain "$dev" "~." $domains
        "$RESOLVECTL" default-route "$dev" yes 2>/dev/null
    else
        # shellcheck disable=SC2086
        [ -z "$domains" ] || "$RESOLVECTL" domain "$dev" $domains
        "$RESOLVECTL" default-route "$dev" no 2>/dev/null
    fi
    "$RESOLVECTL" flush-caches 2>/dev/null
    ;;
down)
    "$RESOLVECTL" revert "$dev" 2>/dev/null
    rm -f "$STATE/$dev.demoted" "$STATE/$dev.deferred"
    # If no VPN takes all queries any more, give that back to one that gave it up.
    if [ -z "$(other_vpn_links)" ] && [ -d "$STATE" ]; then
        set +f                  # globbing only for our own root-owned directory
        files=$(printf '%s\n' "$STATE"/*.demoted "$STATE"/*.deferred)
        set -f
        for f in $files; do
            [ -f "$f" ] || continue
            link=${f##*/}; link=${link%.*}
            rest=""
            case "$f" in *.demoted) for d in $(cat "$f" 2>/dev/null); do
                valid_routing_domain "$d" && rest="$rest $d"; done ;; esac
            rm -f "$f"
            valid_link "$link" && [ "$link" != "$dev" ] && [ -e "/sys/class/net/$link" ] || continue
            # shellcheck disable=SC2086
            "$RESOLVECTL" domain "$link" "~." $rest 2>/dev/null
            "$RESOLVECTL" default-route "$link" yes 2>/dev/null
            break
        done
    fi
    "$RESOLVECTL" flush-caches 2>/dev/null
    ;;
esac
exit 0
