#!/bin/sh
# OpenVPN --up/--down helper: apply DNS servers and domains pushed by the VPN
# server to the tunnel link using systemd-resolved, routing ALL queries through
# the VPN ("~." routing domain) so they do not leak to the local resolver.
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

    [ -n "$servers" ] || exit 0
    # shellcheck disable=SC2086
    "$RESOLVECTL" dns "$dev" $servers || exit 1
    # shellcheck disable=SC2086
    "$RESOLVECTL" domain "$dev" "~." $domains
    "$RESOLVECTL" default-route "$dev" yes 2>/dev/null
    "$RESOLVECTL" flush-caches 2>/dev/null
    ;;
down)
    "$RESOLVECTL" revert "$dev" 2>/dev/null
    "$RESOLVECTL" flush-caches 2>/dev/null
    ;;
esac
exit 0
