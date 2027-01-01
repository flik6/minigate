#!/bin/sh
# MiniGate Proxy Engine Module: firewall.sh
# 自动适配多种防火墙后端（优先级：OpenWrt fw4 nftables -> UFW -> iptables/fw3）：
# - OpenWrt fw4: 同步到 inet fw4 的 @minigate_allow_tcp / @minigate_allow_udp 集合（零重载、零写 Flash）
# - UFW: 仅管理带 "minigate-auto-allow" 注释的规则，绝不触碰用户原有规则
# - iptables/fw3: 维护独立链 MINIGATE_ALLOW，停用/删除端口或停止服务时自动回收

detect_fw_backend() {
    local nft_bin
    nft_bin=$(command -v nft 2>/dev/null || true)
    if [ -n "$nft_bin" ] && "$nft_bin" list table inet fw4 >/dev/null 2>&1; then
        echo "fw4"
        return 0
    fi
    if command -v ufw >/dev/null 2>&1; then
        if ufw status 2>/dev/null | grep -qi 'Status: active'; then
            echo "ufw"
            return 0
        fi
    fi
    if command -v iptables >/dev/null 2>&1; then
        echo "iptables"
        return 0
    fi
    echo "none"
    return 1
}

ensure_nft_allow_sets() {
    local nft_bin="$1"
    "$nft_bin" list table inet fw4 >/dev/null 2>&1 || return 1

    if "$nft_bin" list set inet fw4 minigate_allow_tcp >/dev/null 2>&1 && \
       "$nft_bin" list set inet fw4 minigate_allow_udp >/dev/null 2>&1; then
        return 0
    fi

    "$nft_bin" -f - >/dev/null 2>&1 <<'EOF' || return 1
add set inet fw4 minigate_allow_tcp { type inet_service; }
add set inet fw4 minigate_allow_udp { type inet_service; }
EOF
    if ! "$nft_bin" list chain inet fw4 input 2>/dev/null | grep -q 'minigate-auto-allow'; then
        "$nft_bin" insert rule inet fw4 input udp dport @minigate_allow_udp accept comment \"minigate-auto-allow\" >/dev/null 2>&1 || true
        "$nft_bin" insert rule inet fw4 input tcp dport @minigate_allow_tcp accept comment \"minigate-auto-allow\" >/dev/null 2>&1 || true
    fi
    return 0
}

clear_ufw_allow_ports() {
    command -v ufw >/dev/null 2>&1 || return 0
    local nums num
    nums=$(ufw status numbered 2>/dev/null | awk '/minigate-auto-allow/{if (match($0, /^\[[ ]*[0-9]+\]/)) { s=substr($0, RSTART+1, RLENGTH-2); gsub(/ /,"",s); print s }}' | sort -rn)
    for num in $nums; do
        yes 2>/dev/null | ufw delete "$num" >/dev/null 2>&1 || true
    done
    return 0
}

clear_iptables_allow_ports() {
    local cmd
    for cmd in iptables ip6tables; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        "$cmd" -F MINIGATE_ALLOW >/dev/null 2>&1 || true
    done
    return 0
}

clear_nft_allow_ports() {
    [ "${MINIGATE_SKIP_NFT:-0}" = "1" ] && return 0
    local backend nft_bin
    backend=$(detect_fw_backend || echo "none")
    case "$backend" in
        fw4)
            nft_bin=$(command -v nft 2>/dev/null || true)
            [ -n "$nft_bin" ] || return 0
            "$nft_bin" list set inet fw4 minigate_allow_tcp >/dev/null 2>&1 && \
                "$nft_bin" flush set inet fw4 minigate_allow_tcp >/dev/null 2>&1 || true
            "$nft_bin" list set inet fw4 minigate_allow_udp >/dev/null 2>&1 && \
                "$nft_bin" flush set inet fw4 minigate_allow_udp >/dev/null 2>&1 || true
            ;;
        ufw)
            clear_ufw_allow_ports
            ;;
        iptables)
            clear_iptables_allow_ports
            ;;
    esac
    return 0
}

collect_fw_allow_ports() {
    local uci_dump="$1"
    awk -F= '
        {
            line = $0
            eq = index(line, "=")
            if (eq <= 0) next
            lhs = substr(line, 1, eq - 1)
            rhs = substr(line, eq + 1)
            gsub(/\047/, "", rhs)
            n = split(lhs, a, ".")
            if (n == 2 && a[1] == "minigate") {
                stype[a[2]] = rhs
            } else if (n == 3 && a[1] == "minigate") {
                opt[a[2] SUBSEP a[3]] = rhs
            }
        }
        END {
            g_en = ((("global" SUBSEP "enabled") in opt) ? opt["global" SUBSEP "enabled"] : "1")
            if (g_en != "1") exit 0
            for (s in stype) {
                t = stype[s]
                en = (((s SUBSEP "enabled") in opt) ? opt[s SUBSEP "enabled"] : "1")
                if (en != "1") continue
                fw = (((s SUBSEP "fw_open") in opt) ? opt[s SUBSEP "fw_open"] : "1")
                if (fw == "0") continue

                if (t == "listener") {
                    p = opt[s SUBSEP "port"]
                    if (p ~ /^[0-9]+$/ && p + 0 >= 1 && p + 0 <= 65535) print "tcp " p
                } else if (t == "proxy") {
                    lst = opt[s SUBSEP "listener"]
                    p = opt[s SUBSEP "listen_port"]
                    if (lst == "" && p ~ /^[0-9]+$/ && p + 0 >= 1 && p + 0 <= 65535) print "tcp " p
                } else if (t == "port_forward") {
                    acc = (((s SUBSEP "access_mode") in opt) ? opt[s SUBSEP "access_mode"] : "public")
                    if (acc == "lan_only") continue
                    p = opt[s SUBSEP "listen_port"]
                    proto = (((s SUBSEP "protocol") in opt) ? opt[s SUBSEP "protocol"] : "tcp")
                    if (p ~ /^[0-9]+$/ && p + 0 >= 1 && p + 0 <= 65535) {
                        if (proto == "tcp" || proto == "tcp_udp") print "tcp " p
                        if (proto == "udp" || proto == "tcp_udp") print "udp " p
                    }
                }
            }
        }
    ' "$uci_dump" 2>/dev/null
}

apply_nft_allow_ports() {
    [ "${MINIGATE_SKIP_NFT:-0}" = "1" ] && return 0
    local backend
    backend=$(detect_fw_backend || echo "none")
    [ "$backend" != "none" ] || return 0

    local uci_dump=""
    if [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ]; then
        uci_dump="$GEN_UCI_DUMP"
    else
        uci_dump=$(mktemp /tmp/minigate-fw-uci.XXXXXX 2>/dev/null || echo "/tmp/minigate-fw-uci.$$")
        uci show minigate 2>/dev/null > "$uci_dump" || true
    fi

    local pairs tcp_list="" udp_list="" tcp_csv="" udp_csv=""
    pairs=$(collect_fw_allow_ports "$uci_dump")
    if [ "$uci_dump" != "${GEN_UCI_DUMP:-}" ]; then
        rm -f "$uci_dump" 2>/dev/null || true
    fi

    if [ -n "$pairs" ]; then
        tcp_list=$(printf '%s\n' "$pairs" | awk '$1=="tcp"{print $2}' | sort -un)
        udp_list=$(printf '%s\n' "$pairs" | awk '$1=="udp"{print $2}' | sort -un)
        [ -n "$tcp_list" ] && tcp_csv=$(printf '%s\n' "$tcp_list" | awk 'BEGIN{ORS=""}{if(NR>1)print ","; print $0}')
        [ -n "$udp_list" ] && udp_csv=$(printf '%s\n' "$udp_list" | awk 'BEGIN{ORS=""}{if(NR>1)print ","; print $0}')
    fi

    case "$backend" in
        fw4)
            local nft_bin
            nft_bin=$(command -v nft 2>/dev/null || true)
            ensure_nft_allow_sets "$nft_bin" || return 0
            {
                echo "flush set inet fw4 minigate_allow_tcp"
                echo "flush set inet fw4 minigate_allow_udp"
                [ -n "$tcp_csv" ] && printf 'add element inet fw4 minigate_allow_tcp { %s }\n' "$tcp_csv"
                [ -n "$udp_csv" ] && printf 'add element inet fw4 minigate_allow_udp { %s }\n' "$udp_csv"
            } | "$nft_bin" -f - >/dev/null 2>&1 || return 0
            ;;
        ufw)
            clear_ufw_allow_ports
            local p
            for p in $tcp_list; do
                ufw allow "${p}/tcp" comment "minigate-auto-allow" >/dev/null 2>&1 || true
            done
            for p in $udp_list; do
                ufw allow "${p}/udp" comment "minigate-auto-allow" >/dev/null 2>&1 || true
            done
            ;;
        iptables)
            local cmd p
            for cmd in iptables ip6tables; do
                command -v "$cmd" >/dev/null 2>&1 || continue
                "$cmd" -N MINIGATE_ALLOW >/dev/null 2>&1 || true
                "$cmd" -F MINIGATE_ALLOW >/dev/null 2>&1 || true
                "$cmd" -C INPUT -j MINIGATE_ALLOW >/dev/null 2>&1 || "$cmd" -I INPUT 1 -j MINIGATE_ALLOW >/dev/null 2>&1 || true
                for p in $tcp_list; do
                    "$cmd" -A MINIGATE_ALLOW -p tcp --dport "$p" -j ACCEPT >/dev/null 2>&1 || true
                done
                for p in $udp_list; do
                    "$cmd" -A MINIGATE_ALLOW -p udp --dport "$p" -j ACCEPT >/dev/null 2>&1 || true
                done
            done
            ;;
    esac

    log "防火墙入站端口已同步 [${backend}] (TCP: ${tcp_csv:-无} | UDP: ${udp_csv:-无})"
    return 0
}
