#!/bin/sh
# MiniGate Proxy Engine Module: lan_dns.sh

# === 局域网直连解析 ===
# 内网设备把本机反代的域名直接解析到 LAN 地址：不依赖公网 IP、回流 NAT 和上游 DNS 缓存，
# 流量留在局域网内，也不会进入代理。公网解析仍由 DDNS 维护。

# 手动指定优先；留空时取 LAN 接口 IPv4，再退回 network.lan.ipaddr（可能是列表或带 /前缀）
get_lan_ip() {
    local ip
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        ip="$GLOBAL_LAN_IP"
    else
        ip=$(uci -q get minigate.global.lan_ip 2>/dev/null || true)
    fi
    [ -n "$ip" ] || ip=$(ubus call network.interface.lan status 2>/dev/null | \
        jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null || true)
    [ -n "$ip" ] || ip=$(uci -q get network.lan.ipaddr 2>/dev/null || true)
    ip=${ip%% *}
    ip=${ip%%/*}
    is_ipv4 "$ip" && echo "$ip"
}

get_lan_ip6() {
    local ip6
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        ip6="$GLOBAL_LAN_IP6"
    else
        ip6=$(uci -q get minigate.global.lan_ip6 2>/dev/null || true)
    fi
    ip6=${ip6%% *}
    ip6=${ip6%%/*}
    [ -n "$ip6" ] && is_ipv6 "$ip6" && echo "$ip6"
}

# 优先读取 generate_sites 生成的 lan_domains.list（支持站点级 lan_dns='0' 排除）；
# 未生成清单或 SITES_DIR 不匹配时回退扫描 sites/*.conf 以兼容独立调用与单测。
list_site_domains() {
    local use_list=0
    if [ -f "$LAN_DOMAINS_FILE" ]; then
        if [ ! -f "${LAN_DOMAINS_FILE}.src" ] || \
           [ "$(cat "${LAN_DOMAINS_FILE}.src" 2>/dev/null)" = "$SITES_DIR" ]; then
            use_list=1
        fi
    fi
    if [ "$use_list" = "1" ]; then
        grep -E '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' "$LAN_DOMAINS_FILE" 2>/dev/null | sort -u
        return 0
    fi
    cat "$SITES_DIR"/*.conf 2>/dev/null | \
        sed -n 's/^[[:space:]]*server_name[[:space:]]\{1,\}\([^;]*\);.*/\1/p' | \
        tr ' ' '\n' | grep -E '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' | sort -u
}

send_hup() {
    kill -HUP "$@"
}

reload_dnsmasq_hosts() {
    local pids
    pids=$(pidof dnsmasq 2>/dev/null)
    [ -n "$pids" ] && send_hup $pids >/dev/null 2>&1
    return 0
}

remove_lan_hosts() {
    [ -f "$LAN_HOSTS_FILE" ] || return 0
    rm -f "$LAN_HOSTS_FILE"
    reload_dnsmasq_hosts
    log "局域网直连解析已移除"
}

# 内容未变时不重载 dnsmasq，避免每次保存都清空整个 DNS 缓存
sync_lan_hosts() {
    local ip ip6 domains domain content lan_dns_en
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        lan_dns_en="${GLOBAL_LAN_DNS:-0}"
    else
        lan_dns_en=$(uci -q get minigate.global.lan_dns 2>/dev/null || true)
    fi
    if [ "$lan_dns_en" != "1" ]; then
        remove_lan_hosts
        return 0
    fi

    ip=$(get_lan_ip)
    if [ -z "$ip" ]; then
        log "局域网直连解析：未取得有效的 LAN IPv4 地址，已跳过"
        remove_lan_hosts
        return 0
    fi
    ip6=$(get_lan_ip6 || true)
    domains=$(list_site_domains)
    if [ -z "$domains" ]; then
        remove_lan_hosts
        return 0
    fi

    content="# MiniGate 局域网直连解析，由 proxy.sh 自动生成"
    for domain in $domains; do
        content="${content}
${ip} ${domain}"
        if [ -n "$ip6" ]; then
            content="${content}
${ip6} ${domain}"
        fi
    done
    [ -f "$LAN_HOSTS_FILE" ] && [ "$(cat "$LAN_HOSTS_FILE")" = "$content" ] && return 0

    mkdir -p "$(dirname "$LAN_HOSTS_FILE")" && printf '%s\n' "$content" > "$LAN_HOSTS_FILE" || {
        log "局域网直连解析：写入 ${LAN_HOSTS_FILE} 失败"
        return 1
    }
    reload_dnsmasq_hosts
    if [ -n "$ip6" ]; then
        log "局域网直连解析 -> ${ip} / ${ip6}: $(echo $domains)"
    else
        log "局域网直连解析 -> ${ip}: $(echo $domains)"
    fi
}

