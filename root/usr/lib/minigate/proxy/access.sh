#!/bin/sh
# MiniGate Proxy Engine Module: access.sh

# === 访问控制（全局 + 站点级去重 Geo + IP 黑白名单） ===

write_lan_ipv6_access() {
    local cache_file="" status address mask i=0
    if [ -n "${GEN_TMP:-}" ]; then
        cache_file="${GEN_TMP}/lan_ipv6_access"
        if [ -f "$cache_file" ]; then
            cat "$cache_file"
            return 0
        fi
        : > "$cache_file"
    fi
    status=$(ubus call network.interface.lan status 2>/dev/null)
    [ -n "$status" ] || return 0
    # LAN 获得的全球 IPv6 前缀也属于内网；只接受 LAN 接口实际分配的子网。
    while [ "$i" -lt 32 ]; do
        address=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-prefix-assignment\"][${i}].address" 2>/dev/null)
        mask=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-prefix-assignment\"][${i}].mask" 2>/dev/null)
        [ -n "$address" ] || break
        i=$((i + 1))
        case "$address" in *[!0-9a-fA-F:]*|[!23]*) continue ;; esac
        case "$mask" in ''|*[!0-9]*) continue ;; esac
        [ "$mask" -ge 48 ] && [ "$mask" -le 128 ] || continue
        if [ -n "$cache_file" ]; then
            echo "        ${address}/${mask} 1;" >> "$cache_file"
        else
            echo "        ${address}/${mask} 1;"
        fi
    done
    [ -n "$cache_file" ] && cat "$cache_file"
}

write_global_whitelist_entries() {
    local ip list
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        list="$GLOBAL_ACCESS_WHITELIST"
    else
        list=$(uci_get_tokens minigate.global.access_whitelist)
    fi
    for ip in $list; do
        if is_valid_cidr_or_ip "$ip"; then
            echo "        ${ip} 1;"
        else
            log "访问范围：忽略无效全局白名单项 ${ip}"
        fi
    done
}

write_geo_private_base() {
    cat <<'EOF'
        default 0;
        127.0.0.1/32 1;
        10.0.0.0/8 1;
        172.16.0.0/12 1;
        192.168.0.0/16 1;
        ::1/128 1;
        fc00::/7 1;
        fe80::/10 1;
EOF
    write_lan_ipv6_access
    write_global_whitelist_entries
}

write_geo_region_includes() {
    local regions="$1" region
    for region in $(printf '%s' "$regions" | tr ' ' '\n' | sort -u); do
        [ -n "$region" ] || continue
        # 仅接受随包提供的省级代码，防止 UCI 值进入路径或 Nginx 指令。
        case "$region" in
            [0-9][0-9]0000) ;;
            *) log "访问范围：忽略无效地区代码"; continue ;;
        esac
        if [ -f "$GEO_DIR/$region.conf" ] && grep -q "^${region} " "$GEO_DIR/regions.txt" 2>/dev/null; then
            echo "        include ${GEO_DIR}/${region}.conf;"
        else
            log "访问范围：地区 ${region} 数据缺失，该地区公网请求将被拒绝"
        fi
    done
}

# 同端口分流已由本机 stream 写入 PROXY protocol；不读取访客传来的转发头。
write_geo_access() {
    local acc_en regions
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        acc_en="$GLOBAL_ACCESS_ENABLED"
        regions="$GLOBAL_ACCESS_REGIONS"
    else
        acc_en=$(uci -q get minigate.global.access_enabled 2>/dev/null)
        regions=$(uci -q get minigate.global.access_regions 2>/dev/null)
    fi
    [ "$acc_en" = "1" ] || return 0
    echo '    geo $minigate_client_addr $minigate_geo_allowed {'
    write_geo_private_base
    write_geo_region_includes "$regions"
    echo "    }"
}

# 规范化并登记去重 geo 地区集合，输出变量名（不含 $）
register_geo_set() {
    local raw_regions="$1" canonical hash
    canonical=$(printf '%s' "$raw_regions" | tr ' ,' '\n\n' | grep -E '^[0-9]{2}0000$' | sort -u | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    hash=$(printf '%s' "${canonical:-_empty_}" | md5sum | cut -c1-8)
    if [ -n "$GEN_TMP" ]; then
        if ! grep -q "^${hash}|" "${GEN_TMP}/geo_sets" 2>/dev/null; then
            printf '%s|%s\n' "$hash" "$canonical" >> "${GEN_TMP}/geo_sets"
        fi
    fi
    echo "minigate_geo_${hash}"
}

register_lan_geo() {
    [ -n "$GEN_TMP" ] && : > "${GEN_TMP}/geo_need_lan"
    echo "minigate_geo_lan"
}

# 登记去重 IP 白/黑名单 geo 块，输出变量名（不含 $）；无有效条目时输出空
register_ip_acl() {
    local kind="$1" raw_ips="$2" ip valid="" hash
    for ip in $(printf '%s' "$raw_ips" | tr ',\n' '  '); do
        [ -n "$ip" ] || continue
        if is_valid_cidr_or_ip "$ip"; then
            valid="${valid} ${ip}"
        else
            warn "访问控制：忽略无效 IP/CIDR ${ip}"
        fi
    done
    valid=$(printf '%s' "$valid" | tr ' ' '\n' | awk 'NF && !seen[$0]++' | sort | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    [ -n "$valid" ] || return 0
    hash=$(printf '%s' "$valid" | md5sum | cut -c1-8)
    if [ -n "$GEN_TMP" ]; then
        if ! grep -q "^${kind}|${hash}|" "${GEN_TMP}/ip_acls" 2>/dev/null; then
            printf '%s|%s|%s\n' "$kind" "$hash" "$valid" >> "${GEN_TMP}/ip_acls"
        fi
    fi
    echo "minigate_${kind}_${hash}"
}

# 在 http {} 中输出去重后的站点级 geo 与 IP ACL 块
write_extra_geo_blocks() {
    [ -n "$GEN_TMP" ] || return 0
    if [ -f "${GEN_TMP}/geo_need_lan" ]; then
        echo '    geo $minigate_client_addr $minigate_geo_lan {'
        write_geo_private_base
        echo "    }"
    fi
    if [ -f "${GEN_TMP}/geo_sets" ]; then
        local hash regions
        while IFS='|' read -r hash regions; do
            [ -n "$hash" ] || continue
            echo "    geo \$minigate_client_addr \$minigate_geo_${hash} {"
            write_geo_private_base
            write_geo_region_includes "$regions"
            echo "    }"
        done < "${GEN_TMP}/geo_sets"
    fi
    if [ -f "${GEN_TMP}/ip_acls" ]; then
        local kind hash ips ip
        while IFS='|' read -r kind hash ips; do
            [ -n "$hash" ] || continue
            echo "    geo \$minigate_client_addr \$minigate_${kind}_${hash} {"
            echo "        default 0;"
            for ip in $ips; do
                echo "        ${ip} 1;"
            done
            echo "    }"
        done < "${GEN_TMP}/ip_acls"
    fi
}

write_geo_guard() {
    local acc_en
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        acc_en="$GLOBAL_ACCESS_ENABLED"
    else
        acc_en=$(uci -q get minigate.global.access_enabled 2>/dev/null)
    fi
    [ "$acc_en" = "1" ] || return 0
    echo '    if ($minigate_geo_allowed = 0) { return 444; }' >> "$1"
}

write_site_access_guard() {
    local conf="$1" gvar="$SITE_GEO_VAR" avar="$SITE_ALLOW_VAR" dvar="$SITE_DENY_VAR"
    if [ -z "$gvar" ] && [ "$SITE_ACCESS_MODE" = "inherit" ]; then
        local acc_en
        if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
            acc_en="$GLOBAL_ACCESS_ENABLED"
        else
            acc_en=$(uci -q get minigate.global.access_enabled 2>/dev/null)
        fi
        if [ "$acc_en" = "1" ]; then
            gvar="minigate_geo_allowed"
        fi
    fi
    if [ -z "$avar" ] && [ -z "$dvar" ]; then
        [ -n "$gvar" ] && echo "    if (\$${gvar} = 0) { return 444; }" >> "$conf"
        return 0
    fi
    # 存在站点白名单/黑名单时：站点 allow_ip 优先放行 > deny_ip 拒绝 > 地区/LAN 策略
    echo '    set $minigate_access_ok 1;' >> "$conf"
    [ -n "$gvar" ] && echo "    if (\$${gvar} = 0) { set \$minigate_access_ok 0; }" >> "$conf"
    [ -n "$dvar" ] && echo "    if (\$${dvar} = 1) { set \$minigate_access_ok 0; }" >> "$conf"
    [ -n "$avar" ] && echo "    if (\$${avar} = 1) { set \$minigate_access_ok 1; }" >> "$conf"
    echo '    if ($minigate_access_ok = 0) { return 444; }' >> "$conf"
}

