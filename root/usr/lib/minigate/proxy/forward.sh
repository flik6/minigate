#!/bin/sh
# MiniGate Proxy Engine Module: forward.sh

# === TCP/UDP 端口转发（智能混合模式：独立 nftables 内核/硬件卸载 + Nginx stream 6转4/4转6） ===

get_nft_bin() {
    if [ -n "${MINIGATE_NFT_BIN+x}" ]; then
        [ -n "$MINIGATE_NFT_BIN" ] && command -v "$MINIGATE_NFT_BIN" >/dev/null 2>&1 && {
            printf '%s\n' "$MINIGATE_NFT_BIN"
            return 0
        }
        return 1
    fi
    command -v nft >/dev/null 2>&1 && {
        printf 'nft\n'
        return 0
    }
    return 1
}

can_exec_nft() {
    [ "${MINIGATE_SKIP_NFT:-0}" = "1" ] && return 1
    get_nft_bin >/dev/null 2>&1 || return 1
    # 显式指定 MINIGATE_NFT_BIN 时允许沙箱单测以非 root 执行桩脚本；否则仅 root 调用真实 nft
    if [ -z "${MINIGATE_NFT_BIN+x}" ] && [ "$(id -u)" != "0" ]; then
        return 1
    fi
    return 0
}

is_pf_excluded_iface() {
    case "$1" in
        ''|lo|tailscale*|tun*|tap*|wg*|docker*|veth*|virbr*|dummy*|sit*|gre*|ip6tnl*|mihomo*|sing*|clash*)
            return 0
            ;;
        *[!A-Za-z0-9._-]*)
            return 0
            ;;
    esac
    return 1
}

detect_pf_flowtable_devices() {
    local raw_list="" prio_list="" other_list="" dev seen=" " out=""
    if [ -n "${MINIGATE_PF_INTERFACES:-}" ]; then
        raw_list=$(printf '%s\n' "$MINIGATE_PF_INTERFACES" | tr ', ' '\n\n')
    else
        if command -v ip >/dev/null 2>&1; then
            raw_list=$(
                {
                    ip -o link show up 2>/dev/null | awk -F': ' '{print $2}'
                    ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}'
                    ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}'
                } 2>/dev/null
            )
        fi
        if [ -z "$raw_list" ] && [ -d /sys/class/net ]; then
            local p st
            for p in /sys/class/net/*; do
                [ -e "$p" ] || continue
                st=$(cat "$p/operstate" 2>/dev/null || true)
                case "$st" in
                    up|unknown)
                        raw_list="${raw_list}
$(basename "$p")"
                        ;;
                esac
            done
        fi
    fi

    for dev in $raw_list; do
        dev="${dev%%@*}"
        is_pf_excluded_iface "$dev" && continue
        case "$seen" in
            *" ${dev} "*) continue ;;
        esac
        seen="${seen}${dev} "
        case "$dev" in
            br-lan|eth*|wan*|lan*|en*|pppoe-*)
                prio_list="${prio_list} ${dev}"
                ;;
            *)
                other_list="${other_list} ${dev}"
                ;;
        esac
    done

    for dev in $prio_list $other_list; do
        [ -n "$dev" ] || continue
        out="${out:+${out}, }\"${dev}\""
    done
    printf '%s' "$out"
}

filter_family_ips() {
    local family="$1" raw_ips="$2" ip addr out=""
    for ip in $(printf '%s' "$raw_ips" | tr ',\n' '  '); do
        [ -n "$ip" ] || continue
        is_valid_cidr_or_ip "$ip" || continue
        addr="${ip%%/*}"
        if [ "$family" = "ipv4" ]; then
            is_ipv4 "$addr" || continue
        else
            is_ipv6 "$addr" || continue
        fi
        out="${out:+${out}, }${ip}"
    done
    printf '%s' "$out"
}

render_pf_nft() {
    local out_file="$1" ft_mode="$2" ft_devices="$3" kernel_list="$4"
    local tmp_pre="${out_file}.pre.$$" tmp_fwd="${out_file}.fwd.$$" tmp_post="${out_file}.post.$$"
    : > "$tmp_pre"
    : > "$tmp_fwd"
    : > "$tmp_post"

    local safe_sec family proto lport taddr tport hw_off amode allow_csv deny_csv
    local nfproto fam_kw dnat_target lan_set protos p
    while IFS='|' read -r safe_sec family proto lport taddr tport hw_off amode allow_csv deny_csv; do
        [ -n "$safe_sec" ] || continue
        if [ "$family" = "ipv4" ]; then
            nfproto="ipv4"
            fam_kw="ip"
            dnat_target="${taddr}:${tport}"
            lan_set="127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
        else
            nfproto="ipv6"
            fam_kw="ip6"
            dnat_target="[${taddr}]:${tport}"
            lan_set="::1, fc00::/7, fe80::/10"
        fi

        protos=""
        case "$proto" in
            tcp) protos="tcp" ;;
            udp) protos="udp" ;;
            tcp_udp) protos="tcp udp" ;;
        esac

        for p in $protos; do
            # 1. prerouting：仅匹配发往路由器本机（fib daddr type local）的目标端口，绝不影响 LAN->WAN 出站流量
            case "$amode" in
                lan_only)
                    printf '        meta nfproto %s fib daddr type local %s saddr { %s } %s dport %s dnat %s to %s comment "pf:%s"\n' \
                        "$nfproto" "$fam_kw" "$lan_set" "$p" "$lport" "$fam_kw" "$dnat_target" "$safe_sec" >> "$tmp_pre"
                    ;;
                allow_list)
                    if [ -n "$allow_csv" ]; then
                        printf '        meta nfproto %s fib daddr type local %s saddr { %s } %s dport %s dnat %s to %s comment "pf:%s"\n' \
                            "$nfproto" "$fam_kw" "$allow_csv" "$p" "$lport" "$fam_kw" "$dnat_target" "$safe_sec" >> "$tmp_pre"
                    fi
                    ;;
                *)
                    if [ -n "$deny_csv" ]; then
                        printf '        meta nfproto %s fib daddr type local %s saddr { %s } %s dport %s drop comment "pf:%s"\n' \
                            "$nfproto" "$fam_kw" "$deny_csv" "$p" "$lport" "$safe_sec" >> "$tmp_pre"
                    fi
                    printf '        meta nfproto %s fib daddr type local %s dport %s dnat %s to %s comment "pf:%s"\n' \
                        "$nfproto" "$p" "$lport" "$fam_kw" "$dnat_target" "$safe_sec" >> "$tmp_pre"
                    ;;
            esac

            # 2. forward：仅精确匹配本表 DNAT 到目标主机与端口的流量，绝不影响 HomeProxy
            if [ "$hw_off" = "1" ] && { [ "$ft_mode" = "hw" ] || [ "$ft_mode" = "sw" ]; }; then
                printf '        ct status dnat %s daddr %s %s dport %s ct state established,related flow add @mg_pf_ft comment "pf:%s"\n' \
                    "$fam_kw" "$taddr" "$p" "$tport" "$safe_sec" >> "$tmp_fwd"
            fi
            printf '        ct status dnat %s daddr %s %s dport %s accept comment "pf:%s"\n' \
                "$fam_kw" "$taddr" "$p" "$tport" "$safe_sec" >> "$tmp_fwd"

            # 3. postrouting：内网回流（Hairpin NAT）
            if [ "$family" = "ipv4" ]; then
                printf '        ct status dnat ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ip daddr %s %s dport %s masquerade comment "pf:%s"\n' \
                    "$taddr" "$p" "$tport" "$safe_sec" >> "$tmp_post"
            else
                printf '        ct status dnat ip6 saddr { fc00::/7, fe80::/10 } ip6 daddr %s %s dport %s masquerade comment "pf:%s"\n' \
                    "$taddr" "$p" "$tport" "$safe_sec" >> "$tmp_post"
            fi
        done
    done < "$kernel_list"

    {
        echo "# MiniGate 独立端口转发规则表（绝不修改 fw4 全局开关、不影响 HomeProxy）"
        echo "add table inet minigate_pf"
        echo "delete table inet minigate_pf"
        echo ""
        echo "table inet minigate_pf {"
        if [ "$ft_mode" = "hw" ] || [ "$ft_mode" = "sw" ]; then
            echo "    flowtable mg_pf_ft {"
            echo "        hook ingress priority 0;"
            echo "        devices = { ${ft_devices} };"
            [ "$ft_mode" = "hw" ] && echo "        flags offload;"
            echo "    }"
            echo ""
        fi
        echo "    chain prerouting {"
        echo "        type nat hook prerouting priority dstnat - 10; policy accept;"
        cat "$tmp_pre"
        echo "    }"
        echo ""
        echo "    chain forward {"
        echo "        type filter hook forward priority filter - 10; policy accept;"
        cat "$tmp_fwd"
        echo "    }"
        echo ""
        echo "    chain postrouting {"
        echo "        type nat hook postrouting priority srcnat - 10; policy accept;"
        cat "$tmp_post"
        echo "    }"
        echo "}"
    } > "$out_file"

    rm -f "$tmp_pre" "$tmp_fwd" "$tmp_post"
}

write_pf_state_file() {
    local global_offload="$1" entries_file="$2" tmp
    mkdir -p "$(dirname "$PF_STATE_FILE")" 2>/dev/null || return 0
    tmp="${PF_STATE_FILE}.$$"
    {
        printf '#offload=%s\n' "$global_offload"
        if [ -n "$entries_file" ] && [ -f "$entries_file" ]; then
            local sec eng hw_off summary rule_offload
            while IFS='|' read -r sec eng hw_off summary; do
                [ -n "$sec" ] || continue
                if [ "$eng" = "stream" ]; then
                    rule_offload="none"
                elif [ "$hw_off" != "1" ]; then
                    rule_offload="kernel"
                else
                    rule_offload="$global_offload"
                fi
                printf '%s\t%s\t%s\t%s\n' "$sec" "$eng" "$rule_offload" "$summary"
            done < "$entries_file"
        fi
    } > "$tmp" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 0; }
    mv -f "$tmp" "$PF_STATE_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    return 0
}

clear_nft_port_forwards() {
    local nft_bin
    if can_exec_nft && nft_bin=$(get_nft_bin 2>/dev/null); then
        "$nft_bin" delete table inet minigate_pf >/dev/null 2>&1 || true
    fi
    rm -f "$PF_NFT_FILE" 2>/dev/null || true
    write_pf_state_file "none" ""
}

apply_nft_port_forwards() {
    local kernel_file="${GEN_TMP}/pf_kernel.list"
    local entries_file="${GEN_TMP}/pf_entries.list"
    local has_kernel=0 want_hw=0 ft_devices="" global_offload="none" nft_bin=""

    if [ -f "$kernel_file" ] && [ -s "$kernel_file" ]; then
        has_kernel=1
    fi

    if [ "$has_kernel" != "1" ]; then
        if can_exec_nft && nft_bin=$(get_nft_bin 2>/dev/null); then
            "$nft_bin" delete table inet minigate_pf >/dev/null 2>&1 || true
        fi
        rm -f "$PF_NFT_FILE" 2>/dev/null || true
        write_pf_state_file "none" "$entries_file"
        return 0
    fi

    if awk -F'|' '$7 == "1" { found=1; exit } END { exit !found }' "$kernel_file" 2>/dev/null; then
        want_hw=1
        ft_devices=$(detect_pf_flowtable_devices)
    fi

    mkdir -p "$(dirname "$PF_NFT_FILE")" 2>/dev/null || true

    if can_exec_nft && nft_bin=$(get_nft_bin 2>/dev/null); then
        if [ "$want_hw" = "1" ] && [ -n "$ft_devices" ]; then
            render_pf_nft "$PF_NFT_FILE" "hw" "$ft_devices" "$kernel_file"
            if "$nft_bin" -f "$PF_NFT_FILE" >/dev/null 2>&1; then
                global_offload="hw"
                log "端口转发内核表 minigate_pf 已应用（硬件卸载 flowtable: ${ft_devices}）"
            else
                log "硬件卸载 flowtable 不受支持，自动降级为软件 flowtable"
                render_pf_nft "$PF_NFT_FILE" "sw" "$ft_devices" "$kernel_file"
                if "$nft_bin" -f "$PF_NFT_FILE" >/dev/null 2>&1; then
                    global_offload="sw"
                    log "端口转发内核表 minigate_pf 已应用（软件 flowtable: ${ft_devices}）"
                else
                    log "软件 flowtable 不受支持，自动降级为纯内核 DNAT"
                    render_pf_nft "$PF_NFT_FILE" "kernel" "" "$kernel_file"
                    if "$nft_bin" -f "$PF_NFT_FILE" >/dev/null 2>&1; then
                        global_offload="kernel"
                        log "端口转发内核表 minigate_pf 已应用（纯内核 DNAT）"
                    else
                        global_offload="kernel"
                        warn "应用端口转发 nftables 规则失败，请检查内核 nft 支持"
                    fi
                fi
            fi
        else
            render_pf_nft "$PF_NFT_FILE" "kernel" "" "$kernel_file"
            if "$nft_bin" -f "$PF_NFT_FILE" >/dev/null 2>&1; then
                global_offload="kernel"
                log "端口转发内核表 minigate_pf 已应用（纯内核 DNAT）"
            else
                global_offload="kernel"
                warn "应用端口转发 nftables 规则失败，请检查内核 nft 支持"
            fi
        fi
    else
        # 沙箱或非 root 环境：仍生成 pf.nft 与 pf.state，不因无权限调用 nft -f 而失败
        if [ "$want_hw" = "1" ] && [ -n "$ft_devices" ]; then
            render_pf_nft "$PF_NFT_FILE" "hw" "$ft_devices" "$kernel_file"
            global_offload="hw"
        else
            render_pf_nft "$PF_NFT_FILE" "kernel" "" "$kernel_file"
            global_offload="kernel"
        fi
        log "端口转发内核表 pf.nft 已生成（跳过实时 nft -f 应用，模式=${global_offload}）"
    fi

    write_pf_state_file "$global_offload" "$entries_file"
    return 0
}

write_pf_access_directives() {
    local conf="$1" mode="$2" allow_ips="$3" deny_ips="$4" label="$5" emit_warn="${6:-1}"
    local ip valid_cnt=0
    case "$mode" in
        lan_only)
            cat >> "$conf" <<'SEOF'
    allow 127.0.0.0/8;
    allow 10.0.0.0/8;
    allow 172.16.0.0/12;
    allow 192.168.0.0/16;
    allow ::1;
    allow fc00::/7;
    allow fe80::/10;
    deny all;
SEOF
            ;;
        allow_list)
            for ip in $(printf '%s' "$allow_ips" | tr ',\n' '  '); do
                [ -n "$ip" ] || continue
                if is_valid_cidr_or_ip "$ip"; then
                    echo "    allow ${ip};" >> "$conf"
                    valid_cnt=$((valid_cnt + 1))
                elif [ "$emit_warn" = "1" ]; then
                    warn "端口转发 ${label}：忽略无效 allow_ip ${ip}"
                fi
            done
            if [ "$valid_cnt" -eq 0 ] && [ "$emit_warn" = "1" ]; then
                warn "端口转发 ${label}：allow_list 未配置有效允许 IP，已默认拒绝所有访问"
            fi
            echo "    deny all;" >> "$conf"
            ;;
        *)
            for ip in $(printf '%s' "$deny_ips" | tr ',\n' '  '); do
                [ -n "$ip" ] || continue
                if is_valid_cidr_or_ip "$ip"; then
                    echo "    deny ${ip};" >> "$conf"
                    valid_cnt=$((valid_cnt + 1))
                elif [ "$emit_warn" = "1" ]; then
                    warn "端口转发 ${label}：忽略无效 deny_ip ${ip}"
                fi
            done
            if [ "$valid_cnt" -gt 0 ]; then
                echo "    allow all;" >> "$conf"
            fi
            ;;
    esac
}

write_pf_server_block() {
    local conf="$1" proto_part="$2" lport="$3" pf_ipv6="$4" target_host="$5" tport="$6"
    local cto="$7" ito="$8" proxy_proto="$9"
    shift 9
    local access_mode="$1" allow_ips="$2" deny_ips="$3" label="$4" emit_warn="${5:-1}" listen_mode="${6:-dual}"
    local udp_suffix=""
    [ "$proto_part" = "udp" ] && udp_suffix=" udp"

    echo "server {" >> "$conf"
    case "$listen_mode" in
        ipv6_only)
            echo "    listen [::]:${lport}${udp_suffix} ipv6only=on;" >> "$conf"
            ;;
        ipv4_only)
            echo "    listen 0.0.0.0:${lport}${udp_suffix};" >> "$conf"
            ;;
        *)
            echo "    listen ${lport}${udp_suffix};" >> "$conf"
            [ "$pf_ipv6" = "1" ] && echo "    listen [::]:${lport}${udp_suffix};" >> "$conf"
            ;;
    esac
    write_pf_access_directives "$conf" "$access_mode" "$allow_ips" "$deny_ips" "$label" "$emit_warn"
    cat >> "$conf" <<SEOF
    proxy_pass ${target_host}:${tport};
    proxy_connect_timeout ${cto};
    proxy_timeout ${ito};
SEOF
    if [ "$proto_part" = "tcp" ] && [ "$proxy_proto" = "1" ]; then
        echo "    proxy_protocol on;" >> "$conf"
    fi
    echo "}" >> "$conf"
}

generate_port_forwards() {
    local ipv6_listen="${1:-$(get_ipv6_listen)}"
    [ -n "${GEN_TMP:-}" ] || return 0
    : > "${GEN_TMP}/pf_kernel.list"
    : > "${GEN_TMP}/pf_entries.list"
    [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ] || return 0
    local pf_secs sec sec_file="${GEN_TMP}/pf_sec.tmp" nft_ok=0
    get_nft_bin >/dev/null 2>&1 && nft_ok=1
    pf_secs=$(grep '=port_forward$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    [ -n "$pf_secs" ] || return 0

    for sec in $pf_secs; do
        local enabled="" name="" proto="" lport="" raw_ipv6="" taddr="" tport=""
        local proxy_proto="" raw_cto="" raw_ito="" access_mode="" raw_allow_ip="" raw_deny_ip=""
        local forward_mode="" hw_offload=""
        local line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$sec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$key" in
                allow_ip) raw_allow_ip="${raw_allow_ip:+${raw_allow_ip} }${val}"; continue ;;
                deny_ip) raw_deny_ip="${raw_deny_ip:+${raw_deny_ip} }${val}"; continue ;;
            esac
            case "$val" in
                *"'\''"*)
                    val=$(uci -q get "minigate.${sec}.${key}" 2>/dev/null || true)
                    ;;
                \'*\')
                    val="${val#\'}"
                    val="${val%\'}"
                    ;;
            esac
            case "$key" in
                enabled) enabled="$val" ;;
                name) name="$val" ;;
                protocol) proto="$val" ;;
                listen_port) lport="$val" ;;
                ipv6_listen) raw_ipv6="$val" ;;
                target_addr) taddr="$val" ;;
                target_port) tport="$val" ;;
                proxy_protocol) proxy_proto="$val" ;;
                connect_timeout) raw_cto="$val" ;;
                idle_timeout) raw_ito="$val" ;;
                access_mode) access_mode="$val" ;;
                forward_mode) forward_mode="$val" ;;
                hw_offload) hw_offload="$val" ;;
            esac
        done < "$sec_file"

        [ "$enabled" = "1" ] || continue
        local label="${name:-$sec}"
        proto="${proto:-tcp}"
        case "$proto" in
            tcp|udp|tcp_udp) ;;
            *)
                warn "跳过端口转发 ${label}：不支持的协议 ${proto}"
                continue
                ;;
        esac
        if ! is_valid_port "$lport"; then
            warn "跳过端口转发 ${label}：监听端口无效（${lport}）"
            continue
        fi
        if ! is_valid_target_addr "$taddr"; then
            warn "跳过端口转发 ${label}：目标地址无效（${taddr}）"
            continue
        fi
        if ! is_valid_port "$tport"; then
            warn "跳过端口转发 ${label}：目标端口无效（${tport}）"
            continue
        fi

        local pf_ipv6 cto="10s" ito="300s" norm allow_ips="" deny_ips=""
        case "$raw_ipv6" in
            1) pf_ipv6="1" ;;
            0) pf_ipv6="0" ;;
            *) pf_ipv6="$ipv6_listen" ;;
        esac
        case "$forward_mode" in
            auto|kernel|stream) ;;
            *) forward_mode="auto" ;;
        esac
        case "$hw_offload" in
            0|1) ;;
            *) hw_offload="1" ;;
        esac
        if [ -n "$raw_cto" ] && norm=$(normalize_timeout "$raw_cto" 2>/dev/null); then
            cto="$norm"
        fi
        if [ -n "$raw_ito" ] && norm=$(normalize_timeout "$raw_ito" 2>/dev/null); then
            ito="$norm"
        fi
        case "$access_mode" in
            public|lan_only|allow_list) ;;
            *) access_mode="public" ;;
        esac
        [ -n "$raw_allow_ip" ] && allow_ips=$(uci_tokens_from_raw "$raw_allow_ip")
        [ -n "$raw_deny_ip" ] && deny_ips=$(uci_tokens_from_raw "$raw_deny_ip")

        local want_tcp=0 want_udp=0
        case "$proto" in
            tcp) want_tcp=1 ;;
            udp) want_udp=1 ;;
            tcp_udp) want_tcp=1; want_udp=1 ;;
        esac

        if [ "$want_tcp" = "1" ]; then
            if [ -f "${GEN_TMP}/port_${lport}" ]; then
                warn "跳过端口转发 ${label}（TCP）：端口 ${lport} 已被 HTTP/HTTPS 反向代理（$(port_mode_label "$(cat "${GEN_TMP}/port_${lport}")")）占用"
                want_tcp=0
            elif [ -f "${GEN_TMP}/pf_tcp_${lport}" ]; then
                warn "跳过端口转发 ${label}（TCP）：端口 ${lport} 已被端口转发规则（$(cat "${GEN_TMP}/pf_tcp_${lport}")）占用"
                want_tcp=0
            else
                printf '%s\n' "$label" > "${GEN_TMP}/pf_tcp_${lport}"
            fi
        fi

        if [ "$want_udp" = "1" ]; then
            if [ -f "${GEN_TMP}/pf_udp_${lport}" ]; then
                warn "跳过端口转发 ${label}（UDP）：端口 ${lport} 已被端口转发规则（$(cat "${GEN_TMP}/pf_udp_${lport}")）占用"
                want_udp=0
            else
                printf '%s\n' "$label" > "${GEN_TMP}/pf_udp_${lport}"
            fi
        fi

        [ "$want_tcp" = "1" ] || [ "$want_udp" = "1" ] || continue

        local clean_taddr="$taddr" target_family="host"
        case "$clean_taddr" in
            \[*\])
                clean_taddr="${clean_taddr#\[}"
                clean_taddr="${clean_taddr%\]}"
                ;;
        esac
        if is_ipv4 "$clean_taddr"; then
            target_family="ipv4"
        elif is_ipv6 "$clean_taddr"; then
            target_family="ipv6"
        else
            target_family="host"
        fi

        local effective_engine="stream" use_nft=0 stream_listen_mode="dual" summary="Nginx stream"
        if [ "$forward_mode" = "stream" ]; then
            effective_engine="stream"
            use_nft=0
            stream_listen_mode="dual"
            summary="Nginx stream"
        elif [ "${proxy_proto:-0}" = "1" ]; then
            effective_engine="stream"
            use_nft=0
            stream_listen_mode="dual"
            summary="Nginx stream (PROXY Protocol)"
        elif [ "$target_family" = "host" ]; then
            if [ "$forward_mode" = "kernel" ]; then
                warn "端口转发 ${label}：内核模式仅支持 IP 地址目标，已自动回退为 Nginx stream"
            fi
            effective_engine="stream"
            use_nft=0
            stream_listen_mode="dual"
            summary="Nginx stream (域名目标)"
        elif [ "$nft_ok" != "1" ]; then
            if [ "$forward_mode" = "kernel" ]; then
                warn "端口转发 ${label}：系统未检测到 nft，已自动回退为 Nginx stream"
            fi
            effective_engine="stream"
            use_nft=0
            stream_listen_mode="dual"
            summary="Nginx stream (无 nft)"
        elif [ "$forward_mode" = "kernel" ]; then
            effective_engine="kernel"
            use_nft=1
            stream_listen_mode="none"
            if [ "$target_family" = "ipv4" ]; then
                summary="IPv4内核加速"
            else
                summary="IPv6内核加速"
            fi
        else
            # forward_mode = auto
            if [ "$target_family" = "ipv4" ]; then
                use_nft=1
                if [ "$pf_ipv6" = "1" ]; then
                    effective_engine="hybrid"
                    stream_listen_mode="ipv6_only"
                    summary="IPv4内核 + IPv6转IPv4 (6转4)"
                else
                    effective_engine="kernel"
                    stream_listen_mode="none"
                    summary="IPv4内核加速"
                fi
            else
                # target_family = ipv6：IPv6 入站走内核 DNAT + 硬件卸载，IPv4 入站走 Nginx stream 4转6
                use_nft=1
                effective_engine="hybrid"
                stream_listen_mode="ipv4_only"
                summary="IPv6内核 + IPv4转IPv6 (4转6)"
            fi
        fi

        local target_host safe_sec conf emit_warn=1
        target_host=$(format_target_host "$taddr")
        safe_sec=$(printf '%s' "$sec" | tr -c 'A-Za-z0-9_-' '_')

        if [ "$stream_listen_mode" != "none" ]; then
            conf="${STREAMS_DIR}/pf_${safe_sec}.conf"
            : > "$conf"

            if [ "$want_tcp" = "1" ]; then
                write_pf_server_block "$conf" "tcp" "$lport" "$pf_ipv6" "$target_host" "$tport" \
                    "$cto" "$ito" "${proxy_proto:-0}" "$access_mode" "$allow_ips" "$deny_ips" "$label" "$emit_warn" "$stream_listen_mode"
                emit_warn=0
            fi
            if [ "$want_udp" = "1" ]; then
                write_pf_server_block "$conf" "udp" "$lport" "$pf_ipv6" "$target_host" "$tport" \
                    "$cto" "$ito" "0" "$access_mode" "$allow_ips" "$deny_ips" "$label" "$emit_warn" "$stream_listen_mode"
            fi
        fi

        if [ "$use_nft" = "1" ]; then
            local nft_proto="" allow_csv="" deny_csv="" ip
            if [ "$want_tcp" = "1" ] && [ "$want_udp" = "1" ]; then
                nft_proto="tcp_udp"
            elif [ "$want_tcp" = "1" ]; then
                nft_proto="tcp"
            else
                nft_proto="udp"
            fi
            allow_csv=$(filter_family_ips "$target_family" "$allow_ips")
            deny_csv=$(filter_family_ips "$target_family" "$deny_ips")
            if [ "$stream_listen_mode" = "none" ]; then
                case "$access_mode" in
                    allow_list)
                        for ip in $(printf '%s' "$allow_ips" | tr ',\n' '  '); do
                            [ -n "$ip" ] || continue
                            is_valid_cidr_or_ip "$ip" || warn "端口转发 ${label}：忽略无效 allow_ip ${ip}"
                        done
                        [ -n "$allow_csv" ] || warn "端口转发 ${label}：allow_list 未配置有效允许 IP，已默认拒绝所有访问"
                        ;;
                    public)
                        for ip in $(printf '%s' "$deny_ips" | tr ',\n' '  '); do
                            [ -n "$ip" ] || continue
                            is_valid_cidr_or_ip "$ip" || warn "端口转发 ${label}：忽略无效 deny_ip ${ip}"
                        done
                        ;;
                esac
            fi
            printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
                "$safe_sec" "$target_family" "$nft_proto" "$lport" "$clean_taddr" "$tport" \
                "$hw_offload" "$access_mode" "$allow_csv" "$deny_csv" >> "${GEN_TMP}/pf_kernel.list"
        fi

        printf '%s|%s|%s|%s\n' "$sec" "$effective_engine" "$hw_offload" "$summary" >> "${GEN_TMP}/pf_entries.list"
        log "端口转发: ${label} (${proto} :${lport} -> ${target_host}:${tport}, engine=${effective_engine}, hw=${hw_offload}, ipv6=${pf_ipv6})"
    done
}

