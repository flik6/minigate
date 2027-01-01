#!/bin/sh
# MiniGate Proxy Engine Module: runtime.sh

# === 配置快照与原子准备 ===

# 保存当前配置，生成或检查失败时恢复，磁盘上始终保留最后一份可用配置
snapshot_config() {
    local dir="$1"
    mkdir -p "$dir/sites" "$dir/streams" || return 1
    cp -p "$SITES_DIR"/*.conf "$dir/sites/" 2>/dev/null
    cp -p "$STREAMS_DIR"/*.conf "$dir/streams/" 2>/dev/null
    [ -f "$NGINX_CONF" ] && cp -p "$NGINX_CONF" "$dir/main.conf"
    [ -f "$LAN_DOMAINS_FILE" ] && cp -p "$LAN_DOMAINS_FILE" "$dir/lan_domains.list"
    [ -f "${LAN_DOMAINS_FILE}.src" ] && cp -p "${LAN_DOMAINS_FILE}.src" "$dir/lan_domains.list.src"
    return 0
}

restore_config() {
    local dir="$1"
    rm -f "$SITES_DIR"/*.conf "$STREAMS_DIR"/*.conf
    cp -p "$dir/sites/"*.conf "$SITES_DIR/" 2>/dev/null
    cp -p "$dir/streams/"*.conf "$STREAMS_DIR/" 2>/dev/null
    if [ -f "$dir/main.conf" ]; then
        cp -p "$dir/main.conf" "$NGINX_CONF"
    else
        rm -f "$NGINX_CONF"
    fi
    if [ -f "$dir/lan_domains.list" ]; then
        cp -p "$dir/lan_domains.list" "$LAN_DOMAINS_FILE"
        [ -f "$dir/lan_domains.list.src" ] && cp -p "$dir/lan_domains.list.src" "${LAN_DOMAINS_FILE}.src"
    else
        rm -f "$LAN_DOMAINS_FILE" "${LAN_DOMAINS_FILE}.src" 2>/dev/null
    fi
}

# 生成并检查配置；失败时恢复上一份配置，不影响正在运行的 nginx
prepare_config() {
    local backup output rc=0 message=""
    GEN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/minigate-gen.XXXXXX") || { log "无法创建临时目录"; return 1; }
    backup="${GEN_TMP}/backup"
    output="${GEN_TMP}/nginx-test.log"
    snapshot_config "$backup"
    prepare_uci_dump
    load_global_cache
    load_listener_map

    if ! generate_sites || ! generate_main_conf; then
        rc=1
        message="生成配置失败，已保留上一份配置"
    elif ! nginx -t -c "$NGINX_CONF" > "$output" 2>&1; then
        rc=1
        cat "$output" >> "$LOGFILE"
        message="配置检查失败，已保留上一份配置：$(grep -m1 -E 'emerg|error' "$output" | sed 's/^nginx: //')"
        log "配置错误，已恢复上一份配置"
    fi

    if [ "$rc" = "0" ]; then
        apply_nft_port_forwards
        apply_nft_allow_ports
        write_status ok "配置检查通过"
    else
        restore_config "$backup"
        write_status error "$message"
    fi
    reset_global_cache
    clear_uci_dump
    rm -rf "$GEN_TMP"
    GEN_TMP=""
    return "$rc"
}

# === 进程管理与生命周期 ===

nginx_pid() {
    local pid
    pid=$(cat "$PID_FILE" 2>/dev/null)
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    kill -0 "$pid" 2>/dev/null || return 1
    echo "$pid"
}

# 由 procd 启动（前台运行，崩溃后自动拉起）。启动前清掉上次异常退出留下的 socket。
do_run() {
    mkdir -p "$SOCKET_DIR"
    rm -f "$SOCKET_DIR"/*.sock
    exec nginx -c "$NGINX_CONF" -g 'daemon off;'
}

# 让运行中的 nginx 加载新配置。stream 模块增减需要重启进程，交给 procd 处理。
apply_config() {
    local pid old_stream="$1" new_stream=0
    grep -q '^stream {' "$NGINX_CONF" 2>/dev/null && new_stream=1
    pid=$(nginx_pid)
    if [ -n "$pid" ] && [ "$old_stream" = "$new_stream" ]; then
        kill -HUP "$pid" || return 1
        log "已重载"
    else
        MINIGATE_SKIP_PREPARE=1 "$INIT_SCRIPT" start 6>&- >/dev/null 2>&1 || return 1
        log "已交由 procd 启动"
    fi
}

do_start() {
    [ "$(uci -q get minigate.global.enabled 2>/dev/null)" = "1" ] || return 0
    local old_stream=0
    lock_proxy
    grep -q '^stream {' "$NGINX_CONF" 2>/dev/null && old_stream=1
    prepare_config || return 1
    apply_config "$old_stream" || return 1
    sync_lan_hosts
}

do_reload() {
    local old_stream=0
    [ "$(uci -q get minigate.global.enabled 2>/dev/null)" = "1" ] || return 0
    lock_proxy
    grep -q '^stream {' "$NGINX_CONF" 2>/dev/null && old_stream=1
    prepare_config || return 1
    apply_config "$old_stream" || return 1
    sync_lan_hosts
}

# 仅向已加载新配置的 nginx 发送重载信号（init 已完成生成和检查）
do_hup() {
    local pid
    pid=$(nginx_pid) || return 0
    kill -HUP "$pid" && log "已重载"
}

do_stop() {
    clear_nft_port_forwards
    clear_nft_allow_ports
    remove_lan_hosts
    rm -f "$SOCKET_DIR"/*.sock 2>/dev/null
    write_status stopped "反向代理已停止"
}

do_status() {
    local pid running=0 sites=0 stream=0
    if pid=$(nginx_pid 2>/dev/null); then
        running=1
    else
        pid=""
    fi
    sites=$(ls "$SITES_DIR"/site_*.conf 2>/dev/null | wc -l | tr -d ' ')
    grep -q '^stream {' "$NGINX_CONF" 2>/dev/null && stream=1
    printf 'running=%s\n' "$running"
    printf 'pid=%s\n' "$pid"
    printf 'sites=%s\n' "$sites"
    printf 'stream=%s\n' "$stream"
    [ -f "$STATUS_FILE" ] && cat "$STATUS_FILE"
    return 0
}

# === 日志轮转与 login_guard 协同 ===

notify_login_guard_usr1() {
    local p pid ppid cmd pcmd
    for p in /proc/[0-9]*; do
        [ -r "$p/cmdline" ] || continue
        cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
        case "$cmd" in
            *login_guard.sh*run*)
                pid="${p#/proc/}"
                ppid=$(awk '/^PPid:/ { print $2 }' "$p/status" 2>/dev/null)
                if [ -n "$ppid" ] && [ -r "/proc/${ppid}/cmdline" ]; then
                    pcmd=$(tr '\0' ' ' < "/proc/${ppid}/cmdline" 2>/dev/null)
                    case "$pcmd" in
                        *login_guard.sh*run*) continue ;;
                    esac
                fi
                kill -USR1 "$pid" 2>/dev/null || true
                ;;
        esac
    done
    return 0
}

# /var/log 在内存中且 nginx 不会自行轮转。访问日志保留最近记录到 .1 后原地清空：
# nginx 以追加方式继续写入，登录防护收到 USR1 后重开监听，不会漏检或重放旧记录。
trim_logs() {
    local log_file
    if [ -f "$ACCESS_LOG" ] && [ "$(wc -c < "$ACCESS_LOG")" -gt "$ACCESS_LOG_MAX" ]; then
        tail -n 1000 "$ACCESS_LOG" > "${ACCESS_LOG}.1.tmp" && mv -f "${ACCESS_LOG}.1.tmp" "${ACCESS_LOG}.1"
        : > "$ACCESS_LOG"
        notify_login_guard_usr1
    fi
    for log_file in "$NGINX_ERROR_LOG" "$LOGFILE"; do
        [ -f "$log_file" ] && [ "$(wc -c < "$log_file")" -gt 262144 ] || continue
        tail -n 300 "$log_file" > "${log_file}.tmp" && cat "${log_file}.tmp" > "$log_file"
        rm -f "${log_file}.tmp"
    done
    for log_file in "$ACME_LOG" "$UPDATE_LOG"; do
        [ -f "$log_file" ] && [ "$(wc -c < "$log_file")" -gt "$AUX_LOG_MAX" ] || continue
        tail -n 500 "$log_file" > "${log_file}.tmp" && cat "${log_file}.tmp" > "$log_file"
        rm -f "${log_file}.tmp"
    done
}

# === 诊断、预检、探测与预览命令 ===

# 检测系统上是否已有非 MiniGate 进程占用指定 TCP 监听端口
check_port_in_use() {
    local port="$1" self_pid="$2" line pid_list p ppid owner=""
    if command -v ss >/dev/null 2>&1; then
        line=$(ss -H -lntp "sport = :${port}" 2>/dev/null | head -1)
    elif command -v netstat >/dev/null 2>&1; then
        line=$(netstat -lntp 2>/dev/null | awk -v p=":${port}" '$4 ~ p"$" { print; exit }')
    else
        return 1
    fi
    [ -n "$line" ] || return 1

    # 若占用者属于本机 minigate nginx 进程树，则不算外部冲突
    if [ -n "$self_pid" ]; then
        pid_list=$(printf '%s\n' "$line" | grep -oE 'pid=[0-9]+|[0-9]+/nginx' | grep -oE '[0-9]+')
        local all_self=1
        for p in $pid_list; do
            if [ "$p" = "$self_pid" ]; then
                continue
            fi
            ppid=$(awk '/^PPid:/ { print $2 }' "/proc/${p}/status" 2>/dev/null)
            if [ "$ppid" != "$self_pid" ]; then
                all_self=0
                break
            fi
        done
        [ -n "$pid_list" ] && [ "$all_self" = "1" ] && return 1
    fi

    owner=$(printf '%s\n' "$line" | grep -oE '"[^"]+"|[0-9]+/[A-Za-z0-9_.-]+' | head -1 | tr -d '"')
    echo "${owner:-其他进程}"
    return 0
}

# 检测系统上是否已有非 MiniGate 进程占用指定 UDP 监听端口
check_udp_port_in_use() {
    local port="$1" self_pid="$2" line pid_list p ppid owner=""
    if command -v ss >/dev/null 2>&1; then
        line=$(ss -H -lnup "sport = :${port}" 2>/dev/null | head -1)
    elif command -v netstat >/dev/null 2>&1; then
        line=$(netstat -lnup 2>/dev/null | awk -v p=":${port}" '$4 ~ p"$" { print; exit }')
    else
        return 1
    fi
    [ -n "$line" ] || return 1

    if [ -n "$self_pid" ]; then
        pid_list=$(printf '%s\n' "$line" | grep -oE 'pid=[0-9]+|[0-9]+/nginx' | grep -oE '[0-9]+')
        local all_self=1
        for p in $pid_list; do
            if [ "$p" = "$self_pid" ]; then
                continue
            fi
            ppid=$(awk '/^PPid:/ { print $2 }' "/proc/${p}/status" 2>/dev/null)
            if [ "$ppid" != "$self_pid" ]; then
                all_self=0
                break
            fi
        done
        [ -n "$pid_list" ] && [ "$all_self" = "1" ] && return 1
    fi

    owner=$(printf '%s\n' "$line" | grep -oE '"[^"]+"|[0-9]+/[A-Za-z0-9_.-]+' | head -1 | tr -d '"')
    echo "${owner:-其他进程}"
    return 0
}

# 输出当前配置校验 JSON（不修改任何线上配置）
do_validate() {
    local vtmp global_redirect self_pid need_stream=0
    local total=0 enabled_cnt=0 err_cnt=0 warn_cnt=0
    vtmp=$(mktemp -d "${TMPDIR:-/tmp}/minigate-val.XXXXXX") || {
        printf '{"ok":false,"message":"无法创建临时目录","issues":[]}\n'
        return 1
    }
    local prev_gen="$GEN_TMP" prev_dump="$GEN_UCI_DUMP" prev_loc_loaded="$GEN_LOC_LOADED" prev_loc_secs="$GEN_LOC_SECS"
    GEN_TMP="$vtmp"
    : > "${vtmp}/issues.jsonl"
    : > "${vtmp}/ports_checked"
    : > "${vtmp}/udp_ports_checked"
    prepare_uci_dump
    load_global_cache
    load_listener_map

    global_redirect=$(get_http_redirect)
    self_pid=$(nginx_pid 2>/dev/null || true)

    add_issue() {
        local sev="$1" typ="$2" site="$3" dom="$4" port="$5" msg="$6"
        [ "$sev" = "error" ] && err_cnt=$((err_cnt + 1)) || warn_cnt=$((warn_cnt + 1))
        printf '{"severity":"%s","type":"%s","site":"%s","domain":"%s","port":%s,"message":"%s"}\n' \
            "$(json_escape "$sev")" "$(json_escape "$typ")" "$(json_escape "$site")" \
            "$(json_escape "$dom")" "${port:-0}" "$(json_escape "$msg")" >> "${vtmp}/issues.jsonl"
    }

    validate_one() {
        local sec="$1" domain="$2" lport="$3" ssl="$4" redir="$5" cmode="$6" cid="$7" hsts="$8" aliases="$9"
        shift 9
        local auth_en="${1:-0}"
        local mode="http" key dp_file pfile used mres cenv mtype al owner

        if ! is_valid_domain "$domain"; then
            add_issue error invalid_config "$sec" "$domain" "${lport:-0}" "域名格式无效：${domain}"
            return
        fi
        if ! is_valid_port "$lport"; then
            add_issue error invalid_config "$sec" "$domain" 0 "监听端口无效：${lport}"
            return
        fi

        if [ "$ssl" = "1" ]; then
            mode="https"
            if [ "$redir" = "1" ]; then
                mode="mux"
                need_stream=1
            fi
        fi

        # 重复 (domain, port)
        for al in "$domain" $aliases; do
            [ -n "$al" ] || continue
            key=$(printf '%s_%s' "$(lower_str "$al")" "$lport" | tr -c 'A-Za-z0-9._-' '_')
            dp_file="${vtmp}/dp_${key}"
            if [ -f "$dp_file" ]; then
                add_issue error duplicate_domain_port "$sec" "$al" "$lport" \
                    "域名 ${al}:${lport} 与规则 $(cat "$dp_file") 重复冲突"
            else
                printf '%s' "$sec" > "$dp_file"
            fi
        done

        # 同端口协议冲突
        pfile="${vtmp}/port_${lport}"
        if [ -f "$pfile" ]; then
            used=$(cat "$pfile")
            if [ "$used" != "$mode" ]; then
                add_issue error port_protocol_conflict "$sec" "$domain" "$lport" \
                    "端口 ${lport} 已用于$(port_mode_label "$used")，不能同时用于$(port_mode_label "$mode")"
            fi
        else
            echo "$mode" > "$pfile"
        fi

        # 外部端口占用警告（每个端口检查一次）
        if ! grep -qx "$lport" "${vtmp}/ports_checked" 2>/dev/null; then
            echo "$lport" >> "${vtmp}/ports_checked"
            if owner=$(check_port_in_use "$lport" "$self_pid"); then
                add_issue warning port_in_use "$sec" "$domain" "$lport" \
                    "端口 ${lport} 当前被本机进程（${owner}）占用"
            fi
        fi

        # SSL 证书检查
        if [ "$ssl" = "1" ]; then
            if mres=$(match_cert "$domain" "$cmode" "$cid"); then
                cenv=$(printf '%s' "$mres" | cut -f2)
                mtype=$(printf '%s' "$mres" | cut -f4)
                if [ "$mtype" = "manual_mismatch" ]; then
                    add_issue warning cert_mismatch "$sec" "$domain" "$lport" \
                        "手动指定的证书 ${cid} 未包含域名 ${domain}"
                fi
                if [ "$cenv" = "staging" ] && { [ "$hsts" = "1" ] || [ "$hsts" = "2" ]; }; then
                    add_issue warning staging_cert "$sec" "$domain" "$lport" \
                        "匹配到测试证书（Staging），HSTS 将被自动禁用"
                fi
            else
                add_issue error missing_cert "$sec" "$domain" "$lport" \
                    "${domain} 没有可用证书，请先签发或绑定证书"
            fi
        fi

        if [ "$auth_en" = "1" ] && is_safe_id "$sec" && [ ! -f "${AUTH_DIR}/${sec}.htpasswd" ]; then
            add_issue warning missing_auth_file "$sec" "$domain" "$lport" \
                "已启用基础认证但缺少密码文件 ${AUTH_DIR}/${sec}.htpasswd"
        fi
    }

    local vsec_file="${vtmp}/sec.tmp"

    # 检查入口端口 config listener
    local lsecs lsec
    lsecs=$(grep '=listener$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for lsec in $lsecs; do
        local l_en="" l_name="" l_port="" l_ssl="" l_redir="" l_http2="" l_ipv6="" l_mode
        local line rest key val pfx="minigate.${lsec}."
        extract_section_dump "$lsec" "$vsec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$val" in
                *"'\''"*)
                    val=$(uci -q get "minigate.${lsec}.${key}" 2>/dev/null || true)
                    ;;
                \'*\')
                    val="${val#\'}"
                    val="${val%\'}"
                    ;;
            esac
            case "$key" in
                enabled) l_en="$val" ;;
                name) l_name="$val" ;;
                port) l_port="$val" ;;
                ssl) l_ssl="$val" ;;
                http_redirect) l_redir="$val" ;;
                http2) l_http2="$val" ;;
                ipv6) l_ipv6="$val" ;;
            esac
        done < "$vsec_file"
        [ "${l_en:-1}" = "1" ] || continue
        if ! is_valid_port "$l_port"; then
            add_issue error invalid_config "$lsec" "$l_name" 0 "入口端口无效：${l_port}"
            continue
        fi
        l_ssl="${l_ssl:-1}"
        l_redir="${l_redir:-0}"
        case "$l_http2" in
            ''|0|1|inherit) ;;
            *) add_issue error invalid_config "$lsec" "$l_name" "$l_port" "入口端口 HTTP/2 设置无效：${l_http2}" ;;
        esac
        case "$l_ipv6" in
            ''|0|1|inherit) ;;
            *) add_issue error invalid_config "$lsec" "$l_name" "$l_port" "入口端口 IPv6 设置无效：${l_ipv6}" ;;
        esac
        if [ "$l_ssl" = "1" ]; then
            l_mode="https"
            if [ "$l_redir" = "1" ]; then l_mode="mux"; need_stream=1; fi
        else
            l_mode="http"
        fi
        if [ -f "${vtmp}/port_${l_port}" ]; then
            local l_used
            l_used=$(cat "${vtmp}/port_${l_port}")
            if [ "$l_used" != "$l_mode" ]; then
                add_issue error port_protocol_conflict "$lsec" "$l_name" "$l_port" \
                    "端口 ${l_port} 已用于$(port_mode_label "$l_used")，不能同时用于入口端口模式 $(port_mode_label "$l_mode")"
            fi
        else
            echo "$l_mode" > "${vtmp}/port_${l_port}"
        fi
        if ! grep -qx "$l_port" "${vtmp}/ports_checked" 2>/dev/null; then
            echo "$l_port" >> "${vtmp}/ports_checked"
            if owner=$(check_port_in_use "$l_port" "$self_pid"); then
                add_issue warning port_in_use "$lsec" "$l_name" "$l_port" \
                    "端口 ${l_port} 当前被本机进程（${owner}）占用"
            fi
        fi
    done

    # 兼容旧版 wildcard
    local wc_secs sec
    wc_secs=$(grep '=proxy_wildcard$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $wc_secs; do
        local en="" dom="" lport="" ssl="" base line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$vsec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$val" in \'*\') val="${val#\'}"; val="${val%\'}" ;; esac
            case "$key" in
                enabled) en="$val" ;;
                domain) dom="$val" ;;
                listen_port) lport="$val" ;;
                ssl) ssl="$val" ;;
            esac
        done < "$vsec_file"
        [ "$en" = "1" ] || continue
        [ -n "$dom" ] || continue
        lport="${lport:-443}"
        ssl="${ssl:-0}"
        base="${dom#\*.}"
        echo "${lport}|${ssl}" > "${vtmp}/wildcard_$(wildcard_key "$base")"
    done

    # 检查 config proxy
    local secs
    secs=$(grep '=proxy$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $secs; do
        total=$((total + 1))
        local en="" domain="" lport="" ssl="" raw_redir="" redir cmode="" cid="" hsts="" raw_aliases="" aliases="" auth_en=""
        local raw_listener="" redir_from_listener=0 lm="" l_en="" l_port="" l_ssl="" l_redir=""
        local line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$vsec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            if [ "$key" = "aliases" ]; then
                raw_aliases="$val"
                continue
            fi
            case "$val" in \'*\') val="${val#\'}"; val="${val%\'}" ;; esac
            case "$key" in
                enabled) en="$val" ;;
                domain) domain="$val" ;;
                listen_port) lport="$val" ;;
                ssl) ssl="$val" ;;
                http_redirect) raw_redir="$val" ;;
                cert_mode) cmode="$val" ;;
                cert_id) cid="$val" ;;
                hsts) hsts="$val" ;;
                auth_enabled) auth_en="$val" ;;
                listener) raw_listener="$val" ;;
            esac
        done < "$vsec_file"
        [ "$en" = "1" ] || continue
        enabled_cnt=$((enabled_cnt + 1))
        lport="${lport:-443}"
        ssl="${ssl:-1}"
        if [ -n "$raw_listener" ]; then
            if lm=$(get_listener_meta "$raw_listener"); then
                l_en=$(printf '%s' "$lm" | cut -d'|' -f1)
                l_port=$(printf '%s' "$lm" | cut -d'|' -f2)
                l_ssl=$(printf '%s' "$lm" | cut -d'|' -f3)
                l_redir=$(printf '%s' "$lm" | cut -d'|' -f4)
                if [ "$l_en" != "1" ]; then
                    add_issue warning listener_disabled "$sec" "$domain" "${l_port:-0}" "所属入口端口 ${l_port} 已停用，该站点不会生效"
                    continue
                fi
                lport="$l_port"
                ssl="$l_ssl"
                redir="$l_redir"
                redir_from_listener=1
            else
                add_issue error listener_missing "$sec" "$domain" 0 "所属入口端口 ${raw_listener} 不存在"
                continue
            fi
        fi
        if [ "$redir_from_listener" != "1" ]; then
            case "$raw_redir" in
                1) redir="1" ;;
                0) redir="0" ;;
                *) redir="$global_redirect" ;;
            esac
        fi
        cmode="${cmode:-auto}"
        hsts="${hsts:-0}"
        [ -n "$raw_aliases" ] && aliases=$(uci_tokens_from_raw "$raw_aliases")
        auth_en="${auth_en:-0}"
        validate_one "$sec" "$domain" "$lport" "$ssl" "$redir" "$cmode" "$cid" "$hsts" "$aliases" "$auth_en"
    done

    # 检查旧版 subproxy
    local subs
    subs=$(grep '=subproxy$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $subs; do
        total=$((total + 1))
        local en="" parent="" prefix="" dom pconf settings lport ssl
        local line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$vsec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$val" in \'*\') val="${val#\'}"; val="${val%\'}" ;; esac
            case "$key" in
                enabled) en="$val" ;;
                parent_domain) parent="$val" ;;
                prefix) prefix="$val" ;;
            esac
        done < "$vsec_file"
        [ "${en:-1}" = "1" ] || continue
        enabled_cnt=$((enabled_cnt + 1))
        [ -n "$parent" ] && [ -n "$prefix" ] || continue
        dom="${prefix}.${parent}"
        pconf="${vtmp}/wildcard_$(wildcard_key "$parent")"
        if [ ! -f "$pconf" ]; then
            add_issue warning invalid_config "$sec" "$dom" 0 "通配符主域名 *.${parent} 未启用或不存在"
            continue
        fi
        settings=$(cat "$pconf")
        lport="${settings%%|*}"
        ssl="${settings#*|}"
        validate_one "$sec" "$dom" "$lport" "$ssl" "$global_redirect" "auto" "" "0" "" "0"
    done

    # 检查端口转发 config port_forward
    local pf_secs pf_nft_ok=0 pf_global_v6
    get_nft_bin >/dev/null 2>&1 && pf_nft_ok=1
    pf_global_v6=$(get_ipv6_listen)
    pf_secs=$(grep '=port_forward$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $pf_secs; do
        total=$((total + 1))
        local en="" name="" proto="" lport="" taddr="" tport="" amode="" raw_allow=""
        local fmode="" pproto="" raw_v6=""
        local line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$vsec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            if [ "$key" = "allow_ip" ]; then
                raw_allow="${raw_allow:+${raw_allow} }${val}"
                continue
            fi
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
                enabled) en="$val" ;;
                name) name="$val" ;;
                protocol) proto="$val" ;;
                listen_port) lport="$val" ;;
                target_addr) taddr="$val" ;;
                target_port) tport="$val" ;;
                access_mode) amode="$val" ;;
                forward_mode) fmode="$val" ;;
                proxy_protocol) pproto="$val" ;;
                ipv6_listen) raw_v6="$val" ;;
            esac
        done < "$vsec_file"
        [ "$en" = "1" ] || continue
        enabled_cnt=$((enabled_cnt + 1))
        local label="${name:-$sec}" used owner
        proto="${proto:-tcp}"
        case "$proto" in
            tcp|udp|tcp_udp) ;;
            *)
                add_issue error invalid_config "$sec" "$label" "${lport:-0}" "端口转发协议无效：${proto}"
                continue
                ;;
        esac
        if ! is_valid_port "$lport"; then
            add_issue error invalid_config "$sec" "$label" 0 "端口转发监听端口无效：${lport}"
            continue
        fi
        if ! is_valid_target_addr "$taddr"; then
            add_issue error invalid_config "$sec" "$label" "$lport" "端口转发目标地址无效：${taddr}"
            continue
        fi
        if ! is_valid_port "$tport"; then
            add_issue error invalid_config "$sec" "$label" "$lport" "端口转发目标端口无效：${tport}"
            continue
        fi

        local v_clean_taddr="$taddr" v_fam="host" v_v6="$pf_global_v6"
        case "$v_clean_taddr" in
            \[*\]) v_clean_taddr="${v_clean_taddr#\[}"; v_clean_taddr="${v_clean_taddr%\]}" ;;
        esac
        if is_ipv4 "$v_clean_taddr"; then
            v_fam="ipv4"
        elif is_ipv6 "$v_clean_taddr"; then
            v_fam="ipv6"
        fi
        case "$raw_v6" in 1) v_v6="1" ;; 0) v_v6="0" ;; esac
        case "$fmode" in auto|kernel|stream) ;; *) fmode="auto" ;; esac
        if [ "$fmode" = "stream" ] || [ "${pproto:-0}" = "1" ] || [ "$v_fam" = "host" ] || [ "$pf_nft_ok" != "1" ]; then
            need_stream=1
        elif [ "$fmode" = "auto" ]; then
            if [ "$v_fam" = "ipv6" ] || [ "$v_v6" = "1" ]; then
                need_stream=1
            fi
        fi

        if [ "$proto" = "tcp" ] || [ "$proto" = "tcp_udp" ]; then
            if [ -f "${vtmp}/port_${lport}" ]; then
                used=$(cat "${vtmp}/port_${lport}")
                add_issue error port_conflict "$sec" "$label" "$lport" \
                    "TCP 端口 ${lport} 已被 HTTP/HTTPS 反向代理（$(port_mode_label "$used")）占用"
            elif [ -f "${vtmp}/pf_tcp_${lport}" ]; then
                add_issue error port_conflict "$sec" "$label" "$lport" \
                    "TCP 端口 ${lport} 与端口转发规则 $(cat "${vtmp}/pf_tcp_${lport}") 冲突"
            else
                printf '%s' "$sec" > "${vtmp}/pf_tcp_${lport}"
            fi
            if ! grep -qx "$lport" "${vtmp}/ports_checked" 2>/dev/null; then
                echo "$lport" >> "${vtmp}/ports_checked"
                if owner=$(check_port_in_use "$lport" "$self_pid"); then
                    add_issue warning port_in_use "$sec" "$label" "$lport" \
                        "TCP 端口 ${lport} 当前被本机进程（${owner}）占用"
                fi
            fi
        fi

        if [ "$proto" = "udp" ] || [ "$proto" = "tcp_udp" ]; then
            if [ -f "${vtmp}/pf_udp_${lport}" ]; then
                add_issue error port_conflict "$sec" "$label" "$lport" \
                    "UDP 端口 ${lport} 与端口转发规则 $(cat "${vtmp}/pf_udp_${lport}") 冲突"
            else
                printf '%s' "$sec" > "${vtmp}/pf_udp_${lport}"
            fi
            if ! grep -qx "$lport" "${vtmp}/udp_ports_checked" 2>/dev/null; then
                echo "$lport" >> "${vtmp}/udp_ports_checked"
                if owner=$(check_udp_port_in_use "$lport" "$self_pid"); then
                    add_issue warning port_in_use "$sec" "$label" "$lport" \
                        "UDP 端口 ${lport} 当前被本机进程（${owner}）占用"
                fi
            fi
        fi

        if [ "$amode" = "allow_list" ]; then
            local aips aip valid_acnt=0
            aips=$(uci_tokens_from_raw "$raw_allow")
            for aip in $(printf '%s' "$aips" | tr ',\n' '  '); do
                [ -n "$aip" ] || continue
                is_valid_cidr_or_ip "$aip" && valid_acnt=$((valid_acnt + 1))
            done
            if [ "$valid_acnt" -eq 0 ]; then
                add_issue warning empty_allow_list "$sec" "$label" "$lport" \
                    "白名单模式未配置有效允许 IP，将默认拒绝所有访问"
            fi
        fi
    done

    if [ "$need_stream" = "1" ] && [ ! -f "$STREAM_MODULE" ]; then
        add_issue error missing_stream_module "" "" 0 "同端口 HTTP 跳转或端口转发需要 nginx-mod-stream，请先安装"
    fi

    local ok_bool="true" issues_json
    [ "$err_cnt" -gt 0 ] && ok_bool="false"
    issues_json=$(paste -sd, "${vtmp}/issues.jsonl" 2>/dev/null)

    printf '{"ok":%s,"summary":{"total":%d,"enabled":%d,"errors":%d,"warnings":%d},"issues":[%s]}\n' \
        "$ok_bool" "$total" "$enabled_cnt" "$err_cnt" "$warn_cnt" "$issues_json"

    reset_global_cache
    GEN_TMP="$prev_gen"
    GEN_UCI_DUMP="$prev_dump"
    GEN_LOC_LOADED="$prev_loc_loaded"
    GEN_LOC_SECS="$prev_loc_secs"
    rm -rf "$vtmp"
    return 0
}

now_ms() {
    local t
    t=$(date +%s%3N 2>/dev/null)
    case "$t" in
        ''|*[!0-9]*) echo "$(($(date +%s) * 1000))" ;;
        *) echo "$t" ;;
    esac
}

# 按需探测上游连通性与耗时：proxy.sh probe <scheme> <addr> <port> [ssl_verify]
do_probe() {
    local scheme="${1:-http}" addr="$2" port="$3" ssl_verify="${4:-0}"
    if [ -z "$addr" ] || ! is_valid_port "$port"; then
        printf '{"ok":false,"code":0,"latency_ms":0,"message":"参数无效：请提供有效的上游地址和端口"}\n'
        return 1
    fi
    if printf '%s' "$addr" | grep -Eq '[[:space:];\{\}"'"'"'`$\\]'; then
        printf '{"ok":false,"code":0,"latency_ms":0,"message":"上游地址包含非法字符"}\n'
        return 1
    fi
    local host
    host=$(format_target_host "$addr")

    case "$scheme" in
        http|https)
            if command -v curl >/dev/null 2>&1; then
                local kflag="" out errfile code secs ms errmsg
                [ "$scheme" = "https" ] && [ "$ssl_verify" != "1" ] && kflag="-k"
                errfile=$(mktemp "${TMPDIR:-/tmp}/minigate-probe.XXXXXX") || errfile="/dev/null"
                out=$(curl -sS -I --noproxy '*' $kflag --connect-timeout 2 --max-time 3 -o /dev/null \
                    -w '%{http_code} %{time_total}' "${scheme}://${host}:${port}/" 2>"$errfile")
                code="${out%% *}"
                secs="${out#* }"
                [ "$secs" = "$out" ] && secs="0"
                ms=$(awk -v s="$secs" 'BEGIN { printf "%d", (s + 0) * 1000 }')
                case "$code" in ''|*[!0-9]*) code=0 ;; esac
                if [ "$code" -gt 0 ]; then
                    [ "$errfile" != "/dev/null" ] && rm -f "$errfile"
                    printf '{"ok":true,"code":%d,"latency_ms":%d,"message":"上游响应 HTTP %d"}\n' \
                        "$code" "$ms" "$code"
                    return 0
                fi
                errmsg=$(head -n 1 "$errfile" 2>/dev/null)
                [ "$errfile" != "/dev/null" ] && rm -f "$errfile"
                [ -n "$errmsg" ] || errmsg="连接超时或被拒绝"
                printf '{"ok":false,"code":0,"latency_ms":%d,"message":"%s"}\n' \
                    "$ms" "$(json_escape "$errmsg")"
                return 1
            fi
            ;;
    esac

    # grpc / grpcs / tcp 或无 curl 时使用 TCP 探测
    local raw_addr="$addr" t0 t1 ms
    case "$raw_addr" in
        \[*\]) raw_addr="${raw_addr#\[}"; raw_addr="${raw_addr%\]}" ;;
    esac
    t0=$(now_ms)
    if command -v nc >/dev/null 2>&1; then
        if nc -z -w 2 "$raw_addr" "$port" >/dev/null 2>&1; then
            t1=$(now_ms)
            ms=$((t1 - t0))
            [ "$ms" -lt 0 ] && ms=0
            printf '{"ok":true,"code":0,"latency_ms":%d,"message":"TCP 端口连通（%s）"}\n' \
                "$ms" "$(json_escape "$scheme")"
            return 0
        fi
        t1=$(now_ms)
        ms=$((t1 - t0))
        [ "$ms" -lt 0 ] && ms=0
        printf '{"ok":false,"code":0,"latency_ms":%d,"message":"无法连接 TCP %s:%s"}\n' \
            "$ms" "$(json_escape "$addr")" "$port"
        return 1
    fi
    if command -v bash >/dev/null 2>&1; then
        local bash_rc=1
        if command -v timeout >/dev/null 2>&1; then
            timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3>&-' _ "$raw_addr" "$port" >/dev/null 2>&1
            bash_rc=$?
        else
            bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3>&-' _ "$raw_addr" "$port" >/dev/null 2>&1
            bash_rc=$?
        fi
        t1=$(now_ms)
        ms=$((t1 - t0))
        [ "$ms" -lt 0 ] && ms=0
        if [ "$bash_rc" = "0" ]; then
            printf '{"ok":true,"code":0,"latency_ms":%d,"message":"TCP 端口连通（%s）"}\n' \
                "$ms" "$(json_escape "$scheme")"
            return 0
        fi
        printf '{"ok":false,"code":0,"latency_ms":%d,"message":"无法连接 TCP %s:%s"}\n' \
            "$ms" "$(json_escape "$addr")" "$port"
        return 1
    fi
    printf '{"ok":false,"code":0,"latency_ms":0,"message":"系统缺少 curl/nc/bash 探测工具"}\n'
    return 1
}

# 在独立沙箱目录渲染配置（不修改线上文件），供 preview 与 test 复用
render_in_sandbox() {
    local tdir="$1"
    mkdir -p "$tdir/sites" "$tdir/streams" "$tdir/sock" || return 1
    NGINX_CONF="${tdir}/minigate.conf"
    SITES_DIR="${tdir}/sites"
    STREAMS_DIR="${tdir}/streams"
    SOCKET_DIR="${tdir}/sock"
    LAN_DOMAINS_FILE="${tdir}/lan_domains.list"
    PF_NFT_FILE="${tdir}/pf.nft"
    PF_STATE_FILE="${tdir}/pf.state"
    GEN_TMP="$tdir/gen"
    mkdir -p "$GEN_TMP"
    prepare_uci_dump
    load_global_cache
    load_listener_map
    generate_sites && generate_main_conf || return 1
    MINIGATE_SKIP_NFT=1 apply_nft_port_forwards
}

# 渲染当前或指定站点的 Nginx 配置文本：proxy.sh preview [proxy_id]
do_preview() {
    local target_id="${1:-}" tdir rc=0
    tdir=$(mktemp -d "${TMPDIR:-/tmp}/minigate-preview.XXXXXX") || return 1
    (
        render_in_sandbox "$tdir" || exit 1
        if [ -n "$target_id" ]; then
            local row sfile sport safe_id pf_file pf_printed=0
            row=$(awk -F'\t' -v id="$target_id" '$1 == id { print; exit }' "${tdir}/gen/site_map" 2>/dev/null)
            if [ -z "$row" ]; then
                safe_id=$(printf '%s' "$target_id" | tr -c 'A-Za-z0-9_-' '_')
                pf_file="${tdir}/streams/pf_${safe_id}.conf"
                if [ -f "$pf_file" ]; then
                    echo "# === port_forward (${target_id}) ==="
                    cat "$pf_file"
                    pf_printed=1
                fi
                if [ -f "${tdir}/pf.nft" ] && grep -q "\"pf:${safe_id}\"" "${tdir}/pf.nft" 2>/dev/null; then
                    [ "$pf_printed" = "1" ] && echo ""
                    echo "# === port_forward nftables (${target_id}) ==="
                    grep -E "table inet minigate_pf|flowtable|hook |devices =|flags offload|chain |\"pf:${safe_id}\"|^\}" "${tdir}/pf.nft"
                    pf_printed=1
                fi
                if [ "$pf_printed" = "1" ]; then
                    exit 0
                fi
                echo "# 未找到已启用的站点规则：${target_id}（可能已禁用、无证书或存在冲突被跳过）"
                if [ -f "${tdir}/gen/warnings" ]; then
                    sed 's/^# WARN: /# 告警: /; s/^/# 告警: /' "${tdir}/gen/warnings"
                fi
                exit 0
            fi
            sfile=$(printf '%s' "$row" | cut -f2)
            sport=$(printf '%s' "$row" | cut -f3)
            echo "# === site (${target_id}) ==="
            cat "$sfile"
            if [ -f "${tdir}/streams/stream_${sport}.conf" ]; then
                echo ""
                echo "# === stream_${sport}.conf ==="
                cat "${tdir}/streams/stream_${sport}.conf"
            fi
        else
            echo "# === minigate.conf ==="
            cat "${tdir}/minigate.conf"
            local f
            for f in "${tdir}/streams"/*.conf; do
                [ -f "$f" ] || continue
                echo ""
                echo "# === streams/$(basename "$f") ==="
                cat "$f"
            done
            for f in "${tdir}/sites"/*.conf; do
                [ -f "$f" ] || continue
                echo ""
                echo "# === sites/$(basename "$f") ==="
                cat "$f"
            done
            if [ -f "${tdir}/pf.nft" ] && grep -q 'table inet minigate_pf' "${tdir}/pf.nft" 2>/dev/null; then
                echo ""
                echo "# === pf.nft (table inet minigate_pf) ==="
                cat "${tdir}/pf.nft"
            fi
        fi
    )
    rc=$?
    rm -rf "$tdir"
    return "$rc"
}

# 在临时目录渲染并运行 nginx -t，返回 JSON，不触碰线上文件或运行中进程
do_test() {
    local tdir rc=0 out_file warn_json="" msg="" out_text=""
    tdir=$(mktemp -d "${TMPDIR:-/tmp}/minigate-test.XXXXXX") || {
        printf '{"ok":false,"message":"无法创建临时目录","output":"","warnings":[]}\n'
        return 1
    }
    out_file="${tdir}/nginx-test.log"
    (
        if ! render_in_sandbox "$tdir"; then
            echo "生成配置失败" > "$out_file"
            exit 1
        fi
        nginx -t -c "${tdir}/minigate.conf" > "$out_file" 2>&1
    )
    rc=$?
    out_text=$(cat "$out_file" 2>/dev/null)
    if [ -f "${tdir}/gen/warnings" ]; then
        warn_json=$(while IFS= read -r w; do
            [ -n "$w" ] || continue
            printf '"%s"\n' "$(json_escape "$w")"
        done < "${tdir}/gen/warnings" | paste -sd, -)
    fi
    if [ "$rc" = "0" ]; then
        msg="配置检查通过"
        printf '{"ok":true,"message":"%s","output":"%s","warnings":[%s]}\n' \
            "$(json_escape "$msg")" "$(json_escape "$out_text")" "$warn_json"
    else
        msg=$(grep -m1 -E 'emerg|error' "$out_file" 2>/dev/null | sed 's/^nginx: //')
        [ -n "$msg" ] || msg="nginx 配置检查失败"
        printf '{"ok":false,"message":"%s","output":"%s","warnings":[%s]}\n' \
            "$(json_escape "$msg")" "$(json_escape "$out_text")" "$warn_json"
    fi
    rm -rf "$tdir"
    return "$rc"
}

# 查询单域名证书匹配结果（供 Controller/前端实时展示）
do_cert_match() {
    local domain="$1" mode="${2:-auto}" cid="${3:-}" res
    if [ -z "$domain" ]; then
        printf '{"matched":false,"message":"未提供域名"}\n'
        return 1
    fi
    if res=$(match_cert "$domain" "$mode" "$cid"); then
        local cdir cenv rcid mtype exp
        cdir=$(printf '%s' "$res" | cut -f1)
        cenv=$(printf '%s' "$res" | cut -f2)
        rcid=$(printf '%s' "$res" | cut -f3)
        mtype=$(printf '%s' "$res" | cut -f4)
        exp=$(printf '%s' "$res" | cut -f5)
        printf '{"matched":true,"cert_id":"%s","env":"%s","match_type":"%s","expires_epoch":%s,"cert_dir":"%s"}\n' \
            "$(json_escape "$rcid")" "$(json_escape "$cenv")" "$(json_escape "$mtype")" "${exp:-0}" "$(json_escape "$cdir")"
        return 0
    fi
    printf '{"matched":false,"message":"未找到匹配证书"}\n'
    return 0
}

do_port_occupant() {
    local port="$1" owner self_pid
    if ! is_valid_port "$port"; then
        printf '{"occupied":false,"owner":"","message":"invalid port"}\n'
        return 1
    fi
    self_pid=$(nginx_pid 2>/dev/null || true)
    if owner=$(check_port_in_use "$port" "$self_pid"); then
        printf '{"occupied":true,"owner":"%s"}\n' "$(json_escape "$owner")"
        return 0
    fi
    printf '{"occupied":false,"owner":""}\n'
    return 0
}

