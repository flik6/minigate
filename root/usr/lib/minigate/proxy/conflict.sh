#!/bin/sh
# MiniGate Proxy Engine Module: conflict.sh

# === 端口协议冲突与重复 (domain, port) 冲突检测 ===

port_mode_label() {
    case "$1" in
        http) echo "HTTP" ;;
        https) echo "HTTPS" ;;
        *) echo "HTTPS（含 HTTP 跳转）" ;;
    esac
}

# 同一端口只能用于一种协议：明文 HTTP、HTTPS，或 HTTPS + HTTP 跳转（stream 分流）。
# 先占用的规则生效，冲突的规则跳过并提示，避免生成 nginx 无法加载的配置。
claim_port() {
    local lport="$1" mode="$2" domain="$3" file used
    file="${GEN_TMP}/port_${lport}"
    if [ -f "$file" ]; then
        used=$(cat "$file")
        [ "$used" = "$mode" ] && return 0
        warn "跳过 ${domain}：端口 ${lport} 已用于$(port_mode_label "$used")，不能同时用于$(port_mode_label "$mode")"
        return 1
    fi
    echo "$mode" > "$file"
}

claim_domain_port() {
    local domain="$1" lport="$2" label="${3:-$domain}" key file existing
    key=$(printf '%s_%s' "$(lower_str "$domain")" "$lport" | tr -c 'A-Za-z0-9._-' '_')
    file="${GEN_TMP}/dp_${key}"
    if [ -f "$file" ]; then
        existing=$(cat "$file")
        warn "跳过 ${domain}:${lport}：与已生效规则（${existing}）存在重复域名与端口冲突"
        return 1
    fi
    printf '%s\n' "$label" > "$file"
    return 0
}

record_lan_domain() {
    local d="$1"
    [ -n "$GEN_TMP" ] || return 0
    is_concrete_domain "$d" && printf '%s\n' "$(lower_str "$d")" >> "${GEN_TMP}/lan_domains"
}

# 生成一条站点规则；返回非 0 表示因无证书、重复冲突或端口协议冲突被跳过
add_site() {
    local domain="$1" lport="$2" taddr="$3" tport="$4" ssl="$5" h2s="$6" ipv6_listen="$7" http_redirect="$8"
    local h2="${9:-1}" ws="${10:-1}"
    local mux=0 mode=http conf mres cdir cenv cid mtype

    if ! is_valid_domain "$domain"; then
        warn "跳过非法域名：${domain}"
        return 1
    fi
    if ! is_valid_port "$lport"; then
        warn "跳过 ${domain}：监听端口无效"
        return 1
    fi
    if [ "${SITE_SERVICE_TYPE:-proxy}" = "proxy" ] && ! is_valid_port "$tport"; then
        warn "跳过 ${domain}：上游端口无效"
        return 1
    fi

    if [ "$ssl" = "1" ]; then
        mode=https
        if [ "$http_redirect" = "1" ]; then
            mux=1
            mode=mux
        fi
    fi

    # 重复 (domain, listen_port) 检测
    claim_domain_port "$domain" "$lport" "${SITE_SEC:-$domain}" || return 1

    # 过滤有效且不冲突的别名
    local filtered_aliases="" al
    for al in $SITE_ALIASES; do
        [ -n "$al" ] || continue
        [ "$(lower_str "$al")" = "$(lower_str "$domain")" ] && continue
        if ! is_valid_domain "$al"; then
            warn "${domain} 忽略非法别名：${al}"
            continue
        fi
        if claim_domain_port "$al" "$lport" "${SITE_SEC:-$domain}"; then
            filtered_aliases="${filtered_aliases:+${filtered_aliases} }${al}"
        fi
    done
    SITE_ALIASES="$filtered_aliases"

    # 证书匹配与无证书防护：
    # v2 config proxy 规则在 ssl=1 且无证书时严格跳过（不占端口、不生成残缺 SSL 块）；
    # 旧版未迁移 subproxy 兼容路径先检查端口冲突，缺证书时告警并以占位证书兜底避免残缺 SSL 块。
    if [ "$ssl" = "1" ] && [ "$SITE_LEGACY_SUB" != "1" ]; then
        if mres=$(match_cert "$domain" "$SITE_CERT_MODE" "$SITE_CERT_ID"); then
            cdir=$(printf '%s' "$mres" | cut -f1)
            cenv=$(printf '%s' "$mres" | cut -f2)
            cid=$(printf '%s' "$mres" | cut -f3)
            mtype=$(printf '%s' "$mres" | cut -f4)
            SITE_CERT_DIR="$cdir"
            SITE_CERT_ENV="$cenv"
            if [ "$mtype" = "manual_mismatch" ]; then
                warn "${domain} 手动绑定的证书（${cid}）SAN 未覆盖该域名，浏览器可能提示证书不匹配"
            fi
        else
            if [ "$SITE_CERT_MODE" = "manual" ] && [ -n "$SITE_CERT_ID" ]; then
                warn "${domain} 没有可用证书（手动指定的证书 ${SITE_CERT_ID} 不存在），已跳过该 HTTPS 站点"
            else
                warn "${domain} 没有可用证书，已跳过该 HTTPS 站点；请先在「SSL 证书」页签发"
            fi
            return 1
        fi
    fi

    claim_port "$lport" "$mode" "$domain" || return 1

    if [ "$ssl" = "1" ] && [ "$SITE_LEGACY_SUB" = "1" ]; then
        if mres=$(match_cert "$domain" "auto" ""); then
            SITE_CERT_DIR=$(printf '%s' "$mres" | cut -f1)
            SITE_CERT_ENV=$(printf '%s' "$mres" | cut -f2)
        else
            warn "${domain} 没有可用证书，HTTPS 访问会失败；请先在「SSL 证书」页签发"
            ensure_default_cert
            SITE_CERT_DIR="$DEFAULT_CERT_DIR"
            SITE_CERT_ENV="staging"
        fi
    fi

    if [ "$mux" = "1" ]; then
        ensure_stream_server "$lport" "$ipv6_listen"
        ensure_default_server "$lport" "0" "$h2s" "$ipv6_listen" "1"
    fi
    ensure_default_server "$lport" "$ssl" "$h2s" "$ipv6_listen" "$mux"

    SITE_INDEX=$((SITE_INDEX + 1))
    conf="${SITES_DIR}/site_${SITE_INDEX}.conf"
    : > "$conf"
    write_server "$conf" "$domain" "$lport" "$taddr" "$tport" "$ssl" "$h2" "$ws" "$h2s" "$ipv6_listen" "$mux"
    [ "$mux" = "1" ] && write_redirect_server "$conf" "$domain" "$lport" "$SITE_ALIASES"

    if [ -n "$GEN_TMP" ] && [ -n "$SITE_SEC" ]; then
        printf '%s\t%s\t%s\n' "$SITE_SEC" "$conf" "$lport" >> "${GEN_TMP}/site_map"
    fi

    # 记录允许局域网直连的域名（排除通配符与站点 lan_dns='0'）
    if [ "${SITE_LAN_DNS:-inherit}" != "0" ]; then
        record_lan_domain "$domain"
        for al in $SITE_ALIASES; do
            record_lan_domain "$al"
        done
    fi
    return 0
}

wildcard_key() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9.-' '_'
}

# 读取一条 v2 config proxy 的全部字段到 SITE_* 上下文
load_proxy_site_ctx() {
    local sec="$1" global_redirect="$2" global_rto="$3" preloaded_file="${4:-}"
    local val norm
    local raw_aliases="" raw_scheme="" raw_ssl_verify="" raw_sni="" raw_cert_mode="" raw_cert_id=""
    local raw_hsts="" raw_access_mode="" raw_access_regions="" raw_allow_ip="" raw_deny_ip=""
    local raw_max_body="" raw_cto="" raw_rto="" raw_sto="" raw_buf="" raw_rbuf=""
    local raw_auth_en="" raw_auth_realm="" raw_noindex="" raw_extra_conf="" raw_lan_dns=""
    local raw_req_hdrs="" raw_resp_hdrs=""
    local raw_stype="" raw_rurl="" raw_rcode="" raw_rkeep=""
    local raw_sroot="" raw_sidx="" raw_sauto="" raw_ccode="" raw_cbody=""

    reset_site_ctx
    SITE_SEC="$sec"

    local sec_file=""
    if [ -n "$preloaded_file" ] && [ -f "$preloaded_file" ]; then
        sec_file="$preloaded_file"
    elif [ -n "${GEN_TMP:-}" ] && [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ]; then
        sec_file="${GEN_TMP}/sec_ctx.tmp"
        extract_section_dump "$sec" "$sec_file"
    fi

    if [ -n "$sec_file" ]; then
        local line rest key pfx="minigate.${sec}."
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$key" in
                aliases) raw_aliases="$val"; continue ;;
                access_regions) raw_access_regions="$val"; continue ;;
                allow_ip) raw_allow_ip="$val"; continue ;;
                deny_ip) raw_deny_ip="$val"; continue ;;
                custom_req_header) raw_req_hdrs="$val"; continue ;;
                custom_resp_header) raw_resp_hdrs="$val"; continue ;;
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
                target_scheme) raw_scheme="$val" ;;
                target_ssl_verify) raw_ssl_verify="$val" ;;
                target_sni) raw_sni="$val" ;;
                service_type) raw_stype="$val" ;;
                redirect_url) raw_rurl="$val" ;;
                redirect_code) raw_rcode="$val" ;;
                redirect_keep_uri) raw_rkeep="$val" ;;
                static_root) raw_sroot="$val" ;;
                static_index) raw_sidx="$val" ;;
                static_autoindex) raw_sauto="$val" ;;
                close_code) raw_ccode="$val" ;;
                close_body) raw_cbody="$val" ;;
                cert_mode) raw_cert_mode="$val" ;;
                cert_id) raw_cert_id="$val" ;;
                hsts) raw_hsts="$val" ;;
                access_mode) raw_access_mode="$val" ;;
                max_body_size) raw_max_body="$val" ;;
                connect_timeout) raw_cto="$val" ;;
                read_timeout) raw_rto="$val" ;;
                send_timeout) raw_sto="$val" ;;
                buffering) raw_buf="$val" ;;
                request_buffering) raw_rbuf="$val" ;;
                auth_enabled) raw_auth_en="$val" ;;
                auth_realm) raw_auth_realm="$val" ;;
                noindex) raw_noindex="$val" ;;
                extra_conf_enabled) raw_extra_conf="$val" ;;
                lan_dns) raw_lan_dns="$val" ;;
            esac
        done < "$sec_file"

        [ -n "$raw_aliases" ] && SITE_ALIASES=$(uci_tokens_from_raw "$raw_aliases")
        [ -n "$raw_req_hdrs" ] && SITE_REQ_HEADERS=$(parse_uci_list "$raw_req_hdrs")
        [ -n "$raw_resp_hdrs" ] && SITE_RESP_HEADERS=$(parse_uci_list "$raw_resp_hdrs")
    else
        SITE_ALIASES=$(uci_get_tokens "minigate.${sec}.aliases")
        raw_scheme=$(uci -q get "minigate.${sec}.target_scheme" 2>/dev/null)
        raw_ssl_verify=$(uci -q get "minigate.${sec}.target_ssl_verify" 2>/dev/null)
        raw_sni=$(uci -q get "minigate.${sec}.target_sni" 2>/dev/null)
        raw_stype=$(uci -q get "minigate.${sec}.service_type" 2>/dev/null)
        raw_rurl=$(uci -q get "minigate.${sec}.redirect_url" 2>/dev/null)
        raw_rcode=$(uci -q get "minigate.${sec}.redirect_code" 2>/dev/null)
        raw_rkeep=$(uci -q get "minigate.${sec}.redirect_keep_uri" 2>/dev/null)
        raw_sroot=$(uci -q get "minigate.${sec}.static_root" 2>/dev/null)
        raw_sidx=$(uci -q get "minigate.${sec}.static_index" 2>/dev/null)
        raw_sauto=$(uci -q get "minigate.${sec}.static_autoindex" 2>/dev/null)
        raw_ccode=$(uci -q get "minigate.${sec}.close_code" 2>/dev/null)
        raw_cbody=$(uci -q get "minigate.${sec}.close_body" 2>/dev/null)
        raw_cert_mode=$(uci -q get "minigate.${sec}.cert_mode" 2>/dev/null)
        raw_cert_id=$(uci -q get "minigate.${sec}.cert_id" 2>/dev/null)
        raw_hsts=$(uci -q get "minigate.${sec}.hsts" 2>/dev/null)
        raw_access_mode=$(uci -q get "minigate.${sec}.access_mode" 2>/dev/null)
        raw_allow_ip=$(uci -q get "minigate.${sec}.allow_ip" 2>/dev/null)
        raw_deny_ip=$(uci -q get "minigate.${sec}.deny_ip" 2>/dev/null)
        raw_max_body=$(uci -q get "minigate.${sec}.max_body_size" 2>/dev/null)
        raw_cto=$(uci -q get "minigate.${sec}.connect_timeout" 2>/dev/null)
        raw_rto=$(uci -q get "minigate.${sec}.read_timeout" 2>/dev/null)
        raw_sto=$(uci -q get "minigate.${sec}.send_timeout" 2>/dev/null)
        raw_buf=$(uci -q get "minigate.${sec}.buffering" 2>/dev/null)
        raw_rbuf=$(uci -q get "minigate.${sec}.request_buffering" 2>/dev/null)
        raw_auth_en=$(uci -q get "minigate.${sec}.auth_enabled" 2>/dev/null)
        raw_auth_realm=$(uci -q get "minigate.${sec}.auth_realm" 2>/dev/null)
        raw_noindex=$(uci -q get "minigate.${sec}.noindex" 2>/dev/null)
        raw_extra_conf=$(uci -q get "minigate.${sec}.extra_conf_enabled" 2>/dev/null)
        raw_lan_dns=$(uci -q get "minigate.${sec}.lan_dns" 2>/dev/null)
        SITE_REQ_HEADERS=$(uci_get_list "minigate.${sec}.custom_req_header")
        SITE_RESP_HEADERS=$(uci_get_list "minigate.${sec}.custom_resp_header")
    fi

    case "$raw_scheme" in http|https|grpc|grpcs) SITE_SCHEME="$raw_scheme" ;; *) SITE_SCHEME="http" ;; esac
    SITE_SSL_VERIFY="${raw_ssl_verify:-0}"
    SITE_SNI="$raw_sni"
    case "$raw_stype" in proxy|redirect|static|close) SITE_SERVICE_TYPE="$raw_stype" ;; *) SITE_SERVICE_TYPE="proxy" ;; esac
    SITE_REDIRECT_URL="$raw_rurl"
    case "$raw_rcode" in 301|302|307|308) SITE_REDIRECT_CODE="$raw_rcode" ;; *) SITE_REDIRECT_CODE="301" ;; esac
    case "$raw_rkeep" in 0) SITE_REDIRECT_KEEP_URI="0" ;; *) SITE_REDIRECT_KEEP_URI="1" ;; esac
    SITE_STATIC_ROOT="$raw_sroot"
    SITE_STATIC_INDEX="${raw_sidx:-index.html index.htm}"
    case "$raw_sauto" in 1) SITE_STATIC_AUTOINDEX="1" ;; *) SITE_STATIC_AUTOINDEX="0" ;; esac
    case "$raw_ccode" in 444|403|404|503|200) SITE_CLOSE_CODE="$raw_ccode" ;; *) SITE_CLOSE_CODE="444" ;; esac
    SITE_CLOSE_BODY="$raw_cbody"

    case "$raw_cert_mode" in manual) SITE_CERT_MODE="manual" ;; *) SITE_CERT_MODE="auto" ;; esac
    SITE_CERT_ID="$raw_cert_id"

    case "$raw_hsts" in 1|2) SITE_HSTS="$raw_hsts" ;; *) SITE_HSTS="0" ;; esac

    case "$raw_access_mode" in
        public|lan_only|geo|inherit) SITE_ACCESS_MODE="$raw_access_mode" ;;
        *) SITE_ACCESS_MODE="inherit" ;;
    esac

    case "$SITE_ACCESS_MODE" in
        public)
            SITE_GEO_VAR=""
            ;;
        lan_only)
            SITE_GEO_VAR=$(register_lan_geo)
            ;;
        geo)
            if [ -n "$sec_file" ]; then
                SITE_GEO_VAR=$(register_geo_set "$(uci_tokens_from_raw "$raw_access_regions")")
            else
                SITE_GEO_VAR=$(register_geo_set "$(uci_get_tokens "minigate.${sec}.access_regions")")
            fi
            ;;
        inherit)
            SITE_GEO_VAR=""
            ;;
    esac

    if [ -n "$raw_allow_ip" ]; then
        SITE_ALLOW_VAR=$(register_ip_acl allow "$(uci_tokens_from_raw "$raw_allow_ip")")
    fi
    if [ -n "$raw_deny_ip" ]; then
        SITE_DENY_VAR=$(register_ip_acl deny "$(uci_tokens_from_raw "$raw_deny_ip")")
    fi

    [ -n "$raw_max_body" ] && is_valid_size "$raw_max_body" && SITE_MAX_BODY="$raw_max_body"

    if [ -n "$raw_cto" ] && norm=$(normalize_timeout "$raw_cto" 2>/dev/null); then
        SITE_CONNECT_TIMEOUT="$norm"
    fi

    if [ -n "$raw_rto" ] && norm=$(normalize_timeout "$raw_rto" 2>/dev/null); then
        SITE_READ_TIMEOUT="$norm"
    else
        SITE_READ_TIMEOUT="$global_rto"
    fi

    if [ -n "$raw_sto" ] && norm=$(normalize_timeout "$raw_sto" 2>/dev/null); then
        SITE_SEND_TIMEOUT="$norm"
    fi

    SITE_BUFFERING="${raw_buf:-0}"
    case "$raw_rbuf" in 0|1) SITE_REQ_BUFFERING="$raw_rbuf" ;; *) SITE_REQ_BUFFERING="" ;; esac

    SITE_AUTH_ENABLED="${raw_auth_en:-0}"
    SITE_AUTH_REALM="${raw_auth_realm:-Restricted}"

    SITE_NOINDEX="${raw_noindex:-0}"
    SITE_EXTRA_CONF="${raw_extra_conf:-0}"

    case "$raw_lan_dns" in 0|1|inherit) SITE_LAN_DNS="$raw_lan_dns" ;; *) SITE_LAN_DNS="inherit" ;; esac
}

resolve_site_redirect() {
    local sec="$1" global_redirect="$2" val
    val=$(uci -q get "minigate.${sec}.http_redirect" 2>/dev/null)
    case "$val" in
        1) echo "1" ;;
        0) echo "0" ;;
        *) echo "$global_redirect" ;;
    esac
}

write_lan_domains_list() {
    local tmp
    mkdir -p "$(dirname "$LAN_DOMAINS_FILE")" 2>/dev/null || return 0
    tmp="${LAN_DOMAINS_FILE}.$$"
    if [ -n "$GEN_TMP" ] && [ -f "${GEN_TMP}/lan_domains" ]; then
        sort -u "${GEN_TMP}/lan_domains" > "$tmp" 2>/dev/null || : > "$tmp"
    else
        : > "$tmp"
    fi
    mv -f "$tmp" "$LAN_DOMAINS_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    printf '%s\n' "$SITES_DIR" > "${LAN_DOMAINS_FILE}.src" 2>/dev/null || true
}

generate_sites() {
    local own_tmp=0 own_dump=0 own_gcache=0
    if [ -z "$GEN_TMP" ]; then
        GEN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/minigate-gen.XXXXXX") || return 1
        own_tmp=1
    fi
    if [ -z "${GEN_UCI_DUMP:-}" ] || [ ! -f "$GEN_UCI_DUMP" ]; then
        prepare_uci_dump
        own_dump=1
    fi
    if [ "${GLOBAL_CACHE_LOADED:-0}" != "1" ]; then
        load_global_cache
        own_gcache=1
    fi

    mkdir -p "$SITES_DIR" "$STREAMS_DIR" "$SOCKET_DIR"
    rm -f "$SITES_DIR"/*.conf
    rm -f "$STREAMS_DIR"/*.conf
    : > "${GEN_TMP}/lan_domains"

    local h2s ipv6_listen global_redirect global_rto sec_file
    h2s=$(check_h2)
    ipv6_listen=$(get_ipv6_listen)
    global_redirect=$(get_http_redirect)
    global_rto=$(get_default_read_timeout)
    SITE_INDEX=0
    sec_file="${GEN_TMP}/sec.tmp"
    load_listener_map

    # === 兼容旧版通配符域名设置 (proxy_wildcard sections，仅在未迁移沙箱中存在) ===
    local wc_sections sec
    wc_sections=$(grep '=proxy_wildcard$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $wc_sections; do
        local enabled="" domain="" lport="" ssl="" base line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$sec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$val" in \'*\') val="${val#\'}"; val="${val%\'}" ;; esac
            case "$key" in
                enabled) enabled="$val" ;;
                domain) domain="$val" ;;
                listen_port) lport="$val" ;;
                ssl) ssl="$val" ;;
            esac
        done < "$sec_file"
        [ "$enabled" = "1" ] || continue
        [ -z "$domain" ] && continue
        lport="${lport:-443}"
        ssl="${ssl:-0}"
        base="${domain#\*.}"
        echo "${lport}|${ssl}" > "${GEN_TMP}/wildcard_$(wildcard_key "$base")"
        log "通配符: $domain (端口:$lport https:$ssl ipv6:$ipv6_listen)"
    done

    # === 统一 v2 代理规则 (config proxy sections) ===
    local sections
    sections=$(grep '=proxy$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $sections; do
        local enabled="" domain="" lport="" taddr="" tport="" ssl="" raw_redir="" site_redir h2="" ws="" stype=""
        local listener_ref="" site_ipv6="" lm="" l_en="" l_port="" l_ssl="" l_redir="" l_h2="" l_v6=""
        local line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$sec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$val" in \'*\') val="${val#\'}"; val="${val%\'}" ;; esac
            case "$key" in
                enabled) enabled="$val" ;;
                domain) domain="$val" ;;
                listen_port) lport="$val" ;;
                target_addr) taddr="$val" ;;
                target_port) tport="$val" ;;
                service_type) stype="$val" ;;
                ssl) ssl="$val" ;;
                http2) h2="$val" ;;
                websocket) ws="$val" ;;
                http_redirect) raw_redir="$val" ;;
                listener) listener_ref="$val" ;;
            esac
        done < "$sec_file"
        [ "$enabled" = "1" ] || continue
        [ -n "$domain" ] || continue
        stype="${stype:-proxy}"
        if [ "$stype" = "proxy" ] && [ -z "$taddr" ]; then
            continue
        fi
        lport="${lport:-443}"
        tport="${tport:-80}"
        ssl="${ssl:-1}"
        h2="${h2:-1}"
        ws="${ws:-1}"
        case "$raw_redir" in
            1) site_redir="1" ;;
            0) site_redir="0" ;;
            *) site_redir="$global_redirect" ;;
        esac
        site_ipv6="$ipv6_listen"
        if [ -n "$listener_ref" ]; then
            if lm=$(get_listener_meta "$listener_ref"); then
                l_en=$(printf '%s' "$lm" | cut -d'|' -f1)
                l_port=$(printf '%s' "$lm" | cut -d'|' -f2)
                l_ssl=$(printf '%s' "$lm" | cut -d'|' -f3)
                l_redir=$(printf '%s' "$lm" | cut -d'|' -f4)
                l_h2=$(printf '%s' "$lm" | cut -d'|' -f5)
                l_v6=$(printf '%s' "$lm" | cut -d'|' -f6)
                if [ "$l_en" != "1" ]; then
                    warn "跳过 ${domain}：所属入口端口 ${l_port} 已停用"
                    continue
                fi
                lport="$l_port"
                ssl="$l_ssl"
                site_redir="$l_redir"
                if [ "$l_h2" = "1" ] || [ "$l_h2" = "0" ]; then h2="$l_h2"; fi
                if [ "$l_v6" = "1" ] || [ "$l_v6" = "0" ]; then site_ipv6="$l_v6"; fi
            else
                warn "跳过 ${domain}：所属入口端口 ${listener_ref} 不存在"
                continue
            fi
        fi
        load_proxy_site_ctx "$sec" "$global_redirect" "$global_rto" "$sec_file"
        add_site "$domain" "$lport" "$taddr" "$tport" "$ssl" "$h2s" "$site_ipv6" "$site_redir" "$h2" "$ws"
    done

    # === 兼容旧版子域名规则 (subproxy sections，仅在未迁移沙箱中存在) ===
    local subs
    subs=$(grep '=subproxy$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $subs; do
        local enabled="" parent="" prefix="" taddr="" tport="" domain parent_conf settings lport ssl
        local line rest key val pfx="minigate.${sec}."
        extract_section_dump "$sec" "$sec_file"
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
            case "$val" in \'*\') val="${val#\'}"; val="${val%\'}" ;; esac
            case "$key" in
                enabled) enabled="$val" ;;
                parent_domain) parent="$val" ;;
                prefix) prefix="$val" ;;
                target_addr) taddr="$val" ;;
                target_port) tport="$val" ;;
            esac
        done < "$sec_file"
        [ "${enabled:-1}" = "1" ] || continue
        tport="${tport:-80}"
        [ -z "$parent" ] || [ -z "$prefix" ] || [ -z "$taddr" ] && continue

        domain="${prefix}.${parent}"
        parent_conf="${GEN_TMP}/wildcard_$(wildcard_key "$parent")"
        if [ ! -f "$parent_conf" ]; then
            warn "跳过 ${domain}：通配符主域名 *.${parent} 未启用或不存在"
            continue
        fi
        settings=$(cat "$parent_conf")
        lport="${settings%%|*}"
        ssl="${settings#*|}"
        reset_site_ctx
        SITE_SEC="$sec"
        SITE_READ_TIMEOUT="$global_rto"
        SITE_LEGACY_SUB="1"
        add_site "$domain" "$lport" "$taddr" "$tport" "$ssl" "$h2s" "$ipv6_listen" "$global_redirect" "1" "1"
    done

    generate_port_forwards "$ipv6_listen"

    reset_site_ctx
    write_lan_domains_list

    [ "$own_gcache" = "1" ] && reset_global_cache
    [ "$own_dump" = "1" ] && clear_uci_dump
    if [ "$own_tmp" = "1" ]; then
        rm -rf "$GEN_TMP"
        GEN_TMP=""
    fi
    return 0
}

