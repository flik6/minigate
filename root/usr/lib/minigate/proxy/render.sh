#!/bin/sh
# MiniGate Proxy Engine Module: render.sh

# === 主配置生成 ===

generate_main_conf() {
    local use_stream=0 default_body worker_procs
    mkdir -p "$(dirname "$NGINX_CONF")" "$SITES_DIR" "$STREAMS_DIR" "$SOCKET_DIR"

    # 修复单站点 308 跳转开关 bug：只要存在 stream 配置文件，无论全局 http_redirect 为何都加载 stream {}
    if ls "$STREAMS_DIR"/*.conf >/dev/null 2>&1; then
        use_stream=1
    fi
    if [ "$use_stream" = "1" ] && [ ! -f "$STREAM_MODULE" ]; then
        warn "同端口HTTP跳转或端口转发需要 nginx-mod-stream，请先安装"
        return 1
    fi

    default_body=$(get_default_max_body)
    worker_procs=$(get_worker_processes)

    : > "$NGINX_CONF"
    [ "$use_stream" = "1" ] && echo "load_module ${STREAM_MODULE};" >> "$NGINX_CONF"
    cat >> "$NGINX_CONF" <<EOF
worker_processes ${worker_procs};
pid ${PID_FILE};
error_log ${NGINX_ERROR_LOG} warn;
events { worker_connections 512; }
EOF
    if [ "$use_stream" = "1" ]; then
        cat >> "$NGINX_CONF" <<EOF
stream {
    include ${STREAMS_DIR}/*.conf;
}
EOF
    fi
    cat >> "$NGINX_CONF" <<'EOF'
http {
EOF
    echo "    include ${MIME_TYPES};" >> "$NGINX_CONF"
    cat >> "$NGINX_CONF" <<EOF
    default_type application/octet-stream;
    server_names_hash_bucket_size 64;
    sendfile on;
    keepalive_timeout 30s;
    keepalive_requests 200;
    client_max_body_size ${default_body};
    gzip on;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_comp_level 4;
    gzip_types text/plain text/css text/xml application/json application/javascript application/xml+rss image/svg+xml;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:2m;
    ssl_session_timeout 10m;
    ssl_session_tickets off;
    ssl_buffer_size 4k;
EOF
    cat >> "$NGINX_CONF" <<'EOF'
    map $proxy_protocol_addr $minigate_client_addr {
        default $proxy_protocol_addr;
        "" $remote_addr;
    }
    # 所有站点都支持 WebSocket；普通请求仍按 nginx 默认关闭上游连接
    map $http_upgrade $minigate_connection_upgrade {
        default upgrade;
        "" close;
    }
    log_format minigate_json escape=json
        '{"time":"$time_iso8601",'
        '"domain":"$server_name",'
        '"client":"$minigate_client_addr",'
        '"method":"$request_method",'
        '"uri":"$request_uri",'
        '"status":$status,'
        '"upstream_status":"$upstream_status",'
        '"size":$body_bytes_sent,'
        '"referer":"$http_referer",'
        '"ua":"$http_user_agent"}';
EOF
    write_geo_access >> "$NGINX_CONF"
    write_extra_geo_blocks >> "$NGINX_CONF"
    echo "    access_log ${ACCESS_LOG} minigate_json;" >> "$NGINX_CONF"
    echo "    include ${SITES_DIR}/*.conf;" >> "$NGINX_CONF"
    cat >> "$NGINX_CONF" <<'EOF'
}
EOF
}

# === 默认站点与 Stream 复用 ===

ensure_default_cert() {
    mkdir -p "$DEFAULT_CERT_DIR"
    [ -f "${DEFAULT_CERT_DIR}/fullchain.pem" ] && [ -f "${DEFAULT_CERT_DIR}/key.pem" ] && return 0
    openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
        -subj "/CN=minigate.invalid" \
        -keyout "${DEFAULT_CERT_DIR}/key.pem" \
        -out "${DEFAULT_CERT_DIR}/fullchain.pem" >/dev/null 2>&1
}

write_default_server() {
    local conf="$1" lport="$2" ssl="$3" h2s="$4" ipv6_listen="$5" mux="$6"
    local ll="listen ${lport} default_server"
    local ll6=""
    local ex=""

    if [ "$mux" = "1" ]; then
        if [ "$ssl" = "1" ]; then
            ll="listen unix:${SOCKET_DIR}/https_${lport}.sock default_server ssl proxy_protocol"
        else
            ll="listen unix:${SOCKET_DIR}/http_${lport}.sock default_server proxy_protocol"
        fi
    elif [ "$ssl" = "1" ]; then
        ll="${ll} ssl"
    fi
    if [ "$mux" != "1" ] && [ "$ipv6_listen" = "1" ]; then
        ll6="listen [::]:${lport} default_server"
        [ "$ssl" = "1" ] && ll6="${ll6} ssl"
    fi

    if [ "$ssl" = "1" ]; then
        if [ "$h2s" = "new" ]; then
            ex="    http2 on;"
        else
            ll="${ll} http2"
            [ -n "$ll6" ] && ll6="${ll6} http2"
        fi
        ensure_default_cert
    fi

    cat > "$conf" <<SEOF
server {
    ${ll};
SEOF
    [ -n "$ll6" ] && echo "    ${ll6};" >> "$conf"
    cat >> "$conf" <<SEOF
    server_name _;
${ex}
SEOF
    if [ "$ssl" = "1" ]; then
        cat >> "$conf" <<SEOF
    ssl_certificate ${DEFAULT_CERT_DIR}/fullchain.pem;
    ssl_certificate_key ${DEFAULT_CERT_DIR}/key.pem;
SEOF
    fi
    cat >> "$conf" <<'SEOF'
    return 444;
}
SEOF
}

ensure_default_server() {
    local lport="$1" ssl="$2" h2s="$3" ipv6_listen="$4" mux="$5"
    local key mark
    key=$(echo "${lport}_${ssl}_${mux}" | tr -c 'A-Za-z0-9_' '_')
    mark="${GEN_TMP}/default_${key}"
    [ -f "$mark" ] && return 0
    : > "$mark"
    write_default_server "${SITES_DIR}/000_default_${key}.conf" "$lport" "$ssl" "$h2s" "$ipv6_listen" "$mux"
}

write_redirect_server() {
    local conf="$1" domain="$2" lport="$3" aliases="${4:-}"
    local server_names="$domain" authority="$domain"
    if [ -n "$aliases" ]; then
        server_names="${domain} ${aliases}"
        authority='$host'
    fi
    [ "$lport" = "443" ] || authority="${authority}:${lport}"

    cat >> "$conf" <<SEOF
server {
    listen unix:${SOCKET_DIR}/http_${lport}.sock proxy_protocol;
    server_name ${server_names};
SEOF
    write_site_access_guard "$conf"
    cat >> "$conf" <<SEOF
    return 308 https://${authority}\$request_uri;
}
SEOF
}

ensure_stream_server() {
    local lport="$1" ipv6_listen="$2"
    local mark="${GEN_TMP}/stream_${lport}"
    local conf="${STREAMS_DIR}/stream_${lport}.conf"
    [ -f "$mark" ] && return 0
    : > "$mark"

    cat > "$conf" <<SEOF
map \$ssl_preread_protocol \$minigate_backend_${lport} {
    "" unix:${SOCKET_DIR}/http_${lport}.sock;
    default unix:${SOCKET_DIR}/https_${lport}.sock;
}
server {
    listen ${lport};
SEOF
    [ "$ipv6_listen" = "1" ] && echo "    listen [::]:${lport};" >> "$conf"
    cat >> "$conf" <<SEOF
    ssl_preread on;
    proxy_protocol on;
    proxy_pass \$minigate_backend_${lport};
}
SEOF
}

# === 安全 Header / 上游 / Location 渲染 ===

# 校验并输出一条自定义请求/响应头（白名单防 Nginx 指令注入）
emit_safe_header() {
    local conf="$1" directive="$2" raw="$3" extra="${4:-}"
    local name val
    case "$raw" in
        *:*) ;;
        *) warn "自定义 Header 格式无效（缺少冒号），已忽略：${raw}"; return 1 ;;
    esac
    name=$(printf '%s' "${raw%%:*}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    val=$(printf '%s' "${raw#*:}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    if ! printf '%s\n' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]*$'; then
        warn "自定义 Header 名称非法，已忽略：${name}"
        return 1
    fi
    # 拒绝任何可能闭合引号或注入 Nginx 指令的字符（含 CR/LF 等控制字符）
    if [ -z "$val" ] || printf '%s' "$val" | grep -Eq '[;\{\}"'"'"'\\`]|[[:cntrl:]]'; then
        warn "自定义 Header 值含非法字符，已忽略：${name}"
        return 1
    fi
    if [ -n "$extra" ]; then
        printf '    %s %s "%s" %s;\n' "$directive" "$name" "$val" "$extra" >> "$conf"
    else
        printf '        %s %s "%s";\n' "$directive" "$name" "$val" >> "$conf"
    fi
}

format_target_host() {
    local taddr="$1"
    case "$taddr" in
        \[*\]) echo "$taddr" ;;
        *:*) echo "[${taddr}]" ;;
        *) echo "$taddr" ;;
    esac
}

# 渲染单个 location 内部的上游转发指令（支持 http/https/grpc/grpcs）
write_upstream_directives() {
    local conf="$1" scheme="$2" taddr="$3" tport="$4" tpath="$5" ssl_verify="$6" sni="$7" ws="$8"
    local cto="$9"
    shift 9
    local rto="${1:-300s}" sto="${2:-}" buf="${3:-0}" rbuf="${4:-}" req_headers="${5:-}"
    local target_host
    target_host=$(format_target_host "$taddr")

    case "$scheme" in
        grpc|grpcs)
            cat >> "$conf" <<SEOF
        grpc_pass ${scheme}://${target_host}:${tport};
        grpc_set_header Host \$host;
        grpc_set_header X-Real-IP \$minigate_client_addr;
        grpc_set_header X-Forwarded-For \$minigate_client_addr;
SEOF
            [ -n "$cto" ] && echo "        grpc_connect_timeout ${cto};" >> "$conf"
            [ -n "$rto" ] && echo "        grpc_read_timeout ${rto};" >> "$conf"
            [ -n "$sto" ] && echo "        grpc_send_timeout ${sto};" >> "$conf"
            if [ "$scheme" = "grpcs" ]; then
                echo "        grpc_ssl_server_name on;" >> "$conf"
                if [ "${ssl_verify:-0}" = "1" ]; then
                    echo "        grpc_ssl_verify on;" >> "$conf"
                else
                    echo "        grpc_ssl_verify off;" >> "$conf"
                fi
                if [ -n "$sni" ] && is_valid_domain "$sni"; then
                    echo "        grpc_ssl_name ${sni};" >> "$conf"
                fi
            fi
            if [ -n "$req_headers" ]; then
                printf '%s\n' "$req_headers" | while IFS= read -r hdr; do
                    [ -n "$hdr" ] || continue
                    emit_safe_header "$conf" "grpc_set_header" "$hdr"
                done
            fi
            ;;
        *)
            [ "$scheme" = "https" ] || scheme="http"
            cat >> "$conf" <<SEOF
        proxy_pass ${scheme}://${target_host}:${tport}${tpath};
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$minigate_client_addr;
        proxy_set_header X-Forwarded-For \$minigate_client_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_http_version 1.1;
SEOF
            [ -n "$cto" ] && echo "        proxy_connect_timeout ${cto};" >> "$conf"
            echo "        proxy_read_timeout ${rto};" >> "$conf"
            [ -n "$sto" ] && echo "        proxy_send_timeout ${sto};" >> "$conf"
            if [ "$buf" = "1" ]; then
                echo "        proxy_buffering on;" >> "$conf"
            else
                echo "        proxy_buffering off;" >> "$conf"
            fi
            if [ "$rbuf" = "0" ]; then
                echo "        proxy_request_buffering off;" >> "$conf"
            elif [ "$rbuf" = "1" ]; then
                echo "        proxy_request_buffering on;" >> "$conf"
            fi
            if [ "${ws:-1}" != "0" ]; then
                cat >> "$conf" <<'SEOF'
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $minigate_connection_upgrade;
SEOF
            fi
            if [ "$scheme" = "https" ]; then
                echo "        proxy_ssl_server_name on;" >> "$conf"
                if [ "${ssl_verify:-0}" = "1" ]; then
                    echo "        proxy_ssl_verify on;" >> "$conf"
                else
                    echo "        proxy_ssl_verify off;" >> "$conf"
                fi
                if [ -n "$sni" ] && is_valid_domain "$sni"; then
                    echo "        proxy_ssl_name ${sni};" >> "$conf"
                fi
            fi
            if [ -n "$req_headers" ]; then
                printf '%s\n' "$req_headers" | while IFS= read -r hdr; do
                    [ -n "$hdr" ] || continue
                    emit_safe_header "$conf" "proxy_set_header" "$hdr"
                done
            fi
            ;;
    esac
}

# 渲染关联到当前 proxy 段的 proxy_location 子路由
write_proxy_locations() {
    local conf="$1" parent_sec="$2" default_scheme="$3" default_taddr="$4" default_tport="$5"
    local default_ssl_verify="$6" default_sni="$7" default_ws="$8" cto="$9"
    shift 9
    local rto="${1:-300s}" sto="${2:-}" buf="${3:-0}" rbuf="${4:-}" req_headers="${5:-}"
    [ -n "$parent_sec" ] || return 0

    local loc_secs lsec lparent len ltype lpath lscheme ltaddr ltport ltpath lverify lsni lws op
    if [ "${GEN_LOC_LOADED:-0}" = "1" ]; then
        loc_secs="$GEN_LOC_SECS"
    else
        loc_secs=$(uci -q show minigate 2>/dev/null | grep '=proxy_location$' | cut -d. -f2 | cut -d= -f1)
    fi
    [ -n "$loc_secs" ] || return 0

    for lsec in $loc_secs; do
        lparent="" len="" ltype="" lpath="" lscheme="" ltaddr="" ltport="" ltpath="" lverify="" lsni="" lws=""
        if [ -n "${GEN_TMP:-}" ] && [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ]; then
            local loc_file="${GEN_TMP}/loc.tmp" line rest key val pfx="minigate.${lsec}."
            extract_section_dump "$lsec" "$loc_file"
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
                    proxy) lparent="$val" ;;
                    enabled) len="$val" ;;
                    match_type) ltype="$val" ;;
                    path) lpath="$val" ;;
                    target_scheme) lscheme="$val" ;;
                    target_addr) ltaddr="$val" ;;
                    target_port) ltport="$val" ;;
                    target_path) ltpath="$val" ;;
                    target_ssl_verify) lverify="$val" ;;
                    target_sni) lsni="$val" ;;
                    websocket) lws="$val" ;;
                esac
            done < "$loc_file"
            [ "$lparent" = "$parent_sec" ] || continue
            [ "${len:-1}" = "1" ] || continue
            ltype="${ltype:-prefix}"
            lscheme="${lscheme:-$default_scheme}"
            ltaddr="${ltaddr:-$default_taddr}"
            ltport="${ltport:-$default_tport}"
            lverify="${lverify:-$default_ssl_verify}"
            lsni="${lsni:-$default_sni}"
            lws="${lws:-$default_ws}"
        else
            lparent=$(uci -q get "minigate.${lsec}.proxy" 2>/dev/null)
            [ "$lparent" = "$parent_sec" ] || continue
            len=$(uci -q get "minigate.${lsec}.enabled" 2>/dev/null)
            [ "${len:-1}" = "1" ] || continue
            ltype=$(uci -q get "minigate.${lsec}.match_type" 2>/dev/null); ltype="${ltype:-prefix}"
            lpath=$(uci -q get "minigate.${lsec}.path" 2>/dev/null)
            lscheme=$(uci -q get "minigate.${lsec}.target_scheme" 2>/dev/null); lscheme="${lscheme:-$default_scheme}"
            ltaddr=$(uci -q get "minigate.${lsec}.target_addr" 2>/dev/null); ltaddr="${ltaddr:-$default_taddr}"
            ltport=$(uci -q get "minigate.${lsec}.target_port" 2>/dev/null); ltport="${ltport:-$default_tport}"
            ltpath=$(uci -q get "minigate.${lsec}.target_path" 2>/dev/null)
            lverify=$(uci -q get "minigate.${lsec}.target_ssl_verify" 2>/dev/null); lverify="${lverify:-$default_ssl_verify}"
            lsni=$(uci -q get "minigate.${lsec}.target_sni" 2>/dev/null); lsni="${lsni:-$default_sni}"
            lws=$(uci -q get "minigate.${lsec}.websocket" 2>/dev/null); lws="${lws:-$default_ws}"
        fi
        [ -n "$lpath" ] || continue
        if printf '%s' "$lpath" | grep -Eq '[;\{\}[:space:]"'"'"']'; then
            warn "跳过路径路由 ${lsec}：路径含非法字符"
            continue
        fi
        case "$ltype" in
            exact) op="= " ;;
            regex) op="~ " ;;
            *)
                op=""
                if [ "$lpath" = "/" ]; then
                    warn "跳过路径路由 ${lsec}：前缀 / 与默认根路由重复"
                    continue
                fi
                ;;
        esac
        [ -n "$ltaddr" ] && is_valid_port "$ltport" || continue
        if [ -n "$ltpath" ] && printf '%s' "$ltpath" | grep -Eq '[;\{\}[:space:]"'"'"']'; then
            warn "路径路由 ${lsec} 的 target_path 含非法字符，已忽略重写"
            ltpath=""
        fi
        echo "    location ${op}${lpath} {" >> "$conf"
        write_upstream_directives "$conf" "$lscheme" "$ltaddr" "$ltport" "$ltpath" "$lverify" "$lsni" "$lws" \
            "$cto" "$rto" "$sto" "$buf" "$rbuf" "$req_headers"
        echo "    }" >> "$conf"
    done
}

# 写一个完整的 server block（带 proxy_pass/grpc_pass），保持位置参数向后兼容
write_server() {
    local conf="$1" domain="$2" lport="$3" taddr="$4" tport="$5" ssl="$6" h2="$7" ws="$8" h2s="$9"
    shift 9
    local ipv6_listen="${1:-0}"
    local mux="${2:-0}"

    local scheme="${SITE_SCHEME:-http}"
    local server_names="$domain"
    [ -n "$SITE_ALIASES" ] && server_names="${domain} ${SITE_ALIASES}"

    log "生成: $domain:${lport} -> ${scheme}://${taddr}:${tport} (ipv6=$ipv6_listen)"

    local ll="listen ${lport}" ll6="" ex=""
    if [ "$mux" = "1" ]; then
        ll="listen unix:${SOCKET_DIR}/https_${lport}.sock ssl proxy_protocol"
    elif [ "$ssl" = "1" ]; then
        ll="${ll} ssl"
    fi

    # IPv6 listen
    if [ "$mux" != "1" ] && [ "$ipv6_listen" = "1" ]; then
        ll6="listen [::]:${lport}"
        [ "$ssl" = "1" ] && ll6="${ll6} ssl"
    fi

    # HTTPS 模式按每站点 http2 开关启用 HTTP/2（默认开启）
    if [ "$ssl" = "1" ] && [ "${h2:-1}" != "0" ]; then
        if [ "$h2s" = "new" ]; then
            ex="    http2 on;"
        else
            ll="${ll} http2"
            [ -n "$ll6" ] && ll6="${ll6} http2"
        fi
    fi

    cat >> "$conf" <<SEOF
server {
    ${ll};
SEOF
    [ -n "$ll6" ] && echo "    ${ll6};" >> "$conf"
    cat >> "$conf" <<SEOF
    server_name ${server_names};
SEOF
    [ -n "$ex" ] && echo "$ex" >> "$conf"

    write_site_access_guard "$conf"

    if [ "$ssl" = "1" ]; then
        local cp="$SITE_CERT_DIR" cenv="${SITE_CERT_ENV:-prod}"
        if [ -z "$cp" ]; then
            local mres
            if mres=$(match_cert "$domain" "$SITE_CERT_MODE" "$SITE_CERT_ID"); then
                cp=$(printf '%s' "$mres" | cut -f1)
                cenv=$(printf '%s' "$mres" | cut -f2)
            fi
        fi
        if [ -n "$cp" ] && [ -f "${cp}/fullchain.pem" ] && [ -f "${cp}/key.pem" ]; then
            cat >> "$conf" <<SEOF
    ssl_certificate ${cp}/fullchain.pem;
    ssl_certificate_key ${cp}/key.pem;
SEOF
            # HSTS 可选（0关闭 / 1仅本域 / 2含子域）；Staging 测试证书强制禁止 HSTS
            if [ "${SITE_HSTS:-0}" = "1" ] || [ "${SITE_HSTS:-0}" = "2" ]; then
                if [ "$cenv" = "staging" ] || [ "$cp" = "$DEFAULT_CERT_DIR" ]; then
                    warn "${domain} 使用测试或占位证书，已强制禁用 HSTS"
                elif [ "$SITE_HSTS" = "2" ]; then
                    echo '    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;' >> "$conf"
                else
                    echo '    add_header Strict-Transport-Security "max-age=31536000" always;' >> "$conf"
                fi
            fi
        else
            # 兜底：若直接通过旧接口调用 write_server 且无证书，使用占位自签证书防止残缺 ssl 块
            ensure_default_cert
            cat >> "$conf" <<SEOF
    ssl_certificate ${DEFAULT_CERT_DIR}/fullchain.pem;
    ssl_certificate_key ${DEFAULT_CERT_DIR}/key.pem;
SEOF
        fi
    fi

    # 站点级上传体积限制
    if [ -n "$SITE_MAX_BODY" ] && is_valid_size "$SITE_MAX_BODY"; then
        echo "    client_max_body_size ${SITE_MAX_BODY};" >> "$conf"
    fi

    # 禁止搜索引擎收录
    if [ "${SITE_NOINDEX:-0}" = "1" ]; then
        echo '    add_header X-Robots-Tag "noindex, nofollow, noarchive" always;' >> "$conf"
    fi

    # 站点级自定义响应头（放 server 级避免在 location 中覆盖 HSTS / X-Robots-Tag）
    if [ -n "$SITE_RESP_HEADERS" ]; then
        printf '%s\n' "$SITE_RESP_HEADERS" | while IFS= read -r hdr; do
            [ -n "$hdr" ] || continue
            emit_safe_header "$conf" "add_header" "$hdr" "always"
        done
    fi

    # HTTP Basic Auth
    if [ "${SITE_AUTH_ENABLED:-0}" = "1" ] && is_safe_id "$SITE_SEC"; then
        local htfile="${AUTH_DIR}/${SITE_SEC}.htpasswd"
        if [ -f "$htfile" ]; then
            local realm
            realm=$(printf '%s' "${SITE_AUTH_REALM:-Restricted}" | tr -d '";{}\r\n\\')
            [ -n "$realm" ] || realm="Restricted"
            cat >> "$conf" <<SEOF
    auth_basic "${realm}";
    auth_basic_user_file ${htfile};
SEOF
        else
            warn "${domain} 已启用基础认证但缺少密码文件 ${htfile}"
        fi
    fi

    # 可选自定义 Nginx 片段
    if [ "${SITE_EXTRA_CONF:-0}" = "1" ] && is_safe_id "$SITE_SEC"; then
        local incfile="${CUSTOM_CONF_DIR}/${SITE_SEC}.inc"
        if [ -f "$incfile" ]; then
            echo "    include ${incfile};" >> "$conf"
        else
            warn "${domain} 已启用自定义片段但文件不存在：${incfile}"
        fi
    fi

    local stype="${SITE_SERVICE_TYPE:-proxy}"
    case "$stype" in
        redirect)
            local rcode="${SITE_REDIRECT_CODE:-301}"
            case "$rcode" in 301|302|307|308) ;; *) rcode="301" ;; esac
            local rurl
            rurl=$(printf '%s' "${SITE_REDIRECT_URL:-}" | tr -d '";{}\r\n\t ')
            if [ -n "$rurl" ]; then
                if [ "${SITE_REDIRECT_KEEP_URI:-1}" = "1" ]; then
                    rurl="${rurl%/}\$request_uri"
                fi
                cat >> "$conf" <<SEOF
    location / {
        return ${rcode} ${rurl};
    }
}
SEOF
            else
                warn "${domain} 重定向目标为空，返回 404"
                cat >> "$conf" <<'SEOF'
    location / {
        return 404;
    }
}
SEOF
            fi
            ;;
        static)
            local sroot sidx
            sroot=$(printf '%s' "${SITE_STATIC_ROOT:-}" | tr -d '";{}\r\n\t ')
            sidx=$(printf '%s' "${SITE_STATIC_INDEX:-index.html index.htm}" | tr -d '";{}\r\n')
            [ -n "$sidx" ] || sidx="index.html index.htm"
            if [ -n "$sroot" ]; then
                echo "    root ${sroot};" >> "$conf"
                echo "    index ${sidx};" >> "$conf"
                echo "    location / {" >> "$conf"
                if [ "${SITE_STATIC_AUTOINDEX:-0}" = "1" ]; then
                    echo "        autoindex on;" >> "$conf"
                    echo "        autoindex_exact_size off;" >> "$conf"
                    echo "        autoindex_localtime on;" >> "$conf"
                else
                    echo "        autoindex off;" >> "$conf"
                fi
                cat >> "$conf" <<'SEOF'
        try_files $uri $uri/ =404;
    }
}
SEOF
            else
                warn "${domain} 静态文件根目录为空，返回 404"
                cat >> "$conf" <<'SEOF'
    location / {
        return 404;
    }
}
SEOF
            fi
            ;;
        close)
            local ccode="${SITE_CLOSE_CODE:-444}"
            case "$ccode" in 444|403|404|503|200) ;; *) ccode="444" ;; esac
            local cbody
            cbody=$(printf '%s' "${SITE_CLOSE_BODY:-}" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g')
            if [ "$ccode" = "444" ] || [ -z "$cbody" ]; then
                cat >> "$conf" <<SEOF
    return ${ccode};
}
SEOF
            else
                cat >> "$conf" <<SEOF
    default_type text/plain;
    location / {
        return ${ccode} "${cbody}";
    }
}
SEOF
            fi
            ;;
        *)
            local rto="${SITE_READ_TIMEOUT:-300s}"
            # 自定义多路径路由（在默认 location / 之前输出）
            write_proxy_locations "$conf" "$SITE_SEC" "$scheme" "$taddr" "$tport" \
                "$SITE_SSL_VERIFY" "$SITE_SNI" "$ws" "$SITE_CONNECT_TIMEOUT" \
                "$rto" "$SITE_SEND_TIMEOUT" "$SITE_BUFFERING" "$SITE_REQ_BUFFERING" "$SITE_REQ_HEADERS"

            echo "    location / {" >> "$conf"
            write_upstream_directives "$conf" "$scheme" "$taddr" "$tport" "" \
                "$SITE_SSL_VERIFY" "$SITE_SNI" "$ws" "$SITE_CONNECT_TIMEOUT" \
                "$rto" "$SITE_SEND_TIMEOUT" "$SITE_BUFFERING" "$SITE_REQ_BUFFERING" "$SITE_REQ_HEADERS"
            cat >> "$conf" <<'SEOF'
    }
}
SEOF
            ;;
    esac
}

