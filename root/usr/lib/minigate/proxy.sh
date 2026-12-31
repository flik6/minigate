#!/bin/sh
NGINX_CONF="${MINIGATE_NGINX_CONF:-/etc/minigate/nginx/minigate.conf}"
SITES_DIR="${MINIGATE_SITES_DIR:-/etc/minigate/nginx/sites}"
STREAMS_DIR="${MINIGATE_STREAMS_DIR:-/etc/minigate/nginx/streams}"
CUSTOM_CONF_DIR="${MINIGATE_CUSTOM_CONF_DIR:-/etc/minigate/nginx/custom}"
AUTH_DIR="${MINIGATE_AUTH_DIR:-/etc/minigate/nginx/auth}"
CERT_DIR="${MINIGATE_CERT_DIR:-/etc/minigate/certs}"
DEFAULT_CERT_DIR="${MINIGATE_DEFAULT_CERT_DIR:-${CERT_DIR}/_default}"
LOGFILE="${MINIGATE_LOGFILE:-/var/log/minigate-proxy.log}"
PID_FILE="${MINIGATE_PID_FILE:-/var/run/minigate-nginx.pid}"
NGINX_ERROR_LOG="${MINIGATE_NGINX_ERROR_LOG:-/var/log/minigate-nginx-error.log}"
ACCESS_LOG="${MINIGATE_ACCESS_LOG:-/var/log/minigate-access.log}"
ACME_LOG="${MINIGATE_ACME_LOG:-/var/log/minigate-acme.log}"
UPDATE_LOG="${MINIGATE_UPDATE_LOG:-/var/log/minigate-update.log}"
SOCKET_DIR="${MINIGATE_SOCKET_DIR:-/var/run/minigate}"
STREAM_MODULE="${MINIGATE_STREAM_MODULE:-/usr/lib/nginx/modules/ngx_stream_module.so}"
ACCESS_LOG_MAX="${MINIGATE_ACCESS_LOG_MAX:-1048576}"
AUX_LOG_MAX="${MINIGATE_AUX_LOG_MAX:-524288}"
# OpenWrt 的 dnsmasq 以 addn-hosts=/tmp/hosts 读取整个目录，收到 SIGHUP 时重新加载
LAN_HOSTS_FILE="${MINIGATE_LAN_HOSTS_FILE:-/tmp/hosts/minigate}"
LAN_DOMAINS_FILE="${MINIGATE_LAN_DOMAINS_FILE:-${SOCKET_DIR}/lan_domains.list}"
CERTS_CACHE="${MINIGATE_CERTS_CACHE:-${SOCKET_DIR}/certs.cache}"
PF_NFT_FILE="${MINIGATE_PF_NFT_FILE:-${SOCKET_DIR}/pf.nft}"
PF_STATE_FILE="${MINIGATE_PF_STATE_FILE:-${SOCKET_DIR}/pf.state}"
GEO_DIR="${MINIGATE_GEO_DIR:-/usr/lib/minigate/geo}"
MIME_TYPES="${MINIGATE_MIME_TYPES:-/etc/nginx/mime.types}"
LOCK_FILE="${MINIGATE_PROXY_LOCK:-/var/lock/minigate-proxy.lock}"
STATUS_FILE="${MINIGATE_PROXY_STATUS:-/var/run/minigate/proxy.status}"
INIT_SCRIPT="${MINIGATE_INIT:-/etc/init.d/minigate}"
MIGRATE_SCRIPT="${MINIGATE_MIGRATE_SCRIPT:-/usr/lib/minigate/migrate.sh}"
ACME_SCRIPT="${MINIGATE_ACME_SCRIPT:-/usr/lib/minigate/acme.sh}"
# 每次生成使用独立临时目录记录端口、默认站点、去重 geo 集合和通配符设置，结束后删除
GEN_TMP=""
SITE_INDEX=0
GEN_UCI_DUMP=""
GEN_LOC_LOADED=0
GEN_LOC_SECS=""

# 单次生成期间批量缓存 minigate.global 常用项，避免站点循环反复 fork uci
GLOBAL_CACHE_LOADED=0
GLOBAL_ENABLED=""
GLOBAL_IPV6_LISTEN="0"
GLOBAL_HTTP_REDIRECT="0"
GLOBAL_ACCESS_ENABLED="0"
GLOBAL_ACCESS_REGIONS=""
GLOBAL_ACCESS_WHITELIST=""
GLOBAL_LAN_DNS="0"
GLOBAL_LAN_IP=""
GLOBAL_LAN_IP6=""
GLOBAL_DEFAULT_MAX_BODY=""
GLOBAL_DEFAULT_READ_TIMEOUT=""
GLOBAL_WORKER_PROCESSES=""

# 当前站点渲染上下文（由 add_site 填充；直接调用 write_server 时回退默认值）
SITE_SEC=""
SITE_ALIASES=""
SITE_SCHEME="http"
SITE_SSL_VERIFY="0"
SITE_SNI=""
SITE_CERT_MODE="auto"
SITE_CERT_ID=""
SITE_CERT_DIR=""
SITE_CERT_ENV=""
SITE_HSTS="0"
SITE_ACCESS_MODE="inherit"
SITE_GEO_VAR=""
SITE_ALLOW_VAR=""
SITE_DENY_VAR=""
SITE_MAX_BODY=""
SITE_CONNECT_TIMEOUT=""
SITE_READ_TIMEOUT=""
SITE_SEND_TIMEOUT=""
SITE_BUFFERING="0"
SITE_REQ_BUFFERING=""
SITE_AUTH_ENABLED="0"
SITE_AUTH_REALM="Restricted"
SITE_NOINDEX="0"
SITE_EXTRA_CONF="0"
SITE_REQ_HEADERS=""
SITE_RESP_HEADERS=""
SITE_LAN_DNS="inherit"
SITE_LEGACY_SUB="0"

reset_site_ctx() {
    SITE_SEC=""
    SITE_ALIASES=""
    SITE_SCHEME="http"
    SITE_SSL_VERIFY="0"
    SITE_SNI=""
    SITE_CERT_MODE="auto"
    SITE_CERT_ID=""
    SITE_CERT_DIR=""
    SITE_CERT_ENV=""
    SITE_HSTS="0"
    SITE_ACCESS_MODE="inherit"
    SITE_GEO_VAR=""
    SITE_ALLOW_VAR=""
    SITE_DENY_VAR=""
    SITE_MAX_BODY=""
    SITE_CONNECT_TIMEOUT=""
    SITE_READ_TIMEOUT=""
    SITE_SEND_TIMEOUT=""
    SITE_BUFFERING="0"
    SITE_REQ_BUFFERING=""
    SITE_AUTH_ENABLED="0"
    SITE_AUTH_REALM="Restricted"
    SITE_NOINDEX="0"
    SITE_EXTRA_CONF="0"
    SITE_REQ_HEADERS=""
    SITE_RESP_HEADERS=""
    SITE_LAN_DNS="inherit"
    SITE_LEGACY_SUB="0"
}

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [PROXY] $*" >> "$LOGFILE"; }

# 生成配置时的提示同时写日志，并在总览页显示
warn() {
    log "$*"
    if [ -n "$GEN_TMP" ]; then
        printf '%s\n' "$*" >> "$GEN_TMP/warnings"
    fi
}

# LuCI 保存、证书续期和更新可能同时触发生成；串行化，避免互相删除刚生成的文件。
lock_proxy() {
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || return 0
    exec 6>"$LOCK_FILE" 2>/dev/null || return 0
    flock -x 6
}

write_status() {
    local result="$1" message="$2" tmp
    mkdir -p "$(dirname "$STATUS_FILE")" 2>/dev/null || return 0
    tmp="${STATUS_FILE}.$$"
    {
        printf 'result=%s\n' "$result"
        printf 'time=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
        printf 'message=%s\n' "$message"
        if [ -n "$GEN_TMP" ] && [ -f "$GEN_TMP/warnings" ]; then
            sed 's/^/warning=/' "$GEN_TMP/warnings"
        fi
    } > "$tmp" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 0; }
    mv -f "$tmp" "$STATUS_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    return 0
}

# === 通用校验与解析辅助 ===

json_escape() {
    printf '%s' "$1" | awk '
        BEGIN { ORS = "" }
        {
            if (NR > 1) printf "\\n"
            gsub(/\\/, "\\\\")
            gsub(/"/, "\\\"")
            gsub(/\r/, "\\r")
            gsub(/\t/, "\\t")
            printf "%s", $0
        }
    '
}

lower_str() {
    printf '%s' "$1" | tr 'A-Z' 'a-z'
}

is_safe_id() {
    case "$1" in
        ''|*[!A-Za-z0-9_-]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

is_valid_domain() {
    local d="$1"
    [ -n "$d" ] || return 1
    case "$d" in
        \*.*) d="${d#\*.}" ;;
    esac
    printf '%s\n' "$d" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
}

is_concrete_domain() {
    printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$'
}

is_ipv4() {
    printf '%s\n' "$1" | awk -F. '
        NF != 4 { exit 1 }
        { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }
    '
}

is_ipv6() {
    case "$1" in
        *:*)
            case "$1" in *[!0-9a-fA-F:]*) return 1 ;; esac
            [ "${#1}" -le 39 ] && return 0
            ;;
    esac
    return 1
}

is_valid_cidr_or_ip() {
    local val="$1" addr mask
    [ -n "$val" ] || return 1
    case "$val" in
        */*)
            addr="${val%/*}"
            mask="${val#*/}"
            case "$mask" in ''|*[!0-9]*) return 1 ;; esac
            if is_ipv4 "$addr"; then
                [ "$mask" -ge 0 ] && [ "$mask" -le 32 ]
                return $?
            elif is_ipv6 "$addr"; then
                [ "$mask" -ge 0 ] && [ "$mask" -le 128 ]
                return $?
            fi
            return 1
            ;;
        *)
            is_ipv4 "$val" || is_ipv6 "$val"
            return $?
            ;;
    esac
}

is_valid_target_addr() {
    local addr="$1" inner
    [ -n "$addr" ] || return 1
    case "$addr" in
        \[*\])
            inner="${addr#\[}"
            inner="${inner%\]}"
            is_ipv6 "$inner"
            return $?
            ;;
        *:*)
            is_ipv6 "$addr"
            return $?
            ;;
        *[!0-9.]*)
            printf '%s\n' "$addr" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
            return $?
            ;;
        *)
            is_ipv4 "$addr"
            return $?
            ;;
    esac
}

is_valid_size() {
    case "$1" in
        0) return 0 ;;
        *) printf '%s\n' "$1" | grep -Eq '^[0-9]+[kKmMgG]?$' ;;
    esac
}

normalize_timeout() {
    local v="$1"
    [ -n "$v" ] || return 1
    if printf '%s\n' "$v" | grep -Eq '^[0-9]+$'; then
        [ "$v" -gt 0 ] || return 1
        echo "${v}s"
        return 0
    fi
    if printf '%s\n' "$v" | grep -Eq '^[0-9]+[smh]$'; then
        echo "$v"
        return 0
    fi
    return 1
}

# 解析 uci list 原始文本：兼容 OpenWrt 单引号空格分隔（'a b' 'c'）与测试桩换行/空格输出
parse_uci_list() {
    local raw="$1"
    [ -n "$raw" ] || return 0
    printf '%s\n' "$raw" | awk '
        {
            s = $0
            if (index(s, "\047") > 0) {
                while (length(s) > 0) {
                    sub(/^[[:space:]]+/, "", s)
                    if (length(s) == 0) break
                    if (substr(s, 1, 1) == "\047") {
                        s = substr(s, 2)
                        p = index(s, "\047")
                        if (p == 0) { print s; break }
                        print substr(s, 1, p - 1)
                        s = substr(s, p + 1)
                    } else {
                        if (match(s, /[[:space:]]/)) {
                            print substr(s, 1, RSTART - 1)
                            s = substr(s, RSTART + 1)
                        } else {
                            print s
                            break
                        }
                    }
                }
            } else {
                # 含冒号（如 Header: value）且未加引号时，按整行保留
                if (index(s, ":") > 0 && s ~ /^[A-Za-z0-9_-]+[[:space:]]*:/) {
                    print s
                } else {
                    n = split(s, arr, /[[:space:]]+/)
                    for (i = 1; i <= n; i++) if (arr[i] != "") print arr[i]
                }
            }
        }
    '
}

uci_tokens_from_raw() {
    [ -n "$1" ] || return 0
    parse_uci_list "$1" | tr '\n' ' ' | sed 's/[[:space:]]*$//'
}

uci_get_list() {
    local raw
    raw=$(uci -q get "$1" 2>/dev/null) || return 0
    parse_uci_list "$raw"
}

# 读取 UCI 列表为以空格分隔的纯 token（用于 IP、域名、地区码）
uci_get_tokens() {
    uci_get_list "$1" | tr '\n' ' ' | sed 's/[[:space:]]*$//'
}

# 一次性导出 UCI 快照供单次生成复用，避免各循环重复 fork uci
prepare_uci_dump() {
    [ -n "${GEN_TMP:-}" ] || return 0
    GEN_UCI_DUMP="${GEN_TMP}/uci.dump"
    uci -q show minigate 2>/dev/null > "$GEN_UCI_DUMP" || : > "$GEN_UCI_DUMP"
    GEN_LOC_SECS=$(grep '=proxy_location$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    GEN_LOC_LOADED=1
}

clear_uci_dump() {
    GEN_UCI_DUMP=""
    GEN_LOC_LOADED=0
    GEN_LOC_SECS=""
}

# 按字面量前缀从 uci.dump 提取单个 section 的所有项到临时文件（兼容 @proxy[0] 等匿名段）
extract_section_dump() {
    local sec="$1" out="$2"
    [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ] || return 1
    awk -v pfx="minigate.${sec}." 'index($0, pfx) == 1' "$GEN_UCI_DUMP" > "$out"
}

# 解析入口端口到 ${GEN_TMP}/listeners/<id>：enabled|port|ssl|redirect|http2|ipv6
load_listener_map() {
    local secs sec sfile line rest key val pfx
    local enabled name port ssl redirect http2 ipv6
    [ -n "${GEN_TMP:-}" ] || return 0
    local ldir="${GEN_TMP}/listeners"
    rm -rf "$ldir"
    mkdir -p "$ldir"
    [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ] || return 0
    secs=$(grep '=listener$' "$GEN_UCI_DUMP" 2>/dev/null | cut -d. -f2 | cut -d= -f1)
    for sec in $secs; do
        enabled="1"; name=""; port=""; ssl="1"; redirect="0"; http2="inherit"; ipv6="inherit"
        sfile="${GEN_TMP}/listener.tmp"
        extract_section_dump "$sec" "$sfile" || continue
        pfx="minigate.${sec}."
        while IFS= read -r line; do
            rest="${line#"$pfx"}"
            [ "$rest" != "$line" ] || continue
            key="${rest%%=*}"
            val="${rest#*=}"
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
                port) port="$val" ;;
                ssl) ssl="$val" ;;
                http_redirect) redirect="$val" ;;
                http2) http2="$val" ;;
                ipv6) ipv6="$val" ;;
            esac
        done < "$sfile"
        [ "$enabled" = "1" ] || enabled="0"
        [ "$ssl" = "1" ] || ssl="0"
        [ "$ssl" = "1" ] || redirect="0"
        [ "$redirect" = "1" ] || redirect="0"
        case "$http2" in 0|1|inherit) ;; *) http2="inherit" ;; esac
        case "$ipv6" in 0|1|inherit) ;; *) ipv6="inherit" ;; esac
        is_safe_id "$sec" || continue
        [ -n "$port" ] || continue
        printf '%s|%s|%s|%s|%s|%s\n' "$enabled" "$port" "$ssl" "$redirect" "$http2" "$ipv6" > "${ldir}/${sec}"
    done
}

get_listener_meta() {
    local lid="$1" f
    is_safe_id "$lid" || return 1
    f="${GEN_TMP}/listeners/${lid}"
    [ -f "$f" ] || return 1
    cat "$f"
}

# 若存在未迁移的 v1 配置且迁移脚本可执行，先执行幂等迁移（避免在持锁后递归调用）
maybe_migrate() {
    [ "${MINIGATE_IN_MIGRATE:-0}" = "1" ] && return 0
    [ -x "$MIGRATE_SCRIPT" ] || return 0
    local ver
    ver=$(uci -q get minigate.global.schema_version 2>/dev/null)
    case "$ver" in ''|*[!0-9]*) ver=0 ;; esac
    if [ "$ver" -lt 2 ]; then
        if uci -q show minigate 2>/dev/null | grep -Eq '=(proxy_wildcard|subproxy)$'; then
            log "检测到旧版配置（schema_version=${ver}），执行自动迁移"
            MINIGATE_IN_MIGRATE=1 MINIGATE_MIGRATE_SKIP_PREPARE=1 /bin/sh "$MIGRATE_SCRIPT" >/dev/null 2>&1 || \
                log "自动迁移失败，继续以兼容模式解析配置"
        fi
    fi
    return 0
}

# === 全局配置读取与批量缓存 ===

reset_global_cache() {
    GLOBAL_CACHE_LOADED=0
    GLOBAL_ENABLED=""
    GLOBAL_IPV6_LISTEN="0"
    GLOBAL_HTTP_REDIRECT="0"
    GLOBAL_ACCESS_ENABLED="0"
    GLOBAL_ACCESS_REGIONS=""
    GLOBAL_ACCESS_WHITELIST=""
    GLOBAL_LAN_DNS="0"
    GLOBAL_LAN_IP=""
    GLOBAL_LAN_IP6=""
    GLOBAL_DEFAULT_MAX_BODY=""
    GLOBAL_DEFAULT_READ_TIMEOUT=""
    GLOBAL_WORKER_PROCESSES=""
}

load_global_cache() {
    local has_show=0 raw="" line rest key val
    reset_global_cache

    if [ -n "${GEN_UCI_DUMP:-}" ] && [ -f "$GEN_UCI_DUMP" ]; then
        if grep -q '^minigate\.global' "$GEN_UCI_DUMP" 2>/dev/null; then
            has_show=1
            raw=$(grep '^minigate\.global\.' "$GEN_UCI_DUMP" 2>/dev/null || true)
        fi
    else
        raw=$(uci -q show minigate.global 2>/dev/null || true)
        case "$raw" in
            *minigate.global*) has_show=1 ;;
        esac
    fi

    if [ "$has_show" = "1" ]; then
        if [ -n "$raw" ]; then
            while IFS= read -r line; do
                case "$line" in
                    minigate.global.*=*)
                        rest="${line#minigate.global.}"
                        key="${rest%%=*}"
                        val="${rest#*=}"
                        case "$key" in
                            access_regions)
                                GLOBAL_ACCESS_REGIONS=$(uci_tokens_from_raw "$val")
                                continue
                                ;;
                            access_whitelist)
                                GLOBAL_ACCESS_WHITELIST=$(uci_tokens_from_raw "$val")
                                continue
                                ;;
                        esac
                        case "$val" in
                            *"'\''"*)
                                val=$(uci -q get "minigate.global.${key}" 2>/dev/null || true)
                                ;;
                            \'*\')
                                val="${val#\'}"
                                val="${val%\'}"
                                ;;
                        esac
                        case "$key" in
                            enabled) GLOBAL_ENABLED="$val" ;;
                            ipv6_listen) GLOBAL_IPV6_LISTEN="${val:-0}" ;;
                            http_redirect) GLOBAL_HTTP_REDIRECT="${val:-0}" ;;
                            access_enabled) GLOBAL_ACCESS_ENABLED="${val:-0}" ;;
                            lan_dns) GLOBAL_LAN_DNS="${val:-0}" ;;
                            lan_ip) GLOBAL_LAN_IP="$val" ;;
                            lan_ip6) GLOBAL_LAN_IP6="$val" ;;
                            default_max_body_size) GLOBAL_DEFAULT_MAX_BODY="$val" ;;
                            default_read_timeout) GLOBAL_DEFAULT_READ_TIMEOUT="$val" ;;
                            worker_processes) GLOBAL_WORKER_PROCESSES="$val" ;;
                        esac
                        ;;
                esac
            done <<EOF
$raw
EOF
        fi
    else
        # 兼容仅桩化 uci get 而未实现 uci show 的测试环境
        GLOBAL_ENABLED=$(uci -q get minigate.global.enabled 2>/dev/null || true)
        GLOBAL_IPV6_LISTEN=$(uci -q get minigate.global.ipv6_listen 2>/dev/null || true)
        GLOBAL_IPV6_LISTEN="${GLOBAL_IPV6_LISTEN:-0}"
        GLOBAL_HTTP_REDIRECT=$(uci -q get minigate.global.http_redirect 2>/dev/null || true)
        GLOBAL_HTTP_REDIRECT="${GLOBAL_HTTP_REDIRECT:-0}"
        GLOBAL_ACCESS_ENABLED=$(uci -q get minigate.global.access_enabled 2>/dev/null || true)
        GLOBAL_ACCESS_ENABLED="${GLOBAL_ACCESS_ENABLED:-0}"
        GLOBAL_ACCESS_REGIONS=$(uci_get_tokens minigate.global.access_regions)
        GLOBAL_ACCESS_WHITELIST=$(uci_get_tokens minigate.global.access_whitelist)
        GLOBAL_LAN_DNS=$(uci -q get minigate.global.lan_dns 2>/dev/null || true)
        GLOBAL_LAN_DNS="${GLOBAL_LAN_DNS:-0}"
        GLOBAL_LAN_IP=$(uci -q get minigate.global.lan_ip 2>/dev/null || true)
        GLOBAL_LAN_IP6=$(uci -q get minigate.global.lan_ip6 2>/dev/null || true)
        GLOBAL_DEFAULT_MAX_BODY=$(uci -q get minigate.global.default_max_body_size 2>/dev/null || true)
        GLOBAL_DEFAULT_READ_TIMEOUT=$(uci -q get minigate.global.default_read_timeout 2>/dev/null || true)
        GLOBAL_WORKER_PROCESSES=$(uci -q get minigate.global.worker_processes 2>/dev/null || true)
    fi
    GLOBAL_CACHE_LOADED=1
}

get_ipv6_listen() {
    local v6
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        echo "${GLOBAL_IPV6_LISTEN:-0}"
        return 0
    fi
    v6=$(uci -q get minigate.global.ipv6_listen 2>/dev/null)
    echo "${v6:-0}"
}

get_http_redirect() {
    local enabled
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        echo "${GLOBAL_HTTP_REDIRECT:-0}"
        return 0
    fi
    enabled=$(uci -q get minigate.global.http_redirect 2>/dev/null)
    echo "${enabled:-0}"
}

get_default_max_body() {
    local v
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        v="$GLOBAL_DEFAULT_MAX_BODY"
    else
        v=$(uci -q get minigate.global.default_max_body_size 2>/dev/null)
    fi
    if [ -n "$v" ] && is_valid_size "$v"; then
        echo "$v"
    else
        echo "100m"
    fi
}

get_default_read_timeout() {
    local v norm
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        v="$GLOBAL_DEFAULT_READ_TIMEOUT"
    else
        v=$(uci -q get minigate.global.default_read_timeout 2>/dev/null)
    fi
    if norm=$(normalize_timeout "$v" 2>/dev/null); then
        echo "$norm"
    else
        echo "300s"
    fi
}

get_worker_processes() {
    local v
    if [ "${GLOBAL_CACHE_LOADED:-0}" = "1" ]; then
        v="$GLOBAL_WORKER_PROCESSES"
    else
        v=$(uci -q get minigate.global.worker_processes 2>/dev/null)
    fi
    case "$v" in
        auto|[1-8]) echo "$v" ;;
        *) echo "1" ;;
    esac
}

# === 证书缓存与真实 SAN（RFC 6125）匹配 ===

# 解析单个证书目录元数据，输出 TSV：cert_id\tprod|staging\texpires_epoch\tsan_csv\tcert_dir
inspect_cert_dir() {
    local cid="$1" dir="$2" cert env="prod" exp="0" sans="" enddate
    cert="${dir}/fullchain.pem"
    [ -f "$cert" ] && [ -f "${dir}/key.pem" ] || return 1

    if command -v openssl >/dev/null 2>&1; then
        local issuer
        issuer=$(openssl x509 -in "$cert" -noout -issuer 2>/dev/null)
        if printf '%s' "$issuer" | grep -qiE 'staging|fake'; then
            env="staging"
        fi
        enddate=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
        if [ -n "$enddate" ]; then
            exp=$(date -u -d "$enddate" +%s 2>/dev/null || echo 0)
            case "$exp" in ''|*[!0-9]*) exp=0 ;; esac
        fi
        sans=$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null | \
            tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | tr -d ' \r' | tr 'A-Z' 'a-z' | \
            awk '!seen[$0]++' | paste -sd, - 2>/dev/null)
        if [ -z "$sans" ]; then
            sans=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | \
                grep -oE 'DNS:[^,[:space:]]+' | sed 's/^DNS://' | tr 'A-Z' 'a-z' | \
                awk '!seen[$0]++' | paste -sd, - 2>/dev/null)
        fi
        if [ -z "$sans" ]; then
            local cn
            cn=$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | \
                sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | tr -d ' \r' | tr 'A-Z' 'a-z')
            [ -n "$cn" ] && sans="$cn"
        fi
    fi

    # 测试桩中 openssl 可能为空操作；回退目录名推断以兼容旧测试
    if [ -z "$sans" ]; then
        sans=$(printf '%s' "$cid" | sed 's/^_wildcard_\./*./' | tr 'A-Z' 'a-z')
    fi

    printf '%s\t%s\t%s\t%s\t%s\n' "$cid" "$env" "$exp" "$sans" "$dir"
}

# 获取可用的证书缓存文件路径；优先读 certs.cache，否则尝试 acme.sh refresh_cache，再回退目录扫描
get_certs_cache_file() {
    if [ -f "$CERTS_CACHE" ]; then
        echo "$CERTS_CACHE"
        return 0
    fi
    if [ -x "$ACME_SCRIPT" ]; then
        MINIGATE_CERT_DIR="$CERT_DIR" MINIGATE_CERTS_CACHE="$CERTS_CACHE" \
            /bin/sh "$ACME_SCRIPT" refresh_cache >/dev/null 2>&1 || true
        if [ -f "$CERTS_CACHE" ]; then
            echo "$CERTS_CACHE"
            return 0
        fi
    fi
    local tmp_cache=""
    if [ -n "$GEN_TMP" ]; then
        tmp_cache="${GEN_TMP}/certs.cache"
        [ -f "$tmp_cache" ] && { echo "$tmp_cache"; return 0; }
    else
        return 1
    fi
    : > "$tmp_cache"
    [ -d "$CERT_DIR" ] || { echo "$tmp_cache"; return 0; }

    local d base target
    for d in "$CERT_DIR"/*; do
        [ -e "$d" ] || continue
        base=$(basename "$d")
        [ "$base" = "_default" ] && continue
        if [ -L "$d" ]; then
            target=$(readlink -f "$d" 2>/dev/null)
            [ -d "$target" ] || continue
            # 避免把旧版指向 _wildcard_ 的根域软链当作真实精确证书重复纳入
            case "$(basename "$target")" in
                _wildcard_.*) continue ;;
            esac
            d="$target"
        fi
        [ -d "$d" ] || continue
        inspect_cert_dir "$base" "$d" >> "$tmp_cache" 2>/dev/null || true
    done
    echo "$tmp_cache"
}

# 按 RFC 6125 判断域名是否匹配给定逗号分隔的 SAN 列表；返回 2=精确，1=一级通配符，0=不匹配
san_match_rank() {
    local domain="$1" san_csv="$2"
    awk -v dom="$(lower_str "$domain")" -v csv="$(lower_str "$san_csv")" '
        BEGIN {
            sub(/\.$/, "", dom)
            best = 0
            n = split(csv, arr, ",")
            for (i = 1; i <= n; i++) {
                s = arr[i]
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
                sub(/\.$/, "", s)
                if (s == "") continue
                if (s == dom) {
                    if (2 > best) best = 2
                } else if (substr(s, 1, 2) == "*.") {
                    base = substr(s, 3)
                    blen = length(base)
                    dlen = length(dom)
                    if (blen > 0 && dlen > blen + 1) {
                        suffix = substr(dom, dlen - blen)
                        if (suffix == "." base) {
                            prefix = substr(dom, 1, dlen - blen - 1)
                            if (prefix != "" && index(prefix, ".") == 0) {
                                if (1 > best) best = 1
                            }
                        }
                    }
                }
            }
            print best
        }
    '
}

# 匹配证书：match_cert <domain> [cert_mode] [cert_id]
# 成功输出 TSV：cert_dir\tenv\tcert_id\tmatch_type\texpires_epoch
match_cert() {
    local domain="$1" mode="${2:-auto}" cid="${3:-}" cache_file own_cache=""
    domain=$(lower_str "$domain")
    cache_file=$(get_certs_cache_file)
    if [ -z "$cache_file" ]; then
        own_cache=$(mktemp "${TMPDIR:-/tmp}/minigate-cc.XXXXXX") || return 1
        local prev_gen="$GEN_TMP"
        GEN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/minigate-ccdir.XXXXXX") || { rm -f "$own_cache"; return 1; }
        cache_file=$(get_certs_cache_file)
        cp "$cache_file" "$own_cache" 2>/dev/null || : > "$own_cache"
        rm -rf "$GEN_TMP"
        GEN_TMP="$prev_gen"
        cache_file="$own_cache"
    fi

    if [ "$mode" = "manual" ] && [ -n "$cid" ]; then
        local row c_id c_env c_exp c_san c_dir rank mtype
        row=$(awk -F'\t' -v id="$cid" '$1 == id { print; exit }' "$cache_file" 2>/dev/null)
        if [ -n "$row" ]; then
            c_id=$(printf '%s' "$row" | cut -f1)
            c_env=$(printf '%s' "$row" | cut -f2)
            c_exp=$(printf '%s' "$row" | cut -f3)
            c_san=$(printf '%s' "$row" | cut -f4)
            c_dir=$(printf '%s' "$row" | cut -f5)
            if [ -f "${c_dir}/fullchain.pem" ] && [ -f "${c_dir}/key.pem" ]; then
                rank=$(san_match_rank "$domain" "$c_san")
                if [ "$rank" -gt 0 ]; then
                    mtype="manual"
                else
                    mtype="manual_mismatch"
                fi
                [ -n "$own_cache" ] && rm -f "$own_cache"
                printf '%s\t%s\t%s\t%s\t%s\n' "$c_dir" "${c_env:-prod}" "$c_id" "$mtype" "${c_exp:-0}"
                return 0
            fi
        fi
        # 回退直接检查 cert_dir 或 UCI cert 段
        local udir=""
        if is_safe_id "$cid"; then
            udir=$(uci -q get "minigate.${cid}.cert_dir" 2>/dev/null)
        fi
        [ -n "$udir" ] || udir="${CERT_DIR}/${cid}"
        if [ -f "${udir}/fullchain.pem" ] && [ -f "${udir}/key.pem" ]; then
            row=$(inspect_cert_dir "$cid" "$udir")
            c_env=$(printf '%s' "$row" | cut -f2)
            c_exp=$(printf '%s' "$row" | cut -f3)
            c_san=$(printf '%s' "$row" | cut -f4)
            rank=$(san_match_rank "$domain" "$c_san")
            [ "$rank" -gt 0 ] && mtype="manual" || mtype="manual_mismatch"
            [ -n "$own_cache" ] && rm -f "$own_cache"
            printf '%s\t%s\t%s\t%s\t%s\n' "$udir" "${c_env:-prod}" "$cid" "$mtype" "${c_exp:-0}"
            return 0
        fi
        [ -n "$own_cache" ] && rm -f "$own_cache"
        return 1
    fi

    # auto 模式：从缓存中按 RFC 6125 排序选出最优有效证书
    # 优先级：精确 SAN (2) > 一级通配符 *.base SAN (1)；同级 prod (1) > staging (0)；同级到期时间更晚
    local best_line="" best_rank=0 best_env=0 best_exp=-1
    local line c_id c_env c_exp c_san c_dir rank erank mtype
    while IFS="$(printf '\t')" read -r c_id c_env c_exp c_san c_dir; do
        [ -n "$c_dir" ] || continue
        [ -f "${c_dir}/fullchain.pem" ] && [ -f "${c_dir}/key.pem" ] || continue
        rank=$(san_match_rank "$domain" "$c_san")
        [ "$rank" -gt 0 ] || continue
        [ "$c_env" = "staging" ] && erank=0 || erank=1
        case "$c_exp" in ''|*[!0-9]*) c_exp=0 ;; esac
        if [ "$rank" -gt "$best_rank" ] || \
           { [ "$rank" -eq "$best_rank" ] && [ "$erank" -gt "$best_env" ]; } || \
           { [ "$rank" -eq "$best_rank" ] && [ "$erank" -eq "$best_env" ] && [ "$c_exp" -gt "$best_exp" ]; }; then
            best_rank="$rank"
            best_env="$erank"
            best_exp="$c_exp"
            [ "$rank" -eq 2 ] && mtype="exact" || mtype="wildcard"
            best_line=$(printf '%s\t%s\t%s\t%s\t%s' "$c_dir" "${c_env:-prod}" "$c_id" "$mtype" "$c_exp")
        fi
    done < "$cache_file"

    [ -n "$own_cache" ] && rm -f "$own_cache"
    if [ -n "$best_line" ]; then
        printf '%s\n' "$best_line"
        return 0
    fi
    return 1
}

# 向后兼容辅助：仅输出证书目录
find_cert() {
    local res
    res=$(match_cert "$1" auto "") || return 1
    printf '%s\n' "$res" | cut -f1
}

# nginx 1.25.1 起才支持独立的 http2 on; 指令（OpenWrt 23.05 的 nginx 1.25.0 仍需 listen ... http2）
check_h2() {
    local v major minor patch rest
    v=$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    major=${v%%.*}
    rest=${v#*.}
    minor=${rest%%.*}
    case "$rest" in
        *.*) patch=${rest#*.} ;;
        *) patch=0 ;;
    esac
    case "$major" in ''|*[!0-9]*) major=0 ;; esac
    case "$minor" in ''|*[!0-9]*) minor=0 ;; esac
    case "$patch" in ''|*[!0-9]*) patch=0 ;; esac
    if [ "$major" -gt 1 ] || \
       { [ "$major" = "1" ] && [ "$minor" -gt 25 ]; } || \
       { [ "$major" = "1" ] && [ "$minor" = "25" ] && [ "$patch" -ge 1 ]; }; then
        echo "new"
    else
        echo "old"
    fi
}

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
}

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
    if ! is_valid_port "$lport" || ! is_valid_port "$tport"; then
        warn "跳过 ${domain}：监听端口或上游端口无效"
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
        local enabled="" domain="" lport="" taddr="" tport="" ssl="" raw_redir="" site_redir h2="" ws=""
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
                ssl) ssl="$val" ;;
                http2) h2="$val" ;;
                websocket) ws="$val" ;;
                http_redirect) raw_redir="$val" ;;
                listener) listener_ref="$val" ;;
            esac
        done < "$sec_file"
        [ "$enabled" = "1" ] || continue
        [ -z "$domain" ] || [ -z "$taddr" ] && continue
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

if [ "${MINIGATE_PROXY_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

case "$1" in
    prepare) maybe_migrate; lock_proxy; prepare_config ;;
    start) maybe_migrate; do_start ;;
    run) do_run ;;
    reload) maybe_migrate; do_reload ;;
    hup) do_hup ;;
    stop) do_stop ;;
    status) do_status ;;
    trim-logs) trim_logs ;;
    lan-dns|sync-lan-dns) sync_lan_hosts ;;
    validate) do_validate ;;
    probe) shift; do_probe "$@" ;;
    preview) do_preview "${2:-}" ;;
    test) do_test ;;
    cert-match) do_cert_match "${2:-}" "${3:-auto}" "${4:-}" ;;
    port-occupant) shift; do_port_occupant "${1:-}" ;;
    *) echo "用法: $0 {prepare|start|run|reload|hup|stop|status|trim-logs|sync-lan-dns|validate|probe|preview|test|cert-match|port-occupant}" ;;
esac
