#!/bin/sh
# MiniGate Proxy Engine Module: common.sh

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

