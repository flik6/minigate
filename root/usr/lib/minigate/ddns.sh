#!/bin/sh
# MiniGate 动态 DNS v2 引擎
# 支持多服务商驱动、A/AAAA/双栈/CNAME/TXT、IPv4/IPv6 来源解耦、LAN IPv6 前缀+后缀/MAC、即时探测与事件通知

MINIGATE_LIB_DIR="${MINIGATE_LIB_DIR:-/usr/lib/minigate}"
MINIGATE_PROVIDERS_DIR="${MINIGATE_PROVIDERS_DIR:-${MINIGATE_LIB_DIR}/providers}"
NOTIFY_SCRIPT="${MINIGATE_NOTIFY_SCRIPT:-${MINIGATE_LIB_DIR}/notify.sh}"
LOGFILE="${MINIGATE_DDNS_LOG:-/var/log/minigate-ddns.log}"
HISTORY_DIR="${MINIGATE_HISTORY_DIR:-/etc/minigate/ddns-history}"
HISTORY_WINDOW="${MINIGATE_HISTORY_WINDOW:-86400}"
CACHE_DIR="${MINIGATE_CACHE_DIR:-/tmp}"
SINGBOX_CONFIG="${MINIGATE_SINGBOX_CONFIG:-/opt/open-box/etc/config.json}"
CLASH_API_URL="${MINIGATE_CLASH_API_URL:-http://127.0.0.1:9095}"
LOCK_FILE="${MINIGATE_DDNS_LOCK:-/var/lock/minigate-ddns.lock}"
# 运行状态只放内存，不写 /etc/config：避免每次检查都提交配置、备份里混入运行数据
STATE_DIR="${MINIGATE_DDNS_STATE_DIR:-/var/run/minigate/ddns}"

if [ -r "${MINIGATE_PROVIDERS_DIR}/common.sh" ]; then
    MINIGATE_PROVIDER_LIBRARY_ONLY=1 . "${MINIGATE_PROVIDERS_DIR}/common.sh"
fi

log() {
    mkdir -p "$(dirname "$LOGFILE")" 2>/dev/null || true
    echo "$(date '+%Y-%m-%d %H:%M:%S') [DDNS] $*" >> "$LOGFILE"
}

trim_log() {
    [ -f "$LOGFILE" ] && [ "$(wc -l < "$LOGFILE")" -gt 300 ] && {
        tail -n 150 "$LOGFILE" > "${LOGFILE}.tmp.$$" && mv -f "${LOGFILE}.tmp.$$" "$LOGFILE"
    }
}

# 定时、保存页面和手动同步可能同时运行，串行化避免重复创建 DNS 记录。
# 定时检查遇到正在运行的同步直接跳过，强制同步排队等待。
lock_ddns() {
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null
    touch "$LOCK_FILE" 2>/dev/null || return 0
    exec 7>"$LOCK_FILE"
    if [ "$1" = "wait" ]; then
        flock -x 7
    else
        flock -n 7
    fi
}

state_key() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9_-' '_'
}

state_value() {
    sed -n "s/^$2=//p" "$1" 2>/dev/null | head -1
}

# write_state <key> <status> <message> <ip4> <ip6> <updated> <next> [fail_count] [domain] [value]
write_state() {
    local key file tmp ip ip6 fail_count domain val
    key=$(state_key "$1")
    [ -n "$key" ] || return 0
    mkdir -p "$STATE_DIR" 2>/dev/null || return 0
    file="${STATE_DIR}/${key}.state"
    tmp="${file}.$$"
    ip="$4"; ip6="$5"
    fail_count="${8:-}"
    domain="${9:-}"
    val="${10:-}"
    [ -n "$ip" ] || ip=$(state_value "$file" ip)
    [ -n "$ip6" ] || ip6=$(state_value "$file" ip6)
    [ -n "$fail_count" ] || fail_count=$(state_value "$file" fail_count)
    [ -n "$fail_count" ] || fail_count="0"
    [ -n "$domain" ] || domain=$(state_value "$file" domain)
    [ -n "$val" ] || val=$(state_value "$file" value)
    {
        printf 'status=%s\n' "$2"
        printf 'message=%s\n' "$3"
        printf 'ip=%s\n' "$ip"
        printf 'ip6=%s\n' "$ip6"
        printf 'value=%s\n' "$val"
        printf 'domain=%s\n' "$domain"
        printf 'updated=%s\n' "$6"
        printf 'next=%s\n' "$7"
        printf 'fail_count=%s\n' "$fail_count"
    } > "$tmp" && mv -f "$tmp" "$file"
}

mark_stopped() {
    local sec domain file
    for sec in $(uci -q -X show minigate | grep '=ddns$' | cut -d. -f2 | cut -d= -f1); do
        domain=$(uci -q get "minigate.${sec}.domain")
        [ -n "$domain" ] || continue
        file="${STATE_DIR}/$(state_key "$sec").state"
        write_state "$sec" stopped "已停止" "" "" "$(state_value "$file" updated)" "" "" "$domain"
    done
}

# IPv4 格式校验（允许内网地址时仅校验合法性）
is_valid_ipv4() {
    printf '%s\n' "$1" | awk -F. '
        NF != 4 { exit 1 }
        {
            for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i + 0 > 255) exit 1
        }'
}

# 只接受公网地址：软路由在上级路由 NAT 之后时，网卡上是内网地址，默认不能推到公网 DNS
is_public_ipv4() {
    printf '%s\n' "$1" | awk -F. '
        NF != 4 { exit 1 }
        {
            for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i + 0 > 255) exit 1
            a = $1 + 0; b = $2 + 0
            if (a == 0 || a == 10 || a == 127 || a >= 224) exit 1
            if (a == 100 && b >= 64 && b <= 127) exit 1
            if (a == 169 && b == 254) exit 1
            if (a == 172 && b >= 16 && b <= 31) exit 1
            if (a == 192 && b == 168) exit 1
            if (a == 198 && (b == 18 || b == 19)) exit 1
        }'
}

is_valid_ipv6() {
    case "$1" in
        ''|*[!0-9a-fA-F:]*) return 1 ;;
        *:*:*) return 0 ;;
    esac
    return 1
}

# 全球单播 2000::/3；排除 ULA、链路本地等
is_public_ipv6() {
    case "$1" in
        *[!0-9a-fA-F:]*) return 1 ;;
        [23][0-9a-fA-F]*:*) return 0 ;;
    esac
    return 1
}

# 禁止 TXT 记录覆盖 _acme-challenge.* 避免破坏证书签发
is_acme_challenge_domain() {
    local d
    d=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    case "$d" in
        _acme-challenge|_acme-challenge.*|*._acme-challenge.*) return 0 ;;
        *) return 1 ;;
    esac
}

history_now() {
    if [ -n "${MINIGATE_HISTORY_NOW:-}" ]; then
        printf '%s\n' "$MINIGATE_HISTORY_NOW"
    else
        date +%s
    fi
}

compact_history_file() {
    local file="$1" now="$2" cutoff tmp
    cutoff=$((now - HISTORY_WINDOW))
    tmp="${file}.tmp.$$"

    awk -F '\t' -v cutoff="$cutoff" '
        $1 ~ /^[0-9]+$/ && NF >= 2 {
            if ($1 < cutoff) {
                anchor = $0
                next
            }
            if (!emitted && anchor != "") {
                print anchor
                emitted = 1
            }
            print
            emitted = 1
        }
        END {
            if (!emitted && anchor != "") print anchor
        }
    ' "$file" > "$tmp" && chmod 600 "$tmp" 2>/dev/null && mv "$tmp" "$file"
}

record_ip_history_locked() {
    local file="$1" ip="$2" now="$3" last_ip
    if [ -f "$file" ]; then
        last_ip=$(awk -F '\t' 'NF >= 2 { value=$2 } END { print value }' "$file" 2>/dev/null)
    else
        last_ip=""
    fi
    [ "$last_ip" = "$ip" ] && return 0

    printf '%s\t%s\n' "$now" "$ip" >> "$file" || return 1
    chmod 600 "$file" 2>/dev/null || true
    compact_history_file "$file" "$now"
}

record_ip_history() {
    local section="$1" family="$2" ip="$3" safe_section file now last_ip
    case "$family" in ipv4|ipv6) ;; *) return 1 ;; esac
    [ -n "$ip" ] || return 1

    safe_section=$(printf '%s' "$section" | tr -c 'A-Za-z0-9_-' '_')
    [ -n "$safe_section" ] || return 1
    if [ ! -d "$HISTORY_DIR" ]; then
        mkdir -p "$HISTORY_DIR" || return 1
        chmod 700 "$HISTORY_DIR" 2>/dev/null || true
    fi
    file="${HISTORY_DIR}/${safe_section}.${family}.tsv"
    if [ -f "$file" ]; then
        last_ip=$(awk -F '\t' 'NF >= 2 { value=$2 } END { print value }' "$file" 2>/dev/null)
        [ "$last_ip" = "$ip" ] && return 0
    fi
    now=$(history_now)
    case "$now" in ''|*[!0-9]*) return 1 ;; esac

    if command -v flock >/dev/null 2>&1; then
        (
            umask 077
            exec 8>"${file}.lock"
            flock -x 8 || exit 1
            record_ip_history_locked "$file" "$ip" "$now"
        )
    else
        record_ip_history_locked "$file" "$ip" "$now"
    fi
}

# 只清运行中 DNS 缓存，不重启 sing-box、dnsmasq 或代理链路。
flush_singbox_dns_cache() {
    local secret http_code
    [ -r "$SINGBOX_CONFIG" ] || return 2
    command -v jsonfilter >/dev/null 2>&1 || return 2
    command -v curl >/dev/null 2>&1 || return 2

    secret=$(jsonfilter -i "$SINGBOX_CONFIG" -e '@.experimental.clash_api.secret' 2>/dev/null)
    if [ -n "$secret" ]; then
        http_code=$(printf 'Authorization: Bearer %s\n' "$secret" | \
            curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 1 --max-time 3 \
                -X POST -H @- "${CLASH_API_URL}/cache/dns/flush" 2>/dev/null)
    else
        http_code=$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 1 --max-time 3 \
            -X POST "${CLASH_API_URL}/cache/dns/flush" 2>/dev/null)
    fi
    case "$http_code" in 2??) return 0 ;; *) return 1 ;; esac
}

send_hup() {
    kill -HUP "$@"
}

flush_dnsmasq_cache() {
    local pids
    command -v pidof >/dev/null 2>&1 || return 2
    pids=$(pidof dnsmasq 2>/dev/null)
    [ -n "$pids" ] || return 2
    send_hup $pids >/dev/null 2>&1
}

refresh_local_dns_caches() {
    local domain="$1" result
    if flush_singbox_dns_cache; then
        log "$domain: sing-box DNS缓存已刷新"
    else
        result=$?
        [ "$result" = "2" ] || log "$domain: sing-box DNS缓存刷新失败（接口不可用）"
    fi

    if flush_dnsmasq_cache; then
        log "$domain: dnsmasq DNS缓存已刷新"
    else
        result=$?
        [ "$result" = "2" ] || log "$domain: dnsmasq DNS缓存刷新失败"
    fi
    return 0
}

# ====== IPv4 获取 ======
get_ip4_iface() {
    local iface="${1:-wan}" ip="" dev=""
    ip=$(ubus call "network.interface.${iface}" status 2>/dev/null | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null)
    [ -z "$ip" ] && ip=$(ifstatus "$iface" 2>/dev/null | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null)
    if [ -z "$ip" ] && command -v ip >/dev/null 2>&1; then
        dev=$(ubus call "network.interface.${iface}" status 2>/dev/null | jsonfilter -e '@.l3_device' 2>/dev/null)
        [ -n "$dev" ] || dev="$iface"
        ip=$(ip -4 addr show dev "$dev" scope global 2>/dev/null | awk '/inet / { sub(/\/.*/, "", $2); print $2; exit }')
    fi
    printf '%s\n' "$ip" | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
}

# 依次请求查询地址，取第一个有效 IPv4；HTTPS 优先，HTTP 仅作兜底
IP4_FALLBACK_URLS="https://ddns.oray.com/checkip https://api.ipify.org https://4.ipw.cn http://ip.3322.net http://members.3322.org/dyndns/getip http://ns1.dnspod.net:6666"

# 支持逗号或空格分隔的多 URL 列表；$2=strict(1) 时不自动追加内置回退列表（用于前端即时探测）
get_ip4_url() {
    local custom="$1" strict="${2:-0}" urls url ip=""
    urls=$(printf '%s' "$custom" | tr ',' ' ')
    if [ "$strict" != "1" ] || [ -z "$urls" ]; then
        urls="${urls} ${IP4_FALLBACK_URLS}"
    fi
    for url in $urls; do
        [ -n "$url" ] || continue
        ip=$(fetch_ip4 "$url")
        if [ -n "$ip" ]; then
            echo "$ip"
            return 0
        fi
    done
    echo ""
}

fetch_ip4() {
    local url="$1" ip candidate host port scheme resolved
    host=$(echo "$url" | sed -E 's|https?://||;s|/.*||;s|:.*||')
    port=$(echo "$url" | sed -E 's|https?://[^/:]*||' | grep -oE '^:[0-9]+' | tr -d ':')
    scheme="http"
    echo "$url" | grep -q '^https' && scheme="https"
    [ -z "$port" ] && { [ "$scheme" = "https" ] && port="443" || port="80"; }

    # 方法1: 直连
    for candidate in $(curl -4 -s --connect-timeout 3 --max-time 8 "$url" 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -3); do
        is_public_ipv4 "$candidate" && { echo "$candidate"; return 0; }
    done

    # 方法2: 用公共 DNS 解析后直连（绕过透明代理的 fake-ip 解析）
    resolved=$(nslookup "$host" 223.5.5.5 2>/dev/null | grep -A1 'Name:' | grep 'Address:' | head -1 | awk '{print $2}')
    is_public_ipv4 "$resolved" || return 0
    for candidate in $(curl -4 -s --connect-timeout 3 --max-time 8 --resolve "${host}:${port}:${resolved}" "$url" 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -3); do
        is_public_ipv4 "$candidate" && { echo "$candidate"; return 0; }
    done
    return 0
}

# ====== IPv6 获取 ======
IP6_FALLBACK_URLS="https://api6.ipify.org https://6.ipw.cn https://v6.ident.me https://ifconfig.co/ip"

get_ip6_iface() {
    local status ip iface="${1:-wan6}" allow_priv="${2:-0}" dev=""
    status=$(ubus call "network.interface.${iface}" status 2>/dev/null)
    [ -n "$status" ] || status=$(ifstatus "$iface" 2>/dev/null)
    # 取第一个全球单播地址（跳过 ULA、链路本地），没有时再看前缀分配给本机的地址
    for ip in $(printf '%s' "$status" | jsonfilter -e '@["ipv6-address"][*].address' 2>/dev/null) \
              $(printf '%s' "$status" | jsonfilter -e '@["ipv6-prefix-assignment"][*]["local-address"].address' 2>/dev/null); do
        if is_public_ipv6 "$ip"; then
            echo "$ip"
            return 0
        fi
        if [ "$allow_priv" = "1" ] && is_valid_ipv6 "$ip"; then
            echo "$ip"
            return 0
        fi
    done
    if command -v ip >/dev/null 2>&1; then
        dev=$(printf '%s' "$status" | jsonfilter -e '@.l3_device' 2>/dev/null)
        [ -n "$dev" ] || dev="$iface"
        for ip in $(ip -6 addr show dev "$dev" scope global 2>/dev/null | awk '/inet6 / { sub(/\/.*/, "", $2); print $2 }'); do
            if is_public_ipv6 "$ip" || { [ "$allow_priv" = "1" ] && is_valid_ipv6 "$ip"; }; then
                echo "$ip"
                return 0
            fi
        done
    fi
    echo ""
}

fetch_ip6() {
    local url="$1" ip="" host port scheme resolved
    host=$(echo "$url" | sed -E 's|https?://||;s|/.*||;s|:.*||')
    port=$(echo "$url" | sed -E 's|https?://[^/:]*||' | grep -oE '^:[0-9]+' | tr -d ':')
    scheme="http"
    echo "$url" | grep -q '^https' && scheme="https"
    [ -z "$port" ] && { [ "$scheme" = "https" ] && port="443" || port="80"; }

    ip=$(curl -6 -s --connect-timeout 5 --max-time 10 "$url" 2>/dev/null | grep -oE '([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}' | head -1)
    if [ -n "$ip" ] && is_public_ipv6 "$ip"; then
        echo "$ip"
        return 0
    fi

    # 公共 DNS 解析 AAAA 绕过透明代理
    resolved=$(nslookup "$host" 223.5.5.5 2>/dev/null | awk '/^Name:/{in_ans=1; next} in_ans && /Address:/ { for(i=2;i<=NF;i++) if ($i ~ /:/) { print $i; exit } }')
    if [ -n "$resolved" ] && is_valid_ipv6 "$resolved"; then
        ip=$(curl -6 -s --connect-timeout 5 --max-time 10 --resolve "${host}:${port}:[${resolved}]" "$url" 2>/dev/null | grep -oE '([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}' | head -1)
        if [ -n "$ip" ] && is_public_ipv6 "$ip"; then
            echo "$ip"
            return 0
        fi
    fi
    return 0
}

get_ip6_url() {
    local custom="$1" strict="${2:-0}" urls url ip=""
    urls=$(printf '%s' "$custom" | tr ',' ' ')
    if [ "$strict" != "1" ] || [ -z "$urls" ]; then
        urls="${urls} ${IP6_FALLBACK_URLS}"
    fi
    for url in $urls; do
        [ -n "$url" ] || continue
        ip=$(fetch_ip6 "$url")
        if [ -n "$ip" ]; then
            echo "$ip"
            return 0
        fi
    done
    echo ""
}

# 将 IPv6 前缀/掩码 与静态接口后缀（如 ::100 / ::1:2:3:4）合并为规范压缩 IPv6 地址（纯 POSIX awk）
combine_ipv6_prefix_suffix() {
    local prefix="$1" mask="${2:-64}" suffix="$3"
    MG_P="$prefix" MG_M="$mask" MG_S="$suffix" LC_ALL=C awk '
    function hex2dec(h,    i, c, v, n) {
        h = tolower(h)
        v = 0; n = length(h)
        for (i = 1; i <= n; i++) {
            c = substr(h, i, 1)
            v = v * 16 + index("0123456789abcdef", c) - 1
        }
        return v
    }
    function expand(addr, arr,    parts, left, right, nl, nr, i, k, fill) {
        for (i = 1; i <= 8; i++) arr[i] = 0
        if (addr == "" || addr == "::") return 1
        if (index(addr, "::") > 0) {
            split(addr, parts, "::")
            nl = (parts[1] == "") ? 0 : split(parts[1], left, ":")
            nr = (parts[2] == "") ? 0 : split(parts[2], right, ":")
            if (nl + nr > 8) return 0
            for (i = 1; i <= nl; i++) {
                if (left[i] !~ /^[0-9a-fA-F]{1,4}$/) return 0
                arr[i] = hex2dec(left[i])
            }
            fill = 8 - nl - nr
            for (i = 1; i <= nr; i++) {
                if (right[i] !~ /^[0-9a-fA-F]{1,4}$/) return 0
                arr[nl + fill + i] = hex2dec(right[i])
            }
            return 1
        } else {
            nl = split(addr, left, ":")
            if (nl > 8) return 0
            # 允许不带 :: 的短后缀如 100 或 1:2:3:4（自动右对齐到低位）
            k = 8 - nl
            for (i = 1; i <= nl; i++) {
                if (left[i] !~ /^[0-9a-fA-F]{1,4}$/) return 0
                arr[k + i] = hex2dec(left[i])
            }
            return 1
        }
    }
    function pow2(n,    r, i) { r = 1; for (i = 0; i < n; i++) r *= 2; return r }
    BEGIN {
        pstr = ENVIRON["MG_P"]
        sstr = ENVIRON["MG_S"]
        mask = ENVIRON["MG_M"] + 0
        if (mask < 16 || mask > 120) mask = 64
        if (!expand(pstr, p)) exit 1
        if (!expand(sstr, s)) exit 1
        for (g = 1; g <= 8; g++) {
            rem = mask - (g - 1) * 16
            if (rem >= 16) out[g] = p[g]
            else if (rem <= 0) out[g] = s[g]
            else {
                sh = pow2(16 - rem)
                out[g] = int(p[g] / sh) * sh + (s[g] % sh)
            }
        }
        # 查找最长连续 0 段以执行 RFC 5952 压缩
        best_s = 0; best_l = 0; cur_s = 0; cur_l = 0
        for (g = 1; g <= 8; g++) {
            if (out[g] == 0) {
                if (cur_l == 0) cur_s = g
                cur_l++
                if (cur_l > best_l) { best_s = cur_s; best_l = cur_l }
            } else {
                cur_l = 0
            }
        }
        if (best_l < 2) { best_s = 0; best_l = 0 }
        res = ""
        for (g = 1; g <= 8; g++) {
            if (best_l >= 2 && g == best_s) {
                res = res "::"
                g += best_l - 1
                continue
            }
            if (res != "" && substr(res, length(res), 1) != ":") res = res ":"
            res = res sprintf("%x", out[g])
        }
        printf "%s\n", res
        exit 0
    }'
}

# LAN IPv6 前缀 + 静态后缀 或 按 MAC 从 ip -6 neigh 提取全球单播 IPv6
get_ip6_lan_suffix() {
    local lan_iface="${1:-lan}" suffix="$2"
    [ -n "$suffix" ] || return 1

    # 判断是否为 MAC 地址（aa:bb:cc:dd:ee:ff 或 aa-bb-cc-dd-ee-ff）
    local mac_norm
    mac_norm=$(printf '%s' "$suffix" | tr 'A-F-' 'a-f:')
    if printf '%s\n' "$mac_norm" | grep -Eq '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$'; then
        command -v ip >/dev/null 2>&1 || return 1
        local status dev neigh_out ip_cand best="" fallback=""
        status=$(ubus call "network.interface.${lan_iface}" status 2>/dev/null)
        dev=$(printf '%s' "$status" | jsonfilter -e '@.l3_device' 2>/dev/null)
        if [ -n "$dev" ]; then
            neigh_out=$(ip -6 neigh show dev "$dev" 2>/dev/null)
        else
            neigh_out=$(ip -6 neigh show 2>/dev/null)
        fi
        # 优先选择 REACHABLE/STALE/DELAY/PROBE 的全球单播地址
        best=$(printf '%s\n' "$neigh_out" | awk -v mac="$mac_norm" '
            tolower($0) ~ ("lladdr " mac "($| )") && $1 ~ /^[23][0-9a-fA-F]*:/ && $NF != "FAILED" {
                print $1; exit
            }')
        if [ -n "$best" ] && is_public_ipv6 "$best"; then
            echo "$best"
            return 0
        fi
        fallback=$(printf '%s\n' "$neigh_out" | awk -v mac="$mac_norm" '
            tolower($0) ~ ("lladdr " mac "($| )") && $1 ~ /^[23][0-9a-fA-F]*:/ {
                print $1; exit
            }')
        if [ -n "$fallback" ] && is_public_ipv6 "$fallback"; then
            echo "$fallback"
            return 0
        fi
        return 1
    fi

    # 静态后缀模式：从 lan_iface 提取全球单播前缀和掩码
    local status addr mask i=0 dev prefix_found="" mask_found=""
    status=$(ubus call "network.interface.${lan_iface}" status 2>/dev/null)
    [ -n "$status" ] || status=$(ifstatus "$lan_iface" 2>/dev/null)

    while [ "$i" -lt 16 ]; do
        addr=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-prefix-assignment\"][${i}].address" 2>/dev/null)
        mask=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-prefix-assignment\"][${i}].mask" 2>/dev/null)
        [ -n "$addr" ] || break
        i=$((i + 1))
        if is_public_ipv6 "$addr"; then
            prefix_found="$addr"
            mask_found="${mask:-64}"
            break
        fi
    done

    if [ -z "$prefix_found" ]; then
        i=0
        while [ "$i" -lt 16 ]; do
            addr=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-address\"][${i}].address" 2>/dev/null)
            mask=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-address\"][${i}].mask" 2>/dev/null)
            [ -n "$addr" ] || break
            i=$((i + 1))
            if is_public_ipv6 "$addr"; then
                prefix_found="$addr"
                mask_found="${mask:-64}"
                break
            fi
        done
    fi

    if [ -z "$prefix_found" ] && command -v ip >/dev/null 2>&1; then
        dev=$(printf '%s' "$status" | jsonfilter -e '@.l3_device' 2>/dev/null)
        [ -n "$dev" ] || dev="$lan_iface"
        local line
        line=$(ip -6 addr show dev "$dev" scope global 2>/dev/null | awk '/inet6 [23]/ { print $2; exit }')
        if [ -n "$line" ]; then
            prefix_found="${line%%/*}"
            mask_found="${line#*/}"
        fi
    fi

    [ -n "$prefix_found" ] || return 1
    combine_ipv6_prefix_suffix "$prefix_found" "${mask_found:-64}" "$suffix"
}

# ====== 旧版 Cloudflare 兼容函数（兜底未迁移配置与向后兼容单测） ======
cf_api() {
    local token="$1"
    shift
    printf 'Authorization: Bearer %s\n' "$token" | \
        curl -s --connect-timeout 10 --max-time 20 -H @- -H "Content-Type: application/json" "$@" 2>/dev/null
}

cf_update() {
    local zone_id="$1" token="$2" domain="$3" ip="$4" record_type="$5"
    [ -z "$record_type" ] && record_type="A"
    local resp match_resp rids rid keep_id result changed=0
    resp=$(cf_api "$token" "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records?type=${record_type}&name=${domain}")
    result=$(echo "$resp" | jsonfilter -e '$.success' 2>/dev/null)
    [ "$result" = "true" ] || { echo "false"; return 1; }

    rids=$(echo "$resp" | jsonfilter -e '$.result[*].id' 2>/dev/null)
    if [ -n "$rids" ]; then
        match_resp=$(cf_api "$token" "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records?type=${record_type}&name=${domain}&content=${ip}")
        result=$(echo "$match_resp" | jsonfilter -e '$.success' 2>/dev/null)
        [ "$result" = "true" ] || { echo "false"; return 1; }
        keep_id=$(echo "$match_resp" | jsonfilter -e '$.result[0].id' 2>/dev/null)

        if [ -z "$keep_id" ]; then
            for rid in $rids; do keep_id="$rid"; break; done
            resp=$(cf_api "$token" -X PUT \
                -d "{\"type\":\"$record_type\",\"name\":\"$domain\",\"content\":\"$ip\",\"ttl\":120,\"proxied\":false}" \
                "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records/${keep_id}")
            result=$(echo "$resp" | jsonfilter -e '$.success' 2>/dev/null)
            [ "$result" = "true" ] || { echo "false"; return 1; }
            changed=1
        fi

        for rid in $rids; do
            [ "$rid" = "$keep_id" ] && continue
            resp=$(cf_api "$token" -X DELETE "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records/${rid}")
            result=$(echo "$resp" | jsonfilter -e '$.success' 2>/dev/null)
            [ "$result" = "true" ] || { echo "false"; return 1; }
            changed=1
        done
        [ "$changed" = "1" ] && echo "changed" || echo "unchanged"
    else
        resp=$(cf_api "$token" -X POST \
            -d "{\"type\":\"$record_type\",\"name\":\"$domain\",\"content\":\"$ip\",\"ttl\":120,\"proxied\":false}" \
            "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records")
        result=$(echo "$resp" | jsonfilter -e '$.success' 2>/dev/null)
        [ "$result" = "true" ] && echo "changed" || { echo "false"; return 1; }
    fi
}

# === 单次 uci show 缓存（减少单次运行中数十次 uci -q get fork；极简单测 mock 下自动回退 uci get） ===
UCI_CACHE_RAW=""
UCI_CACHE_LOADED=0
UCI_CACHE_HAS_OPTS=0

uci_cache_load() {
    [ "$UCI_CACHE_LOADED" = "1" ] && return 0
    UCI_CACHE_LOADED=1
    UCI_CACHE_RAW=$(uci -q -X show minigate 2>/dev/null || true)
    if printf '%s\n' "$UCI_CACHE_RAW" | grep -q '^minigate\.[^.=][^.=]*\.[^.=][^.=]*='; then
        UCI_CACHE_HAS_OPTS=1
    else
        UCI_CACHE_HAS_OPTS=0
    fi
}

ddns_uci_get() {
    local sec="$1" opt="$2"
    if [ "$UCI_CACHE_HAS_OPTS" = "1" ]; then
        printf '%s\n' "$UCI_CACHE_RAW" | awk -v key="minigate.${sec}.${opt}=" -v sq="'" '
            function unquote(v,   pat, pos, out) {
                if (length(v) >= 2 && substr(v, 1, 1) == sq && substr(v, length(v), 1) == sq) {
                    v = substr(v, 2, length(v) - 2)
                    pat = sq "\\" sq sq
                    out = ""
                    while ((pos = index(v, pat)) > 0) {
                        out = out substr(v, 1, pos - 1) sq
                        v = substr(v, pos + 4)
                    }
                    v = out v
                }
                return v
            }
            index($0, key) == 1 {
                print unquote(substr($0, length(key) + 1))
                exit 0
            }
        '
    else
        uci -q get "minigate.${sec}.${opt}"
    fi
}

# 从已缓存的 uci show 输出中一次 awk 提取整节配置为安全单引号赋值（0 次 uci fork）
ddns_cache_section_assigns() {
    local sec="$1"
    printf '%s\n' "$UCI_CACHE_RAW" | awk -v prefix="minigate.${sec}." -v sq="'" '
        function unquote(v,   pat, pos, out) {
            if (length(v) >= 2 && substr(v, 1, 1) == sq && substr(v, length(v), 1) == sq) {
                v = substr(v, 2, length(v) - 2)
                pat = sq "\\" sq sq
                out = ""
                while ((pos = index(v, pat)) > 0) {
                    out = out substr(v, 1, pos - 1) sq
                    v = substr(v, pos + 4)
                }
                v = out v
            }
            return v
        }
        function sq_escape(s,   out, i, c) {
            out = ""
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                out = out (c == sq ? sq "\\" sq sq : c)
            }
            return out
        }
        index($0, prefix) == 1 {
            rest = substr($0, length(prefix) + 1)
            eq = index(rest, "=")
            if (eq <= 1) next
            k = substr(rest, 1, eq - 1)
            if (k !~ /^[a-zA-Z0-9_]+$/) next
            v = unquote(substr(rest, eq + 1))
            printf "_u_%s=%s%s%s\n", k, sq, sq_escape(v), sq
        }
    '
}

ddns_interval() {
    local interval
    interval=$(ddns_uci_get "$1" "check_interval")
    case "$interval" in ''|*[!0-9]*) interval=300 ;; esac
    [ "$interval" -ge 300 ] 2>/dev/null || interval=300
    echo "$interval"
}

ddns_due() {
    local sec="$1" last now
    last=$(cat "${CACHE_DIR}/minigate_ddns_${sec}.checked" 2>/dev/null)
    case "$last" in ''|*[!0-9]*) return 0 ;; esac
    now=$(date +%s)
    [ "$now" -ge "$last" ] || return 0
    [ $((now - last + 30)) -ge "$(ddns_interval "$sec")" ]
}

calc_next() {
    local interval="${1:-300}"
    local now next
    now=$(date +%s)
    next=$(( (now + interval + 269) / 300 * 300 ))
    date -d "@${next}" '+%H:%M:%S' 2>/dev/null || echo "${interval}秒后"
}

ddns_notify() {
    local enabled="$1" event="$2" title="$3" msg="$4" key="$5"
    [ "$enabled" = "1" ] || return 0
    [ -r "$NOTIFY_SCRIPT" ] || return 0
    /bin/sh "$NOTIFY_SCRIPT" send "$event" "$title" "$msg" "$key" >/dev/null 2>&1 || true
}

# 调用服务商驱动（或未迁移旧段 Cloudflare 兜底）执行 upsert
ddns_dispatch_upsert() {
    local prov_id="$1" legacy_zone="$2" legacy_token="$3" domain="$4" rtype="$5" val="$6" ttl="$7"
    local cf_proxied="$8" cleanup="$9" dns_line="${10}" cur_ip4="${11}" cur_ip6="${12}"

    if [ -n "$prov_id" ]; then
        if ! provider_load "$prov_id"; then
            echo "false"
            return 1
        fi
        provider_upsert "$prov_id" "$domain" "$rtype" "$val" "$ttl" \
            "proxied=${cf_proxied}" "cleanup=${cleanup}" "line=${dns_line}" \
            "ip4=${cur_ip4}" "ip6=${cur_ip6}"
        return $?
    fi

    # 未迁移旧匿名段兜底
    if [ -n "$legacy_zone" ] && [ -n "$legacy_token" ]; then
        cf_update "$legacy_zone" "$legacy_token" "$domain" "$val" "$rtype"
        return $?
    fi

    echo "false"
    return 1
}

update_one() {
    local sec="$1" force="$2"
    uci_cache_load

    local enabled="" domain="" prov_id="" legacy_zone="" legacy_token="" record_type="" ip_version=""
    local ip_source_legacy="" ip4_source="" ip4_iface="" ip4_url=""
    local ip6_source="" ip6_iface="" ip6_url="" ip6_lan_iface="" ip6_suffix=""
    local static_val="" ttl="" interval="" allow_priv="" cleanup="" cf_proxied="" dns_line="" notify_en=""

    if [ "$UCI_CACHE_HAS_OPTS" = "1" ]; then
        local _u_enabled="" _u_domain="" _u_provider="" _u_cf_zone_id="" _u_cf_api_token=""
        local _u_record_type="" _u_ip_version="" _u_ip_source=""
        local _u_ip4_source="" _u_ip4_interface="" _u_interface="" _u_ip4_url="" _u_ip_url=""
        local _u_ip6_source="" _u_ip6_interface="" _u_interface6="" _u_ip6_url="" _u_ip_url6=""
        local _u_ip6_lan_iface="" _u_ip6_suffix=""
        local _u_value="" _u_ttl="" _u_check_interval="" _u_allow_private_ip=""
        local _u_cleanup_duplicates="" _u_cf_proxied="" _u_dns_line="" _u_notify_enabled=""
        eval "$(ddns_cache_section_assigns "$sec")"

        enabled="$_u_enabled"
        [ "$enabled" = "1" ] || return 0
        date +%s > "${CACHE_DIR}/minigate_ddns_${sec}.checked"

        domain="$_u_domain"
        prov_id="$_u_provider"
        legacy_zone="$_u_cf_zone_id"
        legacy_token="$_u_cf_api_token"
        record_type="$_u_record_type"
        if [ -z "$record_type" ]; then
            ip_version="$_u_ip_version"
            case "${ip_version:-ipv4}" in
                ipv6) record_type="aaaa" ;;
                dual) record_type="dual" ;;
                *)    record_type="a" ;;
            esac
        fi
        record_type=$(printf '%s' "$record_type" | tr 'A-Z' 'a-z')

        ip4_source="${_u_ip4_source:-$_u_ip_source}"; ip4_source="${ip4_source:-url}"
        ip4_iface="${_u_ip4_interface:-$_u_interface}"; ip4_iface="${ip4_iface:-wan}"
        ip4_url="${_u_ip4_url:-$_u_ip_url}"

        ip6_source="${_u_ip6_source:-$_u_ip_source}"; ip6_source="${ip6_source:-interface}"
        ip6_iface="${_u_ip6_interface:-$_u_interface6}"; ip6_iface="${ip6_iface:-wan6}"
        ip6_url="${_u_ip6_url:-$_u_ip_url6}"
        ip6_lan_iface="${_u_ip6_lan_iface:-lan}"
        ip6_suffix="$_u_ip6_suffix"

        static_val="$_u_value"
        ttl="${_u_ttl:-120}"
        interval="$_u_check_interval"
        case "$interval" in ''|*[!0-9]*) interval=300 ;; esac
        [ "$interval" -ge 300 ] 2>/dev/null || interval=300
        allow_priv="${_u_allow_private_ip:-0}"
        cleanup="${_u_cleanup_duplicates:-1}"
        cf_proxied="${_u_cf_proxied:-0}"
        dns_line="$_u_dns_line"
        notify_en="${_u_notify_enabled:-1}"
    else
        enabled=$(uci -q get "minigate.${sec}.enabled")
        [ "$enabled" = "1" ] || return 0
        date +%s > "${CACHE_DIR}/minigate_ddns_${sec}.checked"

        domain=$(uci -q get "minigate.${sec}.domain")
        prov_id=$(uci -q get "minigate.${sec}.provider")
        if [ -z "$prov_id" ]; then
            legacy_zone=$(uci -q get "minigate.${sec}.cf_zone_id")
            legacy_token=$(uci -q get "minigate.${sec}.cf_api_token")
        fi

        record_type=$(uci -q get "minigate.${sec}.record_type")
        if [ -z "$record_type" ]; then
            ip_version=$(uci -q get "minigate.${sec}.ip_version")
            case "${ip_version:-ipv4}" in
                ipv6) record_type="aaaa" ;;
                dual) record_type="dual" ;;
                *)    record_type="a" ;;
            esac
        fi
        record_type=$(printf '%s' "$record_type" | tr 'A-Z' 'a-z')

        if [ "$record_type" = "a" ] || [ "$record_type" = "dual" ]; then
            ip4_source=$(uci -q get "minigate.${sec}.ip4_source")
            if [ -z "$ip4_source" ]; then
                ip_source_legacy=$(uci -q get "minigate.${sec}.ip_source")
                ip4_source="$ip_source_legacy"
            fi
            ip4_source="${ip4_source:-url}"
            case "$ip4_source" in
                url)
                    ip4_url=$(uci -q get "minigate.${sec}.ip4_url")
                    [ -n "$ip4_url" ] || ip4_url=$(uci -q get "minigate.${sec}.ip_url")
                    ;;
                static)
                    static_val=$(uci -q get "minigate.${sec}.value")
                    ;;
                *)
                    ip4_iface=$(uci -q get "minigate.${sec}.ip4_interface")
                    [ -n "$ip4_iface" ] || ip4_iface=$(uci -q get "minigate.${sec}.interface")
                    ip4_iface="${ip4_iface:-wan}"
                    ;;
            esac
        fi

        if [ "$record_type" = "aaaa" ] || [ "$record_type" = "dual" ]; then
            ip6_source=$(uci -q get "minigate.${sec}.ip6_source")
            if [ -z "$ip6_source" ]; then
                [ -n "$ip_source_legacy" ] || ip_source_legacy=$(uci -q get "minigate.${sec}.ip_source")
                ip6_source="$ip_source_legacy"
            fi
            ip6_source="${ip6_source:-interface}"
            case "$ip6_source" in
                url)
                    ip6_url=$(uci -q get "minigate.${sec}.ip6_url")
                    [ -n "$ip6_url" ] || ip6_url=$(uci -q get "minigate.${sec}.ip_url6")
                    ;;
                lan_suffix)
                    ip6_lan_iface=$(uci -q get "minigate.${sec}.ip6_lan_iface"); ip6_lan_iface="${ip6_lan_iface:-lan}"
                    ip6_suffix=$(uci -q get "minigate.${sec}.ip6_suffix")
                    ;;
                static)
                    [ -n "$static_val" ] || static_val=$(uci -q get "minigate.${sec}.value")
                    ;;
                *)
                    ip6_iface=$(uci -q get "minigate.${sec}.ip6_interface")
                    [ -n "$ip6_iface" ] || ip6_iface=$(uci -q get "minigate.${sec}.interface6")
                    ip6_iface="${ip6_iface:-wan6}"
                    ;;
            esac
        fi

        if [ "$record_type" = "cname" ] || [ "$record_type" = "txt" ]; then
            static_val=$(uci -q get "minigate.${sec}.value")
            if [ "$record_type" = "txt" ]; then
                case "$static_val" in
                    *'#{ip4}'*)
                        ip4_url=$(uci -q get "minigate.${sec}.ip4_url")
                        [ -n "$ip4_url" ] || ip4_url=$(uci -q get "minigate.${sec}.ip_url")
                        ;;
                esac
                case "$static_val" in
                    *'#{ip6}'*)
                        ip6_iface=$(uci -q get "minigate.${sec}.ip6_interface")
                        [ -n "$ip6_iface" ] || ip6_iface=$(uci -q get "minigate.${sec}.interface6")
                        ip6_iface="${ip6_iface:-wan6}"
                        ip6_url=$(uci -q get "minigate.${sec}.ip6_url")
                        [ -n "$ip6_url" ] || ip6_url=$(uci -q get "minigate.${sec}.ip_url6")
                        ;;
                esac
            fi
        fi

        ttl=$(uci -q get "minigate.${sec}.ttl"); ttl="${ttl:-120}"
        interval=$(ddns_interval "$sec")
        allow_priv=$(uci -q get "minigate.${sec}.allow_private_ip"); allow_priv="${allow_priv:-0}"
        cleanup=$(uci -q get "minigate.${sec}.cleanup_duplicates"); cleanup="${cleanup:-1}"
        cf_proxied=$(uci -q get "minigate.${sec}.cf_proxied"); cf_proxied="${cf_proxied:-0}"
        dns_line=$(uci -q get "minigate.${sec}.dns_line")
        notify_en=$(uci -q get "minigate.${sec}.notify_enabled"); notify_en="${notify_en:-1}"
    fi

    local state_file prev_fail
    state_file="${STATE_DIR}/$(state_key "$sec").state"
    prev_fail=$(state_value "$state_file" fail_count)
    case "$prev_fail" in ''|*[!0-9]*) prev_fail=0 ;; esac

    if [ -z "$domain" ] || { [ -z "$prov_id" ] && { [ -z "$legacy_zone" ] || [ -z "$legacy_token" ]; }; }; then
        log "${domain:-$sec}: 配置不完整（缺少域名或服务商凭证）"
        write_state "$sec" error "配置不完整" "" "" "$(date '+%Y-%m-%d %H:%M:%S')" "" "$((prev_fail + 1))" "$domain"
        return 1
    fi

    # 检查服务商是否启用
    if [ -n "$prov_id" ]; then
        local prov_en
        prov_en=$(ddns_uci_get "$prov_id" "enabled")
        if [ -n "$prov_en" ] && [ "$prov_en" != "1" ]; then
            log "$domain: 关联服务商 ${prov_id} 已停用，跳过"
            write_state "$sec" stopped "关联服务商已停用" "" "" "$(date '+%Y-%m-%d %H:%M:%S')" "" "0" "$domain"
            return 0
        fi
    fi

    local cache="${CACHE_DIR}/minigate_ddns_${sec}.cache"
    local cache6="${CACHE_DIR}/minigate_ddns_${sec}_v6.cache"
    local cache_val="${CACHE_DIR}/minigate_ddns_${sec}_val.cache"
    local cached cached6 cached_val next_time
    cached=$(cat "$cache" 2>/dev/null)
    cached6=$(cat "$cache6" 2>/dev/null)
    cached_val=$(cat "$cache_val" 2>/dev/null)
    next_time=$(calc_next "$interval")

    local any_ok=0 any_fail=0
    local result_ip="" result_ip6="" result_val=""
    local msgs="" change_msgs="" refresh_dns=0
    local ip4="" ip6="" result=""

    # 先探测 IPv4 / IPv6（供双栈 Webhook 同时拿到 #{ip4} 与 #{ip6}，或 TXT 模板插值）
    if [ "$record_type" = "a" ] || [ "$record_type" = "dual" ]; then
        case "$ip4_source" in
            url) ip4=$(get_ip4_url "$ip4_url" 0) ;;
            static) ip4="$static_val" ;;
            *) ip4=$(get_ip4_iface "$ip4_iface") ;;
        esac
    fi
    if [ "$record_type" = "aaaa" ] || [ "$record_type" = "dual" ]; then
        case "$ip6_source" in
            url) ip6=$(get_ip6_url "$ip6_url" 0) ;;
            lan_suffix) ip6=$(get_ip6_lan_suffix "$ip6_lan_iface" "$ip6_suffix") ;;
            static) ip6="$static_val" ;;
            *) ip6=$(get_ip6_iface "$ip6_iface" "$allow_priv") ;;
        esac
    fi

    # ====== A 记录 ======
    if [ "$record_type" = "a" ] || [ "$record_type" = "dual" ]; then
        if [ -n "$ip4" ] && [ "$allow_priv" != "1" ] && ! is_public_ipv4 "$ip4"; then
            log "$domain: 地址 $ip4 不是公网 IPv4（可能在上级路由 NAT 之后），请改用「从外部URL获取」或开启允许内网IP"
            msgs="${msgs}IPv4 ${ip4} 不是公网地址; "
            any_fail=1
            ip4=""
        elif [ -n "$ip4" ] && ! is_valid_ipv4 "$ip4"; then
            log "$domain: IPv4 格式无效 ($ip4)"
            msgs="${msgs}IPv4格式无效; "
            any_fail=1
            ip4=""
        elif [ -z "$ip4" ]; then
            log "$domain: 获取IPv4失败"
            msgs="${msgs}IPv4获取失败; "
            any_fail=1
        else
            record_ip_history "$sec" "ipv4" "$ip4" || log "$domain: IPv4历史记录写入失败"
        fi

        if [ -n "$ip4" ] && { [ "$force" = "1" ] || [ "$ip4" != "$cached" ]; }; then
            log "$domain: IPv4 ${cached:-无} -> $ip4"
            result=$(ddns_dispatch_upsert "$prov_id" "$legacy_zone" "$legacy_token" \
                "$domain" "A" "$ip4" "$ttl" "$cf_proxied" "$cleanup" "$dns_line" "$ip4" "$ip6")
            if [ "$result" = "changed" ] || [ "$result" = "unchanged" ]; then
                log "$domain: A记录同步成功 ($result)"
                printf '%s\n' "$ip4" > "$cache"
                result_ip="$ip4"
                msgs="${msgs}A:${ip4} ✓; "
                any_ok=1
                if [ "$result" = "changed" ] || { [ -n "$cached" ] && [ "$cached" != "$ip4" ]; }; then
                    refresh_dns=1
                    change_msgs="${change_msgs}IPv4: ${cached:-无} -> ${ip4}; "
                fi
            else
                log "$domain: A记录同步失败"
                msgs="${msgs}A记录失败; "
                any_fail=1
            fi
        elif [ -n "$ip4" ]; then
            log "$domain: IPv4地址一致($ip4)"
            result_ip="$ip4"
            msgs="${msgs}A:${ip4} (未变); "
            any_ok=1
        fi
    fi

    # ====== AAAA 记录 ======
    if [ "$record_type" = "aaaa" ] || [ "$record_type" = "dual" ]; then
        if [ -n "$ip6" ] && [ "$allow_priv" != "1" ] && ! is_public_ipv6 "$ip6"; then
            log "$domain: 地址 $ip6 不是公网 IPv6"
            msgs="${msgs}IPv6 ${ip6} 不是公网地址; "
            any_fail=1
            ip6=""
        elif [ -n "$ip6" ] && ! is_valid_ipv6 "$ip6"; then
            log "$domain: IPv6 格式无效 ($ip6)"
            msgs="${msgs}IPv6格式无效; "
            any_fail=1
            ip6=""
        elif [ -z "$ip6" ]; then
            log "$domain: 获取IPv6失败"
            msgs="${msgs}IPv6获取失败; "
            any_fail=1
        else
            record_ip_history "$sec" "ipv6" "$ip6" || log "$domain: IPv6历史记录写入失败"
        fi

        if [ -n "$ip6" ] && { [ "$force" = "1" ] || [ "$ip6" != "$cached6" ]; }; then
            log "$domain: IPv6 ${cached6:-无} -> $ip6"
            result=$(ddns_dispatch_upsert "$prov_id" "$legacy_zone" "$legacy_token" \
                "$domain" "AAAA" "$ip6" "$ttl" "$cf_proxied" "$cleanup" "$dns_line" "$ip4" "$ip6")
            if [ "$result" = "changed" ] || [ "$result" = "unchanged" ]; then
                log "$domain: AAAA记录同步成功 ($result)"
                printf '%s\n' "$ip6" > "$cache6"
                result_ip6="$ip6"
                msgs="${msgs}AAAA:${ip6} ✓; "
                any_ok=1
                if [ "$result" = "changed" ] || { [ -n "$cached6" ] && [ "$cached6" != "$ip6" ]; }; then
                    refresh_dns=1
                    change_msgs="${change_msgs}IPv6: ${cached6:-无} -> ${ip6}; "
                fi
            else
                log "$domain: AAAA记录同步失败"
                msgs="${msgs}AAAA记录失败; "
                any_fail=1
            fi
        elif [ -n "$ip6" ]; then
            log "$domain: IPv6地址一致($ip6)"
            result_ip6="$ip6"
            msgs="${msgs}AAAA:${ip6} (未变); "
            any_ok=1
        fi
    fi

    # ====== CNAME / TXT 记录 ======
    if [ "$record_type" = "cname" ] || [ "$record_type" = "txt" ]; then
        local rtype_up target_val="$static_val"
        rtype_up=$(printf '%s' "$record_type" | tr 'a-z' 'A-Z')

        if [ "$record_type" = "txt" ] && is_acme_challenge_domain "$domain"; then
            log "$domain: 已拦截对 _acme-challenge 域名的 TXT 写入（防止干扰 SSL 证书签发）"
            msgs="禁止修改 _acme-challenge.* TXT 记录"
            any_fail=1
        elif [ -z "$target_val" ]; then
            log "$domain: 缺少 ${rtype_up} 记录值"
            msgs="缺少 ${rtype_up} 记录值"
            any_fail=1
        else
            # TXT 支持 #{ip4} / #{ip6} 动态模板插值
            if [ "$record_type" = "txt" ]; then
                case "$target_val" in
                    *'#{ip4}'*)
                        local t4
                        t4=$(get_ip4_url "$ip4_url" 0)
                        target_val=$(printf '%s' "$target_val" | awk -v v="$t4" '{ gsub(/#\{ip4\}/, v); print }')
                        ;;
                esac
                case "$target_val" in
                    *'#{ip6}'*)
                        local t6
                        t6=$(get_ip6_iface "$ip6_iface" "$allow_priv")
                        [ -n "$t6" ] || t6=$(get_ip6_url "$ip6_url" 0)
                        target_val=$(printf '%s' "$target_val" | awk -v v="$t6" '{ gsub(/#\{ip6\}/, v); print }')
                        ;;
                esac
            fi

            if [ "$force" = "1" ] || [ "$target_val" != "$cached_val" ]; then
                result=$(ddns_dispatch_upsert "$prov_id" "$legacy_zone" "$legacy_token" \
                    "$domain" "$rtype_up" "$target_val" "$ttl" "$cf_proxied" "$cleanup" "$dns_line" "" "")
                if [ "$result" = "changed" ] || [ "$result" = "unchanged" ]; then
                    log "$domain: ${rtype_up}记录同步成功 ($result)"
                    printf '%s\n' "$target_val" > "$cache_val"
                    result_val="$target_val"
                    msgs="${rtype_up}:${target_val} ✓"
                    any_ok=1
                    [ "$result" = "changed" ] && refresh_dns=1
                else
                    log "$domain: ${rtype_up}记录同步失败"
                    msgs="${rtype_up}记录失败"
                    any_fail=1
                fi
            else
                result_val="$target_val"
                msgs="${rtype_up}:${target_val} (未变)"
                any_ok=1
            fi
        fi
    fi

    # ====== 更新状态与告警通知 ======
    local status="error" new_fail=0
    if [ "$any_ok" = "1" ] && [ "$any_fail" = "0" ]; then
        status="ok"
        new_fail=0
    elif [ "$any_ok" = "1" ] && [ "$any_fail" = "1" ]; then
        status="partial"
        new_fail=$((prev_fail + 1))
    else
        status="error"
        new_fail=$((prev_fail + 1))
    fi

    write_state "$sec" "$status" "$msgs" "$result_ip" "$result_ip6" \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$next_time" "$new_fail" "$domain" "$result_val"
    [ "$refresh_dns" = "1" ] && refresh_local_dns_caches "$domain" || true

    if [ "$status" = "ok" ]; then
        if [ "$prev_fail" -ge 2 ]; then
            ddns_notify "$notify_en" "ddns_recovered" "DDNS 同步已恢复: ${domain}" "${msgs}" "ddns_${sec}"
        fi
        if [ -n "$change_msgs" ]; then
            ddns_notify "$notify_en" "ddns_ip_changed" "DDNS IP 变更: ${domain}" "${change_msgs}" "ddns_${sec}"
        fi
    elif [ "$new_fail" -ge 2 ]; then
        ddns_notify "$notify_en" "ddns_failed" "DDNS 同步失败: ${domain}" "${msgs}（连续失败 ${new_fail} 次）" "ddns_${sec}"
    fi
}

# 即时探测：ddns.sh probe <family:ipv4|ipv6> <source:url|interface|lan_suffix> [iface] [url] [lan_iface] [suffix]
cmd_probe() {
    local family="$1" source="$2" iface="$3" url="$4" lan_iface="$5" suffix="$6"
    local ip="" pub="false" msg=""
    family=$(printf '%s' "${family:-ipv4}" | tr 'A-Z' 'a-z')
    source=$(printf '%s' "${source:-url}" | tr 'A-Z' 'a-z')

    case "${family}:${source}" in
        4:url|ipv4:url|a:url)
            ip=$(get_ip4_url "$url" 1)
            [ -n "$ip" ] && is_public_ipv4 "$ip" && pub="true"
            ;;
        4:interface|ipv4:interface|a:interface)
            ip=$(get_ip4_iface "${iface:-wan}")
            [ -n "$ip" ] && is_public_ipv4 "$ip" && pub="true"
            ;;
        6:url|ipv6:url|aaaa:url)
            ip=$(get_ip6_url "$url" 1)
            [ -n "$ip" ] && is_public_ipv6 "$ip" && pub="true"
            ;;
        6:interface|ipv6:interface|aaaa:interface)
            ip=$(get_ip6_iface "${iface:-wan6}" 1)
            [ -n "$ip" ] && is_public_ipv6 "$ip" && pub="true"
            ;;
        6:lan_suffix|ipv6:lan_suffix|aaaa:lan_suffix)
            ip=$(get_ip6_lan_suffix "${lan_iface:-lan}" "$suffix")
            [ -n "$ip" ] && is_public_ipv6 "$ip" && pub="true"
            ;;
        *)
            printf '{"success":false,"ip":"","public":false,"message":"不支持的探测参数: %s/%s"}\n' \
                "$(json_escape "$family")" "$(json_escape "$source")"
            return 1
            ;;
    esac

    if [ -n "$ip" ]; then
        if [ "$pub" = "true" ]; then
            msg="探测成功（公网地址）"
        else
            msg="探测到内网/非公网地址"
        fi
        printf '{"success":true,"ip":"%s","public":%s,"message":"%s"}\n' \
            "$(json_escape "$ip")" "$pub" "$(json_escape "$msg")"
        return 0
    else
        printf '{"success":false,"ip":"","public":false,"message":"未能探测到有效 IP 地址"}\n'
        return 1
    fi
}

main() {
    local gen force=0 sections enabled_secs="" due="" sec c=0
    [ "${1:-}" = "force" ] && force=1

    gen=$(uci -q get minigate.global.enabled)
    if [ "$gen" != "1" ]; then
        return 0
    fi

    uci_cache_load
    if [ -n "$UCI_CACHE_RAW" ]; then
        sections=$(printf '%s\n' "$UCI_CACHE_RAW" | awk -F'[.=]' '$1 == "minigate" && $3 == "ddns" && NF == 3 { print $2 }')
    else
        sections=""
    fi
    # 无 DDNS 记录时在获取锁前静默快速退出
    [ -n "$sections" ] || return 0

    if [ "$UCI_CACHE_HAS_OPTS" = "1" ]; then
        enabled_secs=$(printf '%s\n' "$UCI_CACHE_RAW" | awk -v sq="'" '
            function unq(v,   pat, pos, out) {
                if (length(v) >= 2 && substr(v, 1, 1) == sq && substr(v, length(v), 1) == sq) {
                    v = substr(v, 2, length(v) - 2)
                    pat = sq "\\" sq sq
                    out = ""
                    while ((pos = index(v, pat)) > 0) {
                        out = out substr(v, 1, pos - 1) sq
                        v = substr(v, pos + 4)
                    }
                    v = out v
                }
                return v
            }
            {
                eq = index($0, "=")
                if (eq <= 1) next
                lhs = substr($0, 1, eq - 1)
                val = unq(substr($0, eq + 1))
                n = split(lhs, p, ".")
                if (p[1] != "minigate") next
                if (n == 2 && val == "ddns") {
                    order[++cnt] = p[2]
                    is_ddns[p[2]] = 1
                } else if (n == 3 && p[3] == "enabled") {
                    en[p[2]] = val
                }
            }
            END {
                for (i = 1; i <= cnt; i++) {
                    s = order[i]
                    if (is_ddns[s] && en[s] == "1") print s
                }
            }
        ')
    else
        for sec in $sections; do
            [ "$(uci -q get "minigate.${sec}.enabled")" = "1" ] && enabled_secs="$enabled_secs $sec"
        done
    fi
    # 全部 DDNS 记录均已禁用时在获取锁前静默快速退出
    [ -n "$enabled_secs" ] || return 0

    if [ "$force" = "1" ]; then
        lock_ddns wait
    elif ! lock_ddns; then
        log "上一轮同步仍在运行，跳过本次定时检查"
        return 0
    fi

    # 与 LuCI 手动同步使用相同的节名，两条路径共享同一份 IP 缓存
    for sec in $enabled_secs; do
        if [ "$force" = "1" ] || [ "${MINIGATE_DDNS_HOTPLUG:-0}" = "1" ] || ddns_due "$sec"; then
            due="$due $sec"
        fi
    done
    # 定时检查没有到期记录时静默退出，不写日志、不提交配置
    [ -z "$due" ] && return 0

    log "--- 开始同步 ---"
    for sec in $due; do
        update_one "$sec" "$force"
        c=$((c + 1))
    done
    log "--- 同步完成 ($c 条) ---"
    trim_log || true
    return 0
}

if [ "${MINIGATE_DDNS_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

# 手动单条同步（同时兼容旧 single 与新 sync 命令）
if [ "$1" = "single" ] && [ -n "$2" ]; then
    lock_ddns wait
    log "手动同步: $2"
    update_one "$2" "1"
    trim_log
    exit 0
fi

if [ "$1" = "sync" ] && [ -n "$2" ]; then
    lock_ddns wait
    log "手动同步: $2"
    update_one "$2" "1"
    trim_log
    exit 0
fi

if [ "$1" = "probe" ]; then
    shift
    cmd_probe "$@"
    exit $?
fi

if [ "$1" = "mark-stopped" ]; then
    mark_stopped
    exit 0
fi

case "${1:-run}" in
    run|"") main "" ;;
    force)  main "force" ;;
    *)
        echo "用法: $0 {run|force|sync <section_id>|single <section_id>|probe <family> <source> [iface] [url] [lan_iface] [suffix]|mark-stopped}" >&2
        exit 2
        ;;
esac
