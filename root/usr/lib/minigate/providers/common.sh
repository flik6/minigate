#!/bin/sh
# MiniGate DNS 服务商公共库（纯 POSIX sh，兼容 BusyBox ash 与 OpenSSL 1.1.1 / 3.x）

MINIGATE_LIB_DIR="${MINIGATE_LIB_DIR:-/usr/lib/minigate}"
MINIGATE_PROVIDERS_DIR="${MINIGATE_PROVIDERS_DIR:-${MINIGATE_LIB_DIR}/providers}"
MINIGATE_ZONES_DIR="${MINIGATE_ZONES_DIR:-/var/run/minigate/zones}"

prov_uci_get() {
    uci -q get "minigate.${1}.${2}" 2>/dev/null || true
}

json_get() {
    printf '%s' "$1" | jsonfilter -e "$2" 2>/dev/null || true
}

# 读取 UCI list 选项（每行一条），兼容 uci -d 或 uci show 两种环境
prov_uci_list() {
    local sec="$1" opt="$2" raw
    raw=$(uci -q -d '
' get "minigate.${sec}.${opt}" 2>/dev/null || true)
    if [ -n "$raw" ]; then
        printf '%s\n' "$raw"
        return 0
    fi
    return 0
}

prov_safe_key() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9_-' '_'
}

# JSON 字符串值转义（不含外层双引号）
json_escape() {
    MG_JSON_IN="$1" LC_ALL=C awk '
    BEGIN {
        s = ENVIRON["MG_JSON_IN"]
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "\\") out = out "\\\\"
            else if (c == "\"") out = out "\\\""
            else if (c == "\n") out = out "\\n"
            else if (c == "\r") out = out "\\r"
            else if (c == "\t") out = out "\\t"
            else if (c == "\b") out = out "\\b"
            else if (c == "\f") out = out "\\f"
            else out = out c
        }
        printf "%s", out
        exit 0
    }'
}

# 将多行文本转为 JSON 字符串数组 ["a","b"]
json_array_from_lines() {
    LC_ALL=C awk '
    function esc(s,    out, i, n, c) {
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "\\") out = out "\\\\"
            else if (c == "\"") out = out "\\\""
            else if (c == "\r") continue
            else if (c == "\t") out = out "\\t"
            else out = out c
        }
        return out
    }
    BEGIN { printf "["; first = 1 }
    NF > 0 {
        sub(/\r$/, "")
        if ($0 == "") next
        if (!first) printf ","
        printf "\"%s\"", esc($0)
        first = 0
    }
    END { printf "]" }
    '
}

prov_test_json() {
    local ok="${1:-0}" msg="${2:-}" domains="${3:-}"
    local esc_msg dom_json bool_str="false"
    [ "$ok" = "1" ] && bool_str="true"
    esc_msg=$(json_escape "$msg")
    if [ -n "$domains" ]; then
        dom_json=$(printf '%s\n' "$domains" | json_array_from_lines)
        printf '{"success":%s,"message":"%s","domains":%s}\n' "$bool_str" "$esc_msg" "$dom_json"
    else
        printf '{"success":%s,"message":"%s","domains":[]}\n' "$bool_str" "$esc_msg"
    fi
}

# RFC 3986 PercentEncode（纯 POSIX awk 查表，不依赖 ord()，空格 -> %20，保留 -_.~）
url_encode() {
    MG_URL_IN="$1" LC_ALL=C awk '
    BEGIN {
        for (i = 0; i < 256; i++) {
            c = sprintf("%c", i)
            if ((i >= 48 && i <= 57) || (i >= 65 && i <= 90) || (i >= 97 && i <= 122) ||
                c == "-" || c == "_" || c == "." || c == "~") {
                enc[c] = c
            } else {
                enc[c] = sprintf("%%%02X", i)
            }
        }
        s = ENVIRON["MG_URL_IN"]
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            out = out enc[ch]
        }
        printf "%s", out
        exit 0
    }'
}

# Webhook URL 占位符编码：保留 RFC 3986 非保留字符与冒号（兼容 IPv6 查询参数）
url_encode_keep_colon() {
    MG_URL_IN="$1" LC_ALL=C awk '
    BEGIN {
        for (i = 0; i < 256; i++) {
            c = sprintf("%c", i)
            if ((i >= 48 && i <= 57) || (i >= 65 && i <= 90) || (i >= 97 && i <= 122) ||
                c == "-" || c == "_" || c == "." || c == "~" || c == ":") {
                enc[c] = c
            } else {
                enc[c] = sprintf("%%%02X", i)
            }
        }
        s = ENVIRON["MG_URL_IN"]
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            out = out enc[ch]
        }
        printf "%s", out
        exit 0
    }'
}

# 字符串转小写十六进制（用于 OpenSSL -macopt hexkey:，避免特殊字符被截断或误解析）
str_to_hex() {
    MG_HEX_IN="$1" LC_ALL=C awk '
    BEGIN {
        for (i = 0; i < 256; i++) {
            hex[sprintf("%c", i)] = sprintf("%02x", i)
        }
        s = ENVIRON["MG_HEX_IN"]
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            out = out hex[substr(s, i, 1)]
        }
        printf "%s", out
        exit 0
    }'
}

# OpenSSL 1.1.1 & 3.x 兼容哈希/HMAC（输出统一 awk '{print $NF}'，严禁二进制存入变量）
sha256_hex() {
    openssl dgst -sha256 | awk '{print $NF}'
}

hmac_sha1_b64() {
    local hexkey
    hexkey=$(str_to_hex "$1")
    openssl dgst -sha1 -mac HMAC -macopt "hexkey:${hexkey}" -binary | openssl base64 -A
}

hmac_sha256_b64() {
    local hexkey
    hexkey=$(str_to_hex "$1")
    openssl dgst -sha256 -mac HMAC -macopt "hexkey:${hexkey}" -binary | openssl base64 -A
}

hmac_sha256_hex() {
    local hexkey
    hexkey=$(str_to_hex "$1")
    openssl dgst -sha256 -mac HMAC -macopt "hexkey:${hexkey}" | awk '{print $NF}'
}

hmac_sha256_hexkey() {
    openssl dgst -sha256 -mac HMAC -macopt "hexkey:${1}" | awk '{print $NF}'
}

# curl -K - 配置文件值转义
curl_cfg_escape() {
    MG_CFG_IN="$1" LC_ALL=C awk '
    BEGIN {
        s = ENVIRON["MG_CFG_IN"]
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "\\") out = out "\\\\"
            else if (c == "\"") out = out "\\\""
            else if (c == "\n" || c == "\r") continue
            else out = out c
        }
        printf "%s", out
        exit 0
    }'
}

# 安全 curl 封装：Header 经标准输入 -H @- 传递，避免 Token 暴露在 ps 命令行
safe_curl_headers() {
    local headers="$1"
    shift
    printf '%s\n' "$headers" | curl -sS --connect-timeout 10 --max-time 20 -H @- "$@" 2>/dev/null
}

# 安全 curl 封装：经标准输入 -K - 传递 URL/Header（适合 URL 含 Token 或自定义配置）
safe_curl_config() {
    local cfg="$1"
    shift
    printf '%s\n' "$cfg" | curl -sS --connect-timeout 10 --max-time 20 -K - "$@" 2>/dev/null
}

# 拆分域名为「主机前缀<TAB>根域名」
# 支持常见二级公共后缀（.com.cn / .net.cn / .co.uk / .com.hk / .com.tw 等）
# 根域名返回 host=@；通配符根域 *.example.com 返回 host=*；*.sub.example.com 返回 host=*.sub
split_domain_parts() {
    local d
    d=$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/\.$//')
    [ -n "$d" ] || return 1

    MG_DOM="$d" LC_ALL=C awk '
    BEGIN {
        s = ENVIRON["MG_DOM"]
        # 常见二级公共后缀表
        sfx["com.cn"]=1; sfx["net.cn"]=1; sfx["org.cn"]=1; sfx["gov.cn"]=1; sfx["edu.cn"]=1; sfx["ac.cn"]=1; sfx["mil.cn"]=1
        sfx["co.uk"]=1; sfx["org.uk"]=1; sfx["me.uk"]=1; sfx["ac.uk"]=1; sfx["gov.uk"]=1; sfx["ltd.uk"]=1; sfx["plc.uk"]=1
        sfx["com.hk"]=1; sfx["net.hk"]=1; sfx["org.hk"]=1; sfx["edu.hk"]=1; sfx["gov.hk"]=1; sfx["idv.hk"]=1
        sfx["com.tw"]=1; sfx["net.tw"]=1; sfx["org.tw"]=1; sfx["edu.tw"]=1; sfx["gov.tw"]=1; sfx["idv.tw"]=1
        sfx["co.jp"]=1; sfx["ne.jp"]=1; sfx["or.jp"]=1; sfx["go.jp"]=1; sfx["ac.jp"]=1; sfx["ed.jp"]=1; sfx["gr.jp"]=1
        sfx["com.au"]=1; sfx["net.au"]=1; sfx["org.au"]=1; sfx["edu.au"]=1; sfx["gov.au"]=1
        sfx["co.nz"]=1; sfx["net.nz"]=1; sfx["org.nz"]=1
        sfx["com.sg"]=1; sfx["net.sg"]=1; sfx["org.sg"]=1; sfx["edu.sg"]=1; sfx["gov.sg"]=1
        sfx["com.my"]=1; sfx["net.my"]=1; sfx["org.my"]=1
        sfx["co.kr"]=1; sfx["or.kr"]=1; sfx["ne.kr"]=1; sfx["go.kr"]=1
        sfx["com.br"]=1; sfx["net.br"]=1; sfx["org.br"]=1
        sfx["co.in"]=1; sfx["net.in"]=1; sfx["org.in"]=1
        sfx["com.ru"]=1; sfx["net.ru"]=1; sfx["org.ru"]=1
        sfx["eu.org"]=1; sfx["us.kg"]=1; sfx["dpdns.org"]=1

        n = split(s, p, ".")
        if (n < 2) {
            printf "@\t%s\n", s
            exit 0
        }
        root_labels = 2
        if (n >= 3) {
            last2 = p[n-1] "." p[n]
            if (last2 in sfx) root_labels = 3
        }
        if (n <= root_labels) {
            printf "@\t%s\n", s
            exit 0
        }
        host = p[1]
        for (i = 2; i <= n - root_labels; i++) host = host "." p[i]
        root = p[n - root_labels + 1]
        for (i = n - root_labels + 2; i <= n; i++) root = root "." p[i]
        printf "%s\t%s\n", host, root
        exit 0
    }'
}

# 生成纯 ASCII 随机 nonce（不依赖 /dev/urandom 二进制）
prov_nonce() {
    local ts pid rand
    ts=$(date -u +%s 2>/dev/null || echo 0)
    pid=$$
    rand=$(awk 'BEGIN { srand(); printf "%d%d", int(rand()*1000000), int(rand()*1000000) }' 2>/dev/null)
    printf '%s%s%s' "$ts" "$pid" "$rand"
}

# 根据服务商类型返回驱动脚本路径（严格白名单）
provider_driver_path() {
    case "$1" in
        cloudflare|aliyun|dnspod|duckdns|webhook)
            printf '%s/%s.sh\n' "$MINIGATE_PROVIDERS_DIR" "$1"
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# 加载指定 prov_id 的驱动
provider_load() {
    local prov_id="$1" ptype drv
    [ -n "$prov_id" ] || return 1
    ptype=$(prov_uci_get "$prov_id" type)
    drv=$(provider_driver_path "$ptype") || return 1
    [ -r "$drv" ] || return 1
    # shellcheck source=/dev/null
    . "$drv"
}

# 如果直接作为 CLI 执行 common.sh，则按 prov_id 分发对应驱动动作
if [ "${MINIGATE_PROVIDER_LIBRARY_ONLY:-0}" != "1" ]; then
    case "${0##*/}" in
        common.sh)
            if [ -n "${1:-}" ] && [ -n "${2:-}" ]; then
                _cmd="$1"; _pid="$2"; shift 2
                if ! provider_load "$_pid"; then
                    if [ "$_cmd" = "test" ]; then
                        prov_test_json 0 "不支持或不存在的服务商类型"
                    fi
                    exit 1
                fi
                case "$_cmd" in
                    test) provider_test "$_pid" "$@" ;;
                    domains) provider_domains "$_pid" "$@" ;;
                    upsert) provider_upsert "$_pid" "$@" ;;
                    acme_env) provider_acme_env "$_pid" "$@" ;;
                    *)
                        echo "用法: $0 {test|domains|upsert|acme_env} <prov_id> [args...]" >&2
                        exit 2
                        ;;
                esac
                exit $?
            fi
            ;;
    esac
fi
