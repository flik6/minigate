#!/bin/sh
# MiniGate DuckDNS 服务商驱动（单次 HTTPS GET 更新 IPv4/IPv6/TXT，Token 经 curl -K - 传递）

if ! command -v split_domain_parts >/dev/null 2>&1; then
    _dk_dir=$(dirname "$0")
    [ -r "${_dk_dir}/common.sh" ] && . "${_dk_dir}/common.sh" || . "${MINIGATE_PROVIDERS_DIR:-/usr/lib/minigate/providers}/common.sh"
fi

DUCKDNS_API_URL="${MINIGATE_DUCKDNS_API_URL:-https://www.duckdns.org/update}"

# 从 foo.duckdns.org / *.foo.duckdns.org / sub.foo.duckdns.org 提取 DuckDNS 注册子域名 foo
duckdns_extract_sub() {
    local d
    d=$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/^\*\.//; s/\.$//; s/\.duckdns\.org$//')
    # DuckDNS 仅接受顶级子域名段（如 sub.foo.duckdns.org 归属 foo）
    case "$d" in
        *.*) d="${d##*.}" ;;
    esac
    printf '%s' "$d"
}

provider_domains() {
    local prov_id="$1" raw item sub
    raw=$(prov_uci_get "$prov_id" domains)
    [ -n "$raw" ] || return 0
    for item in $(printf '%s' "$raw" | tr ',' ' '); do
        sub=$(duckdns_extract_sub "$item")
        [ -n "$sub" ] && printf '%s.duckdns.org\n' "$sub"
    done
    return 0
}

provider_test() {
    local prov_id="$1" token domains http_code
    token=$(prov_uci_get "$prov_id" token)
    if [ -z "$token" ]; then
        prov_test_json 0 "缺少 DuckDNS Token"
        return 1
    fi
    # 验证基本 Token 字符合法性与 DuckDNS 服务连通性（只读，不修改现有解析）
    case "$token" in
        *[!A-Za-z0-9_-]*)
            prov_test_json 0 "DuckDNS Token 包含非法字符"
            return 1
            ;;
    esac
    http_code=$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 "https://www.duckdns.org/" 2>/dev/null)
    case "$http_code" in
        2??|3??)
            domains=$(provider_domains "$prov_id" 2>/dev/null || true)
            prov_test_json 1 "DuckDNS 服务连通且 Token 格式有效（子域归属将在同步时校验）" "$domains"
            return 0
            ;;
        *)
            prov_test_json 0 "无法连接到 DuckDNS 服务（HTTP ${http_code:-000}）"
            return 1
            ;;
    esac
}

# provider_upsert <prov_id> <domain> <record_type> <value> <ttl> [extra_flags...]
provider_upsert() {
    local prov_id="$1" domain="$2" rtype="$3" value="$4"
    local token sub param url cfg resp first_line last_line
    token=$(prov_uci_get "$prov_id" token)
    [ -n "$token" ] || { echo "false"; return 1; }

    sub=$(duckdns_extract_sub "$domain")
    [ -n "$sub" ] || { echo "false"; return 1; }

    rtype=$(printf '%s' "$rtype" | tr 'a-z' 'A-Z')
    case "$rtype" in
        A)    param="ip=$(url_encode "$value")" ;;
        AAAA) param="ipv6=$(url_encode "$value")" ;;
        TXT)  param="txt=$(url_encode "$value")" ;;
        *)    echo "false"; return 1 ;;
    esac

    url="${DUCKDNS_API_URL}?domains=$(url_encode "$sub")&token=$(url_encode "$token")&${param}&verbose=true"
    cfg="url = \"$(curl_cfg_escape "$url")\""
    resp=$(safe_curl_config "$cfg")
    [ -n "$resp" ] || { echo "false"; return 1; }

    first_line=$(printf '%s\n' "$resp" | head -n 1 | tr -d '\r')
    last_line=$(printf '%s\n' "$resp" | tail -n 1 | tr -d '\r')
    if [ "$first_line" != "OK" ]; then
        echo "false"
        return 1
    fi
    if [ "$last_line" = "NOCHANGE" ]; then
        echo "unchanged"
    else
        echo "changed"
    fi
    return 0
}

provider_acme_env() {
    local prov_id="$1" token
    token=$(prov_uci_get "$prov_id" token)
    [ -n "$token" ] || { echo "缺少 DuckDNS Token" >&2; return 1; }

    export DuckDNS_Token="$token"
    ACME_DNS_PLUGIN="dns_duckdns"
    export ACME_DNS_PLUGIN
    echo "ACME_DNS_PLUGIN=dns_duckdns"
    return 0
}

if [ "${MINIGATE_PROVIDER_LIBRARY_ONLY:-0}" != "1" ]; then
    case "${0##*/}" in
        duckdns.sh)
            _act="${1:-}"; _id="${2:-}"
            [ -n "$_act" ] && [ -n "$_id" ] && shift 2
            case "$_act" in
                test) provider_test "$_id" "$@" ;;
                domains) provider_domains "$_id" "$@" ;;
                upsert) provider_upsert "$_id" "$@" ;;
                acme_env) provider_acme_env "$_id" "$@" ;;
            esac
            ;;
    esac
fi
