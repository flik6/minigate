#!/bin/sh
# MiniGate 自定义 Webhook DDNS 服务商驱动（仅支持 DDNS，不支持 ACME DNS-01）

if ! command -v split_domain_parts >/dev/null 2>&1; then
    _wh_dir=$(dirname "$0")
    [ -r "${_wh_dir}/common.sh" ] && . "${_wh_dir}/common.sh" || . "${MINIGATE_PROVIDERS_DIR:-/usr/lib/minigate/providers}/common.sh"
fi

# 模板占位符替换：支持 #{domain} #{host} #{root_domain} #{record_type} #{ip} #{ip4} #{ip6} #{ttl}
# 使用 ENVIRON 传值与定界字符串替换，避免 & \ 等特殊字符被正则误解释
wh_render_template() {
    MG_TPL="$1" \
    MG_V_DOMAIN="$2" \
    MG_V_HOST="$3" \
    MG_V_ROOT="$4" \
    MG_V_RTYPE="$5" \
    MG_V_IP="$6" \
    MG_V_IP4="$7" \
    MG_V_IP6="$8" \
    MG_V_TTL="$9" \
    LC_ALL=C awk '
    function rep(s, pat, val,    idx, plen, out) {
        out = ""
        plen = length(pat)
        while ((idx = index(s, pat)) > 0) {
            out = out substr(s, 1, idx - 1) val
            s = substr(s, idx + plen)
        }
        return out s
    }
    BEGIN {
        s = ENVIRON["MG_TPL"]
        s = rep(s, "#{domain}", ENVIRON["MG_V_DOMAIN"])
        s = rep(s, "#{host}", ENVIRON["MG_V_HOST"])
        s = rep(s, "#{root_domain}", ENVIRON["MG_V_ROOT"])
        s = rep(s, "#{record_type}", ENVIRON["MG_V_RTYPE"])
        s = rep(s, "#{ip}", ENVIRON["MG_V_IP"])
        s = rep(s, "#{ip4}", ENVIRON["MG_V_IP4"])
        s = rep(s, "#{ip6}", ENVIRON["MG_V_IP6"])
        s = rep(s, "#{ttl}", ENVIRON["MG_V_TTL"])
        printf "%s", s
        exit 0
    }'
}

provider_domains() {
    # 自定义 Webhook 不提供域名列表枚举
    return 0
}

provider_test() {
    local prov_id="$1" url method
    url=$(prov_uci_get "$prov_id" webhook_url)
    method=$(prov_uci_get "$prov_id" webhook_method)
    method=$(printf '%s' "${method:-GET}" | tr 'a-z' 'A-Z')

    if [ -z "$url" ]; then
        prov_test_json 0 "缺少 Webhook URL"
        return 1
    fi
    case "$url" in
        http://*|https://*) ;;
        *)
            prov_test_json 0 "Webhook URL 必须以 http:// 或 https:// 开头"
            return 1
            ;;
    esac
    case "$method" in
        GET|POST|PUT|PATCH) ;;
        *)
            prov_test_json 0 "不支持的 HTTP 方法: ${method}"
            return 1
            ;;
    esac
    prov_test_json 1 "自定义 Webhook 配置格式有效（将在 DDNS 同步时实际调用）"
    return 0
}

# provider_upsert <prov_id> <domain> <record_type> <value> <ttl> [ip4=...] [ip6=...]
provider_upsert() {
    local prov_id="$1" domain="$2" rtype="$3" value="$4" ttl="${5:-120}"
    shift 5 2>/dev/null || true

    local ip4="" ip6="" flag
    for flag in "$@"; do
        case "$flag" in
            ip4=*) ip4="${flag#ip4=}" ;;
            ip6=*) ip6="${flag#ip6=}" ;;
        esac
    done

    rtype=$(printf '%s' "$rtype" | tr 'a-z' 'A-Z')
    [ -z "$ip4" ] && [ "$rtype" = "A" ] && ip4="$value"
    [ -z "$ip6" ] && [ "$rtype" = "AAAA" ] && ip6="$value"

    local url_tpl method headers_tpl body_tpl success_match
    url_tpl=$(prov_uci_get "$prov_id" webhook_url)
    method=$(prov_uci_get "$prov_id" webhook_method)
    method=$(printf '%s' "${method:-GET}" | tr 'a-z' 'A-Z')
    headers_tpl=$(prov_uci_get "$prov_id" webhook_headers)
    [ -n "$headers_tpl" ] || headers_tpl=$(prov_uci_list "$prov_id" webhook_header)
    body_tpl=$(prov_uci_get "$prov_id" webhook_body)
    success_match=$(prov_uci_get "$prov_id" webhook_success_match)

    case "$url_tpl" in http://*|https://*) ;; *) echo "false"; return 1 ;; esac
    case "$method" in GET|POST|PUT|PATCH) ;; *) echo "false"; return 1 ;; esac

    local parts host root
    parts=$(split_domain_parts "$domain") || { echo "false"; return 1; }
    host=$(printf '%s' "$parts" | awk -F '\t' '{print $1}')
    root=$(printf '%s' "$parts" | awk -F '\t' '{print $2}')

    local rendered_url rendered_headers rendered_body
    rendered_url=$(wh_render_template "$url_tpl" \
        "$(url_encode "$domain")" "$(url_encode "$host")" "$(url_encode "$root")" \
        "$(url_encode "$rtype")" "$(url_encode_keep_colon "$value")" \
        "$(url_encode "$ip4")" "$(url_encode_keep_colon "$ip6")" "$(url_encode "$ttl")")

    rendered_headers=""
    if [ -n "$headers_tpl" ]; then
        rendered_headers=$(wh_render_template "$headers_tpl" \
            "$domain" "$host" "$root" "$rtype" "$value" "$ip4" "$ip6" "$ttl")
    fi

    rendered_body=""
    if [ -n "$body_tpl" ]; then
        rendered_body=$(wh_render_template "$body_tpl" \
            "$domain" "$host" "$root" "$rtype" "$value" "$ip4" "$ip6" "$ttl")
    fi

    # 构造 curl -K - 配置，URL / Header 不暴露在进程参数中；Body 走临时权限 0600 文件
    local cfg line body_tmp="" resp_tmp="" http_code resp_body=""
    cfg="url = \"$(curl_cfg_escape "$rendered_url")\"
request = \"${method}\""

    if [ -n "$rendered_headers" ]; then
        while IFS= read -r line; do
            line=$(printf '%s' "$line" | tr -d '\r')
            [ -n "$line" ] || continue
            cfg="${cfg}
header = \"$(curl_cfg_escape "$line")\""
        done <<EOF
$rendered_headers
EOF
    fi

    resp_tmp=$(mktemp /tmp/minigate-wh-resp.XXXXXX) || { echo "false"; return 1; }
    chmod 600 "$resp_tmp" 2>/dev/null || true

    if [ -n "$rendered_body" ] && [ "$method" != "GET" ]; then
        body_tmp=$(mktemp /tmp/minigate-wh-body.XXXXXX) || { rm -f "$resp_tmp"; echo "false"; return 1; }
        chmod 600 "$body_tmp" 2>/dev/null || true
        printf '%s' "$rendered_body" > "$body_tmp"
        http_code=$(printf '%s\n' "$cfg" | curl -sS -o "$resp_tmp" -w '%{http_code}' \
            --connect-timeout 10 --max-time 20 -K - --data-binary "@${body_tmp}" 2>/dev/null)
        rm -f "$body_tmp"
    else
        http_code=$(printf '%s\n' "$cfg" | curl -sS -o "$resp_tmp" -w '%{http_code}' \
            --connect-timeout 10 --max-time 20 -K - 2>/dev/null)
    fi

    resp_body=$(cat "$resp_tmp" 2>/dev/null)
    rm -f "$resp_tmp"

    case "$http_code" in
        2??) ;;
        *) echo "false"; return 1 ;;
    esac

    if [ -n "$success_match" ]; then
        if ! printf '%s' "$resp_body" | grep -Eq -- "$success_match"; then
            echo "false"
            return 1
        fi
    fi

    echo "changed"
    return 0
}

provider_acme_env() {
    echo "自定义 Webhook 通道仅支持 DDNS，不支持 ACME DNS-01 证书签发" >&2
    return 1
}

if [ "${MINIGATE_PROVIDER_LIBRARY_ONLY:-0}" != "1" ]; then
    case "${0##*/}" in
        webhook.sh)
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
