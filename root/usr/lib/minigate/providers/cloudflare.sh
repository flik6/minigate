#!/bin/sh
# MiniGate Cloudflare DNS 服务商驱动（支持 A/AAAA/CNAME/TXT、Zone ID 自动反查缓存、TTL、小黄云、ACME dns_cf）

if ! command -v split_domain_parts >/dev/null 2>&1; then
    _cf_dir=$(dirname "$0")
    [ -r "${_cf_dir}/common.sh" ] && . "${_cf_dir}/common.sh" || . "${MINIGATE_PROVIDERS_DIR:-/usr/lib/minigate/providers}/common.sh"
fi

CF_API_BASE="${MINIGATE_CF_API_BASE:-https://api.cloudflare.com/client/v4}"

cf_api_call() {
    local token="$1"
    shift
    printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$token" | \
        curl -sS --connect-timeout 10 --max-time 20 -H @- "$@" 2>/dev/null
}

cf_extract_error() {
    local resp="$1" msg
    msg=$(json_get "$resp" '$.errors[0].message')
    [ -n "$msg" ] && printf '%s' "$msg" || printf 'Cloudflare API 请求失败'
}

# 解析或反查 Zone ID，并缓存到 /var/run/minigate/zones/<prov_id>_<root>.zone
cf_resolve_zone_id() {
    local prov_id="$1" token="$2" domain="$3"
    local zone_id parts root safe_prov safe_root cache_file resp cand try_dom

    zone_id=$(prov_uci_get "$prov_id" zone_id)
    if [ -n "$zone_id" ]; then
        printf '%s\n' "$zone_id"
        return 0
    fi

    parts=$(split_domain_parts "$domain") || return 1
    root=$(printf '%s' "$parts" | awk -F '\t' '{print $2}')
    [ -n "$root" ] || return 1

    safe_prov=$(prov_safe_key "$prov_id")
    safe_root=$(prov_safe_key "$root")
    cache_file="${MINIGATE_ZONES_DIR}/${safe_prov}_${safe_root}.zone"
    if [ -f "$cache_file" ]; then
        zone_id=$(head -n 1 "$cache_file" 2>/dev/null | tr -d ' \r\n')
        if [ -n "$zone_id" ]; then
            printf '%s\n' "$zone_id"
            return 0
        fi
    fi

    # 依次尝试按拆分出的根域名、以及逐级向上剥离标签反查 Zone
    try_dom="$root"
    while [ -n "$try_dom" ]; do
        resp=$(cf_api_call "$token" "${CF_API_BASE}/zones?name=$(url_encode "$try_dom")&status=active")
        if [ "$(json_get "$resp" '$.success')" = "true" ]; then
            cand=$(json_get "$resp" '$.result[0].id')
            if [ -n "$cand" ]; then
                mkdir -p "$MINIGATE_ZONES_DIR" 2>/dev/null || true
                printf '%s\n' "$cand" > "${cache_file}.$$" 2>/dev/null && mv -f "${cache_file}.$$" "$cache_file" 2>/dev/null || true
                printf '%s\n' "$cand"
                return 0
            fi
        fi
        case "$try_dom" in
            *.*.*) try_dom="${try_dom#*.}" ;;
            *) break ;;
        esac
    done
    return 1
}

provider_domains() {
    local prov_id="$1" token zone_id resp domains
    token=$(prov_uci_get "$prov_id" api_token)
    [ -n "$token" ] || return 1
    zone_id=$(prov_uci_get "$prov_id" zone_id)

    resp=$(cf_api_call "$token" "${CF_API_BASE}/zones?per_page=50&status=active")
    if [ "$(json_get "$resp" '$.success')" = "true" ]; then
        domains=$(json_get "$resp" '$.result[*].name')
        if [ -n "$domains" ]; then
            printf '%s\n' "$domains"
            return 0
        fi
    fi

    if [ -n "$zone_id" ]; then
        resp=$(cf_api_call "$token" "${CF_API_BASE}/zones/${zone_id}")
        if [ "$(json_get "$resp" '$.success')" = "true" ]; then
            domains=$(json_get "$resp" '$.result.name')
            [ -n "$domains" ] && printf '%s\n' "$domains"
            return 0
        fi
    fi
    return 1
}

provider_test() {
    local prov_id="$1" token zone_id resp ok domains err_msg
    token=$(prov_uci_get "$prov_id" api_token)
    if [ -z "$token" ]; then
        prov_test_json 0 "缺少 Cloudflare API Token"
        return 1
    fi
    zone_id=$(prov_uci_get "$prov_id" zone_id)

    if [ -n "$zone_id" ]; then
        resp=$(cf_api_call "$token" "${CF_API_BASE}/zones/${zone_id}")
        ok=$(json_get "$resp" '$.success')
        if [ "$ok" = "true" ]; then
            domains=$(json_get "$resp" '$.result.name')
            prov_test_json 1 "Cloudflare 连接成功（已校验指定 Zone）" "$domains"
            return 0
        fi
        err_msg=$(cf_extract_error "$resp")
        prov_test_json 0 "Cloudflare Zone 校验失败: ${err_msg}"
        return 1
    fi

    resp=$(cf_api_call "$token" "${CF_API_BASE}/user/tokens/verify")
    ok=$(json_get "$resp" '$.success')
    if [ "$ok" != "true" ]; then
        err_msg=$(cf_extract_error "$resp")
        prov_test_json 0 "Cloudflare Token 无效: ${err_msg}"
        return 1
    fi
    domains=$(provider_domains "$prov_id" 2>/dev/null || true)
    prov_test_json 1 "Cloudflare Token 验证成功" "$domains"
    return 0
}

# provider_upsert <prov_id> <domain> <record_type> <value> <ttl> [proxied=0|1] [cleanup=1|0]
provider_upsert() {
    local prov_id="$1" domain="$2" rtype="$3" value="$4" ttl="${5:-120}"
    shift 5 2>/dev/null || true

    local proxied="0" cleanup="1" flag
    for flag in "$@"; do
        case "$flag" in
            proxied=*) proxied="${flag#proxied=}" ;;
            cleanup=*) cleanup="${flag#cleanup=}" ;;
        esac
    done

    local token zone_id
    token=$(prov_uci_get "$prov_id" api_token)
    if [ -z "$token" ]; then
        echo "false"
        return 1
    fi

    rtype=$(printf '%s' "$rtype" | tr 'a-z' 'A-Z')
    case "$rtype" in A|AAAA|CNAME|TXT) ;; *) echo "false"; return 1 ;; esac

    zone_id=$(cf_resolve_zone_id "$prov_id" "$token" "$domain")
    if [ -z "$zone_id" ]; then
        echo "false"
        return 1
    fi

    case "$ttl" in
        ''|auto|AUTO|0) ttl="1" ;;
        *[!0-9]*) ttl="120" ;;
    esac

    local proxied_json="false"
    if [ "$proxied" = "1" ] || [ "$proxied" = "true" ]; then
        case "$rtype" in
            A|AAAA|CNAME) proxied_json="true" ;;
            *) proxied_json="false" ;;
        esac
    fi
    # Cloudflare 代理模式下 TTL 必须为 1 (auto)
    [ "$proxied_json" = "true" ] && ttl="1"

    local enc_dom enc_val esc_dom esc_val body
    enc_dom=$(url_encode "$domain")
    enc_val=$(url_encode "$value")
    esc_dom=$(json_escape "$domain")
    esc_val=$(json_escape "$value")
    body="{\"type\":\"${rtype}\",\"name\":\"${esc_dom}\",\"content\":\"${esc_val}\",\"ttl\":${ttl},\"proxied\":${proxied_json}}"

    local resp result rids match_resp keep_id rid cur_proxied cur_ttl changed=0
    resp=$(cf_api_call "$token" "${CF_API_BASE}/zones/${zone_id}/dns_records?type=${rtype}&name=${enc_dom}")
    result=$(json_get "$resp" '$.success')
    [ "$result" = "true" ] || { echo "false"; return 1; }

    rids=$(json_get "$resp" '$.result[*].id')
    if [ -n "$rids" ]; then
        match_resp=$(cf_api_call "$token" "${CF_API_BASE}/zones/${zone_id}/dns_records?type=${rtype}&name=${enc_dom}&content=${enc_val}")
        result=$(json_get "$match_resp" '$.success')
        [ "$result" = "true" ] || { echo "false"; return 1; }
        keep_id=$(json_get "$match_resp" '$.result[0].id')
        cur_proxied=$(json_get "$match_resp" '$.result[0].proxied')
        cur_ttl=$(json_get "$match_resp" '$.result[0].ttl')

        if [ -z "$keep_id" ]; then
            for rid in $rids; do keep_id="$rid"; break; done
            resp=$(cf_api_call "$token" -X PUT -d "$body" "${CF_API_BASE}/zones/${zone_id}/dns_records/${keep_id}")
            result=$(json_get "$resp" '$.success')
            [ "$result" = "true" ] || { echo "false"; return 1; }
            changed=1
        elif [ -n "$cur_proxied" ] && [ "$cur_proxied" != "$proxied_json" ]; then
            resp=$(cf_api_call "$token" -X PUT -d "$body" "${CF_API_BASE}/zones/${zone_id}/dns_records/${keep_id}")
            result=$(json_get "$resp" '$.success')
            [ "$result" = "true" ] || { echo "false"; return 1; }
            changed=1
        elif [ "$proxied_json" = "false" ] && [ -n "$cur_ttl" ] && [ "$cur_ttl" != "$ttl" ]; then
            resp=$(cf_api_call "$token" -X PUT -d "$body" "${CF_API_BASE}/zones/${zone_id}/dns_records/${keep_id}")
            result=$(json_get "$resp" '$.success')
            [ "$result" = "true" ] || { echo "false"; return 1; }
            changed=1
        fi

        if [ "$cleanup" = "1" ]; then
            for rid in $rids; do
                [ "$rid" = "$keep_id" ] && continue
                resp=$(cf_api_call "$token" -X DELETE "${CF_API_BASE}/zones/${zone_id}/dns_records/${rid}")
                result=$(json_get "$resp" '$.success')
                [ "$result" = "true" ] || { echo "false"; return 1; }
                changed=1
            done
        fi
        [ "$changed" = "1" ] && echo "changed" || echo "unchanged"
        return 0
    else
        resp=$(cf_api_call "$token" -X POST -d "$body" "${CF_API_BASE}/zones/${zone_id}/dns_records")
        result=$(json_get "$resp" '$.success')
        [ "$result" = "true" ] && { echo "changed"; return 0; }
        echo "false"
        return 1
    fi
}

provider_acme_env() {
    local prov_id="$1" token zone_id
    token=$(prov_uci_get "$prov_id" api_token)
    [ -n "$token" ] || { echo "缺少 Cloudflare API Token" >&2; return 1; }
    zone_id=$(prov_uci_get "$prov_id" zone_id)

    unset CF_Account_ID CF_Key CF_Email CF_Zone_ID
    export CF_Token="$token"
    if [ -n "$zone_id" ]; then
        export CF_Zone_ID="$zone_id"
    else
        unset CF_Zone_ID
    fi
    ACME_DNS_PLUGIN="dns_cf"
    export ACME_DNS_PLUGIN
    echo "ACME_DNS_PLUGIN=dns_cf"
    return 0
}

if [ "${MINIGATE_PROVIDER_LIBRARY_ONLY:-0}" != "1" ]; then
    case "${0##*/}" in
        cloudflare.sh)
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
