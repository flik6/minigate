#!/bin/sh
# MiniGate 腾讯云 DNSPod 服务商驱动
# 默认使用腾讯云 API v3 (TC3-HMAC-SHA256)，同时兼容 auth_mode='legacy' 旧版 DNSPod Token

if ! command -v split_domain_parts >/dev/null 2>&1; then
    _dp_dir=$(dirname "$0")
    [ -r "${_dp_dir}/common.sh" ] && . "${_dp_dir}/common.sh" || . "${MINIGATE_PROVIDERS_DIR:-/usr/lib/minigate/providers}/common.sh"
fi

TC3_HOST="${MINIGATE_TC3_HOST:-dnspod.tencentcloudapi.com}"
TC3_ENDPOINT="${MINIGATE_TC3_ENDPOINT:-https://${TC3_HOST}/}"
TC3_SERVICE="dnspod"
TC3_VERSION="2021-03-23"
DP_LEGACY_BASE="${MINIGATE_DP_LEGACY_BASE:-https://dnsapi.cn}"

# ============== 腾讯云 API v3 (TC3-HMAC-SHA256) ==============

tc3_api_call() {
    local secret_id="$1" secret_key="$2" action="$3" payload="${4:-\{\}}"
    local ts utc_date action_lower payload_hash canonical_headers signed_headers
    local canonical_req canonical_hash cred_scope string_to_sign
    local k_date k_service k_signing sig auth_header headers

    ts=$(date -u +%s)
    utc_date=$(date -u -d "@${ts}" '+%Y-%m-%d' 2>/dev/null || date -u '+%Y-%m-%d')
    action_lower=$(printf '%s' "$action" | tr 'A-Z' 'a-z')

    payload_hash=$(printf '%s' "$payload" | sha256_hex)
    canonical_headers="content-type:application/json; charset=utf-8
host:${TC3_HOST}
x-tc-action:${action_lower}
"
    signed_headers="content-type;host;x-tc-action"
    canonical_req="POST
/

${canonical_headers}
${signed_headers}
${payload_hash}"
    canonical_hash=$(printf '%s' "$canonical_req" | sha256_hex)

    cred_scope="${utc_date}/${TC3_SERVICE}/tc3_request"
    string_to_sign="TC3-HMAC-SHA256
${ts}
${cred_scope}
${canonical_hash}"

    k_date=$(printf '%s' "$utc_date" | hmac_sha256_hex "TC3${secret_key}")
    k_service=$(printf '%s' "$TC3_SERVICE" | hmac_sha256_hexkey "$k_date")
    k_signing=$(printf '%s' "tc3_request" | hmac_sha256_hexkey "$k_service")
    sig=$(printf '%s' "$string_to_sign" | hmac_sha256_hexkey "$k_signing")

    auth_header="TC3-HMAC-SHA256 Credential=${secret_id}/${cred_scope}, SignedHeaders=${signed_headers}, Signature=${sig}"
    headers="Authorization: ${auth_header}
Content-Type: application/json; charset=utf-8
Host: ${TC3_HOST}
X-TC-Action: ${action}
X-TC-Timestamp: ${ts}
X-TC-Version: ${TC3_VERSION}"

    printf '%s\n' "$headers" | curl -sS --connect-timeout 10 --max-time 20 \
        -X POST -H @- --data-raw "$payload" "$TC3_ENDPOINT" 2>/dev/null
}

tc3_error_code() {
    json_get "$1" '$.Response.Error.Code'
}

tc3_error_msg() {
    local code msg
    code=$(tc3_error_code "$1")
    msg=$(json_get "$1" '$.Response.Error.Message')
    if [ -n "$msg" ]; then
        printf '%s (%s)' "$msg" "$code"
    elif [ -n "$code" ]; then
        printf '%s' "$code"
    else
        printf '腾讯云 DNSPod API 请求失败'
    fi
}

# ============== 旧版 DNSPod Token 接口 ==============

dp_legacy_call() {
    local dp_id="$1" dp_key="$2" endpoint="$3" extra_form="$4"
    local body="login_token=$(url_encode "${dp_id},${dp_key}")&format=json&lang=cn"
    [ -n "$extra_form" ] && body="${body}&${extra_form}"
    printf '%s' "$body" | curl -sS --connect-timeout 10 --max-time 20 \
        -X POST -H "Content-Type: application/x-www-form-urlencoded" \
        -A "MiniGate-DDNS/2.0" --data-binary @- "${DP_LEGACY_BASE}/${endpoint}" 2>/dev/null
}

dp_is_legacy() {
    [ "$(prov_uci_get "$1" auth_mode)" = "legacy" ]
}

# ============== 统一导出接口 ==============

provider_domains() {
    local prov_id="$1" resp domains
    if dp_is_legacy "$prov_id"; then
        local dp_id dp_key code
        dp_id=$(prov_uci_get "$prov_id" dp_id)
        dp_key=$(prov_uci_get "$prov_id" dp_key)
        [ -n "$dp_id" ] && [ -n "$dp_key" ] || return 1
        resp=$(dp_legacy_call "$dp_id" "$dp_key" "Domain.List" "")
        code=$(json_get "$resp" '$.status.code')
        [ "$code" = "1" ] || return 1
        domains=$(json_get "$resp" '$.domains[*].name')
        [ -n "$domains" ] && printf '%s\n' "$domains"
        return 0
    fi

    local sid skey err
    sid=$(prov_uci_get "$prov_id" secret_id)
    skey=$(prov_uci_get "$prov_id" secret_key)
    [ -n "$sid" ] && [ -n "$skey" ] || return 1
    resp=$(tc3_api_call "$sid" "$skey" "DescribeDomainList" '{"Limit":100}')
    [ -n "$resp" ] || return 1
    err=$(tc3_error_code "$resp")
    [ -z "$err" ] || return 1
    domains=$(json_get "$resp" '$.Response.DomainList[*].Name')
    [ -n "$domains" ] && printf '%s\n' "$domains"
    return 0
}

provider_test() {
    local prov_id="$1" resp domains
    if dp_is_legacy "$prov_id"; then
        local dp_id dp_key code msg
        dp_id=$(prov_uci_get "$prov_id" dp_id)
        dp_key=$(prov_uci_get "$prov_id" dp_key)
        if [ -z "$dp_id" ] || [ -z "$dp_key" ]; then
            prov_test_json 0 "缺少旧版 DNSPod ID 或 Token"
            return 1
        fi
        resp=$(dp_legacy_call "$dp_id" "$dp_key" "Domain.List" "")
        code=$(json_get "$resp" '$.status.code')
        if [ "$code" != "1" ]; then
            msg=$(json_get "$resp" '$.status.message')
            prov_test_json 0 "DNSPod 旧版鉴权失败: ${msg:-未知错误}"
            return 1
        fi
        domains=$(json_get "$resp" '$.domains[*].name')
        prov_test_json 1 "DNSPod（旧版 Token）连接成功" "$domains"
        return 0
    fi

    local sid skey err
    sid=$(prov_uci_get "$prov_id" secret_id)
    skey=$(prov_uci_get "$prov_id" secret_key)
    if [ -z "$sid" ] || [ -z "$skey" ]; then
        prov_test_json 0 "缺少腾讯云 SecretId 或 SecretKey"
        return 1
    fi
    resp=$(tc3_api_call "$sid" "$skey" "DescribeDomainList" '{"Limit":100}')
    if [ -z "$resp" ]; then
        prov_test_json 0 "无法连接到腾讯云 DNSPod API"
        return 1
    fi
    err=$(tc3_error_code "$resp")
    if [ -n "$err" ]; then
        prov_test_json 0 "腾讯云 DNSPod 鉴权失败: $(tc3_error_msg "$resp")"
        return 1
    fi
    domains=$(json_get "$resp" '$.Response.DomainList[*].Name')
    prov_test_json 1 "腾讯云 DNSPod (API v3) 连接成功" "$domains"
    return 0
}

dp_upsert_legacy() {
    local prov_id="$1" root="$2" sub="$3" rtype="$4" value="$5" ttl="$6" cleanup="$7" line="$8"
    local dp_id dp_key resp code i=0 rid r_name r_type r_val all_rids="" keep_id="" changed=0
    dp_id=$(prov_uci_get "$prov_id" dp_id)
    dp_key=$(prov_uci_get "$prov_id" dp_key)
    [ -n "$dp_id" ] && [ -n "$dp_key" ] || { echo "false"; return 1; }
    [ -n "$line" ] || line="默认"

    resp=$(dp_legacy_call "$dp_id" "$dp_key" "Record.List" \
        "domain=$(url_encode "$root")&sub_domain=$(url_encode "$sub")&record_type=$(url_encode "$rtype")")
    code=$(json_get "$resp" '$.status.code')
    if [ "$code" != "1" ] && [ "$code" != "10" ]; then
        echo "false"
        return 1
    fi

    if [ "$code" = "1" ]; then
        while :; do
            rid=$(json_get "$resp" "$.records[${i}].id")
            [ -n "$rid" ] || break
            r_name=$(json_get "$resp" "$.records[${i}].name")
            r_type=$(json_get "$resp" "$.records[${i}].type")
            r_val=$(json_get "$resp" "$.records[${i}].value")
            i=$((i + 1))
            [ "$r_name" = "$sub" ] && [ "$r_type" = "$rtype" ] || continue
            all_rids="${all_rids} ${rid}"
            if [ "$r_val" = "$value" ] && [ -z "$keep_id" ]; then
                keep_id="$rid"
            fi
        done
    fi

    if [ -n "$all_rids" ]; then
        if [ -z "$keep_id" ]; then
            for rid in $all_rids; do keep_id="$rid"; break; done
            resp=$(dp_legacy_call "$dp_id" "$dp_key" "Record.Modify" \
                "domain=$(url_encode "$root")&record_id=$(url_encode "$keep_id")&sub_domain=$(url_encode "$sub")&record_type=$(url_encode "$rtype")&record_line=$(url_encode "$line")&value=$(url_encode "$value")&ttl=$(url_encode "$ttl")")
            code=$(json_get "$resp" '$.status.code')
            [ "$code" = "1" ] || { echo "false"; return 1; }
            changed=1
        fi
        if [ "$cleanup" = "1" ]; then
            for rid in $all_rids; do
                [ "$rid" = "$keep_id" ] && continue
                resp=$(dp_legacy_call "$dp_id" "$dp_key" "Record.Remove" \
                    "domain=$(url_encode "$root")&record_id=$(url_encode "$rid")")
                code=$(json_get "$resp" '$.status.code')
                [ "$code" = "1" ] || { echo "false"; return 1; }
                changed=1
            done
        fi
        [ "$changed" = "1" ] && echo "changed" || echo "unchanged"
        return 0
    else
        resp=$(dp_legacy_call "$dp_id" "$dp_key" "Record.Create" \
            "domain=$(url_encode "$root")&sub_domain=$(url_encode "$sub")&record_type=$(url_encode "$rtype")&record_line=$(url_encode "$line")&value=$(url_encode "$value")&ttl=$(url_encode "$ttl")")
        code=$(json_get "$resp" '$.status.code')
        [ "$code" = "1" ] && { echo "changed"; return 0; }
        echo "false"
        return 1
    fi
}

# provider_upsert <prov_id> <domain> <record_type> <value> <ttl> [cleanup=1|0] [line=默认]
provider_upsert() {
    local prov_id="$1" domain="$2" rtype="$3" value="$4" ttl="${5:-600}"
    shift 5 2>/dev/null || true

    local cleanup="1" line="" flag
    for flag in "$@"; do
        case "$flag" in
            cleanup=*) cleanup="${flag#cleanup=}" ;;
            line=*) line="${flag#line=}" ;;
        esac
    done

    rtype=$(printf '%s' "$rtype" | tr 'a-z' 'A-Z')
    case "$rtype" in A|AAAA|CNAME|TXT) ;; *) echo "false"; return 1 ;; esac
    case "$ttl" in
        ''|auto|AUTO|0|*[!0-9]*) ttl="600" ;;
    esac

    local parts sub root
    parts=$(split_domain_parts "$domain") || { echo "false"; return 1; }
    sub=$(printf '%s' "$parts" | awk -F '\t' '{print $1}')
    root=$(printf '%s' "$parts" | awk -F '\t' '{print $2}')
    [ -n "$sub" ] && [ -n "$root" ] || { echo "false"; return 1; }

    if dp_is_legacy "$prov_id"; then
        dp_upsert_legacy "$prov_id" "$root" "$sub" "$rtype" "$value" "$ttl" "$cleanup" "$line"
        return $?
    fi

    local sid skey
    sid=$(prov_uci_get "$prov_id" secret_id)
    skey=$(prov_uci_get "$prov_id" secret_key)
    [ -n "$sid" ] && [ -n "$skey" ] || { echo "false"; return 1; }
    [ -n "$line" ] || line="默认"

    local esc_root esc_sub esc_val esc_line payload resp err
    esc_root=$(json_escape "$root")
    esc_sub=$(json_escape "$sub")
    esc_val=$(json_escape "$value")
    esc_line=$(json_escape "$line")

    payload="{\"Domain\":\"${esc_root}\",\"Subdomain\":\"${esc_sub}\",\"RecordType\":\"${rtype}\",\"Limit\":100}"
    resp=$(tc3_api_call "$sid" "$skey" "DescribeRecordList" "$payload")
    [ -n "$resp" ] || { echo "false"; return 1; }
    err=$(tc3_error_code "$resp")
    if [ -n "$err" ] && [ "$err" != "ResourceNotFound.NoDataOfRecord" ]; then
        echo "false"
        return 1
    fi

    local i=0 rid r_name r_type r_val r_line all_rids="" keep_id="" changed=0
    if [ -z "$err" ]; then
        while :; do
            rid=$(json_get "$resp" "$.Response.RecordList[${i}].RecordId")
            [ -n "$rid" ] || break
            r_name=$(json_get "$resp" "$.Response.RecordList[${i}].Name")
            r_type=$(json_get "$resp" "$.Response.RecordList[${i}].Type")
            r_val=$(json_get "$resp" "$.Response.RecordList[${i}].Value")
            r_line=$(json_get "$resp" "$.Response.RecordList[${i}].Line")
            i=$((i + 1))

            [ "$r_name" = "$sub" ] && [ "$r_type" = "$rtype" ] || continue
            if [ -n "$r_line" ] && [ "$r_line" != "$line" ]; then
                continue
            fi
            all_rids="${all_rids} ${rid}"
            if [ "$r_val" = "$value" ] && [ -z "$keep_id" ]; then
                keep_id="$rid"
            fi
        done
    fi

    if [ -n "$all_rids" ]; then
        if [ -z "$keep_id" ]; then
            for rid in $all_rids; do keep_id="$rid"; break; done
            payload="{\"Domain\":\"${esc_root}\",\"RecordId\":${keep_id},\"SubDomain\":\"${esc_sub}\",\"RecordType\":\"${rtype}\",\"RecordLine\":\"${esc_line}\",\"Value\":\"${esc_val}\",\"TTL\":${ttl}}"
            resp=$(tc3_api_call "$sid" "$skey" "ModifyRecord" "$payload")
            err=$(tc3_error_code "$resp")
            if [ -n "$err" ] && [ "$ttl" -lt 600 ] 2>/dev/null; then
                payload="{\"Domain\":\"${esc_root}\",\"RecordId\":${keep_id},\"SubDomain\":\"${esc_sub}\",\"RecordType\":\"${rtype}\",\"RecordLine\":\"${esc_line}\",\"Value\":\"${esc_val}\",\"TTL\":600}"
                resp=$(tc3_api_call "$sid" "$skey" "ModifyRecord" "$payload")
                err=$(tc3_error_code "$resp")
            fi
            [ -z "$err" ] || { echo "false"; return 1; }
            changed=1
        fi
        if [ "$cleanup" = "1" ]; then
            for rid in $all_rids; do
                [ "$rid" = "$keep_id" ] && continue
                payload="{\"Domain\":\"${esc_root}\",\"RecordId\":${rid}}"
                resp=$(tc3_api_call "$sid" "$skey" "DeleteRecord" "$payload")
                err=$(tc3_error_code "$resp")
                [ -z "$err" ] || { echo "false"; return 1; }
                changed=1
            done
        fi
        [ "$changed" = "1" ] && echo "changed" || echo "unchanged"
        return 0
    else
        payload="{\"Domain\":\"${esc_root}\",\"SubDomain\":\"${esc_sub}\",\"RecordType\":\"${rtype}\",\"RecordLine\":\"${esc_line}\",\"Value\":\"${esc_val}\",\"TTL\":${ttl}}"
        resp=$(tc3_api_call "$sid" "$skey" "CreateRecord" "$payload")
        err=$(tc3_error_code "$resp")
        if [ -n "$err" ] && [ "$ttl" -lt 600 ] 2>/dev/null; then
            payload="{\"Domain\":\"${esc_root}\",\"SubDomain\":\"${esc_sub}\",\"RecordType\":\"${rtype}\",\"RecordLine\":\"${esc_line}\",\"Value\":\"${esc_val}\",\"TTL\":600}"
            resp=$(tc3_api_call "$sid" "$skey" "CreateRecord" "$payload")
            err=$(tc3_error_code "$resp")
        fi
        [ -z "$err" ] && { echo "changed"; return 0; }
        echo "false"
        return 1
    fi
}

provider_acme_env() {
    local prov_id="$1"
    if dp_is_legacy "$prov_id"; then
        local dp_id dp_key
        dp_id=$(prov_uci_get "$prov_id" dp_id)
        dp_key=$(prov_uci_get "$prov_id" dp_key)
        [ -n "$dp_id" ] && [ -n "$dp_key" ] || { echo "缺少旧版 DNSPod 凭证" >&2; return 1; }
        unset Tencent_SecretId Tencent_SecretKey
        export DP_Id="$dp_id"
        export DP_Key="$dp_key"
        ACME_DNS_PLUGIN="dns_dp"
        export ACME_DNS_PLUGIN
        echo "ACME_DNS_PLUGIN=dns_dp"
        return 0
    fi

    local sid skey
    sid=$(prov_uci_get "$prov_id" secret_id)
    skey=$(prov_uci_get "$prov_id" secret_key)
    [ -n "$sid" ] && [ -n "$skey" ] || { echo "缺少腾讯云 SecretId / SecretKey" >&2; return 1; }
    unset DP_Id DP_Key
    export Tencent_SecretId="$sid"
    export Tencent_SecretKey="$skey"
    ACME_DNS_PLUGIN="dns_tencent"
    export ACME_DNS_PLUGIN
    echo "ACME_DNS_PLUGIN=dns_tencent"
    return 0
}

if [ "${MINIGATE_PROVIDER_LIBRARY_ONLY:-0}" != "1" ]; then
    case "${0##*/}" in
        dnspod.sh)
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
