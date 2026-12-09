#!/bin/sh
# MiniGate 阿里云 DNS (Alidns) 服务商驱动（RPC HMAC-SHA1 签名，兼容 OpenSSL 1.1.1 / 3.x）

if ! command -v split_domain_parts >/dev/null 2>&1; then
    _ali_dir=$(dirname "$0")
    [ -r "${_ali_dir}/common.sh" ] && . "${_ali_dir}/common.sh" || . "${MINIGATE_PROVIDERS_DIR:-/usr/lib/minigate/providers}/common.sh"
fi

ALIYUN_API_URL="${MINIGATE_ALIYUN_API_URL:-https://alidns.aliyuncs.com/}"

# 阿里云 Alidns RPC POST 请求：所有参数经标准输入 -d @- 传递，避免 AccessKeyId/Signature 出现在命令行
# 用法: ali_rpc_call <ak_id> <ak_secret> <Action> [Key=Value ...]
ali_rpc_call() {
    local ak_id="$1" ak_secret="$2" action="$3"
    shift 3

    local ts nonce params kv k v ek ev canonical string_to_sign sig body
    ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    nonce=$(prov_nonce)

    # 收集所有参数并逐项按 RFC 3986 编码后按 ASCII 字典序排列
    params=$(
        {
            printf '%s=%s\n' "AccessKeyId" "$(url_encode "$ak_id")"
            printf '%s=%s\n' "Action" "$(url_encode "$action")"
            printf '%s=%s\n' "Format" "JSON"
            printf '%s=%s\n' "SignatureMethod" "HMAC-SHA1"
            printf '%s=%s\n' "SignatureNonce" "$(url_encode "$nonce")"
            printf '%s=%s\n' "SignatureVersion" "1.0"
            printf '%s=%s\n' "Timestamp" "$(url_encode "$ts")"
            printf '%s=%s\n' "Version" "2015-01-09"
            for kv in "$@"; do
                k="${kv%%=*}"
                v="${kv#*=}"
                [ -n "$k" ] || continue
                ek=$(url_encode "$k")
                ev=$(url_encode "$v")
                printf '%s=%s\n' "$ek" "$ev"
            done
        } | LC_ALL=C sort
    )

    canonical=$(printf '%s\n' "$params" | awk 'BEGIN{out=""} NF>0{out=(out==""?$0:out"&"$0)} END{printf "%s", out}')
    string_to_sign="POST&%2F&$(url_encode "$canonical")"
    sig=$(printf '%s' "$string_to_sign" | hmac_sha1_b64 "${ak_secret}&")
    body="Signature=$(url_encode "$sig")&${canonical}"

    printf '%s' "$body" | curl -sS --connect-timeout 10 --max-time 20 \
        -X POST -H "Content-Type: application/x-www-form-urlencoded" \
        --data-binary @- "$ALIYUN_API_URL" 2>/dev/null
}

ali_has_error() {
    local code
    code=$(json_get "$1" '$.Code')
    [ -n "$code" ]
}

ali_error_msg() {
    local msg code
    code=$(json_get "$1" '$.Code')
    msg=$(json_get "$1" '$.Message')
    if [ -n "$msg" ]; then
        printf '%s (%s)' "$msg" "$code"
    elif [ -n "$code" ]; then
        printf '%s' "$code"
    else
        printf '阿里云 DNS API 请求失败'
    fi
}

provider_domains() {
    local prov_id="$1" ak_id ak_secret resp domains
    ak_id=$(prov_uci_get "$prov_id" access_key_id)
    ak_secret=$(prov_uci_get "$prov_id" access_key_secret)
    [ -n "$ak_id" ] && [ -n "$ak_secret" ] || return 1

    resp=$(ali_rpc_call "$ak_id" "$ak_secret" "DescribeDomains" "PageSize=100")
    [ -n "$resp" ] || return 1
    ali_has_error "$resp" && return 1
    domains=$(json_get "$resp" '$.Domains.Domain[*].DomainName')
    [ -n "$domains" ] && printf '%s\n' "$domains"
    return 0
}

provider_test() {
    local prov_id="$1" ak_id ak_secret resp domains
    ak_id=$(prov_uci_get "$prov_id" access_key_id)
    ak_secret=$(prov_uci_get "$prov_id" access_key_secret)
    if [ -z "$ak_id" ] || [ -z "$ak_secret" ]; then
        prov_test_json 0 "缺少阿里云 AccessKey ID 或 AccessKey Secret"
        return 1
    fi

    resp=$(ali_rpc_call "$ak_id" "$ak_secret" "DescribeDomains" "PageSize=50")
    if [ -z "$resp" ]; then
        prov_test_json 0 "无法连接到阿里云 DNS API"
        return 1
    fi
    if ali_has_error "$resp"; then
        prov_test_json 0 "阿里云 DNS 鉴权失败: $(ali_error_msg "$resp")"
        return 1
    fi
    domains=$(json_get "$resp" '$.Domains.Domain[*].DomainName')
    prov_test_json 1 "阿里云 DNS 连接成功" "$domains"
    return 0
}

# provider_upsert <prov_id> <domain> <record_type> <value> <ttl> [cleanup=1|0] [line=default]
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

    local ak_id ak_secret
    ak_id=$(prov_uci_get "$prov_id" access_key_id)
    ak_secret=$(prov_uci_get "$prov_id" access_key_secret)
    [ -n "$ak_id" ] && [ -n "$ak_secret" ] || { echo "false"; return 1; }

    rtype=$(printf '%s' "$rtype" | tr 'a-z' 'A-Z')
    case "$rtype" in A|AAAA|CNAME|TXT) ;; *) echo "false"; return 1 ;; esac

    case "$ttl" in
        ''|auto|AUTO|0|*[!0-9]*) ttl="600" ;;
    esac

    local parts rr root
    parts=$(split_domain_parts "$domain") || { echo "false"; return 1; }
    rr=$(printf '%s' "$parts" | awk -F '\t' '{print $1}')
    root=$(printf '%s' "$parts" | awk -F '\t' '{print $2}')
    [ -n "$rr" ] && [ -n "$root" ] || { echo "false"; return 1; }

    local resp i=0 rid r_rr r_type r_val r_ttl r_line
    local all_rids="" keep_id="" keep_val="" keep_ttl="" changed=0
    resp=$(ali_rpc_call "$ak_id" "$ak_secret" "DescribeDomainRecords" \
        "DomainName=${root}" "RRKeyWord=${rr}" "TypeKeyWord=${rtype}" "PageSize=100")
    if [ -z "$resp" ] || ali_has_error "$resp"; then
        echo "false"
        return 1
    fi

    # RRKeyWord 为模糊匹配，逐项过滤精确 RR 与 Type（以及可选 Line）
    while :; do
        rid=$(json_get "$resp" "$.DomainRecords.Record[${i}].RecordId")
        [ -n "$rid" ] || break
        r_rr=$(json_get "$resp" "$.DomainRecords.Record[${i}].RR")
        r_type=$(json_get "$resp" "$.DomainRecords.Record[${i}].Type")
        r_val=$(json_get "$resp" "$.DomainRecords.Record[${i}].Value")
        r_ttl=$(json_get "$resp" "$.DomainRecords.Record[${i}].TTL")
        r_line=$(json_get "$resp" "$.DomainRecords.Record[${i}].Line")
        i=$((i + 1))

        [ "$r_rr" = "$rr" ] && [ "$r_type" = "$rtype" ] || continue
        if [ -n "$line" ] && [ -n "$r_line" ] && [ "$r_line" != "$line" ]; then
            continue
        fi
        all_rids="${all_rids} ${rid}"
        if [ "$r_val" = "$value" ] && [ -z "$keep_id" ]; then
            keep_id="$rid"
            keep_val="$r_val"
            keep_ttl="$r_ttl"
        fi
    done

    local line_arg=""
    [ -n "$line" ] && line_arg="Line=${line}"

    if [ -n "$all_rids" ]; then
        if [ -z "$keep_id" ]; then
            for rid in $all_rids; do keep_id="$rid"; break; done
            if [ -n "$line_arg" ]; then
                resp=$(ali_rpc_call "$ak_id" "$ak_secret" "UpdateDomainRecord" \
                    "RecordId=${keep_id}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=${ttl}" "$line_arg")
            else
                resp=$(ali_rpc_call "$ak_id" "$ak_secret" "UpdateDomainRecord" \
                    "RecordId=${keep_id}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=${ttl}")
            fi
            # 免费版阿里云 DNS 最低 TTL 600，如因 TTL 过小失败自动回退 600 重试一次
            if ali_has_error "$resp" && [ "$ttl" -lt 600 ] 2>/dev/null; then
                if [ -n "$line_arg" ]; then
                    resp=$(ali_rpc_call "$ak_id" "$ak_secret" "UpdateDomainRecord" \
                        "RecordId=${keep_id}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=600" "$line_arg")
                else
                    resp=$(ali_rpc_call "$ak_id" "$ak_secret" "UpdateDomainRecord" \
                        "RecordId=${keep_id}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=600")
                fi
            fi
            if [ -z "$resp" ] || ali_has_error "$resp"; then
                # DomainRecordDuplicate 表示目标值已一致
                case "$(json_get "$resp" '$.Code')" in
                    DomainRecordDuplicate) ;;
                    *) echo "false"; return 1 ;;
                esac
            else
                changed=1
            fi
        fi

        if [ "$cleanup" = "1" ]; then
            for rid in $all_rids; do
                [ "$rid" = "$keep_id" ] && continue
                resp=$(ali_rpc_call "$ak_id" "$ak_secret" "DeleteDomainRecord" "RecordId=${rid}")
                if [ -z "$resp" ] || ali_has_error "$resp"; then
                    echo "false"
                    return 1
                fi
                changed=1
            done
        fi
        [ "$changed" = "1" ] && echo "changed" || echo "unchanged"
        return 0
    else
        if [ -n "$line_arg" ]; then
            resp=$(ali_rpc_call "$ak_id" "$ak_secret" "AddDomainRecord" \
                "DomainName=${root}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=${ttl}" "$line_arg")
        else
            resp=$(ali_rpc_call "$ak_id" "$ak_secret" "AddDomainRecord" \
                "DomainName=${root}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=${ttl}")
        fi
        if ali_has_error "$resp" && [ "$ttl" -lt 600 ] 2>/dev/null; then
            if [ -n "$line_arg" ]; then
                resp=$(ali_rpc_call "$ak_id" "$ak_secret" "AddDomainRecord" \
                    "DomainName=${root}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=600" "$line_arg")
            else
                resp=$(ali_rpc_call "$ak_id" "$ak_secret" "AddDomainRecord" \
                    "DomainName=${root}" "RR=${rr}" "Type=${rtype}" "Value=${value}" "TTL=600")
            fi
        fi
        if [ -z "$resp" ] || ali_has_error "$resp"; then
            echo "false"
            return 1
        fi
        echo "changed"
        return 0
    fi
}

provider_acme_env() {
    local prov_id="$1" ak_id ak_secret
    ak_id=$(prov_uci_get "$prov_id" access_key_id)
    ak_secret=$(prov_uci_get "$prov_id" access_key_secret)
    [ -n "$ak_id" ] && [ -n "$ak_secret" ] || { echo "缺少阿里云 AccessKey" >&2; return 1; }

    export Ali_Key="$ak_id"
    export Ali_Secret="$ak_secret"
    ACME_DNS_PLUGIN="dns_ali"
    export ACME_DNS_PLUGIN
    echo "ACME_DNS_PLUGIN=dns_ali"
    return 0
}

if [ "${MINIGATE_PROVIDER_LIBRARY_ONLY:-0}" != "1" ]; then
    case "${0##*/}" in
        aliyun.sh)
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
