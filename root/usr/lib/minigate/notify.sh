#!/bin/sh
# MiniGate 事件通知中心（支持飞书/钉钉/企业微信/Telegram/Bark/Server酱/自定义 Webhook）
# 纯 POSIX sh，短超时异步发送不阻塞主流程，支持 cooldown 冷却去重与恢复通知

MINIGATE_LIB_DIR="${MINIGATE_LIB_DIR:-/usr/lib/minigate}"
MINIGATE_PROVIDERS_DIR="${MINIGATE_PROVIDERS_DIR:-${MINIGATE_LIB_DIR}/providers}"
NOTIFY_DIR="${MINIGATE_NOTIFY_DIR:-/var/run/minigate/notify}"
NOTIFY_LOG="${MINIGATE_NOTIFY_LOG:-/var/log/minigate-notify.log}"
NOTIFY_SYNC="${MINIGATE_NOTIFY_SYNC:-0}"

if [ -r "${MINIGATE_PROVIDERS_DIR}/common.sh" ]; then
    MINIGATE_PROVIDER_LIBRARY_ONLY=1 . "${MINIGATE_PROVIDERS_DIR}/common.sh"
fi

n_log() {
    mkdir -p "$(dirname "$NOTIFY_LOG")" 2>/dev/null || true
    printf '%s [NOTIFY] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$NOTIFY_LOG" 2>/dev/null || true
    if [ -f "$NOTIFY_LOG" ] && [ "$(wc -c < "$NOTIFY_LOG" 2>/dev/null || echo 0)" -gt 262144 ]; then
        tail -n 300 "$NOTIFY_LOG" > "${NOTIFY_LOG}.tmp.$$" 2>/dev/null && mv -f "${NOTIFY_LOG}.tmp.$$" "$NOTIFY_LOG" 2>/dev/null || true
    fi
}

n_uci_get() {
    uci -q get "minigate.${1}.${2}" 2>/dev/null
}

n_safe_key() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9_-' '_'
}

n_render_custom() {
    MG_TPL="$1" MG_EV="$2" MG_TI="$3" MG_MS="$4" MG_TM="$5" MG_HN="$6" \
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
        s = rep(s, "#{event}", ENVIRON["MG_EV"])
        s = rep(s, "#{title}", ENVIRON["MG_TI"])
        s = rep(s, "#{message}", ENVIRON["MG_MS"])
        s = rep(s, "#{time}", ENVIRON["MG_TM"])
        s = rep(s, "#{host}", ENVIRON["MG_HN"])
        printf "%s", s
        exit 0
    }'
}

# 检查 notifier 是否订阅了指定事件（恢复事件跟随对应的失败事件订阅）
n_event_subscribed() {
    local nid="$1" event="$2" match_ev="$2" events ev
    case "$event" in
        ddns_recovered) match_ev="ddns_failed" ;;
        cert_recovered) match_ev="cert_renew_failed" ;;
    esac
    events=$(uci -q get "minigate.${nid}.events" 2>/dev/null)
    [ -n "$events" ] || return 1
    for ev in $events; do
        if [ "$ev" = "$event" ] || [ "$ev" = "$match_ev" ] || [ "$ev" = "all" ]; then
            return 0
        fi
    done
    return 1
}

# 是否为需要冷却去重的告警类事件
n_is_alert_event() {
    case "$1" in
        *_failed|*_expiring|lg_ip_banned) return 0 ;;
        *) return 1 ;;
    esac
}

# 是否为恢复类事件，并输出对应的告警事件名
n_recovery_base_event() {
    case "$1" in
        ddns_recovered) echo "ddns_failed"; return 0 ;;
        cert_recovered) echo "cert_renew_failed"; return 0 ;;
        *_recovered) printf '%s_failed\n' "${1%_recovered}"; return 0 ;;
        *) return 1 ;;
    esac
}

# 冷却去重判定：返回 0 表示应当发送，返回 1 表示跳过
n_check_cooldown() {
    local nid="$1" event="$2" dedup_key="$3"
    local cooldown now base_ev key active_file ts_file last_ts

    mkdir -p "$NOTIFY_DIR" 2>/dev/null || true
    now=$(date +%s 2>/dev/null || echo 0)
    cooldown=$(n_uci_get "$nid" cooldown)
    case "$cooldown" in ''|*[!0-9]*) cooldown=3600 ;; esac

    if base_ev=$(n_recovery_base_event "$event"); then
        key="$(n_safe_key "${nid}_${base_ev}_${dedup_key}")"
        active_file="${NOTIFY_DIR}/${key}.active"
        ts_file="${NOTIFY_DIR}/${key}.ts"
        if [ -f "$active_file" ]; then
            rm -f "$active_file" "$ts_file" 2>/dev/null || true
            return 0
        fi
        return 1
    fi

    if n_is_alert_event "$event"; then
        key="$(n_safe_key "${nid}_${event}_${dedup_key}")"
        active_file="${NOTIFY_DIR}/${key}.active"
        ts_file="${NOTIFY_DIR}/${key}.ts"
        if [ -f "$ts_file" ] && [ "$cooldown" -gt 0 ]; then
            last_ts=$(head -n 1 "$ts_file" 2>/dev/null)
            case "$last_ts" in ''|*[!0-9]*) last_ts=0 ;; esac
            if [ "$now" -ge "$last_ts" ] && [ $((now - last_ts)) -lt "$cooldown" ]; then
                return 1
            fi
        fi
        printf '%s\n' "$now" > "$ts_file" 2>/dev/null || true
        : > "$active_file" 2>/dev/null || true
        return 0
    fi

    return 0
}

# 通过指定 notifier 发送一条消息（返回 0 成功，1 失败，并输出可读错误信息到 stdout）
n_deliver_one() {
    local nid="$1" event="$2" title="$3" message="$4"
    local ntype url secret chat_id method body_tpl headers_raw
    local now_str host_name esc_title esc_msg esc_text
    local req_url req_method="POST" req_headers="" req_body=""
    local ts ts_ms sign enc_sign cfg body_tmp resp_tmp http_code line

    ntype=$(n_uci_get "$nid" type)
    url=$(n_uci_get "$nid" url)
    secret=$(n_uci_get "$nid" secret)
    chat_id=$(n_uci_get "$nid" chat_id)
    method=$(n_uci_get "$nid" method)
    body_tpl=$(n_uci_get "$nid" body_template)

    now_str=$(date '+%Y-%m-%d %H:%M:%S')
    host_name=$(uci -q get system.@system[0].hostname 2>/dev/null || hostname 2>/dev/null || echo "OpenWrt")
    esc_title=$(json_escape "$title")
    esc_msg=$(json_escape "$message")
    esc_text=$(json_escape "${title}
${message}")

    case "$ntype" in
        feishu)
            [ -n "$url" ] || { echo "缺少飞书 Webhook URL"; return 1; }
            req_url="$url"
            req_headers="Content-Type: application/json"
            if [ -n "$secret" ]; then
                ts=$(date +%s)
                # 飞书签名算法：以 "${ts}\n${secret}" 为 HMAC-SHA256 密钥对空串签名并 Base64
                sign=$(printf '' | hmac_sha256_b64 "${ts}
${secret}")
                req_body="{\"timestamp\":\"${ts}\",\"sign\":\"$(json_escape "$sign")\",\"msg_type\":\"text\",\"content\":{\"text\":\"${esc_text}\"}}"
            else
                req_body="{\"msg_type\":\"text\",\"content\":{\"text\":\"${esc_text}\"}}"
            fi
            ;;
        dingtalk)
            [ -n "$url" ] || { echo "缺少钉钉 Webhook URL"; return 1; }
            req_url="$url"
            req_headers="Content-Type: application/json"
            if [ -n "$secret" ]; then
                ts_ms="$(date +%s)000"
                sign=$(printf '%s\n%s' "$ts_ms" "$secret" | hmac_sha256_b64 "$secret")
                enc_sign=$(url_encode "$sign")
                case "$req_url" in
                    *\?*) req_url="${req_url}&timestamp=${ts_ms}&sign=${enc_sign}" ;;
                    *)    req_url="${req_url}?timestamp=${ts_ms}&sign=${enc_sign}" ;;
                esac
            fi
            req_body="{\"msgtype\":\"text\",\"text\":{\"content\":\"${esc_text}\"}}"
            ;;
        wecom)
            [ -n "$url" ] || { echo "缺少企业微信 Webhook URL"; return 1; }
            req_url="$url"
            req_headers="Content-Type: application/json"
            req_body="{\"msgtype\":\"text\",\"text\":{\"content\":\"${esc_text}\"}}"
            ;;
        telegram)
            if [ -n "$url" ]; then
                case "$url" in
                    http://*|https://*) req_url="$url" ;;
                    *) req_url="https://api.telegram.org/bot${url}/sendMessage" ;;
                esac
            elif [ -n "$secret" ]; then
                req_url="https://api.telegram.org/bot${secret}/sendMessage"
            else
                echo "缺少 Telegram Bot URL 或 Token"
                return 1
            fi
            [ -n "$chat_id" ] || { echo "缺少 Telegram Chat ID"; return 1; }
            req_headers="Content-Type: application/json"
            req_body="{\"chat_id\":\"$(json_escape "$chat_id")\",\"text\":\"${esc_text}\"}"
            ;;
        bark)
            [ -n "$url" ] || { echo "缺少 Bark 推送地址"; return 1; }
            req_url="$url"
            req_headers="Content-Type: application/json"
            req_body="{\"title\":\"${esc_title}\",\"body\":\"${esc_msg}\"}"
            ;;
        serverchan)
            [ -n "$url" ] || { echo "缺少 Server酱 / PushPlus 推送地址"; return 1; }
            req_url="$url"
            req_headers="Content-Type: application/json"
            req_body="{\"title\":\"${esc_title}\",\"desp\":\"${esc_msg}\",\"content\":\"${esc_msg}\"}"
            ;;
        custom)
            [ -n "$url" ] || { echo "缺少自定义通知 URL"; return 1; }
            req_url="$url"
            req_method=$(printf '%s' "${method:-POST}" | tr 'a-z' 'A-Z')
            case "$req_method" in GET|POST|PUT|PATCH) ;; *) req_method="POST" ;; esac
            headers_raw=$(prov_uci_list "$nid" header)
            [ -n "$headers_raw" ] || headers_raw=$(n_uci_get "$nid" headers)
            req_headers="$headers_raw"
            if [ -n "$body_tpl" ]; then
                req_body=$(n_render_custom "$body_tpl" "$event" "$title" "$message" "$now_str" "$host_name")
            else
                [ -n "$req_headers" ] || req_headers="Content-Type: application/json"
                req_body="{\"event\":\"$(json_escape "$event")\",\"title\":\"${esc_title}\",\"message\":\"${esc_msg}\",\"time\":\"${now_str}\",\"host\":\"$(json_escape "$host_name")\"}"
            fi
            ;;
        *)
            echo "不支持的通知通道类型: ${ntype:-空}"
            return 1
            ;;
    esac

    case "$req_url" in
        http://*|https://*) ;;
        *) echo "通知 URL 协议无效"; return 1 ;;
    esac

    cfg="url = \"$(curl_cfg_escape "$req_url")\"
request = \"${req_method}\""
    if [ -n "$req_headers" ]; then
        while IFS= read -r line; do
            line=$(printf '%s' "$line" | tr -d '\r')
            [ -n "$line" ] || continue
            cfg="${cfg}
header = \"$(curl_cfg_escape "$line")\""
        done <<EOF
$req_headers
EOF
    fi

    resp_tmp=$(mktemp /tmp/minigate-notify-resp.XXXXXX) || { echo "无法创建临时文件"; return 1; }
    chmod 600 "$resp_tmp" 2>/dev/null || true

    if [ -n "$req_body" ] && [ "$req_method" != "GET" ]; then
        body_tmp=$(mktemp /tmp/minigate-notify-body.XXXXXX) || { rm -f "$resp_tmp"; echo "无法创建临时文件"; return 1; }
        chmod 600 "$body_tmp" 2>/dev/null || true
        printf '%s' "$req_body" > "$body_tmp"
        http_code=$(printf '%s\n' "$cfg" | curl -sS -o "$resp_tmp" -w '%{http_code}' \
            --connect-timeout 3 --max-time 5 -K - --data-binary "@${body_tmp}" 2>/dev/null)
        rm -f "$body_tmp"
    else
        http_code=$(printf '%s\n' "$cfg" | curl -sS -o "$resp_tmp" -w '%{http_code}' \
            --connect-timeout 3 --max-time 5 -K - 2>/dev/null)
    fi

    rm -f "$resp_tmp"
    case "$http_code" in
        2??)
            echo "发送成功 (HTTP ${http_code})"
            return 0
            ;;
        *)
            echo "发送失败 (HTTP ${http_code:-000})"
            return 1
            ;;
    esac
}

cmd_send() {
    local event="$1" title="$2" message="$3" dedup_key="${4:-default}"
    [ -n "$event" ] || return 1

    local sections nid enabled
    sections=$(uci -q -X show minigate 2>/dev/null | grep '=notifier$' | cut -d. -f2 | cut -d= -f1)
    [ -n "$sections" ] || return 0

    for nid in $sections; do
        enabled=$(n_uci_get "$nid" enabled)
        [ "$enabled" = "1" ] || continue
        n_event_subscribed "$nid" "$event" || continue
        n_check_cooldown "$nid" "$event" "$dedup_key" || continue

        if [ "$NOTIFY_SYNC" = "1" ]; then
            local res
            res=$(n_deliver_one "$nid" "$event" "$title" "$message")
            if [ $? -eq 0 ]; then
                n_log "${nid} [${event}] ${title}: ${res}"
            else
                n_log "${nid} [${event}] ${title}: ${res}"
            fi
        else
            (
                res=$(n_deliver_one "$nid" "$event" "$title" "$message")
                n_log "${nid} [${event}] ${title}: ${res}"
            ) </dev/null >/dev/null 2>&1 &
        fi
    done
    return 0
}

cmd_test() {
    local nid="$1" name msg
    if [ -z "$nid" ]; then
        prov_test_json 0 "缺少通知通道 ID"
        return 1
    fi
    if [ "$(uci -q get "minigate.${nid}" 2>/dev/null)" != "notifier" ]; then
        prov_test_json 0 "未找到指定的通知通道: ${nid}"
        return 1
    fi
    name=$(n_uci_get "$nid" name)
    msg=$(n_deliver_one "$nid" "test" "MiniGate 测试通知" "通道「${name:-$nid}」连接测试成功 ($(date '+%Y-%m-%d %H:%M:%S'))")
    if [ $? -eq 0 ]; then
        n_log "${nid} [test]: ${msg}"
        prov_test_json 1 "${msg}"
        return 0
    else
        n_log "${nid} [test]: ${msg}"
        prov_test_json 0 "${msg}"
        return 1
    fi
}

if [ "${MINIGATE_NOTIFY_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

case "${1:-}" in
    send) shift; cmd_send "$@" ;;
    test) shift; cmd_test "$@" ;;
    *)
        echo "用法: $0 {send <event> <title> <message> [dedup_key]|test <notifier_id>}" >&2
        exit 2
        ;;
esac
