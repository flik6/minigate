#!/bin/sh
# MiniGate SSL / ACME v2 引擎
# 证书以 UCI config cert '<cert_id>' 为一等公民；支持通配符+多域名 SAN、CA 隔离、多账号防串号、手动导入校验与统一 TSV 缓存

MINIGATE_LIB_DIR="${MINIGATE_LIB_DIR:-/usr/lib/minigate}"
MINIGATE_PROVIDERS_DIR="${MINIGATE_PROVIDERS_DIR:-${MINIGATE_LIB_DIR}/providers}"
NOTIFY_SCRIPT="${MINIGATE_NOTIFY_SCRIPT:-${MINIGATE_LIB_DIR}/notify.sh}"
ACME_HOME="${MINIGATE_ACME_HOME:-/etc/minigate/acme/data}"
ACME_CA_BASE="${MINIGATE_ACME_CA_BASE:-/etc/minigate/acme/ca}"
ACME_BIN="${ACME_HOME}/acme.sh"
CERT_DIR="${MINIGATE_CERT_DIR:-/etc/minigate/certs}"
LOGFILE="${MINIGATE_ACME_LOG:-/var/log/minigate-acme.log}"
LOG_MAX_BYTES="${MINIGATE_ACME_LOG_MAX:-524288}"
PROXY_SCRIPT="${MINIGATE_PROXY_SCRIPT:-/usr/lib/minigate/proxy.sh}"
STATE_FILE="${MINIGATE_ACME_STATE:-/var/run/minigate/acme.state}"
CERT_STATE_DIR="${MINIGATE_CERT_STATE_DIR:-/var/run/minigate/certs}"
CERTS_CACHE="${MINIGATE_CERTS_CACHE:-/var/run/minigate/certs.cache}"
LOCK_FILE="${MINIGATE_ACME_LOCK:-/var/lock/minigate-acme.lock}"
ACME_WEBROOT="${MINIGATE_ACME_WEBROOT:-/var/run/minigate/acme-webroot}"

# 固定 acme.sh 版本并校验 GitHub 标签归档的 SHA-256
ACME_VERSION="3.1.6"
ACME_SHA256="0d3f9000ac44a6331314742a88c475f79134e24fc991997883652adc59efc486"
ACME_URL="https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_VERSION}.tar.gz"
DEFAULT_RENEW_DAYS=30
EXPIRY_WARN_DAYS=14

if [ -r "${MINIGATE_PROVIDERS_DIR}/common.sh" ]; then
    MINIGATE_PROVIDER_LIBRARY_ONLY=1 . "${MINIGATE_PROVIDERS_DIR}/common.sh"
fi

# 超过 512KB 自动裁剪保留尾部，避免撑爆 tmpfs
trim_acme_log() {
    local size
    [ -f "$LOGFILE" ] || return 0
    size=$(wc -c < "$LOGFILE" 2>/dev/null || echo 0)
    case "$size" in ''|*[!0-9]*) return 0 ;; esac
    if [ "$size" -gt "$LOG_MAX_BYTES" ]; then
        tail -c $((LOG_MAX_BYTES / 2)) "$LOGFILE" > "${LOGFILE}.tmp.$$" 2>/dev/null && \
            mv -f "${LOGFILE}.tmp.$$" "$LOGFILE" 2>/dev/null || true
    fi
}

log() {
    mkdir -p "$(dirname "$LOGFILE")" 2>/dev/null || true
    printf '%s [ACME] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOGFILE"
    trim_acme_log
}

lock_acme() {
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
    touch "$LOCK_FILE" 2>/dev/null || return 0
    exec 9>"$LOCK_FILE"
    flock -x 9
}

write_state() {
    local tmp
    mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || return 0
    tmp="${STATE_FILE}.$$"
    {
        printf 'result=%s\n' "$1"
        printf 'domain=%s\n' "$2"
        printf 'message=%s\n' "$3"
        printf 'time=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    } > "$tmp" && mv -f "$tmp" "$STATE_FILE"
}

write_cert_state() {
    local cert_id="$1" result="$2" msg="$3" domain="$4" tmp file
    [ -n "$cert_id" ] || return 0
    mkdir -p "$CERT_STATE_DIR" 2>/dev/null || return 0
    file="${CERT_STATE_DIR}/$(printf '%s' "$cert_id" | tr -c 'A-Za-z0-9_-' '_').state"
    tmp="${file}.$$"
    {
        printf 'cert_id=%s\n' "$cert_id"
        printf 'result=%s\n' "$result"
        printf 'domain=%s\n' "$domain"
        printf 'message=%s\n' "$msg"
        printf 'time=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    } > "$tmp" && mv -f "$tmp" "$file"
    write_state "$result" "${domain:-$cert_id}" "$msg"
}

acme_notify() {
    local event="$1" title="$2" msg="$3" key="$4"
    [ -r "$NOTIFY_SCRIPT" ] || return 0
    /bin/sh "$NOTIFY_SCRIPT" send "$event" "$title" "$msg" "$key" >/dev/null 2>&1 || true
}

valid_cert_id() {
    case "$1" in
        ''|_*|.|..|*[!A-Za-z0-9_-]*) return 1 ;;
        *) return 0 ;;
    esac
}

# 获取证书目录：若 UCI config cert.<id>.cert_dir 有值优先用之，否则 /etc/minigate/certs/<cert_id>
get_cert_dir() {
    local cert_id="$1" custom_dir
    custom_dir=$(uci -q get "minigate.${cert_id}.cert_dir" 2>/dev/null)
    if [ -n "$custom_dir" ]; then
        printf '%s\n' "$custom_dir"
    else
        printf '%s/%s\n' "$CERT_DIR" "$cert_id"
    fi
}

# 将 OpenSSL notAfter 字符串（如 "Dec 16 12:00:00 2026 GMT"）转为 UTC Unix 时间戳（纯 POSIX awk）
parse_openssl_time() {
    MG_TIME_STR="$1" LC_ALL=C awk '
    BEGIN {
        m["Jan"]=1; m["Feb"]=2; m["Mar"]=3; m["Apr"]=4; m["May"]=5; m["Jun"]=6
        m["Jul"]=7; m["Aug"]=8; m["Sep"]=9; m["Oct"]=10; m["Nov"]=11; m["Dec"]=12
        s = ENVIRON["MG_TIME_STR"]
        sub(/^[^=]*=/, "", s)
        gsub(/^[ \t]+|[ \t]+$/, "", s)
        n = split(s, p, /[ \t]+/)
        if (n < 4 || !(p[1] in m)) { print 0; exit 1 }
        mon = m[p[1]]
        day = p[2] + 0
        split(p[3], t, ":")
        hh = t[1] + 0; mm = t[2] + 0; ss = t[3] + 0
        y = p[4] + 0
        if (mon <= 2) y--
        era = int(y / 400)
        yoe = y - era * 400
        mp = (mon + 9) % 12
        doy = int((153 * mp + 2) / 5) + day - 1
        doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
        days = era * 146097 + doe - 719468
        printf "%d\n", days * 86400 + hh * 3600 + mm * 60 + ss
        exit 0
    }'
}

cert_expiry() {
    openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2
}

cert_expiry_epoch() {
    local raw
    raw=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null)
    [ -n "$raw" ] || { echo 0; return 1; }
    parse_openssl_time "$raw"
}

cert_is_valid() {
    [ -f "$1" ] && openssl x509 -checkend 0 -noout -in "$1" >/dev/null 2>&1
}

cert_valid_for_days() {
    local cert="$1" days="$2"
    [ -f "$cert" ] && openssl x509 -checkend $((days * 86400)) -noout -in "$cert" >/dev/null 2>&1
}

cert_is_staging() {
    openssl x509 -in "$1" -noout -issuer 2>/dev/null | grep -qiE 'staging|fake|invalid'
}

# 提取证书所有 DNS SAN（逗号分隔、小写、去重）；若无 SAN 扩展则回退读取 Subject CN
cert_san_csv() {
    local cert="$1" raw sans cn
    [ -f "$cert" ] || return 1
    raw=$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null)
    if [ -z "$raw" ]; then
        raw=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | awk '/X509v3 Subject Alternative Name/{getline; print; exit}')
    fi
    sans=$(printf '%s\n' "$raw" | LC_ALL=C awk '
        {
            line = $0
            while (match(line, /DNS:[^, \t\r\n]+/)) {
                tok = tolower(substr(line, RSTART + 4, RLENGTH - 4))
                if (tok != "" && !(tok in seen)) {
                    seen[tok] = 1
                    out = (out == "" ? tok : out "," tok)
                }
                line = substr(line, RSTART + RLENGTH)
            }
        }
        END { printf "%s", out }
    ')
    if [ -z "$sans" ]; then
        cn=$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | head -n 1 | tr 'A-Z' 'a-z' | tr -d ' \r\n')
        sans="$cn"
    fi
    printf '%s\n' "$sans"
}

# 校验单个域名是否合法（禁止 *.*.example.com 等多级非法通配符）
valid_cert_domain() {
    local d
    d=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    case "$d" in
        ''|*\*\.*\*.*|*.\*.*) return 1 ;;
        \*\.*)
            local rest="${d#\*.}"
            # 通配符后至少含两段标签（如 *.example.com）
            case "$rest" in
                *.* ) printf '%s\n' "$rest" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' ;;
                *) return 1 ;;
            esac
            ;;
        *\**) return 1 ;;
        *)
            printf '%s\n' "$d" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
            ;;
    esac
}

# 检查已有证书的 SAN 是否完整覆盖本次请求的全部域名
cert_covers_all_domains() {
    local cert="$1" req_domains="$2" existing d
    [ -f "$cert" ] || return 1
    existing=",$(cert_san_csv "$cert"),"
    for d in $req_domains; do
        d=$(printf '%s' "$d" | tr 'A-Z' 'a-z')
        case "$existing" in
            *",${d},"*) ;;
            *) return 1 ;;
        esac
    done
    return 0
}

# 清理 CA 隔离目录下 account.conf 中的 SAVED_* 凭证行，防止多账号串号污染
clean_saved_credentials() {
    local cfg_home="$1" acct tmp
    acct="${cfg_home}/account.conf"
    [ -f "$acct" ] || return 0
    tmp="${acct}.tmp.$$"
    grep -v '^SAVED_' "$acct" > "$tmp" 2>/dev/null || : > "$tmp"
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$acct"
}

# 解析 CA 对应的 acme.sh --server 参数
resolve_ca_server() {
    case "$1" in
        zerossl) echo "zerossl" ;;
        google)  echo "google" ;;
        buypass) echo "buypass" ;;
        *)       echo "letsencrypt" ;;
    esac
}

# 读取 config cert.<id>.domains（兼容 UCI list 与空格分隔）
get_cert_domains() {
    local cert_id="$1" raw
    raw=$(uci -q get "minigate.${cert_id}.domains" 2>/dev/null)
    if [ -z "$raw" ]; then
        raw=$(uci -q get "minigate.${cert_id}.domain" 2>/dev/null)
    fi
    printf '%s\n' "$raw" | tr ' ,' '\n\n' | awk 'NF>0 && !seen[tolower($0)]++ { print tolower($0) }'
}

# 读取默认续期提前天数
get_renew_days() {
    local days
    days=$(uci -q get minigate.acme.renew_days 2>/dev/null)
    case "$days" in ''|*[!0-9]*) days="$DEFAULT_RENEW_DAYS" ;; esac
    [ "$days" -ge 1 ] 2>/dev/null || days="$DEFAULT_RENEW_DAYS"
    echo "$days"
}

# 从尾部日志提取常见失败原因的中文排查建议
diagnose_acme_failure() {
    local tail_txt
    tail_txt=$(tail -n 40 "$LOGFILE" 2>/dev/null)
    if printf '%s' "$tail_txt" | grep -qiE 'invalid.*token|unauthorized|authentication|invalid access|SignatureDoesNotMatch|AuthFailure'; then
        echo "服务商 API 凭证无效或权限不足，请检查服务商配置"
    elif printf '%s' "$tail_txt" | grep -qiE 'invalid domain|zone.*not found|domain.*not found'; then
        echo "未在服务商账号下找到目标域名或 Zone ID 不匹配"
    elif printf '%s' "$tail_txt" | grep -qiE 'too many certificates|rateLimit|rate limit'; then
        echo "触发 CA 签发频率限制，请稍后重试或切换 ZeroSSL"
    elif printf '%s' "$tail_txt" | grep -qiE 'TXT record|DNS problem|NXDOMAIN|invalid response|timeout'; then
        echo "DNS-01 TXT 验证超时或记录未生效，可适当增大 DNS 等待秒数后重试"
    elif printf '%s' "$tail_txt" | grep -qiE 'eab|external account binding'; then
        echo "所选 CA 需要配置账户邮箱或 EAB 凭证"
    else
        echo "签发失败，请查看 ACME 日志排查"
    fi
}

download_acme() {
    local output="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 120 -o "$output" "$ACME_URL" 2>>"$LOGFILE" && return 0
    fi
    command -v wget >/dev/null 2>&1 && wget -qO "$output" "$ACME_URL" 2>>"$LOGFILE"
}

# 安装完整性检查：主程序 + dnsapi/ 目录（不再写死 dns_cf.sh）
acme_is_installed() {
    [ -x "$ACME_BIN" ] && [ -d "${ACME_HOME}/dnsapi" ]
}

# 精简未使用的 dnsapi/dns_*.sh（Flash 空间从 ~2.7MB 降至 ~0.5MB），不删除其他非 dns_*.sh 文件或目录
do_prune() {
    local quiet_if_clean="${1:-0}"
    local dnsapi_dir="${ACME_HOME}/dnsapi"
    local f base removed=0 kept=0
    [ -d "$dnsapi_dir" ] || {
        [ "$quiet_if_clean" = "1" ] || log "dnsapi 目录不存在，跳过精简: ${dnsapi_dir}"
        return 0
    }
    for f in "$dnsapi_dir"/dns_*.sh; do
        [ -f "$f" ] || [ -L "$f" ] || continue
        base="${f##*/}"
        case "$base" in
            dns_cf.sh|dns_ali.sh|dns_tencent.sh|dns_dp.sh|dns_duckdns.sh|dns_huaweicloud.sh|dns_porkbun.sh|dns_myapi.sh)
                kept=$((kept + 1))
                ;;
            *)
                rm -f "$f" && removed=$((removed + 1))
                ;;
        esac
    done
    if [ "$removed" -gt 0 ] || [ "$quiet_if_clean" != "1" ]; then
        log "已精简 acme.sh dnsapi：保留 ${kept} 个，移除 ${removed} 个未使用插件"
    fi
    return 0
}

do_install() {
    if acme_is_installed; then
        log "acme.sh 已安装"
        return 0
    fi
    log "下载 acme.sh ${ACME_VERSION} ..."
    mkdir -p "$ACME_HOME" "$CERT_DIR" "$ACME_CA_BASE"
    local work archive actual
    work=$(mktemp -d /tmp/minigate-acme.XXXXXX) || { log "无法创建临时目录"; return 1; }
    archive="${work}/acme.tar.gz"
    if ! download_acme "$archive"; then
        log "下载失败"; rm -rf "$work"; return 1
    fi
    actual=$(sha256sum "$archive" | awk '{print $1}')
    if [ "$actual" != "$ACME_SHA256" ]; then
        log "acme.sh 校验失败（SHA-256 不一致），已拒绝安装"
        rm -rf "$work"; return 1
    fi
    tar xzf "$archive" -C "$work" 2>>"$LOGFILE" || { log "解压失败"; rm -rf "$work"; return 1; }
    ( cd "${work}/acme.sh-${ACME_VERSION}" && ./acme.sh --install --home "$ACME_HOME" --no-cron --no-profile ) >> "$LOGFILE" 2>&1
    rm -rf "$work"
    trim_acme_log
    if acme_is_installed; then
        [ "${MINIGATE_KEEP_ALL_DNSAPI:-0}" = "1" ] || do_prune
        mkdir -p "${ACME_CA_BASE}/letsencrypt"
        "$ACME_BIN" --home "$ACME_HOME" --config-home "${ACME_CA_BASE}/letsencrypt" --set-default-ca --server letsencrypt >> "$LOGFILE" 2>&1 || true
        log "安装成功"
        return 0
    else
        log "安装失败"
        return 1
    fi
}

# 生成统一 TSV 缓存 /var/run/minigate/certs.cache
# 5 列：cert_id<TAB>prod|staging<TAB>expires_epoch<TAB>san_csv<TAB>cert_dir
do_refresh_cache() {
    local tmp sections cid cdir fullchain keyfile mode exp sans entry found_uci=0
    mkdir -p "$(dirname "$CERTS_CACHE")" 2>/dev/null || return 1
    tmp="${CERTS_CACHE}.tmp.$$"
    : > "$tmp"

    sections=$(uci -q -X show minigate 2>/dev/null | grep '=cert$' | cut -d. -f2 | cut -d= -f1)
    for cid in $sections; do
        found_uci=1
        cdir=$(get_cert_dir "$cid")
        fullchain="${cdir}/fullchain.pem"
        keyfile="${cdir}/key.pem"
        [ -f "$fullchain" ] && [ -f "$keyfile" ] || continue
        exp=$(cert_expiry_epoch "$fullchain" 2>/dev/null || echo 0)
        sans=$(cert_san_csv "$fullchain" 2>/dev/null || true)
        [ -n "$sans" ] || sans=$(get_cert_domains "$cid" | paste -sd',' - 2>/dev/null || true)
        if cert_is_staging "$fullchain"; then
            mode="staging"
        else
            mode="prod"
        fi
        printf '%s\t%s\t%s\t%s\t%s\n' "$cid" "$mode" "${exp:-0}" "$sans" "$cdir" >> "$tmp"
    done

    # 若尚未迁移为 config cert（无任何 cert UCI 段），扫描 CERT_DIR 兼容生成缓存
    if [ "$found_uci" = "0" ] && [ -d "$CERT_DIR" ]; then
        for cdir in "$CERT_DIR"/*; do
            [ -d "$cdir" ] && [ ! -L "$cdir" ] || continue
            entry="${cdir##*/}"
            [ "$entry" = "_default" ] && continue
            fullchain="${cdir}/fullchain.pem"
            keyfile="${cdir}/key.pem"
            [ -f "$fullchain" ] && [ -f "$keyfile" ] || continue
            exp=$(cert_expiry_epoch "$fullchain" 2>/dev/null || echo 0)
            sans=$(cert_san_csv "$fullchain" 2>/dev/null || true)
            if cert_is_staging "$fullchain"; then
                mode="staging"
            else
                mode="prod"
            fi
            printf '%s\t%s\t%s\t%s\t%s\n' "$entry" "$mode" "${exp:-0}" "$sans" "$cdir" >> "$tmp"
        done
    fi

    mv -f "$tmp" "$CERTS_CACHE"
    return 0
}

# 根据域名反查对应的 config cert ID（用于兼容旧版 acme.sh issue <domain> 调用）
find_cert_id_by_domain() {
    local target="$1" sections cid doms d
    target=$(printf '%s' "$target" | tr 'A-Z' 'a-z')
    sections=$(uci -q -X show minigate 2>/dev/null | grep '=cert$' | cut -d. -f2 | cut -d= -f1)
    for cid in $sections; do
        doms=$(get_cert_domains "$cid")
        for d in $doms; do
            if [ "$d" = "$target" ]; then
                echo "$cid"
                return 0
            fi
        done
    done
    return 1
}

# 签发单张 config cert 证书
# 用法: do_issue_cert <cert_id> [force_flag:0|1] [defer_reload:0|1]
do_issue_cert() {
    local cert_id="$1" force_req="${2:-0}" defer_reload="${3:-0}"
    if [ -z "$cert_id" ]; then
        log "未指定证书 ID"
        write_state error "" "未指定证书 ID"
        return 1
    fi

    # 兼容旧调用方式：如果传入的不是 config cert 节名，尝试按域名反查
    if [ "$(uci -q get "minigate.${cert_id}" 2>/dev/null)" != "cert" ]; then
        local mapped
        mapped=$(find_cert_id_by_domain "$cert_id")
        if [ -n "$mapped" ]; then
            cert_id="$mapped"
        else
            log "未找到证书配置: ${cert_id}"
            write_state error "$cert_id" "未找到证书配置: ${cert_id}"
            return 1
        fi
    fi

    local source prov_id staging ca key_type dns_sleep challenge_alias email eab_kid eab_hmac
    local domains primary_domain d cert_dir fullchain keyfile certfile renew_days
    source=$(uci -q get "minigate.${cert_id}.source" 2>/dev/null); source="${source:-acme_dns}"
    prov_id=$(uci -q get "minigate.${cert_id}.provider" 2>/dev/null)
    # 废除全局默认 staging=1；仅按本证书的 staging 字段决定（默认 0）
    staging=$(uci -q get "minigate.${cert_id}.staging" 2>/dev/null); staging="${staging:-0}"
    ca=$(uci -q get "minigate.${cert_id}.ca" 2>/dev/null)
    [ -n "$ca" ] || ca=$(uci -q get minigate.acme.ca 2>/dev/null)
    ca="${ca:-letsencrypt}"
    key_type=$(uci -q get "minigate.${cert_id}.key_type" 2>/dev/null)
    [ -n "$key_type" ] || key_type=$(uci -q get minigate.acme.key_type 2>/dev/null)
    key_type="${key_type:-ec-256}"
    dns_sleep=$(uci -q get "minigate.${cert_id}.dns_sleep" 2>/dev/null)
    challenge_alias=$(uci -q get "minigate.${cert_id}.challenge_alias" 2>/dev/null)
    email=$(uci -q get minigate.acme.email 2>/dev/null)
    eab_kid=$(uci -q get minigate.acme.eab_kid 2>/dev/null)
    eab_hmac=$(uci -q get minigate.acme.eab_hmac_key 2>/dev/null)
    renew_days=$(get_renew_days)

    if [ "$source" = "manual" ] || [ "$source" = "custom" ]; then
        log "${cert_id}: 手动导入证书不支持 ACME 自动签发"
        write_cert_state "$cert_id" error "手动上传的证书不支持自动签发，请重新上传替换" ""
        return 1
    fi

    domains=$(get_cert_domains "$cert_id")
    primary_domain=$(printf '%s\n' "$domains" | head -n 1)
    if [ -z "$domains" ] || [ -z "$primary_domain" ]; then
        log "${cert_id}: 未配置任何域名"
        write_cert_state "$cert_id" error "证书未配置任何域名" ""
        return 1
    fi

    for d in $domains; do
        if ! valid_cert_domain "$d"; then
            log "${cert_id}: 域名格式不合法: ${d}"
            write_cert_state "$cert_id" error "域名格式不合法: ${d}" "$primary_domain"
            return 1
        fi
        if [ "$source" = "acme_http" ]; then
            case "$d" in
                \*\.*)
                    log "${cert_id}: 通配符域名 ${d} 必须使用 DNS-01 验证，不支持 HTTP-01"
                    write_cert_state "$cert_id" error "通配符域名必须使用 DNS-01 验证" "$primary_domain"
                    return 1
                    ;;
            esac
        fi
    done

    if [ "$source" = "acme_dns" ]; then
        if [ -z "$prov_id" ]; then
            log "${cert_id}: DNS-01 签发缺少关联服务商"
            write_cert_state "$cert_id" error "缺少关联的 DNS 服务商" "$primary_domain"
            return 1
        fi
        local ptype
        ptype=$(uci -q get "minigate.${prov_id}.type" 2>/dev/null)
        if [ "$ptype" = "webhook" ]; then
            log "${cert_id}: 服务商 ${prov_id} 为自定义 Webhook，不支持 SSL DNS-01"
            write_cert_state "$cert_id" error "自定义 Webhook 通道不支持 SSL DNS-01 签发" "$primary_domain"
            return 1
        fi
    fi

    if ! do_install; then
        write_cert_state "$cert_id" error "acme.sh 安装失败" "$primary_domain"
        return 1
    fi

    cert_dir=$(get_cert_dir "$cert_id")
    fullchain="${cert_dir}/fullchain.pem"
    keyfile="${cert_dir}/key.pem"
    certfile="${cert_dir}/cert.pem"
    mkdir -p "$cert_dir"

    # 若现有证书未到期、与请求的 staging 模式一致且完整覆盖全部 SAN，且未强制重签，则跳过
    if [ "$force_req" != "1" ] && cert_valid_for_days "$fullchain" "$renew_days" && cert_covers_all_domains "$fullchain" "$domains"; then
        local existing_staging=0
        cert_is_staging "$fullchain" && existing_staging=1
        if [ "$existing_staging" = "$staging" ]; then
            log "跳过: ${cert_id} (${primary_domain}) 证书剩余超过 ${renew_days} 天且 SAN 一致 (过期: $(cert_expiry "$fullchain"))"
            write_cert_state "$cert_id" ok "证书剩余超过 ${renew_days} 天，未重复签发" "$primary_domain"
            do_refresh_cache
            return 0
        fi
    fi

    local kl="ec-256"
    case "$key_type" in
        ec-256|ec-384) kl="$key_type" ;;
        rsa-2048|2048) kl="2048" ;;
        rsa-4096|4096) kl="4096" ;;
    esac

    local ca_server config_home
    ca_server=$(resolve_ca_server "$ca")
    config_home="${ACME_CA_BASE}/${ca_server}"
    mkdir -p "$config_home"
    # 每次调用前清除 SAVED_* 凭证行，杜绝多账号串号
    clean_saved_credentials "$config_home"

    log "签发证书: ${cert_id} [$(echo $domains)] (ca=${ca_server} staging=${staging} source=${source})"
    write_cert_state "$cert_id" issuing "正在签发证书..." "$primary_domain"

    # 在独立子 Shell 内实时注入服务商凭证并执行 acme.sh，绝不污染父进程环境
    local ret
    (
        set -- --home "$ACME_HOME" --config-home "$config_home" --issue --server "$ca_server"
        [ "$staging" = "1" ] && set -- "$@" --staging

        if [ "$source" = "acme_dns" ]; then
            if ! provider_load "$prov_id"; then
                echo "无法加载服务商驱动: ${prov_id}" >&2
                exit 1
            fi
            if ! provider_acme_env "$prov_id" >/dev/null; then
                exit 1
            fi
            [ -n "${ACME_DNS_PLUGIN:-}" ] || { echo "服务商未提供 ACME DNS 插件" >&2; exit 1; }
            set -- "$@" --dns "$ACME_DNS_PLUGIN"
            case "$dns_sleep" in
                ''|0|*[!0-9]*) ;;
                *) set -- "$@" --dnssleep "$dns_sleep" ;;
            esac
            [ -n "$challenge_alias" ] && set -- "$@" --challenge-alias "$challenge_alias"
        elif [ "$source" = "acme_http" ]; then
            mkdir -p "$ACME_WEBROOT"
            set -- "$@" -w "$ACME_WEBROOT"
        else
            echo "不支持的签发模式: ${source}" >&2
            exit 1
        fi

        # 为 list domains 中的每个域名传 -d（支持通配符 *.example.com + 根域 example.com 同证签发）
        for d in $domains; do
            set -- "$@" -d "$d"
        done

        set -- "$@" --keylength "$kl"
        [ -n "$email" ] && set -- "$@" --accountemail "$email"
        set -- "$@" --cert-file "$certfile" --key-file "$keyfile" --fullchain-file "$fullchain"
        [ -f "$fullchain" ] || [ "$force_req" = "1" ] && set -- "$@" --force

        # ZeroSSL 首次注册账户（支持 EAB 或邮箱）
        if [ "$ca_server" = "zerossl" ] && [ ! -d "${config_home}/ca/acme.zerossl.com" ]; then
            if [ -n "$eab_kid" ] && [ -n "$eab_hmac" ]; then
                "$ACME_BIN" --home "$ACME_HOME" --config-home "$config_home" --register-account \
                    --server zerossl --eab-kid "$eab_kid" --eab-hmac-key "$eab_hmac" \
                    ${email:+--accountemail "$email"} >> "$LOGFILE" 2>&1 || true
            elif [ -n "$email" ]; then
                "$ACME_BIN" --home "$ACME_HOME" --config-home "$config_home" --register-account \
                    --server zerossl --accountemail "$email" >> "$LOGFILE" 2>&1 || true
            fi
        fi

        "$ACME_BIN" "$@" >> "$LOGFILE" 2>&1
    )
    ret=$?
    # 签发后再次清理 SAVED_* 避免落盘残留凭证
    clean_saved_credentials "$config_home"
    trim_acme_log

    if [ "$ret" -eq 0 ] && [ -f "$fullchain" ] && [ -f "$keyfile" ]; then
        chmod 600 "$keyfile" 2>/dev/null || true
        chmod 644 "$fullchain" "$certfile" 2>/dev/null || true
        log "成功: ${cert_id} (${primary_domain}) 过期: $(cert_expiry "$fullchain")"
        if [ "$staging" = "1" ]; then
            write_cert_state "$cert_id" ok "已签发测试证书（浏览器不信任），正式使用请关闭测试模式后重新签发" "$primary_domain"
        else
            write_cert_state "$cert_id" ok "签发成功" "$primary_domain"
        fi
        do_refresh_cache
        if [ "$defer_reload" != "1" ] && [ -f "$PROXY_SCRIPT" ]; then
            /bin/sh "$PROXY_SCRIPT" reload 2>/dev/null || true
        fi
        acme_notify "cert_renewed" "SSL 证书签发/续期成功: ${primary_domain}" "证书 ${cert_id} (${primary_domain}) 已更新，过期时间: $(cert_expiry "$fullchain")" "cert_${cert_id}"
        return 0
    else
        local hint
        hint=$(diagnose_acme_failure)
        if cert_is_valid "$fullchain"; then
            log "失败(exit=${ret}): ${cert_id}，${hint}；现有证书仍有效 (过期: $(cert_expiry "$fullchain"))"
            write_cert_state "$cert_id" partial "${hint}；现有证书仍有效" "$primary_domain"
        else
            log "失败(exit=${ret}): ${cert_id}，${hint}"
            write_cert_state "$cert_id" error "${hint}" "$primary_domain"
        fi
        acme_notify "cert_renew_failed" "SSL 证书签发/续期失败: ${primary_domain}" "证书 ${cert_id} (${primary_domain}) 失败 (exit=${ret}): ${hint}" "cert_${cert_id}"
        return 1
    fi
}

certs_fingerprint() {
    cat "$CERT_DIR"/*/fullchain.pem 2>/dev/null | md5sum | cut -d' ' -f1
}

# 逐条遍历 config cert 检查到期与续期；无任何 config cert 时平滑兼容旧版 --renew-all
do_renew() {
    local sections cid enabled source auto_renew cert_dir fullchain renew_days
    local primary_domain any_updated=0 any_checked=0

    sections=$(uci -q -X show minigate 2>/dev/null | grep '=cert$' | cut -d. -f2 | cut -d= -f1)

    if [ -z "$sections" ]; then
        # 向后兼容：未迁移为 config cert（或单测沙箱无 UCI）时走旧续期路径
        local before
        do_install || return 1
        before=$(certs_fingerprint)
        log "续期（兼容模式）..."
        "$ACME_BIN" --home "$ACME_HOME" --renew-all --server letsencrypt >> "$LOGFILE" 2>&1
        trim_acme_log
        log "完成"
        do_refresh_cache
        [ "$(certs_fingerprint)" = "$before" ] && return 0
        log "证书已更新，重载反向代理"
        [ -f "$PROXY_SCRIPT" ] && /bin/sh "$PROXY_SCRIPT" reload 2>/dev/null || true
        return 0
    fi

    renew_days=$(get_renew_days)
    log "开始逐证书检查续期（提前 ${renew_days} 天）..."

    for cid in $sections; do
        enabled=$(uci -q get "minigate.${cid}.enabled" 2>/dev/null)
        [ "${enabled:-1}" = "1" ] || continue
        any_checked=$((any_checked + 1))

        source=$(uci -q get "minigate.${cid}.source" 2>/dev/null); source="${source:-acme_dns}"
        auto_renew=$(uci -q get "minigate.${cid}.auto_renew" 2>/dev/null); auto_renew="${auto_renew:-1}"
        cert_dir=$(get_cert_dir "$cid")
        fullchain="${cert_dir}/fullchain.pem"
        primary_domain=$(get_cert_domains "$cid" | head -n 1)
        [ -n "$primary_domain" ] || primary_domain="$cid"

        # 所有已启用证书（含手动上传 custom）到期前 14 天发预警
        if [ -f "$fullchain" ] && ! cert_valid_for_days "$fullchain" "$EXPIRY_WARN_DAYS"; then
            acme_notify "cert_expiring" "SSL 证书即将过期: ${primary_domain}" \
                "证书 ${cid} (${primary_domain}) 将在 ${EXPIRY_WARN_DAYS} 天内过期或已过期 (过期时间: $(cert_expiry "$fullchain"))" \
                "cert_exp_${cid}"
        fi

        [ "$source" = "manual" ] || [ "$source" = "custom" ] && continue
        [ "$auto_renew" = "1" ] || continue

        # 本地毫秒级检查：未到续期窗口直接跳过，零网络开销
        if cert_valid_for_days "$fullchain" "$renew_days"; then
            continue
        fi

        log "证书 ${cid} (${primary_domain}) 进入续期窗口，执行签发..."
        if do_issue_cert "$cid" "1" "1"; then
            any_updated=1
        fi
    done

    do_refresh_cache
    if [ "$any_updated" = "1" ]; then
        log "已有证书更新，重载反向代理"
        [ -f "$PROXY_SCRIPT" ] && /bin/sh "$PROXY_SCRIPT" reload 2>/dev/null || true
    fi
    log "续期检查完成（共检查 ${any_checked} 张，更新=${any_updated}）"
    return 0
}

# 手动导入证书：强校验 PEM 合法性与 cert/key 公钥哈希一致
do_import() {
    local cert_id="$1" cert_file="$2" key_file="$3"
    if ! valid_cert_id "$cert_id"; then
        prov_test_json 0 "无效的证书 ID: ${cert_id}"
        return 1
    fi
    if [ ! -r "$cert_file" ] || [ ! -r "$key_file" ]; then
        prov_test_json 0 "证书文件或私钥文件不存在或不可读"
        return 1
    fi

    local csize ksize
    csize=$(wc -c < "$cert_file" 2>/dev/null || echo 0)
    ksize=$(wc -c < "$key_file" 2>/dev/null || echo 0)
    if [ "$csize" -le 0 ] || [ "$csize" -gt 262144 ] || [ "$ksize" -le 0 ] || [ "$ksize" -gt 262144 ]; then
        prov_test_json 0 "证书或私钥文件大小异常（最大 256KB）"
        return 1
    fi

    if ! openssl x509 -in "$cert_file" -noout >/dev/null 2>&1; then
        prov_test_json 0 "证书 PEM 格式无效，请检查是否包含完整的 BEGIN CERTIFICATE 块"
        return 1
    fi
    if ! openssl pkey -in "$key_file" -noout >/dev/null 2>&1; then
        prov_test_json 0 "私钥 PEM 格式无效（支持未加密的 RSA/ECC/Ed25519 私钥）"
        return 1
    fi

    local cert_pub key_pub
    cert_pub=$(openssl x509 -in "$cert_file" -pubkey -noout 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')
    key_pub=$(openssl pkey -in "$key_file" -pubout 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')
    if [ -z "$cert_pub" ] || [ "$cert_pub" != "$key_pub" ]; then
        prov_test_json 0 "证书与私钥不匹配（公钥指纹不一致），已拒绝导入"
        return 1
    fi

    local cert_dir tmp_c tmp_k sans
    cert_dir=$(get_cert_dir "$cert_id")
    mkdir -p "$cert_dir" || { prov_test_json 0 "无法创建证书目录"; return 1; }
    tmp_c="${cert_dir}/fullchain.pem.tmp.$$"
    tmp_k="${cert_dir}/key.pem.tmp.$$"

    cp "$cert_file" "$tmp_c" && chmod 644 "$tmp_c" && \
    cp "$key_file" "$tmp_k" && chmod 600 "$tmp_k" && \
    mv -f "$tmp_c" "${cert_dir}/fullchain.pem" && \
    mv -f "$tmp_k" "${cert_dir}/key.pem"
    if [ $? -ne 0 ]; then
        rm -f "$tmp_c" "$tmp_k"
        prov_test_json 0 "写入证书文件失败"
        return 1
    fi

    sans=$(cert_san_csv "${cert_dir}/fullchain.pem" 2>/dev/null || true)
    log "手动导入证书成功: ${cert_id} (SAN: ${sans:-无})"
    write_cert_state "$cert_id" ok "证书导入成功" "$(printf '%s' "$sans" | cut -d',' -f1)"
    do_refresh_cache
    [ -f "$PROXY_SCRIPT" ] && /bin/sh "$PROXY_SCRIPT" reload 2>/dev/null || true
    prov_test_json 1 "证书导入成功" "$(printf '%s' "$sans" | tr ',' '\n')"
    return 0
}

do_delete() {
    local cert_id="$1" explicit_dir="${2:-}" cert_dir state_file
    if ! valid_cert_id "$cert_id"; then
        echo "无效的证书 ID: ${cert_id}" >&2
        return 1
    fi
    if [ -n "$explicit_dir" ]; then
        cert_dir="$explicit_dir"
    else
        cert_dir=$(get_cert_dir "$cert_id")
    fi
    # 安全边界：仅允许删除 CERT_DIR 下的子目录且拒绝路径穿越
    case "$cert_dir" in
        *..*) ;;
        "${CERT_DIR}"/*)
            [ "$cert_dir" != "${CERT_DIR}/_default" ] && rm -rf "$cert_dir"
            ;;
    esac
    state_file="${CERT_STATE_DIR}/$(printf '%s' "$cert_id" | tr -c 'A-Za-z0-9_-' '_').state"
    rm -f "$state_file"
    log "已删除证书文件: ${cert_id}"
    do_refresh_cache
    [ -f "$PROXY_SCRIPT" ] && /bin/sh "$PROXY_SCRIPT" reload 2>/dev/null || true
    return 0
}

# 检查证书详情并输出 JSON（参数可为 cert_id 或 PEM 文件路径）
do_inspect() {
    local target="$1" cert_id="" cert_dir="" fullchain=""
    if [ -z "$target" ]; then
        printf '{"success":false,"message":"缺少证书 ID 或路径"}\n'
        return 1
    fi
    if [ -f "$target" ]; then
        fullchain="$target"
        cert_dir=$(dirname "$target")
        cert_id=$(basename "$cert_dir")
    else
        cert_id="$target"
        cert_dir=$(get_cert_dir "$cert_id")
        fullchain="${cert_dir}/fullchain.pem"
    fi

    if [ ! -f "$fullchain" ]; then
        printf '{"success":false,"cert_id":"%s","message":"证书文件不存在"}\n' "$(json_escape "$cert_id")"
        return 1
    fi

    local subject issuer not_before not_after exp_epoch now days_left staging="false" sans_csv sans_json fp key_algo
    subject=$(openssl x509 -in "$fullchain" -noout -subject 2>/dev/null | sed 's/^subject=//')
    issuer=$(openssl x509 -in "$fullchain" -noout -issuer 2>/dev/null | sed 's/^issuer=//')
    not_before=$(openssl x509 -in "$fullchain" -noout -startdate 2>/dev/null | cut -d= -f2)
    not_after=$(openssl x509 -in "$fullchain" -noout -enddate 2>/dev/null | cut -d= -f2)
    exp_epoch=$(cert_expiry_epoch "$fullchain" 2>/dev/null || echo 0)
    now=$(date +%s)
    days_left=$(( (exp_epoch - now) / 86400 ))
    cert_is_staging "$fullchain" && staging="true"
    sans_csv=$(cert_san_csv "$fullchain" 2>/dev/null || true)
    sans_json=$(printf '%s' "$sans_csv" | tr ',' '\n' | json_array_from_lines)
    fp=$(openssl x509 -in "$fullchain" -noout -fingerprint -sha256 2>/dev/null | awk -F= '{print $NF}')
    key_algo=$(openssl x509 -in "$fullchain" -noout -text 2>/dev/null | awk '/Public Key Algorithm:/{sub(/.*Public Key Algorithm:[ \t]*/, ""); print; exit}')

    printf '{"success":true,"cert_id":"%s","cert_dir":"%s","subject":"%s","issuer":"%s","staging":%s,"not_before":"%s","not_after":"%s","expires_epoch":%s,"days_left":%s,"sans":%s,"fingerprint":"%s","key_algorithm":"%s"}\n' \
        "$(json_escape "$cert_id")" \
        "$(json_escape "$cert_dir")" \
        "$(json_escape "$subject")" \
        "$(json_escape "$issuer")" \
        "$staging" \
        "$(json_escape "$not_before")" \
        "$(json_escape "$not_after")" \
        "${exp_epoch:-0}" \
        "${days_left:-0}" \
        "$sans_json" \
        "$(json_escape "$fp")" \
        "$(json_escape "$key_algo")"
    return 0
}

if [ "${MINIGATE_ACME_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

case "${1:-issue}" in
    install)
        lock_acme
        if do_install; then
            [ "${MINIGATE_KEEP_ALL_DNSAPI:-0}" = "1" ] || do_prune 1
        fi
        ;;
    prune)
        lock_acme
        do_prune
        ;;
    issue)
        lock_acme
        _cid="${2:-}"
        _force=0
        [ "${3:-}" = "--force" ] || [ "${3:-}" = "force" ] || [ "${3:-}" = "1" ] && _force=1
        do_issue_cert "$_cid" "$_force" "0"
        ;;
    renew)
        lock_acme
        do_renew
        ;;
    import)
        lock_acme
        do_import "$2" "$3" "$4"
        ;;
    delete)
        lock_acme
        do_delete "$2" "${3:-}"
        ;;
    inspect)
        do_inspect "$2"
        ;;
    refresh_cache|refresh-cache)
        do_refresh_cache
        ;;
    *)
        echo "用法: $0 {install|prune|issue <cert_id> [--force]|renew|import <cert_id> <cert_file> <key_file>|delete <cert_id>|inspect <cert_id|file>|refresh_cache}" >&2
        exit 2
        ;;
esac
