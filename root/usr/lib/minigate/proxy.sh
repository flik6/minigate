#!/bin/sh
NGINX_CONF="${MINIGATE_NGINX_CONF:-/etc/minigate/nginx/minigate.conf}"
SITES_DIR="${MINIGATE_SITES_DIR:-/etc/minigate/nginx/sites}"
STREAMS_DIR="${MINIGATE_STREAMS_DIR:-/etc/minigate/nginx/streams}"
CUSTOM_CONF_DIR="${MINIGATE_CUSTOM_CONF_DIR:-/etc/minigate/nginx/custom}"
AUTH_DIR="${MINIGATE_AUTH_DIR:-/etc/minigate/nginx/auth}"
CERT_DIR="${MINIGATE_CERT_DIR:-/etc/minigate/certs}"
DEFAULT_CERT_DIR="${MINIGATE_DEFAULT_CERT_DIR:-${CERT_DIR}/_default}"
LOGFILE="${MINIGATE_LOGFILE:-/var/log/minigate-proxy.log}"
PID_FILE="${MINIGATE_PID_FILE:-/var/run/minigate-nginx.pid}"
NGINX_ERROR_LOG="${MINIGATE_NGINX_ERROR_LOG:-/var/log/minigate-nginx-error.log}"
ACCESS_LOG="${MINIGATE_ACCESS_LOG:-/var/log/minigate-access.log}"
ACME_LOG="${MINIGATE_ACME_LOG:-/var/log/minigate-acme.log}"
UPDATE_LOG="${MINIGATE_UPDATE_LOG:-/var/log/minigate-update.log}"
SOCKET_DIR="${MINIGATE_SOCKET_DIR:-/var/run/minigate}"
STREAM_MODULE="${MINIGATE_STREAM_MODULE:-/usr/lib/nginx/modules/ngx_stream_module.so}"
ACCESS_LOG_MAX="${MINIGATE_ACCESS_LOG_MAX:-1048576}"
AUX_LOG_MAX="${MINIGATE_AUX_LOG_MAX:-524288}"
# OpenWrt 的 dnsmasq 以 addn-hosts=/tmp/hosts 读取整个目录，收到 SIGHUP 时重新加载
LAN_HOSTS_FILE="${MINIGATE_LAN_HOSTS_FILE:-/tmp/hosts/minigate}"
LAN_DOMAINS_FILE="${MINIGATE_LAN_DOMAINS_FILE:-${SOCKET_DIR}/lan_domains.list}"
CERTS_CACHE="${MINIGATE_CERTS_CACHE:-${SOCKET_DIR}/certs.cache}"
PF_NFT_FILE="${MINIGATE_PF_NFT_FILE:-${SOCKET_DIR}/pf.nft}"
PF_STATE_FILE="${MINIGATE_PF_STATE_FILE:-${SOCKET_DIR}/pf.state}"
GEO_DIR="${MINIGATE_GEO_DIR:-/usr/lib/minigate/geo}"
MIME_TYPES="${MINIGATE_MIME_TYPES:-/etc/nginx/mime.types}"
LOCK_FILE="${MINIGATE_PROXY_LOCK:-/var/lock/minigate-proxy.lock}"
STATUS_FILE="${MINIGATE_PROXY_STATUS:-/var/run/minigate/proxy.status}"
INIT_SCRIPT="${MINIGATE_INIT:-/etc/init.d/minigate}"
MIGRATE_SCRIPT="${MINIGATE_MIGRATE_SCRIPT:-/usr/lib/minigate/migrate.sh}"
ACME_SCRIPT="${MINIGATE_ACME_SCRIPT:-/usr/lib/minigate/acme.sh}"
# 每次生成使用独立临时目录记录端口、默认站点、去重 geo 集合和通配符设置，结束后删除
GEN_TMP=""
SITE_INDEX=0
GEN_UCI_DUMP=""
GEN_LOC_LOADED=0
GEN_LOC_SECS=""

# 单次生成期间批量缓存 minigate.global 常用项，避免站点循环反复 fork uci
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

# 当前站点渲染上下文（由 add_site 填充；直接调用 write_server 时回退默认值）
SITE_SEC=""
SITE_ALIASES=""
SITE_SCHEME="http"
SITE_SSL_VERIFY="0"
SITE_SNI=""
SITE_CERT_MODE="auto"
SITE_CERT_ID=""
SITE_CERT_DIR=""
SITE_CERT_ENV=""
SITE_HSTS="0"
SITE_ACCESS_MODE="inherit"
SITE_GEO_VAR=""
SITE_ALLOW_VAR=""
SITE_DENY_VAR=""
SITE_MAX_BODY=""
SITE_CONNECT_TIMEOUT=""
SITE_READ_TIMEOUT=""
SITE_SEND_TIMEOUT=""
SITE_BUFFERING="0"
SITE_REQ_BUFFERING=""
SITE_AUTH_ENABLED="0"
SITE_AUTH_REALM="Restricted"
SITE_NOINDEX="0"
SITE_EXTRA_CONF="0"
SITE_REQ_HEADERS=""
SITE_RESP_HEADERS=""
SITE_LAN_DNS="inherit"
SITE_LEGACY_SUB="0"
SITE_SERVICE_TYPE="proxy"
SITE_REDIRECT_URL=""
SITE_REDIRECT_CODE="301"
SITE_REDIRECT_KEEP_URI="1"
SITE_STATIC_ROOT=""
SITE_STATIC_INDEX="index.html index.htm"
SITE_STATIC_AUTOINDEX="0"
SITE_CLOSE_CODE="444"
SITE_CLOSE_BODY=""

reset_site_ctx() {
    SITE_SEC=""
    SITE_ALIASES=""
    SITE_SCHEME="http"
    SITE_SSL_VERIFY="0"
    SITE_SNI=""
    SITE_CERT_MODE="auto"
    SITE_CERT_ID=""
    SITE_CERT_DIR=""
    SITE_CERT_ENV=""
    SITE_HSTS="0"
    SITE_ACCESS_MODE="inherit"
    SITE_GEO_VAR=""
    SITE_ALLOW_VAR=""
    SITE_DENY_VAR=""
    SITE_MAX_BODY=""
    SITE_CONNECT_TIMEOUT=""
    SITE_READ_TIMEOUT=""
    SITE_SEND_TIMEOUT=""
    SITE_BUFFERING="0"
    SITE_REQ_BUFFERING=""
    SITE_AUTH_ENABLED="0"
    SITE_AUTH_REALM="Restricted"
    SITE_NOINDEX="0"
    SITE_EXTRA_CONF="0"
    SITE_REQ_HEADERS=""
    SITE_RESP_HEADERS=""
    SITE_LAN_DNS="inherit"
    SITE_LEGACY_SUB="0"
    SITE_SERVICE_TYPE="proxy"
    SITE_REDIRECT_URL=""
    SITE_REDIRECT_CODE="301"
    SITE_REDIRECT_KEEP_URI="1"
    SITE_STATIC_ROOT=""
    SITE_STATIC_INDEX="index.html index.htm"
    SITE_STATIC_AUTOINDEX="0"
    SITE_CLOSE_CODE="444"
    SITE_CLOSE_BODY=""
}

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [PROXY] $*" >> "$LOGFILE"; }

# 生成配置时的提示同时写日志，并在总览页显示
warn() {
    log "$*"
    if [ -n "$GEN_TMP" ]; then
        printf '%s\n' "$*" >> "$GEN_TMP/warnings"
    fi
}

# LuCI 保存、证书续期和更新可能同时触发生成；串行化，避免互相删除刚生成的文件。
lock_proxy() {
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || return 0
    exec 6>"$LOCK_FILE" 2>/dev/null || return 0
    flock -x 6
}

write_status() {
    local result="$1" message="$2" tmp
    mkdir -p "$(dirname "$STATUS_FILE")" 2>/dev/null || return 0
    tmp="${STATUS_FILE}.$$"
    {
        printf 'result=%s\n' "$result"
        printf 'time=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
        printf 'message=%s\n' "$message"
        if [ -n "$GEN_TMP" ] && [ -f "$GEN_TMP/warnings" ]; then
            sed 's/^/warning=/' "$GEN_TMP/warnings"
        fi
    } > "$tmp" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 0; }
    mv -f "$tmp" "$STATUS_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    return 0
}


# === 模块加载器（proxy/*.sh）===
_mg_resolve_proxy_mod_dir() {
    local cand=""
    if [ -n "${MINIGATE_PROXY_MOD_DIR:-}" ] && [ -d "$MINIGATE_PROXY_MOD_DIR" ]; then
        printf "%s" "$MINIGATE_PROXY_MOD_DIR"
        return 0
    fi
    if [ -n "${0:-}" ] && [ -f "$0" ]; then
        cand="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd)/proxy"
        if [ -d "$cand" ]; then
            printf "%s" "$cand"
            return 0
        fi
    fi
    if [ -n "${MINIGATE_LIB_DIR:-}" ] && [ -d "${MINIGATE_LIB_DIR}/proxy" ]; then
        printf "%s" "${MINIGATE_LIB_DIR}/proxy"
        return 0
    fi
    for cand in "./root/usr/lib/minigate/proxy" "/usr/lib/minigate/proxy"; do
        if [ -d "$cand" ]; then
            printf "%s" "$cand"
            return 0
        fi
    done
    return 1
}

PROXY_MOD_DIR="$(_mg_resolve_proxy_mod_dir)" || {
    echo "minigate: proxy modules directory not found" >&2
    exit 1
}

for _mg_mod in common.sh cert.sh access.sh render.sh conflict.sh forward.sh firewall.sh lan_dns.sh runtime.sh; do
    # shellcheck disable=SC1090
    . "${PROXY_MOD_DIR}/${_mg_mod}"
done
unset _mg_mod

if [ "${MINIGATE_PROXY_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

case "$1" in
    prepare) maybe_migrate; lock_proxy; prepare_config ;;
    start) maybe_migrate; do_start ;;
    run) do_run ;;
    reload) maybe_migrate; do_reload ;;
    hup) do_hup ;;
    stop) do_stop ;;
    status) do_status ;;
    trim-logs) trim_logs ;;
    lan-dns|sync-lan-dns) sync_lan_hosts ;;
    sync-fw) apply_nft_allow_ports ;;
    validate) do_validate ;;
    probe) shift; do_probe "$@" ;;
    preview) do_preview "${2:-}" ;;
    test) do_test ;;
    cert-match) do_cert_match "${2:-}" "${3:-auto}" "${4:-}" ;;
    port-occupant) shift; do_port_occupant "${1:-}" ;;
    *) echo "用法: $0 {prepare|start|run|reload|hup|stop|status|trim-logs|sync-lan-dns|sync-fw|validate|probe|preview|test|cert-match|port-occupant}" ;;
esac
