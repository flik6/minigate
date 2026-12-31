#!/bin/sh
# MiniGate · 登录防护（Login Guard）
# 监控 SSH (dropbear) 和 LuCI 网页登录失败，达到阈值自动封禁源 IP（IPv4 / IPv6）
#
# 用法：
#   login_guard.sh run                                        后台监控（由 procd 启动）
#   login_guard.sh list                                       列出当前已封禁的 IP
#   login_guard.sh status                                     状态总览
#   login_guard.sh ban <IP> [时长秒] [备注] [--self-ip <IP>]  手动封禁
#   login_guard.sh unban <IP>                                 解封
#   login_guard.sh reset <IP>                                 清除单个 IP 失败计数
#   login_guard.sh flush                                      清空所有封禁
#   login_guard.sh log [N]                                    最近日志

# === 从 uci 读配置 ===
ENABLED=$(uci -q get minigate.login_guard.enabled || echo "0")
THRESHOLD=$(uci -q get minigate.login_guard.threshold || echo "3")
BANTIME=$(uci -q get minigate.login_guard.bantime || echo "43200")
WINDOW=$(uci -q get minigate.login_guard.window || echo "600")
SSH_ENABLED=$(uci -q get minigate.login_guard.ssh_enabled || echo "1")
LUCI_ENABLED=$(uci -q get minigate.login_guard.luci_enabled || echo "1")
SSH_THRESHOLD=$(uci -q get minigate.login_guard.ssh_threshold || echo "")
LUCI_THRESHOLD=$(uci -q get minigate.login_guard.luci_threshold || echo "")
RECIDIVE_ENABLED=$(uci -q get minigate.login_guard.recidive_enabled || echo "0")
NOTIFY_ENABLED=$(uci -q get minigate.login_guard.notify_enabled || echo "0")
NOTIFY_WINDOW=$(uci -q get minigate.login_guard.notify_window || echo "300")

case "$THRESHOLD" in ''|*[!0-9]*|0) THRESHOLD=3 ;; esac
case "$BANTIME" in ''|*[!0-9]*|0) BANTIME=43200 ;; esac
case "$WINDOW" in ''|*[!0-9]*|0) WINDOW=600 ;; esac
case "$SSH_ENABLED" in 0|1) ;; *) SSH_ENABLED=1 ;; esac
case "$LUCI_ENABLED" in 0|1) ;; *) LUCI_ENABLED=1 ;; esac
case "$SSH_THRESHOLD" in ''|*[!0-9]*|0) SSH_THRESHOLD="$THRESHOLD" ;; esac
case "$LUCI_THRESHOLD" in ''|*[!0-9]*|0) LUCI_THRESHOLD="$THRESHOLD" ;; esac
case "$RECIDIVE_ENABLED" in 0|1) ;; *) RECIDIVE_ENABLED=0 ;; esac
case "$NOTIFY_ENABLED" in 0|1) ;; *) NOTIFY_ENABLED=0 ;; esac
case "$NOTIFY_WINDOW" in ''|*[!0-9]*) NOTIFY_WINDOW=300 ;; esac

DATA_DIR="${MINIGATE_LG_DATA_DIR:-/etc/minigate/login-guard}"
RUNTIME_DIR="${MINIGATE_LG_RUN_DIR:-/var/run/minigate/login-guard}"
RUN_DIR="$RUNTIME_DIR"
BANS_FILE="${MINIGATE_LG_BANS_FILE:-$DATA_DIR/bans.txt}"
RUNTIME_BANS_FILE="$RUNTIME_DIR/bans.txt"
BANS_DIRTY_FILE="$RUNTIME_DIR/bans.dirty"
BANS_FLUSH_INTERVAL="${MINIGATE_LG_BANS_FLUSH_INTERVAL:-600}"
RECIDIVE_FILE="$DATA_DIR/recidive.txt"
COUNTER_DIR="${MINIGATE_LG_COUNTER_DIR:-$RUNTIME_DIR/counters}"
NOTIFY_LAST_FILE="$RUNTIME_DIR/notify.last"
NOTIFY_PENDING_FILE="$RUNTIME_DIR/notify.pending"
NOTIFY_SCRIPT="${MINIGATE_NOTIFY_SCRIPT:-/usr/lib/minigate/notify.sh}"
LOG_FILE="${MINIGATE_LG_LOG:-/var/log/minigate-login-guard.log}"
ACCESS_LOG="${MINIGATE_ACCESS_LOG:-/var/log/minigate-access.log}"
SET4="login_banned_v4"
SET6="login_banned_v6"
TABLE="inet fw4"
WATCHDOG_INTERVAL="${MINIGATE_LG_WATCHDOG:-30}"
WATCHDOG_IDLE_INTERVAL="${MINIGATE_LG_WATCHDOG_IDLE:-60}"
ACCESS_POLL_INTERVAL="${MINIGATE_ACCESS_POLL:-2}"
RECIDIVE_WINDOW=86400
RECIDIVE_MAX=604800
LAN6_NETS=""
LG_DAEMON_MODE=0
WATCHER_STOPPING=0
WATCHER_GOT_USR1=0
WATCHDOG_SLEEP_PID=""
ACCESS_LOOP_PID=""
SYSLOG_LOOP_PID=""
ACCESS_TAIL_PID_FILE="$RUNTIME_DIR/access.tail.pid"
ACCESS_RESTART_FLAG="$RUNTIME_DIR/access.restart"
ACCESS_STOP_FLAG="$RUNTIME_DIR/access.stop"

case "$BANS_FLUSH_INTERVAL" in ''|*[!0-9]*|0) BANS_FLUSH_INTERVAL=600 ;; esac
case "$WATCHDOG_INTERVAL" in ''|*[!0-9]*|0) WATCHDOG_INTERVAL=30 ;; esac
case "$WATCHDOG_IDLE_INTERVAL" in ''|*[!0-9]*|0) WATCHDOG_IDLE_INTERVAL=60 ;; esac
[ "$WATCHDOG_IDLE_INTERVAL" -lt "$WATCHDOG_INTERVAL" ] && WATCHDOG_IDLE_INTERVAL="$WATCHDOG_INTERVAL"

mkdir -p "$(dirname "$BANS_FILE")" "$RUNTIME_DIR" "$COUNTER_DIR" 2>/dev/null || true
touch "$BANS_FILE" 2>/dev/null || true

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG_FILE"
    logger -t minigate-lg "$*"
}

fmt_duration() {
    local s="${1:-0}"
    if [ "$s" -ge 86400 ] && [ $((s % 86400)) -eq 0 ]; then
        printf "%d天" $((s / 86400))
    elif [ "$s" -ge 3600 ]; then
        if [ $((s % 3600)) -eq 0 ]; then
            printf "%d小时" $((s / 3600))
        else
            printf "%d小时%d分" $((s / 3600)) $(((s % 3600) / 60))
        fi
    elif [ "$s" -ge 60 ]; then
        printf "%d分%d秒" $((s / 60)) $((s % 60))
    else
        printf "%d秒" "$s"
    fi
}

sanitize_note() {
    printf '%s' "${1:-}" | tr '\r\n\t' '   ' | sed 's/  */ /g; s/^ //; s/ $//' | cut -c1-200
}

# 输出 4 / 6，无效地址输出空。IPv6 只接受纯十六进制写法，地址会原样进入 nft 命令。
ip_family() {
    local addr="${1:-}"
    case "$addr" in
        *[!0-9.]*) ;;
        *.*.*.*)
            printf '%s\n' "$addr" | awk -F. 'NF == 4 { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1; ok = 1 } END { exit !ok }' && echo 4
            return 0
            ;;
    esac
    case "$addr" in
        *:*:*)
            case "$addr" in *[!0-9a-fA-F:]*) return 0 ;; esac
            [ "${#addr}" -le 39 ] && echo 6
            ;;
    esac
    return 0
}

set_for_ip() {
    case "$(ip_family "${1:-}")" in
        4) echo "$SET4" ;;
        6) echo "$SET6" ;;
    esac
}

# 判断 IP 是否属于 CIDR（IPv4 任意前缀；IPv6 展开后逐位比较）
cidr_match() {
    awk -v ip="${1:-}" -v net="${2:-}" '
        function v4(a,   p, n, i, v) {
            n = split(a, p, ".")
            if (n != 4) return -1
            v = 0
            for (i = 1; i <= 4; i++) {
                if (p[i] !~ /^[0-9]+$/ || p[i] + 0 > 255) return -1
                v = v * 256 + p[i]
            }
            return v
        }
        function pad(g) { while (length(g) < 4) g = "0" g; return g }
        function v6(a,   halves, left, right, l, r, i, out, missing, g) {
            a = tolower(a)
            if (a !~ /^[0-9a-f:]+$/) return ""
            if (split(a, halves, "::") > 2) return ""
            l = (halves[1] == "") ? 0 : split(halves[1], left, ":")
            r = (index(a, "::") && halves[2] != "") ? split(halves[2], right, ":") : 0
            if (!index(a, "::") && l != 8) return ""
            missing = 8 - l - r
            if (missing < 0) return ""
            out = ""
            for (i = 1; i <= l; i++) { if (length(left[i]) > 4 || left[i] == "") return ""; out = out pad(left[i]) }
            for (i = 0; i < missing; i++) out = out "0000"
            for (i = 1; i <= r; i++) { if (length(right[i]) > 4 || right[i] == "") return ""; out = out pad(right[i]) }
            return out
        }
        function hexval(c) { return index("0123456789abcdef", c) - 1 }
        BEGIN {
            addr = net; bits = -1
            if (index(net, "/")) { addr = substr(net, 1, index(net, "/") - 1); bits = substr(net, index(net, "/") + 1) }
            if (bits != -1 && bits !~ /^[0-9]+$/) exit 1
            bits = bits + 0
            if (index(ip, ":")) {
                a = v6(ip); b = v6(addr)
                if (a == "" || b == "") exit 1
                if (bits == -1) bits = 128
                if (bits > 128) exit 1
                full = int(bits / 4)
                if (substr(a, 1, full) != substr(b, 1, full)) exit 1
                rest = bits - full * 4
                if (rest == 0) exit 0
                d = 2 ^ (4 - rest)
                exit !(int(hexval(substr(a, full + 1, 1)) / d) == int(hexval(substr(b, full + 1, 1)) / d))
            }
            a = v4(ip); b = v4(addr)
            if (a < 0 || b < 0) exit 1
            if (bits == -1) bits = 32
            if (bits > 32) exit 1
            d = 2 ^ (32 - bits)
            exit !(int(a / d) == int(b / d))
        }'
}

# LAN 接口实际分配到的全球 IPv6 子网也属于内网
load_lan6_nets() {
    local status address mask i=0 nets=""
    status=$(ubus call network.interface.lan status 2>/dev/null)
    if [ -n "$status" ]; then
        while [ "$i" -lt 32 ]; do
            address=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-prefix-assignment\"][${i}].address" 2>/dev/null)
            mask=$(printf '%s' "$status" | jsonfilter -e "@[\"ipv6-prefix-assignment\"][${i}].mask" 2>/dev/null)
            [ -n "$address" ] || break
            i=$((i + 1))
            case "$mask" in ''|*[!0-9]*) continue ;; esac
            [ "$mask" -ge 48 ] && [ "$mask" -le 128 ] || continue
            nets="$nets ${address}/${mask}"
        done
    fi
    LAN6_NETS="$nets"
}

# === 白名单：默认私有段 + LAN 的 IPv6 子网 + uci list whitelist ===
is_whitelisted() {
    local ip="${1:-}" net
    case "$ip" in
        192.168.*|10.*|127.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        ::1|[fF][cCdD]*:*|[fF][eE][89aAbB]*:*) return 0 ;;
    esac
    for net in $LAN6_NETS $(uci -q get minigate.login_guard.whitelist 2>/dev/null); do
        cidr_match "$ip" "$net" && return 0
    done
    return 1
}

threshold_for_kind() {
    case "${1:-}" in
        ssh) echo "$SSH_THRESHOLD" ;;
        luci) echo "$LUCI_THRESHOLD" ;;
        *) echo "$THRESHOLD" ;;
    esac
}

nft_set_spec() {
    case "$1" in
        "$SET6") echo '{ type ipv6_addr; flags timeout; }' ;;
        *) echo '{ type ipv4_addr; flags timeout; }' ;;
    esac
}

nft_rule_match() {
    case "$1" in
        "$SET6") echo "ip6 saddr" ;;
        *) echo "ip saddr" ;;
    esac
}

# === 确保 nft set + drop rule 存在 ===
# 规则和集合随包放在 /usr/share/nftables.d，防火墙每次重载都会带上；这里兜底处理
# 安装后防火墙尚未重载的情况。返回 0 表示刚重建过，调用方需要从持久化文件恢复封禁。
ensure_nft() {
    local recreated=0 set chain
    for set in "$SET4" "$SET6"; do
        if ! nft list set $TABLE $set >/dev/null 2>&1; then
            nft "add set $TABLE $set $(nft_set_spec "$set")" 2>/dev/null
            recreated=1
        fi
    done
    chain=$(nft list chain $TABLE input 2>/dev/null)
    for set in "$SET4" "$SET6"; do
        if ! printf '%s\n' "$chain" | grep -q "@$set"; then
            nft "insert rule $TABLE input $(nft_rule_match "$set") @$set counter drop comment \"minigate-login-guard\"" 2>/dev/null
            recreated=1
        fi
    done
    [ $recreated -eq 1 ] || return 1
    log "已创建 nft set + drop 规则"
    return 0
}

# === 封禁表内存缓冲（tmpfs）与延迟批量落盘 ===

# 在 $RUNTIME_DIR/bans.txt 存在且不旧于 $BANS_FILE 时优先读内存副本，否则读持久化文件
active_bans_file() {
    if [ -f "$RUNTIME_BANS_FILE" ] && { [ ! -f "$BANS_FILE" ] || [ ! "$BANS_FILE" -nt "$RUNTIME_BANS_FILE" ]; }; then
        printf '%s\n' "$RUNTIME_BANS_FILE"
    else
        printf '%s\n' "$BANS_FILE"
    fi
}

# 读取当前活跃（未过期）封禁条目，优先使用 tmpfs 内存副本
read_active_bans() {
    local src now ip exp kind note
    src=$(active_bans_file)
    [ -f "$src" ] || return 0
    now=$(date +%s)
    while read -r ip exp kind note; do
        [ -n "$ip" ] || continue
        case "$exp" in ''|*[!0-9]*) continue ;; esac
        [ "$exp" -gt "$now" ] || continue
        printf '%s %s%s%s\n' "$ip" "$exp" "${kind:+ $kind}" "${note:+ $note}"
    done < "$src"
}

with_bans_lock() {
    if command -v flock >/dev/null 2>&1 && [ -d "$RUNTIME_DIR" ] && [ -w "$RUNTIME_DIR" ]; then
        (
            exec 6>"$RUNTIME_DIR/bans.lock"
            flock -x 6 2>/dev/null || true
            "$@"
        )
    else
        "$@"
    fi
}

# 守护进程启动时从持久化 $BANS_FILE 初始化内存副本 $RUNTIME_DIR/bans.txt
init_runtime_bans() {
    mkdir -p "$RUNTIME_DIR" 2>/dev/null || return 1
    local tmp="${RUNTIME_BANS_FILE}.tmp.$$"
    if [ -f "$BANS_FILE" ]; then
        cp -f "$BANS_FILE" "$tmp" 2>/dev/null || : > "$tmp"
    else
        : > "$tmp"
    fi
    mv -f "$tmp" "$RUNTIME_BANS_FILE"
    rm -f "$BANS_DIRTY_FILE"
}

_sync_runtime_copy_unlocked() {
    [ -f "$RUNTIME_BANS_FILE" ] || return 0
    local tmp="${RUNTIME_BANS_FILE}.tmp.$$"
    if cp -f "$BANS_FILE" "$tmp" 2>/dev/null && mv -f "$tmp" "$RUNTIME_BANS_FILE" 2>/dev/null; then
        rm -f "$BANS_DIRTY_FILE"
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
}

_flush_bans_to_disk_unlocked() {
    local force="${1:-0}" tmp
    [ -f "$RUNTIME_BANS_FILE" ] || return 0
    [ "$force" = "1" ] || [ -f "$BANS_DIRTY_FILE" ] || return 0
    if [ -f "$BANS_FILE" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$RUNTIME_BANS_FILE" "$BANS_FILE" 2>/dev/null; then
        rm -f "$BANS_DIRTY_FILE"
        return 0
    fi
    mkdir -p "$(dirname "$BANS_FILE")" 2>/dev/null || true
    tmp="${BANS_FILE}.tmp.$$"
    if cp -f "$RUNTIME_BANS_FILE" "$tmp" 2>/dev/null && mv -f "$tmp" "$BANS_FILE" 2>/dev/null; then
        rm -f "$BANS_DIRTY_FILE"
        return 0
    fi
    rm -f "$tmp" 2>/dev/null || true
    return 1
}

flush_bans_to_disk() {
    with_bans_lock _flush_bans_to_disk_unlocked "${1:-0}"
}

_prune_expired_bans_unlocked() {
    local src target now tmp changed=0 ip exp kind note
    src=$(active_bans_file)
    [ -s "$src" ] || return 0
    if [ "$LG_DAEMON_MODE" = "1" ] && [ -d "$RUNTIME_DIR" ]; then
        target="$RUNTIME_BANS_FILE"
    else
        target="$BANS_FILE"
    fi
    now=$(date +%s)
    tmp="${target}.tmp.$$"
    : > "$tmp"
    while read -r ip exp kind note; do
        [ -n "$ip" ] || continue
        case "$exp" in ''|*[!0-9]*) changed=1; continue ;; esac
        if [ "$exp" -gt "$now" ]; then
            printf '%s %s%s%s\n' "$ip" "$exp" "${kind:+ $kind}" "${note:+ $note}" >> "$tmp"
        else
            changed=1
        fi
    done < "$src"
    if [ "$changed" = "1" ]; then
        mv -f "$tmp" "$target"
        if [ "$target" = "$RUNTIME_BANS_FILE" ]; then
            touch "$BANS_DIRTY_FILE"
        else
            _sync_runtime_copy_unlocked
        fi
    else
        rm -f "$tmp"
    fi
}

prune_expired_bans() {
    with_bans_lock _prune_expired_bans_unlocked
}

# 防火墙重载后，随包的集合会重新出现但内容为空；封禁表里仍有未过期封禁时恢复
sets_lost_bans() {
    # ip/exp 必须是局部变量：shell 的 local 是动态作用域，读到文件末尾会清空调用方的 ip
    local now set src ip exp kind note
    src=$(active_bans_file)
    [ -f "$src" ] || return 1
    now=$(date +%s)
    for set in "$SET4" "$SET6"; do
        nft list set $TABLE $set 2>/dev/null | grep -q 'elements' && continue
        while read -r ip exp kind note; do
            [ -n "$ip" ] || continue
            case "$exp" in ''|*[!0-9]*) continue ;; esac
            [ "$exp" -gt "$now" ] || continue
            [ "$(set_for_ip "$ip")" = "$set" ] && return 0
        done < "$src"
    done
    return 1
}

add_ban_element() {
    local ip="${1:-}" seconds="${2:-}" set
    set=$(set_for_ip "$ip")
    [ -n "$set" ] || return 1
    nft add element $TABLE $set "{ $ip timeout ${seconds}s }" 2>/dev/null
}

# 访问类型：ssh / luci / manual。bans.txt 每行「IP 到期时间 [类型] [备注]」，旧版没有第三/四列
kind_label() {
    case "${1:-}" in
        ssh) echo "SSH" ;;
        luci) echo "LuCI" ;;
        manual) echo "手动" ;;
    esac
}

_persist_ban_unlocked() {
    local ip="${1:-}" exp="${2:-}" kind="${3:-}" note="${4:-}" sync_now="${5:-0}" src target tmp
    src=$(active_bans_file)
    if [ "$sync_now" != "1" ] && [ "$LG_DAEMON_MODE" = "1" ] && [ -d "$RUNTIME_DIR" ]; then
        target="$RUNTIME_BANS_FILE"
    else
        target="$BANS_FILE"
    fi
    tmp="${target}.tmp.$$"
    awk -v target="$ip" '$1 != target' "$src" > "$tmp" 2>/dev/null || : > "$tmp"
    echo "$ip $exp${kind:+ $kind}${note:+ $note}" >> "$tmp"
    mv -f "$tmp" "$target"
    if [ "$target" = "$RUNTIME_BANS_FILE" ]; then
        touch "$BANS_DIRTY_FILE"
    else
        _sync_runtime_copy_unlocked
    fi
}

persist_ban() {
    local ip="${1:-}" exp="${2:-}" kind="${3:-}" note sync_now="${5:-0}"
    note=$(sanitize_note "${4:-}")
    if [ -n "$note" ] && [ -z "$kind" ]; then
        kind="manual"
    fi
    with_bans_lock _persist_ban_unlocked "$ip" "$exp" "$kind" "$note" "$sync_now"
}

# === 累犯升级（24h 内再次触发封禁时长翻倍，上限 7 天） ===
calc_ban_duration() {
    local ip="${1:-}" dur="$BANTIME"
    [ "$RECIDIVE_ENABLED" = "1" ] || { echo "$dur"; return 0; }
    local now hits=0 r_ip r_ts r_cnt i=0
    now=$(date +%s)
    if [ -f "$RECIDIVE_FILE" ]; then
        while read -r r_ip r_ts r_cnt; do
            [ "$r_ip" = "$ip" ] || continue
            case "$r_ts" in ''|*[!0-9]*) continue ;; esac
            case "$r_cnt" in ''|*[!0-9]*) r_cnt=1 ;; esac
            if [ $((now - r_ts)) -le "$RECIDIVE_WINDOW" ]; then
                hits="$r_cnt"
            fi
        done < "$RECIDIVE_FILE"
    fi
    while [ "$i" -lt "$hits" ]; do
        dur=$((dur * 2))
        if [ "$dur" -ge "$RECIDIVE_MAX" ]; then
            dur="$RECIDIVE_MAX"
            break
        fi
        i=$((i + 1))
    done
    [ "$hits" -gt 0 ] && [ "$dur" -gt "$RECIDIVE_MAX" ] && dur="$RECIDIVE_MAX"
    echo "$dur"
}

record_recidive() {
    local ip="${1:-}" now prev=0 r_ip r_ts r_cnt tmp
    [ "$RECIDIVE_ENABLED" = "1" ] || return 0
    now=$(date +%s)
    tmp="${RECIDIVE_FILE}.tmp"
    : > "$tmp"
    if [ -f "$RECIDIVE_FILE" ]; then
        while read -r r_ip r_ts r_cnt; do
            [ -n "$r_ip" ] || continue
            case "$r_ts" in ''|*[!0-9]*) continue ;; esac
            case "$r_cnt" in ''|*[!0-9]*) r_cnt=1 ;; esac
            [ $((now - r_ts)) -le "$RECIDIVE_WINDOW" ] || continue
            if [ "$r_ip" = "$ip" ]; then
                prev="$r_cnt"
            else
                echo "$r_ip $r_ts $r_cnt" >> "$tmp"
            fi
        done < "$RECIDIVE_FILE"
    fi
    echo "$ip $now $((prev + 1))" >> "$tmp"
    mv "$tmp" "$RECIDIVE_FILE"
}

clear_recidive() {
    local ip="${1:-}"
    [ -f "$RECIDIVE_FILE" ] || return 0
    awk -v target="$ip" '$1 != target' "$RECIDIVE_FILE" > "${RECIDIVE_FILE}.tmp" 2>/dev/null || : > "${RECIDIVE_FILE}.tmp"
    mv "${RECIDIVE_FILE}.tmp" "$RECIDIVE_FILE"
}

# === 封禁通知（支持 notify_window 防风暴聚合） ===
dispatch_notify() {
    local title="$1" body="$2"
    [ "$NOTIFY_ENABLED" = "1" ] || return 0
    [ -x "$NOTIFY_SCRIPT" ] || [ -f "$NOTIFY_SCRIPT" ] || return 0
    if [ "${MINIGATE_LG_SYNC_NOTIFY:-0}" = "1" ]; then
        /bin/sh "$NOTIFY_SCRIPT" send lg_ip_banned "$title" "$body" >/dev/null 2>&1 || true
    else
        ( /bin/sh "$NOTIFY_SCRIPT" send lg_ip_banned "$title" "$body" ) </dev/null >/dev/null 2>&1 &
    fi
}

flush_notify_pending() {
    [ "$NOTIFY_ENABLED" = "1" ] || return 0
    [ -s "$NOTIFY_PENDING_FILE" ] || return 0
    local now last count summary
    now=$(date +%s)
    last=$(cat "$NOTIFY_LAST_FILE" 2>/dev/null || echo 0)
    case "$last" in ''|*[!0-9]*) last=0 ;; esac
    [ "$NOTIFY_WINDOW" -eq 0 ] || [ $((now - last)) -ge "$NOTIFY_WINDOW" ] || return 0
    count=$(wc -l < "$NOTIFY_PENDING_FILE" 2>/dev/null)
    set -- $count
    count="${1:-0}"
    [ "$count" -gt 0 ] || { rm -f "$NOTIFY_PENDING_FILE"; return 0; }
    summary=$(awk 'NR <= 10 { printf "%s%s(%s)", (NR > 1 ? ", " : ""), $1, $2 } END { if (NR > 10) printf " 等共 %d 个", NR }' "$NOTIFY_PENDING_FILE")
    rm -f "$NOTIFY_PENDING_FILE"
    echo "$now" > "$NOTIFY_LAST_FILE"
    dispatch_notify "登录防护聚合封禁告警" "最近周期内新增封禁 ${count} 个 IP：${summary}"
}

notify_ban() {
    local ip="${1:-}" kind="${2:-}" dur="${3:-$BANTIME}"
    [ "$NOTIFY_ENABLED" = "1" ] || return 0
    [ -x "$NOTIFY_SCRIPT" ] || [ -f "$NOTIFY_SCRIPT" ] || return 0
    local now last label pending_count summary title body
    now=$(date +%s)
    last=$(cat "$NOTIFY_LAST_FILE" 2>/dev/null || echo 0)
    case "$last" in ''|*[!0-9]*) last=0 ;; esac
    label=$(kind_label "$kind")
    [ -n "$label" ] || label="未知"

    if [ "$NOTIFY_WINDOW" -gt 0 ] && [ "$last" -gt 0 ] && [ $((now - last)) -lt "$NOTIFY_WINDOW" ]; then
        echo "$ip $label $dur" >> "$NOTIFY_PENDING_FILE"
        return 0
    fi

    pending_count=0
    if [ -s "$NOTIFY_PENDING_FILE" ]; then
        set -- $(wc -l < "$NOTIFY_PENDING_FILE" 2>/dev/null)
        pending_count="${1:-0}"
    fi
    echo "$now" > "$NOTIFY_LAST_FILE"

    if [ "$pending_count" -gt 0 ]; then
        summary=$(awk 'NR <= 10 { printf "%s%s(%s)", (NR > 1 ? ", " : ""), $1, $2 }' "$NOTIFY_PENDING_FILE")
        rm -f "$NOTIFY_PENDING_FILE"
        title="登录防护聚合封禁告警"
        body="累计封禁 $((pending_count + 1)) 个 IP；最新：${ip}（${label}，$(fmt_duration "$dur")）；此前聚合：${summary}"
    else
        title="登录防护已封禁 IP"
        body="IP：${ip}（来源：${label}，时长：$(fmt_duration "$dur")）"
    fi
    dispatch_notify "$title" "$body"
}

# === 把 IP 加入封禁集合 + 持久化 ===
ban_ip() {
    local ip="${1:-}" kind="${2:-}" limit="${3:-}" dur exp
    [ -n "$limit" ] || limit=$(threshold_for_kind "$kind")
    dur=$(calc_ban_duration "$ip")
    exp=$(($(date +%s) + dur))
    if ! add_ban_element "$ip" "$dur"; then
        log "封禁 $ip 失败：防火墙未接受该地址"
        return 1
    fi
    persist_ban "$ip" "$exp" "$kind"
    record_recidive "$ip"
    log "BAN $ip $(fmt_duration "$dur")（${kind:+$(kind_label "$kind")，}达到 $limit 次失败）"
    rm -f "$COUNTER_DIR/$ip"
    notify_ban "$ip" "$kind" "$dur"
}

# === 启动或防火墙重载时恢复封禁 ===
_restore_bans_unlocked() {
    local src target now tmp count=0 dropped=0 ip exp kind note
    src=$(active_bans_file)
    [ -f "$src" ] || return 0
    if [ "$LG_DAEMON_MODE" = "1" ] && [ -d "$RUNTIME_DIR" ]; then
        target="$RUNTIME_BANS_FILE"
    else
        target="$BANS_FILE"
    fi
    now=$(date +%s)
    tmp="${target}.tmp.$$"
    : > "$tmp"
    while read -r ip exp kind note; do
        [ -z "$ip" ] && continue
        case "$exp" in ''|*[!0-9]*) dropped=1; continue ;; esac
        if [ "$exp" -gt "$now" ] && [ -n "$(set_for_ip "$ip")" ]; then
            add_ban_element "$ip" $((exp - now))
            echo "$ip $exp${kind:+ $kind}${note:+ $note}" >> "$tmp"
            count=$((count + 1))
        else
            dropped=1
        fi
    done < "$src"
    mv -f "$tmp" "$target"
    if [ "$target" = "$RUNTIME_BANS_FILE" ]; then
        [ "$dropped" -eq 1 ] && touch "$BANS_DIRTY_FILE"
    else
        _sync_runtime_copy_unlocked
    fi
    [ $count -gt 0 ] && log "从持久化文件恢复 $count 条封禁"
}

restore_bans() {
    with_bans_lock _restore_bans_unlocked
}

# === 处理一条登录失败 ===
handle_failure() {
    local ip="${1:-}" kind="${2:-}"
    [ -z "$ip" ] && return
    case "$kind" in
        ssh)  [ "$SSH_ENABLED" = "1" ] || return ;;
        luci) [ "$LUCI_ENABLED" = "1" ] || return ;;
    esac
    [ -n "$(ip_family "$ip")" ] || return
    is_whitelisted "$ip" && return

    local limit
    limit=$(threshold_for_kind "$kind")

    # 滑动窗口：超过 window 秒的旧失败丢弃
    local f="$COUNTER_DIR/$ip"
    local now=$(date +%s)
    local first=0
    local count=0
    local last_kind=""
    if [ -f "$f" ]; then
        read -r first count last_kind < "$f"
        if [ -n "$first" ] && [ $((now - first)) -gt "$WINDOW" ]; then
            first=$now
            count=0
        fi
    else
        first=$now
    fi
    count=$((count + 1))
    # 计数文件第三列记录最近一次失败的访问类型
    echo "$first $count${kind:+ $kind}" > "$f"
    log "FAIL $ip ${kind:+$(kind_label "$kind") }($count/$limit)"

    if [ "$count" -ge "$limit" ]; then
        # 加 ban 前再确认 nft 还在（fw4 可能重载）
        repair_nft
        ban_ip "$ip" "$kind" "$limit"
    fi
}

# 取日志行里最后一个 " from " 后的地址：用户名由访客提供，可能伪造前面的 from。
# dropbear 以 "地址:端口" 记录（IPv6 不加方括号），LuCI 只记录地址。
extract_ip() {
    local line="${1:-}" with_port="${2:-0}" addr
    addr=${line##* from }
    addr=${addr%% *}
    case "$addr" in
        \[*\]:*) addr=${addr#\[}; addr=${addr%%\]*} ;;
        *)
            [ "$with_port" = "1" ] && case "$addr" in *:[0-9]*) addr=${addr%:*} ;; esac
            ;;
    esac
    [ -n "$(ip_family "$addr")" ] && echo "$addr"
}

extract_json_field() {
    local key="$1"
    sed -n "s/.*\"${key}\":\"\([^\"]*\)\".*/\1/p" | head -1
}

is_luci_failed_post() {
    case "${1:-}" in
        *'"method":"POST"'*) ;;
        *) return 1 ;;
    esac
    case "${1:-}" in
        *'"status":403'*) ;;
        *) return 1 ;;
    esac
    case "${1:-}" in
        *'"uri":"/cgi-bin/luci"'*|*'"uri":"/cgi-bin/luci/'*) return 0 ;;
        *) return 1 ;;
    esac
}

access_log_size() {
    [ -f "$ACCESS_LOG" ] || { echo 0; return 0; }
    set -- $(wc -c < "$ACCESS_LOG" 2>/dev/null)
    case "${1:-0}" in ''|*[!0-9]*) echo 0 ;; *) echo "$1" ;; esac
}

restart_access_tail() {
    [ "$LUCI_ENABLED" = "1" ] || return 0
    : > "$ACCESS_RESTART_FLAG" 2>/dev/null || true
    if [ -f "$ACCESS_TAIL_PID_FILE" ]; then
        local tpid=""
        read -r tpid < "$ACCESS_TAIL_PID_FILE" 2>/dev/null || true
        [ -n "$tpid" ] && kill "$tpid" 2>/dev/null || true
    fi
}

access_log_loop() {
    local from_start="${1:-0}"
    local fifo="$RUNTIME_DIR/access.fifo.$$"
    local tail_pid="" tail_opt="" line ip

    cleanup_access_loop() {
        : > "$ACCESS_STOP_FLAG" 2>/dev/null || true
        [ -n "$tail_pid" ] && kill "$tail_pid" 2>/dev/null || true
        rm -f "$fifo" "$ACCESS_TAIL_PID_FILE"
    }

    on_access_usr1() {
        : > "$ACCESS_RESTART_FLAG" 2>/dev/null || true
        [ -n "$tail_pid" ] && kill "$tail_pid" 2>/dev/null || true
    }

    trap 'cleanup_access_loop; exit 0' TERM INT
    trap 'on_access_usr1' USR1

    while [ ! -f "$ACCESS_STOP_FLAG" ]; do
        rm -f "$ACCESS_RESTART_FLAG" "$fifo"
        touch "$ACCESS_LOG" 2>/dev/null || true
        if [ "$from_start" = "1" ]; then
            tail_opt="-n +1"
        else
            tail_opt="-n 0"
        fi
        from_start=1

        if ! mkfifo "$fifo" 2>/dev/null; then
            # shellcheck disable=SC2086
            tail $tail_opt -f "$ACCESS_LOG" 2>/dev/null | while IFS= read -r line; do
                is_luci_failed_post "$line" || continue
                ip=$(echo "$line" | extract_json_field client)
                handle_failure "$ip" luci
            done
            [ -f "$ACCESS_STOP_FLAG" ] && break
            sleep 1
            continue
        fi

        # 单一子 Shell 直接消费 FIFO，省去独立 reader 与高频 2s 轮询子 Shell
        # shellcheck disable=SC2086
        tail $tail_opt -f "$ACCESS_LOG" > "$fifo" 2>/dev/null &
        tail_pid=$!
        printf '%s\n' "$tail_pid" > "$ACCESS_TAIL_PID_FILE" 2>/dev/null || true

        while IFS= read -r line; do
            is_luci_failed_post "$line" || continue
            ip=$(echo "$line" | extract_json_field client)
            handle_failure "$ip" luci
        done < "$fifo"

        kill "$tail_pid" 2>/dev/null || true
        wait "$tail_pid" 2>/dev/null || true
        tail_pid=""
        rm -f "$fifo" "$ACCESS_TAIL_PID_FILE"

        [ -f "$ACCESS_STOP_FLAG" ] && break
        if [ -f "$ACCESS_RESTART_FLAG" ]; then
            log "检测到访问日志截断或 USR1 信号，重启访问日志监听"
        else
            sleep 1
        fi
    done

    cleanup_access_loop
}

syslog_loop() {
    local fifo="$RUNTIME_DIR/syslog.fifo.$$"
    local lr_pid="" line

    cleanup_syslog_loop() {
        [ -n "$lr_pid" ] && kill "$lr_pid" 2>/dev/null || true
        rm -f "$fifo"
    }

    trap 'cleanup_syslog_loop; exit 0' TERM INT

    rm -f "$fifo"
    if mkfifo "$fifo" 2>/dev/null; then
        logread -f > "$fifo" 2>/dev/null &
        lr_pid=$!
        while IFS= read -r line; do
            case "$line" in
                *"Bad password attempt"*"from"*|\
                *"Login attempt for nonexistent user"*"from"*)
                    handle_failure "$(extract_ip "$line" 1)" ssh
                    ;;
                *"luci: failed login"*"from"*)
                    handle_failure "$(extract_ip "$line" 0)" luci
                    ;;
            esac
        done < "$fifo"
        cleanup_syslog_loop
        wait "$lr_pid" 2>/dev/null || true
    else
        logread -f 2>/dev/null | while IFS= read -r line; do
            case "$line" in
                *"Bad password attempt"*"from"*|\
                *"Login attempt for nonexistent user"*"from"*)
                    handle_failure "$(extract_ip "$line" 1)" ssh
                    ;;
                *"luci: failed login"*"from"*)
                    handle_failure "$(extract_ip "$line" 0)" luci
                    ;;
            esac
        done
    fi
}

repair_nft() {
    if ensure_nft || sets_lost_bans; then
        restore_bans
    fi
    return 0
}

# 日志在内存 /var/log 中，长期遭遇爆破时需要限制大小
trim_log() {
    [ -f "$LOG_FILE" ] || return 0
    set -- $(wc -c < "$LOG_FILE" 2>/dev/null)
    [ "${1:-0}" -gt 262144 ] || return 0
    tail -n 500 "$LOG_FILE" > "${LOG_FILE}.tmp" && mv -f "${LOG_FILE}.tmp" "$LOG_FILE"
}

has_watchdog_activity() {
    local f src
    [ -s "$NOTIFY_PENDING_FILE" ] && return 0
    [ -f "$BANS_DIRTY_FILE" ] && return 0
    src=$(active_bans_file)
    [ -s "$src" ] && return 0
    for f in "$COUNTER_DIR"/*; do
        [ -f "$f" ] && return 0
    done
    return 1
}

watchdog_sleep_interval() {
    if has_watchdog_activity; then
        echo "$WATCHDOG_INTERVAL"
    else
        echo "$WATCHDOG_IDLE_INTERVAL"
    fi
}

# === 主循环 watchdog：防火墙重载恢复、脏封禁表批量落盘与动态自适应休眠 ===
watchdog_loop() {
    local now last_flush_ts last_maint_ts prev_access_size=0 cur_access_size sleep_sec
    now=$(date +%s)
    last_flush_ts="$now"
    last_maint_ts="$now"
    [ "$LUCI_ENABLED" = "1" ] && prev_access_size=$(access_log_size)

    while [ "$WATCHER_STOPPING" = "0" ]; do
        sleep_sec=$(watchdog_sleep_interval)
        WATCHER_GOT_USR1=0
        sleep "$sleep_sec" &
        WATCHDOG_SLEEP_PID=$!
        wait "$WATCHDOG_SLEEP_PID" 2>/dev/null || true
        WATCHDOG_SLEEP_PID=""

        [ "$WATCHER_STOPPING" = "0" ] || break
        if [ "$WATCHER_GOT_USR1" = "1" ]; then
            [ "$LUCI_ENABLED" = "1" ] && prev_access_size=$(access_log_size)
            continue
        fi

        if [ "$LUCI_ENABLED" = "1" ]; then
            cur_access_size=$(access_log_size)
            if [ "$cur_access_size" -lt "$prev_access_size" ]; then
                restart_access_tail
            fi
            prev_access_size="$cur_access_size"
        fi

        repair_nft
        flush_notify_pending

        now=$(date +%s)
        if [ $((now - last_maint_ts)) -ge 300 ]; then
            load_lan6_nets
            trim_log
            prune_expired_bans
            last_maint_ts="$now"
        fi
        if [ $((now - last_flush_ts)) -ge "$BANS_FLUSH_INTERVAL" ]; then
            prune_expired_bans
            flush_bans_to_disk
            last_flush_ts="$now"
        fi
    done
}

stop_process_tree() {
    local child
    for child in $(pgrep -P "$1" 2>/dev/null); do
        stop_process_tree "$child"
    done
    kill "$1" 2>/dev/null
}

# procd 停止时只向本进程发 TERM；logread -f / tail -f 忽略 SIGPIPE 不会自行退出，需逐个结束。
# 停止前先将 tmpfs 脏封禁表同步落盘，再清空 nft 集合，下次启动零丢失恢复。
stop_watcher() {
    local child tpid=""
    WATCHER_STOPPING=1
    trap - TERM INT USR1 EXIT
    : > "$ACCESS_STOP_FLAG" 2>/dev/null || true
    [ -n "$WATCHDOG_SLEEP_PID" ] && kill "$WATCHDOG_SLEEP_PID" 2>/dev/null || true
    if [ -f "$ACCESS_TAIL_PID_FILE" ]; then
        read -r tpid < "$ACCESS_TAIL_PID_FILE" 2>/dev/null || true
        [ -n "$tpid" ] && kill "$tpid" 2>/dev/null || true
    fi
    [ -n "$ACCESS_LOOP_PID" ] && stop_process_tree "$ACCESS_LOOP_PID"
    [ -n "$SYSLOG_LOOP_PID" ] && stop_process_tree "$SYSLOG_LOOP_PID"
    for child in $(pgrep -P $$ 2>/dev/null); do
        stop_process_tree "$child"
    done
    wait 2>/dev/null || true
    flush_bans_to_disk
    rm -f "$ACCESS_TAIL_PID_FILE" "$ACCESS_RESTART_FLAG" "$ACCESS_STOP_FLAG"
    nft flush set $TABLE $SET4 2>/dev/null
    nft flush set $TABLE $SET6 2>/dev/null
    log "登录防护已停止"
    exit 0
}

on_watcher_usr1() {
    WATCHER_GOT_USR1=1
    restart_access_tail
    if [ -n "$WATCHDOG_SLEEP_PID" ]; then
        kill "$WATCHDOG_SLEEP_PID" 2>/dev/null || true
    fi
}

# === 主监控循环 ===
run_watcher() {
    [ "$ENABLED" = "1" ] || {
        log "未启用（minigate.login_guard.enabled=0），退出"
        exit 0
    }

    LG_DAEMON_MODE=1
    rm -f "$ACCESS_STOP_FLAG" "$ACCESS_RESTART_FLAG" "$ACCESS_TAIL_PID_FILE"
    init_runtime_bans
    load_lan6_nets
    ensure_nft
    restore_bans
    log "登录防护启动 阈值=$THRESHOLD(SSH=$SSH_THRESHOLD,LuCI=$LUCI_THRESHOLD) 窗口=${WINDOW}s 封禁=$(fmt_duration "$BANTIME") SSH=${SSH_ENABLED} LuCI=${LUCI_ENABLED}"

    WATCHER_STOPPING=0
    trap 'flush_bans_to_disk' EXIT
    trap stop_watcher TERM INT
    trap on_watcher_usr1 USR1

    # 按需启动：luci_enabled=0 时完全不启动 access_log_loop / tail -f
    if [ "$LUCI_ENABLED" = "1" ]; then
        # MiniGate 反代访问 LuCI 时，LuCI 日志只会看到反代内网 IP。
        # 这里补充监听 nginx access log，用 JSON client 字段记录真实公网 IP。
        access_log_loop &
        ACCESS_LOOP_PID=$!
    fi

    # 按需启动：ssh_enabled=0 时完全不启动 logread -f / SSH 监控循环
    if [ "$SSH_ENABLED" = "1" ]; then
        syslog_loop &
        SYSLOG_LOOP_PID=$!
    fi

    # 主进程直接承载 watchdog_loop，减少常驻子 Shell 数量
    watchdog_loop
}

# === CLI 命令 ===

# 用 nft -j 拿封禁列表，输出每行: <IP> <剩余秒数>
# 注意 nft -j 输出可能有空格、字段顺序也不固定（有的 elem 多个 timeout 字段）
parse_set_json() {
    local set
    for set in "$SET4" "$SET6"; do
        nft -j list set $TABLE $set 2>/dev/null | awk '
        {
            # 在每条 elem 块（{...}）内匹配 val + expires；[^{}]* 限制不跨越 brace 边界
            while (match($0, /"val":[ ]*"[0-9a-fA-F:.]+"[^{}]*"expires":[ ]*[0-9]+/)) {
                block = substr($0, RSTART, RLENGTH)
                $0 = substr($0, RSTART + RLENGTH)
                if (match(block, /"val":[ ]*"[0-9a-fA-F:.]+"/)) {
                    ip = substr(block, RSTART, RLENGTH)
                    sub(/^"val":[ ]*"/, "", ip); sub(/"$/, "", ip)
                }
                if (match(block, /"expires":[ ]*[0-9]+/)) {
                    exp_str = substr(block, RSTART, RLENGTH)
                    gsub(/[^0-9]/, "", exp_str)
                    print ip, exp_str
                }
            }
        }'
    done
}

cmd_list() {
    echo "=== 当前已封禁 IP ==="
    local out
    out=$(parse_set_json)
    if [ -z "$out" ]; then
        echo "（暂无）"
        return
    fi
    echo "$out" | while read -r ip secs; do
        printf "  %-40s 剩余 %s\n" "$ip" "$(fmt_duration "$secs")"
    done
}

cmd_status() {
    local out active_bans banned watching f ip secs
    out=$(parse_set_json)
    active_bans=$(read_active_bans)
    if [ -n "$out" ]; then
        banned=$(printf '%s\n' "$out" | wc -l)
        set -- $banned; banned="${1:-0}"
    elif [ -n "$active_bans" ] && ! nft list set $TABLE $SET4 >/dev/null 2>&1; then
        out=$(printf '%s\n' "$active_bans" | awk -v now="$(date +%s)" '{ rem = $2 - now; if (rem > 0) print $1, rem }')
        if [ -n "$out" ]; then
            banned=$(printf '%s\n' "$out" | wc -l)
            set -- $banned; banned="${1:-0}"
        else
            banned=0
        fi
    else
        banned=0
    fi
    watching=0
    for f in "$COUNTER_DIR"/*; do
        [ -f "$f" ] && watching=$((watching + 1))
    done
    echo "已封禁 IP 数: $banned"
    echo "失败计数中的 IP: $watching"
    if [ "$banned" -gt 0 ]; then
        echo "--- 已封禁 ---"
        printf '%s\n' "$out" | while read -r ip secs; do
            [ -n "$ip" ] || continue
            printf "  %-40s 剩余 %s\n" "$ip" "$(fmt_duration "$secs")"
        done
    fi
    if [ "$watching" -gt 0 ]; then
        echo "--- 失败计数详情 ---"
        for f in "$COUNTER_DIR"/*; do
            [ -f "$f" ] || continue
            local count first kind now age limit
            ip=$(basename "$f")
            read -r first count kind < "$f"
            now=$(date +%s)
            age=$((now - first))
            limit=$(threshold_for_kind "$kind")
            printf "  %-40s %d/%d (距首次失败 %ds)\n" "$ip" "$count" "$limit" "$age"
        done
    fi
}

_unban_persist_unlocked() {
    local ip="$1" src tmp
    src=$(active_bans_file)
    tmp="${BANS_FILE}.tmp.$$"
    awk -v target="$ip" '$1 != target' "$src" > "$tmp" 2>/dev/null || : > "$tmp"
    mv -f "$tmp" "$BANS_FILE"
    _sync_runtime_copy_unlocked
}

cmd_unban() {
    local ip="${1:-}" set
    set=$(set_for_ip "$ip")
    [ -n "$set" ] || { echo "用法: $0 unban <IP>" >&2; return 1; }
    nft delete element $TABLE $set "{ $ip }" 2>&1
    with_bans_lock _unban_persist_unlocked "$ip"
    rm -f "$COUNTER_DIR/$ip"
    clear_recidive "$ip"
    echo "✓ 已解封 $ip"
    log "MANUAL unban $ip"
}

cmd_reset() {
    local ip="${1:-}"
    [ -n "$(ip_family "$ip")" ] || { echo "用法: $0 reset <IP>" >&2; return 1; }
    rm -f "$COUNTER_DIR/$ip"
    echo "✓ 已清除 $ip 的失败计数"
    log "MANUAL reset counter $ip"
}

cmd_ban() {
    local ip="" duration="" note="" self_ip="${MINIGATE_SELF_IP:-}" pos=0 arg
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --self-ip)
                shift
                self_ip="${1:-}"
                [ -n "$self_ip" ] || { echo "✗ --self-ip 缺少 IP 参数" >&2; return 1; }
                ;;
            --self-ip=*)
                self_ip="${1#--self-ip=}"
                [ -n "$self_ip" ] || { echo "✗ --self-ip 缺少 IP 参数" >&2; return 1; }
                ;;
            *)
                pos=$((pos + 1))
                case "$pos" in
                    1) ip="$1" ;;
                    2) duration="$1" ;;
                    3) note="$1" ;;
                    *) note="${note} $1" ;;
                esac
                ;;
        esac
        shift
    done

    [ -n "$(ip_family "$ip")" ] || { echo "用法: $0 ban <IP> [时长秒] [备注] [--self-ip <IP>]" >&2; return 1; }

    if [ -n "$duration" ]; then
        case "$duration" in
            *[!0-9]*|0)
                echo "✗ 封禁时长必须为正整数秒：$duration" >&2
                return 1
                ;;
        esac
    else
        duration="$BANTIME"
    fi

    [ -n "$LAN6_NETS" ] || load_lan6_nets
    if [ -n "$self_ip" ] && [ -n "$(ip_family "$self_ip")" ] && cidr_match "$ip" "$self_ip"; then
        echo "✗ 拒绝封禁：不能封禁当前管理端 IP（$ip）" >&2
        return 1
    fi
    if is_whitelisted "$ip"; then
        echo "✗ 拒绝封禁：$ip 位于白名单或局域网受保护网段" >&2
        return 1
    fi

    note=$(sanitize_note "$note")
    ensure_nft
    if ! add_ban_element "$ip" "$duration"; then
        echo "✗ 封禁 $ip 失败" >&2
        return 1
    fi
    persist_ban "$ip" $(($(date +%s) + duration)) manual "$note" 1
    rm -f "$COUNTER_DIR/$ip"
    echo "✓ 已封禁 $ip"
    log "MANUAL ban $ip $(fmt_duration "$duration")${note:+（备注：$note）}"
}

_flush_persist_unlocked() {
    : > "$BANS_FILE"
    _sync_runtime_copy_unlocked
    rm -f "$BANS_DIRTY_FILE"
}

cmd_flush() {
    nft flush set $TABLE $SET4 2>&1 || true
    nft flush set $TABLE $SET6 2>&1 || true
    with_bans_lock _flush_persist_unlocked
    rm -f "$RECIDIVE_FILE" "$NOTIFY_PENDING_FILE"
    rm -rf "$COUNTER_DIR"/*
    echo "✓ 已清空所有封禁"
    log "MANUAL flush all bans"
}

cmd_log() {
    local n="${1:-30}"
    if [ -f "$LOG_FILE" ]; then
        tail -n "$n" "$LOG_FILE"
    else
        logread -e minigate-lg | tail -n "$n"
    fi
}

if [ "${MINIGATE_LG_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

# === 入口 ===
case "${1:-help}" in
    run)        run_watcher ;;
    list|ls)    cmd_list ;;
    status)     cmd_status ;;
    ban)        shift; cmd_ban "$@" ;;
    unban)      cmd_unban "${2:-}" ;;
    reset)      cmd_reset "${2:-}" ;;
    flush)      cmd_flush ;;
    log|logs)   cmd_log "${2:-30}" ;;
    *)
        cat <<EOH
MiniGate 登录防护

  $0 run                                        后台监控（procd 启动）
  $0 list                                       列出已封禁 IP
  $0 status                                     状态总览
  $0 ban <IP> [时长秒] [备注] [--self-ip <IP>]  手动封禁
  $0 unban <IP>                                 解封
  $0 reset <IP>                                 清除单个 IP 失败计数
  $0 flush                                      清空所有封禁
  $0 log [N]                                    最近 N 条日志（默认 30）
EOH
        ;;
esac
