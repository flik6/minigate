#!/bin/sh
# 后台执行耗时操作（签发证书、手动同步 DDNS），LuCI 轮询状态文件，不再卡住网页请求。
# 用法:
#   job.sh <任务名> <命令...>               运行后台任务（向后兼容）
#   job.sh run <任务名> <命令...>           运行后台任务
#   job.sh status <任务名>                  查看状态（结合 kill -0 精准判活）
#   job.sh alive <任务名>                   检查任务进程是否存活（返回 0/1）
#   job.sh cancel <任务名>                  沿进程树安全终止任务并标记 cancelled
#   job.sh log <任务名> [行数]              查看任务尾部日志
#   job.sh update <任务名> <阶段> [消息]    更新运行中任务的 stage/message
JOB_DIR="${MINIGATE_JOB_DIR:-/var/run/minigate/jobs}"
JOB_LOG_MAX="${MINIGATE_JOB_LOG_MAX:-65536}"
JOB_LOG_TAIL="${MINIGATE_JOB_LOG_TAIL:-200}"
JOB_TRIM_INTERVAL="${MINIGATE_JOB_TRIM_INTERVAL:-2}"

validate_name() {
    case "$1" in
        ''|*[!A-Za-z0-9_-]*)
            echo "无效任务名" >&2
            return 2
            ;;
    esac
    return 0
}

sanitize_line() {
    printf '%s' "$1" | tr '\r\n' '  ' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | cut -c1-240
}

read_state_field() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 1
    awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$file"
}

write_job() {
    local file="$1" status="$2" started="$3" finished="$4" code="$5" pid="$6" stage="$7" message="$8"
    local tmp="${file}.$$.tmp"
    message=$(sanitize_line "$message")
    stage=$(sanitize_line "$stage")
    printf 'status=%s\nstarted=%s\nfinished=%s\ncode=%s\npid=%s\nstage=%s\nmessage=%s\n' \
        "$status" "$started" "$finished" "$code" "$pid" "$stage" "$message" > "$tmp" &&
        mv -f "$tmp" "$file"
}

is_pid_alive() {
    local pid="$1"
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    [ "$pid" -gt 1 ] || return 1
    kill -0 "$pid" 2>/dev/null
}

child_pids() {
    local parent="$1"
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -P "$parent" 2>/dev/null
        return 0
    fi
    ps -o pid= -o ppid= 2>/dev/null | awk -v p="$parent" '$2 == p { print $1 }'
}

kill_tree() {
    local pid="$1" sig="${2:-TERM}" child
    case "$pid" in ''|*[!0-9]*) return 0 ;; esac
    [ "$pid" -gt 1 ] || return 0
    for child in $(child_pids "$pid"); do
        [ "$child" = "$$" ] && continue
        kill_tree "$child" "$sig"
    done
    [ "$pid" = "$$" ] || kill "-$sig" "$pid" 2>/dev/null || true
}

file_size_bytes() {
    [ -f "$1" ] || { echo 0; return 0; }
    set -- $(wc -c < "$1" 2>/dev/null)
    case "${1:-0}" in ''|*[!0-9]*) echo 0 ;; *) echo "$1" ;; esac
}

trim_job_log() {
    local log_file="$1" size tmp
    [ -f "$log_file" ] || return 0
    size=$(file_size_bytes "$log_file")
    [ "$size" -gt "$JOB_LOG_MAX" ] || return 0
    tmp="${log_file}.trim.$$"
    if tail -n "$JOB_LOG_TAIL" "$log_file" > "$tmp" 2>/dev/null; then
        # 保留原 inode，配合 >> 追加写入避免丢失后续输出
        cat "$tmp" > "$log_file" 2>/dev/null || true
    fi
    rm -f "$tmp"
}

last_log_line() {
    local log_file="$1"
    [ -s "$log_file" ] || return 0
    awk 'NF { line = $0 } END { print line }' "$log_file" 2>/dev/null
}

cmd_alive() {
    local name="$1" file status pid
    validate_name "$name" || exit 2
    file="${JOB_DIR}/${name}.state"
    [ -f "$file" ] || return 1
    status=$(read_state_field "$file" status)
    [ "$status" = "running" ] || return 1
    pid=$(read_state_field "$file" pid)
    is_pid_alive "$pid"
}

cmd_status() {
    local name="$1" file status pid started stage message
    validate_name "$name" || exit 2
    file="${JOB_DIR}/${name}.state"
    [ -f "$file" ] || return 1
    status=$(read_state_field "$file" status)
    pid=$(read_state_field "$file" pid)
    started=$(read_state_field "$file" started)
    stage=$(read_state_field "$file" stage)
    message=$(read_state_field "$file" message)
    if [ "$status" = "running" ] && [ -n "$pid" ] && ! is_pid_alive "$pid"; then
        write_job "$file" "done" "$started" "$(date +%s)" "137" "" "aborted" "${message:-任务进程已异常退出}"
    fi
    cat "$file"
}

cmd_log() {
    local name="$1" lines="${2:-100}" log_file
    validate_name "$name" || exit 2
    case "$lines" in ''|*[!0-9]*|0) lines=100 ;; esac
    log_file="${JOB_DIR}/${name}.log"
    [ -f "$log_file" ] || return 0
    tail -n "$lines" "$log_file"
}

cmd_update() {
    local name="$1" stage="$2" message="$3" file status started finished code pid
    validate_name "$name" || exit 2
    file="${JOB_DIR}/${name}.state"
    [ -f "$file" ] || return 1
    status=$(read_state_field "$file" status)
    started=$(read_state_field "$file" started)
    finished=$(read_state_field "$file" finished)
    code=$(read_state_field "$file" code)
    pid=$(read_state_field "$file" pid)
    [ -n "$stage" ] || stage=$(read_state_field "$file" stage)
    [ -n "$message" ] || message=$(read_state_field "$file" message)
    write_job "$file" "$status" "$started" "$finished" "$code" "$pid" "$stage" "$message"
}

cmd_cancel() {
    local name="$1" file cancel_flag status pid started i
    validate_name "$name" || exit 2
    mkdir -p "$JOB_DIR" || exit 1
    file="${JOB_DIR}/${name}.state"
    cancel_flag="${JOB_DIR}/${name}.cancel"
    if [ ! -f "$file" ]; then
        echo "任务不存在: $name" >&2
        return 1
    fi
    status=$(read_state_field "$file" status)
    pid=$(read_state_field "$file" pid)
    started=$(read_state_field "$file" started)

    if [ "$status" != "running" ]; then
        return 0
    fi

    : > "$cancel_flag"
    if is_pid_alive "$pid"; then
        kill_tree "$pid" TERM
        i=0
        while [ "$i" -lt 20 ]; do
            is_pid_alive "$pid" || break
            sleep 1
            i=$((i + 5))
        done
        if is_pid_alive "$pid"; then
            kill_tree "$pid" KILL
        fi
    fi

    write_job "$file" "cancelled" "$started" "$(date +%s)" "143" "" "cancelled" "任务已取消"
    rm -f "$cancel_flag"
    return 0
}

cmd_run() {
    local name="$1"
    shift
    validate_name "$name" || exit 2
    [ "$#" -gt 0 ] || { echo "用法: $0 <任务名> <命令...>" >&2; exit 2; }

    mkdir -p "$JOB_DIR" || exit 1
    local file="${JOB_DIR}/${name}.state"
    local log_file="${JOB_DIR}/${name}.log"
    local cancel_flag="${JOB_DIR}/${name}.cancel"
    local started cmd_pid trim_pid code cur_stage cur_msg final_stage final_msg
    local cancelled=0

    rm -f "$cancel_flag"
    : > "$log_file"
    started=$(date +%s)
    write_job "$file" "running" "$started" "" "" "$$" "running" "任务执行中"

    on_terminate() {
        cancelled=1
        [ -n "$trim_pid" ] && kill "$trim_pid" 2>/dev/null || true
        [ -n "$cmd_pid" ] && kill_tree "$cmd_pid" TERM
        trim_job_log "$log_file"
        write_job "$file" "cancelled" "$started" "$(date +%s)" "143" "" "cancelled" "任务已取消"
        rm -f "$cancel_flag"
        exit 143
    }
    trap on_terminate TERM INT

    "$@" </dev/null >> "$log_file" 2>&1 &
    cmd_pid=$!

    (
        while kill -0 "$cmd_pid" 2>/dev/null; do
            sleep "$JOB_TRIM_INTERVAL"
            trim_job_log "$log_file"
        done
    ) &
    trim_pid=$!

    wait "$cmd_pid"
    code=$?

    kill "$trim_pid" 2>/dev/null || true
    wait "$trim_pid" 2>/dev/null || true
    trim_job_log "$log_file"

    if [ "$cancelled" = "1" ] || [ -f "$cancel_flag" ]; then
        write_job "$file" "cancelled" "$started" "$(date +%s)" "143" "" "cancelled" "任务已取消"
        rm -f "$cancel_flag"
        exit 143
    fi

    cur_stage=$(read_state_field "$file" stage 2>/dev/null)
    cur_msg=$(read_state_field "$file" message 2>/dev/null)
    if [ "$code" -eq 0 ]; then
        final_stage="done"
        final_msg="$cur_msg"
        if [ -z "$final_msg" ] || [ "$final_msg" = "任务执行中" ]; then
            final_msg=$(last_log_line "$log_file")
            [ -n "$final_msg" ] || final_msg="任务已完成"
        fi
    else
        final_stage="failed"
        final_msg=$(last_log_line "$log_file")
        [ -n "$final_msg" ] || final_msg="${cur_msg:-任务执行失败}"
    fi

    write_job "$file" "done" "$started" "$(date +%s)" "$code" "" "$final_stage" "$final_msg"
    exit "$code"
}

case "${1:-}" in
    run)
        shift
        cmd_run "$@"
        ;;
    cancel)
        [ "$#" -eq 2 ] || { echo "用法: $0 cancel <任务名>" >&2; exit 2; }
        cmd_cancel "$2"
        ;;
    status)
        [ "$#" -eq 2 ] || { echo "用法: $0 status <任务名>" >&2; exit 2; }
        cmd_status "$2"
        ;;
    alive)
        [ "$#" -eq 2 ] || { echo "用法: $0 alive <任务名>" >&2; exit 2; }
        cmd_alive "$2"
        ;;
    log)
        [ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo "用法: $0 log <任务名> [行数]" >&2; exit 2; }
        cmd_log "$2" "${3:-100}"
        ;;
    update)
        [ "$#" -ge 3 ] || { echo "用法: $0 update <任务名> <阶段> [消息]" >&2; exit 2; }
        cmd_update "$2" "$3" "${4:-}"
        ;;
    *)
        cmd_run "$@"
        ;;
esac
