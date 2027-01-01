local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local tail_lines = ctx.tail_lines
local is_nginx_running = ctx.is_nginx_running
local is_lg_running = ctx.is_lg_running

-- ============== 日志查看、清空与脱敏诊断导出 ==============

local function line_time(line)
    local stamp = line:match("^(%d%d%d%d[-/]%d%d[-/]%d%d %d%d:%d%d:%d%d)")
    return stamp and stamp:gsub("/", "-") or nil
end

-- 保留旧版 merge_logs 导出接口兼容 tests/lua.test.cjs
function merge_logs(sources, limit)
    local rows = {}
    for source_index, source in ipairs(sources) do
        local last = ""
        for line_index, line in ipairs(tail_lines(source[2], limit)) do
            last = line_time(line) or last
            rows[#rows + 1] = {time = last, source = source_index, index = line_index, text = "[" .. source[1] .. "] " .. line}
        end
    end
    table.sort(rows, function(a, b)
        if a.time ~= b.time then return a.time < b.time end
        if a.source ~= b.source then return a.source < b.source end
        return a.index < b.index
    end)
    local out = {}
    for i = math.max(1, #rows - limit + 1), #rows do out[#out + 1] = rows[i].text end
    return table.concat(out, "\n")
end

local LOG_STRIP_TAGS = {DDNS=true, ACME=true, PROXY=true, LG=true, NOTIFY=true, UPDATE=true}

local function normalize_log_line(raw_line)
    local stamp = line_time(raw_line)
    local body = raw_line
    if stamp then
        body = body:gsub("^%d%d%d%d[-/]%d%d[-/]%d%d %d%d:%d%d:%d%d%s*", "")
    end
    -- 清理脚本自带的重复模块前缀（如 [DDNS] / [ACME] / [PROXY] / [LG]）
    while true do
        local tag, rest = body:match("^%[([A-Z_]+)%]%s*(.*)$")
        if tag and LOG_STRIP_TAGS[tag] then
            body = rest
        else
            break
        end
    end
    return stamp, body
end

local function classify_log_level(text)
    local lo = text:lower()
    if lo:find("[emerg]", 1, true) or lo:find("[alert]", 1, true) or lo:find("[crit]", 1, true)
        or lo:find("[error]", 1, true) or lo:find("error", 1, true) or lo:find("fail", 1, true)
        or text:find("失败", 1, true) or text:find("错误", 1, true) or text:find("✗", 1, true)
        or text:find("拒绝", 1, true) then
        return "error"
    end
    if lo:find("[warn]", 1, true) or lo:find("warn", 1, true) or text:find("告警", 1, true)
        or text:find("警告", 1, true) or text:find("⚠", 1, true) or text:find("跳过", 1, true)
        or text:find("回滚", 1, true) then
        return "warn"
    end
    if text:find("BAN ", 1, true) or text:find("MANUAL ban", 1, true) or text:find("封禁", 1, true) then
        return "ban"
    end
    if text:find("成功", 1, true) or text:find("✓", 1, true) or text:find("通过", 1, true)
        or text:find("已签发", 1, true) or text:find("恢复", 1, true) then
        return "ok"
    end
    return "info"
end

function action_get_log()
    local source = H.trim(luci.http.formvalue("source") or "all")
    local level = H.trim(luci.http.formvalue("level") or "all")
    local q = H.trim(luci.http.formvalue("q") or ""):lower()
    local limit = tonumber(luci.http.formvalue("limit") or "300") or 300
    if limit < 50 then limit = 50 elseif limit > 2000 then limit = 2000 end

    local counts = {all = 0, ddns = 0, acme = 0, proxy = 0, nginx = 0, login_guard = 0, update = 0, errors = 0}
    local module_errors = {ddns = 0, acme = 0, proxy = 0, nginx = 0, login_guard = 0, update = 0}
    local rows = {}

    for sidx, key in ipairs(C.LOG_ORDER) do
        local meta = C.LOG_FILES[key]
        local lines = tail_lines(meta.path, limit)
        counts[key] = #lines
        counts.all = counts.all + #lines
        local want = (source == "all" or source == key)
        local last_t = ""
        for lidx, raw_line in ipairs(lines) do
            local stamp, body = normalize_log_line(raw_line)
            if stamp then last_t = stamp end
            local lv = classify_log_level(raw_line)
            if lv == "error" then
                counts.errors = counts.errors + 1
                module_errors[key] = module_errors[key] + 1
            end
            if want then
                local pass_lv = (level == "all")
                    or (level == "error" and lv == "error")
                    or (level == "warn" and (lv == "warn" or lv == "error"))
                local pass_q = (q == "" or body:lower():find(q, 1, true) ~= nil or last_t:lower():find(q, 1, true) ~= nil)
                if pass_lv and pass_q then
                    rows[#rows + 1] = {
                        time = last_t,
                        source = key,
                        source_label = meta.label,
                        level = lv,
                        text = body,
                        _s = sidx,
                        _i = lidx
                    }
                end
            end
        end
    end

    table.sort(rows, function(a, b)
        if a.time ~= b.time then return a.time < b.time end
        if a._s ~= b._s then return a._s < b._s end
        return a._i < b._i
    end)

    local entries, raw_lines = {}, {}
    local start_i = math.max(1, #rows - limit + 1)
    for i = start_i, #rows do
        local r = rows[i]
        entries[#entries + 1] = {time = r.time, source = r.source, level = r.level, text = r.text}
        raw_lines[#raw_lines + 1] = "[" .. r.source_label .. "] " .. (r.time ~= "" and (r.time .. " ") or "") .. r.text
    end
    local raw_text = table.concat(raw_lines, "\n")

    write_json({
        success = true,
        entries = entries,
        counts = counts,
        module_errors = module_errors,
        raw = raw_text,
        log = raw_text
    })
end

function action_clear_log()
    if not ensure_post() then return end
    local p = read_payload()
    local source = H.trim(p.source or "")
    local targets = {}
    if source == "all" then
        for _, key in ipairs(C.LOG_ORDER) do targets[#targets + 1] = C.LOG_FILES[key].path end
    elseif C.LOG_FILES[source] then
        targets[1] = C.LOG_FILES[source].path
    else
        bad_request("无效的日志来源")
        return
    end
    for _, path in ipairs(targets) do
        local fh = io.open(path, "r")
        if fh then
            fh:close()
            local w = io.open(path, "w")
            if w then w:close() end
        end
    end
    write_json({success = true, message = "日志已清空"})
end

local function sanitize_log_text(text)
    local s = tostring(text or "")
    -- Authorization / Cookie / X-Auth-Key 等请求头
    s = s:gsub("([Aa]uthorization%s*:%s*[Bb]earer%s+)[^%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Aa]uthorization%s*:%s*[Bb]asic%s+)[^%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Aa]uthorization%s*:%s*)[^\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Cc]ookie%s*:%s*)[^\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Xx]%-[Aa]uth%-[Kk]ey%s*:%s*)[^%s\"'\r\n]+", "%1***REDACTED***")
    -- URL 查询参数中的敏感字段
    s = s:gsub("([%?&][Tt]oken=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Kk]ey=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Ss]ecret=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Ss]ign=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Pp]assw?o?r?d?=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    -- 键值对与 JSON 字段
    s = s:gsub('("?[A-Za-z0-9_]*[Tt]oken"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[A-Za-z0-9_]*[Ss]ecret[A-Za-z0-9_]*"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[Aa]pi_?[Kk]ey"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[Dd]p_?[Kk]ey"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[Pp]assw?o?r?d"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    -- Telegram Bot Token / Webhook 密钥路径
    s = s:gsub("(bot)%d+:[A-Za-z0-9_%-]+", "%1***REDACTED***")
    s = s:gsub("(hook/)[A-Za-z0-9_%-%+]+=*", "%1***REDACTED***")
    -- 邮箱脱敏
    s = s:gsub("([%w%.%_%+%-]+)@([%w%.%-]+%.[%a][%a]+)", "***@%2")
    return s
end

function action_export_log()
    local source = H.trim(luci.http.formvalue("source") or "all")
    local keys = {}
    if source == "all" then
        keys = C.LOG_ORDER
    elseif C.LOG_FILES[source] then
        keys = {source}
    else
        keys = C.LOG_ORDER
    end

    local out = {}
    out[#out + 1] = "========== MiniGate 诊断日志包（已自动脱敏） =========="
    out[#out + 1] = "导出时间: " .. os.date("%Y-%m-%d %H:%M:%S")
    out[#out + 1] = "MiniGate 版本: " .. C.VERSION
    out[#out + 1] = "内核信息: " .. H.trim(H.safe_exec("uname -a 2>/dev/null"))
    local rel = H.read_file("/etc/openwrt_release") or ""
    local desc = rel:match("DISTRIB_DESCRIPTION='([^']+)'") or rel:match('DISTRIB_DESCRIPTION="([^"]+)"') or ""
    if desc ~= "" then out[#out + 1] = "系统发行版: " .. desc end
    out[#out + 1] = "Nginx 版本: " .. H.trim(H.safe_exec("nginx -v 2>&1"))
    out[#out + 1] = "Nginx 运行状态: " .. (is_nginx_running() and "running" or "stopped")
    out[#out + 1] = "登录防护状态: " .. (is_lg_running() and "running" or "stopped")
    out[#out + 1] = ""

    for _, k in ipairs(keys) do
        local meta = C.LOG_FILES[k]
        out[#out + 1] = "---------- [" .. meta.label .. " / " .. k .. "] ----------"
        local lines = tail_lines(meta.path, 1000)
        if #lines == 0 then
            out[#out + 1] = "(无日志记录)"
        else
            for _, line in ipairs(lines) do
                out[#out + 1] = sanitize_log_text(line)
            end
        end
        out[#out + 1] = ""
    end

    local stamp = os.date("%Y%m%d-%H%M%S")
    luci.http.header("Content-Disposition", 'attachment; filename="minigate-diag-' .. stamp .. '.txt"')
    luci.http.prepare_content("text/plain; charset=utf-8")
    luci.http.write(table.concat(out, "\n"))
end
