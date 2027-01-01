local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload

-- ============== 后台任务 ==============

local function job_state(name)
    return read_state(C.JOB_DIR .. "/" .. name .. ".state") or {}
end

local function job_running(name)
    local state = job_state(name)
    if state.status ~= "running" then return false end
    local pid = tonumber(state.pid or "")
    if pid and pid > 1 then
        if os.execute("kill -0 " .. tostring(pid) .. " 2>/dev/null") == 0 then
            return true
        end
        return false
    end
    local started = tonumber(state.started or "")
    return started ~= nil and os.time() - started < 900
end

local function start_job(name, command)
    local sys = require "luci.sys"
    if not V.job_name(name) then return false end
    if job_running(name) then return true end
    return sys.call("( /bin/sh /usr/lib/minigate/job.sh " .. name .. " " .. command ..
        " ) </dev/null >/dev/null 2>&1 &") == 0
end

local function job_response(name)
    local state = job_state(name)
    local running = job_running(name)
    return {
        running = running,
        done = state.status == "done" or state.status == "cancelled",
        status = running and "running" or (state.status or "idle"),
        pid = tonumber(state.pid or ""),
        started = tonumber(state.started or ""),
        finished = tonumber(state.finished or ""),
        code = tonumber(state.code or ""),
        stage = state.stage or "",
        message = state.message or ""
    }
end

-- 高效尾部读取，不加载整文件且不使用 O(N^2) table.remove
local function tail_lines(path, count)
    count = tonumber(count) or 300
    if count <= 0 then return {} end
    local file = io.open(path, "rb")
    if not file then return {} end
    local size = file:seek("end") or 0
    if size == 0 then
        file:close()
        return {}
    end
    local chunk = math.min(size, math.max(65536, count * 384))
    local max_scan = math.min(size, 524288)
    local data = ""
    while true do
        file:seek("set", size - chunk)
        data = file:read(chunk) or ""
        if chunk >= max_scan or chunk >= size then break end
        local nl = 0
        for _ in data:gmatch("\n") do nl = nl + 1 end
        if nl > count + 2 then break end
        chunk = math.min(max_scan, chunk * 2)
    end
    file:close()
    -- 若从文件中间截断，丢弃不完整的首行
    if chunk < size then
        local first_nl = data:find("\n", 1, true)
        if first_nl then data = data:sub(first_nl + 1) end
    end
    local all = {}
    for line in (data .. "\n"):gmatch("([^\r\n]*)\r?\n") do
        all[#all + 1] = line
    end
    -- 移除因末尾换行产生的多余空项
    if #all > 0 and all[#all] == "" then all[#all] = nil end
    local start_idx = math.max(1, #all - count + 1)
    local out = {}
    for i = start_idx, #all do out[#out + 1] = all[i] end
    return out
end

function action_job_status()
    local name = H.trim(luci.http.formvalue("name") or "")
    if not V.job_name(name) then
        bad_request("无效的任务名称")
        return
    end
    -- 调 job.sh status 让后端按 kill -0 收口异常退出任务
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/job.sh status " .. shellquote(name) .. " 2>/dev/null")
    local st = {}
    for line in raw:gmatch("[^\r\n]+") do
        local k, v = line:match("^([%w_]+)=(.*)$")
        if k then st[k] = v end
    end
    if not st.status then
        st = job_state(name)
    end
    local running = (st.status == "running")
    local code_num = tonumber(st.code or "")
    local is_done = (st.status == "done" or st.status == "cancelled")
    local job_ok = (st.status == "done" and (code_num == nil or code_num == 0))
    local log_lines = tail_lines(C.JOB_DIR .. "/" .. name .. ".log", 80)
    write_json({
        success = true,
        job_success = job_ok,
        name = name,
        status = st.status or "idle",
        running = running,
        done = is_done,
        pid = tonumber(st.pid or ""),
        started = tonumber(st.started or ""),
        finished = tonumber(st.finished or ""),
        code = code_num,
        stage = st.stage or (st.status or "idle"),
        message = st.message or "",
        tail_log = table.concat(log_lines, "\n")
    })
end

function action_job_cancel()
    if not ensure_post() then return end
    local p = read_payload()
    local name = H.trim(p.name or "")
    if not V.job_name(name) then
        bad_request("无效的任务名称")
        return
    end
    local sys = require "luci.sys"
    local rc = sys.call("/bin/sh /usr/lib/minigate/job.sh cancel " .. shellquote(name) .. " >/dev/null 2>&1")
    write_json({
        success = (rc == 0),
        name = name,
        message = (rc == 0) and "任务已取消" or "任务不存在或已结束"
    })
end

-- ============== 软件更新与卸载 ==============

local function update_response(command)
    local sys = require "luci.sys"
    local fs = require "nixio.fs"
    local raw = sys.exec("/bin/sh /usr/lib/minigate/update.sh " .. command .. " 2>/dev/null") or ""
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        data = {
            status = "error",
            progress = 0,
            current = C.VERSION,
            latest = "",
            available = false,
            running = false,
            success = false,
            message = "更新服务返回了无效结果"
        }
    end
    local release_raw = fs.readfile("/tmp/minigate-update-release.json")
    if release_raw and data.latest and data.latest ~= "" then
        local release = H.parse_json(release_raw)
        if type(release) == "table" then
            local tag = tostring(release.tag_name or ""):gsub("^v", "")
            if tag == tostring(data.latest) then
                data.release_title = type(release.name) == "string" and release.name or ("MiniGate v" .. tag)
                data.release_notes = type(release.body) == "string" and release.body or ""
            end
        end
    end
    write_json(data)
end

function action_update_status()
    update_response("status")
end

function action_update_auto()
    update_response("auto")
end

function action_update_check()
    if not ensure_post() then return end
    update_response("check")
end

function action_update_apply()
    if not ensure_post() then return end
    local sys = require "luci.sys"
    local fs = require "nixio.fs"
    local p = read_payload()
    local version = p.version
    local ok = false

    if type(version) ~= "string" or #version > 32 or not (
        version:match("^%d+%.%d+%.%d+$") or version:match("^%d+%.%d+%.%d+%-%d+$")) then
        bad_request("请先查看更新内容并确认版本")
        return
    end

    if fs.access("/usr/lib/minigate/update.sh") then
        ok = sys.call("runner=$(mktemp /tmp/minigate-update-run.XXXXXX)" ..
            " && cp /usr/lib/minigate/update.sh \"$runner\" && chmod 700 \"$runner\"" ..
            " && ( ( /bin/sh \"$runner\" apply " .. shellquote(version) ..
            "; rm -f \"$runner\" ) >/dev/null 2>&1 & )") == 0
    end

    write_json({
        success = ok,
        message = ok and "更新任务已启动" or "无法启动更新任务"
    })
end

function action_uninstall()
    if not ensure_post() then return end
    local sys = require "luci.sys"
    local fs = require "nixio.fs"
    local p = read_payload()
    local confirm = p.confirm
    local purge = tostring(p.purge == nil and "" or p.purge)
    if p.purge == true then purge = "1" elseif p.purge == false then purge = "0" end
    local ok = false

    if confirm ~= "uninstall-minigate" or (purge ~= "0" and purge ~= "1") then
        bad_request("卸载确认无效，请重新操作")
        return
    end

    if fs.access("/usr/lib/minigate/uninstall.sh") then
        ok = sys.call("runner=$(mktemp /tmp/minigate-uninstall.XXXXXX)" ..
            " && cp /usr/lib/minigate/uninstall.sh \"$runner\" && chmod 700 \"$runner\"" ..
            " && ( ( sleep 1; /bin/sh \"$runner\" " .. shellquote(purge) ..
            "; rm -f \"$runner\" ) >/dev/null 2>&1 & )") == 0
    end

    write_json({
        success = ok,
        message = ok and "卸载任务已启动" or "无法启动卸载任务"
    })
end


ctx.start_job = start_job
ctx.job_response = job_response
ctx.tail_lines = tail_lines
