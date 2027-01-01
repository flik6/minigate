local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local parse_ban_set = ctx.parse_ban_set
local read_ban_meta = ctx.read_ban_meta

-- ============== 登录防护 ==============

local function valid_ban_ip(ip)
    if V.ipv4(ip) then return true end
    return #ip <= 39 and ip:match("^[%x:]+$") ~= nil and select(2, ip:gsub(":", "")) >= 2
end

local function detect_lan6_nets()
    local nets, seen = {}, {}
    local raw = H.safe_exec("ip -6 route show dev br-lan 2>/dev/null || ip -6 addr show dev br-lan scope global 2>/dev/null")
    for cidr in raw:gmatch("([%x:]+/%d+)") do
        local addr = cidr:match("^([^/]+)/")
        if addr and addr:lower():match("^[23]") and not seen[cidr] then
            seen[cidr] = true
            nets[#nets + 1] = cidr
        end
    end
    return nets
end

function action_lg_status()
    local sys = require "luci.sys"
    local fs = require "nixio.fs"
    local uci = U.cursor()

    local q = H.trim(luci.http.formvalue("q") or ""):lower()
    local src_filter = H.trim(luci.http.formvalue("source") or ""):lower()
    local page = tonumber(luci.http.formvalue("page") or "1") or 1
    if page < 1 then page = 1 end
    local raw_limit = luci.http.formvalue("limit") or luci.http.formvalue("ban_limit")
    local limit = tonumber(raw_limit or "20") or 20
    if limit < 1 then limit = 20 elseif limit > 100 then limit = 100 end
    local watch_limit = tonumber(luci.http.formvalue("watch_limit") or "50") or 50
    if watch_limit < 1 then watch_limit = 50 elseif watch_limit > 200 then watch_limit = 200 end

    local enabled = uci:get("minigate", "login_guard", "enabled") or "0"
    local ssh_enabled = uci:get("minigate", "login_guard", "ssh_enabled") or "1"
    local luci_enabled = uci:get("minigate", "login_guard", "luci_enabled") or "1"
    local threshold = tonumber(uci:get("minigate", "login_guard", "threshold")) or 3
    local ssh_threshold = tonumber(uci:get("minigate", "login_guard", "ssh_threshold")) or threshold
    local luci_threshold = tonumber(uci:get("minigate", "login_guard", "luci_threshold")) or threshold
    local bantime = tonumber(uci:get("minigate", "login_guard", "bantime")) or 43200
    local window_s = tonumber(uci:get("minigate", "login_guard", "window")) or 600
    local recidive_enabled = uci:get("minigate", "login_guard", "recidive_enabled") or "0"
    local notify_enabled = uci:get("minigate", "login_guard", "notify_enabled") or "0"
    local notify_window = tonumber(uci:get("minigate", "login_guard", "notify_window")) or 300
    local whitelist = U.get_list(uci, "login_guard", "whitelist", true)

    local pid_out = sys.exec("pgrep -f '^/bin/sh /usr/lib/minigate/login_guard.sh run' 2>/dev/null")
    local running = (pid_out ~= nil and pid_out:match("%d") ~= nil)

    local now = os.time()
    local banned = {}
    parse_ban_set(sys.exec("nft -j list set inet fw4 login_banned_v4 2>/dev/null") or "", banned)
    parse_ban_set(sys.exec("nft -j list set inet fw4 login_banned_v6 2>/dev/null") or "", banned)
    local kinds, notes = read_ban_meta()
    local filtered = {}
    for _, item in ipairs(banned) do
        local k = kinds[item.ip] or ""
        local note = notes[item.ip] or ""
        item.kind = k
        item.source = (k ~= "" and k or "manual")
        item.expire_at = now + (item.remaining or 0)
        item.note = note
        local pass_src = (src_filter == "" or src_filter == "all" or item.source == src_filter)
        local pass_q = (q == "" or item.ip:lower():find(q, 1, true) ~= nil or note:lower():find(q, 1, true) ~= nil or item.source:find(q, 1, true) ~= nil)
        if pass_src and pass_q then
            filtered[#filtered + 1] = item
        end
    end
    table.sort(filtered, function(a, b) return a.remaining > b.remaining end)

    local banned_total = #filtered
    local banned_pages = math.max(1, math.ceil(banned_total / limit))
    if page > banned_pages then page = banned_pages end
    local start_i = (page - 1) * limit + 1
    local banned_paged = {}
    for i = start_i, math.min(banned_total, start_i + limit - 1) do
        banned_paged[#banned_paged + 1] = filtered[i]
    end

    local failing = {}
    if fs.dir(C.COUNTER_DIR) then
        for ip in fs.dir(C.COUNTER_DIR) do
            local path = C.COUNTER_DIR .. "/" .. ip
            local fh = io.open(path, "r")
            if fh then
                local line = fh:read("*l") or ""
                fh:close()
                local first, count, kind = line:match("^(%d+)%s+(%d+)%s*(%a*)")
                if first and count then
                    local first_time = tonumber(first)
                    local stat = fs.stat(path)
                    local last_time = (stat and stat.mtime) or first_time
                    local age = now - first_time
                    if age <= window_s then
                        failing[#failing + 1] = {
                            ip = ip,
                            kind = kind or "",
                            source = (kind and kind ~= "") and kind or "unknown",
                            count = tonumber(count),
                            remaining = math.max(0, window_s - age),
                            age = age,
                            first_time = first_time,
                            last_time = last_time,
                            last_seen = os.date("%Y-%m-%d %H:%M:%S", last_time)
                        }
                    end
                end
            end
        end
    end
    table.sort(failing, function(a, b) return (a.last_time or 0) > (b.last_time or 0) end)
    local watching_total = #failing
    local failing_limited = {}
    for i = 1, math.min(watching_total, watch_limit) do
        failing_limited[#failing_limited + 1] = failing[i]
    end

    local lan6_nets = detect_lan6_nets()
    local client_ip = H.get_client_ip()
    local client_whitelisted = V.is_private_ip(client_ip)
    if not client_whitelisted and client_ip ~= "" then
        for _, net in ipairs(whitelist) do
            if V.cidr_match(client_ip, net) then client_whitelisted = true; break end
        end
    end
    if not client_whitelisted and client_ip ~= "" then
        for _, net in ipairs(lan6_nets) do
            if V.cidr_match(client_ip, net) then client_whitelisted = true; break end
        end
    end

    write_json({
        success = true,
        running = running,
        enabled = enabled,
        client_ip = client_ip,
        client_whitelisted = client_whitelisted,
        config = {
            enabled = enabled,
            ssh_enabled = ssh_enabled,
            luci_enabled = luci_enabled,
            threshold = threshold,
            ssh_threshold = ssh_threshold,
            luci_threshold = luci_threshold,
            window = window_s,
            bantime = bantime,
            recidive_enabled = recidive_enabled,
            notify_enabled = notify_enabled,
            notify_window = notify_window,
            whitelist = whitelist
        },
        lan6_nets = lan6_nets,
        banned_total = banned_total,
        banned_page = page,
        banned_pages = banned_pages,
        banned = banned_paged,
        failing = failing_limited,
        -- 兼容旧版字段
        threshold = threshold,
        bantime = bantime,
        window = window_s,
        ban_limit = limit,
        watching = failing_limited,
        watching_total = watching_total,
        watch_limit = watch_limit
    })
end

function action_lg_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local threshold = tonumber(p.threshold) or 3
    if threshold < 1 or threshold > 100 then bad_request("失败阈值范围为 1~100"); return end
    local ssh_th = tonumber(p.ssh_threshold)
    if ssh_th and (ssh_th < 1 or ssh_th > 100) then bad_request("SSH 阈值范围为 1~100"); return end
    local luci_th = tonumber(p.luci_threshold)
    if luci_th and (luci_th < 1 or luci_th > 100) then bad_request("LuCI 阈值范围为 1~100"); return end
    local window_s = tonumber(p.window) or 600
    if window_s < 10 or window_s > 86400 then bad_request("统计窗口范围为 10~86400 秒"); return end
    local bantime = tonumber(p.bantime) or 43200
    if bantime < 60 or bantime > 2592000 then bad_request("封禁时长范围为 60~2592000 秒"); return end
    local nwin = tonumber(p.notify_window) or 300
    if nwin < 30 or nwin > 86400 then bad_request("通知聚合窗口范围为 30~86400 秒"); return end

    uci:section("minigate", "login_guard", "login_guard")
    uci:set("minigate", "login_guard", "enabled", H.as_flag(p.enabled, "0"))
    uci:set("minigate", "login_guard", "ssh_enabled", H.as_flag(p.ssh_enabled, "1"))
    uci:set("minigate", "login_guard", "luci_enabled", H.as_flag(p.luci_enabled, "1"))
    uci:set("minigate", "login_guard", "threshold", tostring(math.floor(threshold)))
    U.set_opt(uci, "login_guard", "ssh_threshold", ssh_th and tostring(math.floor(ssh_th)) or "")
    U.set_opt(uci, "login_guard", "luci_threshold", luci_th and tostring(math.floor(luci_th)) or "")
    uci:set("minigate", "login_guard", "window", tostring(math.floor(window_s)))
    uci:set("minigate", "login_guard", "bantime", tostring(math.floor(bantime)))
    uci:set("minigate", "login_guard", "recidive_enabled", H.as_flag(p.recidive_enabled, "0"))
    uci:set("minigate", "login_guard", "notify_enabled", H.as_flag(p.notify_enabled, "0"))
    uci:set("minigate", "login_guard", "notify_window", tostring(math.floor(nwin)))

    if p.whitelist ~= nil then
        local wl = H.to_list(p.whitelist, true)
        for _, item in ipairs(wl) do
            if not V.cidr(item) then bad_request("白名单 CIDR 无效：" .. item); return end
        end
        U.set_list(uci, "login_guard", "whitelist", wl)
    end

    U.commit(uci)
    U.reload_service()
    write_json({success = true, message = "登录防护策略已保存并生效"})
end

function action_lg_ban()
    if not ensure_post() then return end
    local sys = require "luci.sys"
    local p = read_payload()
    local ip = H.trim(p.ip or "")
    if not valid_ban_ip(ip) then
        write_json({success = false, error = "无效 IP", message = "无效 IP"})
        return
    end

    local client_ip = H.get_client_ip()
    local has_duration = (p.duration ~= nil and tostring(p.duration) ~= "")
    local has_note = (p.note ~= nil and H.trim(p.note) ~= "")

    -- 兼容旧版极简单测路径
    if client_ip == "" and not has_duration and not has_note then
        local rc = sys.call("/bin/sh /usr/lib/minigate/login_guard.sh ban " .. shellquote(ip) .. " >/dev/null 2>&1")
        write_json({success = (rc == 0), ip = ip, message = (rc == 0) and ("已封禁 " .. ip) or "封禁失败"})
        return
    end

    local cmd = "/bin/sh /usr/lib/minigate/login_guard.sh ban " .. shellquote(ip)
    local dur = tonumber(p.duration)
    if has_duration then
        if not dur or dur < 60 or dur > 2592000 then
            bad_request("封禁时长范围为 60~2592000 秒")
            return
        end
        cmd = cmd .. " " .. shellquote(tostring(math.floor(dur)))
    elseif has_note then
        local uci = U.cursor()
        local def_dur = tonumber(uci:get("minigate", "login_guard", "bantime")) or 43200
        cmd = cmd .. " " .. shellquote(tostring(def_dur))
    end
    if has_note then
        local note = H.trim(p.note):gsub("[\r\n]", " "):sub(1, 120)
        cmd = cmd .. " " .. shellquote(note)
    end
    if client_ip ~= "" and valid_ban_ip(client_ip) then
        cmd = cmd .. " --self-ip " .. shellquote(client_ip)
    end

    local out, rc = H.run_capture(cmd)
    local msg = H.trim(out)
    if msg == "" then msg = (rc == 0) and ("已封禁 " .. ip) or "封禁失败" end
    write_json({success = (rc == 0), ip = ip, message = msg, error = (rc ~= 0) and msg or nil})
end

function action_lg_unban()
    if not ensure_post() then return end
    local sys = require "luci.sys"
    local p = read_payload()
    local ips = {}
    if type(p.ips) == "table" and #p.ips > 0 then
        for _, v in ipairs(p.ips) do ips[#ips + 1] = H.trim(v) end
    elseif p.ip and H.trim(p.ip) ~= "" then
        ips[1] = H.trim(p.ip)
    end
    if #ips == 0 then
        write_json({success = false, error = "无效 IP", message = "请指定要解封的 IP"})
        return
    end
    for _, ip in ipairs(ips) do
        if not valid_ban_ip(ip) then
            write_json({success = false, error = "无效 IP", message = "无效 IP：" .. ip})
            return
        end
    end
    local ok_count = 0
    for _, ip in ipairs(ips) do
        if sys.call("/bin/sh /usr/lib/minigate/login_guard.sh unban " .. shellquote(ip) .. " >/dev/null 2>&1") == 0 then
            ok_count = ok_count + 1
        end
    end
    write_json({
        success = (ok_count == #ips),
        ip = ips[1],
        count = ok_count,
        message = (ok_count == #ips) and ("已解封 " .. ok_count .. " 个 IP") or ("部分解封失败（成功 " .. ok_count .. "/" .. #ips .. "）")
    })
end

function action_lg_flush()
    if not ensure_post() then return end
    local sys = require "luci.sys"
    local rc = sys.call("/bin/sh /usr/lib/minigate/login_guard.sh flush >/dev/null 2>&1")
    write_json({success = (rc == 0), message = (rc == 0) and "已清空所有封禁记录" or "清空失败"})
end

function action_lg_reset_count()
    if not ensure_post() then return end
    local sys = require "luci.sys"
    local p = read_payload()
    local ip = H.trim(p.ip or "")
    if not valid_ban_ip(ip) then
        bad_request("无效 IP")
        return
    end
    local rc = sys.call("/bin/sh /usr/lib/minigate/login_guard.sh reset " .. shellquote(ip) .. " >/dev/null 2>&1")
    write_json({success = (rc == 0), ip = ip, message = (rc == 0) and ("已清除 " .. ip .. " 的失败计数") or "清除计数失败"})
end

function action_lg_whitelist_add()
    if not ensure_post() then return end
    local p = read_payload()
    local cidr = H.trim(p.cidr or p.ip or "")
    if not V.cidr(cidr) then
        bad_request("白名单 IP 或 CIDR 格式无效")
        return
    end
    local uci = U.cursor()
    local wl = U.get_list(uci, "login_guard", "whitelist", true)
    local exists = false
    for _, item in ipairs(wl) do
        if item == cidr then exists = true; break end
    end
    if not exists then wl[#wl + 1] = cidr end
    U.set_list(uci, "login_guard", "whitelist", wl)
    U.commit(uci)
    U.reload_service()
    write_json({success = true, whitelist = wl, message = "已加入白名单：" .. cidr})
end

function action_lg_whitelist_remove()
    if not ensure_post() then return end
    local p = read_payload()
    local cidr = H.trim(p.cidr or p.ip or "")
    if cidr == "" then bad_request("缺少白名单条目"); return end
    local uci = U.cursor()
    local wl = U.get_list(uci, "login_guard", "whitelist", true)
    local next_wl = {}
    for _, item in ipairs(wl) do
        if item ~= cidr then next_wl[#next_wl + 1] = item end
    end
    U.set_list(uci, "login_guard", "whitelist", next_wl)
    U.commit(uci)
    U.reload_service()
    write_json({success = true, whitelist = next_wl, message = "已从白名单移除：" .. cidr})
end

