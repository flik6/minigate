local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local is_nginx_running = ctx.is_nginx_running

-- ============== TCP/UDP 端口转发 ==============

local function valid_pf_timeout(raw, default_val)
    if raw == nil then return default_val end
    local s = H.trim(tostring(raw)):lower()
    if s == "" then return default_val end
    local num, unit = s:match("^(%d+)([smhd]?)$")
    if not num then return nil end
    local n = tonumber(num)
    if not n or n < 1 or n > 86400 then return nil end
    if unit == "" then unit = "s" end
    return tostring(math.floor(n)) .. unit
end

local PF_OFFLOAD_VALID = {hw = true, sw = true, kernel = true, none = true}
local PF_OFFLOAD_RANK = {hw = 3, sw = 2, kernel = 1, none = 0}
local PF_ENGINE_VALID = {hybrid = true, kernel = true, stream = true}

local function parse_pf_state(path)
    local entries = {}
    local header_offload = nil
    local best_offload = "none"
    local fh = io.open(path or C.PF_STATE_FILE, "r")
    if not fh then
        return entries, "none"
    end
    for raw in fh:lines() do
        local line = (raw or ""):gsub("\r$", "")
        if line ~= "" then
            if line:sub(1, 1) == "#" then
                local off = line:match("^#offload=([%w_]+)%s*$")
                if off and PF_OFFLOAD_VALID[off] then
                    header_offload = off
                end
            else
                local id, eng, off, note = line:match("^([^\t]+)\t([^\t]*)\t([^\t]*)\t(.*)$")
                if not id then
                    id, eng, off = line:match("^([^\t]+)\t([^\t]*)\t([^\t]*)$")
                    note = ""
                end
                if id then
                    id = H.trim(id)
                    eng = H.trim(eng or "")
                    off = H.trim(off or "")
                    if not PF_ENGINE_VALID[eng] then eng = "" end
                    if not PF_OFFLOAD_VALID[off] then off = "none" end
                    entries[id] = {
                        engine = eng,
                        offload = off,
                        note = H.trim(note or "")
                    }
                    if (PF_OFFLOAD_RANK[off] or 0) > (PF_OFFLOAD_RANK[best_offload] or 0) then
                        best_offload = off
                    end
                end
            end
        end
    end
    fh:close()
    return entries, header_offload or best_offload
end

function action_pf_list()
    local fs = require "nixio.fs"
    local uci = U.cursor()
    local nginx_running = is_nginx_running()
    local stream_module_ok = (fs.access("/usr/lib/nginx/modules/ngx_stream_module.so") and true)
        or (H.safe_exec("nginx -V 2>&1"):find("--with-stream", 1, true) ~= nil)
    local nft_available = (fs.access("/usr/sbin/nft") and true)
        or (fs.access("/sbin/nft") and true)
        or (H.trim(H.safe_exec("command -v nft 2>/dev/null")) ~= "")
    local ipv6_listen = uci:get("minigate", "global", "ipv6_listen") or "0"
    local pstate = read_state(C.PROXY_STATUS_FILE) or {}
    local pf_entries, hw_offload_status = parse_pf_state(C.PF_STATE_FILE)

    local forwards = {}
    uci:foreach("minigate", "port_forward", function(s)
        local id = s[".name"]
        local fmode = s.forward_mode or "auto"
        if fmode ~= "auto" and fmode ~= "kernel" and fmode ~= "stream" then
            fmode = "auto"
        end
        local hw_offload = (s.hw_offload == "0") and "0" or "1"
        local st = pf_entries[id]
        local runtime_engine = (st and st.engine ~= "") and st.engine or ""
        local runtime_offload = (st and st.offload) or "none"
        local runtime_note = (st and st.note) or ""
        forwards[#forwards + 1] = {
            id = id,
            enabled = (s.enabled == "1") and "1" or "0",
            name = s.name or id,
            protocol = s.protocol or "tcp",
            listen_port = tostring(s.listen_port or ""),
            ipv6_listen = s.ipv6_listen or "inherit",
            target_addr = s.target_addr or "",
            target_port = tostring(s.target_port or ""),
            forward_mode = fmode,
            hw_offload = hw_offload,
            runtime_engine = runtime_engine,
            runtime_offload = runtime_offload,
            runtime_note = runtime_note,
            proxy_protocol = (s.proxy_protocol == "1") and "1" or "0",
            connect_timeout = s.connect_timeout or "10s",
            idle_timeout = s.idle_timeout or "300s",
            access_mode = s.access_mode or "public",
            allow_ip = U.get_list(uci, id, "allow_ip", true),
            deny_ip = U.get_list(uci, id, "deny_ip", true),
            fw_open = (tostring(s.fw_open or "1") == "0") and "0" or "1",
            note = s.note or ""
        }
    end)

    write_json({
        success = true,
        nginx_running = nginx_running,
        stream_module_ok = stream_module_ok and true or false,
        nft_available = nft_available and true or false,
        hw_offload_status = hw_offload_status,
        ipv6_listen = ipv6_listen,
        warnings = pstate.warnings or {},
        forwards = forwards
    })
end

local function parse_pf_port_pairs(raw_listen, raw_target, is_edit)
    local raw = H.trim(raw_listen or "")
    if raw == "" then return nil, "请填写监听端口（1~65535）" end

    if is_edit then
        if not V.port(raw) then return nil, "监听端口无效（1~65535）" end
        if not V.port(raw_target) then return nil, "目标端口无效（1~65535）" end
        return {{
            listen = tostring(math.floor(tonumber(raw))),
            target = tostring(math.floor(tonumber(raw_target)))
        }}, nil
    end

    local default_tport = nil
    if H.trim(raw_target or "") ~= "" then
        if not V.port(raw_target) then
            return nil, "目标端口无效（1~65535）"
        end
        default_tport = tostring(math.floor(tonumber(raw_target)))
    end

    local pairs_out = {}
    local seen = {}
    local normalized = raw:gsub("[，；;\r\n\t]+", ",")
    for token in normalized:gmatch("[^,%s]+") do
        local lp_s, tp_s = token:match("^(%d+):(%d+)$")
        local r_start, r_end = token:match("^(%d+)%-(%d+)$")
        if lp_s and tp_s then
            if not V.port(lp_s) or not V.port(tp_s) then
                return nil, "端口映射无效：" .. token
            end
            local lp = tostring(math.floor(tonumber(lp_s)))
            local tp = tostring(math.floor(tonumber(tp_s)))
            if seen[lp] then return nil, "监听端口重复：" .. lp end
            seen[lp] = true
            pairs_out[#pairs_out + 1] = { listen = lp, target = tp }
        elseif r_start and r_end then
            if not V.port(r_start) or not V.port(r_end) then
                return nil, "端口范围无效：" .. token
            end
            local a, b = math.floor(tonumber(r_start)), math.floor(tonumber(r_end))
            if a > b then return nil, "端口范围起始值不能大于结束值：" .. token end
            if (b - a + 1) > 32 then return nil, "单次端口范围最多支持 32 个端口：" .. token end
            for port_num = a, b do
                local lp = tostring(port_num)
                if seen[lp] then return nil, "监听端口重复：" .. lp end
                seen[lp] = true
                pairs_out[#pairs_out + 1] = { listen = lp, target = default_tport or lp }
            end
        elseif V.port(token) then
            local lp = tostring(math.floor(tonumber(token)))
            if seen[lp] then return nil, "监听端口重复：" .. lp end
            seen[lp] = true
            pairs_out[#pairs_out + 1] = { listen = lp, target = default_tport or lp }
        else
            return nil, "监听端口格式无效（支持 8080、8080,8081、2200:22、8000-8005）：" .. token
        end
        if #pairs_out > 32 then
            return nil, "单次最多批量创建 32 条端口转发规则"
        end
    end

    if #pairs_out == 0 then
        return nil, "监听端口无效（1~65535）"
    end
    return pairs_out, nil
end

function action_pf_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local name = H.trim(p.name or "")
    if name ~= "" and not V.no_ctrl(name, 64) then
        bad_request("规则名称无效（最多 64 字符且不可包含控制字符）")
        return
    end

    local protocol = H.trim(p.protocol or "tcp"):lower()
    if protocol ~= "tcp" and protocol ~= "udp" and protocol ~= "tcp_udp" then
        bad_request("不支持的转发协议（仅支持 tcp / udp / tcp_udp）")
        return
    end

    local taddr = H.trim(p.target_addr or "")
    if not V.host(taddr) then
        bad_request("目标地址无效（请填写合法 IPv4 / IPv6 / 主机名）")
        return
    end

    local id = H.trim(p.id or "")
    local is_edit = (id ~= "")
    if is_edit then
        if not V.id(id) or uci:get("minigate", id) ~= "port_forward" then
            bad_request("指定的端口转发规则不存在")
            return
        end
    end

    local port_pairs, port_err = parse_pf_port_pairs(p.listen_ports or p.listen_port, p.target_port, is_edit)
    if not port_pairs then
        bad_request(port_err)
        return
    end

    local ipv6_listen = H.trim(p.ipv6_listen == nil and "inherit" or tostring(p.ipv6_listen))
    if ipv6_listen == "" then ipv6_listen = "inherit" end
    if ipv6_listen ~= "inherit" and ipv6_listen ~= "1" and ipv6_listen ~= "0" then
        bad_request("IPv6 监听策略无效（仅支持 inherit / 1 / 0）")
        return
    end

    local forward_mode = H.trim(p.forward_mode == nil and "auto" or tostring(p.forward_mode)):lower()
    if forward_mode == "" then forward_mode = "auto" end
    if forward_mode ~= "auto" and forward_mode ~= "kernel" and forward_mode ~= "stream" then
        bad_request("转发模式无效（仅支持 auto / kernel / stream）")
        return
    end

    local hwo_raw = p.hw_offload
    local hw_offload = "1"
    if hwo_raw == nil or hwo_raw == "" or hwo_raw == 1 or hwo_raw == "1" or hwo_raw == true then
        hw_offload = "1"
    elseif hwo_raw == 0 or hwo_raw == "0" or hwo_raw == false then
        hw_offload = "0"
    else
        bad_request("硬件加速开关参数无效（仅支持 0 或 1）")
        return
    end

    local pp_raw = p.proxy_protocol
    local proxy_protocol = "0"
    if pp_raw == nil or pp_raw == "" or pp_raw == 0 or pp_raw == "0" or pp_raw == false then
        proxy_protocol = "0"
    elseif pp_raw == 1 or pp_raw == "1" or pp_raw == true then
        proxy_protocol = "1"
    else
        bad_request("PROXY Protocol 参数无效（仅支持 0 或 1）")
        return
    end

    local connect_timeout = valid_pf_timeout(p.connect_timeout, "10s")
    if not connect_timeout then
        bad_request("连接超时格式无效（如 10s、1m，范围 1~86400）")
        return
    end
    local idle_timeout = valid_pf_timeout(p.idle_timeout, "300s")
    if not idle_timeout then
        bad_request("空闲超时格式无效（如 300s、10m，范围 1~86400）")
        return
    end

    local amode = H.trim(p.access_mode == nil and "public" or tostring(p.access_mode))
    if amode == "" then amode = "public" end
    if amode ~= "public" and amode ~= "lan_only" and amode ~= "allow_list" then
        bad_request("访问策略无效（仅支持 public / lan_only / allow_list）")
        return
    end

    local allow_ip = H.to_list(p.allow_ip, true)
    for _, ip in ipairs(allow_ip) do
        if not V.cidr(ip) then
            bad_request("允许 IP/CIDR 无效：" .. ip)
            return
        end
    end
    local deny_ip = H.to_list(p.deny_ip, true)
    for _, ip in ipairs(deny_ip) do
        if not V.cidr(ip) then
            bad_request("拒绝 IP/CIDR 无效：" .. ip)
            return
        end
    end

    local fw_open = H.as_flag(p.fw_open, "1")
    local enabled = H.as_flag(p.enabled, "1")

    local note = H.trim(p.note or "")
    if note ~= "" and not V.no_ctrl(note, 256) then
        bad_request("备注无效（最多 256 字符且不可包含控制字符）")
        return
    end

    local created_ids = {}
    local multi = (#port_pairs > 1)
    for _, pair in ipairs(port_pairs) do
        local sec_id = is_edit and id or U.next_hex_id(uci, "pf")
        if not is_edit then
            uci:section("minigate", "port_forward", sec_id)
        end
        local rule_name = name
        if rule_name == "" then
            rule_name = string.upper(protocol) .. ":" .. pair.listen .. " -> " .. taddr .. ":" .. pair.target
        elseif multi then
            rule_name = rule_name .. "-" .. pair.listen
        end

        uci:set("minigate", sec_id, "enabled", enabled)
        uci:set("minigate", sec_id, "name", rule_name:sub(1, 64))
        uci:set("minigate", sec_id, "protocol", protocol)
        uci:set("minigate", sec_id, "listen_port", pair.listen)
        uci:set("minigate", sec_id, "ipv6_listen", ipv6_listen)
        uci:set("minigate", sec_id, "target_addr", taddr)
        uci:set("minigate", sec_id, "target_port", pair.target)
        uci:set("minigate", sec_id, "forward_mode", forward_mode)
        uci:set("minigate", sec_id, "hw_offload", hw_offload)
        uci:set("minigate", sec_id, "proxy_protocol", proxy_protocol)
        uci:set("minigate", sec_id, "connect_timeout", connect_timeout)
        uci:set("minigate", sec_id, "idle_timeout", idle_timeout)
        uci:set("minigate", sec_id, "access_mode", amode)
        uci:set("minigate", sec_id, "fw_open", fw_open)
        U.set_list(uci, sec_id, "allow_ip", allow_ip)
        U.set_list(uci, sec_id, "deny_ip", deny_ip)
        U.set_opt(uci, sec_id, "note", note)
        created_ids[#created_ids + 1] = sec_id
    end

    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    if ok and multi then
        msg = "已批量创建 " .. tostring(#created_ids) .. " 条端口转发规则"
    end
    write_json({
        success = ok,
        id = created_ids[1],
        ids = created_ids,
        created = #created_ids,
        message = msg,
        warnings = warnings
    })
end

function action_pf_toggle()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "port_forward" then
        bad_request("端口转发规则不存在")
        return
    end
    local flag = H.as_flag(p.enabled, "0")
    uci:set("minigate", id, "enabled", flag)
    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, id = id, enabled = flag, message = msg, warnings = warnings})
end

function action_pf_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "port_forward" then
        bad_request("端口转发规则不存在")
        return
    end
    uci:delete("minigate", id)
    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, message = ok and "端口转发规则已删除" or msg, warnings = warnings})
end

function action_pf_probe()
    if not ensure_post() then return end
    local p = read_payload()
    local addr = H.trim(p.addr or "")
    if not V.host(addr) then
        bad_request("无效的目标地址")
        return
    end
    if not V.port(p.port) then
        bad_request("无效的目标端口（1~65535）")
        return
    end
    local port = tostring(math.floor(tonumber(p.port)))
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh probe tcp " ..
        shellquote(addr) .. " " .. shellquote(port) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        write_json({success = true, ok = false, latency_ms = 0, message = "目标探测无响应"})
        return
    end
    write_json({
        success = true,
        ok = (data.ok == true),
        latency_ms = tonumber(data.latency_ms) or 0,
        message = tostring(data.message or "")
    })
end

