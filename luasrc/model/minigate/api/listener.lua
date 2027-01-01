local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload

local function stream_module_present()
    local ok, fs = pcall(require, "nixio.fs")
    if ok and fs and fs.access and fs.access("/usr/lib/nginx/modules/ngx_stream_module.so") then
        return true
    end
    local out = H.safe_exec("nginx -V 2>&1") or ""
    return out:find("--with-stream", 1, true) ~= nil
end

local function normalize_listener_section(s)
    local ssl = (tostring(s.ssl or "1") == "1") and "1" or "0"
    local redirect = (ssl == "1" and tostring(s.http_redirect or "0") == "1") and "1" or "0"
    local http2 = tostring(s.http2 or "inherit")
    if http2 ~= "inherit" and http2 ~= "1" and http2 ~= "0" then http2 = "inherit" end
    local ipv6 = tostring(s.ipv6 or "inherit")
    if ipv6 ~= "inherit" and ipv6 ~= "1" and ipv6 ~= "0" then ipv6 = "inherit" end
    return {
        id = s[".name"] or "",
        name = s.name or "",
        enabled = (tostring(s.enabled or "1") == "1") and "1" or "0",
        port = tostring(s.port or ""),
        ssl = ssl,
        http_redirect = redirect,
        http2 = http2,
        ipv6 = ipv6,
        fw_open = (tostring(s.fw_open or "1") == "0") and "0" or "1",
        mode = ssl ~= "1" and "http" or (redirect == "1" and "mux" or "https")
    }
end

local function collect_listeners(uci)
    local list = {}
    uci:foreach("minigate", "listener", function(s)
        list[#list + 1] = normalize_listener_section(s)
    end)
    table.sort(list, function(a, b)
        local na, nb = tonumber(a.port) or 0, tonumber(b.port) or 0
        if na == nb then return a.id < b.id end
        return na < nb
    end)
    return list
end

local function parse_port_list(v, max_n)
    local res, seen = {}, {}
    local function add(x)
        local s = tostring(x or "")
        if s ~= "" and not seen[s] and s:match("^%d+$") then
            local n = tonumber(s)
            if n and n >= 1 and n <= 65535 then
                seen[s] = true
                res[#res + 1] = s
            end
        end
    end
    if type(v) == "table" then
        for _, item in ipairs(v) do add(item) end
    elseif type(v) == "string" then
        for item in v:gmatch("[^,%s]+") do add(item) end
    elseif type(v) == "number" then
        add(v)
    end
    if max_n and #res > max_n then
        local trimmed = {}
        for i = 1, max_n do trimmed[i] = res[i] end
        return trimmed
    end
    return res
end

local function port_internal_occupants(uci, port, exclude_proxy_id)
    local target = tostring(port or "")
    local occ = {}
    uci:foreach("minigate", "listener", function(s)
        local l = normalize_listener_section(s)
        if l.port == target then
            occ[#occ + 1] = {
                type = "listener", id = l.id,
                name = (l.name ~= "" and l.name or ("入口端口 " .. l.port)),
                mode = l.mode
            }
        end
    end)
    uci:foreach("minigate", "proxy", function(s)
        if s[".name"] ~= exclude_proxy_id and (s.enabled or "1") == "1" and tostring(s.listener or "") == "" and tostring(s.listen_port or "443") == target then
            local ssl = tostring(s.ssl or "1") == "1"
            occ[#occ + 1] = {
                type = "proxy", id = s[".name"] or "",
                name = s.name or s.domain or s[".name"] or "",
                mode = ssl and "https" or "http"
            }
        end
    end)
    uci:foreach("minigate", "port_forward", function(s)
        local proto = tostring(s.protocol or "tcp")
        if (s.enabled or "1") == "1" and proto ~= "udp" and tostring(s.listen_port or "") == target then
            occ[#occ + 1] = {
                type = "port_forward", id = s[".name"] or "",
                name = s.name or s[".name"] or "",
                mode = proto
            }
        end
    end)
    return occ
end

local function check_external_port_owner(port)
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh port-occupant " .. shellquote(tostring(port)) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) == "table" and (data.occupied == true or data.occupied == "true") then
        return tostring(data.owner or "其他进程")
    end
    return ""
end

local function build_port_status(uci, port_list, exclude_proxy_id)
    local out = {}
    for _, ps in ipairs(port_list or {}) do
        local internal = port_internal_occupants(uci, ps, exclude_proxy_id)
        local external = ""
        if #internal == 0 then
            external = check_external_port_owner(ps)
        end
        out[ps] = {
            free = (#internal == 0 and external == ""),
            internal = internal,
            external = external
        }
    end
    return out
end


function action_listener_list()
    local uci = U.cursor()
    local listeners = collect_listeners(uci)
    local req_ports = parse_port_list(luci.http.formvalue("ports") or "", 12)
    local want = { "80", "443", "8080", "8443", "9443", "2000", "20443" }
    for _, l in ipairs(listeners) do
        if l.port ~= "" then want[#want + 1] = l.port end
    end
    for _, p in ipairs(req_ports) do want[#want + 1] = p end
    local dedup, port_list = {}, {}
    for _, p in ipairs(want) do
        if not dedup[p] then dedup[p] = true; port_list[#port_list + 1] = p end
    end
    local ports = build_port_status(uci, port_list)
    write_json({
        success = true,
        listeners = listeners,
        stream_module_ok = stream_module_present(),
        ports = ports
    })
end

function action_listener_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local id = H.trim(p.id or "")
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "listener" then
            bad_request("入口端口不存在")
            return
        end
    end
    if not V.port(p.port) then
        bad_request("监听端口无效（1~65535）")
        return
    end
    local port = tostring(math.floor(tonumber(p.port)))
    local ssl = H.as_flag(p.ssl, "1")
    local redirect = ssl == "1" and H.as_flag(p.http_redirect, "0") or "0"
    local http2 = H.trim(p.http2 or "inherit")
    if http2 ~= "inherit" and http2 ~= "1" and http2 ~= "0" then http2 = "inherit" end
    local ipv6 = H.trim(p.ipv6 or "inherit")
    if ipv6 ~= "inherit" and ipv6 ~= "1" and ipv6 ~= "0" then ipv6 = "inherit" end
    local enabled = H.as_flag(p.enabled, "1")

    local dup = nil
    uci:foreach("minigate", "listener", function(s)
        if s[".name"] ~= id and tonumber(s.port or "") == tonumber(port) then dup = s end
    end)
    if dup then
        bad_request("端口 " .. port .. " 已被另一个入口端口占用")
        return
    end
    local pf_conflict = nil
    uci:foreach("minigate", "port_forward", function(s)
        local proto = tostring(s.protocol or "tcp")
        if (s.enabled or "1") == "1" and proto ~= "udp" and tonumber(s.listen_port or "") == tonumber(port) then pf_conflict = s end
    end)
    if pf_conflict then
        bad_request("端口 " .. port .. " 已被端口转发规则占用")
        return
    end
    local proxy_conflict = nil
    uci:foreach("minigate", "proxy", function(s)
        if (s.enabled or "1") == "1" and tostring(s.listener or "") == "" and tonumber(s.listen_port or "") == tonumber(port) then
            proxy_conflict = s
        end
    end)
    if proxy_conflict then
        bad_request("端口 " .. port .. " 已被现有独立端口规则占用")
        return
    end

    if id == "" then
        id = U.next_id(uci, "l")
        uci:section("minigate", "listener", id)
    end
    local name = H.trim(p.name or "")
    if name == "" then
        local mode_name = ssl ~= "1" and "HTTP" or (redirect == "1" and "HTTPS + HTTP 跳转" or "HTTPS")
        name = mode_name .. " " .. port
    end
    uci:set("minigate", id, "enabled", enabled)
    uci:set("minigate", id, "name", name:sub(1, 64))
    uci:set("minigate", id, "port", port)
    uci:set("minigate", id, "ssl", ssl)
    uci:set("minigate", id, "http_redirect", redirect)
    uci:set("minigate", id, "http2", http2)
    uci:set("minigate", id, "ipv6", ipv6)
    uci:set("minigate", id, "fw_open", H.as_flag(p.fw_open, "1"))

    -- 同步关联站点的实际端口/TLS 字段（便于降级兼容与旧版逻辑读取）
    uci:foreach("minigate", "proxy", function(s)
        if tostring(s.listener or "") == id then
            local sid = s[".name"]
            uci:set("minigate", sid, "listen_port", port)
            uci:set("minigate", sid, "ssl", ssl)
            uci:set("minigate", sid, "http_redirect", redirect)
            if http2 == "1" or http2 == "0" then
                uci:set("minigate", sid, "http2", http2)
            else
                uci:delete("minigate", sid, "http2")
            end
        end
    end)

    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, id = id, message = ok and "Web 服务已保存" or msg, warnings = warnings})
end

function action_listener_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()
    local id = H.trim(p.id or "")
    if not V.id(id) or uci:get("minigate", id) ~= "listener" then
        bad_request("入口端口不存在")
        return
    end
    local refs = {}
    uci:foreach("minigate", "proxy", function(s)
        if tostring(s.listener or "") == id then
            refs[#refs + 1] = { id = s[".name"] or "", name = s.name or s.domain or s[".name"] or "", domain = s.domain or "" }
        end
    end)
    if #refs > 0 then
        bad_request("该入口端口下还有 " .. tostring(#refs) .. " 个站点，请先迁移或删除这些站点", { refs = { proxy = refs } })
        return
    end
    uci:delete("minigate", id)
    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, message = ok and "入口端口已删除" or msg, warnings = warnings})
end


ctx.stream_module_present = stream_module_present
ctx.normalize_listener_section = normalize_listener_section
ctx.collect_listeners = collect_listeners
ctx.parse_port_list = parse_port_list
ctx.port_internal_occupants = port_internal_occupants
ctx.check_external_port_owner = check_external_port_owner
ctx.build_port_status = build_port_status
