local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local ddns_state_for_section = ctx.ddns_state_for_section
local start_job = ctx.start_job
local job_response = ctx.job_response
local read_provider_domains_cache = ctx.read_provider_domains_cache

-- ============== 动态 DNS ==============

local function valid_ddns_section(sec)
    return sec ~= "" and #sec <= 64 and sec:match("^[%w_]+$") and
        require("luci.model.uci").cursor():get("minigate", sec) == "ddns"
end

function action_ddns_list()
    local uci = U.cursor()
    local providers, pmap = {}, {}
    uci:foreach("minigate", "provider", function(s)
        local id = s[".name"]
        local ptype = s.type or "cloudflare"
        local meta = C.PROVIDER_TYPES[ptype] or {capabilities={"ddns"}}
        local item = {
            id = id,
            name = s.name or id,
            type = ptype,
            enabled = (s.enabled or "1") == "1" and "1" or "0",
            capabilities = meta.capabilities,
            domains_cache = read_provider_domains_cache(id, s)
        }
        providers[#providers + 1] = item
        pmap[id] = item
    end)

    local records = {}
    uci:foreach("minigate", "ddns", function(s)
        local id = s[".name"]
        local rtype = s.record_type
        if not rtype or rtype == "" then
            local ipv = s.ip_version or "ipv4"
            rtype = (ipv == "ipv6" and "aaaa") or (ipv == "dual" and "dual") or "a"
        end
        local st = ddns_state_for_section(id, s.domain)
        local pinfo = pmap[s.provider or ""]
        local st_code = (s.enabled == "1") and (st.status or "unknown") or "disabled"
        records[#records + 1] = {
            id = id,
            enabled = s.enabled == "1" and "1" or "0",
            provider = s.provider or "",
            provider_name = pinfo and pinfo.name or "",
            provider_type = pinfo and pinfo.type or "",
            domain = s.domain or "",
            record_type = rtype,
            ip4_source = s.ip4_source or s.ip_source or "url",
            ip4_interface = s.ip4_interface or s.interface or "wan",
            ip4_url = s.ip4_url or s.ip_url or "",
            ip6_source = s.ip6_source or s.ip_source or "interface",
            ip6_interface = s.ip6_interface or s.interface6 or "wan6",
            ip6_url = s.ip6_url or s.ip_url6 or "",
            ip6_lan_iface = s.ip6_lan_iface or "lan",
            ip6_suffix = s.ip6_suffix or "",
            value = s.value or "",
            ttl = tonumber(s.ttl) or 120,
            check_interval = tonumber(s.check_interval) or 300,
            allow_private_ip = s.allow_private_ip == "1" and "1" or "0",
            cleanup_duplicates = (s.cleanup_duplicates or "1") == "1" and "1" or "0",
            cf_proxied = s.cf_proxied == "1" and "1" or "0",
            dns_line = s.dns_line or "",
            notify_enabled = (s.notify_enabled or "1") == "1" and "1" or "0",
            note = s.note or "",
            state = {
                status = st_code,
                ip4 = st.ip or "",
                ip6 = st.ip6 or "",
                value = st.value or "",
                updated = st.updated or "",
                next = st.next or "",
                error = (st_code == "error" or st_code == "partial") and (st.message or "") or "",
                message = st.message or ""
            }
        }
    end)

    local interfaces = {}
    local seen_if = {}
    pcall(function()
        uci:foreach("network", "interface", function(s)
            local name = s[".name"]
            if name and name ~= "loopback" and not seen_if[name] then
                seen_if[name] = true
                interfaces[#interfaces + 1] = name
            end
        end)
    end)
    if #interfaces == 0 then interfaces = {"wan", "wan6", "lan"} end

    write_json({success = true, providers = providers, records = records, interfaces = interfaces})
end

function action_ddns_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local prov = H.trim(p.provider or "")
    if not V.id(prov) or uci:get("minigate", prov) ~= "provider" then
        bad_request("请选择有效的 DNS 服务商")
        return
    end
    local domain = H.trim(p.domain or ""):lower()
    if not V.domain(domain, true) then
        bad_request("域名格式无效（支持完整域名或 *.example.com）")
        return
    end
    local rtype = H.trim(p.record_type or "a"):lower()
    if rtype ~= "a" and rtype ~= "aaaa" and rtype ~= "dual" and rtype ~= "cname" and rtype ~= "txt" then
        bad_request("不支持的记录类型：" .. rtype)
        return
    end
    if rtype == "txt" and V.is_acme_challenge(domain) then
        bad_request("禁止通过 DDNS 写入 _acme-challenge TXT 记录，以免破坏证书验证")
        return
    end

    local ip4_src = H.trim(p.ip4_source or "url")
    if ip4_src ~= "url" and ip4_src ~= "interface" and ip4_src ~= "static" then
        bad_request("IPv4 来源无效")
        return
    end
    local ip6_src = H.trim(p.ip6_source or "interface")
    if ip6_src ~= "url" and ip6_src ~= "interface" and ip6_src ~= "lan_suffix" and ip6_src ~= "static" then
        bad_request("IPv6 来源无效")
        return
    end

    local function check_urls(str)
        if str == "" then return true end
        for u in str:gmatch("[^,%s]+") do
            if not V.url(u) then return false end
        end
        return true
    end
    local ip4_url = H.trim(p.ip4_url or "")
    local ip6_url = H.trim(p.ip6_url or "")
    if not check_urls(ip4_url) or not check_urls(ip6_url) then
        bad_request("自定义探测 URL 格式无效（多个地址请用英文逗号分隔）")
        return
    end

    local ip4_iface = H.trim(p.ip4_interface or "wan")
    local ip6_iface = H.trim(p.ip6_interface or "wan6")
    local ip6_lan = H.trim(p.ip6_lan_iface or "lan")
    for _, ifn in ipairs({ip4_iface, ip6_iface, ip6_lan}) do
        if ifn ~= "" and not ifn:match("^[%w_%-%.]+$") then
            bad_request("网络接口名格式无效：" .. ifn)
            return
        end
    end
    local ip6_suffix = H.trim(p.ip6_suffix or "")
    if ip6_suffix ~= "" and not ip6_suffix:match("^[%x:%-]+$") then
        bad_request("IPv6 后缀或 MAC 格式无效")
        return
    end

    local ttl = tonumber(p.ttl) or 120
    if ttl < 1 or ttl > 86400 then bad_request("TTL 范围为 1~86400 秒"); return end
    local interval = tonumber(p.check_interval) or 300
    if interval < 60 or interval > 86400 then bad_request("检查间隔范围为 60~86400 秒"); return end

    local id = H.trim(p.id or "")
    if id ~= "" then
        if not valid_ddns_section(id) then
            bad_request("指定的 DDNS 记录不存在")
            return
        end
    else
        id = U.next_id(uci, "ddns")
        uci:section("minigate", "ddns", id)
    end

    local ipv = (rtype == "aaaa" and "ipv6") or (rtype == "dual" and "dual") or "ipv4"
    uci:set("minigate", id, "enabled", H.as_flag(p.enabled, "1"))
    uci:set("minigate", id, "provider", prov)
    uci:set("minigate", id, "domain", domain)
    uci:set("minigate", id, "record_type", rtype)
    uci:set("minigate", id, "ip_version", ipv)
    uci:set("minigate", id, "ip4_source", ip4_src)
    U.set_opt(uci, id, "ip4_interface", ip4_iface)
    U.set_opt(uci, id, "ip4_url", ip4_url)
    uci:set("minigate", id, "ip6_source", ip6_src)
    U.set_opt(uci, id, "ip6_interface", ip6_iface)
    U.set_opt(uci, id, "ip6_url", ip6_url)
    U.set_opt(uci, id, "ip6_lan_iface", ip6_lan)
    U.set_opt(uci, id, "ip6_suffix", ip6_suffix)
    U.set_opt(uci, id, "value", H.trim(p.value or ""))
    uci:set("minigate", id, "ttl", tostring(math.floor(ttl)))
    uci:set("minigate", id, "check_interval", tostring(math.floor(interval)))
    uci:set("minigate", id, "allow_private_ip", H.as_flag(p.allow_private_ip, "0"))
    uci:set("minigate", id, "cleanup_duplicates", H.as_flag(p.cleanup_duplicates, "1"))
    uci:set("minigate", id, "cf_proxied", H.as_flag(p.cf_proxied, "0"))
    U.set_opt(uci, id, "dns_line", H.trim(p.dns_line or ""))
    uci:set("minigate", id, "notify_enabled", H.as_flag(p.notify_enabled, "1"))
    U.set_opt(uci, id, "note", H.trim(p.note or ""):sub(1, 200))

    U.commit(uci)

    local job_name
    if H.as_bool(p.sync_now) then
        job_name = "ddns-" .. id
        start_job(job_name, "/bin/sh /usr/lib/minigate/ddns.sh single " .. shellquote(id))
    end
    write_json({success = true, id = id, job_name = job_name, message = "DDNS 记录已保存"})
end

function action_ddns_toggle()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    if not valid_ddns_section(id) then
        bad_request("DDNS 记录不存在")
        return
    end
    local flag = H.as_flag(p.enabled, "0")
    local uci = U.cursor()
    uci:set("minigate", id, "enabled", flag)
    U.commit(uci)
    write_json({success = true, id = id, enabled = flag, message = flag == "1" and "已启用" or "已停用"})
end

function action_ddns_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    if not valid_ddns_section(id) then
        bad_request("DDNS 记录不存在")
        return
    end
    local uci = U.cursor()
    -- 自动解绑引用此 DDNS 的反向代理规则，降级为自定义域名
    uci:foreach("minigate", "proxy", function(s)
        if s.ddns_ref == id then
            uci:set("minigate", s[".name"], "domain_source", "custom")
            uci:delete("minigate", s[".name"], "ddns_ref")
        end
    end)
    uci:delete("minigate", id)
    U.commit(uci)
    os.remove(C.DDNS_STATE_DIR .. "/" .. state_key(id) .. ".state")
    write_json({success = true, message = "DDNS 记录已删除"})
end

function action_ddns_probe()
    if not ensure_post() then return end
    local p = read_payload()
    local family = tostring(p.family or "4")
    if family == "ipv4" then family = "4" elseif family == "ipv6" then family = "6" end
    if family ~= "4" and family ~= "6" then
        bad_request("无效的 IP 协议族")
        return
    end
    local source = H.trim(p.source or "url")
    if source ~= "url" and source ~= "interface" and source ~= "lan_suffix" and source ~= "static" then
        bad_request("无效的 IP 来源")
        return
    end
    local iface = H.trim(p.interface or "")
    local url = H.trim(p.url or "")
    local lan_iface = H.trim(p.lan_iface or "lan")
    local suffix = H.trim(p.suffix or "")
    if iface ~= "" and not iface:match("^[%w_%-%.]+$") then bad_request("接口名无效"); return end
    if lan_iface ~= "" and not lan_iface:match("^[%w_%-%.]+$") then bad_request("LAN 接口名无效"); return end
    if suffix ~= "" and not suffix:match("^[%x:%-]+$") then bad_request("IPv6 后缀或 MAC 无效"); return end
    if url ~= "" then
        for u in url:gmatch("[^,%s]+") do
            if not V.url(u) then bad_request("探测 URL 格式无效"); return end
        end
    end

    local cmd = "/bin/sh /usr/lib/minigate/ddns.sh probe " ..
        shellquote(family) .. " " .. shellquote(source) .. " " ..
        shellquote(iface) .. " " .. shellquote(url) .. " " ..
        shellquote(lan_iface) .. " " .. shellquote(suffix) .. " 2>/dev/null"
    local raw = H.safe_exec(cmd)
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        write_json({success = false, ip = "", public = false, message = "IP 探测失败"})
        return
    end
    write_json(data)
end

function action_ddns_sync()
    if not ensure_post() then return end
    local p = read_payload()
    local raw_sec = p.id
    if raw_sec == nil then raw_sec = p.section end
    local sec = tostring(raw_sec or "")

    if sec ~= "" then
        if not valid_ddns_section(sec) then
            bad_request("DDNS 记录参数无效", {status = "invalid"})
            return
        end
        local job_name = "ddns-" .. sec
        local ok = start_job(job_name, "/bin/sh /usr/lib/minigate/ddns.sh single " .. shellquote(sec))
        write_json({success = ok, job_name = job_name, message = ok and "已开始同步" or "无法启动同步任务"})
        return
    end

    local job_name = "ddns-all"
    local ok = start_job(job_name, "/bin/sh /usr/lib/minigate/ddns.sh force")
    write_json({success = ok, job_name = job_name, message = ok and "已开始全部同步" or "无法启动同步任务"})
end

function action_ddns_job()
    local sec = luci.http.formvalue("section") or luci.http.formvalue("id") or ""
    if not valid_ddns_section(sec) then
        bad_request("DDNS 记录参数无效", {status = "invalid"})
        return
    end
    local uci = U.cursor()
    local data = job_response("ddns-" .. sec)
    local st = ddns_state_for_section(sec, uci:get("minigate", sec, "domain"))
    data.status = st.status or "unknown"
    data.message = st.message or ""
    data.ip = st.ip or ""
    data.ip6 = st.ip6 or ""
    data.updated = st.updated or ""
    data.next = st.next or ""
    data.success = data.status == "ok" or data.status == "partial"
    write_json(data)
end

local function history_section_name(value)
    return tostring(value or ""):gsub("[^%w_%-]", "_")
end

local function history_ip_valid(family, ip)
    if family == "ipv4" then return ip:match("^%d+%.%d+%.%d+%.%d+$") ~= nil end
    return ip:match("^[%x:]+$") ~= nil and ip:find(":", 1, true) ~= nil
end

local function read_history_events(path, family, now)
    local events = {}
    local file = io.open(path, "r")
    if not file then return events end
    for line in file:lines() do
        local raw_ts, ip = line:match("^(%d+)\t([^\t\r\n]+)$")
        local ts = tonumber(raw_ts)
        if ts and ts > 0 and ts <= now + 300 and history_ip_valid(family, ip or "") then
            local previous = events[#events]
            if not previous or previous.ip ~= ip then
                events[#events + 1] = {timestamp = ts, ip = ip}
            end
        end
    end
    file:close()
    table.sort(events, function(a, b) return a.timestamp < b.timestamp end)
    return events
end

function action_ddns_history()
    local uci = U.cursor()
    local history_dir = os.getenv("MINIGATE_HISTORY_DIR") or "/etc/minigate/ddns-history"
    local requested = luci.http.formvalue("id") or luci.http.formvalue("section") or ""
    local hours = tonumber(luci.http.formvalue("hours") or "24") or 24
    if hours < 1 then hours = 1 elseif hours > 720 then hours = 720 end
    local now = os.time()
    local cutoff = now - 86400
    if hours ~= 24 then cutoff = now - math.floor(hours * 3600) end
    local rows = {}
    local sections = {}

    if #requested > 64 or (requested ~= "" and not requested:match("^[%w_%-]+$")) then
        bad_request("DDNS 记录参数无效")
        return
    end

    uci:foreach("minigate", "ddns", function(section)
        local name = section[".name"] or ""
        if name ~= "" and (requested == "" or requested == name) then
            local rtype = section.record_type
            local ipv = section.ip_version or "ipv4"
            if rtype == "aaaa" then ipv = "ipv6" elseif rtype == "dual" then ipv = "dual" elseif rtype == "a" then ipv = "ipv4" end
            sections[#sections + 1] = {
                id = name,
                name = name,
                domain = section.domain or name,
                enabled = (section.enabled == "1" or section.enabled == true),
                ip_version = ipv
            }
        end
    end)

    for _, section in ipairs(sections) do
        local families = {}
        if section.ip_version == "ipv4" or section.ip_version == "dual" then families[#families + 1] = "ipv4" end
        if section.ip_version == "ipv6" or section.ip_version == "dual" then families[#families + 1] = "ipv6" end

        for _, family in ipairs(families) do
            local p_v2 = history_dir .. "/" .. history_section_name(section.name) .. "." .. family .. ".tsv"
            local events = read_history_events(p_v2, family, now)
            if #events == 0 and section.domain and section.domain ~= section.name then
                local p_v1 = history_dir .. "/" .. history_section_name(section.domain) .. "." .. family .. ".tsv"
                events = read_history_events(p_v1, family, now)
            end
            for index, event in ipairs(events) do
                local next_event = events[index + 1]
                local end_time = next_event and next_event.timestamp or now
                if end_time > cutoff and event.timestamp <= now then
                    rows[#rows + 1] = {
                        id = section.name,
                        section = section.name,
                        domain = section.domain,
                        family = family,
                        ip = event.ip,
                        start_time = event.timestamp,
                        end_time = end_time,
                        duration=math.max(0, end_time - event.timestamp),
                        active=(next_event == nil)
                    }
                end
            end
        end
    end

    table.sort(rows, function(a, b)
        if a.start_time == b.start_time then return a.domain < b.domain end
        return a.start_time > b.start_time
    end)

    write_json({
        success = true,
        generated_at = now,
        window_start = cutoff,
        window_seconds = now - cutoff,
        sections = sections,
        records = rows
    })
end

