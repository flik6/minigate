local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local ddns_state_for_section = ctx.ddns_state_for_section
local match_cert_from_list = ctx.match_cert_from_list
local is_nginx_running = ctx.is_nginx_running
local classify_access_outcome = ctx.classify_access_outcome

-- ============== 反向代理 ==============

local stream_module_present = ctx.stream_module_present
local normalize_listener_section = ctx.normalize_listener_section
local collect_listeners = ctx.collect_listeners
local parse_port_list = ctx.parse_port_list
local port_internal_occupants = ctx.port_internal_occupants
local check_external_port_owner = ctx.check_external_port_owner
local build_port_status = ctx.build_port_status

local function read_htpasswd_users(id)
    local users = {}
    local fh = io.open(C.AUTH_DIR .. "/" .. id .. ".htpasswd", "r")
    if not fh then return users end
    for line in fh:lines() do
        local u = line:match("^([^:%s]+):")
        if u then users[#users + 1] = u end
    end
    fh:close()
    return users
end

local function hash_password_sha512(plain)
    local tmp = H.make_secure_temp("htpw")
    if not tmp then return nil end
    local ok = H.write_file(tmp, plain .. "\n")
    local hashed = ""
    if ok then
        hashed = H.trim(H.safe_exec("openssl passwd -6 -stdin < " .. shellquote(tmp) .. " 2>/dev/null"))
    end
    os.remove(tmp)
    if hashed == "" or not hashed:match("^%$6%$") then return nil end
    return hashed
end

local function update_htpasswd(id, updates)
    local fs = require "nixio.fs"
    local path = C.AUTH_DIR .. "/" .. id .. ".htpasswd"
    local entries = {}
    local order = {}
    local fh = io.open(path, "r")
    if fh then
        for line in fh:lines() do
            local u, h = line:match("^([^:%s]+):(.+)$")
            if u and h then
                if not entries[u] then order[#order + 1] = u end
                entries[u] = h
            end
        end
        fh:close()
    end

    for _, item in ipairs(updates) do
        local user = H.trim(item.user or "")
        if not user:match("^[%w%.%-_@]+$") or #user > 64 then
            return false, "认证用户名格式无效：" .. user
        end
        if item.delete then
            entries[user] = nil
        elseif item.pass and item.pass ~= "" then
            if not V.no_ctrl(item.pass, 256) then
                return false, "认证密码包含非法字符"
            end
            local h = hash_password_sha512(item.pass)
            if not h then return false, "生成密码哈希失败（请确认已安装 openssl）" end
            if not entries[user] then order[#order + 1] = user end
            entries[user] = h
        end
    end

    local out = {}
    for _, u in ipairs(order) do
        if entries[u] then out[#out + 1] = u .. ":" .. entries[u] end
    end
    fs.mkdirr(C.AUTH_DIR)
    local sys = require "luci.sys"
    sys.call("chmod 700 " .. shellquote(C.AUTH_DIR) .. " 2>/dev/null")
    if #out == 0 then
        os.remove(path)
        return true
    end
    local tmp = path .. ".tmp." .. tostring(os.time())
    if not H.write_file(tmp, table.concat(out, "\n") .. "\n") then
        return false, "写入认证密码文件失败"
    end
    sys.call("chmod 600 " .. shellquote(tmp) .. " && mv -f " .. shellquote(tmp) .. " " .. shellquote(path))
    return true
end


function action_proxy_list()
    local uci = U.cursor()
    local nginx_running = is_nginx_running()
    local pstate = read_state(C.PROXY_STATUS_FILE) or {}
    local certs = cert_list()
    local listeners = collect_listeners(uci)
    local listener_map = {}
    for _, l in ipairs(listeners) do listener_map[l.id] = l end
    local fs_mod = require "nixio.fs"

    local global_cfg = {
        ipv6_listen = uci:get("minigate", "global", "ipv6_listen") or "0",
        http_redirect = uci:get("minigate", "global", "http_redirect") or "0",
        lan_dns = uci:get("minigate", "global", "lan_dns") or "0",
        lan_ip = uci:get("minigate", "global", "lan_ip") or "",
        lan_ip6 = uci:get("minigate", "global", "lan_ip6") or "",
        access_enabled = uci:get("minigate", "global", "access_enabled") or "0",
        access_regions = U.get_list(uci, "global", "access_regions", true),
        access_whitelist = U.get_list(uci, "global", "access_whitelist", true),
        default_max_body_size = uci:get("minigate", "global", "default_max_body_size") or "100m",
        default_read_timeout = tonumber(uci:get("minigate", "global", "default_read_timeout")) or 60
    }

    local lan_hosts = {}
    local lh_raw = H.read_file(C.LAN_HOSTS_FILE) or H.read_file(C.LAN_DOMAINS_FILE) or ""
    for line in lh_raw:gmatch("[^\r\n]+") do
        local t = H.trim(line)
        if t ~= "" and t:sub(1, 1) ~= "#" then lan_hosts[#lan_hosts + 1] = t end
    end

    local ddns_domains = {}
    uci:foreach("minigate", "ddns", function(s)
        local st = ddns_state_for_section(s[".name"], s.domain)
        ddns_domains[#ddns_domains + 1] = {
            id = s[".name"],
            domain = s.domain or "",
            enabled = s.enabled == "1" and "1" or "0",
            status = s.enabled == "1" and (st.status or "unknown") or "disabled"
        }
    end)

    local certs_brief = {}
    for _, c in ipairs(certs) do
        certs_brief[#certs_brief + 1] = {
            id = c.id, name = c.name, domains = c.domains, san = c.san,
            status = c.status, is_staging = c.is_staging, days_left = c.days_left
        }
    end

    local locs_by_proxy = {}
    uci:foreach("minigate", "proxy_location", function(s)
        local pid = s.proxy or ""
        if pid ~= "" then
            locs_by_proxy[pid] = locs_by_proxy[pid] or {}
            locs_by_proxy[pid][#locs_by_proxy[pid] + 1] = {
                id = s[".name"],
                enabled = (s.enabled or "1") == "1" and "1" or "0",
                match_type = s.match_type or "prefix",
                path = s.path or "/",
                target_scheme = s.target_scheme or "",
                target_addr = s.target_addr or "",
                target_port = s.target_port or "",
                target_path = s.target_path or "",
                websocket = (s.websocket or "1") == "1" and "1" or "0"
            }
        end
    end)

    local sites = {}
    local ports_seen, ports = {}, {}
    uci:foreach("minigate", "proxy", function(s)
        local id = s[".name"]
        local on = s.enabled == "1"
        local listener_id = tostring(s.listener or "")
        local lobj = listener_id ~= "" and listener_map[listener_id] or nil
        local ssl_on = tostring((lobj and lobj.ssl) or s.ssl or "1") == "1"
        local lport = (lobj and lobj.port ~= "" and lobj.port) or tostring(s.listen_port or "443")
        local eff_redirect = lobj and lobj.http_redirect or (s.http_redirect or "inherit")
        local eff_http2 = (s.http2 or "1") == "1" and "1" or "0"
        if lobj and lobj.http2 ~= "inherit" then eff_http2 = lobj.http2 end
        if on and lport ~= "" and not ports_seen[lport] then
            ports_seen[lport] = true
            ports[#ports + 1] = lport
        end
        local mc = ssl_on and match_cert_from_list(certs, s.domain, s.cert_mode or "auto", s.cert_id) or nil
        sites[#sites + 1] = {
            id = id,
            enabled = on and "1" or "0",
            name = s.name or s.domain or id,
            domain = s.domain or "",
            aliases = U.get_list(uci, id, "aliases", true),
            domain_source = s.domain_source or (s.ddns_ref and "ddns" or "custom"),
            ddns_ref = s.ddns_ref or "",
            listener = listener_id,
            listener_missing = (listener_id ~= "" and not lobj) and "1" or "0",
            listener_enabled = lobj and lobj.enabled or "1",
            listen_port = lport,
            target_scheme = s.target_scheme or "http",
            target_addr = s.target_addr or "",
            target_port = tostring(s.target_port or "80"),
            target_ssl_verify = s.target_ssl_verify == "1" and "1" or "0",
            target_sni = s.target_sni or "",
            service_type = s.service_type or "proxy",
            redirect_url = s.redirect_url or "",
            redirect_code = tostring(s.redirect_code or "301"),
            redirect_keep_uri = (s.redirect_keep_uri or "1") == "1" and "1" or "0",
            static_root = s.static_root or "",
            static_index = s.static_index or "index.html index.htm",
            static_autoindex = s.static_autoindex == "1" and "1" or "0",
            close_code = tostring(s.close_code or "444"),
            close_body = s.close_body or "",
            ssl = ssl_on and "1" or "0",
            cert_mode = s.cert_mode or "auto",
            cert_id = s.cert_id or "",
            matched_cert = mc,
            http_redirect = eff_redirect,
            http2 = eff_http2,
            hsts = s.hsts or "0",
            access_mode = s.access_mode or "inherit",
            access_regions = U.get_list(uci, id, "access_regions", true),
            allow_ip = U.get_list(uci, id, "allow_ip", true),
            deny_ip = U.get_list(uci, id, "deny_ip", true),
            auth_enabled = s.auth_enabled == "1" and "1" or "0",
            auth_realm = s.auth_realm or "Restricted",
            auth_users = read_htpasswd_users(id),
            lan_dns = s.lan_dns or "inherit",
            noindex = s.noindex == "1" and "1" or "0",
            preset = s.preset or "",
            websocket = (s.websocket or "1") == "1" and "1" or "0",
            max_body_size = s.max_body_size or "",
            connect_timeout = tonumber(s.connect_timeout) or 0,
            read_timeout = tonumber(s.read_timeout) or 0,
            send_timeout = tonumber(s.send_timeout) or 0,
            buffering = s.buffering or "1",
            request_buffering = s.request_buffering or "",
            custom_req_header = U.get_list(uci, id, "custom_req_header", false),
            custom_resp_header = U.get_list(uci, id, "custom_resp_header", false),
            extra_conf_enabled = s.extra_conf_enabled == "1" and "1" or "0",
            locations = locs_by_proxy[id] or {}
        }
    end)
    table.sort(ports, function(a, b) return (tonumber(a) or 0) < (tonumber(b) or 0) end)

    local providers = {}
    uci:foreach("minigate", "provider", function(s)
        local ptype = tostring(s.type or "")
        local cap = C.PROVIDER_TYPES[ptype] and C.PROVIDER_TYPES[ptype].capabilities or {}
        local ssl_cap = false
        for _, cp in ipairs(cap) do if cp == "ssl" then ssl_cap = true end end
        providers[#providers + 1] = {
            id = s[".name"] or "",
            name = s.name or ptype,
            type = ptype,
            ssl_capable = ssl_cap and "1" or "0"
        }
    end)

    write_json({
        success = true,
        nginx_running = nginx_running,
        warnings = pstate.warnings or {},
        ports = ports,
        global = global_cfg,
        lan_hosts = lan_hosts,
        ddns_domains = ddns_domains,
        certs = certs_brief,
        sites = sites,
        listeners = listeners,
        stream_module_ok = stream_module_present(),
        acme_installed = (fs_mod.access(C.ACME_BIN) and fs_mod.access(C.ACME_DNSAPI_DIR)) and true or false,
        providers = providers
    })
end


function action_proxy_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local listener_id = H.trim(p.listener or "")
    if listener_id ~= "" then
        if not V.id(listener_id) or uci:get("minigate", listener_id) ~= "listener" then
            bad_request("指定的入口端口不存在")
            return
        end
        local lssl = (uci:get("minigate", listener_id, "ssl") or "1") == "1" and "1" or "0"
        local lredir = lssl == "1" and ((uci:get("minigate", listener_id, "http_redirect") or "0") == "1" and "1" or "0") or "0"
        p.listen_port = tostring(uci:get("minigate", listener_id, "port") or "")
        p.ssl = lssl
        p.http_redirect = lredir
        local lh2 = tostring(uci:get("minigate", listener_id, "http2") or "inherit")
        if lh2 == "1" or lh2 == "0" then p.http2 = lh2 end
        if p.http2 == nil then p.http2 = "1" end
    end

    local domain = H.trim(p.domain or ""):lower()
    if not V.domain(domain, false) then
        bad_request("访问域名格式无效（反向代理需填写具体域名，如 nas.example.com）")
        return
    end
    local aliases = H.to_list(p.aliases, true)
    for i, a in ipairs(aliases) do
        local lo = a:lower()
        if not V.domain(lo, false) then bad_request("附加别名格式无效：" .. a); return end
        aliases[i] = lo
    end
    if not V.port(p.listen_port) then bad_request("监听端口无效（1~65535）"); return end
    local stype = H.trim(p.service_type or "proxy"):lower()
    if stype ~= "proxy" and stype ~= "redirect" and stype ~= "static" and stype ~= "close" then
        bad_request("不支持的子规则服务类型：" .. stype)
        return
    end
    local tscheme = H.trim(p.target_scheme or "http"):lower()
    local taddr = H.trim(p.target_addr or "")
    local tport = p.target_port
    local tsni = H.trim(p.target_sni or "")
    if stype == "proxy" then
        if tscheme ~= "http" and tscheme ~= "https" and tscheme ~= "grpc" and tscheme ~= "grpcs" then
            bad_request("不支持的上游协议：" .. tscheme)
            return
        end
        if not V.host(taddr) then bad_request("上游目标地址无效"); return end
        if not V.port(tport) then bad_request("上游目标端口无效（1~65535）"); return end
        if tsni ~= "" and not V.host(tsni) then bad_request("上游 SNI 主机名无效"); return end
    else
        if tscheme ~= "http" and tscheme ~= "https" and tscheme ~= "grpc" and tscheme ~= "grpcs" then
            tscheme = "http"
        end
        if not V.port(tport) then tport = 80 end
    end

    local rurl = H.trim(p.redirect_url or "")
    local rcode = H.trim(p.redirect_code or "301")
    if rcode ~= "301" and rcode ~= "302" and rcode ~= "307" and rcode ~= "308" then rcode = "301" end
    if stype == "redirect" then
        if rurl == "" or not rurl:match("^https?://[^%s\"';{}]+$") then
            bad_request("重定向目标 URL 无效（需以 http:// 或 https:// 开头）"); return
        end
    end

    local sroot = H.trim(p.static_root or "")
    local sidx = H.trim(p.static_index or "index.html index.htm"):gsub("[\"';{}\r\n]", "")
    if sidx == "" then sidx = "index.html index.htm" end
    if stype == "static" then
        if sroot == "" or sroot:sub(1, 1) ~= "/" or sroot:find("%.%.") or sroot:match("[%s\"';{}\r\n]") then
            bad_request("静态文件根目录无效（需为合法绝对路径，如 /www/site）"); return
        end
    end

    local ccode = H.trim(p.close_code or "444")
    if ccode ~= "444" and ccode ~= "403" and ccode ~= "404" and ccode ~= "503" and ccode ~= "200" then
        ccode = "444"
    end
    local cbody = tostring(p.close_body or ""):gsub("[\r\n]", "")
    if #cbody > 512 then
        bad_request("自定义响应内容过长（最多 512 字节）"); return
    end

    local cert_mode = H.trim(p.cert_mode or "auto")
    if cert_mode ~= "auto" and cert_mode ~= "manual" then bad_request("证书模式无效"); return end
    local cert_id = H.trim(p.cert_id or "")
    if cert_mode == "manual" and cert_id ~= "" and not V.id(cert_id) then
        bad_request("指定的证书 ID 无效"); return
    end

    local hredir = H.trim(p.http_redirect or "inherit")
    if hredir ~= "inherit" and hredir ~= "1" and hredir ~= "0" then hredir = "inherit" end
    local hsts = H.trim(p.hsts or "0")
    if hsts ~= "0" and hsts ~= "1" and hsts ~= "2" then hsts = "0" end
    local amode = H.trim(p.access_mode or "inherit")
    if amode ~= "inherit" and amode ~= "public" and amode ~= "lan_only" and amode ~= "geo" then
        bad_request("访问策略无效"); return
    end
    local aregions = H.to_list(p.access_regions, true)
    for _, rc in ipairs(aregions) do
        if not rc:match("^%d+$") then bad_request("地区代码无效：" .. rc); return end
    end
    local allow_ip = H.to_list(p.allow_ip, true)
    for _, ip in ipairs(allow_ip) do
        if not V.cidr(ip) then bad_request("允许 IP/CIDR 无效：" .. ip); return end
    end
    local deny_ip = H.to_list(p.deny_ip, true)
    for _, ip in ipairs(deny_ip) do
        if not V.cidr(ip) then bad_request("拒绝 IP/CIDR 无效：" .. ip); return end
    end

    local mbs = H.trim(p.max_body_size or "")
    if mbs ~= "" and not (mbs == "0" or mbs:match("^%d+[kKmMgG]?$")) then
        bad_request("上传大小上限格式无效（如 100m、10g 或 0）"); return
    end
    local req_headers = H.to_list(p.custom_req_header, false)
    for _, h in ipairs(req_headers) do
        if not V.header_line(h) then bad_request("自定义请求头格式无效：" .. h); return end
    end
    local resp_headers = H.to_list(p.custom_resp_header, false)
    for _, h in ipairs(resp_headers) do
        if not V.header_line(h) then bad_request("自定义响应头格式无效：" .. h); return end
    end

    local locations = type(p.locations) == "table" and p.locations or {}
    for _, loc in ipairs(locations) do
        if type(loc) == "table" then
            local mt = H.trim(loc.match_type or "prefix")
            local lp = H.trim(loc.path or "")
            if mt ~= "prefix" and mt ~= "exact" and mt ~= "regex" then
                bad_request("多路径匹配类型无效"); return
            end
            if lp == "" or lp:match("[%s;{}]") then
                bad_request("多路径规则路径无效：" .. lp); return
            end
            if loc.target_addr and H.trim(loc.target_addr) ~= "" and not V.host(H.trim(loc.target_addr)) then
                bad_request("多路径上游地址无效"); return
            end
            if loc.target_port and H.trim(loc.target_port) ~= "" and not V.port(loc.target_port) then
                bad_request("多路径上游端口无效"); return
            end
        end
    end

    local id = H.trim(p.id or "")
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "proxy" then
            bad_request("指定的代理规则不存在")
            return
        end
    else
        id = U.next_id(uci, "p")
        uci:section("minigate", "proxy", id)
    end

    local name = H.trim(p.name or "")
    if name == "" then name = domain end
    uci:set("minigate", id, "enabled", H.as_flag(p.enabled, "1"))
    uci:set("minigate", id, "name", name:sub(1, 64))
    uci:set("minigate", id, "domain", domain)
    U.set_list(uci, id, "aliases", aliases)
    uci:set("minigate", id, "domain_source", (p.domain_source == "ddns") and "ddns" or "custom")
    local ddns_ref = H.trim(p.ddns_ref or "")
    U.set_opt(uci, id, "ddns_ref", V.id(ddns_ref) and ddns_ref or "")
    U.set_opt(uci, id, "listener", listener_id)
    uci:set("minigate", id, "listen_port", tostring(math.floor(tonumber(p.listen_port))))
    uci:set("minigate", id, "service_type", stype)
    uci:set("minigate", id, "target_scheme", tscheme)
    U.set_opt(uci, id, "target_addr", taddr)
    uci:set("minigate", id, "target_port", tostring(math.floor(tonumber(tport))))
    uci:set("minigate", id, "target_ssl_verify", H.as_flag(p.target_ssl_verify, "0"))
    U.set_opt(uci, id, "target_sni", tsni)
    U.set_opt(uci, id, "redirect_url", stype == "redirect" and rurl or "")
    uci:set("minigate", id, "redirect_code", rcode)
    uci:set("minigate", id, "redirect_keep_uri", H.as_flag(p.redirect_keep_uri, "1"))
    U.set_opt(uci, id, "static_root", stype == "static" and sroot or "")
    U.set_opt(uci, id, "static_index", stype == "static" and sidx or "")
    uci:set("minigate", id, "static_autoindex", H.as_flag(p.static_autoindex, "0"))
    uci:set("minigate", id, "close_code", ccode)
    U.set_opt(uci, id, "close_body", stype == "close" and cbody or "")
    uci:set("minigate", id, "ssl", H.as_flag(p.ssl, "1"))
    uci:set("minigate", id, "cert_mode", cert_mode)
    U.set_opt(uci, id, "cert_id", cert_mode == "manual" and cert_id or "")
    uci:set("minigate", id, "http_redirect", hredir)
    uci:set("minigate", id, "http2", H.as_flag(p.http2, "1"))
    uci:set("minigate", id, "hsts", hsts)
    uci:set("minigate", id, "access_mode", amode)
    U.set_list(uci, id, "access_regions", amode == "geo" and aregions or {})
    U.set_list(uci, id, "allow_ip", allow_ip)
    U.set_list(uci, id, "deny_ip", deny_ip)
    uci:set("minigate", id, "auth_enabled", H.as_flag(p.auth_enabled, "0"))
    local realm = H.trim(p.auth_realm or "Restricted"):gsub("[\"';{}\r\n]", "")
    uci:set("minigate", id, "auth_realm", realm ~= "" and realm or "Restricted")
    local lan_dns = H.trim(p.lan_dns or "inherit")
    if lan_dns ~= "inherit" and lan_dns ~= "1" and lan_dns ~= "0" then lan_dns = "inherit" end
    uci:set("minigate", id, "lan_dns", lan_dns)
    uci:set("minigate", id, "noindex", H.as_flag(p.noindex, "0"))
    U.set_opt(uci, id, "preset", H.trim(p.preset or "web"):gsub("[^%w_%-]", ""))
    uci:set("minigate", id, "websocket", H.as_flag(p.websocket, "1"))
    U.set_opt(uci, id, "max_body_size", mbs)

    local function set_timeout(opt, raw_v)
        local n = tonumber(raw_v)
        if n and n >= 1 and n <= 86400 then
            uci:set("minigate", id, opt, tostring(math.floor(n)))
        else
            uci:delete("minigate", id, opt)
        end
    end
    set_timeout("connect_timeout", p.connect_timeout)
    set_timeout("read_timeout", p.read_timeout)
    set_timeout("send_timeout", p.send_timeout)
    uci:set("minigate", id, "buffering", H.as_flag(p.buffering, "1"))
    local req_buf = H.trim(p.request_buffering == nil and "" or p.request_buffering)
    if req_buf == "" or req_buf == "auto" then
        uci:delete("minigate", id, "request_buffering")
    else
        uci:set("minigate", id, "request_buffering", H.as_flag(p.request_buffering, "1"))
    end
    U.set_list(uci, id, "custom_req_header", req_headers)
    U.set_list(uci, id, "custom_resp_header", resp_headers)
    uci:set("minigate", id, "extra_conf_enabled", H.as_flag(p.extra_conf_enabled, "0"))

    -- 替换关联的 proxy_location 规则
    local old_locs = {}
    uci:foreach("minigate", "proxy_location", function(s)
        if s.proxy == id then old_locs[#old_locs + 1] = s[".name"] end
    end)
    for _, lid in ipairs(old_locs) do uci:delete("minigate", lid) end
    for _, loc in ipairs(locations) do
        if type(loc) == "table" and H.trim(loc.path or "") ~= "" then
            local lid = U.next_id(uci, "loc")
            uci:section("minigate", "proxy_location", lid)
            uci:set("minigate", lid, "proxy", id)
            uci:set("minigate", lid, "enabled", H.as_flag(loc.enabled, "1"))
            uci:set("minigate", lid, "match_type", H.trim(loc.match_type or "prefix"))
            uci:set("minigate", lid, "path", H.trim(loc.path))
            U.set_opt(uci, lid, "target_scheme", H.trim(loc.target_scheme or ""))
            U.set_opt(uci, lid, "target_addr", H.trim(loc.target_addr or ""))
            U.set_opt(uci, lid, "target_port", H.trim(loc.target_port or ""))
            U.set_opt(uci, lid, "target_path", H.trim(loc.target_path or ""))
            uci:set("minigate", lid, "websocket", H.as_flag(loc.websocket, "1"))
        end
    end

    -- Basic Auth 密码哈希写入 0600 htpasswd 文件（绝不在 UCI 存明文密码）
    local auth_updates = {}
    if type(p.auth_users_update) == "table" then
        for _, item in ipairs(p.auth_users_update) do
            if type(item) == "table" then auth_updates[#auth_updates + 1] = item end
        end
    end
    local rm_list = type(p.auth_remove_users) == "table" and p.auth_remove_users or p.auth_users_remove
    if type(rm_list) == "table" then
        for _, u in ipairs(rm_list) do
            auth_updates[#auth_updates + 1] = {user = u, delete = true}
        end
    end
    if p.auth_user and H.trim(p.auth_user) ~= "" and p.auth_pass and tostring(p.auth_pass) ~= "" then
        auth_updates[#auth_updates + 1] = {user = p.auth_user, pass = tostring(p.auth_pass)}
    end
    if #auth_updates > 0 then
        local aok, aerr = update_htpasswd(id, auth_updates)
        if not aok then
            bad_request(aerr or "更新基础认证账号失败")
            return
        end
    end

    -- 自定义 Nginx 片段写入 custom/<id>.inc
    if p.extra_conf ~= nil then
        local extra = tostring(p.extra_conf)
        if #extra > C.MAX_EXTRA_CONF_BYTES then
            bad_request("自定义 Nginx 片段超过 16KB 限制")
            return
        end
        local fs = require "nixio.fs"
        local sys = require "luci.sys"
        fs.mkdirr(C.CUSTOM_DIR)
        sys.call("chmod 700 " .. shellquote(C.CUSTOM_DIR) .. " 2>/dev/null")
        local cpath = C.CUSTOM_DIR .. "/" .. id .. ".inc"
        if H.trim(extra) == "" then
            os.remove(cpath)
        else
            H.write_file(cpath, extra)
            sys.call("chmod 600 " .. shellquote(cpath) .. " 2>/dev/null")
        end
    end

    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, id = id, message = msg, warnings = warnings})
end

function action_proxy_toggle()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "proxy" then
        bad_request("代理规则不存在")
        return
    end
    local flag = H.as_flag(p.enabled, "0")
    uci:set("minigate", id, "enabled", flag)
    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, id = id, enabled = flag, message = msg, warnings = warnings})
end

function action_proxy_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "proxy" then
        bad_request("代理规则不存在")
        return
    end
    local locs = {}
    uci:foreach("minigate", "proxy_location", function(s)
        if s.proxy == id then locs[#locs + 1] = s[".name"] end
    end)
    for _, lid in ipairs(locs) do uci:delete("minigate", lid) end
    uci:delete("minigate", id)
    U.commit(uci)
    os.remove(C.AUTH_DIR .. "/" .. id .. ".htpasswd")
    os.remove(C.CUSTOM_DIR .. "/" .. id .. ".inc")
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, message = ok and "代理规则已删除" or msg, warnings = warnings})
end

function action_proxy_batch()
    if not ensure_post() then return end
    local p = read_payload()
    local act = H.trim(p.action or "")
    local ids = H.to_list(p.ids, true)
    if #ids == 0 then bad_request("请选择至少一条规则"); return end
    if act ~= "enable" and act ~= "disable" and act ~= "delete" and act ~= "port" and act ~= "access" then
        bad_request("不支持的批量操作：" .. act); return
    end
    if act == "port" and not V.port(p.listen_port) then
        bad_request("批量修改的端口无效"); return
    end
    if act == "access" then
        local am = H.trim(p.access_mode or "")
        if am ~= "inherit" and am ~= "public" and am ~= "lan_only" and am ~= "geo" then
            bad_request("批量修改的访问策略无效"); return
        end
    end

    local uci = U.cursor()
    local count = 0
    for _, id in ipairs(ids) do
        if V.id(id) and uci:get("minigate", id) == "proxy" then
            count = count + 1
            if act == "enable" then
                uci:set("minigate", id, "enabled", "1")
            elseif act == "disable" then
                uci:set("minigate", id, "enabled", "0")
            elseif act == "port" then
                uci:set("minigate", id, "listen_port", tostring(math.floor(tonumber(p.listen_port))))
            elseif act == "access" then
                uci:set("minigate", id, "access_mode", H.trim(p.access_mode))
            elseif act == "delete" then
                local locs = {}
                uci:foreach("minigate", "proxy_location", function(s)
                    if s.proxy == id then locs[#locs + 1] = s[".name"] end
                end)
                for _, lid in ipairs(locs) do uci:delete("minigate", lid) end
                uci:delete("minigate", id)
                os.remove(C.AUTH_DIR .. "/" .. id .. ".htpasswd")
                os.remove(C.CUSTOM_DIR .. "/" .. id .. ".inc")
            end
        end
    end
    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, count = count, message = ok and ("已批量处理 " .. count .. " 条规则") or msg, warnings = warnings})
end

function action_proxy_global_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local lan_ip = H.trim(p.lan_ip or "")
    if lan_ip ~= "" and not V.ipv4(lan_ip) then bad_request("LAN IPv4 地址无效"); return end
    local lan_ip6 = H.trim(p.lan_ip6 or "")
    if lan_ip6 ~= "" and not V.ipv6(lan_ip6) then bad_request("LAN IPv6 地址无效"); return end

    local regions = H.to_list(p.access_regions, true)
    for _, rc in ipairs(regions) do
        if not rc:match("^%d+$") then bad_request("地区代码无效：" .. rc); return end
    end
    local wl = H.to_list(p.access_whitelist, true)
    for _, ip in ipairs(wl) do
        if not V.cidr(ip) then bad_request("全局白名单 IP/CIDR 无效：" .. ip); return end
    end
    local mbs = H.trim(p.default_max_body_size or "100m")
    if not (mbs == "0" or mbs:match("^%d+[kKmMgG]?$")) then bad_request("默认上传限制格式无效"); return end
    local rto = tonumber(p.default_read_timeout) or 60
    if rto < 1 or rto > 86400 then bad_request("默认超时范围为 1~86400 秒"); return end

    uci:set("minigate", "global", "ipv6_listen", H.as_flag(p.ipv6_listen, "0"))
    uci:set("minigate", "global", "http_redirect", H.as_flag(p.http_redirect, "0"))
    uci:set("minigate", "global", "lan_dns", H.as_flag(p.lan_dns, "0"))
    U.set_opt(uci, "global", "lan_ip", lan_ip)
    U.set_opt(uci, "global", "lan_ip6", lan_ip6)
    uci:set("minigate", "global", "access_enabled", H.as_flag(p.access_enabled, "0"))
    U.set_list(uci, "global", "access_regions", regions)
    U.set_list(uci, "global", "access_whitelist", wl)
    uci:set("minigate", "global", "default_max_body_size", mbs)
    uci:set("minigate", "global", "default_read_timeout", tostring(math.floor(rto)))

    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, message = ok and "全局反代与安全设置已生效" or msg, warnings = warnings})
end

function action_proxy_validate()
    if not ensure_post() then return end
    local p = read_payload()
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh validate 2>/dev/null")
    local data = H.parse_json(raw) or {ok = true, summary = {total=0, enabled=0, errors=0, warnings=0}, issues = {}}
    data.issues = type(data.issues) == "table" and data.issues or {}

    local req_ports = parse_port_list(p.check_ports, 8)

    -- 若传入草稿，检测草稿与既有规则、入口端口、证书和流模块的冲突
    if type(p.draft) == "table" then
        local d = p.draft
        local uci = U.cursor()
        local draft_id = H.trim(d.id or "")
        local d_dom = H.trim(d.domain or ""):lower()
        local listener_id = H.trim(d.listener or "")
        local lobj = nil
        if listener_id ~= "" and V.id(listener_id) and uci:get("minigate", listener_id) == "listener" then
            lobj = normalize_listener_section({
                [".name"] = listener_id,
                name = uci:get("minigate", listener_id, "name") or "",
                enabled = uci:get("minigate", listener_id, "enabled") or "1",
                port = uci:get("minigate", listener_id, "port") or "",
                ssl = uci:get("minigate", listener_id, "ssl") or "1",
                http_redirect = uci:get("minigate", listener_id, "http_redirect") or "0",
                http2 = uci:get("minigate", listener_id, "http2") or "inherit",
                ipv6 = uci:get("minigate", listener_id, "ipv6") or "inherit"
            })
        end

        local d_port = lobj and lobj.port or tostring(d.listen_port or "443")
        local d_ssl = lobj and lobj.ssl or H.as_flag(d.ssl, "1")
        local d_redir_raw = lobj and lobj.http_redirect or tostring(d.http_redirect or "inherit")
        local global_redir = uci:get("minigate", "global", "http_redirect") or "0"
        local d_redir = d_redir_raw == "1" and "1" or (d_redir_raw == "0" and "0" or global_redir)
        local d_mode = (d_ssl ~= "1") and "http" or (d_redir == "1" and "mux" or "https")
        local function mode_label(m)
            if m == "http" then return "HTTP" end
            if m == "mux" then return "HTTPS（含 HTTP 跳转）" end
            return "HTTPS"
        end

        local d_domains = {}
        if d_dom ~= "" then d_domains[d_dom] = true end
        for _, a in ipairs(H.to_list(d.aliases, true)) do d_domains[a:lower()] = true end

        local draft_issues = {}
        local function push_issue(sev, itype, msg, field)
            draft_issues[#draft_issues + 1] = {
                severity = sev, type = itype, site = draft_id, domain = d_dom,
                port = tonumber(d_port) or 0, message = msg, field = field or ""
            }
        end

        if listener_id ~= "" and not lobj then
            push_issue("error", "listener_missing", "所选入口端口不存在，请重新选择", "listener")
        elseif lobj and lobj.enabled ~= "1" and tostring(d.enabled or "1") == "1" then
            push_issue("warning", "listener_disabled", "入口端口 " .. lobj.port .. " 已停用，该站点不会生效", "listener")
        end
        if lobj then
            if lobj.port == "" or not V.port(lobj.port) then
                push_issue("error", "invalid_config", "入口端口未配置有效端口", "listener")
            end
        elseif tostring(d.listen_port or "443") ~= "" and not V.port(d.listen_port) then
            push_issue("error", "invalid_config", "监听端口无效（1~65535）", "listen_port")
        end

        local port_conflict_done = false
        uci:foreach("minigate", "proxy", function(s)
            if s[".name"] ~= draft_id and (s.enabled or "1") == "1" then
                local s_lid = tostring(s.listener or "")
                local s_port = tostring(s.listen_port or "443")
                local s_ssl = tostring(s.ssl or "1") == "1"
                local s_redir_raw = tostring(s.http_redirect or "inherit")
                local s_inactive = false
                if s_lid ~= "" then
                    if V.id(s_lid) and uci:get("minigate", s_lid) == "listener" then
                        if tostring(uci:get("minigate", s_lid, "enabled") or "1") ~= "1" then
                            s_inactive = true
                        end
                        s_port = tostring(uci:get("minigate", s_lid, "port") or s_port)
                        s_ssl = (uci:get("minigate", s_lid, "ssl") or "1") == "1"
                        s_redir_raw = tostring(uci:get("minigate", s_lid, "http_redirect") or "0")
                    else
                        s_inactive = true
                    end
                end
                if not s_inactive and s_port == d_port then
                    local s_redir = s_redir_raw == "1" and "1" or (s_redir_raw == "0" and "0" or global_redir)
                    local s_mode = (not s_ssl) and "http" or (s_redir == "1" and "mux" or "https")
                    if s_mode ~= d_mode and not port_conflict_done then
                        port_conflict_done = true
                        push_issue("error", "port_protocol_conflict",
                            "端口 " .. d_port .. " 已用于" .. mode_label(s_mode) .. "，不能同时用于" .. mode_label(d_mode),
                            "listen_port")
                    end
                    local sdom = (s.domain or ""):lower()
                    if d_dom ~= "" and d_domains[sdom] then
                        push_issue("error", "duplicate_domain",
                            "域名 " .. sdom .. " 在端口 " .. d_port .. " 与现有规则冲突", "domain")
                    end
                    for _, al in ipairs(U.get_list(uci, s[".name"], "aliases", true)) do
                        local alo = al:lower()
                        if d_domains[alo] then
                            push_issue("error", "duplicate_domain",
                                "别名 " .. alo .. " 在端口 " .. d_port .. " 与现有规则冲突", "domain")
                        end
                    end
                end
            end
        end)

        uci:foreach("minigate", "listener", function(s)
            local l = normalize_listener_section(s)
            if l.enabled == "1" and V.port(l.port) and l.port == d_port and l.mode ~= d_mode and not port_conflict_done then
                port_conflict_done = true
                local function ml(m)
                    if m == "http" then return "HTTP" end
                    if m == "mux" then return "HTTPS（含 HTTP 跳转）" end
                    return "HTTPS"
                end
                push_issue("error", "port_protocol_conflict",
                    "端口 " .. d_port .. " 已用于入口端口（" .. ml(l.mode) .. "），不能同时用于" .. ml(d_mode),
                    "listen_port")
            end
        end)

        uci:foreach("minigate", "port_forward", function(s)
            local proto = tostring(s.protocol or "tcp")
            if (s.enabled or "1") == "1" and proto ~= "udp" and tostring(s.listen_port or "") == d_port then
                push_issue("error", "port_forward_conflict",
                    "TCP 端口 " .. d_port .. " 已被端口转发规则占用", "listen_port")
            end
        end)

        if d_mode == "mux" and not stream_module_present() then
            push_issue("error", "missing_stream_module",
                "同端口 HTTP 自动跳转 HTTPS 需要安装 nginx-mod-stream", "http_redirect")
        end

        if d_ssl == "1" and d_dom ~= "" then
            local certs = cert_list()
            local mc = match_cert_from_list(certs, d_dom, d.cert_mode or "auto", d.cert_id)
            if not mc then
                push_issue("error", "missing_cert", d_dom .. " 没有匹配的可用 SSL 证书", "cert")
            else
                if mc.match_type == "manual_mismatch" then
                    push_issue("warning", "cert_mismatch", "所选证书未覆盖域名 " .. d_dom, "cert")
                end
                if mc.is_staging and (tostring(d.hsts or "0") == "1" or tostring(d.hsts or "0") == "2") then
                    push_issue("warning", "staging_cert", "匹配到测试证书，HSTS 将被自动禁用", "cert")
                end
            end
        end

        local has_err = false
        for _, iss in ipairs(draft_issues) do
            if iss.severity == "error" then has_err = true end
        end
        local resp = {
            success = true,
            ok = not has_err,
            issues = draft_issues,
            all_issues = data.issues,
            summary = data.summary
        }
        if #req_ports > 0 then
            resp.ports = build_port_status(uci, req_ports, draft_id)
        end
        write_json(resp)
        return
    end

    data.success = true
    if #req_ports > 0 then
        data.ports = build_port_status(U.cursor(), req_ports)
    end
    write_json(data)
end

function action_proxy_probe()
    if not ensure_post() then return end
    local p = read_payload()
    local scheme = H.trim(p.scheme or "http"):lower()
    if scheme ~= "http" and scheme ~= "https" and scheme ~= "grpc" and scheme ~= "grpcs" then
        bad_request("无效的协议类型"); return
    end
    local addr = H.trim(p.addr or "")
    if not V.host(addr) then bad_request("无效的上游地址"); return end
    if not V.port(p.port) then bad_request("无效的上游端口"); return end
    local verify = H.as_flag(p.ssl_verify, "0")

    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh probe " ..
        shellquote(scheme) .. " " .. shellquote(addr) .. " " ..
        shellquote(tostring(math.floor(tonumber(p.port)))) .. " " .. shellquote(verify) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        write_json({success = false, ok = false, code = 0, latency_ms = 0, message = "上游探测无响应"})
        return
    end
    data.success = (data.ok == true)
    write_json(data)
end

function action_proxy_preview()
    local id = H.trim(luci.http.formvalue("id") or "")
    if id ~= "" and not V.id(id) then
        bad_request("代理规则 ID 无效")
        return
    end
    local cmd = "/bin/sh /usr/lib/minigate/proxy.sh preview" .. (id ~= "" and (" " .. shellquote(id)) or "") .. " 2>/dev/null"
    local cfg = H.safe_exec(cmd)
    write_json({success = true, config = cfg})
end

function action_proxy_test()
    if not ensure_post() then return end
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh test 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        write_json({success = false, ok = false, message = "nginx -t 执行异常", output = raw, warnings = {}})
        return
    end
    data.success = (data.ok == true)
    write_json(data)
end

function action_proxy_cert_match()
    local domain = H.trim(luci.http.formvalue("domain") or ""):lower()
    local mode = H.trim(luci.http.formvalue("mode") or "auto")
    local cert_id = H.trim(luci.http.formvalue("cert_id") or "")
    if not V.domain(domain, false) then
        bad_request("域名格式无效"); return
    end
    if mode ~= "auto" and mode ~= "manual" then mode = "auto" end
    if cert_id ~= "" and not V.id(cert_id) then bad_request("证书 ID 无效"); return end

    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh cert-match " ..
        shellquote(domain) .. " " .. shellquote(mode) .. " " .. shellquote(cert_id) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        -- 回退 Lua 内存匹配
        local mc = match_cert_from_list(cert_list(), domain, mode, cert_id)
        if mc then
            write_json({
                success = true, matched = true, cert_id = mc.cert_id, name = mc.name,
                env = mc.is_staging and "staging" or "prod", is_staging = mc.is_staging,
                match_type = mc.match_type, expires_epoch = mc.expires or 0,
                days_left = mc.days_left, san = mc.san
            })
        else
            write_json({success = true, matched = false, message = "未找到匹配证书"})
        end
        return
    end
    data.success = true
    if data.matched then
        data.is_staging = (data.env == "staging")
        local exp = tonumber(data.expires_epoch or 0)
        if exp and exp > 0 then
            data.days_left = math.floor((exp - os.time()) / 86400)
        end
        for _, c in ipairs(cert_list()) do
            if c.id == data.cert_id then
                data.name = c.name
                data.san = c.san
                break
            end
        end
    end
    write_json(data)
end

function action_proxy_extra_get()
    local id = H.trim(luci.http.formvalue("id") or "")
    if not V.id(id) then bad_request("规则 ID 无效"); return end
    local content = H.read_file(C.CUSTOM_DIR .. "/" .. id .. ".inc") or ""
    write_json({success = true, content = content})
end

function action_proxy_reload()
    if not ensure_post() then return end
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, message = msg, warnings = warnings})
end

function action_proxy_access()
    local sys = require "luci.sys"
    local limit = tonumber(luci.http.formvalue("limit") or "5") or 5
    if limit ~= 20 and limit ~= 50 then
        limit = 5
    end
    -- 读取最近 500 条日志，按 IP 聚合
    local raw = sys.exec("cat /var/log/minigate-access.log.1 /var/log/minigate-access.log 2>/dev/null | tail -n 500") or ""
    local visitors = {}
    local order = {}

    for line in raw:gmatch("[^\n]+") do
        local t = line:match('"time":"([^"]*)"')
        local domain = line:match('"domain":"([^"]*)"')
        local client = line:match('"client":"([^"]*)"')
        local status = tonumber(line:match('"status"%s*:%s*(%d+)'))
        local upstream = line:match('"upstream_status":"([^"]*)"')
        if t and client and client ~= "" then
            local outcome = classify_access_outcome(status, domain, upstream)
            if not visitors[client] then
                visitors[client] = {count = 0, forwarded_count = 0, blocked_count = 0, other_count = 0}
                order[#order + 1] = client
            end
            local v = visitors[client]
            v.last_time, v.domain, v.status, v.outcome = t, domain or "", status, outcome
            v.count = v.count + 1
            local counter = outcome == "forwarded" and "forwarded_count" or
                (outcome == "blocked" and "blocked_count" or "other_count")
            v[counter] = v[counter] + 1
        end
    end

    table.sort(order, function(a, b)
        return visitors[a].last_time > visitors[b].last_time
    end)

    local result = {}
    local now = os.time()
    for i = 1, math.min(#order, limit) do
        local ip = order[i]
        local v = visitors[ip]
        local recent = false
        local y, mo, da, h, mi, se = v.last_time:match("(%d+)-(%d+)-(%d+)T(%d+):(%d+):(%d+)")
        if y then
            local ts = os.time({year=tonumber(y), month=tonumber(mo), day=tonumber(da), hour=tonumber(h), min=tonumber(mi), sec=tonumber(se)})
            recent = now >= ts and (now - ts) < 300
        end
        result[#result + 1] = {
            ip = ip,
            last_time = v.last_time,
            domain = v.domain,
            count = v.count,
            recent = recent,
            outcome = v.outcome,
            status = v.status,
            forwarded_count = v.forwarded_count,
            blocked_count = v.blocked_count,
            other_count = v.other_count
        }
    end

    write_json({visitors = result})
end

