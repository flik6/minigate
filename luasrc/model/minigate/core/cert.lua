local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote = ctx.shellquote

-- ============== 状态文件与证书工具（兼容旧导出函数） ==============

-- 读取 key=value 状态文件；warning 等可重复的键收集为数组
function read_state(path)
    local data = {}
    local file = io.open(path, "r")
    if not file then return nil end
    for line in file:lines() do
        local key, value = line:match("^([%w_]+)=(.*)$")
        if key == "warning" then
            data.warnings = data.warnings or {}
            data.warnings[#data.warnings + 1] = value
        elseif key then
            data[key] = value
        end
    end
    file:close()
    return data
end

-- 与 ddns.sh 的 state_key 和 IP 历史文件使用相同的清洗规则
function state_key(domain)
    return (tostring(domain or ""):gsub("[^%w_%-]", "_"))
end

function ddns_state(key_or_domain)
    if not key_or_domain or key_or_domain == "" then return {} end
    return read_state(C.DDNS_STATE_DIR .. "/" .. state_key(key_or_domain) .. ".state") or {}
end

local function ddns_state_for_section(sec, domain)
    local st = ddns_state(sec)
    if st.status or st.ip or st.ip6 or st.updated then return st end
    if domain and domain ~= "" then return ddns_state(domain) end
    return {}
end

-- 公历日期转 UTC 秒数，不依赖路由器时区
local function utc_epoch(y, m, d, hh, mm, ss)
    y = (m <= 2) and (y - 1) or y
    local era = math.floor(y / 400)
    local yoe = y - era * 400
    local mp = (m + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    local days = era * 146097 + doe - 719468
    return days * 86400 + hh * 3600 + mm * 60 + ss
end

-- openssl 的 notAfter 形如 "Dec 16 12:00:00 2026 GMT"
function parse_cert_time(value)
    local mon, d, hh, mm, ss, y = tostring(value or ""):match("^(%a+)%s+(%d+)%s+(%d+):(%d+):(%d+)%s+(%d+)")
    if not mon or not C.MONTHS[mon] then return nil end
    return utc_epoch(tonumber(y), C.MONTHS[mon], tonumber(d), tonumber(hh), tonumber(mm), tonumber(ss))
end

local function parse_certs_cache()
    local cache = {}
    local fh = io.open(C.CERTS_CACHE_FILE, "r")
    if not fh then return cache end
    for line in fh:lines() do
        local cid, env, exp, san_csv, cdir = line:match("^([^\t]+)\t([^\t]+)\t([^\t]+)\t([^\t]*)\t(.*)$")
        if cid then
            local sans = {}
            for s in (san_csv or ""):gmatch("[^,]+") do
                local t = H.trim(s)
                if t ~= "" then sans[#sans + 1] = t end
            end
            cache[cid] = {
                cert_id = cid,
                is_staging = (env == "staging"),
                expires = tonumber(exp),
                san = sans,
                cert_dir = cdir
            }
        end
    end
    fh:close()
    return cache
end

local function inspect_pem_quick(fullchain_path)
    local handle = io.popen("openssl x509 -in " .. shellquote(fullchain_path) .. " -noout -enddate -issuer -ext subjectAltName 2>/dev/null")
    local output = handle and handle:read("*a") or ""
    if handle then handle:close() end
    if output == "" then return nil end
    local not_after = output:match("notAfter=([^\n]+)")
    local issuer = output:match("issuer=([^\n]+)") or ""
    local expires = parse_cert_time(not_after)
    local sans = {}
    local seen = {}
    for dns in output:gmatch("DNS:([^,%s\r\n]+)") do
        local lo = dns:lower()
        if not seen[lo] then
            seen[lo] = true
            sans[#sans + 1] = lo
        end
    end
    local lo_iss = issuer:lower()
    local is_staging = (lo_iss:find("staging", 1, true) or lo_iss:find("fake", 1, true) or lo_iss:find("(st)", 1, true)) and true or false
    return {
        not_after = not_after or "",
        issuer = H.trim(issuer),
        expires = expires,
        is_staging = is_staging,
        san = sans
    }
end

local function san_covers_domain(sans, domain)
    local target = tostring(domain or ""):lower()
    if target == "" then return nil end
    for _, s in ipairs(sans or {}) do
        if s:lower() == target then return "exact" end
    end
    local dot = target:find(".", 1, true)
    if dot then
        local wc = "*." .. target:sub(dot + 1)
        for _, s in ipairs(sans or {}) do
            if s:lower() == wc then return "wildcard" end
        end
    end
    return nil
end

local function match_cert_from_list(certs, domain, mode, manual_id)
    if not domain or domain == "" then return nil end
    if mode == "manual" and manual_id and manual_id ~= "" then
        for _, c in ipairs(certs) do
            if c.id == manual_id then
                local has_file = (c.status == "valid" or c.status == "expiring" or c.status == "expired")
                if not has_file then return nil end
                local cov = san_covers_domain(c.san, domain)
                return {
                    cert_id = c.id,
                    name = c.name,
                    is_staging = c.is_staging,
                    days_left = c.days_left,
                    expires = c.expires,
                    san = c.san,
                    match_type = cov and ("manual_" .. cov) or "manual_mismatch"
                }
            end
        end
        return nil
    end
    local best, best_score = nil, -1
    for _, c in ipairs(certs) do
        local has_file = (c.status == "valid" or c.status == "expiring" or c.status == "expired")
        if has_file then
            local cov = san_covers_domain(c.san, domain)
            if cov then
                local score = (cov == "exact" and 1000000 or 500000)
                if not c.is_staging then score = score + 100000 end
                if (c.days_left or -1) > 0 then score = score + 10000 end
                if score > best_score or (score == best_score and (c.expires or 0) > (best.expires or 0)) then
                    best_score = score
                    best = {
                        cert_id = c.id,
                        name = c.name,
                        is_staging = c.is_staging,
                        days_left = c.days_left,
                        expires = c.expires,
                        san = c.san,
                        match_type = cov
                    }
                end
            end
        end
    end
    return best
end

-- 读取已签发证书（兼顾 v2 config cert 与旧目录扫描）
function cert_list()
    local fs = require "nixio.fs"
    local uci = U.cursor()
    local renew_days = tonumber(uci:get("minigate", "acme", "renew_days")) or 30
    local cache = parse_certs_cache()
    local prov_names = {}
    uci:foreach("minigate", "provider", function(s)
        prov_names[s[".name"]] = s.name or s[".name"]
    end)

    local certs = {}
    local seen_dirs = {}
    local now = os.time()

    uci:foreach("minigate", "cert", function(s)
        local id = s[".name"]
        local cert_dir = s.cert_dir or (C.CERT_DIR .. "/" .. id)
        seen_dirs[cert_dir] = true
        local fullchain = cert_dir .. "/fullchain.pem"
        local has_file = fs.access(fullchain) and true or false
        local domains = U.get_list(uci, id, "domains", true)
        if #domains == 0 and s.domain and s.domain ~= "" then domains = {s.domain} end
        local cinfo = cache[id]
        local pem = has_file and inspect_pem_quick(fullchain) or nil
        local expires = (pem and pem.expires) or (cinfo and cinfo.expires) or nil
        local is_staging = (pem and pem.is_staging) or (cinfo and cinfo.is_staging) or false
        local san = (pem and #pem.san > 0 and pem.san) or (cinfo and cinfo.san) or {}
        local days_left = expires and math.floor((expires - now) / 86400) or nil
        local cst = read_state(C.CERT_STATE_DIR .. "/" .. state_key(id) .. ".state") or {}
        local last_error = (cst.result == "error" or cst.result == "failed") and (cst.message or "") or ""
        local status
        if not has_file then
            status = last_error ~= "" and "error" or "missing"
        elseif days_left and days_left <= 0 then
            status = "expired"
        elseif days_left and days_left <= renew_days then
            status = "expiring"
        else
            status = "valid"
        end
        certs[#certs + 1] = {
            id = id,
            name = s.name or domains[1] or id,
            domain = domains[1] or san[1] or id,
            enabled = (s.enabled or "1") == "1" and "1" or "0",
            source = s.source or "acme_dns",
            provider = s.provider or "",
            provider_name = prov_names[s.provider or ""] or "",
            domains = domains,
            ca = s.ca or "",
            key_type = s.key_type or "",
            staging = (s.staging == "1" or is_staging) and true or false,
            staging_flag = s.staging == "1" and "1" or "0",
            dns_sleep = tonumber(s.dns_sleep) or 0,
            challenge_alias = s.challenge_alias or "",
            auto_renew = (s.auto_renew or "1") == "1" and "1" or "0",
            note = s.note or "",
            path = cert_dir,
            status = status,
            is_staging = is_staging,
            issuer = (pem and pem.issuer) or "",
            not_after = (pem and pem.not_after) or (expires and os.date("!%Y-%m-%d %H:%M:%S UTC", expires) or ""),
            expires = expires,
            expires_date = expires and os.date("%Y-%m-%d", expires) or "",
            days_left = days_left,
            san = san,
            bound_proxies = {},
            last_error = last_error
        }
    end)

    -- 兼容尚未迁移的孤立证书目录
    if fs.dir(C.CERT_DIR) then
        for entry in fs.dir(C.CERT_DIR) do
            local path = C.CERT_DIR .. "/" .. entry
            local st = fs.lstat(path)
            if entry ~= "_default" and not seen_dirs[path] and st and st.type == "dir" and fs.access(path .. "/fullchain.pem") then
                local pem = inspect_pem_quick(path .. "/fullchain.pem")
                local expires = pem and pem.expires or nil
                local days_left = expires and math.floor((expires - now) / 86400) or nil
                local dom = entry:gsub("^_wildcard_%.", "*.")
                local status = "valid"
                if days_left and days_left <= 0 then status = "expired"
                elseif days_left and days_left <= renew_days then status = "expiring" end
                certs[#certs + 1] = {
                    id = entry,
                    name = dom,
                    domain = dom,
                    enabled = "1",
                    source = "manual",
                    provider = "",
                    provider_name = "",
                    domains = (pem and #pem.san > 0) and pem.san or {dom},
                    ca = "",
                    key_type = "",
                    staging = (pem and pem.is_staging) or false,
                    staging_flag = "0",
                    dns_sleep = 0,
                    challenge_alias = "",
                    auto_renew = "0",
                    note = "",
                    path = path,
                    status = status,
                    is_staging = (pem and pem.is_staging) or false,
                    issuer = (pem and pem.issuer) or "",
                    not_after = (pem and pem.not_after) or "",
                    expires = expires,
                    expires_date = expires and os.date("%Y-%m-%d", expires) or "",
                    days_left = days_left,
                    san = (pem and pem.san) or {dom},
                    bound_proxies = {},
                    last_error = ""
                }
            end
        end
    end

    table.sort(certs, function(a, b)
        return (a.expires or 9999999999) < (b.expires or 9999999999)
    end)
    return certs
end


ctx.ddns_state_for_section = ddns_state_for_section
ctx.match_cert_from_list = match_cert_from_list
