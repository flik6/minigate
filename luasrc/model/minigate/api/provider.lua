local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload

-- ============== 服务商 & 事件通知 Webhook ==============

local function provider_domains_cache_path(id)
    return C.RUN_DIR .. "/provider_domains_" .. state_key(id) .. ".cache"
end

local function read_provider_domains_cache(id, s)
    local list = {}
    local raw = H.read_file(provider_domains_cache_path(id))
    if raw and raw ~= "" then
        for line in raw:gmatch("[^\r\n]+") do
            local d = H.trim(line)
            if d ~= "" then list[#list + 1] = d end
        end
    elseif s and s.domains and s.domains ~= "" then
        for tok in tostring(s.domains):gmatch("[^%s,]+") do
            if tok ~= "" then list[#list + 1] = tok end
        end
    end
    return list
end

local function write_provider_domains_cache(id, domains)
    local fs = require "nixio.fs"
    fs.mkdirr(C.RUN_DIR)
    if type(domains) == "table" and #domains > 0 then
        H.write_file(provider_domains_cache_path(id), table.concat(domains, "\n") .. "\n")
    end
end

function action_provider_list()
    local uci = U.cursor()
    local ddns_cnt, cert_cnt = {}, {}
    uci:foreach("minigate", "ddns", function(s)
        local pid = s.provider or ""
        if pid ~= "" then ddns_cnt[pid] = (ddns_cnt[pid] or 0) + 1 end
    end)
    uci:foreach("minigate", "cert", function(s)
        local pid = s.provider or ""
        if pid ~= "" then cert_cnt[pid] = (cert_cnt[pid] or 0) + 1 end
    end)

    local list = {}
    uci:foreach("minigate", "provider", function(s)
        local id = s[".name"]
        local ptype = s.type or "cloudflare"
        local meta = C.PROVIDER_TYPES[ptype] or {capabilities={"ddns"}}
        local secrets_set, secrets_mask = {}, {}
        for _, k in ipairs(C.PROVIDER_SECRETS) do
            local val = s[k] or ""
            secrets_set[k] = (val ~= "")
            secrets_mask[k] = H.mask_secret(val)
        end
        list[#list + 1] = {
            id = id,
            name = s.name or id,
            type = ptype,
            enabled = (s.enabled or "1") == "1" and "1" or "0",
            capabilities = meta.capabilities,
            zone_id = s.zone_id or "",
            auth_mode = s.auth_mode or "v3",
            region = s.region or "",
            domains = s.domains or "",
            webhook_url = s.webhook_url or "",
            webhook_method = s.webhook_method or "POST",
            webhook_headers = s.webhook_headers or "",
            webhook_body = s.webhook_body or "",
            webhook_success_match = s.webhook_success_match or "",
            note = s.note or "",
            secrets_set = secrets_set,
            secrets_mask = secrets_mask,
            ddns_count = ddns_cnt[id] or 0,
            cert_count = cert_cnt[id] or 0,
            domains_cache = read_provider_domains_cache(id, s)
        }
    end)
    write_json({success = true, providers = list})
end

function action_provider_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local name = H.trim(p.name or "")
    local ptype = H.trim(p.type or "")
    if name == "" or #name > 64 or not V.no_ctrl(name, 64) then
        bad_request("服务商名称无效（1~64 字符）")
        return
    end
    if not C.PROVIDER_TYPES[ptype] then
        bad_request("不支持的服务商类型：" .. ptype)
        return
    end

    local id = H.trim(p.id or "")
    local is_edit = false
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "provider" then
            bad_request("指定的服务商不存在")
            return
        end
        is_edit = true
    else
        id = U.next_id(uci, "prov_" .. ptype:sub(1, 4))
        uci:section("minigate", "provider", id)
    end

    uci:set("minigate", id, "name", name)
    uci:set("minigate", id, "type", ptype)
    uci:set("minigate", id, "enabled", H.as_flag(p.enabled, "1"))

    local zone_id = H.trim(p.zone_id or "")
    if zone_id ~= "" and not zone_id:match("^[%w_%-]+$") then
        bad_request("Zone ID 格式无效")
        return
    end
    U.set_opt(uci, id, "zone_id", zone_id)

    local auth_mode = H.trim(p.auth_mode or "")
    if auth_mode ~= "" and auth_mode ~= "v3" and auth_mode ~= "legacy" then
        bad_request("认证模式无效")
        return
    end
    U.set_opt(uci, id, "auth_mode", auth_mode)
    U.set_opt(uci, id, "region", H.trim(p.region or ""))
    U.set_opt(uci, id, "note", H.trim(p.note or ""):sub(1, 200))

    -- DuckDNS 域名列表
    local dom_val = p.domains or (type(p.secrets) == "table" and p.secrets.domain_name) or p.domain_name
    if dom_val ~= nil then
        local dlist = H.to_list(dom_val, true)
        U.set_opt(uci, id, "domains", table.concat(dlist, ","))
    end

    -- Webhook 参数
    if ptype == "webhook" then
        local wurl = H.trim(p.webhook_url or "")
        if wurl ~= "" and not V.url(wurl) then
            bad_request("Webhook URL 必须以 http:// 或 https:// 开头")
            return
        end
        local wmethod = H.trim(p.webhook_method or "POST"):upper()
        if wmethod ~= "GET" and wmethod ~= "POST" and wmethod ~= "PUT" and wmethod ~= "PATCH" then
            bad_request("Webhook 请求方法无效")
            return
        end
        U.set_opt(uci, id, "webhook_url", wurl)
        U.set_opt(uci, id, "webhook_method", wmethod)
        U.set_opt(uci, id, "webhook_headers", tostring(p.webhook_headers or ""))
        U.set_opt(uci, id, "webhook_body", tostring(p.webhook_body or ""))
        U.set_opt(uci, id, "webhook_success_match", H.trim(p.webhook_success_match or ""))
    end

    -- 密钥字段：编辑时留空保留原值
    local secrets = type(p.secrets) == "table" and p.secrets or {}
    for _, k in ipairs(C.PROVIDER_SECRETS) do
        local raw_v = secrets[k]
        if raw_v == nil then raw_v = p[k] end
        if type(raw_v) == "string" then
            local val = H.trim(raw_v)
            if val ~= "" then
                if not V.no_ctrl(val, 512) then
                    bad_request("密钥字段包含非法控制字符：" .. k)
                    return
                end
                uci:set("minigate", id, k, val)
            elseif not is_edit then
                uci:delete("minigate", id, k)
            end
        end
    end

    U.commit(uci)
    write_json({success = true, id = id, message = "服务商已保存"})
end

function action_provider_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "provider" then
        bad_request("服务商不存在")
        return
    end

    local ddns_refs, cert_refs = {}, {}
    uci:foreach("minigate", "ddns", function(s)
        if s.provider == id then
            ddns_refs[#ddns_refs + 1] = {id = s[".name"], domain = s.domain or s[".name"]}
        end
    end)
    uci:foreach("minigate", "cert", function(s)
        if s.provider == id then
            cert_refs[#cert_refs + 1] = {id = s[".name"], name = s.name or s[".name"]}
        end
    end)
    if #ddns_refs > 0 or #cert_refs > 0 then
        bad_request("该服务商正在被 DDNS 或证书引用，请先解除关联", {refs = {ddns = ddns_refs, certs = cert_refs}})
        return
    end

    uci:delete("minigate", id)
    U.commit(uci)
    os.remove(provider_domains_cache_path(id))
    write_json({success = true, message = "服务商已删除"})
end

function action_provider_test()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "provider" then
        bad_request("服务商不存在")
        return
    end
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/providers/common.sh test " .. shellquote(id) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        write_json({success = false, message = "连接测试未返回有效结果", domains = {}})
        return
    end
    local domains = type(data.domains) == "table" and data.domains or {}
    if #domains > 0 then write_provider_domains_cache(id, domains) end
    write_json({
        success = (data.success == true),
        message = data.message or (data.success and "连接成功" or "连接失败"),
        domains = domains
    })
end

function action_provider_domains()
    local id = H.trim(luci.http.formvalue("id") or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "provider" then
        bad_request("服务商不存在")
        return
    end
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/providers/common.sh domains " .. shellquote(id) .. " 2>/dev/null")
    local domains = {}
    for line in raw:gmatch("[^\r\n]+") do
        local d = H.trim(line)
        if d ~= "" then domains[#domains + 1] = d end
    end
    if #domains > 0 then write_provider_domains_cache(id, domains) end
    write_json({success = true, domains = domains})
end

function action_notifier_list()
    local uci = U.cursor()
    local list = {}
    uci:foreach("minigate", "notifier", function(s)
        local id = s[".name"]
        local url = s.url or ""
        local secret = s.secret or ""
        list[#list + 1] = {
            id = id,
            name = s.name or id,
            type = s.type or "custom",
            enabled = (s.enabled or "1") == "1" and "1" or "0",
            url_mask = H.mask_url(url),
            url_set = (url ~= ""),
            secret_set = (secret ~= ""),
            secret_mask = H.mask_secret(secret),
            chat_id = s.chat_id or "",
            method = s.method or "POST",
            headers = s.headers or "",
            body_template = s.body_template or "",
            events = U.get_list(uci, id, "events", true),
            cooldown = tonumber(s.cooldown) or 3600
        }
    end)
    write_json({success = true, notifiers = list})
end

function action_notifier_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local name = H.trim(p.name or "")
    local ntype = H.trim(p.type or "")
    if name == "" or not V.no_ctrl(name, 64) then
        bad_request("通知通道名称无效")
        return
    end
    if not C.NOTIFIER_TYPES[ntype] then
        bad_request("不支持的通知通道类型：" .. ntype)
        return
    end

    local id = H.trim(p.id or "")
    local is_edit = false
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "notifier" then
            bad_request("指定的通知通道不存在")
            return
        end
        is_edit = true
    else
        id = U.next_id(uci, "ntf")
        uci:section("minigate", "notifier", id)
    end

    uci:set("minigate", id, "name", name)
    uci:set("minigate", id, "type", ntype)
    uci:set("minigate", id, "enabled", H.as_flag(p.enabled, "1"))

    local url = H.trim(p.url or "")
    if url ~= "" then
        if ntype ~= "telegram" and not V.url(url) then
            bad_request("Webhook 地址必须以 http:// 或 https:// 开头")
            return
        elseif not V.no_ctrl(url, 1024) then
            bad_request("通知地址包含非法字符")
            return
        end
        uci:set("minigate", id, "url", url)
    elseif not is_edit and ntype ~= "telegram" then
        bad_request("请填写通知 Webhook 地址")
        return
    end

    local secret = H.trim(p.secret or "")
    if secret ~= "" then
        if not V.no_ctrl(secret, 512) then
            bad_request("签名密钥包含非法字符")
            return
        end
        uci:set("minigate", id, "secret", secret)
    end

    U.set_opt(uci, id, "chat_id", H.trim(p.chat_id or ""))
    local method = H.trim(p.method or "POST"):upper()
    if method == "GET" or method == "POST" or method == "PUT" or method == "PATCH" then
        uci:set("minigate", id, "method", method)
    end
    U.set_opt(uci, id, "headers", tostring(p.headers or ""))
    U.set_opt(uci, id, "body_template", tostring(p.body_template or ""))

    local raw_events = H.to_list(p.events, true)
    local events = {}
    for _, ev in ipairs(raw_events) do
        if C.NOTIFY_EVENTS[ev] then events[#events + 1] = ev end
    end
    U.set_list(uci, id, "events", events)

    local cooldown = tonumber(p.cooldown)
    if cooldown == nil or cooldown < 0 or cooldown > 86400 then cooldown = 3600 end
    uci:set("minigate", id, "cooldown", tostring(math.floor(cooldown)))

    U.commit(uci)
    write_json({success = true, id = id, message = "通知通道已保存"})
end

function action_notifier_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "notifier" then
        bad_request("通知通道不存在")
        return
    end
    uci:delete("minigate", id)
    U.commit(uci)
    write_json({success = true, message = "通知通道已删除"})
end

function action_notifier_test()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "notifier" then
        bad_request("通知通道不存在")
        return
    end
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/notify.sh test " .. shellquote(id) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        write_json({success = false, message = "测试发送未返回有效结果"})
        return
    end
    write_json({success = (data.success == true), message = data.message or ""})
end


ctx.read_provider_domains_cache = read_provider_domains_cache
