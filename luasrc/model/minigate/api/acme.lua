local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local match_cert_from_list = ctx.match_cert_from_list
local start_job = ctx.start_job
local job_response = ctx.job_response
local read_provider_domains_cache = ctx.read_provider_domains_cache

-- ============== SSL 证书 & ACME ==============

function action_cert_list()
    local fs = require "nixio.fs"
    local uci = U.cursor()

    local acme_installed = fs.access(C.ACME_BIN) and fs.access(C.ACME_DNSAPI_DIR) and true or false
    local acme_version = ""
    if acme_installed then
        local fh = io.open(C.ACME_BIN, "r")
        if fh then
            local head = fh:read(2048) or ""
            fh:close()
            acme_version = head:match('VER="([^"]+)"') or head:match("VER=([%d%.]+)") or ""
        end
    end

    local eab_hmac = uci:get("minigate", "acme", "eab_hmac_key") or ""
    local acme_config = {
        enabled = uci:get("minigate", "acme", "enabled") or "0",
        ca = uci:get("minigate", "acme", "ca") or "letsencrypt",
        email = uci:get("minigate", "acme", "email") or "",
        key_type = uci:get("minigate", "acme", "key_type") or "ec-256",
        auto_renew = uci:get("minigate", "acme", "auto_renew") or "1",
        renew_days = tonumber(uci:get("minigate", "acme", "renew_days")) or 30,
        eab_kid = uci:get("minigate", "acme", "eab_kid") or "",
        eab_hmac_set = (eab_hmac ~= ""),
        eab_hmac_mask = H.mask_secret(eab_hmac)
    }

    local providers = {}
    uci:foreach("minigate", "provider", function(s)
        local ptype = s.type or "cloudflare"
        local meta = C.PROVIDER_TYPES[ptype] or {capabilities={"ddns"}}
        providers[#providers + 1] = {
            id = s[".name"],
            name = s.name or s[".name"],
            type = ptype,
            enabled = (s.enabled or "1") == "1" and "1" or "0",
            capabilities = meta.capabilities,
            supports_ssl = (ptype ~= "webhook"),
            domains_cache = read_provider_domains_cache(s[".name"], s)
        }
    end)

    local ddns_domains, ddns_seen = {}, {}
    uci:foreach("minigate", "ddns", function(s)
        if s.domain and s.domain ~= "" and not ddns_seen[s.domain] then
            ddns_seen[s.domain] = true
            ddns_domains[#ddns_domains + 1] = s.domain
        end
    end)

    local proxy_domains, proxy_seen = {}, {}
    local certs = cert_list()
    local cert_by_id = {}
    for _, c in ipairs(certs) do cert_by_id[c.id] = c end

    uci:foreach("minigate", "proxy", function(s)
        if s.domain and s.domain ~= "" then
            if not proxy_seen[s.domain] then
                proxy_seen[s.domain] = true
                proxy_domains[#proxy_domains + 1] = s.domain
            end
            if tostring(s.ssl or "1") == "1" then
                local mc = match_cert_from_list(certs, s.domain, s.cert_mode or "auto", s.cert_id)
                local target_id = (s.cert_mode == "manual" and s.cert_id) or (mc and mc.cert_id)
                if target_id and cert_by_id[target_id] then
                    local bp = cert_by_id[target_id].bound_proxies
                    bp[#bp + 1] = {
                        id = s[".name"],
                        name = s.name or s.domain,
                        domain = s.domain,
                        listen_port = tostring(s.listen_port or "443"),
                        mode = s.cert_mode or "auto"
                    }
                end
            end
        end
    end)

    write_json({
        success = true,
        acme_installed = acme_installed,
        acme_version = acme_version,
        acme_config = acme_config,
        providers = providers,
        ddns_domains = ddns_domains,
        proxy_domains = proxy_domains,
        certs = certs
    })
end

function action_cert_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local source = H.trim(p.source or "acme_dns")
    if source ~= "acme_dns" and source ~= "acme_http" and source ~= "manual" then
        bad_request("无效的证书来源类型")
        return
    end
    local domains = H.to_list(p.domains, true)
    if #domains == 0 then
        bad_request("请至少填写一个域名")
        return
    end
    local has_wc = false
    for i, d in ipairs(domains) do
        local lo = d:lower()
        if not V.domain(lo, true) then
            bad_request("域名格式无效：" .. d)
            return
        end
        if lo:sub(1, 2) == "*." then has_wc = true end
        domains[i] = lo
    end
    if has_wc and source == "acme_http" then
        bad_request("通配符证书仅支持 DNS-01 验证，不能使用 HTTP-01")
        return
    end

    local prov = H.trim(p.provider or "")
    if source == "acme_dns" then
        if not V.id(prov) or uci:get("minigate", prov) ~= "provider" then
            bad_request("DNS-01 验证必须选择有效的服务商")
            return
        end
        if uci:get("minigate", prov, "type") == "webhook" then
            bad_request("自定义 Webhook 服务商不支持 ACME DNS-01 证书验证")
            return
        end
    end

    local ca = H.trim(p.ca or "")
    if ca ~= "" and ca ~= "letsencrypt" and ca ~= "zerossl" then
        bad_request("不支持的 CA：" .. ca)
        return
    end
    local key_type = H.trim(p.key_type or "")
    if key_type ~= "" and key_type ~= "ec-256" and key_type ~= "ec-384" and key_type ~= "2048" and key_type ~= "4096" then
        bad_request("不支持的密钥算法：" .. key_type)
        return
    end
    local dns_sleep = tonumber(p.dns_sleep)
    if dns_sleep and (dns_sleep < 0 or dns_sleep > 600) then
        bad_request("DNS 等待秒数范围为 0~600")
        return
    end
    local calias = H.trim(p.challenge_alias or "")
    if calias ~= "" and not V.domain(calias, false) then
        bad_request("Challenge Alias 域名格式无效")
        return
    end

    local id = H.trim(p.id or "")
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "cert" then
            bad_request("指定的证书记录不存在")
            return
        end
    else
        id = U.next_id(uci, "cert")
        uci:section("minigate", "cert", id)
    end

    local name = H.trim(p.name or "")
    if name == "" then name = domains[1] end
    uci:set("minigate", id, "name", name:sub(1, 64))
    uci:set("minigate", id, "enabled", H.as_flag(p.enabled, "1"))
    uci:set("minigate", id, "source", source)
    U.set_opt(uci, id, "provider", source == "acme_dns" and prov or "")
    U.set_list(uci, id, "domains", domains)
    U.set_opt(uci, id, "ca", ca)
    U.set_opt(uci, id, "key_type", key_type)
    uci:set("minigate", id, "staging", H.as_flag(p.staging, "0"))
    U.set_opt(uci, id, "dns_sleep", (dns_sleep and dns_sleep > 0) and tostring(math.floor(dns_sleep)) or "")
    U.set_opt(uci, id, "challenge_alias", calias)
    uci:set("minigate", id, "auto_renew", H.as_flag(p.auto_renew, source == "manual" and "0" or "1"))
    U.set_opt(uci, id, "note", H.trim(p.note or ""):sub(1, 200))

    U.commit(uci)

    local job_name
    if H.as_bool(p.issue_now) and source ~= "manual" then
        job_name = "acme-" .. id
        local force_arg = H.as_bool(p.force) and " --force" or ""
        start_job(job_name, "/bin/sh /usr/lib/minigate/acme.sh issue " .. shellquote(id) .. force_arg)
    end
    write_json({success = true, id = id, job_name = job_name, message = "证书配置已保存"})
end

function action_cert_upload()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local cert_pem = tostring(p.cert_pem or "")
    local key_pem = tostring(p.key_pem or "")
    if #cert_pem == 0 or #cert_pem > C.MAX_PEM_BYTES or #key_pem == 0 or #key_pem > C.MAX_PEM_BYTES then
        bad_request("证书与私钥 PEM 不能为空且单个文件不得超过 64KB")
        return
    end
    if not cert_pem:find("BEGIN CERTIFICATE", 1, true) or not key_pem:find("PRIVATE KEY", 1, true) then
        bad_request("PEM 格式无效：请提供完整的证书与私钥内容")
        return
    end

    local id = H.trim(p.id or "")
    local is_edit = false
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "cert" then
            bad_request("指定的证书记录不存在")
            return
        end
        is_edit = true
    else
        id = U.next_id(uci, "cert")
    end

    local tmp_cert = H.make_secure_temp("cert-pem")
    local tmp_key = H.make_secure_temp("key-pem")
    if not tmp_cert or not tmp_key then
        if tmp_cert then os.remove(tmp_cert) end
        if tmp_key then os.remove(tmp_key) end
        bad_request("无法创建临时文件")
        return
    end

    local ok_write = H.write_file(tmp_cert, cert_pem) and H.write_file(tmp_key, key_pem)
    local raw = ""
    if ok_write then
        raw = H.safe_exec("/bin/sh /usr/lib/minigate/acme.sh import " ..
            shellquote(id) .. " " .. shellquote(tmp_cert) .. " " .. shellquote(tmp_key) .. " 2>/dev/null")
    end
    os.remove(tmp_cert)
    os.remove(tmp_key)

    local data = H.parse_json(raw)
    if type(data) ~= "table" or data.success ~= true then
        bad_request((type(data) == "table" and data.message) or "证书导入校验失败（请确认证书与私钥匹配）")
        return
    end

    if not is_edit then
        uci:section("minigate", "cert", id)
    end
    local domains = type(data.domains) == "table" and data.domains or {}
    local name = H.trim(p.name or "")
    if name == "" then name = domains[1] or id end
    uci:set("minigate", id, "name", name:sub(1, 64))
    uci:set("minigate", id, "enabled", "1")
    uci:set("minigate", id, "source", "manual")
    uci:set("minigate", id, "auto_renew", "0")
    uci:set("minigate", id, "staging", "0")
    U.set_list(uci, id, "domains", domains)
    U.set_opt(uci, id, "note", H.trim(p.note or ""):sub(1, 200))
    U.commit(uci)

    local sys = require "luci.sys"
    sys.call("/bin/sh /usr/lib/minigate/acme.sh refresh_cache >/dev/null 2>&1")
    U.reload_proxy()

    write_json({
        success = true,
        id = id,
        domains = domains,
        message = data.message or "证书导入成功"
    })
end

function action_cert_delete()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local force = H.as_bool(p.force)
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "cert" then
        bad_request("证书记录不存在")
        return
    end

    local bound = {}
    uci:foreach("minigate", "proxy", function(s)
        if s.cert_mode == "manual" and s.cert_id == id then
            bound[#bound + 1] = {id = s[".name"], name = s.name or s.domain, domain = s.domain or ""}
        end
    end)
    if #bound > 0 and not force then
        bad_request("该证书正被反向代理手动绑定，请先解除绑定或确认强制删除", {refs = bound})
        return
    end

    local custom_dir = uci:get("minigate", id, "cert_dir") or ""
    for _, ref in ipairs(bound) do
        uci:set("minigate", ref.id, "cert_mode", "auto")
        uci:delete("minigate", ref.id, "cert_id")
    end
    uci:delete("minigate", id)
    U.commit(uci)

    local sys = require "luci.sys"
    local del_cmd = "/bin/sh /usr/lib/minigate/acme.sh delete " .. shellquote(id)
    if custom_dir ~= "" then
        del_cmd = del_cmd .. " " .. shellquote(custom_dir)
    end
    sys.call(del_cmd .. " >/dev/null 2>&1")
    write_json({success = true, message = "证书已删除"})
end

function action_cert_issue()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local force = H.as_bool(p.force)
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "cert" then
        bad_request("证书记录不存在")
        return
    end
    local job_name = "acme-" .. id
    local cmd = "/bin/sh /usr/lib/minigate/acme.sh issue " .. shellquote(id) .. (force and " --force" or "")
    local ok = start_job(job_name, cmd)
    write_json({success = ok, job_name = job_name, message = ok and "已开始签发证书" or "无法启动签发任务"})
end

function action_cert_renew_all()
    if not ensure_post() then return end
    local job_name = "acme-renew"
    local ok = start_job(job_name, "/bin/sh /usr/lib/minigate/acme.sh renew")
    write_json({success = ok, job_name = job_name, message = ok and "已开始检查续期" or "无法启动续期任务"})
end

function action_cert_inspect()
    local id = H.trim(luci.http.formvalue("id") or "")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "cert" then
        bad_request("证书记录不存在")
        return
    end
    local raw = H.safe_exec("/bin/sh /usr/lib/minigate/acme.sh inspect " .. shellquote(id) .. " 2>/dev/null")
    local data = H.parse_json(raw)
    if type(data) ~= "table" then
        bad_request("无法读取证书详情")
        return
    end
    write_json(data)
end

function action_cert_download()
    local id = H.trim(luci.http.formvalue("id") or "")
    local part = H.trim(luci.http.formvalue("part") or "fullchain")
    local uci = U.cursor()
    if not V.id(id) or uci:get("minigate", id) ~= "cert" then
        bad_request("证书记录不存在")
        return
    end
    if part ~= "fullchain" and part ~= "key" then
        bad_request("无效的下载类型")
        return
    end
    local cert_dir = uci:get("minigate", id, "cert_dir") or (C.CERT_DIR .. "/" .. id)
    if cert_dir:sub(1, #C.CERT_DIR + 1) ~= (C.CERT_DIR .. "/") or cert_dir:find("..", 1, true) then
        bad_request("证书目录非法")
        return
    end
    local fname = (part == "key") and "key.pem" or "fullchain.pem"
    local content = H.read_file(cert_dir .. "/" .. fname)
    if not content then
        luci.http.status(404, "Not Found")
        write_json({success = false, message = "证书文件不存在"})
        return
    end
    luci.http.header("Content-Disposition", 'attachment; filename="' .. id .. '-' .. fname .. '"')
    luci.http.prepare_content("application/x-pem-file")
    luci.http.write(content)
end

function action_acme_config_save()
    if not ensure_post() then return end
    local p = read_payload()
    local uci = U.cursor()

    local ca = H.trim(p.ca or "letsencrypt")
    if ca ~= "letsencrypt" and ca ~= "zerossl" then
        bad_request("不支持的默认 CA：" .. ca)
        return
    end
    local key_type = H.trim(p.key_type or "ec-256")
    if key_type ~= "ec-256" and key_type ~= "ec-384" and key_type ~= "2048" and key_type ~= "4096" then
        bad_request("不支持的默认算法：" .. key_type)
        return
    end
    local email = H.trim(p.email or "")
    if not V.email(email) then
        bad_request("邮箱格式无效")
        return
    end
    local renew_days = tonumber(p.renew_days) or 30
    if renew_days < 1 or renew_days > 60 then
        bad_request("提前续期天数范围为 1~60")
        return
    end

    uci:section("minigate", "acme", "acme")
    if p.enabled ~= nil then uci:set("minigate", "acme", "enabled", H.as_flag(p.enabled, "1")) end
    uci:set("minigate", "acme", "ca", ca)
    U.set_opt(uci, "acme", "email", email)
    uci:set("minigate", "acme", "key_type", key_type)
    uci:set("minigate", "acme", "auto_renew", H.as_flag(p.auto_renew, "1"))
    uci:set("minigate", "acme", "renew_days", tostring(math.floor(renew_days)))
    if p.eab_kid ~= nil then U.set_opt(uci, "acme", "eab_kid", H.trim(p.eab_kid)) end
    local hmac = H.trim(p.eab_hmac_key or "")
    if hmac ~= "" then
        if not V.no_ctrl(hmac, 512) then bad_request("EAB HMAC Key 包含非法字符"); return end
        uci:set("minigate", "acme", "eab_hmac_key", hmac)
    end
    U.commit(uci)
    write_json({success = true, message = "ACME 全局设置已保存"})
end

function action_acme_install()
    if not ensure_post() then return end
    local ok = start_job("acme", "/bin/sh /usr/lib/minigate/acme.sh install")
    write_json({success = ok, job_name = "acme", message = ok and "已开始安装" or "无法启动安装任务"})
end

function action_acme_issue()
    if not ensure_post() then return end
    local p = read_payload()
    local d = H.trim(p.domain or p.id or "")
    if d ~= "" and (#d > 253 or not d:match("^[%*%w][%w%.%-%_]*$")) then
        bad_request("域名无效")
        return
    end
    local ok = start_job("acme", "/bin/sh /usr/lib/minigate/acme.sh issue " .. shellquote(d))
    write_json({success = ok, job_name = "acme", message = ok and "已开始签发" or "无法启动签发任务"})
end

function action_acme_job()
    local fs = require "nixio.fs"
    local data = job_response("acme")
    local state = read_state(C.ACME_STATE_FILE) or {}
    data.result = state.result or ""
    data.message = state.message or ""
    data.domain = state.domain or ""
    data.installed = fs.access(C.ACME_BIN) and fs.access(C.ACME_DNSAPI_DIR) and true or false
    write_json(data)
end

