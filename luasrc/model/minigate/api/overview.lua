local ctx = ...
local C, H, V, U = ctx.C, ctx.H, ctx.V, ctx.U
local shellquote, write_json, bad_request, ensure_post, read_payload =
    ctx.shellquote, ctx.write_json, ctx.bad_request, ctx.ensure_post, ctx.read_payload
local ddns_state_for_section = ctx.ddns_state_for_section
local match_cert_from_list = ctx.match_cert_from_list
local start_job = ctx.start_job
local tail_lines = ctx.tail_lines

-- ============== 访客解析、总览状态、诊断、计划任务、备份恢复 ==============

local function is_nginx_running()
    local f = io.open(C.NGINX_PID_FILE, "r")
    if not f then return false end
    local p = f:read("*l"); f:close()
    if p and tonumber(p) then
        return os.execute("kill -0 " .. p .. " 2>/dev/null") == 0
    end
    return false
end

local function is_lg_running()
    local pid_out = H.safe_exec("pgrep -f '^/bin/sh /usr/lib/minigate/login_guard.sh run' 2>/dev/null")
    return pid_out:match("%d") ~= nil
end

local function parse_ban_set(raw, banned)
    for block in raw:gmatch('{[^{}]-"val"%s*:%s*"[^"]+"[^{}]-}') do
        local ip = block:match('"val"%s*:%s*"([%x:%.]+)"')
        local expires = tonumber(block:match('"expires"%s*:%s*(%d+)') or "")
        if ip and expires then banned[#banned + 1] = {ip = ip, remaining = expires} end
    end
end

local function read_ban_meta()
    local kinds, notes = {}, {}
    local file = io.open(C.BANS_FILE, "r")
    if not file then return kinds, notes end
    for line in file:lines() do
        local ip, _, rest = line:match("^(%S+)%s+(%d+)%s*(.*)$")
        if ip and rest and rest ~= "" then
            local kind, note = rest:match("^(%a+)%s*(.*)$")
            if kind then
                kinds[ip] = kind
                if note and note ~= "" then notes[ip] = note end
            end
        end
    end
    file:close()
    return kinds, notes
end

local function count_failing_ips(window_s)
    local fs = require "nixio.fs"
    local count = 0
    local now = os.time()
    if fs.dir(C.COUNTER_DIR) then
        for ip in fs.dir(C.COUNTER_DIR) do
            local fh = io.open(C.COUNTER_DIR .. "/" .. ip, "r")
            if fh then
                local line = fh:read("*l") or ""
                fh:close()
                local first, cnt = line:match("^(%d+)%s+(%d+)")
                if first and cnt and (now - tonumber(first)) <= window_s then
                    count = count + 1
                end
            end
        end
    end
    return count
end

local function count_today_bans()
    local today = os.date("%Y-%m-%d")
    local lines = tail_lines("/var/log/minigate-login-guard.log", 400)
    local n = 0
    for _, line in ipairs(lines) do
        if line:sub(1, 10) == today and (line:find("BAN ", 1, true) or line:find("MANUAL ban ", 1, true)) then
            n = n + 1
        end
    end
    return n
end

local function classify_access_outcome(status, domain, upstream)
    if status == 444 or (status == 400 and domain == "_") then
        return "blocked"
    elseif status and (status >= 500 or status == 499) then
        return "error"
    elseif status and upstream and upstream ~= "" and upstream ~= "-" then
        return "forwarded"
    elseif status and status >= 100 and status < 400 then
        return "responded"
    elseif status and status >= 400 then
        return "error"
    end
    return "unknown"
end

local function recent_access_entries(limit)
    local raw = H.safe_exec("cat /var/log/minigate-access.log.1 /var/log/minigate-access.log 2>/dev/null | tail -n 500")
    local list = {}
    for line in raw:gmatch("[^\n]+") do
        local t = line:match('"time":"([^"]*)"')
        local domain = line:match('"domain":"([^"]*)"') or ""
        local client = line:match('"client":"([^"]*)"')
        local uri = line:match('"uri":"([^"]*)"') or "/"
        local status = tonumber(line:match('"status"%s*:%s*(%d+)'))
        local upstream = line:match('"upstream_status":"([^"]*)"')
        if t and client and client ~= "" then
            local outcome = classify_access_outcome(status, domain, upstream)
            list[#list + 1] = {
                time = t,
                ip = client,
                domain = domain,
                status = status or 0,
                result = outcome,
                outcome = outcome,
                path = uri
            }
        end
    end
    local out = {}
    for i = #list, math.max(1, #list - (limit or 50) + 1), -1 do
        out[#out + 1] = list[i]
    end
    return out
end

function action_status()
    local uci = U.cursor()
    local pr = is_nginx_running()
    local enabled = uci:get("minigate", "global", "enabled") or "0"
    local ipv6_listen = uci:get("minigate", "global", "ipv6_listen") or "0"
    local client_ip = H.get_client_ip()
    local is_public = (client_ip ~= "" and not V.is_private_ip(client_ip))

    local prov_names = {}
    local providers_count = 0
    uci:foreach("minigate", "provider", function(s)
        providers_count = providers_count + 1
        prov_names[s[".name"]] = s.name or s[".name"]
    end)

    local notifiers_count = 0
    uci:foreach("minigate", "notifier", function()
        notifiers_count = notifiers_count + 1
    end)

    -- DDNS
    local dl = {}
    local ddns_enabled_count = 0
    local worst = nil
    uci:foreach("minigate", "ddns", function(s)
        local id = s[".name"]
        local st = ddns_state_for_section(id, s.domain)
        local status = st.status or "unknown"
        local on = s.enabled == "1"
        if on then ddns_enabled_count = ddns_enabled_count + 1 else status = "disabled" end
        dl[#dl + 1] = {
            id = id,
            name = id,
            enabled = on and "1" or "0",
            domain = s.domain or "",
            provider = s.provider or "",
            provider_name = prov_names[s.provider or ""] or "",
            record_type = s.record_type or (s.ip_version == "ipv6" and "aaaa" or (s.ip_version == "dual" and "dual" or "a")),
            ip_version = s.ip_version or "ipv4",
            status = status,
            status_msg = st.message or "",
            ip4 = st.ip or "",
            ip6 = st.ip6 or "",
            last_ip = st.ip or "",
            last_ip6 = st.ip6 or "",
            value = st.value or "",
            updated = st.updated or "",
            last_update = st.updated or "",
            next_sync = st.next or ""
        }
        if on and (worst == nil or (C.STATUS_RANK[status] or 2) > (C.STATUS_RANK[worst] or 2)) then
            worst = status
        end
    end)

    local certs = cert_list()
    local has_valid_cert = false
    for _, c in ipairs(certs) do
        if c.status == "valid" or c.status == "expiring" then has_valid_cert = true; break end
    end

    -- 反向代理
    local proxy_rules = {}
    local proxy_sites = {}
    local ports_seen, proxy_ports = {}, {}
    local wc_ports = {}
    uci:foreach("minigate", "proxy_wildcard", function(s)
        if s.enabled == "1" and s.domain then
            local base = (s.domain or ""):gsub("^%*%.", "")
            wc_ports[base] = {port = s.listen_port or "443", ssl = tostring(s.ssl or "0")}
        end
    end)
    uci:foreach("minigate", "subproxy", function(s)
        local parent = s.parent_domain or ""
        local prefix = s.prefix or ""
        local wc = wc_ports[parent]
        if prefix ~= "" and wc and (s.enabled or "1") == "1" then
            local rule = {
                id = s[".name"],
                name = prefix .. "." .. parent,
                enabled = "1",
                domain = prefix .. "." .. parent,
                target = (s.target_addr or "") .. ":" .. (s.target_port or "80"),
                target_scheme = "http",
                target_addr = s.target_addr or "",
                target_port = s.target_port or "80",
                listen_port = wc.port,
                ssl = wc.ssl,
                scheme = wc.ssl == "1" and "https" or "http",
                ipv6_listen = ipv6_listen
            }
            proxy_rules[#proxy_rules + 1] = rule
            proxy_sites[#proxy_sites + 1] = rule
            if not ports_seen[wc.port] then ports_seen[wc.port] = true; proxy_ports[#proxy_ports + 1] = wc.port end
        end
    end)
    uci:foreach("minigate", "proxy", function(s)
        local on = s.enabled == "1"
        local ssl_on = tostring(s.ssl or "1") == "1"
        local lport = tostring(s.listen_port or "443")
        local scheme = ssl_on and "https" or "http"
        local tscheme = s.target_scheme or "http"
        local tstr = (s.target_addr or "") .. ":" .. (s.target_port or "80")
        local mc = ssl_on and match_cert_from_list(certs, s.domain, s.cert_mode or "auto", s.cert_id) or nil
        local site = {
            id = s[".name"],
            name = s.name or s.domain or s[".name"],
            enabled = on and "1" or "0",
            domain = s.domain or "",
            listen_port = lport,
            ssl = ssl_on and "1" or "0",
            scheme = scheme,
            target = tstr,
            target_scheme = tscheme,
            target_addr = s.target_addr or "",
            target_port = tostring(s.target_port or "80"),
            access_mode = s.access_mode or "inherit",
            matched_cert = mc,
            ipv6_listen = ipv6_listen
        }
        proxy_sites[#proxy_sites + 1] = site
        if on and s.domain and s.target_addr then
            proxy_rules[#proxy_rules + 1] = {
                domain = s.domain,
                target = tstr,
                listen_port = lport,
                scheme = scheme,
                ipv6_listen = ipv6_listen
            }
            if not ports_seen[lport] then ports_seen[lport] = true; proxy_ports[#proxy_ports + 1] = lport end
        end
    end)
    table.sort(proxy_ports, function(a, b) return (tonumber(a) or 0) < (tonumber(b) or 0) end)

    local port_forwards_count = 0
    local port_forwards_total = 0
    uci:foreach("minigate", "port_forward", function(s)
        port_forwards_total = port_forwards_total + 1
        if s.enabled == "1" then
            port_forwards_count = port_forwards_count + 1
        end
    end)

    local proxy_state = read_state(C.PROXY_STATUS_FILE) or {}
    local acme_state = read_state(C.ACME_STATE_FILE) or {}
    local proxy_warnings = proxy_state.warnings or {}

    -- 登录防护摘要
    local lg_enabled = uci:get("minigate", "login_guard", "enabled") or "0"
    local lg_window = tonumber(uci:get("minigate", "login_guard", "window")) or 600
    local lg_running = is_lg_running()
    local banned_all = {}
    parse_ban_set(H.safe_exec("nft -j list set inet fw4 login_banned_v4 2>/dev/null"), banned_all)
    parse_ban_set(H.safe_exec("nft -j list set inet fw4 login_banned_v6 2>/dev/null"), banned_all)
    local lg_summary = {
        running = lg_running,
        enabled = lg_enabled,
        banned_count = #banned_all,
        failing_count = count_failing_ips(lg_window),
        today_bans = count_today_bans()
    }

    -- 聚合告警
    local alerts = {}
    if enabled == "1" and (#proxy_rules > 0 or port_forwards_count > 0) and not pr then
        alerts[#alerts + 1] = {level="err", module="proxy", title="反向代理未运行", message="已启用代理或端口转发规则但 Nginx 进程未运行", link="proxy"}
    end
    for _, w in ipairs(proxy_warnings) do
        alerts[#alerts + 1] = {level="warn", module="proxy", title="反向代理告警", message=w, link="proxy"}
    end
    for _, c in ipairs(certs) do
        if c.enabled == "1" then
            if c.status == "expired" then
                alerts[#alerts + 1] = {level="err", module="acme", title="证书已过期", message=(c.name .. " 已过期，请立即续期"), link="acme"}
            elseif c.status == "expiring" then
                alerts[#alerts + 1] = {level="warn", module="acme", title="证书即将到期", message=(c.name .. " 剩余 " .. tostring(c.days_left or 0) .. " 天"), link="acme"}
            elseif c.is_staging then
                alerts[#alerts + 1] = {level="warn", module="acme", title="测试证书生效中", message=(c.name .. " 为 Staging 测试证书，请签发正式证书"), link="acme"}
            elseif c.status == "error" then
                alerts[#alerts + 1] = {level="err", module="acme", title="证书签发失败", message=(c.name .. "：" .. (c.last_error ~= "" and c.last_error or "请查看证书日志")), link="acme"}
            end
        end
    end
    for _, d in ipairs(dl) do
        if d.enabled == "1" and (d.status == "error" or d.status == "partial") then
            alerts[#alerts + 1] = {level=(d.status == "error" and "err" or "warn"), module="ddns", title=("DDNS 同步异常：" .. d.domain), message=(d.status_msg ~= "" and d.status_msg or "同步失败"), link="ddns"}
        end
    end
    if lg_enabled == "1" and not lg_running then
        alerts[#alerts + 1] = {level="err", module="login_guard", title="登录防护未运行", message="登录防护已开启但守护进程未运行", link="login_guard"}
    end

    write_json({
        success = true,
        enabled = enabled,
        ipv6_listen = ipv6_listen,
        client_ip = client_ip,
        is_public_access = is_public,
        version = C.VERSION,
        ddns_running = (enabled == "1" and ddns_enabled_count > 0),
        ddns_status = worst or "",
        ddns_list = dl,
        ddns_records = dl,
        certs = certs,
        proxy_running = pr,
        proxy_check = proxy_state.result or "",
        proxy_message = proxy_state.message or "",
        proxy_time = proxy_state.time or "",
        proxy_warnings = proxy_warnings,
        proxy_ports = proxy_ports,
        proxy_sites = proxy_sites,
        proxy_rules = proxy_rules,
        port_forwards_count = port_forwards_count,
        port_forwards_total = port_forwards_total,
        login_guard = lg_summary,
        providers_count = providers_count,
        notifiers_count = notifiers_count,
        alerts = alerts,
        visitors = recent_access_entries(40),
        onboarding = {
            provider = (providers_count > 0),
            ddns = (#dl > 0),
            cert = has_valid_cert,
            proxy = (#proxy_sites > 0),
            login_guard = (lg_enabled == "1")
        },
        acme = {
            enabled = uci:get("minigate", "acme", "enabled") or "0",
            staging = uci:get("minigate", "acme", "staging") or "0",
            ca = uci:get("minigate", "acme", "ca") or "letsencrypt",
            result = acme_state.result or "",
            domain = acme_state.domain or "",
            message = acme_state.message or "",
            time = acme_state.time or ""
        }
    })
end

function action_global_toggle()
    if not ensure_post() then return end
    local p = read_payload()
    local flag = H.as_flag(p.enabled, "0")
    local uci = U.cursor()
    uci:set("minigate", "global", "enabled", flag)
    U.commit(uci)
    U.reload_service()
    write_json({
        success = true,
        enabled = flag,
        message = (flag == "1") and "MiniGate 服务已启用" or "MiniGate 服务已停用"
    })
end

function action_diagnostics()
    local fs = require "nixio.fs"
    local items = {}

    local ngv = H.trim(H.safe_exec("nginx -v 2>&1"))
    items[#items + 1] = {
        id = "nginx", name = "Nginx 引擎",
        status = (ngv ~= "" and ngv:lower():find("nginx", 1, true)) and "ok" or "err",
        detail = ngv ~= "" and ngv or "未检测到 nginx 可执行文件",
        fix = ngv ~= "" and "" or "执行 opkg update && opkg install nginx-ssl"
    }

    local has_stream = fs.access("/usr/lib/nginx/modules/ngx_stream_module.so")
        or (H.safe_exec("nginx -V 2>&1"):find("--with-stream", 1, true) ~= nil)
    items[#items + 1] = {
        id = "nginx_stream", name = "Nginx Stream 模块（同端口 308 跳转）",
        status = has_stream and "ok" or "warn",
        detail = has_stream and "已安装 ngx_stream_module" or "未安装 nginx-mod-stream，同端口 HTTP→HTTPS 跳转不可用",
        fix = has_stream and "" or "执行 opkg update && opkg install nginx-mod-stream"
    }

    local curl_v = H.trim(H.safe_exec("curl --version 2>/dev/null | head -n 1"))
    local ssl_v = H.trim(H.safe_exec("openssl version 2>/dev/null"))
    local deps_ok = (curl_v ~= "" and ssl_v ~= "")
    items[#items + 1] = {
        id = "deps", name = "核心依赖（curl / openssl）",
        status = deps_ok and "ok" or "err",
        detail = (curl_v ~= "" and curl_v or "缺少 curl") .. " | " .. (ssl_v ~= "" and ssl_v or "缺少 openssl"),
        fix = deps_ok and "" or "执行 opkg install curl openssl-util"
    }

    local crond_ok = (H.safe_exec("pidof crond 2>/dev/null || pgrep -x crond 2>/dev/null"):match("%d") ~= nil)
    items[#items + 1] = {
        id = "crond", name = "计划任务守护进程 (crond)",
        status = crond_ok and "ok" or "err",
        detail = crond_ok and "crond 正在运行" or "crond 未运行，DDNS 定时同步与证书自动续期不会触发",
        fix = crond_ok and "" or "前往「计划任务」页签一键启动，或执行 /etc/init.d/cron enable && /etc/init.d/cron start"
    }

    local wan4 = H.trim(H.safe_exec("ubus call network.interface.wan status 2>/dev/null | jsonfilter -e '@[\"ipv4-address\"][0].address' 2>/dev/null"))
    local wan4_st, wan4_det, wan4_fix = "warn", "未获取到 WAN 口 IPv4 地址", "如处于旁路由或双层 NAT 环境，请在 DDNS 中使用外部 URL 来源"
    if V.ipv4(wan4) then
        if V.is_private_ip(wan4) then
            wan4_st = "warn"
            wan4_det = "WAN IPv4 为内网/CGNAT 地址：" .. wan4 .. "（可能存在上级 NAT）"
            wan4_fix = "建议改用 IPv6 或在 DDNS 中使用外部 URL 探测公网 IP"
        else
            wan4_st = "ok"
            wan4_det = "公网 IPv4：" .. wan4
            wan4_fix = ""
        end
    end
    items[#items + 1] = {id = "wan_ip4", name = "WAN IPv4 / NAT 状态", status = wan4_st, detail = wan4_det, fix = wan4_fix}

    local wan6 = H.trim(H.safe_exec("ip -6 addr show scope global 2>/dev/null | awk '/inet6 [23]/ { sub(/\\/.*/, \"\", $2); print $2; exit }'"))
    items[#items + 1] = {
        id = "wan_ip6", name = "公网 IPv6 地址",
        status = V.ipv6(wan6) and "ok" or "warn",
        detail = V.ipv6(wan6) and ("已检测到公网 IPv6：" .. wan6) or "未检测到 2000::/3 公网 IPv6 地址",
        fix = V.ipv6(wan6) and "" or "如需 IPv6 公网访问，请确认光猫/运营商已下发 IPv6 前缀"
    }

    local now_y = tonumber(os.date("%Y")) or 0
    local ntp_ok = now_y >= 2024
    items[#items + 1] = {
        id = "ntp", name = "系统时间与时钟同步",
        status = ntp_ok and "ok" or "err",
        detail = "当前系统时间：" .. os.date("%Y-%m-%d %H:%M:%S"),
        fix = ntp_ok and "" or "系统时间异常会导致 HTTPS 证书校验与 API 签名失败，请开启 NTP 同步"
    }

    local val_raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh validate 2>/dev/null")
    local val = H.parse_json(val_raw)
    if type(val) == "table" and type(val.summary) == "table" then
        local errs = tonumber(val.summary.errors) or 0
        local warns = tonumber(val.summary.warnings) or 0
        local p_st = errs > 0 and "err" or (warns > 0 and "warn" or "ok")
        local detail = string.format("共 %d 条代理（启用 %d），错误 %d，警告 %d",
            tonumber(val.summary.total) or 0, tonumber(val.summary.enabled) or 0, errs, warns)
        if type(val.issues) == "table" and #val.issues > 0 then
            detail = detail .. "；首项：" .. tostring(val.issues[1].message or "")
        end
        items[#items + 1] = {
            id = "ports", name = "端口占用与代理配置预检",
            status = p_st, detail = detail,
            fix = p_st == "ok" and "" or "请前往「反向代理」页面查看告警或调整监听端口"
        }
    end

    local perm = H.trim(H.safe_exec("ls -ld " .. C.UCI_CONFIG_FILE .. " 2>/dev/null | awk '{print $1}'"))
    local perm_ok = (perm == "" or perm:sub(5, 10) == "------")
    items[#items + 1] = {
        id = "config_perm", name = "配置文件密钥权限",
        status = perm_ok and "ok" or "warn",
        detail = perm ~= "" and ("/etc/config/minigate 权限：" .. perm) or "配置文件尚未创建",
        fix = perm_ok and "" or "执行 chmod 600 /etc/config/minigate（任意一次保存也将自动修复）"
    }

    write_json({success = true, items = items})
end

function action_cron_status()
    local uci = U.cursor()
    local crond_running = (H.safe_exec("pidof crond 2>/dev/null || pgrep -x crond 2>/dev/null"):match("%d") ~= nil)
    local cron_text = H.read_file(C.CRON_FILE) or ""
    local ddns_sched = cron_text:match("([^\r\n]+/usr/lib/minigate/ddns%.sh[^\r\n]*)")
    local acme_sched = cron_text:match("([^\r\n]+/usr/lib/minigate/acme%.sh[^\r\n]*)")
    local trim_sched = cron_text:match("([^\r\n]+/usr/lib/minigate/proxy%.sh trim%-logs[^\r\n]*)")

    local last_ddns_time, last_ddns_status = "", "unknown"
    uci:foreach("minigate", "ddns", function(s)
        local st = ddns_state_for_section(s[".name"], s.domain)
        if st.updated and st.updated > last_ddns_time then
            last_ddns_time = st.updated
            last_ddns_status = st.status or "unknown"
        end
    end)

    local acme_st = read_state(C.ACME_STATE_FILE) or {}
    local proxy_st = read_state(C.PROXY_STATUS_FILE) or {}

    local function parse_cron_sched(line, fallback)
        if not line then return fallback end
        local a, b, c, d, e = line:match("^%s*(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)")
        if a and b and c and d and e then
            return a .. " " .. b .. " " .. c .. " " .. d .. " " .. e
        end
        return fallback
    end

    write_json({
        success = true,
        crond_running = crond_running,
        global_enabled = (uci:get("minigate", "global", "enabled") or "0") == "1",
        jobs = {
            {
                id = "ddns", name = "动态 DNS 定时同步",
                schedule = parse_cron_sched(ddns_sched, "*/5 * * * *"),
                scheduled = (ddns_sched ~= nil),
                last_run = last_ddns_time,
                last_status = last_ddns_status,
                command = "/bin/sh /usr/lib/minigate/ddns.sh"
            },
            {
                id = "acme", name = "SSL 证书每日续期检查",
                schedule = parse_cron_sched(acme_sched, "0 3 * * *"),
                scheduled = (acme_sched ~= nil),
                last_run = acme_st.time or "",
                last_status = acme_st.result or "idle",
                command = "/bin/sh /usr/lib/minigate/acme.sh renew"
            },
            {
                id = "trim_logs", name = "访问与运行日志轮转裁剪",
                schedule = parse_cron_sched(trim_sched, "*/10 * * * *"),
                scheduled = (trim_sched ~= nil),
                last_run = proxy_st.time or "",
                last_status = "ok",
                command = "/bin/sh /usr/lib/minigate/proxy.sh trim-logs"
            }
        }
    })
end

function action_cron_run()
    if not ensure_post() then return end
    local p = read_payload()
    local id = H.trim(p.id or "")
    local sys = require "luci.sys"
    if id == "ddns" then
        local ok = start_job("ddns-all", "/bin/sh /usr/lib/minigate/ddns.sh force")
        write_json({success = ok, job_name = "ddns-all", message = ok and "已触发 DDNS 全部同步" or "无法启动 DDNS 任务"})
    elseif id == "acme" then
        local ok = start_job("acme-renew", "/bin/sh /usr/lib/minigate/acme.sh renew")
        write_json({success = ok, job_name = "acme-renew", message = ok and "已触发证书续期检查" or "无法启动续期任务"})
    elseif id == "trim_logs" then
        local rc = sys.call("/bin/sh /usr/lib/minigate/proxy.sh trim-logs >/dev/null 2>&1")
        write_json({success = (rc == 0), message = (rc == 0) and "日志裁剪已完成" or "日志裁剪执行失败"})
    elseif id == "start_crond" then
        local rc = sys.call("/etc/init.d/cron enable >/dev/null 2>&1; /etc/init.d/cron restart >/dev/null 2>&1")
        write_json({success = (rc == 0), message = (rc == 0) and "crond 已启动并设为开机自启" or "启动 crond 失败"})
    else
        bad_request("无效的计划任务 ID")
    end
end

local SECRET_KEYS_SET = {
    api_token=true, access_key_id=true, access_key_secret=true,
    secret_id=true, secret_key=true, dp_id=true, dp_key=true,
    token=true, username=true, password=true,
    eab_hmac_key=true, secret=true, cf_api_token=true
}

local function export_uci_table(include_secrets)
    local uci = U.cursor()
    local sections = {}
    local raw_all = uci:get_all("minigate") or {}
    for sec, data in pairs(raw_all) do
        if type(data) == "table" then
            local copy = {}
            local stype = data[".type"]
            for k, v in pairs(data) do
                if k:sub(1, 1) ~= "." or k == ".type" then
                    if not include_secrets and (SECRET_KEYS_SET[k] or (stype == "notifier" and k == "url")) then
                        copy[k] = ""
                    else
                        copy[k] = v
                    end
                end
            end
            sections[sec] = copy
        end
    end
    return {
        app = "minigate",
        version = C.VERSION,
        schema_version = 2,
        exported_at = os.date("!%Y-%m-%dT%H:%M:%SZ"),
        include_secrets = include_secrets,
        sections = sections
    }
end

function action_backup_export()
    local mode = H.trim(luci.http.formvalue("mode") or "json")
    local inc = H.as_bool(luci.http.formvalue("include_secrets"))
    local stamp = os.date("%Y%m%d-%H%M%S")

    if mode == "tar" then
        local tmp_tar = H.make_secure_temp("backup-tar")
        if not tmp_tar then
            bad_request("无法创建临时备份文件")
            return
        end
        local sys = require "luci.sys"
        local cmd = "tar -czf " .. shellquote(tmp_tar) .. " -C / etc/config/minigate"
        if H.safe_exec("[ -d /etc/minigate ] && echo 1") ~= "" then
            cmd = cmd .. " etc/minigate"
        end
        local rc = sys.call(cmd .. " 2>/dev/null")
        local bin = (rc == 0) and H.read_file(tmp_tar) or nil
        os.remove(tmp_tar)
        if not bin then
            bad_request("生成备份压缩包失败")
            return
        end
        luci.http.header("Content-Disposition", 'attachment; filename="minigate-backup-' .. stamp .. '.tar.gz"')
        luci.http.prepare_content("application/gzip")
        luci.http.write(bin)
        return
    end

    local payload = export_uci_table(inc)
    local body = H.stringify_json(payload, true)
    luci.http.header("Content-Disposition", 'attachment; filename="minigate-config-' .. stamp .. '.json"')
    luci.http.prepare_content("application/json; charset=utf-8")
    luci.http.write(body)
end

function action_backup_import()
    if not ensure_post() then return end
    local p = read_payload()
    local dry_run = H.as_bool(p.dry_run)
    local content = p.content
    local parsed
    if type(content) == "table" then
        parsed = content
    elseif type(content) == "string" then
        if #content == 0 or #content > C.MAX_IMPORT_BYTES then
            bad_request("备份内容为空或超过 512KB 限制")
            return
        end
        parsed = H.parse_json(content)
    end
    if type(parsed) ~= "table" or type(parsed.sections) ~= "table" then
        bad_request("无效的 MiniGate JSON 备份格式（缺少 sections 字段）")
        return
    end

    local allowed_types = {
        global=true, acme=true, login_guard=true, provider=true,
        notifier=true, ddns=true, cert=true, proxy=true, proxy_location=true,
        port_forward=true, listener=true
    }
    local counts = {provider=0, notifier=0, ddns=0, cert=0, proxy=0, proxy_location=0, port_forward=0, listener=0}
    local warnings = {}
    for sec, data in pairs(parsed.sections) do
        if not V.id(sec) or type(data) ~= "table" then
            bad_request("备份包含非法配置节名称：" .. tostring(sec))
            return
        end
        local stype = data[".type"]
        if not allowed_types[stype] then
            bad_request("备份包含不支持的配置类型：" .. tostring(stype))
            return
        end
        if counts[stype] ~= nil then counts[stype] = counts[stype] + 1 end
        if parsed.include_secrets == false and (stype == "provider" or stype == "notifier") then
            warnings[#warnings + 1] = "不含密钥备份：若目标配置中已存在同名 " .. sec .. " 将保留原密钥，否则需导入后补填"
        end
    end

    if dry_run then
        write_json({
            success = true,
            dry_run = true,
            version = parsed.version or "",
            include_secrets = parsed.include_secrets and true or false,
            counts = counts,
            warnings = warnings,
            message = "校验通过，可以执行恢复"
        })
        return
    end

    -- 原子备份当前 UCI 配置，失败回滚
    local bak = H.make_secure_temp("import-bak")
    local orig = H.read_file(C.UCI_CONFIG_FILE) or ""
    if bak then H.write_file(bak, orig) end

    local uci = U.cursor()
    local existing_secrets = {}
    local cur_all = uci:get_all("minigate") or {}
    for sec, data in pairs(cur_all) do
        if type(data) == "table" then
            existing_secrets[sec] = {}
            for k, v in pairs(data) do
                if SECRET_KEYS_SET[k] or (data[".type"] == "notifier" and k == "url") then
                    existing_secrets[sec][k] = v
                end
            end
        end
    end

    -- 清空旧动态节后写入备份节
    for sec, data in pairs(cur_all) do
        local stype = type(data) == "table" and data[".type"] or nil
        if stype and stype ~= "global" and stype ~= "acme" and stype ~= "login_guard" then
            uci:delete("minigate", sec)
        end
    end

    for sec, data in pairs(parsed.sections) do
        local stype = data[".type"]
        uci:section("minigate", stype, sec)
        for k, v in pairs(data) do
            if k:sub(1, 1) ~= "." and V.id(k) then
                local is_sec_field = SECRET_KEYS_SET[k] or (stype == "notifier" and k == "url")
                if is_sec_field and (v == "" or v == nil) and existing_secrets[sec] and existing_secrets[sec][k] then
                    uci:set("minigate", sec, k, existing_secrets[sec][k])
                elseif type(v) == "table" then
                    U.set_list(uci, sec, k, H.to_list(v, false))
                elseif v ~= nil and tostring(v) ~= "" then
                    uci:set("minigate", sec, k, tostring(v))
                end
            end
        end
    end
    uci:set("minigate", "global", "schema_version", "2")
    U.commit(uci)

    -- 若启用服务且有反代或端口转发规则，先做配置测试，失败回滚
    if uci:get("minigate", "global", "enabled") == "1" and (counts.proxy > 0 or counts.port_forward > 0 or counts.listener > 0) then
        local t_raw = H.safe_exec("/bin/sh /usr/lib/minigate/proxy.sh test 2>/dev/null")
        local t_res = H.parse_json(t_raw)
        if type(t_res) == "table" and t_res.ok == false then
            if bak then
                H.write_file(C.UCI_CONFIG_FILE, H.read_file(bak) or orig)
                local sys = require "luci.sys"
                sys.call("chmod 600 " .. C.UCI_CONFIG_FILE .. " 2>/dev/null")
                os.remove(bak)
            end
            bad_request("导入后的反代配置校验失败，已自动回滚：" .. tostring(t_res.message or ""))
            return
        end
    end
    if bak then os.remove(bak) end

    U.reload_service()
    write_json({
        success = true,
        counts = counts,
        warnings = warnings,
        message = "配置已恢复并重新加载"
    })
end

-- ============== 归属地（兼容 geo_lookup 与 ip_geo） ==============

local function prune_geo_cache()
    local sys = require "luci.sys"
    local count = tonumber((sys.exec("ls " .. C.GEO_CACHE_DIR .. " 2>/dev/null | wc -l") or ""):match("%d+") or "0") or 0
    if count > C.GEO_CACHE_MAX then
        sys.call("cd " .. C.GEO_CACHE_DIR .. " && ls -tr | head -n 100 | xargs rm -f -- 2>/dev/null")
    end
end

local function json_field(raw, key)
    return raw:match('"' .. key .. '"%s*:%s*"([^"]*)"') or ""
end

local function find_province_code(geo_str)
    if not geo_str or geo_str == "" then return "", "" end
    local fh = io.open(C.GEO_REGIONS_FILE, "r")
    if not fh then return "", "" end
    for line in fh:lines() do
        local code, name = line:match("^(%d+)%s+(.+)$")
        if code and name then
            local short = name:gsub("省$", ""):gsub("市$", ""):gsub("自治区$", "")
            if geo_str:find(name, 1, true) or (#short >= 4 and geo_str:find(short, 1, true)) then
                fh:close()
                return name, code
            end
        end
    end
    fh:close()
    return "", ""
end

function action_geo_lookup()
    local sys = require "luci.sys"
    local fs = require "nixio.fs"
    local ip = H.trim(luci.http.formvalue("ip") or "")
    if #ip > 39 or not ip:match("^[%d%.%:a-fA-F]+$") then
        write_json({ip = ip, geo = "无效IP", location = "无效IP", province = "", province_code = ""})
        return
    end
    if V.is_private_ip(ip) then
        write_json({ip = ip, geo = "局域网", location = "局域网", province = "", province_code = ""})
        return
    end

    local cache_file = C.GEO_CACHE_DIR .. "/" .. ip:gsub("[^%w%.%-_:]", "_")
    fs.mkdirr(C.GEO_CACHE_DIR)
    local cached = fs.readfile(cache_file)
    if cached and cached ~= "" then
        local g = cached:gsub("%s+$", "")
        local prov, pcode = find_province_code(g)
        write_json({ip = ip, geo = g, location = g, province = prov, province_code = pcode})
        return
    end

    -- 优先离线省级地址库
    local geo = (sys.exec("/bin/sh /usr/lib/minigate/geo_lookup.sh " .. shellquote(ip) .. " 2>/dev/null") or ""):gsub("%s+$", "")
    if geo == "" then geo = nil end

    if not geo then
        local raw = sys.exec("curl -s --proto '=https' --connect-timeout 1 --max-time 2 " .. shellquote("https://ip9.com.cn/get?ip=" .. ip) .. " 2>/dev/null") or ""
        local loc = (json_field(raw, "country") .. json_field(raw, "prov") .. json_field(raw, "city")):gsub("中国", "")
        local isp = json_field(raw, "isp")
        if isp ~= "" then loc = loc .. " " .. isp end
        loc = H.trim(loc)
        if loc ~= "" then geo = loc end
    end

    if not geo then
        local raw = sys.exec("curl -s --proto '=https' --connect-timeout 1 --max-time 2 " .. shellquote("https://whois.pconline.com.cn/ipJson.jsp?ip=" .. ip .. "&json=true") .. " 2>/dev/null | iconv -f gbk -t utf-8 2>/dev/null") or ""
        local addr = json_field(raw, "addr")
        if addr ~= "" then geo = H.trim(addr:gsub("%s+", " ")) end
    end

    local final_geo = geo or "未知"
    fs.writefile(cache_file, final_geo)
    prune_geo_cache()
    local prov, pcode = find_province_code(final_geo)
    write_json({ip = ip, geo = final_geo, location = final_geo, province = prov, province_code = pcode})
end


ctx.is_nginx_running = is_nginx_running
ctx.is_lg_running = is_lg_running
ctx.parse_ban_set = parse_ban_set
ctx.read_ban_meta = read_ban_meta
ctx.classify_access_outcome = classify_access_outcome
