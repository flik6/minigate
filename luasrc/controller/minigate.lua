module("luci.controller.minigate", package.seeall)

CURRENT_VERSION = "2026.10.29"

local C = {
    VERSION = CURRENT_VERSION,
    RUN_DIR = "/var/run/minigate",
    JOB_DIR = "/var/run/minigate/jobs",
    DDNS_STATE_DIR = "/var/run/minigate/ddns",
    CERT_STATE_DIR = "/var/run/minigate/certs",
    ACME_STATE_FILE = "/var/run/minigate/acme.state",
    PROXY_STATUS_FILE = "/var/run/minigate/proxy.status",
    PF_STATE_FILE = "/var/run/minigate/pf.state",
    CERTS_CACHE_FILE = "/var/run/minigate/certs.cache",
    LAN_DOMAINS_FILE = "/var/run/minigate/lan_domains.list",
    LAN_HOSTS_FILE = "/tmp/hosts/minigate-lan",
    ZONES_DIR = "/var/run/minigate/zones",
    CERT_DIR = "/etc/minigate/certs",
    ACME_BIN = "/etc/minigate/acme/data/acme.sh",
    ACME_DNSAPI_DIR = "/etc/minigate/acme/data/dnsapi",
    AUTH_DIR = "/etc/minigate/nginx/auth",
    CUSTOM_DIR = "/etc/minigate/nginx/custom",
    GEO_CACHE_DIR = "/tmp/minigate-geo-cache",
    GEO_CACHE_MAX = 500,
    GEO_REGIONS_FILE = "/usr/lib/minigate/geo/regions.txt",
    UCI_CONFIG_FILE = "/etc/config/minigate",
    BANS_FILE = "/etc/minigate/login-guard/bans.txt",
    COUNTER_DIR = "/var/run/minigate/login-guard/counters",
    NGINX_PID_FILE = "/var/run/minigate-nginx.pid",
    CRON_FILE = "/etc/crontabs/root",
    MAX_PEM_BYTES = 65536,
    MAX_EXTRA_CONF_BYTES = 16384,
    MAX_IMPORT_BYTES = 524288,
    MONTHS = {Jan=1, Feb=2, Mar=3, Apr=4, May=5, Jun=6, Jul=7, Aug=8, Sep=9, Oct=10, Nov=11, Dec=12},
    STATUS_RANK = {error=4, partial=3, unknown=2, stopped=1, ok=0},
    PROVIDER_TYPES = {
        cloudflare = {label="Cloudflare", capabilities={"ddns", "ssl"}},
        aliyun = {label="阿里云 DNS", capabilities={"ddns", "ssl"}},
        dnspod = {label="腾讯云 DNSPod", capabilities={"ddns", "ssl"}},
        duckdns = {label="DuckDNS", capabilities={"ddns", "ssl"}},
        webhook = {label="自定义 Webhook", capabilities={"ddns"}}
    },
    PROVIDER_SECRETS = {
        "api_token", "access_key_id", "access_key_secret",
        "secret_id", "secret_key", "dp_id", "dp_key",
        "token", "username", "password"
    },
    NOTIFIER_TYPES = {
        feishu=true, dingtalk=true, wecom=true,
        telegram=true, bark=true, serverchan=true, custom=true
    },
    NOTIFY_EVENTS = {
        ddns_ip_changed=true, ddns_failed=true, ddns_recovered=true,
        cert_expiring=true, cert_renewed=true, cert_renew_failed=true,
        cert_recovered=true, lg_ip_banned=true, all=true
    },
    LOG_FILES = {
        ddns = {label="DDNS", path="/var/log/minigate-ddns.log"},
        acme = {label="证书", path="/var/log/minigate-acme.log"},
        proxy = {label="反代", path="/var/log/minigate-proxy.log"},
        nginx = {label="Nginx", path="/var/log/minigate-nginx-error.log"},
        login_guard = {label="登录防护", path="/var/log/minigate-login-guard.log"},
        update = {label="更新", path="/var/log/minigate-update.log"}
    },
    LOG_ORDER = {"ddns", "acme", "proxy", "nginx", "login_guard", "update"},
    LOG_SOURCES_LEGACY = {
        ddns = {{"DDNS", "/var/log/minigate-ddns.log"}},
        acme = {{"证书", "/var/log/minigate-acme.log"}},
        proxy = {{"反代", "/var/log/minigate-proxy.log"}, {"Nginx", "/var/log/minigate-nginx-error.log"}},
        nginx = {{"Nginx", "/var/log/minigate-nginx-error.log"}},
        login_guard = {{"登录防护", "/var/log/minigate-login-guard.log"}},
        update = {{"更新", "/var/log/minigate-update.log"}}
    }
}

-- ============== 基础工具与安全校验 ==============

local H = {}
local V = {}
local U = {}

local function shellquote(value)
    value = tostring(value or "")
    return "'" .. value:gsub("'", "'\"'\"'") .. "'"
end

local function write_json(data)
    luci.http.prepare_content("application/json")
    luci.http.write_json(data)
end

local function bad_request(message, extra)
    luci.http.status(400, "Bad Request")
    local data = extra or {}
    data.success = false
    data.message = message
    write_json(data)
end

local function ensure_post()
    if luci and luci.http and luci.http.getenv then
        local method = luci.http.getenv("REQUEST_METHOD")
        if method and method ~= "" and method ~= "POST" then
            luci.http.status(405, "Method Not Allowed")
            write_json({success = false, message = "仅支持 POST 请求"})
            return false
        end
    end
    return true
end

function H.trim(v)
    return (tostring(v or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

function H.as_bool(v)
    if v == true or v == 1 or v == "1" or v == "true" or v == "yes" or v == "on" then
        return true
    end
    return false
end

function H.as_flag(v, default_val)
    if v == nil then return default_val or "0" end
    return H.as_bool(v) and "1" or "0"
end

function H.to_list(v, split_ws)
    local out = {}
    if type(v) == "table" then
        for _, item in ipairs(v) do
            local s = H.trim(item)
            if s ~= "" then out[#out + 1] = s end
        end
    elseif type(v) == "string" then
        if split_ws then
            for tok in v:gmatch("[^%s,;]+") do
                local s = H.trim(tok)
                if s ~= "" then out[#out + 1] = s end
            end
        else
            for line in v:gmatch("[^\r\n]+") do
                local s = H.trim(line)
                if s ~= "" then out[#out + 1] = s end
            end
        end
    end
    return out
end

function H.parse_json(raw)
    if type(raw) ~= "string" or raw == "" then return nil end
    local ok_req, jsonc = pcall(require, "luci.jsonc")
    if not ok_req or not jsonc then return nil end
    local ok, data = pcall(jsonc.parse, raw)
    if ok and type(data) == "table" then return data end
    return nil
end

function H.stringify_json(tbl, pretty)
    local ok_req, jsonc = pcall(require, "luci.jsonc")
    if ok_req and jsonc and jsonc.stringify then
        return jsonc.stringify(tbl, pretty and true or false)
    end
    return "{}"
end

-- 优先解析 payload JSON，回退至普通 formvalue 兼容旧调用与单测桩
local function read_payload()
    if not (luci and luci.http and luci.http.formvalue) then return {} end
    local raw_payload = luci.http.formvalue("payload")
    if type(raw_payload) == "string" and raw_payload ~= "" then
        local parsed = H.parse_json(raw_payload)
        if type(parsed) == "table" then return parsed end
    end
    local ok, all = pcall(luci.http.formvalue)
    if ok and type(all) == "table" then
        return all
    end
    return setmetatable({}, {
        __index = function(_, key)
            return luci.http.formvalue(key)
        end
    })
end

function H.get_client_ip()
    if not (luci and luci.http and luci.http.getenv) then return "" end
    local ip = H.trim(luci.http.getenv("REMOTE_ADDR") or "")
    ip = ip:gsub("^::ffff:", "")
    return ip
end

function H.safe_exec(cmd)
    local sys = require "luci.sys"
    return sys.exec(cmd) or ""
end

function H.run_capture(cmd)
    local handle = io.popen(cmd .. " 2>&1; printf '\\n__MG_RC__%d' $?")
    if not handle then return "", 1 end
    local raw = handle:read("*a") or ""
    handle:close()
    local body, rc = raw:match("^(.*)\n__MG_RC__(%d+)%s*$")
    if not rc then
        rc = raw:match("^__MG_RC__(%d+)%s*$")
        body = ""
    end
    return body or raw, tonumber(rc) or 1
end

function H.make_secure_temp(prefix)
    local safe = (prefix or "tmp"):gsub("[^%w_%-]", "")
    local path = H.trim(H.safe_exec("umask 077 && mktemp /tmp/minigate-" .. safe .. ".XXXXXX 2>/dev/null"))
    if path == "" or not path:match("^/tmp/minigate%-") then return nil end
    return path
end

function H.mask_secret(val)
    local s = tostring(val or "")
    if s == "" then return "" end
    if #s <= 4 then return "****" end
    if #s <= 8 then return s:sub(1, 2) .. "****" end
    return s:sub(1, 4) .. "****" .. s:sub(-4)
end

function H.mask_url(url)
    local s = tostring(url or "")
    if s == "" then return "" end
    local scheme, host, rest = s:match("^(https?://)([^/]+)(.*)$")
    if not scheme then return H.mask_secret(s) end
    if #rest <= 8 then
        return scheme .. host .. "/****"
    end
    local seg = rest:match("^(/[^/%?]+)") or ""
    if #seg > 16 then seg = seg:sub(1, 16) end
    return scheme .. host .. seg .. "/****" .. s:sub(-4)
end

function H.read_file(path)
    local fh = io.open(path, "rb")
    if not fh then return nil end
    local data = fh:read("*a")
    fh:close()
    return data
end

function H.write_file(path, content)
    local fh = io.open(path, "wb")
    if not fh then return false end
    fh:write(content or "")
    fh:close()
    return true
end

-- 严格校验工具
function V.id(val)
    return type(val) == "string" and #val >= 1 and #val <= 64 and val:match("^[%w_]+$") ~= nil
end

function V.job_name(val)
    return type(val) == "string" and #val >= 1 and #val <= 64 and val:match("^[%w_%-]+$") ~= nil
end

function V.ipv4(ip)
    if type(ip) ~= "string" then return false end
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return false end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    return a <= 255 and b <= 255 and c <= 255 and d <= 255
end

function V.ipv6(ip)
    if type(ip) ~= "string" or #ip > 39 then return false end
    if not ip:match("^[%x:]+$") then return false end
    local _, colons = ip:gsub(":", "")
    if colons < 2 or ip:find(":::", 1, true) then return false end
    local _, doubles = ip:gsub("::", "")
    if doubles > 1 then return false end
    return true
end

function V.ip(ip)
    return V.ipv4(ip) or V.ipv6(ip)
end

function V.is_private_ip(ip)
    if not ip or ip == "" then return true end
    if V.ipv4(ip) then
        local a, b = ip:match("^(%d+)%.(%d+)%.")
        a, b = tonumber(a), tonumber(b)
        if a == 0 or a == 10 or a == 127 or a >= 224 then return true end
        if a == 100 and b >= 64 and b <= 127 then return true end
        if a == 169 and b == 254 then return true end
        if a == 172 and b >= 16 and b <= 31 then return true end
        if a == 192 and b == 168 then return true end
        if a == 198 and (b == 18 or b == 19) then return true end
        return false
    end
    if V.ipv6(ip) then
        local lo = ip:lower()
        if lo == "::1" or lo == "::" then return true end
        if lo:match("^fe[89ab]") or lo:match("^fc") or lo:match("^fd") then return true end
        if lo:match("^[23][%x]*:") then return false end
        return true
    end
    return false
end

function V.cidr(val)
    if type(val) ~= "string" or val == "" or #val > 44 then return false end
    local addr, bits = val:match("^([^/]+)/(%d+)$")
    if not addr then return V.ip(val) end
    local n = tonumber(bits)
    if not n then return false end
    if V.ipv4(addr) then return n >= 0 and n <= 32 end
    if V.ipv6(addr) then return n >= 0 and n <= 128 end
    return false
end

function V.domain(d, allow_wildcard)
    if type(d) ~= "string" or #d < 3 or #d > 253 then return false end
    local check = d
    if d:sub(1, 2) == "*." then
        if not allow_wildcard then return false end
        check = d:sub(3)
    end
    if not check:find(".", 1, true) then return false end
    if check:sub(1, 1) == "." or check:sub(-1) == "." or check:find("..", 1, true) then return false end
    for label in check:gmatch("[^%.]+") do
        if #label > 63 then return false end
        if not (label:match("^[%w]$") or label:match("^[%w][%w%-]*[%w]$")) then
            return false
        end
    end
    return true
end

function V.host(h)
    if type(h) ~= "string" or #h == 0 or #h > 253 then return false end
    if V.ip(h) then return true end
    if h:match("[%s;{}\"'`$\\]") then return false end
    return h:match("^[%w][%w%.%-]*[%w]$") ~= nil or h:match("^[%w]$") ~= nil
end

function V.port(p)
    local n = tonumber(p)
    return n ~= nil and math.floor(n) == n and n >= 1 and n <= 65535
end

function V.url(u)
    if type(u) ~= "string" or #u == 0 or #u > 1024 then return false end
    if u:match("[%s%c]") then return false end
    return u:match("^https?://[^/]+") ~= nil
end

function V.email(e)
    if type(e) ~= "string" or #e > 254 then return false end
    if e == "" then return true end
    return e:match("^[%w%.%_%+%-%~]+@[%w%.%-]+%.[%a][%a]+$") ~= nil
end

function V.header_line(h)
    if type(h) ~= "string" or #h == 0 or #h > 512 then return false end
    if h:match("[\r\n;{}]") then return false end
    return h:match("^[A-Za-z0-9_%-]+:%s*[^%c]+$") ~= nil
end

function V.no_ctrl(s, max_len)
    if type(s) ~= "string" then return false end
    if max_len and #s > max_len then return false end
    return s:match("[\r\n%z]") == nil
end

function V.is_acme_challenge(d)
    local lo = tostring(d or ""):lower()
    return lo == "_acme-challenge" or lo:sub(1, 16) == "_acme-challenge." or lo:find("._acme-challenge.", 1, true) ~= nil
end

-- IPv4/IPv6 CIDR 包含判断（用于防自锁白名单提示）
local function ipv4_to_num(ip)
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end

local function ipv6_expand(ip)
    local lo = ip:lower()
    local left_s, right_s = lo:match("^(.*)::(.*)$")
    local parts = {}
    if left_s then
        local left, right = {}, {}
        for g in left_s:gmatch("[^:]+") do left[#left + 1] = g end
        for g in right_s:gmatch("[^:]+") do right[#right + 1] = g end
        local missing = 8 - #left - #right
        if missing < 0 then return nil end
        for _, g in ipairs(left) do parts[#parts + 1] = string.rep("0", 4 - #g) .. g end
        for _ = 1, missing do parts[#parts + 1] = "0000" end
        for _, g in ipairs(right) do parts[#parts + 1] = string.rep("0", 4 - #g) .. g end
    else
        for g in lo:gmatch("[^:]+") do parts[#parts + 1] = string.rep("0", 4 - #g) .. g end
        if #parts ~= 8 then return nil end
    end
    return table.concat(parts)
end

function V.cidr_match(ip, cidr)
    if not ip or not cidr or ip == "" or cidr == "" then return false end
    local net, bits = cidr:match("^([^/]+)/(%d+)$")
    if not net then
        if V.ipv4(ip) and V.ipv4(cidr) then return ip == cidr end
        if V.ipv6(ip) and V.ipv6(cidr) then return ipv6_expand(ip) == ipv6_expand(cidr) end
        return false
    end
    bits = tonumber(bits)
    if V.ipv4(ip) and V.ipv4(net) then
        local a, b = ipv4_to_num(ip), ipv4_to_num(net)
        if not a or not b then return false end
        if bits == 0 then return true end
        local div = 2 ^ (32 - bits)
        return math.floor(a / div) == math.floor(b / div)
    elseif V.ipv6(ip) and V.ipv6(net) then
        local a, b = ipv6_expand(ip), ipv6_expand(net)
        if not a or not b then return false end
        local full = math.floor(bits / 4)
        if a:sub(1, full) ~= b:sub(1, full) then return false end
        local rem = bits - full * 4
        if rem == 0 then return true end
        local div = 2 ^ (4 - rem)
        local ha = tonumber(a:sub(full + 1, full + 1), 16)
        local hb = tonumber(b:sub(full + 1, full + 1), 16)
        return math.floor(ha / div) == math.floor(hb / div)
    end
    return false
end

-- UCI 辅助函数
function U.cursor()
    return require("luci.model.uci").cursor()
end

function U.commit(uci)
    uci:commit("minigate")
    local ok_fs, fs = pcall(require, "nixio.fs")
    if ok_fs and fs and fs.chmod then
        pcall(fs.chmod, C.UCI_CONFIG_FILE, 384)
    end
    local sys = require "luci.sys"
    sys.call("chmod 600 " .. C.UCI_CONFIG_FILE .. " 2>/dev/null")
end

function U.get_list(uci, sec, opt, split_ws)
    local val
    if uci.get_list then
        local ok, res = pcall(uci.get_list, uci, "minigate", sec, opt)
        if ok and type(res) == "table" and #res > 0 then
            if split_ws then
                local flat = {}
                for _, item in ipairs(res) do
                    for tok in tostring(item):gmatch("[^%s,]+") do
                        if tok ~= "" then flat[#flat + 1] = tok end
                    end
                end
                return flat
            end
            return res
        end
    end
    val = uci:get("minigate", sec, opt)
    if type(val) == "table" then return val end
    if type(val) == "string" and val ~= "" then
        if split_ws then
            local out = {}
            for tok in val:gmatch("[^%s,]+") do out[#out + 1] = tok end
            return out
        end
        return {val}
    end
    return {}
end

function U.set_list(uci, sec, opt, arr)
    if type(arr) == "table" and #arr > 0 then
        uci:set_list("minigate", sec, opt, arr)
    else
        uci:delete("minigate", sec, opt)
    end
end

function U.set_opt(uci, sec, opt, val)
    if val ~= nil and tostring(val) ~= "" then
        uci:set("minigate", sec, opt, tostring(val))
    else
        uci:delete("minigate", sec, opt)
    end
end

function U.next_id(uci, prefix)
    local i = 1
    while i < 10000 do
        local cand = prefix .. "_" .. tostring(i)
        if not uci:get("minigate", cand) then return cand end
        i = i + 1
    end
    return prefix .. "_" .. tostring(os.time())
end

function U.next_hex_id(uci, prefix)
    for _ = 1, 32 do
        local hex = nil
        local fh = io.open("/dev/urandom", "rb")
        if fh then
            local bytes = fh:read(4)
            fh:close()
            if bytes and #bytes == 4 then
                local b1, b2, b3, b4 = bytes:byte(1, 4)
                hex = string.format("%02x%02x%02x%02x", b1, b2, b3, b4)
            end
        end
        if not hex then
            hex = string.format("%08x", (os.time() * 2654435761 + math.random(0, 65535)) % 4294967296)
        end
        local cand = prefix .. "_" .. hex
        if not uci:get("minigate", cand) then return cand end
    end
    return U.next_id(uci, prefix)
end

function U.reload_proxy()
    local sys = require "luci.sys"
    local rc = sys.call("/bin/sh /usr/lib/minigate/proxy.sh reload >/dev/null 2>&1")
    local st = read_state(C.PROXY_STATUS_FILE) or {}
    local ok = (rc == 0) and (st.result ~= "error")
    return ok, st.message or (ok and "配置已生效" or "反向代理重载失败"), st.warnings or {}
end

function U.reload_service()
    local sys = require "luci.sys"
    return sys.call("/etc/init.d/minigate reload >/dev/null 2>&1") == 0
end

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

-- ============== 路由注册（7-Tab + 全量 v2 API + 旧路由兼容） ==============

function index()
    entry({"admin","services","minigate"}, alias("admin","services","minigate","general"), "MiniGate", 60).dependent = false
    entry({"admin","services","minigate","general"}, template("minigate/overview"), "总览", 10)
    entry({"admin","services","minigate","provider"}, template("minigate/provider"), "服务商", 15)
    entry({"admin","services","minigate","ddns"}, template("minigate/ddns"), "动态 DNS", 20)
    entry({"admin","services","minigate","acme"}, template("minigate/acme"), "SSL 证书", 30)
    entry({"admin","services","minigate","proxy"}, template("minigate/proxy"), "反向代理", 40)
    entry({"admin","services","minigate","login_guard"}, template("minigate/login_guard"), "登录防护", 45)
    entry({"admin","services","minigate","log"}, template("minigate/log"), "日志", 50)

    -- 1. 总览 / 全局 / 运维 / 后台任务 / 归属地 / 更新卸载
    entry({"admin","services","minigate","status"}, call("action_status")).leaf = true
    entry({"admin","services","minigate","global_toggle"}, post("action_global_toggle")).leaf = true
    entry({"admin","services","minigate","diagnostics"}, call("action_diagnostics")).leaf = true
    entry({"admin","services","minigate","cron_status"}, call("action_cron_status")).leaf = true
    entry({"admin","services","minigate","cron_run"}, post("action_cron_run")).leaf = true
    entry({"admin","services","minigate","backup_export"}, call("action_backup_export")).leaf = true
    entry({"admin","services","minigate","backup_import"}, post("action_backup_import")).leaf = true
    entry({"admin","services","minigate","job_status"}, call("action_job_status")).leaf = true
    entry({"admin","services","minigate","job_cancel"}, post("action_job_cancel")).leaf = true
    entry({"admin","services","minigate","ip_geo"}, call("action_geo_lookup")).leaf = true
    entry({"admin","services","minigate","geo_lookup"}, call("action_geo_lookup")).leaf = true
    entry({"admin","services","minigate","update_status"}, call("action_update_status")).leaf = true
    entry({"admin","services","minigate","update_auto"}, call("action_update_auto")).leaf = true
    entry({"admin","services","minigate","update_check"}, post("action_update_check")).leaf = true
    entry({"admin","services","minigate","update_install"}, post("action_update_apply")).leaf = true
    entry({"admin","services","minigate","update_apply"}, post("action_update_apply")).leaf = true
    entry({"admin","services","minigate","uninstall"}, post("action_uninstall")).leaf = true

    -- 2. 服务商 & 事件通知 Webhook
    entry({"admin","services","minigate","provider_list"}, call("action_provider_list")).leaf = true
    entry({"admin","services","minigate","provider_save"}, post("action_provider_save")).leaf = true
    entry({"admin","services","minigate","provider_delete"}, post("action_provider_delete")).leaf = true
    entry({"admin","services","minigate","provider_test"}, post("action_provider_test")).leaf = true
    entry({"admin","services","minigate","provider_domains"}, call("action_provider_domains")).leaf = true
    entry({"admin","services","minigate","notifier_list"}, call("action_notifier_list")).leaf = true
    entry({"admin","services","minigate","notifier_save"}, post("action_notifier_save")).leaf = true
    entry({"admin","services","minigate","notifier_delete"}, post("action_notifier_delete")).leaf = true
    entry({"admin","services","minigate","notifier_test"}, post("action_notifier_test")).leaf = true

    -- 3. 动态 DNS
    entry({"admin","services","minigate","ddns_list"}, call("action_ddns_list")).leaf = true
    entry({"admin","services","minigate","ddns_save"}, post("action_ddns_save")).leaf = true
    entry({"admin","services","minigate","ddns_toggle"}, post("action_ddns_toggle")).leaf = true
    entry({"admin","services","minigate","ddns_delete"}, post("action_ddns_delete")).leaf = true
    entry({"admin","services","minigate","ddns_probe"}, post("action_ddns_probe")).leaf = true
    entry({"admin","services","minigate","ddns_sync"}, post("action_ddns_sync")).leaf = true
    entry({"admin","services","minigate","ddns_job"}, call("action_ddns_job")).leaf = true
    entry({"admin","services","minigate","ddns_history"}, call("action_ddns_history")).leaf = true

    -- 4. SSL 证书 & ACME
    entry({"admin","services","minigate","cert_list"}, call("action_cert_list")).leaf = true
    entry({"admin","services","minigate","cert_save"}, post("action_cert_save")).leaf = true
    entry({"admin","services","minigate","cert_upload"}, post("action_cert_upload")).leaf = true
    entry({"admin","services","minigate","cert_delete"}, post("action_cert_delete")).leaf = true
    entry({"admin","services","minigate","cert_issue"}, post("action_cert_issue")).leaf = true
    entry({"admin","services","minigate","cert_renew_all"}, post("action_cert_renew_all")).leaf = true
    entry({"admin","services","minigate","cert_inspect"}, call("action_cert_inspect")).leaf = true
    entry({"admin","services","minigate","cert_download"}, call("action_cert_download")).leaf = true
    entry({"admin","services","minigate","acme_config_save"}, post("action_acme_config_save")).leaf = true
    entry({"admin","services","minigate","acme_install"}, post("action_acme_install")).leaf = true
    entry({"admin","services","minigate","acme_issue"}, post("action_acme_issue")).leaf = true
    entry({"admin","services","minigate","acme_job"}, call("action_acme_job")).leaf = true

    -- 5. 反向代理
    entry({"admin","services","minigate","proxy_list"}, call("action_proxy_list")).leaf = true
    entry({"admin","services","minigate","proxy_save"}, post("action_proxy_save")).leaf = true
    entry({"admin","services","minigate","proxy_toggle"}, post("action_proxy_toggle")).leaf = true
    entry({"admin","services","minigate","proxy_delete"}, post("action_proxy_delete")).leaf = true
    entry({"admin","services","minigate","proxy_batch"}, post("action_proxy_batch")).leaf = true
    entry({"admin","services","minigate","proxy_global_save"}, post("action_proxy_global_save")).leaf = true
    entry({"admin","services","minigate","proxy_validate"}, post("action_proxy_validate")).leaf = true
    entry({"admin","services","minigate","proxy_probe"}, post("action_proxy_probe")).leaf = true
    entry({"admin","services","minigate","proxy_preview"}, call("action_proxy_preview")).leaf = true
    entry({"admin","services","minigate","proxy_test"}, post("action_proxy_test")).leaf = true
    entry({"admin","services","minigate","proxy_cert_match"}, call("action_proxy_cert_match")).leaf = true
    entry({"admin","services","minigate","proxy_extra_get"}, call("action_proxy_extra_get")).leaf = true
    entry({"admin","services","minigate","proxy_reload"}, post("action_proxy_reload")).leaf = true
    entry({"admin","services","minigate","proxy_access"}, call("action_proxy_access")).leaf = true
    entry({"admin","services","minigate","listener_list"}, call("action_listener_list")).leaf = true
    entry({"admin","services","minigate","listener_save"}, post("action_listener_save")).leaf = true
    entry({"admin","services","minigate","listener_delete"}, post("action_listener_delete")).leaf = true

    -- 5b. TCP/UDP 端口转发
    entry({"admin","services","minigate","pf_list"}, call("action_pf_list")).leaf = true
    entry({"admin","services","minigate","pf_save"}, post("action_pf_save")).leaf = true
    entry({"admin","services","minigate","pf_toggle"}, post("action_pf_toggle")).leaf = true
    entry({"admin","services","minigate","pf_delete"}, post("action_pf_delete")).leaf = true
    entry({"admin","services","minigate","pf_probe"}, post("action_pf_probe")).leaf = true

    -- 6. 登录防护
    entry({"admin","services","minigate","lg_status"}, call("action_lg_status")).leaf = true
    entry({"admin","services","minigate","lg_save"}, post("action_lg_save")).leaf = true
    entry({"admin","services","minigate","lg_ban"}, post("action_lg_ban")).leaf = true
    entry({"admin","services","minigate","lg_unban"}, post("action_lg_unban")).leaf = true
    entry({"admin","services","minigate","lg_flush"}, post("action_lg_flush")).leaf = true
    entry({"admin","services","minigate","lg_reset_count"}, post("action_lg_reset_count")).leaf = true
    entry({"admin","services","minigate","lg_whitelist_add"}, post("action_lg_whitelist_add")).leaf = true
    entry({"admin","services","minigate","lg_whitelist_remove"}, post("action_lg_whitelist_remove")).leaf = true

    -- 7. 日志
    entry({"admin","services","minigate","get_log"}, call("action_get_log")).leaf = true
    entry({"admin","services","minigate","clear_log"}, post("action_clear_log")).leaf = true
    entry({"admin","services","minigate","export_log"}, call("action_export_log")).leaf = true
end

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

-- ============== 反向代理 ==============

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
        bad_request("端口 " .. port .. " 已被现有独立端口代理站点占用，请先将其迁移到入口端口或修改端口")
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
    write_json({success = ok, id = id, message = ok and "入口端口已保存" or msg, warnings = warnings})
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
    local tscheme = H.trim(p.target_scheme or "http"):lower()
    if tscheme ~= "http" and tscheme ~= "https" and tscheme ~= "grpc" and tscheme ~= "grpcs" then
        bad_request("不支持的上游协议：" .. tscheme)
        return
    end
    local taddr = H.trim(p.target_addr or "")
    if not V.host(taddr) then bad_request("上游目标地址无效"); return end
    if not V.port(p.target_port) then bad_request("上游目标端口无效（1~65535）"); return end
    local tsni = H.trim(p.target_sni or "")
    if tsni ~= "" and not V.host(tsni) then bad_request("上游 SNI 主机名无效"); return end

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
    uci:set("minigate", id, "target_scheme", tscheme)
    uci:set("minigate", id, "target_addr", taddr)
    uci:set("minigate", id, "target_port", tostring(math.floor(tonumber(p.target_port))))
    uci:set("minigate", id, "target_ssl_verify", H.as_flag(p.target_ssl_verify, "0"))
    U.set_opt(uci, id, "target_sni", tsni)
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

    if not V.port(p.listen_port) then
        bad_request("监听端口无效（1~65535）")
        return
    end
    local lport = tostring(math.floor(tonumber(p.listen_port)))

    local taddr = H.trim(p.target_addr or "")
    if not V.host(taddr) then
        bad_request("目标地址无效（请填写合法 IPv4 / IPv6 / 主机名）")
        return
    end

    if not V.port(p.target_port) then
        bad_request("目标端口无效（1~65535）")
        return
    end
    local tport = tostring(math.floor(tonumber(p.target_port)))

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

    local note = H.trim(p.note or "")
    if note ~= "" and not V.no_ctrl(note, 256) then
        bad_request("备注无效（最多 256 字符且不可包含控制字符）")
        return
    end

    local id = H.trim(p.id or "")
    if id ~= "" then
        if not V.id(id) or uci:get("minigate", id) ~= "port_forward" then
            bad_request("指定的端口转发规则不存在")
            return
        end
    else
        id = U.next_hex_id(uci, "pf")
        uci:section("minigate", "port_forward", id)
    end

    if name == "" then
        name = string.upper(protocol) .. ":" .. lport .. " -> " .. taddr .. ":" .. tport
    end

    uci:set("minigate", id, "enabled", H.as_flag(p.enabled, "1"))
    uci:set("minigate", id, "name", name:sub(1, 64))
    uci:set("minigate", id, "protocol", protocol)
    uci:set("minigate", id, "listen_port", lport)
    uci:set("minigate", id, "ipv6_listen", ipv6_listen)
    uci:set("minigate", id, "target_addr", taddr)
    uci:set("minigate", id, "target_port", tport)
    uci:set("minigate", id, "forward_mode", forward_mode)
    uci:set("minigate", id, "hw_offload", hw_offload)
    uci:set("minigate", id, "proxy_protocol", proxy_protocol)
    uci:set("minigate", id, "connect_timeout", connect_timeout)
    uci:set("minigate", id, "idle_timeout", idle_timeout)
    uci:set("minigate", id, "access_mode", amode)
    U.set_list(uci, id, "allow_ip", allow_ip)
    U.set_list(uci, id, "deny_ip", deny_ip)
    U.set_opt(uci, id, "note", note)

    U.commit(uci)
    local ok, msg, warnings = U.reload_proxy()
    write_json({success = ok, id = id, message = msg, warnings = warnings})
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

-- ============== 日志查看、清空与脱敏诊断导出 ==============

local function line_time(line)
    local stamp = line:match("^(%d%d%d%d[-/]%d%d[-/]%d%d %d%d:%d%d:%d%d)")
    return stamp and stamp:gsub("/", "-") or nil
end

-- 保留旧版 merge_logs 导出接口兼容 tests/lua.test.cjs
function merge_logs(sources, limit)
    local rows = {}
    for source_index, source in ipairs(sources) do
        local last = ""
        for line_index, line in ipairs(tail_lines(source[2], limit)) do
            last = line_time(line) or last
            rows[#rows + 1] = {time = last, source = source_index, index = line_index, text = "[" .. source[1] .. "] " .. line}
        end
    end
    table.sort(rows, function(a, b)
        if a.time ~= b.time then return a.time < b.time end
        if a.source ~= b.source then return a.source < b.source end
        return a.index < b.index
    end)
    local out = {}
    for i = math.max(1, #rows - limit + 1), #rows do out[#out + 1] = rows[i].text end
    return table.concat(out, "\n")
end

local LOG_STRIP_TAGS = {DDNS=true, ACME=true, PROXY=true, LG=true, NOTIFY=true, UPDATE=true}

local function normalize_log_line(raw_line)
    local stamp = line_time(raw_line)
    local body = raw_line
    if stamp then
        body = body:gsub("^%d%d%d%d[-/]%d%d[-/]%d%d %d%d:%d%d:%d%d%s*", "")
    end
    -- 清理脚本自带的重复模块前缀（如 [DDNS] / [ACME] / [PROXY] / [LG]）
    while true do
        local tag, rest = body:match("^%[([A-Z_]+)%]%s*(.*)$")
        if tag and LOG_STRIP_TAGS[tag] then
            body = rest
        else
            break
        end
    end
    return stamp, body
end

local function classify_log_level(text)
    local lo = text:lower()
    if lo:find("[emerg]", 1, true) or lo:find("[alert]", 1, true) or lo:find("[crit]", 1, true)
        or lo:find("[error]", 1, true) or lo:find("error", 1, true) or lo:find("fail", 1, true)
        or text:find("失败", 1, true) or text:find("错误", 1, true) or text:find("✗", 1, true)
        or text:find("拒绝", 1, true) then
        return "error"
    end
    if lo:find("[warn]", 1, true) or lo:find("warn", 1, true) or text:find("告警", 1, true)
        or text:find("警告", 1, true) or text:find("⚠", 1, true) or text:find("跳过", 1, true)
        or text:find("回滚", 1, true) then
        return "warn"
    end
    if text:find("BAN ", 1, true) or text:find("MANUAL ban", 1, true) or text:find("封禁", 1, true) then
        return "ban"
    end
    if text:find("成功", 1, true) or text:find("✓", 1, true) or text:find("通过", 1, true)
        or text:find("已签发", 1, true) or text:find("恢复", 1, true) then
        return "ok"
    end
    return "info"
end

function action_get_log()
    local source = H.trim(luci.http.formvalue("source") or "all")
    local level = H.trim(luci.http.formvalue("level") or "all")
    local q = H.trim(luci.http.formvalue("q") or ""):lower()
    local limit = tonumber(luci.http.formvalue("limit") or "300") or 300
    if limit < 50 then limit = 50 elseif limit > 2000 then limit = 2000 end

    local counts = {all = 0, ddns = 0, acme = 0, proxy = 0, nginx = 0, login_guard = 0, update = 0, errors = 0}
    local module_errors = {ddns = 0, acme = 0, proxy = 0, nginx = 0, login_guard = 0, update = 0}
    local rows = {}

    for sidx, key in ipairs(C.LOG_ORDER) do
        local meta = C.LOG_FILES[key]
        local lines = tail_lines(meta.path, limit)
        counts[key] = #lines
        counts.all = counts.all + #lines
        local want = (source == "all" or source == key)
        local last_t = ""
        for lidx, raw_line in ipairs(lines) do
            local stamp, body = normalize_log_line(raw_line)
            if stamp then last_t = stamp end
            local lv = classify_log_level(raw_line)
            if lv == "error" then
                counts.errors = counts.errors + 1
                module_errors[key] = module_errors[key] + 1
            end
            if want then
                local pass_lv = (level == "all")
                    or (level == "error" and lv == "error")
                    or (level == "warn" and (lv == "warn" or lv == "error"))
                local pass_q = (q == "" or body:lower():find(q, 1, true) ~= nil or last_t:lower():find(q, 1, true) ~= nil)
                if pass_lv and pass_q then
                    rows[#rows + 1] = {
                        time = last_t,
                        source = key,
                        source_label = meta.label,
                        level = lv,
                        text = body,
                        _s = sidx,
                        _i = lidx
                    }
                end
            end
        end
    end

    table.sort(rows, function(a, b)
        if a.time ~= b.time then return a.time < b.time end
        if a._s ~= b._s then return a._s < b._s end
        return a._i < b._i
    end)

    local entries, raw_lines = {}, {}
    local start_i = math.max(1, #rows - limit + 1)
    for i = start_i, #rows do
        local r = rows[i]
        entries[#entries + 1] = {time = r.time, source = r.source, level = r.level, text = r.text}
        raw_lines[#raw_lines + 1] = "[" .. r.source_label .. "] " .. (r.time ~= "" and (r.time .. " ") or "") .. r.text
    end
    local raw_text = table.concat(raw_lines, "\n")

    write_json({
        success = true,
        entries = entries,
        counts = counts,
        module_errors = module_errors,
        raw = raw_text,
        log = raw_text
    })
end

function action_clear_log()
    if not ensure_post() then return end
    local p = read_payload()
    local source = H.trim(p.source or "")
    local targets = {}
    if source == "all" then
        for _, key in ipairs(C.LOG_ORDER) do targets[#targets + 1] = C.LOG_FILES[key].path end
    elseif C.LOG_FILES[source] then
        targets[1] = C.LOG_FILES[source].path
    else
        bad_request("无效的日志来源")
        return
    end
    for _, path in ipairs(targets) do
        local fh = io.open(path, "r")
        if fh then
            fh:close()
            local w = io.open(path, "w")
            if w then w:close() end
        end
    end
    write_json({success = true, message = "日志已清空"})
end

local function sanitize_log_text(text)
    local s = tostring(text or "")
    -- Authorization / Cookie / X-Auth-Key 等请求头
    s = s:gsub("([Aa]uthorization%s*:%s*[Bb]earer%s+)[^%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Aa]uthorization%s*:%s*[Bb]asic%s+)[^%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Aa]uthorization%s*:%s*)[^\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Cc]ookie%s*:%s*)[^\r\n]+", "%1***REDACTED***")
    s = s:gsub("([Xx]%-[Aa]uth%-[Kk]ey%s*:%s*)[^%s\"'\r\n]+", "%1***REDACTED***")
    -- URL 查询参数中的敏感字段
    s = s:gsub("([%?&][Tt]oken=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Kk]ey=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Ss]ecret=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Ss]ign=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    s = s:gsub("([%?&][Pp]assw?o?r?d?=)[^&%s\"'\r\n]+", "%1***REDACTED***")
    -- 键值对与 JSON 字段
    s = s:gsub('("?[A-Za-z0-9_]*[Tt]oken"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[A-Za-z0-9_]*[Ss]ecret[A-Za-z0-9_]*"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[Aa]pi_?[Kk]ey"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[Dd]p_?[Kk]ey"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    s = s:gsub('("?[Pp]assw?o?r?d"?%s*[:=]%s*"?)[^%s",;}\'\r\n]+', "%1***REDACTED***")
    -- Telegram Bot Token / Webhook 密钥路径
    s = s:gsub("(bot)%d+:[A-Za-z0-9_%-]+", "%1***REDACTED***")
    s = s:gsub("(hook/)[A-Za-z0-9_%-%+]+=*", "%1***REDACTED***")
    -- 邮箱脱敏
    s = s:gsub("([%w%.%_%+%-]+)@([%w%.%-]+%.[%a][%a]+)", "***@%2")
    return s
end

function action_export_log()
    local source = H.trim(luci.http.formvalue("source") or "all")
    local keys = {}
    if source == "all" then
        keys = C.LOG_ORDER
    elseif C.LOG_FILES[source] then
        keys = {source}
    else
        keys = C.LOG_ORDER
    end

    local out = {}
    out[#out + 1] = "========== MiniGate 诊断日志包（已自动脱敏） =========="
    out[#out + 1] = "导出时间: " .. os.date("%Y-%m-%d %H:%M:%S")
    out[#out + 1] = "MiniGate 版本: " .. C.VERSION
    out[#out + 1] = "内核信息: " .. H.trim(H.safe_exec("uname -a 2>/dev/null"))
    local rel = H.read_file("/etc/openwrt_release") or ""
    local desc = rel:match("DISTRIB_DESCRIPTION='([^']+)'") or rel:match('DISTRIB_DESCRIPTION="([^"]+)"') or ""
    if desc ~= "" then out[#out + 1] = "系统发行版: " .. desc end
    out[#out + 1] = "Nginx 版本: " .. H.trim(H.safe_exec("nginx -v 2>&1"))
    out[#out + 1] = "Nginx 运行状态: " .. (is_nginx_running() and "running" or "stopped")
    out[#out + 1] = "登录防护状态: " .. (is_lg_running() and "running" or "stopped")
    out[#out + 1] = ""

    for _, k in ipairs(keys) do
        local meta = C.LOG_FILES[k]
        out[#out + 1] = "---------- [" .. meta.label .. " / " .. k .. "] ----------"
        local lines = tail_lines(meta.path, 1000)
        if #lines == 0 then
            out[#out + 1] = "(无日志记录)"
        else
            for _, line in ipairs(lines) do
                out[#out + 1] = sanitize_log_text(line)
            end
        end
        out[#out + 1] = ""
    end

    local stamp = os.date("%Y%m%d-%H%M%S")
    luci.http.header("Content-Disposition", 'attachment; filename="minigate-diag-' .. stamp .. '.txt"')
    luci.http.prepare_content("text/plain; charset=utf-8")
    luci.http.write(table.concat(out, "\n"))
end
