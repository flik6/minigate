const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const lua = process.env.MINIGATE_TEST_LUA;
const root = path.resolve(__dirname, '..');
const controllerPath = path.join(root, 'luasrc/controller/minigate.lua');
const loginGuardSh = path.join(root, 'root/usr/lib/minigate/login_guard.sh');
const minigateJsPath = path.join(root, 'root/www/luci-static/resources/minigate/minigate.js');
const viewDir = path.join(root, 'luasrc/view/minigate');

function makeTemp(t, prefix) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    return dir;
}

function runLua(code) {
    const res = spawnSync(lua, ['-'], { encoding: 'utf8', input: code });
    assert.equal(res.status, 0, res.stderr || res.stdout);
    return res.stdout.trim();
}

// Shared rich Lua 5.1 sandbox harness with in-memory UCI, JSON encoder/decoder, nixio.fs, luci.http, luci.sys
const luaHarness = `
local function json_encode(v)
    local tv = type(v)
    if tv == "nil" then return "null" end
    if tv == "boolean" then return v and "true" or "false" end
    if tv == "number" then return tostring(v) end
    if tv == "string" then
        local s = v:gsub("\\\\", "\\\\\\\\"):gsub('"', '\\\\"'):gsub("\\n", "\\\\n"):gsub("\\r", "\\\\r"):gsub("\\t", "\\\\t")
        return '"' .. s .. '"'
    end
    if tv == "table" then
        local is_arr, max_i = true, 0
        for k, _ in pairs(v) do
            if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then is_arr = false; break end
            if k > max_i then max_i = k end
        end
        local parts = {}
        if is_arr and max_i > 0 then
            for i = 1, max_i do parts[#parts + 1] = json_encode(v[i]) end
            return "[" .. table.concat(parts, ",") .. "]"
        else
            for k, val in pairs(v) do
                parts[#parts + 1] = json_encode(tostring(k)) .. ":" .. json_encode(val)
            end
            return "{" .. table.concat(parts, ",") .. "}"
        end
    end
    return "null"
end

-- Minimal JSON parser sufficient for test payloads/responses
local function json_parse(str)
    if type(str) ~= "string" then return nil end
    local pos = 1
    local len = #str
    local function skip() while pos <= len and str:sub(pos,pos):match("%s") do pos = pos + 1 end end
    local parse_val
    local function parse_str()
        pos = pos + 1
        local out = {}
        while pos <= len do
            local ch = str:sub(pos, pos)
            if ch == '"' then pos = pos + 1; return table.concat(out) end
            if ch == '\\\\' then
                pos = pos + 1
                local e = str:sub(pos, pos)
                if e == 'n' then out[#out+1] = '\\n'
                elseif e == 'r' then out[#out+1] = '\\r'
                elseif e == 't' then out[#out+1] = '\\t'
                else out[#out+1] = e end
                pos = pos + 1
            else
                out[#out+1] = ch; pos = pos + 1
            end
        end
        return table.concat(out)
    end
    parse_val = function()
        skip()
        if pos > len then return nil end
        local ch = str:sub(pos, pos)
        if ch == '"' then return parse_str() end
        if ch == '{' then
            pos = pos + 1; local obj = {}; skip()
            if str:sub(pos, pos) == '}' then pos = pos + 1; return obj end
            while pos <= len do
                skip(); local k = parse_str(); skip()
                if str:sub(pos, pos) == ':' then pos = pos + 1 end
                obj[k] = parse_val(); skip()
                local sep = str:sub(pos, pos)
                if sep == ',' then pos = pos + 1 elseif sep == '}' then pos = pos + 1; break else break end
            end
            return obj
        end
        if ch == '[' then
            pos = pos + 1; local arr = {}; skip()
            if str:sub(pos, pos) == ']' then pos = pos + 1; return arr end
            while pos <= len do
                arr[#arr+1] = parse_val(); skip()
                local sep = str:sub(pos, pos)
                if sep == ',' then pos = pos + 1 elseif sep == ']' then pos = pos + 1; break else break end
            end
            return arr
        end
        if str:sub(pos, pos+3) == 'true' then pos = pos + 4; return true end
        if str:sub(pos, pos+4) == 'false' then pos = pos + 5; return false end
        if str:sub(pos, pos+3) == 'null' then pos = pos + 4; return nil end
        local num = str:match("^%-?%d+%.?%d*[eE]?[%+%-]?%d*", pos)
        if num then pos = pos + #num; return tonumber(num) end
        return nil
    end
    return parse_val()
end

local HTTP = {
    method = "GET",
    remote_addr = "127.0.0.1",
    form = {},
    status_code = 200,
    headers = {},
    json = nil,
    body = ""
}
local CALLS = {}
local EXEC_MAP = {}
local UCI_DB = {
    global = { [".type"] = "global", [".name"] = "global", schema_version = "2", enabled = "1" },
    acme = { [".type"] = "acme", [".name"] = "acme", enabled = "1", ca = "letsencrypt", email = "ops@example.com", eab_hmac_key = "super-secret-eab-hmac" },
    login_guard = { [".type"] = "login_guard", [".name"] = "login_guard", enabled = "1", threshold = "3", window = "600", bantime = "43200" }
}
local UCI_ORDER = { "global", "acme", "login_guard" }

local function reset_http(method, form, remote_addr)
    HTTP.method = method or "GET"
    HTTP.form = form or {}
    HTTP.remote_addr = remote_addr or "127.0.0.1"
    HTTP.status_code = 200
    HTTP.headers = {}
    HTTP.json = nil
    HTTP.body = ""
end

luci = {
    http = {
        getenv = function(k)
            if k == "REQUEST_METHOD" then return HTTP.method end
            if k == "REMOTE_ADDR" then return HTTP.remote_addr end
            return nil
        end,
        formvalue = function(k) return HTTP.form[k] end,
        prepare_content = function(ct) HTTP.headers["Content-Type"] = ct end,
        header = function(k, v) HTTP.headers[k] = v end,
        status = function(code) HTTP.status_code = code end,
        write_json = function(v) HTTP.json = v end,
        write = function(s) HTTP.body = HTTP.body .. tostring(s or "") end
    }
}

package.preload["luci.jsonc"] = function()
    return { parse = json_parse, stringify = json_encode }
end

local real_popen = io.popen
io.popen = function(cmd, mode)
    CALLS[#CALLS + 1] = "POPEN:" .. cmd
    local out = ""
    for pat, val in pairs(EXEC_MAP) do
        if cmd:find(pat, 1, true) then
            out = (type(val) == "function") and val(cmd) or val
            break
        end
    end
    local body = out .. "\\n__MG_RC__0"
    return {
        read = function() return body end,
        close = function() return true end
    }
end

package.preload["luci.sys"] = function()
    return {
        call = function(cmd)
            CALLS[#CALLS + 1] = cmd
            return 0
        end,
        exec = function(cmd)
            CALLS[#CALLS + 1] = "EXEC:" .. cmd
            for pat, out in pairs(EXEC_MAP) do
                if cmd:find(pat, 1, true) then
                    if type(out) == "function" then return out(cmd) end
                    return out
                end
            end
            return ""
        end
    }
end

package.preload["luci.model.uci"] = function()
    return {
        cursor = function()
            return {
                get = function(_, pkg, sec, opt)
                    if pkg ~= "minigate" then return nil end
                    local s = UCI_DB[sec]
                    if not s then return nil end
                    if opt == nil then return s[".type"] end
                    return s[opt]
                end,
                get_list = function(_, pkg, sec, opt)
                    if pkg ~= "minigate" then return {} end
                    local s = UCI_DB[sec]
                    if not s or s[opt] == nil then return {} end
                    if type(s[opt]) == "table" then return s[opt] end
                    return { s[opt] }
                end,
                get_all = function(_, pkg)
                    if pkg ~= "minigate" then return {} end
                    return UCI_DB
                end,
                foreach = function(_, pkg, stype, fn)
                    if pkg ~= "minigate" then return end
                    for _, name in ipairs(UCI_ORDER) do
                        local s = UCI_DB[name]
                        if s and s[".type"] == stype then fn(s) end
                    end
                end,
                section = function(_, pkg, stype, name)
                    if pkg ~= "minigate" then return nil end
                    if not UCI_DB[name] then
                        UCI_DB[name] = { [".type"] = stype, [".name"] = name }
                        UCI_ORDER[#UCI_ORDER + 1] = name
                    else
                        UCI_DB[name][".type"] = stype
                    end
                    return name
                end,
                set = function(_, pkg, sec, opt, val)
                    if pkg ~= "minigate" then return end
                    if UCI_DB[sec] then UCI_DB[sec][opt] = val end
                end,
                set_list = function(_, pkg, sec, opt, list)
                    if pkg ~= "minigate" then return end
                    if UCI_DB[sec] then UCI_DB[sec][opt] = list end
                end,
                delete = function(_, pkg, sec, opt)
                    if pkg ~= "minigate" then return end
                    if opt == nil then
                        UCI_DB[sec] = nil
                    elseif UCI_DB[sec] then
                        UCI_DB[sec][opt] = nil
                    end
                end,
                commit = function() return true end
            }
        end
    }
end

package.preload["nixio.fs"] = function()
    return {
        access = function(p)
            local f = io.open(p, "r")
            if f then f:close(); return true end
            return false
        end,
        mkdirr = function(d) os.execute("mkdir -p " .. string.format("%q", d)) end,
        dir = function() return nil end,
        stat = function() return nil end
    }
end

dofile(${JSON.stringify(controllerPath)})
local c = luci.controller.minigate
`;

// =========================================================================
// 1. Lua 5.1 Controller: 7 Tabs, POST/CSRF 405, Secret Masking, Refs, Upload, Job, Log, Backup
// =========================================================================

test('controller registers all 7 v2 template tabs and enforces HTTP 405 on state-changing GET requests', { skip: !lua }, () => {
    const out = runLua(luaHarness + `
        local routes = {}
        c.entry = function(path, target, title, order)
            local key = table.concat(path, "/")
            routes[key] = { target = target, title = title, order = order }
            return {}
        end
        c.template = function(v) return "template:" .. v end
        c.call = function(fn) return "call:" .. fn end
        c.post = function(fn) return "post:" .. fn end
        c.alias = function(...) return "alias" end
        c.index()

        local expected_tabs = {
            {"admin/services/minigate/general", "template:minigate/overview"},
            {"admin/services/minigate/provider", "template:minigate/provider"},
            {"admin/services/minigate/ddns", "template:minigate/ddns"},
            {"admin/services/minigate/acme", "template:minigate/acme"},
            {"admin/services/minigate/proxy", "template:minigate/proxy"},
            {"admin/services/minigate/login_guard", "template:minigate/login_guard"},
            {"admin/services/minigate/log", "template:minigate/log"}
        }
        for _, pair in ipairs(expected_tabs) do
            assert(routes[pair[1]] and routes[pair[1]].target == pair[2], "tab mismatch: " .. pair[1])
        end

        local post_actions = {
            c.action_global_toggle, c.action_provider_save, c.action_provider_delete,
            c.action_notifier_save, c.action_ddns_save, c.action_cert_save,
            c.action_cert_upload, c.action_cert_delete, c.action_proxy_save,
            c.action_lg_ban, c.action_clear_log, c.action_backup_import
        }
        for i, fn in ipairs(post_actions) do
            reset_http("GET", {})
            fn()
            assert(HTTP.status_code == 405, "expected 405 for GET on action #" .. i .. ", got " .. tostring(HTTP.status_code))
            assert(HTTP.json and HTTP.json.success == false)
        end
        print("OK_7TABS_405")
    `);
    assert.equal(out, 'OK_7TABS_405');
});

test('controller masks secrets on read, preserves secrets on blank edit, and enforces reference protection', { skip: !lua }, () => {
    const out = runLua(luaHarness + `
        -- Create provider with secret
        reset_http("POST", { payload = json_encode({
            name = "CF Main", type = "cloudflare", enabled = 1,
            secrets = { api_token = "cf-super-secret-token-987654" }
        }) })
        c.action_provider_save()
        assert(HTTP.json.success == true)
        local pid = HTTP.json.id
        assert(UCI_DB[pid].api_token == "cf-super-secret-token-987654")

        -- provider_list must mask secret and never expose plaintext
        reset_http("GET", {})
        c.action_provider_list()
        local raw_list = json_encode(HTTP.json)
        assert(not raw_list:find("cf-super-secret-token-987654", 1, true), "plaintext secret leaked!")
        assert(HTTP.json.providers[1].secrets_set.api_token == true)
        assert(HTTP.json.providers[1].secrets_mask.api_token:find("%*%*%*"))

        -- Edit provider with blank api_token preserves existing UCI secret
        reset_http("POST", { payload = json_encode({
            id = pid, name = "CF Renamed", type = "cloudflare", enabled = 1,
            secrets = { api_token = "" }
        }) })
        c.action_provider_save()
        assert(HTTP.json.success == true)
        assert(UCI_DB[pid].name == "CF Renamed")
        assert(UCI_DB[pid].api_token == "cf-super-secret-token-987654", "blank edit wiped secret!")

        -- Add DDNS record referencing provider, and block _acme-challenge TXT
        reset_http("POST", { payload = json_encode({
            provider = pid, domain = "_acme-challenge.example.com", record_type = "txt", value = "x"
        }) })
        c.action_ddns_save()
        assert(HTTP.status_code == 400 and HTTP.json.success == false)

        reset_http("POST", { payload = json_encode({
            provider = pid, domain = "nas.example.com", record_type = "a"
        }) })
        c.action_ddns_save()
        assert(HTTP.json.success == true)
        local did = HTTP.json.id

        -- Add proxy bound to DDNS record and a manually-bound migrated cert with custom cert_dir
        UCI_DB["cert_mig"] = { [".type"] = "cert", [".name"] = "cert_mig", name = "Migrated", source = "acme_dns", provider = pid, cert_dir = "/etc/minigate/certs/legacy.example.com" }
        UCI_ORDER[#UCI_ORDER + 1] = "cert_mig"
        UCI_DB["p_1"] = { [".type"] = "proxy", [".name"] = "p_1", domain = "nas.example.com", domain_source = "ddns", ddns_ref = did, listen_port = "443", ssl = "1", cert_mode = "manual", cert_id = "cert_mig" }
        UCI_ORDER[#UCI_ORDER + 1] = "p_1"

        -- Deleting referenced provider must fail with 400 + refs
        reset_http("POST", { payload = json_encode({ id = pid }) })
        c.action_provider_delete()
        assert(HTTP.status_code == 400 and HTTP.json.success == false)
        assert(#HTTP.json.refs.ddns == 1 and #HTTP.json.refs.certs == 1)

        -- Deleting manually-bound cert without force fails with 400 + refs
        reset_http("POST", { payload = json_encode({ id = "cert_mig", force = false }) })
        c.action_cert_delete()
        assert(HTTP.status_code == 400 and #HTTP.json.refs == 1)

        -- Force deleting cert downgrades proxy to auto AND passes custom cert_dir to acme.sh delete
        CALLS = {}
        reset_http("POST", { payload = json_encode({ id = "cert_mig", force = true }) })
        c.action_cert_delete()
        assert(HTTP.json.success == true)
        assert(UCI_DB["p_1"].cert_mode == "auto" and UCI_DB["p_1"].cert_id == nil)
        local found_custom_del = false
        for _, cmd in ipairs(CALLS) do
            if cmd:find("acme.sh delete 'cert_mig' '/etc/minigate/certs/legacy.example.com'", 1, true) then
                found_custom_del = true
            end
        end
        assert(found_custom_del, "acme.sh delete must receive custom cert_dir before UCI removal")

        -- Deleting DDNS unbinds proxy.ddns_ref -> domain_source = custom
        reset_http("POST", { payload = json_encode({ id = did }) })
        c.action_ddns_delete()
        assert(HTTP.json.success == true)
        assert(UCI_DB["p_1"].domain_source == "custom" and UCI_DB["p_1"].ddns_ref == nil)

        -- Now unreferenced provider deletes cleanly
        reset_http("POST", { payload = json_encode({ id = pid }) })
        c.action_provider_delete()
        assert(HTTP.json.success == true)
        print("OK_SECRETS_REFS")
    `);
    assert.equal(out, 'OK_SECRETS_REFS');
});

test('controller cert_upload refreshes certs.cache after commit and job_status distinguishes failed jobs', { skip: !lua }, (t) => {
    const tmpCert = path.join(os.tmpdir(), `minigate-cert-pem-test-${process.pid}`);
    const tmpKey = path.join(os.tmpdir(), `minigate-key-pem-test-${process.pid}`);
    t.after(() => {
        try { fs.unlinkSync(tmpCert); } catch {}
        try { fs.unlinkSync(tmpKey); } catch {}
    });
    const out = runLua(luaHarness + `
        -- Reject invalid PEM
        reset_http("POST", { payload = json_encode({ cert_pem = "not a pem", key_pem = "not a key" }) })
        c.action_cert_upload()
        assert(HTTP.status_code == 400)

        -- Valid upload commits UCI, then calls acme.sh refresh_cache and proxy.sh reload
        EXEC_MAP["mktemp /tmp/minigate-cert-pem"] = ${JSON.stringify(tmpCert)}
        EXEC_MAP["mktemp /tmp/minigate-key-pem"] = ${JSON.stringify(tmpKey)}
        EXEC_MAP["acme.sh import"] = '{"success":true,"message":"证书导入成功","domains":["up.example.com"]}'
        CALLS = {}
        reset_http("POST", { payload = json_encode({
            name = "Uploaded",
            cert_pem = "-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----",
            key_pem = "-----BEGIN PRIVATE KEY-----\\nMIIE\\n-----END PRIVATE KEY-----"
        }) })
        c.action_cert_upload()
        assert(HTTP.json.success == true)
        local cid = HTTP.json.id
        assert(UCI_DB[cid] and UCI_DB[cid].source == "manual")
        local saw_refresh, saw_reload = false, false
        for _, cmd in ipairs(CALLS) do
            if cmd:find("acme.sh refresh_cache", 1, true) then saw_refresh = true end
            if cmd:find("proxy.sh reload", 1, true) then saw_reload = true end
        end
        assert(saw_refresh, "cert_upload must refresh certs.cache after UCI commit")
        assert(saw_reload, "cert_upload must reload proxy after UCI commit")

        -- job_status distinguishes failed (code=1) vs succeeded (code=0) vs cancelled
        EXEC_MAP["job.sh status 'acme-fail'"] = "status=done\\ncode=1\\nstage=failed\\nmessage=DNS failed\\n"
        reset_http("GET", { name = "acme-fail" })
        c.action_job_status()
        assert(HTTP.json.success == true and HTTP.json.done == true and HTTP.json.job_success == false and HTTP.json.code == 1)

        EXEC_MAP["job.sh status 'acme-ok'"] = "status=done\\ncode=0\\nstage=done\\nmessage=OK\\n"
        reset_http("GET", { name = "acme-ok" })
        c.action_job_status()
        assert(HTTP.json.success == true and HTTP.json.done == true and HTTP.json.job_success == true and HTTP.json.code == 0)

        -- proxy_save rejects header injection
        reset_http("POST", { payload = json_encode({
            domain = "ok.example.com", listen_port = 443, target_addr = "127.0.0.1", target_port = 8080,
            custom_req_header = { "X-Evil: a; return 200;" }
        }) })
        c.action_proxy_save()
        assert(HTTP.status_code == 400 and HTTP.json.success == false)

        -- lg_ban passes --self-ip REMOTE_ADDR
        EXEC_MAP["login_guard.sh ban"] = "OK"
        CALLS = {}
        reset_http("POST", { payload = json_encode({ ip = "198.51.100.88", duration = 3600, note = "scanner" }) }, "203.0.113.42")
        c.action_lg_ban()
        local saw_self = false
        for _, cmd in ipairs(CALLS) do
            if cmd:find("--self-ip '203.0.113.42'", 1, true) then saw_self = true end
        end
        assert(saw_self, "lg_ban must pass --self-ip REMOTE_ADDR")
        print("OK_UPLOAD_JOB_PROXY_LG")
    `);
    assert.equal(out, 'OK_UPLOAD_JOB_PROXY_LG');
});

test('controller get_log deduplicates module prefixes and export_log redacts secrets and emails', { skip: !lua }, (t) => {
    const tmp = makeTemp(t, 'minigate-ctrl-log-');
    const ddnsLog = path.join(tmp, 'ddns.log');
    const acmeLog = path.join(tmp, 'acme.log');
    fs.writeFileSync(ddnsLog, [
        '2026-10-29 10:00:01 [DDNS] [DDNS] 同步失败: Authorization: Bearer secret-bearer-999',
        '2026-10-29 10:00:02 [DDNS] Cookie: sid=abc123456; token=my-secret-tok',
        '2026-10-29 10:00:03 [DDNS] bot12345678:AAH_real_telegram_token ops@example.com'
    ].join('\n') + '\n');
    fs.writeFileSync(acmeLog, '2026-10-29 10:00:04 [ACME] 证书签发失败 password=hunter2\n');

    const out = runLua(luaHarness + `
        -- Point C.LOG_FILES paths via io.open redirect for test files
        local real_open = io.open
        io.open = function(p, mode)
            if p == "/var/log/minigate-ddns.log" then return real_open(${JSON.stringify(ddnsLog)}, mode) end
            if p == "/var/log/minigate-acme.log" then return real_open(${JSON.stringify(acmeLog)}, mode) end
            if p:find("^/var/log/minigate") then return nil end
            return real_open(p, mode)
        end

        -- Single-module get_log still returns accurate module_errors for acme as well as ddns
        reset_http("GET", { source = "ddns", level = "all", limit = "100" })
        c.action_get_log()
        assert(HTTP.json.success == true)
        assert(#HTTP.json.entries == 3)
        assert(not HTTP.json.entries[1].text:find("^%[DDNS%]"), "duplicate [DDNS] prefix must be stripped")
        assert(HTTP.json.module_errors.ddns == 1)
        assert(HTTP.json.module_errors.acme == 1)

        -- export_log redacts all sensitive credentials and email addresses
        reset_http("GET", { source = "all" })
        c.action_export_log()
        local body = HTTP.body
        assert(not body:find("secret-bearer-999", 1, true), "Bearer token leaked")
        assert(not body:find("sid=abc123456", 1, true), "Cookie leaked")
        assert(not body:find("my-secret-tok", 1, true), "token leaked")
        assert(not body:find("AAH_real_telegram_token", 1, true), "Telegram bot token leaked")
        assert(not body:find("hunter2", 1, true), "password leaked")
        assert(not body:find("ops@example.com", 1, true), "email leaked")
        assert(body:find("***REDACTED***", 1, true))
        assert(body:find("***@example.com", 1, true))

        -- backup_export with include_secrets=0 strips secrets; backup_import dry_run validates
        UCI_DB["prov_1"] = { [".type"] = "provider", [".name"] = "prov_1", name = "CF", type = "cloudflare", api_token = "must-not-export" }
        UCI_ORDER[#UCI_ORDER + 1] = "prov_1"
        reset_http("GET", { mode = "json", include_secrets = "0" })
        c.action_backup_export()
        assert(not HTTP.body:find("must-not-export", 1, true), "secret exported when include_secrets=0")
        assert(not HTTP.body:find("super-secret-eab-hmac", 1, true), "eab_hmac_key exported when include_secrets=0")

        reset_http("POST", { payload = json_encode({ content = HTTP.body, dry_run = true }) })
        c.action_backup_import()
        assert(HTTP.json.success == true and HTTP.json.dry_run == true)
        assert(HTTP.json.counts.provider == 1)
        print("OK_LOG_BACKUP")
    `);
    assert.equal(out, 'OK_LOG_BACKUP');
});

// =========================================================================
// 2. login_guard.sh v2: anti-lockout cmd_ban (--self-ip + whitelist + IPv6 norm), reset, truncation recovery
// =========================================================================

test('login_guard.sh v2 blocks self-IP, private, and whitelisted bans, supports reset, and recovers from log truncation', (t) => {
    const tmp = makeTemp(t, 'minigate-lg-v2-');
    const bansFile = path.join(tmp, 'bans.txt');
    const counterDir = path.join(tmp, 'counters');
    const nftLog = path.join(tmp, 'nft.log');
    fs.mkdirSync(counterDir, { recursive: true });
    fs.writeFileSync(path.join(counterDir, '198.51.100.99'), '1700000000 2 ssh\n');

    const res = spawnSync('/bin/sh', ['-c', `
        set -u
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            case "\${1:-}:\${2:-}" in
                get:minigate.login_guard.whitelist) echo '203.0.113.0/24' ;;
                get:minigate.login_guard.bantime) echo '3600' ;;
                get:minigate.login_guard.enabled) echo '1' ;;
                get:minigate.login_guard.threshold) echo '3' ;;
                get:minigate.login_guard.window) echo '600' ;;
            esac
            return 0
        }
        nft() { printf 'NFT:%s\n' "$*" >> ${JSON.stringify(nftLog)}; return 0; }
        export MINIGATE_LG_LIBRARY_ONLY=1
        export MINIGATE_LG_BANS_FILE=${JSON.stringify(bansFile)}
        export MINIGATE_LG_COUNTER_DIR=${JSON.stringify(counterDir)}
        export MINIGATE_LG_LOG=${JSON.stringify(path.join(tmp, 'lg.log'))}
        . ${JSON.stringify(loginGuardSh)}
        ensure_nft() { return 0; }
        BANS_FILE=${JSON.stringify(bansFile)}
        COUNTER_DIR=${JSON.stringify(counterDir)}
        LOG_FILE=${JSON.stringify(path.join(tmp, 'lg.log'))}

        cmd_ban 192.168.1.5 >/dev/null 2>&1 && echo "PRIV:FAIL" || echo "PRIV:BLOCKED"
        cmd_ban 203.0.113.55 >/dev/null 2>&1 && echo "WL:FAIL" || echo "WL:BLOCKED"
        cmd_ban 198.51.100.77 3600 "test" --self-ip 198.51.100.77 >/dev/null 2>&1 && echo "SELF4:FAIL" || echo "SELF4:BLOCKED"
        cmd_ban 2001:db8::1 3600 "test" --self-ip 2001:0db8:0000:0000::1 >/dev/null 2>&1 && echo "SELF6:FAIL" || echo "SELF6:BLOCKED"
        cmd_ban 198.51.100.88 7200 "brute" --self-ip 198.51.100.77 >/dev/null 2>&1 && echo "PUB:ALLOWED" || echo "PUB:FAIL"
        cmd_reset 198.51.100.99 >/dev/null 2>&1 && echo "RESET:OK" || echo "RESET:FAIL"
    `], { encoding: 'utf8' });

    assert.equal(res.status, 0, res.stderr || res.stdout);
    const lines = res.stdout.trim().split('\n');
    assert.deepEqual(lines, [
        'PRIV:BLOCKED',
        'WL:BLOCKED',
        'SELF4:BLOCKED',
        'SELF6:BLOCKED',
        'PUB:ALLOWED',
        'RESET:OK'
    ]);
    assert.equal(fs.existsSync(path.join(counterDir, '198.51.100.99')), false, 'reset must remove counter file');
    assert.match(fs.readFileSync(bansFile, 'utf8'), /^198\.51\.100\.88\s+\d+\s+manual\s+brute$/m);

    // Verify POSIX wc -c truncation check and USR1 handler in login_guard.sh source
    const lgSource = fs.readFileSync(loginGuardSh, 'utf8');
    assert.match(lgSource, /wc -c < "\$ACCESS_LOG"/);
    assert.match(lgSource, /trap .*USR1/);
    assert.doesNotMatch(lgSource, /\bstat -c\b/, 'must not depend on coreutils-stat');
});

// =========================================================================
// 3. minigate.js + all 7 v2 .htm views: syntax, route parity, MG.pollJob, zero alert/confirm
// =========================================================================

test('minigate.js MG.list, MG.esc, MG.post 400 body preservation, and MG.pollJob failure detection work accurately', async () => {
    const MG = require(minigateJsPath);

    // Lua empty-object array normalization & XSS escaping
    assert.deepEqual(MG.list({}), []);
    assert.deepEqual(MG.list([]), []);
    assert.deepEqual(MG.list(['a']), ['a']);
    assert.equal(MG.esc('<img src=x onerror="alert(1)">'), '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');

    // MG.post encodes token + JSON payload and preserves HTTP 400 refs payload
    let captured;
    const res400 = await MG.post('provider_delete', { id: 'prov_1' }, {
        token: 'csrf-tok-123',
        fetch: async (url, opts) => {
            captured = { url, opts };
            return {
                ok: false,
                status: 400,
                text: async () => JSON.stringify({ success: false, message: '被引用', refs: { ddns: [{ id: 'ddns_1' }] } })
            };
        }
    });
    assert.match(captured.url, /\/provider_delete$/);
    assert.equal(captured.opts.method, 'POST');
    assert.match(captured.opts.body, /token=csrf-tok-123/);
    assert.match(captured.opts.body, /payload=/);
    assert.equal(res400.success, false);
    assert.equal(res400._status, 400);
    assert.deepEqual(res400.refs, { ddns: [{ id: 'ddns_1' }] });

    // MG.pollJob must report success:false when API envelope is success:true but job code=1 or status=cancelled!
    for (const scenario of [
        { name: 'failed-code', body: { success: true, status: 'done', running: false, done: true, code: 1, stage: 'failed', message: 'DNS error' }, expectSuccess: false },
        { name: 'cancelled', body: { success: true, status: 'cancelled', running: false, done: true, code: 143, stage: 'cancelled', message: '任务已取消' }, expectSuccess: false },
        { name: 'succeeded', body: { success: true, job_success: true, status: 'done', running: false, done: true, code: 0, stage: 'done', message: 'OK' }, expectSuccess: true }
    ]) {
        const doneState = await new Promise((resolve, reject) => {
            const origFetch = global.fetch;
            global.fetch = async () => ({
                ok: true,
                status: 200,
                text: async () => JSON.stringify(scenario.body)
            });
            MG.pollJob(scenario.name, {
                interval: 10,
                onDone: st => { global.fetch = origFetch; resolve(st); },
                onError: err => { global.fetch = origFetch; reject(err); }
            });
        });
        assert.equal(doneState.success, scenario.expectSuccess, `scenario ${scenario.name}`);
    }
});

test('all 7 v2 LuCI views have valid JS syntax, share head.htm, use zero native alert/confirm, and match controller routes', (t) => {
    const tmp = makeTemp(t, 'minigate-views-');
    const ctrl = fs.readFileSync(controllerPath, 'utf8');
    const routes = new Map();
    const routeRe = /entry\(\{"admin",\s*"services",\s*"minigate",\s*"([^"]+)"\},\s*(call|post|template|cbi)\("([^"]+)"\)/g;
    let m;
    while ((m = routeRe.exec(ctrl)) !== null) {
        routes.set(m[1], { method: m[2], target: m[3] });
    }

    const v2Views = [
        'overview.htm',
        'provider.htm',
        'ddns.htm',
        'acme.htm',
        'proxy.htm',
        'login_guard.htm',
        'log.htm'
    ];

    for (const file of v2Views) {
        const html = fs.readFileSync(path.join(viewDir, file), 'utf8');
        assert.match(html, /<%\+minigate\/head%>/, `${file} must include minigate/head`);
        assert.match(html, /<%\+header%>/, `${file} must include header`);
        assert.match(html, /<%\+footer%>/, `${file} must include footer`);

        // Extract inline <script> blocks safely after masking LuCI tags
        const masked = html
            .replace(/<%[=-][\s\S]*?%>/g, 'null')
            .replace(/<%:[\s\S]*?%>/g, 'null')
            .replace(/<%[\s\S]*?%>/g, '');
        const resDir = path.join(root, 'root/www/luci-static/resources/minigate');
        const checkJsSource = (label, js) => {
            const tmpJs = path.join(tmp, `${label.replace(/[^a-zA-Z0-9_.-]/g, '_')}.js`);
            fs.writeFileSync(tmpJs, js);
            execFileSync(process.execPath, ['--check', tmpJs], { stdio: 'pipe' });

            // Zero native alert/confirm/prompt calls in view scripts (MG.confirm is allowed)
            assert.doesNotMatch(js, /(?:^|[^\w.$])(?:window\.)?(?:alert|confirm|prompt)\s*\(/, `${label} must not call native alert/confirm/prompt`);

            // Every MG.get / MG.post endpoint must exist in controller with compatible method
            const epRe = /MG\.(get|post)\(\s*['"]([a-zA-Z0-9_]+)['"]/g;
            let em;
            while ((em = epRe.exec(js)) !== null) {
                const [, verb, ep] = em;
                const reg = routes.get(ep);
                assert.ok(reg, `${label}: MG.${verb}('${ep}') is not registered in controller/minigate.lua`);
                if (verb === 'post') {
                    assert.equal(reg.method, 'post', `${label}: MG.post('${ep}') must map to post() route`);
                } else if (ep !== 'update_check') {
                    // overview keeps a 404/405 fallback GET after POST update_check for backward compatibility
                    assert.notEqual(reg.method, 'post', `${label}: MG.get('${ep}') hits a POST-only route`);
                }
            }
        };

        const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
        let idx = 0;
        while ((m = scriptRe.exec(masked)) !== null) {
            const attrs = m[1];
            const srcMatch = attrs.match(/\bsrc\s*=\s*["'][^"']*\/pages\/([a-zA-Z0-9_.-]+\.js)/i);
            if (srcMatch) {
                idx++;
                const pageJsPath = path.join(resDir, 'pages', srcMatch[1]);
                assert.ok(fs.existsSync(pageJsPath), `${file} references missing static script pages/${srcMatch[1]}`);
                checkJsSource(`${file}->pages/${srcMatch[1]}`, fs.readFileSync(pageJsPath, 'utf8'));
                continue;
            }
            if (/\bsrc\s*=/.test(attrs)) continue;
            idx++;
            checkJsSource(`${file}_${idx}`, m[2]);
        }
        assert.ok(idx >= 1, `${file} must include a page controller script`);
    }

    // Validate shared ui.js syntax
    execFileSync(process.execPath, ['--check', path.join(root, 'root/www/luci-static/resources/minigate/ui.js')], { stdio: 'pipe' });

    // Verify log page consumes backend module_errors for deep-linked single-module views
    const logJs = fs.readFileSync(path.join(root, 'root/www/luci-static/resources/minigate/pages/log.js'), 'utf8');
    assert.match(logJs, /res\.module_errors/);
});
