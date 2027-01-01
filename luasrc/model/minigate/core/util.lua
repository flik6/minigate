local ctx = ...
local C = ctx.C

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

ctx.H = H
ctx.V = V
ctx.U = U
ctx.shellquote = shellquote
ctx.write_json = write_json
ctx.bad_request = bad_request
ctx.ensure_post = ensure_post
ctx.read_payload = read_payload
