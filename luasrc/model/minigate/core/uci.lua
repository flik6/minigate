local ctx = ...
local C, H, U = ctx.C, ctx.H, ctx.U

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

