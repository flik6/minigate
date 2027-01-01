local ctx = ...
local C, H, V = ctx.C, ctx.H, ctx.V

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
