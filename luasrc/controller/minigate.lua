module("luci.controller.minigate", package.seeall)

CURRENT_VERSION = "2027.1.1"

local function resolve_model_dir()
    if debug and debug.getinfo then
        local info = debug.getinfo(1, "S")
        local src = info and info.source or ""
        if src:sub(1, 1) == "@" then
            local dir = src:sub(2):match("^(.*)/[^/]+$")
            if dir and dir ~= "" then
                return dir .. "/../model/minigate"
            end
        end
    end
    return "/usr/lib/lua/luci/model/minigate"
end

local MODEL_DIR = resolve_model_dir()
local ctx = {}

local function load_submodule(relpath)
    local path = MODEL_DIR .. "/" .. relpath .. ".lua"
    local chunk, err = loadfile(path)
    if not chunk then
        chunk, err = loadfile("/usr/lib/lua/luci/model/minigate/" .. relpath .. ".lua")
    end
    if not chunk then
        error("minigate: failed to load submodule " .. relpath .. ": " .. tostring(err))
    end
    if setfenv then
        setfenv(chunk, _M)
    end
    return chunk(ctx)
end

-- Core foundation modules
load_submodule("core/constants")
load_submodule("core/util")
load_submodule("core/validate")
load_submodule("core/uci")
load_submodule("core/cert")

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


-- Domain API handlers (each file owns one feature slice)
load_submodule("api/jobs")
load_submodule("api/overview")
load_submodule("api/provider")
load_submodule("api/ddns")
load_submodule("api/acme")
load_submodule("api/listener")
load_submodule("api/proxy")
load_submodule("api/forward")
load_submodule("api/login_guard")
load_submodule("api/log")
