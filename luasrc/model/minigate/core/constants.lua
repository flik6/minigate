local ctx = ...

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

ctx.C = C
