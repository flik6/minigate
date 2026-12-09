const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const libDir = path.join(root, 'root/usr/lib/minigate');
const providersDir = path.join(libDir, 'providers');
const geoDir = path.join(libDir, 'geo');
const acmeSh = path.join(libDir, 'acme.sh');
const proxySh = path.join(libDir, 'proxy.sh');

function makeTemp(t, prefix) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    return dir;
}

function generateCert(dir, { cn = 'example.com', sans = ['example.com'], issuerOrg = 'MiniGate Prod', days = 60 } = {}) {
    fs.mkdirSync(dir, { recursive: true });
    const key = path.join(dir, 'key.pem');
    const cert = path.join(dir, 'fullchain.pem');
    const sanExt = 'subjectAltName=' + sans.map(d => `DNS:${d}`).join(',');
    const res = spawnSync('openssl', [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', String(days),
        '-subj', `/O=${issuerOrg}/CN=${cn}`,
        '-addext', sanExt,
        '-keyout', key,
        '-out', cert
    ], { encoding: 'utf8' });
    assert.equal(res.status, 0, res.stderr);
    return { key, cert };
}

function writeMockUci(binDir, configMap) {
    fs.mkdirSync(binDir, { recursive: true });
    const uciBin = path.join(binDir, 'uci');
    const script = `#!/usr/bin/env node
const cfg = ${JSON.stringify(configMap)};
const args = process.argv.slice(2);
while (args[0] === '-q' || args[0] === '-X') args.shift();
const cmd = args[0];
if (cmd === 'show') {
    for (const [sec, data] of Object.entries(cfg)) {
        console.log('minigate.' + sec + '=' + data._type);
        for (const [k, v] of Object.entries(data)) {
            if (k === '_type') continue;
            if (Array.isArray(v)) console.log('minigate.' + sec + '.' + k + '=' + v.map(x => "'" + x + "'").join(' '));
            else console.log('minigate.' + sec + '.' + k + "='" + v + "'");
        }
    }
    process.exit(0);
}
if (cmd === 'get') {
    const parts = (args[1] || '').split('.');
    const s = cfg[parts[1]];
    if (!s) process.exit(1);
    if (parts.length === 2) { console.log(s._type); process.exit(0); }
    const val = s[parts[2]];
    if (val === undefined) process.exit(1);
    if (Array.isArray(val)) console.log(val.map(x => /\\s/.test(String(x)) ? "'" + String(x) + "'" : String(x)).join(' '));
    else console.log(String(val));
    process.exit(0);
}
process.exit(0);
`;
    fs.writeFileSync(uciBin, script, { mode: 0o755 });
}

// =========================================================================
// 1. acme.sh v2 tests
// =========================================================================

test('acme.sh v2 issues wildcard+root multi-SAN cert, isolates CA config-home, and strips SAVED_* credentials', (t) => {
    const tmp = makeTemp(t, 'minigate-acme-issue-');
    const binDir = path.join(tmp, 'bin');
    const acmeHome = path.join(tmp, 'acme-data');
    const caBase = path.join(tmp, 'acme-ca');
    const certDir = path.join(tmp, 'certs');
    const cacheFile = path.join(tmp, 'certs.cache');
    const argsLog = path.join(tmp, 'acme-calls.log');

    fs.mkdirSync(path.join(acmeHome, 'dnsapi'), { recursive: true });
    fs.mkdirSync(path.join(caBase, 'letsencrypt'), { recursive: true });
    fs.writeFileSync(path.join(caBase, 'letsencrypt', 'account.conf'), [
        "SAVED_CF_Token='stale-leaked-token'",
        "SAVED_Ali_Secret='stale-ali-secret'",
        "ACCOUNT_EMAIL='keep@example.com'"
    ].join('\n') + '\n');

    // Generate a real cert template that fake acme.sh --install-cert copies into place
    const tplDir = path.join(tmp, 'tpl');
    generateCert(tplDir, { cn: '*.example.com', sans: ['*.example.com', 'example.com'], issuerOrg: "Let's Encrypt", days: 89 });

    const fakeAcmeBin = path.join(acmeHome, 'acme.sh');
    fs.writeFileSync(fakeAcmeBin, `#!/bin/sh
printf 'CALL:%s|CF=%s\n' "$*" "\${CF_Token:-}" >> ${JSON.stringify(argsLog)}
# Check SAVED_* was cleaned before issuance
case "$*" in
    *--issue*)
        if grep -q '^SAVED_' "${caBase}/letsencrypt/account.conf" 2>/dev/null; then
            echo "ERROR: SAVED_ leaked before issue" >&2
            exit 9
        fi
        # Simulate acme.sh writing SAVED_CF_Token and installing certs during --issue
        printf "SAVED_CF_Token='should-be-cleaned-after'\n" >> "${caBase}/letsencrypt/account.conf"
        key_dst="" full_dst="" cert_dst=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --key-file) key_dst="$2"; shift 2 ;;
                --fullchain-file) full_dst="$2"; shift 2 ;;
                --cert-file) cert_dst="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        [ -n "$key_dst" ] && cp ${JSON.stringify(path.join(tplDir, 'key.pem'))} "$key_dst"
        [ -n "$full_dst" ] && cp ${JSON.stringify(path.join(tplDir, 'fullchain.pem'))} "$full_dst"
        [ -n "$cert_dst" ] && cp ${JSON.stringify(path.join(tplDir, 'fullchain.pem'))} "$cert_dst"
        exit 0
        ;;
esac
exit 0
`, { mode: 0o755 });

    writeMockUci(binDir, {
        acme: { _type: 'acme', enabled: '1', ca: 'letsencrypt', email: 'admin@example.com', key_type: 'ec-256', renew_days: '30' },
        prov_cf: { _type: 'provider', type: 'cloudflare', enabled: '1', api_token: 'cf-live-tok' },
        cert_wc: {
            _type: 'cert', enabled: '1', source: 'acme_dns', provider: 'prov_cf',
            domains: ['*.example.com', 'example.com'], staging: '0', auto_renew: '1'
        }
    });

    const res = spawnSync('/bin/sh', [acmeSh, 'issue', 'cert_wc'], {
        encoding: 'utf8',
        env: {
            ...process.env,
            PATH: `${binDir}:${process.env.PATH}`,
            MINIGATE_LIB_DIR: libDir,
            MINIGATE_PROVIDERS_DIR: providersDir,
            MINIGATE_ACME_HOME: acmeHome,
            MINIGATE_ACME_CA_BASE: caBase,
            MINIGATE_CERT_DIR: certDir,
            MINIGATE_CERTS_CACHE: cacheFile,
            MINIGATE_ACME_LOG: path.join(tmp, 'acme.log'),
            MINIGATE_ACME_STATE: path.join(tmp, 'acme.state'),
            MINIGATE_CERT_STATE_DIR: path.join(tmp, 'cert-states'),
            MINIGATE_ACME_LOCK: path.join(tmp, 'acme.lock'),
            MINIGATE_PROXY_SCRIPT: path.join(tmp, 'no-proxy.sh')
        }
    });
    assert.equal(res.status, 0, res.stderr || res.stdout);

    const calls = fs.readFileSync(argsLog, 'utf8');
    assert.match(calls, /--config-home .*\/acme-ca\/letsencrypt/);
    assert.match(calls, /--issue .*--dns dns_cf/);
    assert.match(calls, /-d \*\.example\.com -d example\.com/);
    assert.match(calls, /\|CF=cf-live-tok/);

    // Verify SAVED_* was cleaned AFTER issuance too, while non-SAVED account lines remained
    const acctConf = fs.readFileSync(path.join(caBase, 'letsencrypt', 'account.conf'), 'utf8');
    assert.doesNotMatch(acctConf, /^SAVED_/m);
    assert.match(acctConf, /ACCOUNT_EMAIL='keep@example\.com'/);

    // No legacy root symlink created
    assert.equal(fs.existsSync(path.join(certDir, 'example.com')), false);
    assert.equal(fs.existsSync(path.join(certDir, 'cert_wc', 'fullchain.pem')), true);
    assert.equal(fs.statSync(path.join(certDir, 'cert_wc', 'key.pem')).mode & 0o777, 0o600);

    // Verify 5-column TSV certs.cache
    const cacheLine = fs.readFileSync(cacheFile, 'utf8').trim();
    const cols = cacheLine.split('\t');
    assert.equal(cols.length, 5);
    assert.equal(cols[0], 'cert_wc');
    assert.equal(cols[1], 'prod');
    assert.ok(Number(cols[2]) > Math.floor(Date.now() / 1000));
    assert.match(cols[3], /\*\.example\.com/);
    assert.match(cols[3], /(^|,)example\.com(,|$)/);
    assert.equal(cols[4], path.join(certDir, 'cert_wc'));
});

test('acme.sh v2 import validates cert/key pubkey match, inspect outputs JSON, and delete supports custom cert_dir', (t) => {
    const tmp = makeTemp(t, 'minigate-acme-import-');
    const binDir = path.join(tmp, 'bin');
    const certDir = path.join(tmp, 'certs');
    const cacheFile = path.join(tmp, 'certs.cache');

    const pairA = generateCert(path.join(tmp, 'pairA'), { cn: 'app.example.com', sans: ['app.example.com', 'api.example.com'], issuerOrg: 'Custom CA' });
    const pairB = generateCert(path.join(tmp, 'pairB'), { cn: 'other.example.com', sans: ['other.example.com'], issuerOrg: 'Other CA' });
    const customMigratedDir = path.join(certDir, 'legacy.example.com');
    generateCert(customMigratedDir, { cn: 'legacy.example.com', sans: ['legacy.example.com'], issuerOrg: '(STAGING) Pretend Pear' });

    writeMockUci(binDir, {
        cert_up: { _type: 'cert', enabled: '1', source: 'manual', domains: ['app.example.com', 'api.example.com'] },
        cert_mig: { _type: 'cert', enabled: '1', source: 'acme_dns', cert_dir: customMigratedDir, domains: ['legacy.example.com'] }
    });

    const env = {
        ...process.env,
        PATH: `${binDir}:${process.env.PATH}`,
        MINIGATE_LIB_DIR: libDir,
        MINIGATE_PROVIDERS_DIR: providersDir,
        MINIGATE_CERT_DIR: certDir,
        MINIGATE_CERTS_CACHE: cacheFile,
        MINIGATE_ACME_LOG: path.join(tmp, 'acme.log'),
        MINIGATE_ACME_STATE: path.join(tmp, 'acme.state'),
        MINIGATE_CERT_STATE_DIR: path.join(tmp, 'cert-states'),
        MINIGATE_ACME_LOCK: path.join(tmp, 'acme.lock'),
        MINIGATE_PROXY_SCRIPT: path.join(tmp, 'no-proxy.sh')
    };

    // 1. Mismatched cert & key must fail
    const bad = spawnSync('/bin/sh', [acmeSh, 'import', 'cert_up', pairA.cert, pairB.key], { encoding: 'utf8', env });
    assert.notEqual(bad.status, 0);
    const badJson = JSON.parse(bad.stdout.trim());
    assert.equal(badJson.success, false);
    assert.match(badJson.message, /不匹配/);

    // 2. Matching cert & key succeeds with 0600 private key
    const ok = spawnSync('/bin/sh', [acmeSh, 'import', 'cert_up', pairA.cert, pairA.key], { encoding: 'utf8', env });
    assert.equal(ok.status, 0, ok.stderr || ok.stdout);
    const okJson = JSON.parse(ok.stdout.trim());
    assert.equal(okJson.success, true);
    assert.deepEqual(okJson.domains, ['app.example.com', 'api.example.com']);
    assert.equal(fs.statSync(path.join(certDir, 'cert_up', 'key.pem')).mode & 0o777, 0o600);

    // 3. inspect returns complete metadata including staging detection
    const insp = spawnSync('/bin/sh', [acmeSh, 'inspect', 'cert_up'], { encoding: 'utf8', env });
    assert.equal(insp.status, 0, insp.stderr);
    const inspJson = JSON.parse(insp.stdout.trim());
    assert.equal(inspJson.success, true);
    assert.equal(inspJson.staging, false);
    assert.deepEqual(inspJson.sans, ['app.example.com', 'api.example.com']);
    assert.ok(inspJson.fingerprint.length > 20);
    assert.ok(inspJson.days_left >= 58);

    const inspStg = spawnSync('/bin/sh', [acmeSh, 'inspect', 'cert_mig'], { encoding: 'utf8', env });
    assert.equal(inspStg.status, 0, inspStg.stderr);
    assert.equal(JSON.parse(inspStg.stdout.trim()).staging, true);

    // 4. delete with explicit custom cert_dir removes migrated directory even without UCI lookup, and blocks path traversal
    const delTrav = spawnSync('/bin/sh', [acmeSh, 'delete', 'cert_mig', `${certDir}/../pairA`], { encoding: 'utf8', env });
    assert.equal(delTrav.status, 0);
    assert.equal(fs.existsSync(path.join(tmp, 'pairA')), true, 'path traversal must never delete outside CERT_DIR');

    const delCustom = spawnSync('/bin/sh', [acmeSh, 'delete', 'cert_mig', customMigratedDir], { encoding: 'utf8', env });
    assert.equal(delCustom.status, 0, delCustom.stderr);
    assert.equal(fs.existsSync(customMigratedDir), false, 'explicit custom cert_dir must be removed');
});

// =========================================================================
// 2. proxy.sh v2 tests
// =========================================================================

test('proxy.sh v2 handles single-site 308, no-cert strict skip, RFC 6125 SAN matching, HTTPS/gRPC, staging HSTS guard, dedup Geo + whitelist, and LAN IPv6', (t) => {
    const tmp = makeTemp(t, 'minigate-proxy-v2-');
    const binDir = path.join(tmp, 'bin');
    const certDir = path.join(tmp, 'certs');
    const cacheFile = path.join(tmp, 'certs.cache');
    const sitesDir = path.join(tmp, 'nginx/sites');
    const streamsDir = path.join(tmp, 'nginx/streams');
    const authDir = path.join(tmp, 'nginx/auth');
    const customDir = path.join(tmp, 'nginx/custom');
    const nginxConf = path.join(tmp, 'nginx/minigate.conf');
    const lanHosts = path.join(tmp, 'hosts/minigate');

    // Create 3 certs:
    // - cert_wc_prod: *.example.com + example.com (prod, 80 days)
    // - cert_exact_prod: nas.example.com (prod, 40 days) -> exact beats wildcard!
    // - cert_stg: stg.example.net (staging, 60 days) -> forces HSTS off!
    const wcDir = path.join(certDir, 'cert_wc_prod');
    const exDir = path.join(certDir, 'cert_exact_prod');
    const stgDir = path.join(certDir, 'cert_stg');
    generateCert(wcDir, { cn: '*.example.com', sans: ['*.example.com', 'example.com'], issuerOrg: "Let's Encrypt", days: 80 });
    generateCert(exDir, { cn: 'nas.example.com', sans: ['nas.example.com'], issuerOrg: "Let's Encrypt", days: 40 });
    generateCert(stgDir, { cn: 'stg.example.net', sans: ['stg.example.net'], issuerOrg: '(STAGING) Artificial Apricot', days: 60 });

    const now = Math.floor(Date.now() / 1000);
    fs.writeFileSync(cacheFile, [
        `cert_wc_prod\tprod\t${now + 80 * 86400}\t*.example.com,example.com\t${wcDir}`,
        `cert_exact_prod\tprod\t${now + 40 * 86400}\tnas.example.com\t${exDir}`,
        `cert_stg\tstaging\t${now + 60 * 86400}\tstg.example.net\t${stgDir}`
    ].join('\n') + '\n');

    fs.mkdirSync(authDir, { recursive: true });
    fs.writeFileSync(path.join(authDir, 'p_nas.htpasswd'), 'admin:$6$salt$hash\n', { mode: 0o600 });
    fs.mkdirSync(customDir, { recursive: true });
    fs.writeFileSync(path.join(customDir, 'p_nas.inc'), '# custom snippet\n', { mode: 0o600 });

    writeMockUci(binDir, {
        global: {
            _type: 'global', schema_version: '2', enabled: '1', ipv6_listen: '1',
            http_redirect: '1', lan_dns: '1', lan_ip: '192.168.1.1', lan_ip6: 'fd00::1',
            access_enabled: '1', access_regions: ['510000', '110000'], access_whitelist: ['198.51.100.0/24']
        },
        p_nas: {
            _type: 'proxy', enabled: '1', name: 'NAS', domain: 'nas.example.com', aliases: ['files.example.com'],
            listen_port: '443', target_scheme: 'https', target_addr: '192.168.1.50', target_port: '5001',
            target_ssl_verify: '0', target_sni: 'nas.internal', ssl: '1', cert_mode: 'auto',
            http_redirect: 'inherit', http2: '1', hsts: '1',
            access_mode: 'geo', access_regions: ['110000', '510000'],
            allow_ip: ['203.0.113.5'], deny_ip: ['203.0.113.9'],
            auth_enabled: '1', auth_realm: 'NAS Area', noindex: '1', lan_dns: 'inherit',
            custom_req_header: ['X-Safe: bearer-token', 'X-Bad: foo; evil'],
            custom_resp_header: ['X-Frame-Options: SAMEORIGIN'],
            extra_conf_enabled: '1'
        },
        loc_api: {
            _type: 'proxy_location', proxy: 'p_nas', enabled: '1', match_type: 'prefix',
            path: '/grpc', target_scheme: 'grpcs', target_addr: '127.0.0.1', target_port: '50051',
            target_ssl_verify: '0'
        },
        p_stg: {
            _type: 'proxy', enabled: '1', name: 'StagingApp', domain: 'stg.example.net',
            listen_port: '8443', target_scheme: 'http', target_addr: '127.0.0.1', target_port: '8080',
            ssl: '1', cert_mode: 'auto', http_redirect: '1', hsts: '2', lan_dns: '0',
            access_mode: 'geo', access_regions: ['510000', '110000']
        },
        p_nocert: {
            _type: 'proxy', enabled: '1', name: 'NoCertSite', domain: 'deep.sub.example.com',
            listen_port: '443', target_scheme: 'http', target_addr: '127.0.0.1', target_port: '9000',
            ssl: '1', cert_mode: 'auto'
        }
    });

    // Mock nginx -t and stream module file for proxy.sh test & prepare
    const mockNginx = path.join(binDir, 'nginx');
    fs.writeFileSync(mockNginx, '#!/bin/sh\necho "nginx: configuration file syntax is ok"\nexit 0\n', { mode: 0o755 });
    const mockStreamMod = path.join(tmp, 'ngx_stream_module.so');
    fs.writeFileSync(mockStreamMod, '');

    const env = {
        ...process.env,
        PATH: `${binDir}:${process.env.PATH}`,
        MINIGATE_NGINX_CONF: nginxConf,
        MINIGATE_SITES_DIR: sitesDir,
        MINIGATE_STREAMS_DIR: streamsDir,
        MINIGATE_CUSTOM_CONF_DIR: customDir,
        MINIGATE_AUTH_DIR: authDir,
        MINIGATE_CERT_DIR: certDir,
        MINIGATE_CERTS_CACHE: cacheFile,
        MINIGATE_GEO_DIR: geoDir,
        MINIGATE_SOCKET_DIR: path.join(tmp, 'run'),
        MINIGATE_LAN_HOSTS_FILE: lanHosts,
        MINIGATE_LAN_DOMAINS_FILE: path.join(tmp, 'run/lan_domains.list'),
        MINIGATE_PROXY_LOCK: path.join(tmp, 'proxy.lock'),
        MINIGATE_PROXY_STATUS: path.join(tmp, 'run/proxy.status'),
        MINIGATE_LOGFILE: path.join(tmp, 'proxy.log'),
        MINIGATE_NGINX_ERROR_LOG: path.join(tmp, 'nginx-err.log'),
        MINIGATE_ACCESS_LOG: path.join(tmp, 'access.log'),
        MINIGATE_PID_FILE: path.join(tmp, 'nginx.pid'),
        MINIGATE_STREAM_MODULE: mockStreamMod,
        MINIGATE_MIGRATE_SCRIPT: path.join(tmp, 'no-migrate.sh')
    };

    const prep = spawnSync('/bin/sh', [proxySh, 'prepare'], { encoding: 'utf8', env });
    assert.equal(prep.status, 0, prep.stderr || prep.stdout);

    const mainConf = fs.readFileSync(nginxConf, 'utf8');
    // Single-site 308 stream block must be loaded for port 8443 as well as 443
    assert.match(mainConf, /stream\s*\{[\s\S]*include .*streams\/\*\.conf;/);
    // Deduplicated Geo: both p_nas (110000,510000) and p_stg (510000,110000) share ONE 8-hex geo variable
    const geoVars = mainConf.match(/geo \$minigate_client_addr \$minigate_geo_[0-9a-f]{8}\b/g) || [];
    assert.equal(geoVars.length, 1, 'identical sorted region sets must deduplicate into one geo block');
    // Global whitelist present in geo block
    assert.match(mainConf, /198\.51\.100\.0\/24 1;/);

    const siteFiles = fs.readdirSync(sitesDir).filter(f => f.endsWith('.conf'));
    const allSites = siteFiles.map(f => fs.readFileSync(path.join(sitesDir, f), 'utf8')).join('\n');

    // RFC 6125: p_nas matched cert_exact_prod (exact beats wildcard); deep.sub.example.com NOT matched by *.example.com and strictly skipped
    assert.match(allSites, new RegExp(`ssl_certificate\\s+${exDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/fullchain\\.pem;`));
    assert.doesNotMatch(allSites, /deep\.sub\.example\.com/, 'v2 site without matching cert must be strictly skipped');

    // HTTPS + gRPCS upstream directives + HSTS on prod cert + header injection rejected
    assert.match(allSites, /proxy_pass https:\/\/192\.168\.1\.50:5001;/);
    assert.match(allSites, /proxy_ssl_server_name on;/);
    assert.match(allSites, /proxy_ssl_verify off;/);
    assert.match(allSites, /proxy_ssl_name nas\.internal;/);
    assert.match(allSites, /grpc_pass grpcs:\/\/127\.0\.0\.1:50051;/);
    assert.match(allSites, /Strict-Transport-Security "max-age=31536000"/);
    assert.match(allSites, /proxy_set_header X-Safe "bearer-token";/);
    assert.doesNotMatch(allSites, /X-Bad/, 'header with semicolon must be rejected');
    assert.match(allSites, /add_header X-Frame-Options "SAMEORIGIN" always;/);
    assert.match(allSites, /auth_basic "NAS Area";/);
    assert.match(allSites, /X-Robots-Tag "noindex, nofollow, noarchive"/);

    // Staging cert site (p_stg) must NOT emit Strict-Transport-Security even though hsts='2'
    const stgFile = siteFiles.find(f => fs.readFileSync(path.join(sitesDir, f), 'utf8').includes('stg.example.net'));
    assert.ok(stgFile, 'staging site conf must exist');
    const stgConf = fs.readFileSync(path.join(sitesDir, stgFile), 'utf8');
    assert.doesNotMatch(stgConf, /Strict-Transport-Security/, 'staging cert must disable HSTS');

    // Warnings recorded for skipped no-cert site and staging+HSTS
    const statusText = fs.readFileSync(path.join(tmp, 'run/proxy.status'), 'utf8');
    assert.match(statusText, /deep\.sub\.example\.com/);
    assert.match(statusText, /HSTS|测试证书/);

    // Dual-stack LAN hosts written via sync-lan-dns for nas.example.com + files.example.com, excluding p_stg (lan_dns='0')
    const lanRes = spawnSync('/bin/sh', [proxySh, 'sync-lan-dns'], { encoding: 'utf8', env });
    assert.equal(lanRes.status, 0, lanRes.stderr || lanRes.stdout);
    const hostsText = fs.readFileSync(lanHosts, 'utf8');
    assert.match(hostsText, /192\.168\.1\.1 nas\.example\.com/);
    assert.match(hostsText, /fd00::1 nas\.example\.com/);
    assert.match(hostsText, /192\.168\.1\.1 files\.example\.com/);
    assert.doesNotMatch(hostsText, /stg\.example\.net/);

    // CLI subcommands: validate, preview, test, cert-match
    const valRes = spawnSync('/bin/sh', [proxySh, 'validate'], { encoding: 'utf8', env });
    const valJson = JSON.parse(valRes.stdout.trim());
    assert.equal(valJson.summary.total, 3);
    assert.ok(valJson.issues.some(i => i.type === 'missing_cert' && i.domain === 'deep.sub.example.com'));
    assert.ok(valJson.issues.some(i => i.type === 'staging_cert' && i.domain === 'stg.example.net'));

    const prevRes = spawnSync('/bin/sh', [proxySh, 'preview', 'p_nas'], { encoding: 'utf8', env });
    assert.equal(prevRes.status, 0);
    assert.match(prevRes.stdout, /server_name nas\.example\.com files\.example\.com;/);

    const testRes = spawnSync('/bin/sh', [proxySh, 'test'], { encoding: 'utf8', env });
    assert.equal(testRes.status, 0);
    const testJson = JSON.parse(testRes.stdout.trim());
    assert.equal(testJson.ok, true);

    // cert-match RFC 6125 check
    const cmExact = JSON.parse(spawnSync('/bin/sh', [proxySh, 'cert-match', 'nas.example.com', 'auto'], { encoding: 'utf8', env }).stdout.trim());
    assert.equal(cmExact.matched, true);
    assert.equal(cmExact.cert_id, 'cert_exact_prod');
    assert.equal(cmExact.match_type, 'exact');

    const cmWild = JSON.parse(spawnSync('/bin/sh', [proxySh, 'cert-match', 'blog.example.com', 'auto'], { encoding: 'utf8', env }).stdout.trim());
    assert.equal(cmWild.matched, true);
    assert.equal(cmWild.cert_id, 'cert_wc_prod');
    assert.equal(cmWild.match_type, 'wildcard');

    const cmDeep = JSON.parse(spawnSync('/bin/sh', [proxySh, 'cert-match', 'a.b.example.com', 'auto'], { encoding: 'utf8', env }).stdout.trim());
    assert.equal(cmDeep.matched, false);
});

test('proxy.sh trim-logs truncates oversized auxiliary logs and notifies top-level login_guard via USR1', (t) => {
    const tmp = makeTemp(t, 'minigate-trim-');
    const accessLog = path.join(tmp, 'access.log');
    const acmeLog = path.join(tmp, 'acme.log');
    const updateLog = path.join(tmp, 'update.log');
    const usr1Marker = path.join(tmp, 'got-usr1');
    const dummyLg = path.join(tmp, 'login_guard.sh');

    fs.writeFileSync(accessLog, 'line\n'.repeat(800));
    fs.writeFileSync(acmeLog, 'acme-entry\n'.repeat(800));
    fs.writeFileSync(updateLog, 'upd-entry\n'.repeat(800));
    fs.writeFileSync(dummyLg, `#!/bin/sh
trap 'echo GOT_USR1 > ${JSON.stringify(usr1Marker)}; exit 0' USR1
sleep 10 &
wait $!
`, { mode: 0o755 });

    const { spawn } = require('node:child_process');
    const child = spawn('/bin/sh', [dummyLg, 'run'], { stdio: 'ignore' });
    t.after(() => { try { child.kill('SIGKILL'); } catch {} });

    // Give dummy login_guard.sh run a moment to register USR1 trap
    spawnSync('/bin/sh', ['-c', 'sleep 0.15']);

    const res = spawnSync('/bin/sh', [proxySh, 'trim-logs'], {
        encoding: 'utf8',
        env: {
            ...process.env,
            MINIGATE_ACCESS_LOG: accessLog,
            MINIGATE_ACME_LOG: acmeLog,
            MINIGATE_UPDATE_LOG: updateLog,
            MINIGATE_ACCESS_LOG_MAX: '1024',
            MINIGATE_AUX_LOG_MAX: '1024'
        }
    });
    assert.equal(res.status, 0, res.stderr);
    spawnSync('/bin/sh', ['-c', 'sleep 0.15']);

    assert.equal(fs.statSync(accessLog).size, 0, 'oversized access.log must be truncated in place');
    assert.ok(fs.statSync(acmeLog).size < 6000 && fs.statSync(acmeLog).size > 0, 'acme.log trimmed keeping tail');
    assert.ok(fs.statSync(updateLog).size < 6000 && fs.statSync(updateLog).size > 0, 'update.log trimmed keeping tail');
    assert.equal(fs.existsSync(usr1Marker), true, 'top-level login_guard.sh run must receive real USR1 signal');
});
