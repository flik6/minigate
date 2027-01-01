const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const script = path.join(root, 'root/usr/lib/minigate/proxy.sh');

function shQuote(value) {
    return "'" + String(value).replace(/'/g, "'\\''") + "'";
}

function createFixture(t, { db, nginxFails = false, ssLine = '' } = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'minigate-listener-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    fs.mkdirSync(path.join(dir, 'sites'));

    const dbFile = path.join(dir, 'uci.db');
    if (db !== undefined) fs.writeFileSync(dbFile, db.trim() + '\n');
    fs.writeFileSync(path.join(bin, 'uci'), `#!/bin/sh
DB=${JSON.stringify(dbFile)}
[ "$1" = "-q" ] && shift
case "$1" in
    show) grep "^$2" "$DB" ;;
    get) v=$(grep "^$2=" "$DB" | head -1 | cut -d= -f2-); [ -n "$v" ] && echo "$v" || exit 1 ;;
esac
`, { mode: 0o755 });

    fs.writeFileSync(path.join(bin, 'nginx'), `#!/bin/sh
[ "$1" = "-v" ] && { echo "nginx version: nginx/1.26.3" >&2; exit 0; }
${nginxFails ? 'echo "nginx: [emerg] unknown directive" >&2; exit 1' : 'exit 0'}
`, { mode: 0o755 });

    fs.writeFileSync(path.join(bin, 'openssl'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });

    const ssOut = ssLine ? `printf '%s\\n' ${shQuote(ssLine)}` : ':';
    fs.writeFileSync(path.join(bin, 'ss'), `#!/bin/sh
for a in "$@"; do
    case "$a" in
        *:8443*) ${ssOut}; exit 0 ;;
    esac
done
exit 0
`, { mode: 0o755 });

    const streamModule = path.join(dir, 'ngx_stream_module.so');
    fs.writeFileSync(streamModule, '');

    const certsDir = path.join(dir, 'certs');
    const writeCert = (id, sans) => {
        const cdir = path.join(certsDir, id);
        fs.mkdirSync(cdir, { recursive: true });
        fs.writeFileSync(path.join(cdir, 'fullchain.pem'), '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n');
        fs.writeFileSync(path.join(cdir, 'key.pem'), 'fake-key-material');
        return { id, dir: cdir, sans };
    };
    const certNas = writeCert('cert_nas', 'nas.example.com');
    const certWc = writeCert('cert_wc', '*.example.com,example.com');
    const cacheFile = path.join(dir, 'certs.cache');
    const expires = String(Math.floor(Date.now() / 1000) + 90 * 86400);
    fs.writeFileSync(cacheFile, [
        `${certNas.id}\tprod\t${expires}\t${certNas.sans}\t${certNas.dir}`,
        `${certWc.id}\tprod\t${expires}\t${certWc.sans}\t${certWc.dir}`
    ].join('\n') + '\n');

    const baseEnv = {
        MINIGATE_PROXY_LOCK: path.join(dir, 'proxy.lock'),
        MINIGATE_PROXY_STATUS: path.join(dir, 'proxy.status'),
        MINIGATE_NGINX_CONF: path.join(dir, 'main.conf'),
        MINIGATE_MIME_TYPES: '/dev/null',
        MINIGATE_SITES_DIR: path.join(dir, 'sites'),
        MINIGATE_STREAMS_DIR: path.join(dir, 'streams'),
        MINIGATE_STREAM_MODULE: streamModule,
        MINIGATE_CERT_DIR: certsDir,
        MINIGATE_CERTS_CACHE: cacheFile,
        MINIGATE_DEFAULT_CERT_DIR: path.join(certsDir, '_default'),
        MINIGATE_AUTH_DIR: path.join(dir, 'auth'),
        MINIGATE_CUSTOM_CONF_DIR: path.join(dir, 'custom'),
        MINIGATE_LOGFILE: path.join(dir, 'proxy.log'),
        MINIGATE_SOCKET_DIR: path.join(dir, 'sock'),
        MINIGATE_LAN_DOMAINS_FILE: path.join(dir, 'lan_domains.list'),
        MINIGATE_LAN_HOSTS_FILE: path.join(dir, 'hosts/minigate'),
        MINIGATE_PID_FILE: path.join(dir, 'nginx.pid'),
        MINIGATE_NGINX_ERROR_LOG: path.join(dir, 'nginx-error.log'),
        MINIGATE_ACCESS_LOG: path.join(dir, 'access.log'),
        MINIGATE_ACME_LOG: path.join(dir, 'acme.log'),
        MINIGATE_UPDATE_LOG: path.join(dir, 'update.log'),
        MINIGATE_MIGRATE_SCRIPT: path.join(dir, 'no-migrate.sh'),
        MINIGATE_ACME_SCRIPT: path.join(dir, 'no-acme.sh'),
        MINIGATE_SKIP_NFT: '1',
        MINIGATE_PROXY_LIBRARY_ONLY: '0'
    };

    function run(args, extraEnv = {}) {
        return spawnSync('/bin/sh', [script, ...args], {
            encoding: 'utf8',
            env: {
                ...process.env,
                PATH: `${bin}:${process.env.PATH || ''}`,
                TMPDIR: dir,
                ...baseEnv,
                ...extraEnv
            }
        });
    }

    return { dir, bin, env: baseEnv, run, dbFile, certNas, certWc, streamModule };
}

function defaultDb() {
    return `
minigate.global=global
minigate.global.schema_version=2
minigate.global.enabled=1
minigate.global.ipv6_listen=0
minigate.global.http_redirect=0
minigate.l1=listener
minigate.l1.enabled=1
minigate.l1.name=Main HTTPS
minigate.l1.port=8443
minigate.l1.ssl=1
minigate.l1.http_redirect=1
minigate.l1.http2=inherit
minigate.l1.ipv6=inherit
minigate.p1=proxy
minigate.p1.enabled=1
minigate.p1.name=NAS
minigate.p1.domain=nas.example.com
minigate.p1.listener=l1
minigate.p1.listen_port=443
minigate.p1.ssl=1
minigate.p1.http_redirect=0
minigate.p1.target_addr=192.168.2.10
minigate.p1.target_port=5000
`;
}

function withoutSection(db, section) {
    const prefix = `minigate.${section}=`;
    const childPrefix = `minigate.${section}.`;
    return db.split('\n').filter(line => line !== prefix && !line.startsWith(childPrefix)).join('\n');
}

function readSites(fx) {
    const dir = path.join(fx.dir, 'sites');
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).filter(name => name.endsWith('.conf')).sort().map(name => ({
        name,
        content: fs.readFileSync(path.join(dir, name), 'utf8')
    }));
}

function siteFor(fx, domain) {
    const matches = readSites(fx).filter(site => site.content.includes(domain));
    assert.equal(matches.length, 1, `expected exactly one site config containing ${domain}`);
    return matches[0];
}

function readStreams(fx) {
    const dir = path.join(fx.dir, 'streams');
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).filter(name => name.endsWith('.conf')).sort().map(name => ({
        name,
        content: fs.readFileSync(path.join(dir, name), 'utf8')
    }));
}

function readMain(fx) {
    return fs.readFileSync(path.join(fx.dir, 'main.conf'), 'utf8');
}

function readStatus(fx) {
    const file = path.join(fx.dir, 'proxy.status');
    return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
}

function generationLeftovers(fx) {
    return fs.readdirSync(fx.dir).filter(name => name.startsWith('minigate-gen.'));
}

function parseJsonOutput(res) {
    return JSON.parse(res.stdout.trim());
}

// =========================================================================
// 1. proxy.sh generate fixture
// =========================================================================

test('proxy.sh generate resolves an enabled mux listener: stream listens on 8443, site uses SSL socket and HTTP redirect returns 308', (t) => {
    const fx = createFixture(t, { db: defaultDb() });
    const result = fx.run(['prepare']);
    assert.equal(result.status, 0, result.stderr || result.stdout);

    const streams = readStreams(fx);
    assert.deepEqual(streams.map(s => s.name), ['stream_8443.conf']);
    const stream = streams[0].content;
    assert.match(stream, /listen 8443;/);
    assert.match(stream, /ssl_preread on;/);
    assert.match(stream, /proxy_protocol on;/);
    assert.match(stream, /proxy_pass \$minigate_backend_8443;/);
    assert.match(stream, /unix:[^\n]*\/http_8443\.sock;/);
    assert.match(stream, /unix:[^\n]*\/https_8443\.sock;/);

    const site = siteFor(fx, 'nas.example.com');
    assert.match(site.content, /listen unix:[^;\n]*\/https_8443\.sock ssl proxy_protocol;/);
    assert.match(site.content, /server_name nas\.example\.com;/);
    assert.match(site.content, /http2 on;/);
    assert.match(site.content, /ssl_certificate [^\n]*cert_nas\/fullchain\.pem;/);
    assert.match(site.content, /proxy_pass http:\/\/192\.168\.2\.10:5000;/);
    assert.match(site.content, /listen unix:[^;\n]*\/http_8443\.sock proxy_protocol;/);
    assert.match(site.content, /return 308 https:\/\/nas\.example\.com:8443\$request_uri;/);

    const main = readMain(fx);
    assert.match(main, /load_module [^\n]*ngx_stream_module\.so;/);
    assert.match(main, /stream \{\n    include [^\n]*\/streams\/\*\.conf;\n\}/);
    assert.match(main, /include [^\n]*\/sites\/\*\.conf;/);
    assert.match(readStatus(fx), /^result=ok$/m);
    assert.deepEqual(generationLeftovers(fx), [], 'temporary generation directory is removed');
});

test('proxy.sh generate skips a proxy bound to a disabled listener and records a warning in proxy.status', (t) => {
    const db = defaultDb().replace('minigate.l1.enabled=1', 'minigate.l1.enabled=0');
    const fx = createFixture(t, { db });
    const result = fx.run(['prepare']);
    assert.equal(result.status, 0, result.stderr || result.stdout);

    assert.deepEqual(readSites(fx), [], 'disabled listener must skip its bound proxy');
    assert.deepEqual(readStreams(fx), []);
    assert.doesNotMatch(readMain(fx), /^stream \{/m);

    const status = readStatus(fx);
    assert.match(status, /^result=ok$/m);
    assert.match(status, /^warning=.*nas\.example\.com.*入口端口 8443 已停用/m);
});

test('proxy.sh generate skips a proxy referencing a missing listener and warns', (t) => {
    const fx = createFixture(t, { db: withoutSection(defaultDb(), 'l1') });
    const result = fx.run(['prepare']);
    assert.equal(result.status, 0, result.stderr || result.stdout);

    assert.deepEqual(readSites(fx), []);
    assert.deepEqual(readStreams(fx), []);
    assert.doesNotMatch(readMain(fx), /^stream \{/m);

    const status = readStatus(fx);
    assert.match(status, /^result=ok$/m);
    assert.match(status, /^warning=.*nas\.example\.com.*入口端口 l1 不存在/m);
});

test('proxy.sh generate renders a plain HTTP site when the listener has ssl=0', (t) => {
    const db = defaultDb().replace('minigate.l1.ssl=1', 'minigate.l1.ssl=0');
    const fx = createFixture(t, { db });
    const result = fx.run(['prepare']);
    assert.equal(result.status, 0, result.stderr || result.stdout);

    const site = siteFor(fx, 'nas.example.com');
    assert.match(site.content, /listen 8443;/);
    assert.match(site.content, /server_name nas\.example\.com;/);
    assert.doesNotMatch(site.content, /listen 8443 ssl/);
    assert.doesNotMatch(site.content, /https_8443\.sock/);
    assert.doesNotMatch(site.content, /ssl_certificate/);
    assert.doesNotMatch(site.content, /http2/);
    assert.doesNotMatch(site.content, /return 308/);
    assert.match(site.content, /proxy_pass http:\/\/192\.168\.2\.10:5000;/);

    assert.deepEqual(readStreams(fx), []);
    assert.doesNotMatch(readMain(fx), /^stream \{/m);
    assert.match(readStatus(fx), /^result=ok$/m);
});

test('proxy.sh generate applies listener http2=0 and ipv6=1 overrides', (t) => {
    const db = defaultDb()
        .replace('minigate.l1.http_redirect=1', 'minigate.l1.http_redirect=0')
        .replace('minigate.l1.http2=inherit', 'minigate.l1.http2=0')
        .replace('minigate.l1.ipv6=inherit', 'minigate.l1.ipv6=1');
    const fx = createFixture(t, { db });
    const result = fx.run(['prepare']);
    assert.equal(result.status, 0, result.stderr || result.stdout);

    const site = siteFor(fx, 'nas.example.com');
    assert.match(site.content, /listen 8443 ssl;/);
    assert.match(site.content, /listen \[::\]:8443 ssl;/);
    assert.doesNotMatch(site.content, /http2/);
    assert.doesNotMatch(site.content, /return 308/);

    assert.deepEqual(readStreams(fx), []);
    assert.doesNotMatch(readMain(fx), /^stream \{/m);
});

test('proxy.sh generate keeps legacy behavior for a proxy without a listener reference', (t) => {
    const db = `
minigate.global=global
minigate.global.schema_version=2
minigate.global.enabled=1
minigate.global.ipv6_listen=0
minigate.global.http_redirect=0
minigate.l1=listener
minigate.l1.enabled=1
minigate.l1.name=Main HTTPS
minigate.l1.port=8443
minigate.l1.ssl=1
minigate.l1.http_redirect=1
minigate.p_legacy=proxy
minigate.p_legacy.enabled=1
minigate.p_legacy.domain=legacy.example.com
minigate.p_legacy.listen_port=9443
minigate.p_legacy.ssl=1
minigate.p_legacy.http_redirect=0
minigate.p_legacy.target_addr=192.168.2.20
minigate.p_legacy.target_port=8080
`;
    const fx = createFixture(t, { db });
    const result = fx.run(['prepare']);
    assert.equal(result.status, 0, result.stderr || result.stdout);

    const site = siteFor(fx, 'legacy.example.com');
    assert.match(site.content, /listen 9443 ssl;/);
    assert.match(site.content, /server_name legacy\.example\.com;/);
    assert.match(site.content, /http2 on;/);
    assert.match(site.content, /ssl_certificate [^\n]*cert_wc\/fullchain\.pem;/);
    assert.match(site.content, /proxy_pass http:\/\/192\.168\.2\.20:8080;/);
    assert.doesNotMatch(site.content, /8443/);
    assert.doesNotMatch(site.content, /https_9443\.sock/);
    assert.doesNotMatch(site.content, /return 308/);

    assert.deepEqual(readStreams(fx), []);
    assert.doesNotMatch(readMain(fx), /^stream \{/m);
    assert.match(readStatus(fx), /^result=ok$/m);
});

// =========================================================================
// 2. proxy.sh validate fixture
// =========================================================================

test('proxy.sh validate does not self-conflict when a proxy is bound to a mux listener', (t) => {
    const fx = createFixture(t, { db: defaultDb() });
    const res = fx.run(['validate']);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const data = parseJsonOutput(res);

    assert.equal(data.ok, true, JSON.stringify(data.issues));
    assert.equal(data.summary.total, 1);
    assert.equal(data.summary.errors, 0, JSON.stringify(data.issues));
    assert.equal(data.issues.filter(i => i.type === 'port_protocol_conflict').length, 0);
});

test('proxy.sh validate reports port_protocol_conflict for a standalone proxy sharing a listener port with a different mode', (t) => {
    const db = defaultDb() + `
minigate.p2=proxy
minigate.p2.enabled=1
minigate.p2.domain=plain.example.org
minigate.p2.listen_port=8443
minigate.p2.ssl=0
minigate.p2.http_redirect=0
minigate.p2.target_addr=192.168.2.30
minigate.p2.target_port=8080
`;
    const fx = createFixture(t, { db });
    const res = fx.run(['validate']);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const data = parseJsonOutput(res);

    assert.equal(data.ok, false);
    const conflicts = data.issues.filter(i => i.type === 'port_protocol_conflict');
    assert.equal(conflicts.length, 1, JSON.stringify(data.issues));
    assert.equal(conflicts[0].severity, 'error');
    assert.equal(conflicts[0].site, 'p2');
    assert.equal(conflicts[0].domain, 'plain.example.org');
    assert.equal(conflicts[0].port, 8443);
    assert.match(conflicts[0].message, /端口 8443.*HTTPS.*不能同时用于HTTP/);
    assert.equal(data.issues.filter(i => i.type === 'port_protocol_conflict' && i.site === 'p1').length, 0);
});

test('proxy.sh validate reports missing_stream_module for a mux listener when stream module is absent', (t) => {
    const fx = createFixture(t, { db: defaultDb() });
    const missingModule = path.join(fx.dir, 'missing_stream_module.so');
    const res = fx.run(['validate'], { MINIGATE_STREAM_MODULE: missingModule });
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const data = parseJsonOutput(res);

    assert.equal(data.ok, false);
    const issues = data.issues.filter(i => i.type === 'missing_stream_module');
    assert.equal(issues.length, 1, JSON.stringify(data.issues));
    assert.equal(issues[0].severity, 'error');
    assert.match(issues[0].message, /nginx-mod-stream/);
    assert.equal(data.issues.filter(i => i.type === 'port_protocol_conflict').length, 0);
});

test('proxy.sh validate reports disabled and missing listeners for bound proxies', (t) => {
    const disabledFx = createFixture(t, {
        db: defaultDb().replace('minigate.l1.enabled=1', 'minigate.l1.enabled=0')
    });
    const disabledRes = disabledFx.run(['validate']);
    assert.equal(disabledRes.status, 0, disabledRes.stderr || disabledRes.stdout);
    const disabledData = parseJsonOutput(disabledRes);
    const disabledIssue = disabledData.issues.find(i => i.type === 'listener_disabled');
    assert.ok(disabledIssue, JSON.stringify(disabledData.issues));
    assert.equal(disabledIssue.severity, 'warning');
    assert.equal(disabledIssue.site, 'p1');
    assert.match(disabledIssue.message, /8443 已停用/);
    assert.equal(disabledData.ok, true);

    const missingFx = createFixture(t, { db: withoutSection(defaultDb(), 'l1') });
    const missingRes = missingFx.run(['validate']);
    assert.equal(missingRes.status, 0, missingRes.stderr || missingRes.stdout);
    const missingData = parseJsonOutput(missingRes);
    const missingIssue = missingData.issues.find(i => i.type === 'listener_missing');
    assert.ok(missingIssue, JSON.stringify(missingData.issues));
    assert.equal(missingIssue.severity, 'error');
    assert.equal(missingIssue.site, 'p1');
    assert.match(missingIssue.message, /l1 不存在/);
    assert.equal(missingData.ok, false);
});

test('proxy.sh validate checks external occupancy once for a listener port shared by its bound proxy', (t) => {
    const occupiedLine = 'LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=4242,fd=6))';
    const fx = createFixture(t, { db: defaultDb(), ssLine: occupiedLine });
    const res = fx.run(['validate']);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const data = parseJsonOutput(res);

    const busy = data.issues.filter(i => i.type === 'port_in_use' && Number(i.port) === 8443);
    assert.equal(busy.length, 1, 'shared listener port must be reported once');
    assert.equal(busy[0].severity, 'warning');
    assert.match(busy[0].message, /nginx/);
    assert.equal(data.ok, true, JSON.stringify(data.issues));
});

// =========================================================================
// 3. proxy.sh port-occupant
// =========================================================================

test('proxy.sh port-occupant rejects invalid ports with occupied=false and exit 1', () => {
    for (const port of ['', '0', '65536', 'abc', '-1']) {
        const args = port === '' ? [script, 'port-occupant'] : [script, 'port-occupant', port];
        const res = spawnSync('/bin/sh', args, {
            encoding: 'utf8',
            env: { ...process.env, MINIGATE_PROXY_LIBRARY_ONLY: '0' }
        });
        assert.equal(res.status, 1, `port ${JSON.stringify(port)} must exit 1`);
        const data = JSON.parse(res.stdout.trim());
        assert.equal(data.occupied, false);
        assert.equal(data.owner, '');
        assert.equal(data.message, 'invalid port');
    }
});

function runLibrary(snippet, envExtra = {}) {
    return spawnSync('/bin/sh', ['-c', `. "$1"\n${snippet}`, 'sh', script], {
        encoding: 'utf8',
        env: { ...process.env, MINIGATE_PROXY_LIBRARY_ONLY: '1', ...envExtra }
    });
}

test('proxy.sh port-occupant reports free and occupied ports via check_port_in_use overrides', () => {
    const free = runLibrary(`
        nginx_pid() { return 1; }
        check_port_in_use() { return 1; }
        do_port_occupant 8443
    `);
    assert.equal(free.status, 0, free.stderr || free.stdout);
    assert.equal(free.stderr, '');
    assert.deepEqual(JSON.parse(free.stdout.trim()), { occupied: false, owner: '' });

    const busy = runLibrary(`
        nginx_pid() { echo 4242; }
        check_port_in_use() {
            [ "$1" = "8443" ] || return 1
            [ "$2" = "4242" ] || { echo "unexpected self pid: $2" >&2; return 1; }
            echo "nginx"
        }
        do_port_occupant 8443
    `);
    assert.equal(busy.status, 0, busy.stderr || busy.stdout);
    assert.equal(busy.stderr, '');
    assert.deepEqual(JSON.parse(busy.stdout.trim()), { occupied: true, owner: 'nginx' });

    const escaped = runLibrary(`
        nginx_pid() { return 1; }
        check_port_in_use() { printf '%s\\n' 'worker "7"'; return 0; }
        do_port_occupant 8443
    `);
    assert.equal(escaped.status, 0, escaped.stderr || escaped.stdout);
    assert.equal(escaped.stderr, '');
    assert.deepEqual(JSON.parse(escaped.stdout.trim()), { occupied: true, owner: 'worker "7"' });
});

test('proxy.sh port-occupant CLI dispatch reports free and occupied ports', (t) => {
    const freeFx = createFixture(t, {});
    const freeRes = freeFx.run(['port-occupant', '8443']);
    assert.equal(freeRes.status, 0, freeRes.stderr || freeRes.stdout);
    assert.equal(freeRes.stderr, '');
    assert.deepEqual(JSON.parse(freeRes.stdout.trim()), { occupied: false, owner: '' });

    const occupiedLine = 'LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=4242,fd=6))';
    const busyFx = createFixture(t, { ssLine: occupiedLine });
    const busyRes = busyFx.run(['port-occupant', '8443']);
    assert.equal(busyRes.status, 0, busyRes.stderr || busyRes.stdout);
    assert.equal(busyRes.stderr, '');
    assert.deepEqual(JSON.parse(busyRes.stdout.trim()), { occupied: true, owner: 'nginx' });
});
