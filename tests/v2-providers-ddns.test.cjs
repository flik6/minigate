const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const libDir = path.join(root, 'root/usr/lib/minigate');
const providersDir = path.join(libDir, 'providers');
const commonSh = path.join(providersDir, 'common.sh');
const notifySh = path.join(libDir, 'notify.sh');
const ddnsSh = path.join(libDir, 'ddns.sh');
const migrateSh = path.join(libDir, 'migrate.sh');

function makeTemp(t, prefix) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    return dir;
}

function runSh(script, env = {}) {
    return spawnSync('/bin/sh', ['-c', script], {
        encoding: 'utf8',
        env: { ...process.env, ...env }
    });
}

// =========================================================================
// 1. providers/common.sh: RFC 3986, OpenSSL 3.x HMAC/SHA256, domain split
// =========================================================================

test('providers/common.sh url_encode conforms to RFC 3986 and preserves unreserved chars', () => {
    const res = runSh(`
        set -eu
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        printf '%s\n' "$(url_encode 'abc-123_456.789~')"
        printf '%s\n' "$(url_encode 'hello world+a/b=c&d:e*f')"
        printf '%s\n' "$(url_encode '2026-10-29T12:00:00Z')"
        printf '%s\n' "$(url_encode_keep_colon '2001:db8::1')"
    `);
    assert.equal(res.status, 0, res.stderr);
    assert.deepEqual(res.stdout.trim().split('\n'), [
        'abc-123_456.789~',
        'hello%20world%2Ba%2Fb%3Dc%26d%3Ae%2Af',
        '2026-10-29T12%3A00%3A00Z',
        '2001:db8::1'
    ]);
});

test('providers/common.sh OpenSSL 1.1/3.x SHA256 and HMAC helpers match Node crypto', () => {
    const key = 'secret-key-123&';
    const msg = 'GET&%2F&Action%3DDescribeDomains';
    const hexKey = Buffer.from('tc3-secret-bytes').toString('hex');

    const expSha = crypto.createHash('sha256').update(msg).digest('hex');
    const expHmac1 = crypto.createHmac('sha1', key).update(msg).digest('base64');
    const expHmac256B64 = crypto.createHmac('sha256', key).update(msg).digest('base64');
    const expHmac256Hex = crypto.createHmac('sha256', key).update(msg).digest('hex');
    const expHmacHexKey = crypto.createHmac('sha256', Buffer.from(hexKey, 'hex')).update('dnspod').digest('hex');

    const res = runSh(`
        set -eu
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        printf '%s\n' "$(printf '%s' ${JSON.stringify(msg)} | sha256_hex)"
        printf '%s\n' "$(printf '%s' ${JSON.stringify(msg)} | hmac_sha1_b64 ${JSON.stringify(key)})"
        printf '%s\n' "$(printf '%s' ${JSON.stringify(msg)} | hmac_sha256_b64 ${JSON.stringify(key)})"
        printf '%s\n' "$(printf '%s' ${JSON.stringify(msg)} | hmac_sha256_hex ${JSON.stringify(key)})"
        printf '%s\n' "$(printf '%s' 'dnspod' | hmac_sha256_hexkey ${JSON.stringify(hexKey)})"
    `);
    assert.equal(res.status, 0, res.stderr);
    assert.deepEqual(res.stdout.trim().split('\n'), [
        expSha,
        expHmac1,
        expHmac256B64,
        expHmac256Hex,
        expHmacHexKey
    ]);
});

test('providers/common.sh split_domain_parts handles root, wildcard, and second-level public suffixes', () => {
    const res = runSh(`
        set -eu
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        for d in example.com nas.example.com '*.example.com' a.b.example.com example.com.cn app.sub.example.com.cn '*.example.co.uk' example.org.cn; do
            split_domain_parts "$d"
        done
    `);
    assert.equal(res.status, 0, res.stderr);
    assert.deepEqual(res.stdout.trim().split('\n'), [
        '@\texample.com',
        'nas\texample.com',
        '*\texample.com',
        'a.b\texample.com',
        '@\texample.com.cn',
        'app.sub\texample.com.cn',
        '*\texample.co.uk',
        '@\texample.org.cn'
    ]);
});

// =========================================================================
// 2. All 5 DNS provider drivers (Cloudflare, Aliyun, DNSPod, DuckDNS, Webhook)
// =========================================================================

test('Cloudflare driver resolves zone_id automatically, caches it, upserts, and exports isolated acme_env', (t) => {
    const tmp = makeTemp(t, 'minigate-prov-cf-');
    const zonesDir = path.join(tmp, 'zones');
    const callsLog = path.join(tmp, 'curl.log');
    const res = runSh(`
        set -eu
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_ZONES_DIR=${JSON.stringify(zonesDir)}
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            case "\${1:-}:\${2:-}" in
                get:minigate.prov_cf.type) echo cloudflare ;;
                get:minigate.prov_cf.api_token) echo 'cf-secret-token-xyz' ;;
                get:minigate.prov_cf.zone_id) echo '' ;;
            esac
            return 0
        }
        curl() {
            printf 'ARGS:%s\n' "$*" >> ${JSON.stringify(callsLog)}
            stdin_data=$(cat)
            printf 'STDIN:%s\n' "$stdin_data" >> ${JSON.stringify(callsLog)}
            case "$*" in
                *'/user/tokens/verify'*) printf '{"success":true,"result":{"status":"active"}}' ;;
                *'/zones?name=example.com'*) printf '{"success":true,"result":[{"id":"zone-auto-1","name":"example.com"}]}' ;;
                *'/zones?per_page=50'*) printf '{"success":true,"result":[{"id":"zone-auto-1","name":"example.com"},{"id":"zone-auto-2","name":"lab.org"}]}' ;;
                *'-X POST'*) printf '{"success":true,"result":{"id":"rec-new"}}' ;;
                *'/dns_records?'*) printf '{"success":true,"result":[]}' ;;
                *) printf '{"success":true,"result":[]}' ;;
            esac
        }
        jsonfilter() {
            node -e '
                const fs = require("fs");
                const raw = fs.readFileSync(0, "utf8");
                const expr = process.argv[1];
                let d; try { d = JSON.parse(raw); } catch { process.exit(1); }
                if (expr === "$.success") { if (d.success !== undefined) console.log(String(d.success)); }
                else if (expr === "$.result[0].id") { if (d.result && d.result[0]) console.log(d.result[0].id); }
                else if (expr === "$.result[*].name") { (d.result || []).forEach(r => console.log(r.name)); }
                else if (expr === "$.result[*].id") { (d.result || []).forEach(r => console.log(r.id)); }
                else if (expr === "$.errors[0].message") { if (d.errors && d.errors[0]) console.log(d.errors[0].message); }
            ' "$2"
        }
        provider_load prov_cf
        echo "TEST:$(provider_test prov_cf)"
        echo "UPSERT:$(provider_upsert prov_cf nas.example.com A 198.51.100.5 120 proxied=1 cleanup=1)"
        (
            export CF_Zone_ID="stale-zone"
            provider_acme_env prov_cf > ${JSON.stringify(path.join(tmp, 'acme.out'))}
            printf 'ACME:%s|%s|%s\n' "$(cat ${JSON.stringify(path.join(tmp, 'acme.out'))})" "\${CF_Token:-}" "\${CF_Zone_ID:-UNSET}"
        )
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const lines = res.stdout.trim().split('\n');
    const testJson = JSON.parse(lines.find(l => l.startsWith('TEST:')).slice(5));
    assert.equal(testJson.success, true);
    assert.deepEqual(testJson.domains, ['example.com', 'lab.org']);
    assert.equal(lines.find(l => l.startsWith('UPSERT:')), 'UPSERT:changed');
    assert.equal(lines.find(l => l.startsWith('ACME:')), 'ACME:ACME_DNS_PLUGIN=dns_cf|cf-secret-token-xyz|UNSET');
    assert.equal(fs.readFileSync(path.join(zonesDir, 'prov_cf_example_com.zone'), 'utf8').trim(), 'zone-auto-1');

    const curlLog = fs.readFileSync(callsLog, 'utf8');
    const argLines = curlLog.split('\n').filter(l => l.startsWith('ARGS:'));
    for (const al of argLines) {
        assert.doesNotMatch(al, /cf-secret-token-xyz/, 'API token must never appear in curl argv');
    }
    assert.match(curlLog, /STDIN:Authorization: Bearer cf-secret-token-xyz/);
});

test('Aliyun driver signs requests with HMAC-SHA1, tests, upserts, and exports dns_ali env', (t) => {
    const tmp = makeTemp(t, 'minigate-prov-ali-');
    const callsLog = path.join(tmp, 'curl.log');
    const res = runSh(`
        set -eu
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            case "\${1:-}:\${2:-}" in
                get:minigate.prov_ali.type) echo aliyun ;;
                get:minigate.prov_ali.access_key_id) echo 'LTAI-test-id' ;;
                get:minigate.prov_ali.access_key_secret) echo 'ali-secret-xyz' ;;
            esac
            return 0
        }
        curl() {
            stdin_data=$(cat)
            printf '%s\n' "$stdin_data" >> ${JSON.stringify(callsLog)}
            case "$stdin_data" in
                *'Action=DescribeDomains'*) printf '{"Domains":{"Domain":[{"DomainName":"example.com.cn"}]}}' ;;
                *'Action=DescribeDomainRecords'*) printf '{"DomainRecords":{"Record":[]}}' ;;
                *'Action=AddDomainRecord'*) printf '{"RecordId":"ali-rec-1"}' ;;
                *) printf '{}' ;;
            esac
        }
        jsonfilter() {
            node -e '
                const fs = require("fs");
                const raw = fs.readFileSync(0, "utf8");
                const expr = process.argv[1];
                let d; try { d = JSON.parse(raw); } catch { process.exit(1); }
                if (expr === "$.Code") { if (d.Code) console.log(d.Code); }
                else if (expr === "$.Message") { if (d.Message) console.log(d.Message); }
                else if (expr === "$.RecordId") { if (d.RecordId) console.log(d.RecordId); }
                else if (expr === "$.Domains.Domain[*].DomainName") { ((d.Domains && d.Domains.Domain) || []).forEach(x => console.log(x.DomainName)); }
                else if (expr === "$.DomainRecords.Record[*].RecordId") { ((d.DomainRecords && d.DomainRecords.Record) || []).forEach(x => console.log(x.RecordId)); }
            ' "$2"
        }
        provider_load prov_ali
        echo "TEST:$(provider_test prov_ali)"
        echo "UPSERT:$(provider_upsert prov_ali app.example.com.cn A 198.51.100.8 600)"
        (
            provider_acme_env prov_ali > ${JSON.stringify(path.join(tmp, 'ali.out'))}
            printf 'ACME:%s|%s|%s\n' "$(cat ${JSON.stringify(path.join(tmp, 'ali.out'))})" "\${Ali_Key:-}" "\${Ali_Secret:-}"
        )
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const lines = res.stdout.trim().split('\n');
    const testJson = JSON.parse(lines.find(l => l.startsWith('TEST:')).slice(5));
    assert.equal(testJson.success, true);
    assert.deepEqual(testJson.domains, ['example.com.cn']);
    assert.equal(lines.find(l => l.startsWith('UPSERT:')), 'UPSERT:changed');
    assert.equal(lines.find(l => l.startsWith('ACME:')), 'ACME:ACME_DNS_PLUGIN=dns_ali|LTAI-test-id|ali-secret-xyz');
    const logText = fs.readFileSync(callsLog, 'utf8');
    assert.match(logText, /SignatureMethod=HMAC-SHA1/);
    assert.match(logText, /Signature=/);
    assert.match(logText, /Action=AddDomainRecord/);
});

test('Tencent DNSPod driver supports both TC3 v3 (dns_tencent) and legacy Token (dns_dp) with credential isolation', (t) => {
    const tmp = makeTemp(t, 'minigate-prov-dp-');
    const callsLog = path.join(tmp, 'curl.log');
    const res = runSh(`
        set -eu
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            case "\${1:-}:\${2:-}" in
                get:minigate.prov_tc3.type) echo dnspod ;;
                get:minigate.prov_tc3.auth_mode) echo v3 ;;
                get:minigate.prov_tc3.secret_id) echo 'AKID-v3-test' ;;
                get:minigate.prov_tc3.secret_key) echo 'SKEY-v3-test' ;;
                get:minigate.prov_leg.type) echo dnspod ;;
                get:minigate.prov_leg.auth_mode) echo legacy ;;
                get:minigate.prov_leg.dp_id) echo '12345' ;;
                get:minigate.prov_leg.dp_key) echo 'dp-legacy-token' ;;
            esac
            return 0
        }
        curl() {
            stdin_data=$(cat)
            printf 'CALL:%s %s\n' "$*" "$stdin_data" >> ${JSON.stringify(callsLog)}
            case "$* $stdin_data" in
                *'DescribeDomainList'*) printf '{"Response":{"DomainList":[{"Name":"tc3.example.com"}]}}' ;;
                *'DescribeRecordList'*) printf '{"Response":{"RecordList":[]}}' ;;
                *'CreateRecord'*) printf '{"Response":{"RecordId":999}}' ;;
                *'Domain.List'*) printf '{"status":{"code":"1","message":"ok"},"domains":[{"name":"legacy.example.com"}]}' ;;
                *'Record.List'*) printf '{"status":{"code":"10","message":"empty"},"records":[]}' ;;
                *'Record.Create'*) printf '{"status":{"code":"1","message":"ok"},"record":{"id":"888"}}' ;;
                *) printf '{}' ;;
            esac
        }
        jsonfilter() {
            node -e '
                const fs = require("fs");
                const raw = fs.readFileSync(0, "utf8");
                const expr = process.argv[1];
                let d; try { d = JSON.parse(raw); } catch { process.exit(1); }
                if (expr === "$.Response.Error.Code") { if (d.Response && d.Response.Error) console.log(d.Response.Error.Code); }
                else if (expr === "$.Response.Error.Message") { if (d.Response && d.Response.Error) console.log(d.Response.Error.Message); }
                else if (expr === "$.Response.DomainList[*].Name") { ((d.Response && d.Response.DomainList) || []).forEach(x => console.log(x.Name)); }
                else if (expr === "$.Response.RecordId") { if (d.Response && d.Response.RecordId) console.log(d.Response.RecordId); }
                else if (expr === "$.status.code") { if (d.status) console.log(d.status.code); }
                else if (expr === "$.status.message") { if (d.status) console.log(d.status.message); }
                else if (expr === "$.domains[*].name") { (d.domains || []).forEach(x => console.log(x.name)); }
                else if (expr === "$.record.id") { if (d.record) console.log(d.record.id); }
            ' "$2"
        }
        provider_load prov_tc3
        echo "V3_TEST:$(provider_test prov_tc3)"
        echo "V3_UP:$(provider_upsert prov_tc3 web.tc3.example.com A 198.51.100.9 600)"
        (
            export DP_Id="leaked-id" DP_Key="leaked-key"
            provider_acme_env prov_tc3 > ${JSON.stringify(path.join(tmp, 'tc3.out'))}
            printf 'V3_ACME:%s|%s|%s|%s\n' "$(cat ${JSON.stringify(path.join(tmp, 'tc3.out'))})" "\${Tencent_SecretId:-}" "\${DP_Id:-UNSET}" "\${DP_Key:-UNSET}"
        )
        provider_load prov_leg
        echo "LEG_TEST:$(provider_test prov_leg)"
        echo "LEG_UP:$(provider_upsert prov_leg web.legacy.example.com A 198.51.100.10 600)"
        (
            export Tencent_SecretId="leaked-sid" Tencent_SecretKey="leaked-skey"
            provider_acme_env prov_leg > ${JSON.stringify(path.join(tmp, 'leg.out'))}
            printf 'LEG_ACME:%s|%s|%s|%s\n' "$(cat ${JSON.stringify(path.join(tmp, 'leg.out'))})" "\${DP_Id:-}" "\${Tencent_SecretId:-UNSET}" "\${Tencent_SecretKey:-UNSET}"
        )
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const lines = res.stdout.trim().split('\n');
    assert.equal(JSON.parse(lines.find(l => l.startsWith('V3_TEST:')).slice(8)).success, true);
    assert.equal(lines.find(l => l.startsWith('V3_UP:')), 'V3_UP:changed');
    assert.equal(lines.find(l => l.startsWith('V3_ACME:')), 'V3_ACME:ACME_DNS_PLUGIN=dns_tencent|AKID-v3-test|UNSET|UNSET');
    assert.equal(JSON.parse(lines.find(l => l.startsWith('LEG_TEST:')).slice(9)).success, true);
    assert.equal(lines.find(l => l.startsWith('LEG_UP:')), 'LEG_UP:changed');
    assert.equal(lines.find(l => l.startsWith('LEG_ACME:')), 'LEG_ACME:ACME_DNS_PLUGIN=dns_dp|12345|UNSET|UNSET');
    assert.match(fs.readFileSync(callsLog, 'utf8'), /TC3-HMAC-SHA256 Credential=AKID-v3-test/);
});

test('DuckDNS and Webhook drivers handle upsert, templates, success_match, and ACME capability checks', (t) => {
    const tmp = makeTemp(t, 'minigate-prov-dw-');
    const callsLog = path.join(tmp, 'curl.log');
    const res = runSh(`
        set -eu
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_PROVIDER_LIBRARY_ONLY=1
        . ${JSON.stringify(commonSh)}
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            case "\${1:-}:\${2:-}" in
                get:minigate.prov_duck.type) echo duckdns ;;
                get:minigate.prov_duck.token) echo 'duck-tok-123' ;;
                get:minigate.prov_duck.domains) echo 'myhome,office.duckdns.org' ;;
                get:minigate.prov_wh.type) echo webhook ;;
                get:minigate.prov_wh.webhook_url) echo 'https://ddns.example.net/update?h=#{domain}&ip=#{ip}&t=#{ttl}' ;;
                get:minigate.prov_wh.webhook_method) echo POST ;;
                get:minigate.prov_wh.webhook_headers) printf 'Content-Type: application/json\nX-Host: #{host}\n' ;;
                get:minigate.prov_wh.webhook_body) echo '{"root":"#{root_domain}","type":"#{record_type}","ip4":"#{ip4}"}' ;;
                get:minigate.prov_wh.webhook_success_match) echo 'good|ok' ;;
            esac
            return 0
        }
        curl() {
            cfg=$(cat)
            printf 'CFG:%s\n' "$cfg" >> ${JSON.stringify(callsLog)}
            out_file=""
            body_file=""
            while [ $# -gt 0 ]; do
                case "$1" in
                    -o) out_file="$2"; shift 2 ;;
                    --data-binary) body_file="\${2#@}"; shift 2 ;;
                    *) shift ;;
                esac
            done
            [ -n "$body_file" ] && printf 'BODY:%s\n' "$(cat "$body_file")" >> ${JSON.stringify(callsLog)}
            if [ -n "$out_file" ]; then
                printf 'good 198.51.100.42' > "$out_file"
                printf '200'
            else
                printf 'OK'
            fi
        }
        provider_load prov_duck
        echo "DUCK_DOMS:$(provider_domains prov_duck | tr '\n' ',')"
        echo "DUCK_UP:$(provider_upsert prov_duck myhome.duckdns.org A 198.51.100.42 120)"
        echo "DUCK_ACME:$(provider_acme_env prov_duck)"

        provider_load prov_wh
        echo "WH_TEST:$(provider_test prov_wh)"
        echo "WH_UP:$(provider_upsert prov_wh nas.example.com A 198.51.100.42 300 ip4=198.51.100.42)"
        if provider_acme_env prov_wh >/dev/null 2>&1; then
            echo "WH_ACME:UNEXPECTED_OK"
        else
            echo "WH_ACME:REJECTED"
        fi
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const lines = res.stdout.trim().split('\n');
    assert.equal(lines.find(l => l.startsWith('DUCK_DOMS:')), 'DUCK_DOMS:myhome.duckdns.org,office.duckdns.org,');
    assert.equal(lines.find(l => l.startsWith('DUCK_UP:')), 'DUCK_UP:changed');
    assert.equal(lines.find(l => l.startsWith('DUCK_ACME:')), 'DUCK_ACME:ACME_DNS_PLUGIN=dns_duckdns');
    assert.equal(JSON.parse(lines.find(l => l.startsWith('WH_TEST:')).slice(8)).success, true);
    assert.equal(lines.find(l => l.startsWith('WH_UP:')), 'WH_UP:changed');
    assert.equal(lines.find(l => l.startsWith('WH_ACME:')), 'WH_ACME:REJECTED');
    const logText = fs.readFileSync(callsLog, 'utf8');
    assert.match(logText, /h=nas\.example\.com&ip=198\.51\.100\.42&t=300/);
    assert.match(logText, /X-Host: nas/);
    assert.match(logText, /BODY:\{"root":"example\.com","type":"A","ip4":"198\.51\.100\.42"\}/);
});

// =========================================================================
// 3. notify.sh: templates, HMAC signatures, cooldown dedup, recovery gating
// =========================================================================

test('notify.sh signs Feishu/DingTalk payloads, enforces cooldown, and gates recovery notices', (t) => {
    const tmp = makeTemp(t, 'minigate-notify-');
    const sentLog = path.join(tmp, 'sent.log');
    const notifyDir = path.join(tmp, 'state');
    const res = runSh(`
        set -eu
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_NOTIFY_DIR=${JSON.stringify(notifyDir)}
        export MINIGATE_NOTIFY_LOG=${JSON.stringify(path.join(tmp, 'notify.log'))}
        export MINIGATE_NOTIFY_LIBRARY_ONLY=1
        . ${JSON.stringify(notifySh)}
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            [ "\${1:-}" = "-X" ] && shift
            case "\${1:-}:\${2:-}" in
                show:minigate) printf 'minigate.ntf_fs=notifier\nminigate.ntf_dt=notifier\n' ;;
                get:minigate.ntf_fs) echo notifier ;;
                get:minigate.ntf_fs.enabled) echo 1 ;;
                get:minigate.ntf_fs.name) echo '飞书告警' ;;
                get:minigate.ntf_fs.type) echo feishu ;;
                get:minigate.ntf_fs.url) echo 'https://open.feishu.cn/open-apis/bot/v2/hook/abc' ;;
                get:minigate.ntf_fs.secret) echo 'feishu-sec' ;;
                get:minigate.ntf_fs.events) echo 'ddns_failed ddns_recovered' ;;
                get:minigate.ntf_fs.cooldown) echo 3600 ;;
                get:minigate.ntf_dt) echo notifier ;;
                get:minigate.ntf_dt.enabled) echo 1 ;;
                get:minigate.ntf_dt.name) echo '钉钉告警' ;;
                get:minigate.ntf_dt.type) echo dingtalk ;;
                get:minigate.ntf_dt.url) echo 'https://oapi.dingtalk.com/robot/send?access_token=tok' ;;
                get:minigate.ntf_dt.secret) echo 'SECding123' ;;
                get:minigate.ntf_dt.events) echo 'cert_expiring' ;;
                get:minigate.ntf_dt.cooldown) echo 3600 ;;
                get:system.@system[0].hostname) echo 'router-test' ;;
            esac
            return 0
        }
        curl() {
            cfg=$(cat)
            out_file=""
            body_file=""
            while [ $# -gt 0 ]; do
                case "$1" in
                    -o) out_file="$2"; shift 2 ;;
                    --data-binary) body_file="\${2#@}"; shift 2 ;;
                    *) shift ;;
                esac
            done
            printf 'URL:%s|BODY:%s\n' "$(printf '%s' "$cfg" | grep '^url =')" "$(cat "$body_file")" >> ${JSON.stringify(sentLog)}
            [ -n "$out_file" ] && printf '{"code":0}' > "$out_file"
            printf '200'
        }
        echo "TEST_FS:$(cmd_test ntf_fs)"
        echo "TEST_DT:$(cmd_test ntf_dt)"
        # Recovery before failure must be skipped
        n_check_cooldown ntf_fs ddns_recovered rec1 && echo "REC_BEFORE:SEND" || echo "REC_BEFORE:SKIP"
        # First failure sends; second within cooldown skips
        n_check_cooldown ntf_fs ddns_failed rec1 && echo "FAIL1:SEND" || echo "FAIL1:SKIP"
        n_check_cooldown ntf_fs ddns_failed rec1 && echo "FAIL2:SEND" || echo "FAIL2:SKIP"
        # Recovery after failure sends once, then skips duplicate
        n_check_cooldown ntf_fs ddns_recovered rec1 && echo "REC1:SEND" || echo "REC1:SKIP"
        n_check_cooldown ntf_fs ddns_recovered rec1 && echo "REC2:SEND" || echo "REC2:SKIP"
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const lines = res.stdout.trim().split('\n');
    assert.equal(JSON.parse(lines.find(l => l.startsWith('TEST_FS:')).slice(8)).success, true);
    assert.equal(JSON.parse(lines.find(l => l.startsWith('TEST_DT:')).slice(8)).success, true);
    assert.equal(lines.find(l => l.startsWith('REC_BEFORE:')), 'REC_BEFORE:SKIP');
    assert.equal(lines.find(l => l.startsWith('FAIL1:')), 'FAIL1:SEND');
    assert.equal(lines.find(l => l.startsWith('FAIL2:')), 'FAIL2:SKIP');
    assert.equal(lines.find(l => l.startsWith('REC1:')), 'REC1:SEND');
    assert.equal(lines.find(l => l.startsWith('REC2:')), 'REC2:SKIP');

    const sent = fs.readFileSync(sentLog, 'utf8');
    assert.match(sent, /"sign":"[^"]+"/); // Feishu HMAC signature
    assert.match(sent, /timestamp=\d+000&sign=/); // DingTalk signed URL
});

// =========================================================================
// 4. ddns.sh v2: probe (4/6 & ipv4/ipv6), dual-stack decoupled, section_id state/history
// =========================================================================

test('ddns.sh probe accepts both 4/6 and ipv4/ipv6 families across url/interface/lan_suffix', () => {
    const res = runSh(`
        set -eu
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_DDNS_LIBRARY_ONLY=1
        . ${JSON.stringify(ddnsSh)}
        get_ip4_url() { printf '198.51.100.77\n'; }
        get_ip4_iface() { printf '192.168.1.5\n'; }
        get_ip6_url() { printf '240e:1234::99\n'; }
        get_ip6_lan_suffix() { printf '240e:1234:5678::1a2b\n'; }
        echo "P4:$(cmd_probe 4 url wan '' lan '')"
        echo "P4I:$(cmd_probe ipv4 interface wan '' lan '')"
        echo "P6:$(cmd_probe 6 url wan6 '' lan '')"
        echo "P6L:$(cmd_probe 6 lan_suffix '' '' lan '::1a2b')"
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const map = Object.fromEntries(res.stdout.trim().split('\n').map(l => {
        const i = l.indexOf(':');
        return [l.slice(0, i), JSON.parse(l.slice(i + 1))];
    }));
    assert.deepEqual(map.P4, { success: true, ip: '198.51.100.77', public: true, message: '探测成功（公网地址）' });
    assert.deepEqual(map.P4I, { success: true, ip: '192.168.1.5', public: false, message: '探测到内网/非公网地址' });
    assert.deepEqual(map.P6, { success: true, ip: '240e:1234::99', public: true, message: '探测成功（公网地址）' });
    assert.deepEqual(map.P6L, { success: true, ip: '240e:1234:5678::1a2b', public: true, message: '探测成功（公网地址）' });
});

test('ddns.sh v2 decouples IPv4/IPv6 sources, blocks _acme-challenge TXT, and isolates state/history by section_id', (t) => {
    const tmp = makeTemp(t, 'minigate-ddns-v2-');
    const stateDir = path.join(tmp, 'state');
    const histDir = path.join(tmp, 'hist');
    const upsertLog = path.join(tmp, 'upsert.log');

    const res = runSh(`
        set -u
        export MINIGATE_LIB_DIR=${JSON.stringify(libDir)}
        export MINIGATE_PROVIDERS_DIR=${JSON.stringify(providersDir)}
        export MINIGATE_CACHE_DIR=${JSON.stringify(tmp)}
        export MINIGATE_DDNS_STATE_DIR=${JSON.stringify(stateDir)}
        export MINIGATE_HISTORY_DIR=${JSON.stringify(histDir)}
        export MINIGATE_DDNS_LOG=${JSON.stringify(path.join(tmp, 'ddns.log'))}
        export MINIGATE_HISTORY_NOW=1700000000
        export MINIGATE_DDNS_LIBRARY_ONLY=1
        . ${JSON.stringify(ddnsSh)}
        uci() {
            [ "\${1:-}" = "-q" ] && shift
            case "\${1:-}:\${2:-}" in
                get:minigate.prov_1.enabled) echo 1 ;;
                get:minigate.prov_1.type) echo cloudflare ;;
                get:minigate.ddns_1.enabled) echo 1 ;;
                get:minigate.ddns_1.domain) echo 'home.example.com' ;;
                get:minigate.ddns_1.provider) echo 'prov_1' ;;
                get:minigate.ddns_1.record_type) echo 'dual' ;;
                get:minigate.ddns_1.ip4_source) echo 'url' ;;
                get:minigate.ddns_1.ip6_source) echo 'lan_suffix' ;;
                get:minigate.ddns_1.ip6_lan_iface) echo 'lan' ;;
                get:minigate.ddns_1.ip6_suffix) echo '::10' ;;
                get:minigate.ddns_1.check_interval) echo 300 ;;
                get:minigate.ddns_2.enabled) echo 1 ;;
                get:minigate.ddns_2.domain) echo 'home.example.com' ;;
                get:minigate.ddns_2.provider) echo 'prov_1' ;;
                get:minigate.ddns_2.record_type) echo 'a' ;;
                get:minigate.ddns_2.ip4_source) echo 'interface' ;;
                get:minigate.ddns_2.check_interval) echo 300 ;;
                get:minigate.ddns_badtxt.enabled) echo 1 ;;
                get:minigate.ddns_badtxt.domain) echo '_acme-challenge.example.com' ;;
                get:minigate.ddns_badtxt.provider) echo 'prov_1' ;;
                get:minigate.ddns_badtxt.record_type) echo 'txt' ;;
                get:minigate.ddns_badtxt.value) echo 'bad' ;;
            esac
            return 0
        }
        get_ip4_url() { printf '198.51.100.11\n'; }
        get_ip4_iface() { printf '198.51.100.22\n'; }
        get_ip6_lan_suffix() { printf '240e:1:2::10\n'; }
        provider_load() { return 0; }
        provider_upsert() {
            printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >> ${JSON.stringify(upsertLog)}
            echo changed
        }
        refresh_local_dns_caches() { return 0; }
        calc_next() { echo '12:05:00'; }
        update_one ddns_1 1
        update_one ddns_2 1
        update_one ddns_badtxt 1 || true
    `);
    assert.equal(res.status, 0, res.stderr || res.stdout);

    // State files are keyed by section_id, so ddns_1 and ddns_2 for the same domain don't overwrite each other
    const s1 = fs.readFileSync(path.join(stateDir, 'ddns_1.state'), 'utf8');
    const s2 = fs.readFileSync(path.join(stateDir, 'ddns_2.state'), 'utf8');
    const sBad = fs.readFileSync(path.join(stateDir, 'ddns_badtxt.state'), 'utf8');
    assert.match(s1, /^status=ok$/m);
    assert.match(s1, /^ip=198\.51\.100\.11$/m);
    assert.match(s1, /^ip6=240e:1:2::10$/m);
    assert.match(s2, /^status=ok$/m);
    assert.match(s2, /^ip=198\.51\.100\.22$/m);
    assert.match(sBad, /^status=error$/m);
    assert.match(sBad, /_acme-challenge/);

    // History files separated by section_id
    assert.equal(fs.readFileSync(path.join(histDir, 'ddns_1.ipv4.tsv'), 'utf8').trim(), '1700000000\t198.51.100.11');
    assert.equal(fs.readFileSync(path.join(histDir, 'ddns_1.ipv6.tsv'), 'utf8').trim(), '1700000000\t240e:1:2::10');
    assert.equal(fs.readFileSync(path.join(histDir, 'ddns_2.ipv4.tsv'), 'utf8').trim(), '1700000000\t198.51.100.22');

    // _acme-challenge TXT never called provider_upsert
    const upserts = fs.readFileSync(upsertLog, 'utf8').trim().split('\n');
    assert.deepEqual(upserts, [
        'prov_1 home.example.com A 198.51.100.11',
        'prov_1 home.example.com AAAA 240e:1:2::10',
        'prov_1 home.example.com A 198.51.100.22'
    ]);
});

// =========================================================================
// 5. migrate.sh: v1 -> v2 atomic migration, idempotency, and rollback
// =========================================================================

function createMockUciBin(tmpDir, configPath) {
    const binDir = path.join(tmpDir, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    // Minimal real UCI file engine in Node so migrate.sh runs end-to-end against an actual /etc/config/minigate file
    const uciBin = path.join(binDir, 'uci');
    const script = `#!/usr/bin/env node
const fs = require('fs');
const cfgFile = ${JSON.stringify(configPath)};

function parseConfig() {
    const text = fs.existsSync(cfgFile) ? fs.readFileSync(cfgFile, 'utf8') : '';
    const order = [];
    const sections = {};
    let cur = null;
    let anonIdx = 0;
    for (const raw of text.split(/\\r?\\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) continue;
        let m = line.match(/^config\\s+(\\S+)(?:\\s+['"]?([^'"]+)['"]?)?$/);
        if (m) {
            const type = m[1];
            const name = m[2] || ('cfg' + String(++anonIdx).padStart(2, '0'));
            cur = { name, type, anon: !m[2], opts: {}, lists: {} };
            sections[name] = cur;
            order.push(name);
            continue;
        }
        if (!cur) continue;
        m = line.match(/^option\\s+(\\S+)\\s+['"]?(.*?)['"]?$/);
        if (m) { cur.opts[m[1]] = m[2]; continue; }
        m = line.match(/^list\\s+(\\S+)\\s+['"]?(.*?)['"]?$/);
        if (m) {
            if (!cur.lists[m[1]]) cur.lists[m[1]] = [];
            cur.lists[m[1]].push(m[2]);
        }
    }
    return { order, sections };
}

function writeConfig(db) {
    const out = [];
    for (const name of db.order) {
        const s = db.sections[name];
        if (!s) continue;
        out.push(s.anon ? ("config " + s.type) : ("config " + s.type + " '" + s.name + "'"));
        for (const [k, v] of Object.entries(s.opts)) {
            out.push("\\toption " + k + " '" + String(v).replace(/'/g, "'\\"'\\"'") + "'");
        }
        for (const [k, arr] of Object.entries(s.lists)) {
            for (const v of arr) {
                out.push("\\tlist " + k + " '" + String(v).replace(/'/g, "'\\"'\\"'") + "'");
            }
        }
        out.push('');
    }
    fs.writeFileSync(cfgFile, out.join('\\n'), { mode: 0o600 });
}

const args = process.argv.slice(2);
while (args[0] === '-q' || args[0] === '-X') args.shift();
const cmd = args[0];
const db = parseConfig();

if (cmd === 'show') {
    for (const name of db.order) {
        const s = db.sections[name];
        console.log('minigate.' + s.name + '=' + s.type);
        for (const [k, v] of Object.entries(s.opts)) console.log('minigate.' + s.name + '.' + k + "='" + v + "'");
        for (const [k, arr] of Object.entries(s.lists)) console.log('minigate.' + s.name + '.' + k + '=' + arr.map(v => "'" + v + "'").join(' '));
    }
    process.exit(0);
}
if (cmd === 'get') {
    const parts = (args[1] || '').split('.');
    const s = db.sections[parts[1]];
    if (!s) process.exit(1);
    if (parts.length === 2) { console.log(s.type); process.exit(0); }
    const opt = parts[2];
    if (opt in s.opts) { console.log(s.opts[opt]); process.exit(0); }
    if (opt in s.lists) { console.log(s.lists[opt].join(' ')); process.exit(0); }
    process.exit(1);
}
if (cmd === 'set') {
    const arg = args[1] || '';
    const eq = arg.indexOf('=');
    const lhs = arg.slice(0, eq);
    const val = arg.slice(eq + 1);
    const parts = lhs.split('.');
    if (parts.length === 2) {
        if (!db.sections[parts[1]]) {
            db.sections[parts[1]] = { name: parts[1], type: val, anon: false, opts: {}, lists: {} };
            db.order.push(parts[1]);
        } else {
            db.sections[parts[1]].type = val;
        }
    } else if (parts.length === 3 && db.sections[parts[1]]) {
        db.sections[parts[1]].opts[parts[2]] = val;
    }
    writeConfig(db);
    process.exit(0);
}
if (cmd === 'add_list') {
    const arg = args[1] || '';
    const eq = arg.indexOf('=');
    const parts = arg.slice(0, eq).split('.');
    const val = arg.slice(eq + 1);
    const s = db.sections[parts[1]];
    if (s) {
        if (!s.lists[parts[2]]) s.lists[parts[2]] = [];
        s.lists[parts[2]].push(val);
        writeConfig(db);
    }
    process.exit(0);
}
if (cmd === 'delete') {
    const parts = (args[1] || '').split('.');
    if (parts.length === 2) {
        delete db.sections[parts[1]];
        db.order = db.order.filter(n => n !== parts[1]);
    } else if (parts.length === 3 && db.sections[parts[1]]) {
        delete db.sections[parts[1]].opts[parts[2]];
        delete db.sections[parts[1]].lists[parts[2]];
    }
    writeConfig(db);
    process.exit(0);
}
if (cmd === 'rename') {
    const parts = (args[1] || '').split('.');
    const oldName = parts[1];
    const newName = args[2];
    const s = db.sections[oldName];
    if (s) {
        delete db.sections[oldName];
        s.name = newName;
        s.anon = false;
        db.sections[newName] = s;
        db.order = db.order.map(n => n === oldName ? newName : n);
        writeConfig(db);
    }
    process.exit(0);
}
if (cmd === 'commit') {
    process.exit(0);
}
process.exit(0);
`;
    fs.writeFileSync(uciBin, script, { mode: 0o755 });
    return binDir;
}

test('migrate.sh performs atomic v1->v2 migration, preserves certs, removes legacy symlinks, and is idempotent', (t) => {
    const tmp = makeTemp(t, 'minigate-migrate-ok-');
    const cfgFile = path.join(tmp, 'minigate');
    const certDir = path.join(tmp, 'certs');
    const backupDir = path.join(tmp, 'backup');
    const histDir = path.join(tmp, 'history');
    fs.mkdirSync(path.join(certDir, '_wildcard_.example.com'), { recursive: true });
    fs.symlinkSync(path.join(certDir, '_wildcard_.example.com'), path.join(certDir, 'example.com'));
    fs.mkdirSync(histDir, { recursive: true });
    fs.writeFileSync(path.join(histDir, '__example_com.ipv4.tsv'), '1700000000\t198.51.100.1\n');

    // Generate a real self-signed staging-like cert in _wildcard_.example.com
    const gen = spawnSync('openssl', [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', '30',
        '-subj', '/CN=*.example.com',
        '-addext', 'subjectAltName=DNS:*.example.com,DNS:example.com',
        '-keyout', path.join(certDir, '_wildcard_.example.com/key.pem'),
        '-out', path.join(certDir, '_wildcard_.example.com/fullchain.pem')
    ], { encoding: 'utf8' });
    assert.equal(gen.status, 0, gen.stderr);

    fs.writeFileSync(cfgFile, `config global 'global'
\toption enabled '1'
\toption ipv6_listen '1'

config acme 'acme'
\toption enabled '1'
\toption email 'admin@example.com'
\toption staging '1'

config ddns
\toption enabled '1'
\toption domain '*.example.com'
\toption cf_zone_id 'zone123'
\toption cf_api_token 'tok-secret-1'
\toption ip_source 'url'
\toption ip_version 'dual'

config proxy_wildcard 'wc1'
\toption enabled '1'
\toption domain '*.example.com'
\toption listen_port '443'
\toption ssl '1'

config subproxy 'sp1'
\toption enabled '1'
\toption parent_domain '*.example.com'
\toption prefix 'nas'
\toption target_addr '192.168.1.50'
\toption target_port '5000'
`);

    const mockProxy = path.join(tmp, 'mock-proxy.sh');
    fs.writeFileSync(mockProxy, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const mockAcme = path.join(tmp, 'mock-acme.sh');
    fs.writeFileSync(mockAcme, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const binDir = createMockUciBin(tmp, cfgFile);

    const env = {
        PATH: `${binDir}:${process.env.PATH}`,
        MINIGATE_CONFIG_FILE: cfgFile,
        MINIGATE_BACKUP_DIR: backupDir,
        MINIGATE_CERT_DIR: certDir,
        MINIGATE_HISTORY_DIR: histDir,
        MINIGATE_MIGRATE_LOCK: path.join(tmp, 'mig.lock'),
        MINIGATE_MIGRATE_LOG: path.join(tmp, 'mig.log'),
        MINIGATE_PROXY_SCRIPT: mockProxy,
        MINIGATE_ACME_SCRIPT: mockAcme
    };

    const run1 = spawnSync('/bin/sh', [migrateSh], { encoding: 'utf8', env });
    assert.equal(run1.status, 0, run1.stderr || run1.stdout);

    const migrated = fs.readFileSync(cfgFile, 'utf8');
    assert.match(migrated, /option schema_version '2'/);
    assert.match(migrated, /config provider 'prov_cf_/);
    assert.match(migrated, /option api_token 'tok-secret-1'/);
    assert.match(migrated, /config ddns 'ddns_1'/);
    assert.match(migrated, /option record_type 'dual'/);
    assert.match(migrated, /option ip4_source 'url'/);
    assert.match(migrated, /config cert 'cert_1'/);
    assert.match(migrated, /config proxy 'p_1'/);
    assert.match(migrated, /option domain 'nas\.example\.com'/);
    assert.match(migrated, /option ddns_ref 'ddns_1'/);
    assert.doesNotMatch(migrated, /config proxy_wildcard/);
    assert.doesNotMatch(migrated, /config subproxy/);
    assert.equal(fs.existsSync(path.join(certDir, 'example.com')), false, 'legacy root symlink must be removed');
    assert.equal(fs.statSync(cfgFile).mode & 0o777, 0o600);

    // Idempotent second run does not alter file
    const beforeSecond = fs.readFileSync(cfgFile, 'utf8');
    const run2 = spawnSync('/bin/sh', [migrateSh], { encoding: 'utf8', env });
    assert.equal(run2.status, 0, run2.stderr);
    assert.equal(fs.readFileSync(cfgFile, 'utf8'), beforeSecond);
});

test('migrate.sh automatically rolls back UCI config if proxy.sh prepare verification fails', (t) => {
    const tmp = makeTemp(t, 'minigate-migrate-rb-');
    const cfgFile = path.join(tmp, 'minigate');
    const backupDir = path.join(tmp, 'backup');
    const original = `config global 'global'
\toption enabled '1'

config ddns 'old1'
\toption enabled '1'
\toption domain 'a.example.com'
\toption cf_api_token 'tok-rb'
`;
    fs.writeFileSync(cfgFile, original, { mode: 0o600 });

    const failingProxy = path.join(tmp, 'fail-proxy.sh');
    fs.writeFileSync(failingProxy, '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    const mockAcme = path.join(tmp, 'mock-acme.sh');
    fs.writeFileSync(mockAcme, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const binDir = createMockUciBin(tmp, cfgFile);

    const res = spawnSync('/bin/sh', [migrateSh], {
        encoding: 'utf8',
        env: {
            PATH: `${binDir}:${process.env.PATH}`,
            MINIGATE_CONFIG_FILE: cfgFile,
            MINIGATE_BACKUP_DIR: backupDir,
            MINIGATE_CERT_DIR: path.join(tmp, 'certs'),
            MINIGATE_HISTORY_DIR: path.join(tmp, 'history'),
            MINIGATE_MIGRATE_LOCK: path.join(tmp, 'mig.lock'),
            MINIGATE_MIGRATE_LOG: path.join(tmp, 'mig.log'),
            MINIGATE_PROXY_SCRIPT: failingProxy,
            MINIGATE_ACME_SCRIPT: mockAcme
        }
    });
    assert.notEqual(res.status, 0, 'migration must fail when proxy.sh prepare fails');
    assert.equal(fs.readFileSync(cfgFile, 'utf8'), original, 'config must be atomically restored from backup');
});
