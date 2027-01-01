(function () {
  'use strict';

  const MG = window.MG;
  if (!MG) return;

  const BASE_URL = String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '');

  /* ============== Utilities ============== */

  function toBool(v) {
    return v === true || v === 1 || v === '1' || v === 'true';
  }

  function toInt(v, def) {
    const n = parseInt(v, 10);
    return Number.isFinite(n) ? n : def;
  }

  function toTokens(val) {
    if (Array.isArray(val)) return val.map(x => String(x || '').trim()).filter(Boolean);
    if (typeof val === 'string') return val.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
    return [];
  }

  function toLines(val) {
    if (Array.isArray(val)) return val.map(x => String(x || '').trim()).filter(Boolean);
    if (typeof val === 'string') return val.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
    return [];
  }

  function textToHeaders(raw) {
    return toLines(raw).filter(line => line.includes(':'));
  }

  function escapeAttrSel(s) {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') return CSS.escape(String(s));
    return String(s).replace(/["\\]/g, '\\$&');
  }

  function pageUrl(path, query) {
    let url = BASE_URL + '/' + String(path || '').replace(/^\/+/, '');
    if (query && typeof query === 'object') {
      const pairs = Object.keys(query)
        .filter(k => query[k] !== undefined && query[k] !== null && query[k] !== '')
        .map(k => encodeURIComponent(k) + '=' + encodeURIComponent(String(query[k])));
      if (pairs.length) url += '?' + pairs.join('&');
    }
    return url;
  }

  function formatHost(addr) {
    const a = String(addr || '').trim();
    if (!a) return '';
    if (a.includes(':') && !a.startsWith('[')) return '[' + a + ']';
    return a;
  }

  const MULTI_TLDS = new Set([
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
    'co.uk', 'org.uk', 'gov.uk', 'co.jp', 'ne.jp', 'or.jp',
    'com.hk', 'com.tw', 'com.au', 'com.sg', 'co.kr'
  ]);

  function getBaseDomain(domain) {
    const d = String(domain || '').trim().toLowerCase().replace(/^(\*\.)+/, '').replace(/\.$/, '');
    if (!d) return '';
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(d) || d.includes(':')) return d;
    const parts = d.split('.').filter(Boolean);
    if (parts.length <= 2) return d;
    const last2 = parts.slice(-2).join('.');
    if (MULTI_TLDS.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
    return last2;
  }

  /* ============== State & Normalization ============== */

  const state = {
    loading: true,
    loaded: false,
    nginxRunning: false,
    streamModuleOk: true,
    acmeInstalled: false,
    warnings: [],
    global: {
      ipv6_listen: 0,
      http_redirect: 0,
      lan_dns: 0,
      lan_ip: '',
      lan_ip6: '',
      access_enabled: 0,
      access_regions: [],
      access_whitelist: [],
      default_max_body_size: '100m',
      default_read_timeout: 60
    },
    lanHosts: [],
    ddnsDomains: [],
    certs: [],
    providers: [],
    listeners: [],
    sites: [],
    portStatus: Object.create(null),
    activeTab: 'gateway',
    alertsOpen: false,
    search: '',
    statusFilter: 'all'
  };

  function normalizeListener(raw) {
    const l = raw || {};
    const ssl = toBool(l.ssl === undefined ? 1 : l.ssl) ? 1 : 0;
    const redirect = ssl && toBool(l.http_redirect) ? 1 : 0;
    const h2 = String(l.http2 === undefined ? 'inherit' : l.http2);
    const ipv6 = String(l.ipv6 === undefined ? 'inherit' : l.ipv6);
    return {
      id: String(l.id || ''),
      name: String(l.name || ''),
      enabled: l.enabled === undefined ? 1 : (toBool(l.enabled) ? 1 : 0),
      port: toInt(l.port, 0),
      ssl,
      http_redirect: redirect,
      mode: !ssl ? 'http' : (redirect ? 'mux' : 'https'),
      http2: ['inherit', '1', '0'].includes(h2) ? h2 : 'inherit',
      ipv6: ['inherit', '1', '0'].includes(ipv6) ? ipv6 : 'inherit',
      fw_open: l.fw_open === undefined ? 1 : (toBool(l.fw_open) ? 1 : 0)
    };
  }

  function normalizeCert(c) {
    const x = c || {};
    return {
      id: String(x.id || ''),
      name: String(x.name || ''),
      domains: toTokens(x.domains),
      san: toTokens(x.san),
      status: String(x.status || ''),
      is_staging: toBool(x.is_staging),
      days_left: (x.days_left === undefined || x.days_left === null || x.days_left === '') ? null : toInt(x.days_left, null)
    };
  }

  function normalizeSite(raw) {
    const s = raw || {};
    const locs = MG.list(s.locations).map(l => ({
      id: String(l.id || ''),
      enabled: l.enabled === undefined ? 1 : (toBool(l.enabled) ? 1 : 0),
      match_type: l.match_type === 'exact' ? 'exact' : (l.match_type === 'regex' ? 'regex' : 'prefix'),
      path: String(l.path || ''),
      target_scheme: String(l.target_scheme || ''),
      target_addr: String(l.target_addr || ''),
      target_port: l.target_port === undefined || l.target_port === '' ? '' : String(l.target_port),
      target_path: String(l.target_path || ''),
      websocket: l.websocket === undefined ? 1 : (toBool(l.websocket) ? 1 : 0)
    }));
    const hstsRaw = String(s.hsts === undefined ? '0' : s.hsts);
    const redirRaw = String(s.http_redirect === undefined ? 'inherit' : s.http_redirect);
    const lanDnsRaw = String(s.lan_dns === undefined ? 'inherit' : s.lan_dns);
    const reqBuf = (s.request_buffering === 0 || s.request_buffering === '0') ? '0'
      : ((s.request_buffering === 1 || s.request_buffering === '1') ? '1' : '');
    return {
      id: String(s.id || ''),
      enabled: s.enabled === undefined ? 1 : (toBool(s.enabled) ? 1 : 0),
      name: String(s.name || ''),
      domain: String(s.domain || ''),
      aliases: toTokens(s.aliases),
      domain_source: s.domain_source === 'ddns' ? 'ddns' : 'custom',
      ddns_ref: String(s.ddns_ref || ''),
      listener: String(s.listener || ''),
      listener_missing: toBool(s.listener_missing) ? 1 : 0,
      listener_enabled: s.listener_enabled === undefined ? 1 : (toBool(s.listener_enabled) ? 1 : 0),
      listen_port: toInt(s.listen_port, 443),
      target_scheme: ['http', 'https', 'grpc', 'grpcs'].includes(s.target_scheme) ? s.target_scheme : 'http',
      target_addr: String(s.target_addr || ''),
      target_port: toInt(s.target_port, 80),
      target_ssl_verify: toBool(s.target_ssl_verify) ? 1 : 0,
      target_sni: String(s.target_sni || ''),
      service_type: ['proxy', 'redirect', 'static', 'close'].includes(s.service_type) ? s.service_type : 'proxy',
      redirect_url: String(s.redirect_url || ''),
      redirect_code: ['301', '302', '307', '308'].includes(String(s.redirect_code || '301')) ? String(s.redirect_code || '301') : '301',
      redirect_keep_uri: s.redirect_keep_uri === undefined ? 1 : (toBool(s.redirect_keep_uri) ? 1 : 0),
      static_root: String(s.static_root || ''),
      static_index: String(s.static_index || 'index.html index.htm'),
      static_autoindex: toBool(s.static_autoindex) ? 1 : 0,
      close_code: ['444', '403', '404', '503', '200'].includes(String(s.close_code || '444')) ? String(s.close_code || '444') : '444',
      close_body: String(s.close_body || ''),
      ssl: s.ssl === undefined ? 1 : (toBool(s.ssl) ? 1 : 0),
      cert_mode: s.cert_mode === 'manual' ? 'manual' : 'auto',
      cert_id: String(s.cert_id || ''),
      matched_cert: s.matched_cert ? normalizeCert(s.matched_cert) : null,
      http_redirect: ['0', '1', 'inherit'].includes(redirRaw) ? redirRaw : 'inherit',
      http2: s.http2 === undefined ? 1 : (toBool(s.http2) ? 1 : 0),
      hsts: (hstsRaw === '1' || hstsRaw === '2') ? Number(hstsRaw) : 0,
      access_mode: ['inherit', 'public', 'lan_only', 'geo'].includes(s.access_mode) ? s.access_mode : 'inherit',
      access_regions: toTokens(s.access_regions),
      allow_ip: toTokens(s.allow_ip),
      deny_ip: toTokens(s.deny_ip),
      auth_enabled: toBool(s.auth_enabled) ? 1 : 0,
      auth_realm: String(s.auth_realm || 'Restricted'),
      auth_users: MG.list(s.auth_users).map(u => String(u || '')).filter(Boolean),
      lan_dns: ['0', '1', 'inherit'].includes(lanDnsRaw) ? lanDnsRaw : 'inherit',
      noindex: toBool(s.noindex) ? 1 : 0,
      websocket: s.websocket === undefined ? 1 : (toBool(s.websocket) ? 1 : 0),
      max_body_size: String(s.max_body_size || ''),
      connect_timeout: toInt(s.connect_timeout, 0),
      read_timeout: toInt(s.read_timeout, 0),
      send_timeout: toInt(s.send_timeout, 0),
      buffering: s.buffering === undefined ? 1 : (toBool(s.buffering) ? 1 : 0),
      request_buffering: reqBuf,
      custom_req_header: toLines(s.custom_req_header),
      custom_resp_header: toLines(s.custom_resp_header),
      extra_conf_enabled: toBool(s.extra_conf_enabled) ? 1 : 0,
      locations: locs,
      preset: String(s.preset || '')
    };
  }

  function listenerModeLabel(l) {
    if (!l) return '';
    if (l.mode === 'http') return '仅 HTTP';
    if (l.mode === 'mux') return 'HTTPS · HTTP 自动跳转';
    return '仅 HTTPS';
  }

  function targetUrlOf(site) {
    const scheme = site.target_scheme || 'http';
    const host = formatHost(site.target_addr) || '?';
    return scheme + '://' + host + ':' + (site.target_port || 80);
  }

  function effectiveListenerOf(site) {
    if (!site.listener) return null;
    return state.listeners.find(l => l.id === site.listener) || null;
  }

  function siteStatus(site) {
    if (!site.enabled) return { level: '', text: '已停用' };
    const l = effectiveListenerOf(site);
    if (site.listener && !l) return { level: 'err', text: '端口缺失' };
    if (l && !l.enabled) return { level: 'warn', text: '端口已停用' };
    const ssl = l ? l.ssl === 1 : site.ssl === 1;
    if (ssl) {
      const mc = site.matched_cert;
      if (!mc) return { level: 'err', text: '缺证书' };
      if (mc.match_type === 'manual_mismatch') return { level: 'err', text: '证书不匹配' };
      if (mc.is_staging) return { level: 'warn', text: '测试证书' };
      if (mc.days_left !== null && mc.days_left <= 14) return { level: 'warn', text: '即将到期' };
    }
    return { level: 'ok', text: '正常' };
  }

  function portStatusInfo(port, excludeListenerId) {
    const s = state.portStatus[String(port)];
    if (!s) return { known: false, free: false, internal: [], external: '' };
    const internal = Array.isArray(s.internal) ? s.internal.filter(x => !excludeListenerId || x.id !== excludeListenerId) : [];
    return { known: true, free: !internal.length && !s.external, internal, external: String(s.external || '') };
  }

  /* ============== Data Loading ============== */

  async function loadPortStatus(ports) {
    const params = ports && ports.length ? { ports: ports.join(',') } : null;
    const res = await MG.get('listener_list', params);
    if (res && res.success !== false) {
      if (res.ports && typeof res.ports === 'object') Object.assign(state.portStatus, res.ports);
      if (res.stream_module_ok !== undefined) state.streamModuleOk = toBool(res.stream_module_ok);
    }
    return res;
  }

  async function loadProxy(silent) {
    if (!silent) { state.loading = true; renderGateway(); }
    const [res] = await Promise.all([
      MG.get('proxy_list', null, { arrayFields: ['warnings', 'ddns_domains', 'lan_hosts', 'certs', 'sites', 'listeners', 'providers', 'ports'] }),
      loadPortStatus(['8443', '443'])
    ]);
    state.loading = false;
    state.loaded = true;
    if (!res || res.success === false) {
      if (!silent) MG.toast('err', (res && res.message) || '加载 Nginx 配置失败');
      renderGateway();
      return;
    }
    state.nginxRunning = toBool(res.nginx_running);
    state.streamModuleOk = res.stream_module_ok === undefined ? true : toBool(res.stream_module_ok);
    state.acmeInstalled = toBool(res.acme_installed);
    state.warnings = MG.list(res.warnings);
    const g = res.global || {};
    state.global = {
      ipv6_listen: toBool(g.ipv6_listen) ? 1 : 0,
      http_redirect: toBool(g.http_redirect) ? 1 : 0,
      lan_dns: toBool(g.lan_dns) ? 1 : 0,
      lan_ip: String(g.lan_ip || ''),
      lan_ip6: String(g.lan_ip6 || ''),
      access_enabled: toBool(g.access_enabled) ? 1 : 0,
      access_regions: toTokens(g.access_regions),
      access_whitelist: toTokens(g.access_whitelist),
      default_max_body_size: String(g.default_max_body_size || '100m'),
      default_read_timeout: toInt(g.default_read_timeout, 60)
    };
    state.lanHosts = MG.list(res.lan_hosts);
    state.ddnsDomains = MG.list(res.ddns_domains);
    state.certs = MG.list(res.certs).map(normalizeCert);
    state.providers = MG.list(res.providers);
    state.listeners = MG.list(res.listeners).map(normalizeListener);
    state.sites = MG.list(res.sites).map(normalizeSite);
    renderAlerts();
    renderGateway();
    updateTabCounts();
    if (state.activeTab === 'config') loadConfigPreview(true);
  }

  /* ============== Gateway Rendering ============== */

  function updateTabCounts() {
    const gw = document.getElementById('mg-tab-count-gateway');
    if (gw) gw.textContent = String(state.sites.length);
  }

  function renderAlerts() {
    const host = document.getElementById('mg-alerts-host');
    if (!host) return;
    const items = state.warnings.map(w => (typeof w === 'string' ? w : (w && (w.message || w.text)) || '')).filter(Boolean);
    if (!items.length) { host.hidden = true; host.innerHTML = ''; return; }
    host.hidden = false;
    host.innerHTML =
      `<div class="mg-ios-note is-warn"><div class="mg-ios-note-main">` +
        `<div class="mg-ios-note-title">发现 ${items.length} 项配置提醒</div>` +
        `<div>${items.slice(0, 4).map(x => MG.esc(x)).join('<br>')}${items.length > 4 ? '<br>…' : ''}</div>` +
      `</div></div>`;
  }

  function sitePublicUrl(site) {
    if (!site || !site.domain || String(site.domain).startsWith('*.')) return '';
    const l = site.listener ? state.listeners.find(x => x.id === site.listener) : null;
    const isHttps = l ? (l.ssl === 1) : !!site.ssl;
    const port = l ? l.port : site.listen_port;
    if (!port) return '';
    const proto = isHttps ? 'https' : 'http';
    const defaultPort = (isHttps && port === 443) || (!isHttps && port === 80);
    return `${proto}://${site.domain}${defaultPort ? '' : ':' + port}`;
  }

  function siteHighlightTagsHtml(site) {
    const tags = [];
    if (site.access_mode === 'lan_only') tags.push('<span class="mg-tag-micro is-warn">仅局域网</span>');
    else if (site.access_mode === 'geo') tags.push('<span class="mg-tag-micro is-accent">地区限制</span>');
    else if (site.allow_ip.length || site.deny_ip.length) tags.push('<span class="mg-tag-micro is-accent">IP 策略</span>');
    if (site.auth_enabled) tags.push('<span class="mg-tag-micro is-warn">密码保护</span>');
    if (site.lan_dns === '1') tags.push('<span class="mg-tag-micro is-info">LAN 直连</span>');
    if (site.locations && site.locations.length) tags.push(`<span class="mg-tag-micro">+${site.locations.length} 路径</span>`);
    return tags.length ? `<div class="mg-site-tags">${tags.join('')}</div>` : '';
  }

  function siteMatchesFilter(site, listener) {
    const st = siteStatus(site);
    const f = state.statusFilter || 'all';
    if (f === 'active' && !site.enabled) return false;
    if (f === 'disabled' && site.enabled) return false;
    if (f === 'warn' && !(st.level === 'warn' || st.level === 'err')) return false;
    const q = String(state.search || '').trim().toLowerCase();
    if (!q) return true;
    const hay = [
      site.domain,
      site.name,
      site.target_addr,
      String(site.target_port || ''),
      String((listener && listener.port) || site.listen_port || ''),
      (listener && listener.name) || '',
      (site.aliases || []).join(' ')
    ].join(' ').toLowerCase();
    return hay.includes(q);
  }

  function updateGwFilterBar() {
    const wrap = document.getElementById('mg-gw-toolbar-wrap');
    if (!wrap) return;
    const hasAny = state.listeners.length > 0 || state.sites.length > 0;
    wrap.hidden = !hasAny;
    if (!hasAny) return;
    let activeN = 0, disabledN = 0, warnN = 0;
    state.sites.forEach(s => {
      if (s.enabled) activeN++; else disabledN++;
      const st = siteStatus(s);
      if (st.level === 'warn' || st.level === 'err') warnN++;
    });
    const counts = { all: state.sites.length, active: activeN, disabled: disabledN, warn: warnN };
    Object.keys(counts).forEach(k => {
      const el = document.querySelector(`[data-gw-count="${k}"]`);
      if (el) el.textContent = String(counts[k]);
    });
    document.querySelectorAll('#mg-gw-pills .mg-pill').forEach(btn => {
      btn.classList.toggle('is-active', btn.getAttribute('data-gw-filter') === (state.statusFilter || 'all'));
    });
  }

  function renderSiteTargetHtml(site) {
    const stype = site.service_type || 'proxy';
    if (stype === 'redirect') {
      return (
        `<div class="mg-site-target-line">` +
          `<span class="mg-proto-pill is-tls">${MG.esc(site.redirect_code || '301')}</span>` +
          `<span class="mg-site-target-addr">${MG.esc(site.redirect_url || '--')}</span>` +
        `</div>`
      );
    }
    if (stype === 'static') {
      return (
        `<div class="mg-site-target-line">` +
          `<span class="mg-proto-pill is-grpc">静态</span>` +
          `<span class="mg-site-target-addr">${MG.esc(site.static_root || '--')}</span>` +
        `</div>`
      );
    }
    if (stype === 'close') {
      const code = site.close_code || '444';
      const desc = code === '444' ? '直接断开连接' : (site.close_body || ('HTTP ' + code));
      return (
        `<div class="mg-site-target-line">` +
          `<span class="mg-proto-pill">${MG.esc(code)}</span>` +
          `<span class="mg-site-target-addr">${MG.esc(desc)}</span>` +
        `</div>`
      );
    }
    const scheme = String(site.target_scheme || 'http').toLowerCase();
    const protoCls = (scheme === 'https' || scheme === 'grpcs') ? 'is-tls' : (scheme === 'grpc' ? 'is-grpc' : '');
    const targetAddrPort = `${formatHost(site.target_addr)}:${site.target_port || 80}`;
    return (
      `<div class="mg-site-target-line">` +
        `<span class="mg-proto-pill ${protoCls}">${MG.esc(scheme)}</span>` +
        `<span class="mg-site-target-addr">${MG.esc(targetAddrPort)}</span>` +
      `</div>`
    );
  }

  function renderSiteRow(site) {
    const st = siteStatus(site);
    const pubUrl = sitePublicUrl(site);
    const subParts = [];
    if (site.name && site.name !== site.domain) subParts.push(site.name);
    if (site.aliases.length) subParts.push('+' + site.aliases.length + ' 别名');
    return (
      `<div class="mg-port-site-row${site.enabled ? '' : ' is-disabled'}" role="button" tabindex="0" data-edit-site="${MG.esc(site.id)}">` +
        `<div class="mg-port-col-domain">` +
          `<div class="mg-site-domain-line">` +
            `<div class="mg-site-domain-text">${MG.esc(site.domain || '未设置域名')}</div>` +
            (pubUrl ? `<a class="mg-site-open-link" href="${MG.esc(pubUrl)}" target="_blank" rel="noopener noreferrer" data-site-open title="新窗口打开 ${MG.esc(pubUrl)}">↗</a>` : '') +
          `</div>` +
          (subParts.length ? `<div class="mg-site-sub-text">${MG.esc(subParts.join(' · '))}</div>` : '') +
        `</div>` +
        `<div class="mg-port-col-target">` +
          renderSiteTargetHtml(site) +
          siteHighlightTagsHtml(site) +
        `</div>` +
        `<div class="mg-site-row-right">` +
          MG.statusDot(st.level, st.text) +
          `<label class="mg-switch" data-site-toggle-wrap title="${site.enabled ? '停用' : '启用'}">` +
            `<input type="checkbox" data-toggle-site="${MG.esc(site.id)}"${site.enabled ? ' checked' : ''} />` +
            `<span class="mg-switch-track"></span>` +
          `</label>` +
          `<span class="mg-ios-chevron">›</span>` +
        `</div>` +
      `</div>`
    );
  }

  function inferGroupMode(sites) {
    const hasHttps = sites.some(s => !!s.ssl);
    const hasHttp = sites.some(s => !s.ssl);
    if (hasHttps && hasHttp) return { label: 'HTTPS / HTTP', presetMode: state.streamModuleOk ? 'mux' : 'https' };
    if (hasHttps) {
      const redir = sites.some(s => s.http_redirect === '1' || (s.http_redirect === 'inherit' && state.global.http_redirect));
      return { label: redir ? 'TLS · HTTP 自动跳转' : 'TLS (HTTPS)', presetMode: redir && state.streamModuleOk ? 'mux' : 'https' };
    }
    return { label: 'HTTP', presetMode: 'http' };
  }

  function buildPortGroups() {
    const groups = [];
    const byPort = Object.create(null);

    state.listeners.forEach(l => {
      const key = String(l.port || l.id);
      const grp = {
        key: 'l:' + l.id,
        port: toInt(l.port, 0),
        listener: l,
        modeLabel: listenerModeLabel(l),
        presetMode: l.mode || 'mux',
        fwOpen: l.fw_open !== 0,
        enabled: !!l.enabled,
        sites: state.sites.filter(s => s.listener === l.id)
      };
      groups.push(grp);
      if (l.port) byPort[key] = grp;
    });

    const orphansByPort = Object.create(null);
    state.sites.filter(s => !s.listener || s.listener_missing).forEach(s => {
      const pKey = String(s.listen_port || '0');
      if (byPort[pKey]) {
        byPort[pKey].sites.push(s);
      } else {
        if (!orphansByPort[pKey]) orphansByPort[pKey] = [];
        orphansByPort[pKey].push(s);
      }
    });

    Object.keys(orphansByPort).forEach(pKey => {
      const list = orphansByPort[pKey];
      const inferred = inferGroupMode(list);
      groups.push({
        key: 'p:' + pKey,
        port: toInt(pKey, 0),
        listener: null,
        modeLabel: inferred.label,
        presetMode: inferred.presetMode,
        fwOpen: true,
        enabled: list.some(s => s.enabled),
        sites: list
      });
    });

    groups.sort((a, b) => (a.port || 99999) - (b.port || 99999));
    return groups;
  }

  function ipProtoLabel(l) {
    if (!l) return state.global.ipv6_listen ? 'IPv4 + IPv6' : 'IPv4';
    if (l.ipv6 === '1') return 'IPv4 + IPv6';
    if (l.ipv6 === '0') return '仅 IPv4';
    return state.global.ipv6_listen ? 'IPv4 + IPv6' : 'IPv4';
  }

  function renderPortGroupCard(grp, visibleSites) {
    const allSites = grp.sites || [];
    const sites = Array.isArray(visibleSites) ? visibleSites : allSites;
    const enabledCount = allSites.filter(s => s.enabled).length;
    const meta = [];
    if (grp.listener && grp.listener.name) meta.push(grp.listener.name);
    meta.push(ipProtoLabel(grp.listener));
    meta.push(grp.fwOpen ? '防火墙已放行' : '防火墙未放行');
    meta.push(`${enabledCount}/${allSites.length} 启用`);
    if (grp.listener && !grp.listener.enabled) meta.push('服务已停用');

    const addAttr = grp.listener
      ? `data-add-site="${MG.esc(grp.listener.id)}"`
      : `data-add-site-port="${MG.esc(String(grp.port || 8443))}" data-add-site-mode="${MG.esc(grp.presetMode)}"`;
    const editBtnHtml = grp.listener
      ? `<button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-edit-listener="${MG.esc(grp.listener.id)}">编辑</button>`
      : '';

    return (
      `<div class="mg-port-card" data-port-group="${MG.esc(grp.key)}">` +
        `<div class="mg-port-head">` +
          `<div class="mg-port-head-left">` +
            `<div class="mg-port-badge">:${MG.esc(String(grp.port || '--'))}</div>` +
            `<div class="mg-port-meta">` +
              `<div class="mg-port-title-line">` +
                `<span class="mg-port-mode">${MG.esc(grp.modeLabel)}</span>` +
              `</div>` +
              `<div class="mg-port-sub">${MG.esc(meta.join(' · '))}</div>` +
            `</div>` +
          `</div>` +
          `<div class="mg-port-head-actions">` +
            `<button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" ${addAttr}>+ 添加子规则</button>` +
            editBtnHtml +
          `</div>` +
        `</div>` +
        (sites.length
          ? `<div class="mg-port-col-head"><span>前端域名</span><span>服务类型与目标</span><span>状态</span></div>` +
            sites.map(renderSiteRow).join('')
          : `<div class="mg-port-empty-row">暂无子规则，点击右上角「+ 添加子规则」配置反向代理、重定向或静态文件服务。</div>`) +
      `</div>`
    );
  }

  function renderOnboarding() {
    const ps = portStatusInfo(8443);
    let portLabel = '端口 8443';
    let portLevel = 'info';
    if (ps.known) {
      if (ps.free) { portLevel = 'ok'; portLabel = '端口 8443 空闲'; }
      else if (ps.internal.length) { portLevel = 'warn'; portLabel = '端口 8443 已被 ' + (ps.internal[0].name || ps.internal[0].type) + ' 占用'; }
      else { portLevel = 'warn'; portLabel = '端口 8443 被系统进程占用'; }
    }
    const streamOk = state.streamModuleOk;
    return (
      `<div class="mg-ios-hero">` +
        `<h3 class="mg-ios-hero-title">暂无 Web 服务</h3>` +
        `<p class="mg-ios-hero-desc">先新建监听端口（设置协议、TLS 与防火墙放行），再在端口下添加反向代理、重定向、静态文件等子规则。</p>` +
        `<div class="mg-ios-toolbar" style="justify-content:center">` +
          MG.statusDot(portLevel, portLabel) +
          MG.statusDot(streamOk ? 'ok' : 'err', streamOk ? 'stream 模块可用' : '缺少 nginx-mod-stream') +
        `</div>` +
        `<div class="mg-ios-hero-actions">` +
          `<button type="button" class="mg-btn mg-btn-primary" id="mg-onboard-create">+ 新建 Web 服务</button>` +
        `</div>` +
      `</div>`
    );
  }

  function renderGateway() {
    const statusEl = document.getElementById('mg-gateway-status');
    const summaryEl = document.getElementById('mg-gateway-summary');
    const groups = buildPortGroups();
    if (statusEl) statusEl.innerHTML = MG.statusDot(state.nginxRunning ? 'ok' : '', state.nginxRunning ? '运行中' : '已停止');
    if (summaryEl) {
      if (state.loading && !state.loaded) summaryEl.textContent = '正在读取配置…';
      else summaryEl.textContent = `${groups.length} 个 Web 服务 · ${state.sites.length} 条子规则` + (state.streamModuleOk ? '' : ' · 缺少 stream 模块');
    }
    updateGwFilterBar();
    const container = document.getElementById('mg-gateway-content');
    if (!container) return;
    if (state.loading && !state.loaded) {
      container.innerHTML = `<div class="mg-panel"><div class="mg-empty"><span class="mg-spin"></span><div class="mg-empty-desc">正在加载 Nginx 配置…</div></div></div>`;
      return;
    }
    const isFiltering = !!String(state.search || '').trim() || (state.statusFilter && state.statusFilter !== 'all');
    let html = '';
    if (groups.length) {
      const cards = [];
      groups.forEach(grp => {
        const matched = isFiltering ? grp.sites.filter(s => siteMatchesFilter(s, grp.listener)) : grp.sites;
        const portMatched = isFiltering && state.statusFilter === 'all' && String(grp.port || '').includes(String(state.search || '').trim());
        if (!isFiltering || matched.length || portMatched) {
          cards.push(renderPortGroupCard(grp, matched));
        }
      });
      if (cards.length) {
        html += `<div class="mg-stack">${cards.join('')}</div>`;
      } else if (isFiltering) {
        html += `<div class="mg-panel"><div class="mg-empty">` +
          `<div class="mg-empty-title">没有匹配的子规则</div>` +
          `<div class="mg-empty-desc">尝试调整搜索关键字或状态筛选。</div>` +
          `<div class="mg-empty-actions"><button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" id="mg-gw-reset-filter">重置筛选</button></div>` +
        `</div></div>`;
      }
    } else {
      html += renderOnboarding();
    }
    container.innerHTML = html;

    const resetBtn = document.getElementById('mg-gw-reset-filter');
    if (resetBtn) {
      resetBtn.addEventListener('click', () => {
        state.search = '';
        state.statusFilter = 'all';
        const inp = document.getElementById('mg-gw-search');
        if (inp) inp.value = '';
        renderGateway();
      });
    }
    container.querySelectorAll('[data-site-open]').forEach(a => {
      a.addEventListener('click', e => e.stopPropagation());
    });
    container.querySelectorAll('[data-site-toggle-wrap]').forEach(lbl => {
      lbl.addEventListener('click', e => e.stopPropagation());
    });
    container.querySelectorAll('[data-toggle-site]').forEach(cb => {
      cb.addEventListener('change', async e => {
        e.stopPropagation();
        const id = cb.getAttribute('data-toggle-site');
        const nextVal = cb.checked ? 1 : 0;
        cb.disabled = true;
        const res = await MG.post('proxy_toggle', { id, enabled: nextVal });
        cb.disabled = false;
        if (!res || res.success === false) {
          cb.checked = !cb.checked;
          MG.toast('err', (res && res.message) || '切换状态失败');
          return;
        }
        MG.toast('ok', nextVal ? '已启用' : '已停用');
        await loadProxy(true);
      });
    });
    container.querySelectorAll('[data-edit-listener]').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        const l = state.listeners.find(x => x.id === btn.getAttribute('data-edit-listener'));
        if (l) openListenerDrawer(l);
      });
    });
    container.querySelectorAll('[data-add-site]').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        openSiteDrawer(null, { listenerId: btn.getAttribute('data-add-site') });
      });
    });
    container.querySelectorAll('[data-add-site-port]').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        const p = toInt(btn.getAttribute('data-add-site-port'), 8443);
        const m = btn.getAttribute('data-add-site-mode') || (state.streamModuleOk ? 'mux' : 'https');
        openSiteDrawer(null, { legacyPort: p, legacyMode: m });
      });
    });
    container.querySelectorAll('[data-edit-site]').forEach(el => {
      const open = () => {
        const s = state.sites.find(x => x.id === el.getAttribute('data-edit-site'));
        if (s) openSiteDrawer(s);
      };
      el.addEventListener('click', open);
      el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
    });
    const onboardCreate = document.getElementById('mg-onboard-create');
    if (onboardCreate) {
      onboardCreate.addEventListener('click', () => openListenerDrawer(null, {
        presetPort: 8443,
        presetMode: state.streamModuleOk ? 'mux' : 'https'
      }));
    }
  }

  /* ============== Web Service Modal (Port-level) ============== */

  function openListenerDrawer(existing, opts) {
    const o = opts || {};
    const editing = !!(existing && existing.id);
    const base = editing ? normalizeListener(existing) : normalizeListener({
      enabled: 1,
      name: '',
      port: o.presetPort || 8443,
      ssl: o.presetMode === 'http' ? 0 : 1,
      http_redirect: (o.presetMode === 'http' || o.presetMode === 'https') ? 0 : (state.streamModuleOk ? 1 : 0),
      http2: 'inherit',
      ipv6: '1',
      fw_open: 1
    });
    let ipProto = base.ipv6;
    const linkedCount = editing ? state.sites.filter(s => s.listener === base.id).length : 0;

    const bodyHtml =
      `<div class="mg-ios-note is-err" id="ld-status" hidden></div>` +
      `<div class="mg-stack">` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label" for="ld-port">监听端口</label>` +
            `<input type="number" id="ld-port" class="mg-ios-input mg-mono" min="1" max="65535" value="${MG.esc(String(base.port || ''))}" placeholder="例如 8443" />` +
            `<div class="mg-ios-hint" id="ld-port-status">正在检查端口状态…</div>` +
          `</div>` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label">IP 协议</label>` +
            `<div class="mg-ios-segmented is-full" id="ld-ip-seg">` +
              `<button type="button" class="mg-ios-seg-btn${ipProto === '1' ? ' is-active' : ''}" data-ld-ip="1">IPv4 + IPv6</button>` +
              `<button type="button" class="mg-ios-seg-btn${ipProto === '0' ? ' is-active' : ''}" data-ld-ip="0">仅 IPv4</button>` +
              `<button type="button" class="mg-ios-seg-btn${ipProto === 'inherit' ? ' is-active' : ''}" data-ld-ip="inherit">跟随全局</button>` +
            `</div>` +
          `</div>` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label" for="ld-name">规则名称（可选）</label>` +
            `<input type="text" id="ld-name" class="mg-ios-input" value="${MG.esc(base.name)}" placeholder="例如 HTTPS 入口" />` +
          `</div>` +
        `</div>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">启用 TLS (HTTPS)</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="ld-tls"${base.ssl ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div id="ld-tls-opts"${base.ssl ? '' : ' hidden'}>` +
            `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">同端口 HTTP 自动跳转 HTTPS</div><div class="mg-ios-row-sub">${state.streamModuleOk ? '同一端口访问 HTTP 自动 308 跳转' : '需要安装 nginx-mod-stream'}</div></div>` +
              `<label class="mg-switch"><input type="checkbox" id="ld-redir"${(base.http_redirect && state.streamModuleOk) ? ' checked' : ''}${state.streamModuleOk ? '' : ' disabled'} /><span class="mg-switch-track"></span></label>` +
            `</div>` +
            `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">HTTP/2</div></div>` +
              `<select id="ld-http2" class="mg-ios-select">` +
                `<option value="inherit"${base.http2 === 'inherit' ? ' selected' : ''}>跟随全局</option>` +
                `<option value="1"${base.http2 === '1' ? ' selected' : ''}>开启</option>` +
                `<option value="0"${base.http2 === '0' ? ' selected' : ''}>关闭</option>` +
              `</select>` +
            `</div>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">防火墙自动放行</div><div class="mg-ios-row-sub">自动适配 fw4 / UFW / iptables 放行入站</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="ld-fw-open"${base.fw_open !== 0 ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">启用</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="ld-enabled"${base.enabled ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
        `</div>` +
        (editing && linkedCount ? `<div class="mg-ios-note"><div class="mg-ios-note-main">修改端口或 TLS 设置将同步作用于其下 ${linkedCount} 条子规则。</div></div>` : '') +
      `</div>`;

    const footer = [];
    if (editing) {
      footer.push({
        label: '删除服务', danger: true,
        onClick: async (inst) => {
          const ok = await MG.confirm({
            title: '删除 Web 服务',
            message: `确定删除端口 :${base.port} 的 Web 服务吗？`,
            danger: true,
            confirmText: '删除'
          });
          if (!ok) return;
          const res = await MG.post('listener_delete', { id: base.id });
          if (!res || res.success === false) {
            MG.toast('err', (res && res.message) || '删除失败');
            return;
          }
          inst.close();
          MG.toast('ok', res.message || '已删除');
          await loadProxy(true);
          await loadPfList(true);
        }
      });
    }
    footer.push({ label: '取消', close: true });
    footer.push({ label: editing ? '保存' : '创建', primary: true, id: 'ld-save', onClick: handleSave });

    const inst = MG.modal({
      title: editing ? `编辑 Web 服务 :${base.port}` : '新建 Web 服务',
      size: 'md',
      body: bodyHtml,
      footer
    });

    let portSeq = 0;

    async function checkPortUi() {
      const p = toInt(inst.q('#ld-port').value, 0);
      const el = inst.q('#ld-port-status');
      if (!el) return;
      if (!p || p < 1 || p > 65535) { el.className = 'mg-ios-hint'; el.textContent = '请输入 1~65535 的端口'; return; }
      const seq = ++portSeq;
      if (!state.portStatus[String(p)]) {
        el.className = 'mg-ios-hint';
        el.textContent = '正在检查端口 ' + p + '…';
        await loadPortStatus([String(p)]);
        if (seq !== portSeq) return;
      }
      const info = portStatusInfo(p, editing ? base.id : '');
      if (!info.known) { el.className = 'mg-ios-hint'; el.textContent = '端口 ' + p; return; }
      if (info.free) {
        el.className = 'mg-ios-hint mg-ok';
        el.textContent = '端口 ' + p + ' 空闲';
      } else if (info.internal.length) {
        el.className = 'mg-ios-hint mg-err';
        el.textContent = '端口 ' + p + ' 已被 ' + (info.internal[0].name || info.internal[0].type) + ' 占用';
      } else {
        el.className = 'mg-ios-hint mg-warn';
        el.textContent = '端口 ' + p + ' 被系统进程 ' + info.external + ' 占用';
      }
    }

    async function handleSave(modalInst, btn) {
      const statusEl = modalInst.q('#ld-status');
      const port = toInt(modalInst.q('#ld-port').value, 0);
      const showErr = msg => {
        statusEl.hidden = false;
        statusEl.textContent = msg;
        MG.toast('err', msg);
      };
      if (!port || port < 1 || port > 65535) { showErr('请输入有效的监听端口（1~65535）'); return; }
      const tlsOn = modalInst.q('#ld-tls').checked;
      const redirOn = tlsOn && state.streamModuleOk && modalInst.q('#ld-redir').checked;
      const payload = {
        id: editing ? base.id : '',
        name: modalInst.q('#ld-name').value.trim(),
        port,
        ssl: tlsOn ? 1 : 0,
        http_redirect: redirOn ? 1 : 0,
        http2: tlsOn ? modalInst.q('#ld-http2').value : 'inherit',
        ipv6: ipProto,
        fw_open: modalInst.q('#ld-fw-open').checked ? 1 : 0,
        enabled: modalInst.q('#ld-enabled').checked ? 1 : 0
      };
      btn.disabled = true;
      statusEl.hidden = true;
      const res = await MG.post('listener_save', payload);
      btn.disabled = false;
      if (!res || res.success === false) {
        showErr((res && res.message) || '保存失败');
        return;
      }
      modalInst.close();
      const warns = MG.list(res.warnings);
      if (warns.length) MG.toast('warn', `已保存，但有提醒：${warns[0]}`);
      else MG.toast('ok', res.message || '已保存');
      await loadProxy(true);
      await loadPfList(true);
      if (typeof o.onSaved === 'function' && res.id) o.onSaved(res.id);
    }

    inst.qa('#ld-ip-seg .mg-ios-seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        ipProto = btn.getAttribute('data-ld-ip');
        inst.qa('#ld-ip-seg .mg-ios-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
      });
    });
    inst.q('#ld-tls').addEventListener('change', () => {
      inst.q('#ld-tls-opts').hidden = !inst.q('#ld-tls').checked;
    });
    inst.q('#ld-port').addEventListener('input', MG.debounce(checkPortUi, 260));
    checkPortUi();
  }


  /* ============== Submodule Wiring ============== */

  const _sharedCtx = {
    MG, state, toBool, toInt, toTokens, textToHeaders, formatHost, escapeAttrSel,
    getBaseDomain, listenerModeLabel, normalizeCert, normalizeSite,
    loadProxy, openListenerDrawer,
    loadPfList: (...args) => loadPfList(...args)
  };
  const _siteMod = (window.MG_PROXY && window.MG_PROXY.createSiteDrawer)
    ? window.MG_PROXY.createSiteDrawer(_sharedCtx)
    : { openSiteDrawer: () => {} };
  const openSiteDrawer = _siteMod.openSiteDrawer;

  const _fwdMod = (window.MG_PROXY && window.MG_PROXY.createForward)
    ? window.MG_PROXY.createForward(_sharedCtx)
    : { pfState: {}, loadPfList: () => Promise.resolve(), renderPfAll: () => {}, openPfModal: () => {} };
  const { pfState, loadPfList, renderPfAll, openPfModal } = _fwdMod;

  /* ============== Global Drawer ============== */

  function openGlobalDrawer() {
    const g = state.global;
    const hostsLines = state.lanHosts.map(item => {
      if (typeof item === 'string') return item;
      if (item && typeof item === 'object') {
        const ip = item.ip || item.addr || '';
        const dom = item.domain || item.host || '';
        return (ip && dom) ? `${ip}  ${dom}` : '';
      }
      return '';
    }).filter(Boolean);
    let regionPicker = null;
    const bodyHtml =
      `<div class="mg-ios-section">` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">IPv6 监听</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="g-ipv6"${g.ipv6_listen ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">默认上传大小上限</div></div>` +
            `<input type="text" id="g-max-body" class="mg-ios-input mg-mono" style="max-width:140px" value="${MG.esc(g.default_max_body_size || '100m')}" placeholder="100m / 1g / 0" />` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">默认读取超时（秒）</div></div>` +
            `<input type="number" id="g-read-timeout" class="mg-ios-input mg-mono" style="max-width:120px" min="1" max="86400" value="${MG.esc(String(g.default_read_timeout || 60))}" />` +
          `</div>` +
        `</div>` +
      `</div>` +
      `<div class="mg-ios-section"><h4 class="mg-ios-group-title">局域网直连解析</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">启用局域网直连解析</div><div class="mg-ios-row-sub">内网访问反代域名时直接解析到本机 LAN 地址</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="g-lan-dns"${g.lan_dns ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label" for="g-lan-ip">LAN IPv4 地址（留空自动获取）</label>` +
            `<input type="text" id="g-lan-ip" class="mg-ios-input mg-mono" value="${MG.esc(g.lan_ip)}" placeholder="自动读取 lan 接口 IPv4" />` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label" for="g-lan-ip6">LAN IPv6 地址（可选）</label>` +
            `<input type="text" id="g-lan-ip6" class="mg-ios-input mg-mono" value="${MG.esc(g.lan_ip6)}" placeholder="例如 fd00::1" />` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label">当前生效的局域网解析（${hostsLines.length} 条）</label>` +
            `<div class="mg-ios-hint mg-mono" style="white-space:pre-line">${hostsLines.length ? MG.esc(hostsLines.join('\n')) : '暂无生效记录'}</div>` +
          `</div>` +
        `</div>` +
      `</div>` +
      `<div class="mg-ios-section"><h4 class="mg-ios-group-title">全局访问控制</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">启用全局省级地区访问控制</div><div class="mg-ios-row-sub">仅对「跟随全局」的站点生效</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="g-acl-enabled"${g.access_enabled ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div class="mg-ios-field" id="g-region-wrap"${g.access_enabled ? '' : ' hidden'}>` +
            `<label class="mg-ios-label">允许访问的省级地区</label><div id="g-region-picker"></div>` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label" for="g-whitelist">全局 IP / CIDR 白名单</label>` +
            `<textarea id="g-whitelist" class="mg-ios-textarea" rows="3" placeholder="每行一个 IP 或 CIDR">${MG.esc(g.access_whitelist.join('\n'))}</textarea>` +
          `</div>` +
        `</div>` +
      `</div>`;

    const inst = MG.drawer({
      title: '全局设置',
      subtitle: 'Nginx 默认参数、局域网直连与全局访问策略',
      width: 560,
      className: 'mg-ios-drawer',
      body: bodyHtml,
      footer: [
        { label: '取消', close: true },
        {
          label: '保存并应用', primary: true, id: 'g-save',
          onClick: async (dInst, btn) => {
            const acl = dInst.q('#g-acl-enabled').checked ? 1 : 0;
            const regions = regionPicker ? regionPicker.getSelected() : g.access_regions;
            if (acl && !regions.length) { MG.toast('warn', '启用全局访问控制时请至少选择一个地区'); return; }
            const payload = {
              ipv6_listen: dInst.q('#g-ipv6').checked ? 1 : 0,
              http_redirect: g.http_redirect,
              default_max_body_size: dInst.q('#g-max-body').value.trim() || '100m',
              default_read_timeout: toInt(dInst.q('#g-read-timeout').value, 60),
              lan_dns: dInst.q('#g-lan-dns').checked ? 1 : 0,
              lan_ip: dInst.q('#g-lan-ip').value.trim(),
              lan_ip6: dInst.q('#g-lan-ip6').value.trim(),
              access_enabled: acl,
              access_regions: regions,
              access_whitelist: toTokens(dInst.q('#g-whitelist').value)
            };
            btn.disabled = true;
            const res = await MG.post('proxy_global_save', payload);
            btn.disabled = false;
            if (!res || res.success === false) {
              MG.toast('err', (res && res.message) || '保存全局设置失败');
              return;
            }
            dInst.close();
            MG.toast('ok', res.message || '全局设置已保存');
            await loadProxy(true);
            await loadPfList(true);
          }
        }
      ],
      onClose: () => {
        if (regionPicker && typeof regionPicker.destroy === 'function') regionPicker.destroy();
      }
    });
    regionPicker = MG.renderRegionPicker(inst.q('#g-region-picker'), {
      selected: g.access_regions,
      autoDetectClient: true,
      collapsible: false
    });
    inst.q('#g-acl-enabled').addEventListener('change', e => {
      inst.q('#g-region-wrap').hidden = !e.target.checked;
    });
  }

  /* ============== Config Preview & Test Tab ============== */

  function setConfigResult(ok, message, output) {
    const el = document.getElementById('mg-cfg-result');
    if (!el) return;
    el.hidden = false;
    el.className = 'mg-ios-note ' + (ok ? 'is-ok' : 'is-err');
    el.innerHTML = `<div class="mg-ios-note-main"><div class="mg-ios-note-title">${MG.esc(message || '')}</div>${output ? `<pre style="margin:6px 0 0;white-space:pre-wrap;font-size:12px">${MG.esc(output)}</pre>` : ''}</div>`;
  }

  async function loadConfigPreview(force) {
    const code = document.getElementById('mg-cfg-code');
    if (!code) return;
    code.textContent = '正在生成配置预览…';
    const res = await MG.get('proxy_preview');
    code.textContent = (res && res.success !== false && res.config) ? res.config : ((res && res.message) || '暂无配置');
  }

  async function runConfigTest(btn) {
    if (btn) btn.disabled = true;
    const res = await MG.post('proxy_test');
    if (btn) btn.disabled = false;
    const ok = !!(res && (res.ok === true || res.success === true && res.ok !== false));
    setConfigResult(ok, (res && res.message) || (ok ? '配置检查通过' : '配置检查失败'), (res && res.output) || '');
    MG.toast(ok ? 'ok' : 'err', (res && res.message) || (ok ? 'nginx -t 通过' : 'nginx -t 失败'));
    if (ok) loadConfigPreview(true);
  }

  async function reloadNginx(btn) {
    if (btn) btn.disabled = true;
    const res = await MG.post('proxy_reload', {});
    if (btn) btn.disabled = false;
    if (!res || res.success === false) MG.toast('err', (res && res.message) || 'Nginx 重载失败');
    else MG.toast('ok', res.message || 'Nginx 已重载');
    await loadProxy(true);
    await loadPfList(true);
    loadConfigPreview(true);
  }

  /* ============== Tabs & URL ============== */

  function normalizeTab(t) {
    if (t === 'forward' || t === 'pf') return 'forward';
    if (t === 'config') return 'config';
    return 'gateway';
  }

  function setMainTab(tab, updateUrl) {
    const next = normalizeTab(tab);
    state.activeTab = next;
    document.querySelectorAll('#mg-main-tabs [data-main-tab]').forEach(btn => {
      const active = btn.getAttribute('data-main-tab') === next;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    const panes = { gateway: 'mg-pane-gateway', forward: 'mg-pane-forward', config: 'mg-pane-config' };
    Object.keys(panes).forEach(k => {
      const el = document.getElementById(panes[k]);
      if (el) el.hidden = k !== next;
    });
    const addBtn = document.getElementById('mg-btn-new-service');
    if (addBtn) addBtn.hidden = next !== 'gateway';
    if (updateUrl && window.history && window.history.replaceState) {
      try {
        const u = new URL(window.location.href);
        if (next === 'gateway') u.searchParams.delete('tab');
        else u.searchParams.set('tab', next === 'forward' ? 'forward' : 'config');
        window.history.replaceState(null, '', u.pathname + u.search + u.hash);
      } catch (e) { /* ignore */ }
    }
    if (next === 'forward') renderPfAll();
    if (next === 'config') loadConfigPreview(true);
  }

  /* ============== Startup & Events ============== */

  function applyInitialQuery() {
    try {
      const sp = new URLSearchParams(window.location.search || '');
      const qtab = normalizeTab(sp.get('tab') || '');
      const hash = String(window.location.hash || '').replace(/^#/, '').toLowerCase();
      let tab = qtab;
      if (tab === 'gateway' && (hash === 'forward' || hash === 'pf')) tab = 'forward';
      setMainTab(tab, false);
      const editId = sp.get('edit');
      const action = sp.get('action');
      const domain = sp.get('domain');
      if (tab === 'gateway') {
        if (editId) {
          const t = state.sites.find(s => s.id === editId);
          if (t) openSiteDrawer(t);
        } else if (action === 'add') {
          if (!state.listeners.length) {
            openListenerDrawer(null, {
              presetPort: 8443,
              presetMode: state.streamModuleOk ? 'mux' : 'https',
              onSaved: lid => openSiteDrawer(null, { listenerId: lid, domain: domain || '' })
            });
          } else {
            openSiteDrawer(null, { domain: domain || '' });
          }
        }
      } else if (tab === 'forward' && action === 'add') {
        openPfModal(null, false);
      }
    } catch (e) { /* ignore malformed URL */ }
  }

  function bindGlobalEvents() {
    const newSvcBtn = document.getElementById('mg-btn-new-service');
    if (newSvcBtn) newSvcBtn.addEventListener('click', () => openListenerDrawer(null));
    const globalBtn = document.getElementById('mg-btn-global');
    if (globalBtn) globalBtn.addEventListener('click', openGlobalDrawer);
    document.querySelectorAll('#mg-main-tabs [data-main-tab]').forEach(btn => {
      btn.addEventListener('click', () => setMainTab(btn.getAttribute('data-main-tab'), true));
    });
    const gwSearch = document.getElementById('mg-gw-search');
    if (gwSearch) gwSearch.addEventListener('input', MG.debounce(() => {
      state.search = gwSearch.value;
      renderGateway();
    }, 150));
    document.querySelectorAll('#mg-gw-pills .mg-pill').forEach(btn => {
      btn.addEventListener('click', () => {
        state.statusFilter = btn.getAttribute('data-gw-filter') || 'all';
        renderGateway();
      });
    });
    const pfAdd = document.getElementById('mg-pf-btn-add');
    if (pfAdd) pfAdd.addEventListener('click', () => openPfModal(null, false));
    const pfSearch = document.getElementById('mg-pf-search');
    if (pfSearch) pfSearch.addEventListener('input', MG.debounce(() => {
      pfState.search = pfSearch.value;
      renderPfAll();
    }, 150));
    document.querySelectorAll('#mg-pf-pills .mg-pill').forEach(btn => {
      btn.addEventListener('click', () => {
        pfState.protoFilter = btn.getAttribute('data-pf-proto');
        renderPfAll();
      });
    });
    const cfgTest = document.getElementById('mg-cfg-test');
    if (cfgTest) cfgTest.addEventListener('click', () => runConfigTest(cfgTest));
    const cfgReload = document.getElementById('mg-cfg-reload');
    if (cfgReload) cfgReload.addEventListener('click', () => reloadNginx(cfgReload));
    const cfgRefresh = document.getElementById('mg-cfg-refresh');
    if (cfgRefresh) cfgRefresh.addEventListener('click', () => loadConfigPreview(true));
    const cfgCopy = document.getElementById('mg-cfg-copy');
    if (cfgCopy) cfgCopy.addEventListener('click', () => {
      const code = document.getElementById('mg-cfg-code');
      MG.copy(code ? code.textContent || '' : '', '已复制配置');
    });
    window.addEventListener('hashchange', () => {
      const h = String(window.location.hash || '').replace(/^#/, '').toLowerCase();
      if (h === 'forward' || h === 'pf') setMainTab('forward', false);
    });
  }


  bindGlobalEvents();
  Promise.all([loadProxy(false), loadPfList(false)]).then(() => applyInitialQuery());
})();
