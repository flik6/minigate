(function () {
  'use strict';
  const root = window.MG_PROXY || (window.MG_PROXY = {});
  root.createSiteDrawer = function (ctx) {
    const {
      MG, state, toBool, toInt, toTokens, textToHeaders,
      getBaseDomain, listenerModeLabel, normalizeCert, normalizeSite,
      loadProxy, openListenerDrawer, loadPfList
    } = ctx;

  /* ============== Site Drawer ============== */

  const TIMEOUT_PRESETS = {
    inherit: null,
    standard: [10, 300, 300],
    long: [30, 1800, 1800],
    stream: [15, 3600, 3600]
  };

  function detectTimeoutMode(s) {
    const c = toInt(s.connect_timeout, 0), r = toInt(s.read_timeout, 0), t = toInt(s.send_timeout, 0);
    if (!c && !r && !t) return 'inherit';
    if (c === 10 && r === 300 && t === 300) return 'standard';
    if (c === 30 && r === 1800 && t === 1800) return 'long';
    if (c === 15 && r === 3600 && t === 3600) return 'stream';
    return 'custom';
  }

  function openSiteDrawer(existing, opts) {
    const o = opts || {};
    const editing = !!(existing && existing.id);
    const hasLegacyTarget = !editing && !!o.legacyPort;
    const firstListener = state.listeners.find(l => l.enabled && l.ssl === 1) || state.listeners[0] || null;
    const defaultListenerId = hasLegacyTarget ? '' : (o.listenerId || (firstListener ? firstListener.id : ''));
    const legacySsl = o.legacyMode === 'http' ? 0 : 1;
    const legacyRedir = o.legacyMode === 'mux' ? '1' : (o.legacyMode === 'https' ? '0' : 'inherit');
    const base = normalizeSite(existing || {
      enabled: 1,
      listener: defaultListenerId,
      listen_port: hasLegacyTarget ? toInt(o.legacyPort, 8443) : 443,
      domain: o.domain || '',
      aliases: [],
      service_type: 'proxy',
      target_scheme: 'http',
      target_addr: '',
      target_port: 80,
      redirect_url: '',
      redirect_code: '301',
      redirect_keep_uri: 1,
      static_root: '',
      static_index: 'index.html index.htm',
      static_autoindex: 0,
      close_code: '444',
      close_body: '',
      ssl: hasLegacyTarget ? legacySsl : 1,
      http_redirect: hasLegacyTarget ? legacyRedir : 'inherit',
      cert_mode: 'auto',
      hsts: 0,
      http2: 1,
      websocket: 1,
      buffering: 0,
      request_buffering: '',
      access_mode: 'inherit',
      lan_dns: 'inherit',
      noindex: 0,
      locations: [],
      custom_req_header: [],
      custom_resp_header: [],
      extra_conf_enabled: 0,
      max_body_size: '',
      connect_timeout: 0,
      read_timeout: 0,
      send_timeout: 0,
      target_ssl_verify: 0
    });

    const initialLegacy = hasLegacyTarget || (editing && !base.listener);
    const lockedToPort = !editing && (!!o.listenerId || hasLegacyTarget);
    let currentListenerId = initialLegacy ? '__legacy__' : (base.listener || '');
    if (!editing && !currentListenerId) {
      currentListenerId = state.listeners.some(l => l.id === defaultListenerId)
        ? defaultListenerId
        : (state.listeners[0] ? state.listeners[0].id : '');
    }
    let currentServiceType = base.service_type || 'proxy';
    let currentCertMode = base.cert_mode;
    let currentCertMatch = base.matched_cert || null;
    let certIsStaging = !!(currentCertMatch && currentCertMatch.is_staging);
    let currentDomainSource = base.domain_source;
    let currentDdnsRef = base.ddns_ref;
    let removedAuthUsers = new Set();
    let extraConfLoaded = false;
    let extraConfDirty = false;
    let certSeq = 0;
    let validateSeq = 0;
    let siteRegionPicker = null;

    const domainSel = state.ddnsDomains.find(d => d.id === base.ddns_ref);
    let wildcardBase = '';
    let subPrefix = '';
    if (base.domain_source === 'ddns' && domainSel && String(domainSel.domain || '').startsWith('*.')) {
      wildcardBase = String(domainSel.domain).slice(2);
      if (base.domain && base.domain.endsWith('.' + wildcardBase)) {
        subPrefix = base.domain.slice(0, base.domain.length - wildcardBase.length - 1);
      }
    }

    const listenerOptions = [];
    let hasSelectedListenerOpt = false;
    if (state.listeners.length) {
      state.listeners.forEach(l => {
        const selected = l.id === currentListenerId ? ' selected' : '';
        if (selected) hasSelectedListenerOpt = true;
        listenerOptions.push(`<option value="${MG.esc(l.id)}"${selected}>:${MG.esc(String(l.port))} · ${MG.esc(listenerModeLabel(l))}${l.name ? ' · ' + MG.esc(l.name) : ''}${l.enabled ? '' : '（已停用）'}</option>`);
      });
    }
    if (initialLegacy) {
      listenerOptions.unshift(`<option value="__legacy__" selected>端口 :${MG.esc(String(base.listen_port))} · ${base.ssl ? 'TLS' : 'HTTP'}</option>`);
    } else if (!state.listeners.length) {
      listenerOptions.unshift(`<option value="">请先新建 Web 服务</option>`);
    } else if (currentListenerId && !hasSelectedListenerOpt) {
      listenerOptions.unshift(`<option value="${MG.esc(currentListenerId)}" selected>原 Web 服务已不存在，请重新选择</option>`);
    }

    const boundListener = state.listeners.find(l => l.id === currentListenerId) || null;
    const boundPortSubtitle = boundListener
      ? `端口 :${boundListener.port} · ${listenerModeLabel(boundListener)}`
      : (initialLegacy ? `端口 :${base.listen_port} · ${base.ssl ? 'TLS' : 'HTTP'}` : '');

    const ddnsOptions = ['<option value="">手动输入域名</option>'].concat(state.ddnsDomains.map(d => {
      const sel = (currentDomainSource === 'ddns' && d.id === currentDdnsRef) ? ' selected' : '';
      return `<option value="${MG.esc(d.id)}" data-domain="${MG.esc(d.domain || '')}"${sel}>${MG.esc(d.domain || d.id)}</option>`;
    })).join('');

    const certOptions = ['<option value="">请选择已有证书</option>'].concat(state.certs.map(c => {
      const label = (c.name || c.id) + (c.days_left !== null ? `（剩 ${c.days_left} 天）` : '') + (c.is_staging ? ' [测试]' : '');
      return `<option value="${MG.esc(c.id)}"${base.cert_id === c.id ? ' selected' : ''}>${MG.esc(label)}</option>`;
    })).join('');

    const providerList = state.providers.filter(p => p.ssl_capable === '1' || toBool(p.ssl_capable));
    const providerOptions = providerList.length
      ? providerList.map(p => `<option value="${MG.esc(p.id)}">${MG.esc(p.name || p.type || p.id)}</option>`).join('')
      : '<option value="">暂无支持 DNS-01 的服务商</option>';
    const ddnsProvider = domainSel && domainSel.id ? state.ddnsDomains.find(d => d.id === domainSel.id) : null;
    const preferredProvider = ddnsProvider && ddnsProvider.provider && providerList.some(p => p.id === ddnsProvider.provider)
      ? ddnsProvider.provider : (providerList[0] ? providerList[0].id : '');

    const timeoutMode = detectTimeoutMode(base);
    const customTimeout = timeoutMode === 'custom' ? [base.connect_timeout, base.read_timeout, base.send_timeout] : [10, 300, 300];
    const maxBodyKnown = ['', '100m', '500m', '1g', '10g', '0'].includes(base.max_body_size);
    const maxBodySel = maxBodyKnown ? base.max_body_size : '__custom__';

    const bodyHtml =
      `<div class="mg-ios-note" id="sd-summary" hidden></div>` +
      `<div class="mg-sd-tabs">` +
        `<div class="mg-ios-segmented is-full" id="sd-tabs" role="tablist" aria-label="子规则配置分组">` +
          `<button type="button" class="mg-ios-seg-btn is-active" role="tab" aria-selected="true" data-sd-tab="basic">基础</button>` +
          `<button type="button" class="mg-ios-seg-btn" role="tab" aria-selected="false" data-sd-tab="ssl">TLS 证书</button>` +
          `<button type="button" class="mg-ios-seg-btn" role="tab" aria-selected="false" data-sd-tab="locations" id="sd-tab-loc-btn"${currentServiceType === 'proxy' ? '' : ' hidden'}>路径路由${base.locations.length ? ` <span class="mg-ios-seg-count" id="sd-tab-loc-count">${base.locations.length}</span>` : ' <span class="mg-ios-seg-count" id="sd-tab-loc-count"></span>'}</button>` +
          `<button type="button" class="mg-ios-seg-btn" role="tab" aria-selected="false" data-sd-tab="advanced">访问与高级</button>` +
        `</div>` +
      `</div>` +

      `<div class="mg-sd-pane" data-sd-pane="basic">` +
      `<div class="mg-ios-card">` +
        `<div class="mg-ios-field">` +
          `<label class="mg-ios-label">服务类型</label>` +
          `<div class="mg-ios-segmented is-full" id="sd-service-type">` +
            `<button type="button" class="mg-ios-seg-btn${currentServiceType === 'proxy' ? ' is-active' : ''}" data-stype="proxy">反向代理</button>` +
            `<button type="button" class="mg-ios-seg-btn${currentServiceType === 'redirect' ? ' is-active' : ''}" data-stype="redirect">重定向</button>` +
            `<button type="button" class="mg-ios-seg-btn${currentServiceType === 'static' ? ' is-active' : ''}" data-stype="static">静态文件</button>` +
            `<button type="button" class="mg-ios-seg-btn${currentServiceType === 'close' ? ' is-active' : ''}" data-stype="close">关闭连接</button>` +
          `</div>` +
        `</div>` +
        `<div class="mg-ios-field"${lockedToPort ? ' hidden' : ''}>` +
          `<label class="mg-ios-label" for="sd-listener">所属 Web 服务</label>` +
          `<select id="sd-listener" class="mg-ios-select mg-ios-select-block">${listenerOptions.join('')}</select>` +
          `<div class="mg-ios-hint" id="sd-listener-hint"></div>` +
          `<div class="mg-ios-actions-row" id="sd-listener-quick"${(state.listeners.length || initialLegacy) ? ' hidden' : ''}>` +
            `<button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" id="sd-quick-listener">+ 新建 Web 服务</button>` +
          `</div>` +
        `</div>` +
        `<div class="mg-ios-field">` +
          `<label class="mg-ios-label" for="sd-domain">前端域名</label>` +
          (state.ddnsDomains.length ? `<select id="sd-ddns" class="mg-ios-select mg-ios-select-block">${ddnsOptions}</select>` : '') +
          `<input type="text" id="sd-domain" class="mg-ios-input mg-mono" value="${MG.esc(base.domain)}" placeholder="例如 nas.example.com" />` +
          `<div class="mg-ios-input-plain" id="sd-wildcard-wrap"${wildcardBase ? '' : ' hidden'}>` +
            `<input type="text" id="sd-subprefix" class="mg-ios-input mg-mono" value="${MG.esc(subPrefix)}" placeholder="子域前缀，例如 nas" />` +
            `<span class="mg-ios-suffix" id="sd-wildcard-suffix">.${MG.esc(wildcardBase)}</span>` +
          `</div>` +
        `</div>` +
        `<div class="mg-ios-field">` +
          `<label class="mg-ios-label" for="sd-aliases">附加域名（可选）</label>` +
          `<input type="text" id="sd-aliases" class="mg-ios-input mg-mono" value="${MG.esc(base.aliases.join(', '))}" placeholder="逗号或空格分隔" />` +
        `</div>` +
        `<div class="mg-ios-field">` +
          `<label class="mg-ios-label" for="sd-name">规则备注（可选）</label>` +
          `<input type="text" id="sd-name" class="mg-ios-input" value="${MG.esc(base.name)}" placeholder="例如 NAS、Home Assistant" />` +
        `</div>` +
        `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">启用子规则</div></div>` +
          `<label class="mg-switch"><input type="checkbox" id="sd-enabled"${base.enabled ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
        `</div>` +
      `</div>` +

      `<div class="mg-ios-section" id="sd-pane-proxy"${currentServiceType === 'proxy' ? '' : ' hidden'}><h4 class="mg-ios-group-title">后端地址</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label">协议 · 地址 · 端口</label>` +
            `<div class="mg-ios-upstream-row">` +
              `<select id="sd-scheme" class="mg-ios-select">` +
                ['http', 'https', 'grpc', 'grpcs'].map(sc => `<option value="${sc}"${base.target_scheme === sc ? ' selected' : ''}>${sc}://</option>`).join('') +
              `</select>` +
              `<input type="text" id="sd-addr" class="mg-ios-input mg-mono" value="${MG.esc(base.target_addr)}" placeholder="192.168.1.50" />` +
              `<input type="number" id="sd-port" class="mg-ios-input mg-mono" min="1" max="65535" value="${MG.esc(String(base.target_port || ''))}" placeholder="80" />` +
            `</div>` +
            `<div class="mg-ios-toolbar">` +
              `<button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" id="sd-probe">测试连接</button>` +
              `<span class="mg-ios-hint" id="sd-probe-res"></span>` +
            `</div>` +
          `</div>` +
          `<div id="sd-upstream-tls"${(base.target_scheme === 'https' || base.target_scheme === 'grpcs') ? '' : ' hidden'}>` +
            `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">忽略上游自签证书</div></div>` +
              `<label class="mg-switch"><input type="checkbox" id="sd-ignore-ssl"${!base.target_ssl_verify ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
            `</div>` +
            `<div class="mg-ios-field"><label class="mg-ios-label" for="sd-sni">上游 SNI 域名（可选）</label>` +
              `<input type="text" id="sd-sni" class="mg-ios-input mg-mono" value="${MG.esc(base.target_sni)}" placeholder="留空使用访问域名" />` +
            `</div>` +
          `</div>` +
        `</div>` +
      `</div>` +

      `<div class="mg-ios-section" id="sd-pane-redirect"${currentServiceType === 'redirect' ? '' : ' hidden'}><h4 class="mg-ios-group-title">重定向配置</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label" for="sd-redirect-url">目标 URL</label>` +
            `<input type="text" id="sd-redirect-url" class="mg-ios-input mg-mono" value="${MG.esc(base.redirect_url)}" placeholder="https://target.example.com" />` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">状态码</div></div>` +
            `<select id="sd-redirect-code" class="mg-ios-select">` +
              `<option value="301"${base.redirect_code === '301' ? ' selected' : ''}>301 永久重定向</option>` +
              `<option value="302"${base.redirect_code === '302' ? ' selected' : ''}>302 临时重定向</option>` +
              `<option value="307"${base.redirect_code === '307' ? ' selected' : ''}>307 保持方法临时</option>` +
              `<option value="308"${base.redirect_code === '308' ? ' selected' : ''}>308 保持方法永久</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">保留原始路径与查询参数</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="sd-redirect-keep-uri"${base.redirect_keep_uri ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
        `</div>` +
      `</div>` +

      `<div class="mg-ios-section" id="sd-pane-static"${currentServiceType === 'static' ? '' : ' hidden'}><h4 class="mg-ios-group-title">静态文件目录</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label" for="sd-static-root">本地根目录</label>` +
            `<input type="text" id="sd-static-root" class="mg-ios-input mg-mono" value="${MG.esc(base.static_root)}" placeholder="/www/site" />` +
          `</div>` +
          `<div class="mg-ios-field">` +
            `<label class="mg-ios-label" for="sd-static-index">默认索引文件</label>` +
            `<input type="text" id="sd-static-index" class="mg-ios-input mg-mono" value="${MG.esc(base.static_index || 'index.html index.htm')}" placeholder="index.html index.htm" />` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">允许目录浏览 (autoindex)</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="sd-static-autoindex"${base.static_autoindex ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
        `</div>` +
      `</div>` +

      `<div class="mg-ios-section" id="sd-pane-close"${currentServiceType === 'close' ? '' : ' hidden'}><h4 class="mg-ios-group-title">关闭连接 / 自定义响应</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">响应状态码</div></div>` +
            `<select id="sd-close-code" class="mg-ios-select">` +
              `<option value="444"${base.close_code === '444' ? ' selected' : ''}>444 直接断开</option>` +
              `<option value="403"${base.close_code === '403' ? ' selected' : ''}>403 Forbidden</option>` +
              `<option value="404"${base.close_code === '404' ? ' selected' : ''}>404 Not Found</option>` +
              `<option value="503"${base.close_code === '503' ? ' selected' : ''}>503 Service Unavailable</option>` +
              `<option value="200"${base.close_code === '200' ? ' selected' : ''}>200 自定义文本</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-close-body-wrap"${base.close_code === '444' ? ' hidden' : ''}>` +
            `<label class="mg-ios-label" for="sd-close-body">响应内容（可选，纯文本）</label>` +
            `<input type="text" id="sd-close-body" class="mg-ios-input" value="${MG.esc(base.close_body)}" placeholder="留空返回默认状态页" />` +
          `</div>` +
        `</div>` +
      `</div>` +
      `</div>` +

      `<div class="mg-sd-pane" data-sd-pane="ssl" hidden>` +
      `<div class="mg-ios-section"><h4 class="mg-ios-group-title">TLS 与证书</h4>` +
        `<div class="mg-ios-card">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">证书匹配</div></div>` +
            `<select id="sd-cert-mode" class="mg-ios-select">` +
              `<option value="auto"${currentCertMode === 'auto' ? ' selected' : ''}>自动匹配（推荐）</option>` +
              `<option value="manual"${currentCertMode === 'manual' ? ' selected' : ''}>手动选择</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-manual-cert-wrap"${currentCertMode === 'manual' ? '' : ' hidden'}>` +
            `<label class="mg-ios-label" for="sd-cert-id">选择证书</label>` +
            `<select id="sd-cert-id" class="mg-ios-select mg-ios-select-block">${certOptions}</select>` +
          `</div>` +
          `<div class="mg-ios-field"><div id="sd-cert-card" class="mg-ios-note"><div class="mg-ios-note-main"><div class="mg-ios-note-sub">填写域名后自动匹配证书。</div></div></div></div>` +
          `<div class="mg-ios-field" id="sd-cert-actions" hidden>` +
            `<div class="mg-ios-actions-row" id="sd-cert-actions-row"></div>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-cert-issue-wrap" hidden>` +
            `<label class="mg-ios-label" for="sd-provider">申请证书 · DNS-01 服务商</label>` +
            `<select id="sd-provider" class="mg-ios-select mg-ios-select-block">${providerOptions}</select>` +
            `<label style="display:flex;align-items:center;gap:8px;font-size:13px;color:var(--mg-text-muted)">` +
              `<input type="checkbox" id="sd-cert-wildcard" /> 同时签发通配符 *.${MG.esc(getBaseDomain(base.domain) || 'example.com')}（仅勾选时签发）` +
            `</label>` +
            `<div class="mg-ios-actions-row">` +
              `<button type="button" class="mg-ios-btn mg-ios-btn-primary mg-ios-btn-xs" id="sd-cert-issue-btn">申请并等待</button>` +
              `<button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" id="sd-cert-issue-cancel">收起</button>` +
            `</div>` +
            `<div class="mg-ios-hint" id="sd-cert-issue-status"></div>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">HSTS</div><div class="mg-ios-row-sub">强制浏览器仅使用 HTTPS</div></div>` +
            `<select id="sd-hsts" class="mg-ios-select">` +
              `<option value="0"${base.hsts === 0 ? ' selected' : ''}>关闭</option>` +
              `<option value="1"${base.hsts === 1 ? ' selected' : ''}>当前域名</option>` +
              `<option value="2"${base.hsts === 2 ? ' selected' : ''}>包含子域名</option>` +
            `</select>` +
          `</div>` +
        `</div>` +
      `</div>` +
      `</div>` +

      `<div class="mg-sd-pane" data-sd-pane="locations" hidden>` +
      `<details class="mg-ios-details" id="sd-loc-details" open>` +
        `<summary>路径路由 <span class="mg-ios-disclosure-badge" id="sd-loc-count">${base.locations.length} 条</span></summary>` +
        `<div class="mg-ios-details-body">` +
          `<div id="sd-loc-list" class="mg-stack"></div>` +
          `<button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" id="sd-add-loc">＋ 添加路径规则</button>` +
        `</div>` +
      `</details>` +
      `</div>` +

      `<div class="mg-sd-pane" data-sd-pane="advanced" hidden>` +
      `<details class="mg-ios-details" id="sd-access-details" open>` +
        `<summary>访问与安全 <span class="mg-ios-disclosure-badge">策略 · 密码 · LAN</span></summary>` +
        `<div class="mg-ios-details-body">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">访问策略</div></div>` +
            `<select id="sd-access" class="mg-ios-select">` +
              `<option value="inherit"${base.access_mode === 'inherit' ? ' selected' : ''}>跟随全局</option>` +
              `<option value="public"${base.access_mode === 'public' ? ' selected' : ''}>公开访问</option>` +
              `<option value="lan_only"${base.access_mode === 'lan_only' ? ' selected' : ''}>仅局域网</option>` +
              `<option value="geo"${base.access_mode === 'geo' ? ' selected' : ''}>自定义省级地区</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-region-wrap"${base.access_mode === 'geo' ? '' : ' hidden'}>` +
            `<label class="mg-ios-label">允许访问的省级地区</label>` +
            `<div id="sd-region-picker"></div>` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label">IP / CIDR 白名单</label>` +
            `<textarea id="sd-allow-ip" class="mg-ios-textarea" rows="2" placeholder="每行一个，如 192.168.1.0/24">${MG.esc(base.allow_ip.join('\n'))}</textarea>` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label">IP / CIDR 黑名单</label>` +
            `<textarea id="sd-deny-ip" class="mg-ios-textarea" rows="2" placeholder="每行一个，直接拒绝 (444)">${MG.esc(base.deny_ip.join('\n'))}</textarea>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">浏览器密码保护</div><div class="mg-ios-row-sub">HTTP Basic Auth</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="sd-auth-enabled"${base.auth_enabled ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div id="sd-auth-box"${base.auth_enabled ? '' : ' hidden'}>` +
            `<div class="mg-ios-field"><label class="mg-ios-label">登录提示语</label><input type="text" id="sd-auth-realm" class="mg-ios-input" value="${MG.esc(base.auth_realm || 'Restricted')}" /></div>` +
            `<div class="mg-ios-field"><label class="mg-ios-label">已配置账号</label><div id="sd-auth-users" class="mg-ios-chip-list"></div></div>` +
            `<div class="mg-ios-upstream-row">` +
              `<input type="text" id="sd-auth-user" class="mg-ios-input" placeholder="用户名（新增/更新）" autocomplete="off" />` +
              `<input type="password" id="sd-auth-pass" class="mg-ios-input" placeholder="密码（留空不变）" autocomplete="new-password" />` +
            `</div>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">局域网直连解析</div></div>` +
            `<select id="sd-lan-dns" class="mg-ios-select">` +
              `<option value="inherit"${base.lan_dns === 'inherit' ? ' selected' : ''}>跟随全局</option>` +
              `<option value="1"${base.lan_dns === '1' ? ' selected' : ''}>开启</option>` +
              `<option value="0"${base.lan_dns === '0' ? ' selected' : ''}>排除</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">禁止搜索引擎收录</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="sd-noindex"${base.noindex ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
        `</div>` +
      `</details>` +

      `<details class="mg-ios-details" id="sd-params">` +
        `<summary>Nginx 参数 <span class="mg-ios-disclosure-badge">请求体 · 超时 · 缓冲</span></summary>` +
        `<div class="mg-ios-details-body">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">最大上传大小</div></div>` +
            `<select id="sd-max-body" class="mg-ios-select">` +
              `<option value=""${maxBodySel === '' ? ' selected' : ''}>跟随全局（${MG.esc(state.global.default_max_body_size)}）</option>` +
              `<option value="100m"${maxBodySel === '100m' ? ' selected' : ''}>100 MB</option>` +
              `<option value="500m"${maxBodySel === '500m' ? ' selected' : ''}>500 MB</option>` +
              `<option value="1g"${maxBodySel === '1g' ? ' selected' : ''}>1 GB</option>` +
              `<option value="10g"${maxBodySel === '10g' ? ' selected' : ''}>10 GB</option>` +
              `<option value="0"${maxBodySel === '0' ? ' selected' : ''}>不限</option>` +
              `<option value="__custom__"${maxBodySel === '__custom__' ? ' selected' : ''}>自定义…</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-max-body-custom-wrap"${maxBodySel === '__custom__' ? '' : ' hidden'}>` +
            `<input type="text" id="sd-max-body-custom" class="mg-ios-input mg-mono" value="${MG.esc(maxBodySel === '__custom__' ? base.max_body_size : '')}" placeholder="例如 2g / 512m" />` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">超时策略</div></div>` +
            `<select id="sd-timeout-mode" class="mg-ios-select">` +
              `<option value="inherit"${timeoutMode === 'inherit' ? ' selected' : ''}>跟随全局</option>` +
              `<option value="standard"${timeoutMode === 'standard' ? ' selected' : ''}>标准</option>` +
              `<option value="long"${timeoutMode === 'long' ? ' selected' : ''}>长连接</option>` +
              `<option value="stream"${timeoutMode === 'stream' ? ' selected' : ''}>流式</option>` +
              `<option value="custom"${timeoutMode === 'custom' ? ' selected' : ''}>自定义…</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-timeout-custom-wrap"${timeoutMode === 'custom' ? '' : ' hidden'}>` +
            `<div class="mg-ios-upstream-row">` +
              `<input type="number" id="sd-cto" class="mg-ios-input mg-mono" min="1" max="86400" value="${MG.esc(String(customTimeout[0] || ''))}" placeholder="连接秒" title="连接超时（秒）" />` +
              `<input type="number" id="sd-rto" class="mg-ios-input mg-mono" min="1" max="86400" value="${MG.esc(String(customTimeout[1] || ''))}" placeholder="读取秒" title="读取超时（秒）" />` +
              `<input type="number" id="sd-sto" class="mg-ios-input mg-mono" min="1" max="86400" value="${MG.esc(String(customTimeout[2] || ''))}" placeholder="发送秒" title="发送超时（秒）" />` +
            `</div>` +
            `<div class="mg-ios-hint">连接 / 读取 / 发送超时，单位为秒。</div>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">支持 WebSocket</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="sd-ws"${base.websocket ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">响应缓冲</div></div>` +
            `<select id="sd-buf" class="mg-ios-select">` +
              `<option value="1"${base.buffering ? ' selected' : ''}>开启</option>` +
              `<option value="0"${!base.buffering ? ' selected' : ''}>关闭</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">请求缓冲</div></div>` +
            `<select id="sd-req-buf" class="mg-ios-select">` +
              `<option value=""${base.request_buffering === '' ? ' selected' : ''}>默认</option>` +
              `<option value="0"${base.request_buffering === '0' ? ' selected' : ''}>关闭（边收边传）</option>` +
              `<option value="1"${base.request_buffering === '1' ? ' selected' : ''}>开启</option>` +
            `</select>` +
          `</div>` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">HTTP/2</div></div>` +
            `<select id="sd-http2" class="mg-ios-select">` +
              `<option value="1"${base.http2 ? ' selected' : ''}>开启</option>` +
              `<option value="0"${!base.http2 ? ' selected' : ''}>关闭</option>` +
            `</select>` +
          `</div>` +
        `</div>` +
      `</details>` +

      `<details class="mg-ios-details" id="sd-hdr-details">` +
        `<summary>自定义请求 / 响应头 <span class="mg-ios-disclosure-badge">按行填写</span></summary>` +
        `<div class="mg-ios-details-body">` +
          `<div class="mg-ios-field"><label class="mg-ios-label">请求头（Name: Value）</label>` +
            `<textarea id="sd-req-headers" class="mg-ios-textarea" rows="3" placeholder="例如 X-Forwarded-Proto: https">${MG.esc(base.custom_req_header.join('\n'))}</textarea>` +
          `</div>` +
          `<div class="mg-ios-field"><label class="mg-ios-label">响应头（Name: Value）</label>` +
            `<textarea id="sd-resp-headers" class="mg-ios-textarea" rows="3" placeholder="例如 X-Frame-Options: SAMEORIGIN">${MG.esc(base.custom_resp_header.join('\n'))}</textarea>` +
          `</div>` +
        `</div>` +
      `</details>` +

      `<details class="mg-ios-details" id="sd-extra-details">` +
        `<summary>高级 · 自定义 Nginx 片段 <span class="mg-ios-disclosure-badge">保存前自动预检</span></summary>` +
        `<div class="mg-ios-details-body">` +
          `<div class="mg-ios-row"><div class="mg-ios-row-main"><div class="mg-ios-row-title">启用自定义片段</div><div class="mg-ios-row-sub">将注入本站点 server {} 块</div></div>` +
            `<label class="mg-switch"><input type="checkbox" id="sd-extra-enabled"${base.extra_conf_enabled ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
          `</div>` +
          `<div class="mg-ios-field" id="sd-extra-box"${base.extra_conf_enabled ? '' : ' hidden'}>` +
            `<textarea id="sd-extra-conf" class="mg-ios-textarea" rows="5" placeholder="# 例如：&#10;proxy_hide_header X-Powered-By;&#10;expires 7d;"></textarea>` +
          `</div>` +
          (editing ? `<div><button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" id="sd-preview-btn">查看生效 Nginx 配置</button></div>` : '') +
        `</div>` +
      `</details>` +
      `</div>`;

    const footer = [];
    if (editing) {
      footer.push({
        label: '删除子规则', danger: true,
        onClick: async (inst) => {
          const ok = await MG.confirm({
            title: '删除子规则',
            message: `确定删除子规则「${base.name || base.domain}」吗？`,
            danger: true,
            confirmText: '删除'
          });
          if (!ok) return;
          const res = await MG.post('proxy_delete', { id: base.id });
          if (!res || res.success === false) {
            MG.toast('err', (res && res.message) || '删除子规则失败');
            return;
          }
          inst.close();
          MG.toast('ok', res.message || '子规则已删除');
          await loadProxy(true);
          if (typeof loadPfList === 'function') await loadPfList(true);
        }
      });
    }
    footer.push({ label: '取消', close: true });
    footer.push({ label: editing ? '保存并应用' : '添加子规则', primary: true, id: 'sd-save', onClick: handleSave });

    const inst = MG.modal({
      title: editing ? '编辑子规则' : '添加子规则',
      subtitle: editing ? (base.domain || base.name) : boundPortSubtitle,
      size: 'lg',
      className: 'mg-site-modal',
      body: bodyHtml,
      footer,
      onClose: () => {
        if (siteRegionPicker && typeof siteRegionPicker.destroy === 'function') siteRegionPicker.destroy();
      }
    });

    function switchSiteTab(tabKey) {
      inst.qa('#sd-tabs [data-sd-tab]').forEach(btn => {
        const active = btn.getAttribute('data-sd-tab') === tabKey;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      inst.qa('[data-sd-pane]').forEach(pane => {
        pane.hidden = pane.getAttribute('data-sd-pane') !== tabKey;
      });
    }
    inst.qa('#sd-tabs [data-sd-tab]').forEach(btn => {
      btn.addEventListener('click', () => switchSiteTab(btn.getAttribute('data-sd-tab')));
    });

    function syncServiceTypeUi() {
      ['proxy', 'redirect', 'static', 'close'].forEach(t => {
        const pane = inst.q('#sd-pane-' + t);
        if (pane) pane.hidden = currentServiceType !== t;
      });
      inst.qa('#sd-service-type .mg-ios-seg-btn').forEach(b => {
        b.classList.toggle('is-active', b.getAttribute('data-stype') === currentServiceType);
      });
      const locTabBtn = inst.q('#sd-tab-loc-btn');
      if (locTabBtn) {
        locTabBtn.hidden = currentServiceType !== 'proxy';
        if (currentServiceType !== 'proxy' && locTabBtn.classList.contains('is-active')) {
          switchSiteTab('basic');
        }
      }
      const closeCode = inst.q('#sd-close-code');
      const closeBodyWrap = inst.q('#sd-close-body-wrap');
      if (closeCode && closeBodyWrap) {
        closeBodyWrap.hidden = closeCode.value === '444';
      }
    }
    inst.qa('#sd-service-type .mg-ios-seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        currentServiceType = btn.getAttribute('data-stype') || 'proxy';
        syncServiceTypeUi();
        debouncedIssues();
      });
    });
    const closeCodeSel = inst.q('#sd-close-code');
    if (closeCodeSel) {
      closeCodeSel.addEventListener('change', () => {
        const wrap = inst.q('#sd-close-body-wrap');
        if (wrap) wrap.hidden = closeCodeSel.value === '444';
      });
    }

    const provSel = inst.q('#sd-provider');
    if (provSel && preferredProvider) provSel.value = preferredProvider;

    function selectedListener() {
      const v = inst.q('#sd-listener').value;
      if (v === '__legacy__' || v === '') return null;
      return state.listeners.find(l => l.id === v) || null;
    }

    function updateListenerUi() {
      const l = selectedListener();
      const hint = inst.q('#sd-listener-hint');
      if (!hint) return;
      const rawVal = inst.q('#sd-listener').value;
      if (l) {
        hint.textContent = l.enabled
          ? `${listenerModeLabel(l)} · 端口 ${l.port}`
          : `入口端口 ${l.port} 已停用，站点不会生效`;
        hint.className = l.enabled ? 'mg-ios-hint' : 'mg-ios-hint mg-err';
      } else if (rawVal === '__legacy__') {
        hint.textContent = `保持原有独立端口 ${base.listen_port} · ${base.ssl ? 'HTTPS' : 'HTTP'}`;
        hint.className = 'mg-ios-hint';
      } else if (!state.listeners.length) {
        hint.textContent = '还没有入口端口，请先创建入口端口，再添加站点';
        hint.className = 'mg-ios-hint mg-warn';
      } else if (rawVal) {
        hint.textContent = '所选入口端口不存在，请重新选择';
        hint.className = 'mg-ios-hint mg-err';
      } else {
        hint.textContent = '尚未选择入口端口';
        hint.className = 'mg-ios-hint mg-warn';
      }
    }

    function ensureListenerOption(lid) {
      const sel = inst.q('#sd-listener');
      if (!sel || !lid) return false;
      const l = state.listeners.find(x => x.id === lid);
      if (!l) return false;
      if (!Array.from(sel.options).some(opt => opt.value === lid)) {
        Array.from(sel.options).forEach(opt => { if (opt.value === '') opt.remove(); });
        const opt = document.createElement('option');
        opt.value = l.id;
        opt.textContent = `${l.port} · ${listenerModeLabel(l)}${l.name ? ' · ' + l.name : ''}${l.enabled ? '' : '（已停用）'}`;
        sel.insertBefore(opt, sel.firstChild);
      }
      sel.value = lid;
      const quick = inst.q('#sd-listener-quick');
      if (quick) quick.hidden = true;
      updateListenerUi();
      return true;
    }

    function resolveDomain() {
      const ddnsSel = inst.q('#sd-ddns');
      if (ddnsSel && ddnsSel.value) {
        const opt = ddnsSel.options[ddnsSel.selectedIndex];
        const raw = (opt && opt.getAttribute('data-domain')) || '';
        if (raw.startsWith('*.')) {
          const suffix = raw.slice(2);
          const prefix = (inst.q('#sd-subprefix') ? inst.q('#sd-subprefix').value.trim().replace(/^\.+|\.+$/g, '') : '');
          return prefix ? `${prefix}.${suffix}` : '';
        }
        return raw;
      }
      return inst.q('#sd-domain').value.trim();
    }

    function syncDomainUi() {
      const ddnsSel = inst.q('#sd-ddns');
      const wildWrap = inst.q('#sd-wildcard-wrap');
      const domainInput = inst.q('#sd-domain');
      if (!ddnsSel || !ddnsSel.value) {
        if (wildWrap) wildWrap.hidden = true;
        if (domainInput) domainInput.hidden = false;
        currentDomainSource = 'custom';
        currentDdnsRef = '';
        return;
      }
      currentDomainSource = 'ddns';
      currentDdnsRef = ddnsSel.value;
      const opt = ddnsSel.options[ddnsSel.selectedIndex];
      const raw = (opt && opt.getAttribute('data-domain')) || '';
      if (raw.startsWith('*.')) {
        const baseDom = raw.slice(2);
        if (domainInput) domainInput.hidden = true;
        if (wildWrap) wildWrap.hidden = false;
        const suf = inst.q('#sd-wildcard-suffix');
        if (suf) suf.textContent = '.' + baseDom;
        if (inst.q('#sd-subprefix') && !inst.q('#sd-subprefix').value) inst.q('#sd-subprefix').value = '';
      } else {
        if (wildWrap) wildWrap.hidden = true;
        if (domainInput) { domainInput.hidden = false; if (raw) domainInput.value = raw; }
      }
    }

    function renderAuthUsers() {
      const el = inst.q('#sd-auth-users');
      if (!el) return;
      const remaining = base.auth_users.filter(u => !removedAuthUsers.has(u));
      if (!remaining.length) {
        el.innerHTML = '<span class="mg-ios-hint">暂无账号，请在下方输入用户名和密码添加</span>';
        return;
      }
      el.innerHTML = remaining.map(u =>
        `<span class="mg-ios-chip"><span>${MG.esc(u)}</span><button type="button" data-rm-user="${MG.esc(u)}" title="移除">×</button></span>`
      ).join('');
      el.querySelectorAll('[data-rm-user]').forEach(b => b.addEventListener('click', () => {
        removedAuthUsers.add(b.getAttribute('data-rm-user'));
        renderAuthUsers();
      }));
    }

    function addLocationRow(loc) {
      const l = loc || { enabled: 1, match_type: 'prefix', path: '/api', target_scheme: '', target_addr: '', target_port: '', target_path: '', websocket: 1 };
      const list = inst.q('#sd-loc-list');
      const countEl = inst.q('#sd-loc-count');
      const row = document.createElement('div');
      row.className = 'mg-ios-loc';
      row.setAttribute('data-loc-id', l.id || '');
      row.innerHTML =
        `<div class="mg-ios-loc-top">` +
          `<select class="loc-type">` +
            `<option value="prefix"${l.match_type === 'prefix' ? ' selected' : ''}>前缀</option>` +
            `<option value="exact"${l.match_type === 'exact' ? ' selected' : ''}>精确 =</option>` +
            `<option value="regex"${l.match_type === 'regex' ? ' selected' : ''}>正则 ~</option>` +
          `</select>` +
          `<input type="text" class="loc-path mg-mono" value="${MG.esc(l.path)}" placeholder="/api" />` +
          `<button type="button" class="mg-ios-btn mg-ios-btn-plain mg-ios-btn-xs loc-remove" title="删除">删除</button>` +
        `</div>` +
        `<div class="mg-ios-loc-target">` +
          `<select class="loc-scheme">` +
            `<option value=""${!l.target_scheme ? ' selected' : ''}>同主站</option>` +
            ['http', 'https', 'grpc', 'grpcs'].map(sc => `<option value="${sc}"${l.target_scheme === sc ? ' selected' : ''}>${sc}</option>`).join('') +
          `</select>` +
          `<input type="text" class="loc-addr mg-mono" value="${MG.esc(l.target_addr)}" placeholder="目标地址（留空同主站）" />` +
          `<input type="number" class="loc-port mg-mono" value="${MG.esc(l.target_port)}" placeholder="端口" min="1" max="65535" />` +
          `<input type="text" class="loc-tpath mg-mono" value="${MG.esc(l.target_path)}" placeholder="目标路径（可选）" />` +
          `<label class="mg-switch mg-switch-sm" title="WebSocket"><input type="checkbox" class="loc-ws"${toBool(l.websocket) ? ' checked' : ''} /><span class="mg-switch-track"></span></label>` +
        `</div>`;
      row.querySelector('.loc-remove').addEventListener('click', () => {
        row.remove();
        updateLocCount();
      });
      list.appendChild(row);
      updateLocCount();
    }

    function updateLocCount() {
      const list = inst.q('#sd-loc-list');
      const n = list ? list.querySelectorAll('.mg-ios-loc').length : 0;
      const el = inst.q('#sd-loc-count');
      if (el) el.textContent = n + ' 条';
    }

    function collectLocations() {
      return Array.from(inst.qa('#sd-loc-list .mg-ios-loc')).map(row => ({
        id: row.getAttribute('data-loc-id') || '',
        enabled: 1,
        match_type: row.querySelector('.loc-type').value,
        path: row.querySelector('.loc-path').value.trim(),
        target_scheme: row.querySelector('.loc-scheme').value,
        target_addr: row.querySelector('.loc-addr').value.trim(),
        target_port: row.querySelector('.loc-port').value.trim(),
        target_path: row.querySelector('.loc-tpath').value.trim(),
        websocket: row.querySelector('.loc-ws').checked ? 1 : 0
      })).filter(x => x.path !== '');
    }

    function collectDraft() {
      const listenerSel = inst.q('#sd-listener').value;
      const l = selectedListener();
      const legacy = listenerSel === '__legacy__';
      const dom = resolveDomain();
      const timeoutSel = inst.q('#sd-timeout-mode').value;
      let cto = '', rto = '', sto = '';
      if (TIMEOUT_PRESETS[timeoutSel]) {
        const p = TIMEOUT_PRESETS[timeoutSel];
        cto = p[0]; rto = p[1]; sto = p[2];
      } else if (timeoutSel === 'custom') {
        cto = inst.q('#sd-cto').value.trim();
        rto = inst.q('#sd-rto').value.trim();
        sto = inst.q('#sd-sto').value.trim();
      }
      const mbSel = inst.q('#sd-max-body').value;
      const mbs = mbSel === '__custom__' ? inst.q('#sd-max-body-custom').value.trim() : mbSel;
      const draft = {
        id: editing ? base.id : '',
        enabled: inst.q('#sd-enabled').checked ? 1 : 0,
        name: inst.q('#sd-name').value.trim(),
        listener: (l && l.id) ? l.id : '',
        domain: dom,
        aliases: toTokens(inst.q('#sd-aliases').value),
        domain_source: currentDomainSource,
        ddns_ref: currentDdnsRef,
        listen_port: l ? l.port : base.listen_port,
        ssl: l ? l.ssl : base.ssl,
        http_redirect: l ? (l.http_redirect ? '1' : '0') : base.http_redirect,
        service_type: currentServiceType,
        target_scheme: inst.q('#sd-scheme').value,
        target_addr: inst.q('#sd-addr').value.trim(),
        target_port: toInt(inst.q('#sd-port').value, 80),
        target_ssl_verify: (inst.q('#sd-scheme').value === 'https' || inst.q('#sd-scheme').value === 'grpcs')
          ? (inst.q('#sd-ignore-ssl').checked ? 0 : 1) : 0,
        target_sni: (inst.q('#sd-scheme').value === 'https' || inst.q('#sd-scheme').value === 'grpcs')
          ? inst.q('#sd-sni').value.trim() : '',
        redirect_url: inst.q('#sd-redirect-url').value.trim(),
        redirect_code: inst.q('#sd-redirect-code').value || '301',
        redirect_keep_uri: inst.q('#sd-redirect-keep-uri').checked ? 1 : 0,
        static_root: inst.q('#sd-static-root').value.trim(),
        static_index: inst.q('#sd-static-index').value.trim() || 'index.html index.htm',
        static_autoindex: inst.q('#sd-static-autoindex').checked ? 1 : 0,
        close_code: inst.q('#sd-close-code').value || '444',
        close_body: inst.q('#sd-close-body').value.trim(),
        cert_mode: currentCertMode,
        cert_id: currentCertMode === 'manual' ? (inst.q('#sd-cert-id').value || '') : '',
        hsts: certIsStaging ? 0 : toInt(inst.q('#sd-hsts').value, 0),
        http2: inst.q('#sd-http2').value === '0' ? 0 : 1,
        websocket: inst.q('#sd-ws').checked ? 1 : 0,
        buffering: inst.q('#sd-buf').value === '0' ? 0 : 1,
        request_buffering: inst.q('#sd-req-buf').value,
        max_body_size: mbs,
        connect_timeout: cto,
        read_timeout: rto,
        send_timeout: sto,
        access_mode: inst.q('#sd-access').value,
        access_regions: inst.q('#sd-access').value === 'geo' && siteRegionPicker ? siteRegionPicker.getSelected() : [],
        allow_ip: toTokens(inst.q('#sd-allow-ip').value),
        deny_ip: toTokens(inst.q('#sd-deny-ip').value),
        auth_enabled: inst.q('#sd-auth-enabled').checked ? 1 : 0,
        auth_realm: inst.q('#sd-auth-realm').value.trim() || 'Restricted',
        lan_dns: inst.q('#sd-lan-dns').value,
        noindex: inst.q('#sd-noindex').checked ? 1 : 0,
        custom_req_header: textToHeaders(inst.q('#sd-req-headers').value),
        custom_resp_header: textToHeaders(inst.q('#sd-resp-headers').value),
        extra_conf_enabled: inst.q('#sd-extra-enabled').checked ? 1 : 0,
        locations: collectLocations()
      };
      if (legacy) draft.legacy_keep = 1;
      const authUser = inst.q('#sd-auth-user').value.trim();
      const authPass = inst.q('#sd-auth-pass').value;
      if (authUser && authPass) { draft.auth_user = authUser; draft.auth_pass = authPass; }
      if (removedAuthUsers.size) draft.auth_remove_users = Array.from(removedAuthUsers);
      if (inst.q('#sd-extra-enabled').checked || extraConfDirty) draft.extra_conf = inst.q('#sd-extra-conf').value;
      return draft;
    }

    function setSummary(issues) {
      const el = inst.q('#sd-summary');
      if (!el) return;
      const list = MG.list(issues);
      const errs = list.filter(i => i.severity === 'error');
      const warns = list.filter(i => i.severity !== 'error');
      if (!list.length) {
        el.hidden = true;
        el.innerHTML = '';
        return;
      }
      el.hidden = false;
      el.className = 'mg-ios-note ' + (errs.length ? 'is-err' : 'is-warn');
      el.innerHTML = `<div class="mg-ios-note-main">` +
        list.slice(0, 4).map(i => `<div>${MG.esc(i.message || String(i))}</div>`).join('') +
        (list.length > 4 ? '<div>…</div>' : '') +
      `</div>`;
    }

    async function refreshSiteIssues() {
      const draft = collectDraft();
      const seq = ++validateSeq;
      const res = await MG.post('proxy_validate', { draft });
      if (seq !== validateSeq) return;
      if (!res || res.success === false) return;
      setSummary(res.issues || []);
    }
    const debouncedIssues = MG.debounce(refreshSiteIssues, 420);

    function applyStagingLock(isStaging) {
      certIsStaging = !!isStaging;
      const sel = inst.q('#sd-hsts');
      if (!sel) return;
      Array.from(sel.options).forEach(opt => {
        if (String(opt.value) !== '0') opt.disabled = certIsStaging;
      });
      if (certIsStaging) sel.value = '0';
    }

    function renderCertCard(info) {
      const card = inst.q('#sd-cert-card');
      const actions = inst.q('#sd-cert-actions');
      const actionsRow = inst.q('#sd-cert-actions-row');
      if (!card) return;
      const l = selectedListener();
      const sslOn = l ? l.ssl === 1 : base.ssl === 1;
      if (!sslOn) {
        card.className = 'mg-ios-note';
        card.innerHTML = '<div class="mg-ios-note-main">当前入口端口为 HTTP，无需证书。</div>';
        if (actions) actions.hidden = true;
        applyStagingLock(false);
        return;
      }
      const dom = resolveDomain();
      if (!dom) {
        card.className = 'mg-ios-note';
        card.innerHTML = '<div class="mg-ios-note-main">填写访问域名后自动匹配证书。</div>';
        if (actions) actions.hidden = true;
        return;
      }
      if (!info || !info.matched) {
        card.className = 'mg-ios-note is-err';
        card.innerHTML = `<div class="mg-ios-note-main"><div class="mg-ios-note-title">未找到覆盖 ${MG.esc(dom)} 的可用证书</div><div class="mg-ios-note-sub">${MG.esc((info && info.message) || '启用 HTTPS 需要有效证书。')}</div></div>`;
        applyStagingLock(false);
        if (actions && actionsRow) {
          actions.hidden = false;
          const httpListener = state.listeners.find(x => x.ssl === 0 && x.enabled);
          actionsRow.innerHTML =
            `<button type="button" class="mg-ios-btn mg-ios-btn-primary mg-ios-btn-xs" data-cert-act="issue">申请证书</button>` +
            `<button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" data-cert-act="manual">选择已有证书</button>` +
            `<button type="button" class="mg-ios-btn mg-ios-btn-secondary mg-ios-btn-xs" data-cert-act="http">${httpListener ? '改用 HTTP 入口端口' : '新建 HTTP 入口端口'}</button>`;
          actionsRow.querySelectorAll('[data-cert-act]').forEach(btn => btn.addEventListener('click', async () => {
            const act = btn.getAttribute('data-cert-act');
            if (act === 'issue') {
              const wrap = inst.q('#sd-cert-issue-wrap');
              if (wrap) wrap.hidden = false;
              if (!state.acmeInstalled) MG.toast('warn', '尚未安装 acme.sh，请先在 SSL 证书页完成安装');
            } else if (act === 'manual') {
              currentCertMode = 'manual';
              inst.q('#sd-cert-mode').value = 'manual';
              inst.q('#sd-manual-cert-wrap').hidden = false;
              refreshCertStatus();
            } else if (act === 'http') {
              if (httpListener) {
                inst.q('#sd-listener').value = httpListener.id;
                updateListenerUi();
                refreshCertStatus();
                debouncedIssues();
              } else {
                openListenerDrawer(null, {
                  presetPort: 80, presetMode: 'http',
                  onSaved: (lid) => {
                    if (ensureListenerOption(lid)) {
                      refreshCertStatus();
                      debouncedIssues();
                    }
                  }
                });
              }
            }
          }));
        }
        return;
      }
      const mc = info;
      const isStaging = toBool(mc.is_staging) || String(mc.env || '').toLowerCase() === 'staging' ||
        !!(currentCertMatch && currentCertMatch.is_staging);
      applyStagingLock(isStaging);
      if (mc.match_type === 'manual_mismatch') {
        card.className = 'mg-ios-note is-err';
        card.innerHTML = `<div class="mg-ios-note-main"><div class="mg-ios-note-title">证书不匹配</div><div>所选证书未覆盖 ${MG.esc(dom)}</div></div>`;
        if (actions) actions.hidden = true;
        return;
      }
      if (isStaging) {
        card.className = 'mg-ios-note is-warn';
        card.innerHTML = `<div class="mg-ios-note-main"><div class="mg-ios-note-title">测试证书（浏览器不受信任）</div><div>${MG.esc(mc.name || mc.cert_id || '')}${mc.days_left !== undefined ? ' · 剩 ' + mc.days_left + ' 天' : ''} · HSTS 已自动禁用</div></div>`;
        if (actions) actions.hidden = true;
        return;
      }
      card.className = 'mg-ios-note is-ok';
      const days = (mc.days_left !== null && mc.days_left !== undefined) ? ' · 剩 ' + mc.days_left + ' 天' : '';
      card.innerHTML = `<div class="mg-ios-note-main"><div class="mg-ios-note-title">证书已匹配</div><div>${MG.esc(mc.name || mc.cert_id || '')}${MG.esc(days)}${mc.match_type === 'exact' ? ' · 精确匹配' : (mc.match_type === 'wildcard' ? ' · 通配符匹配' : '')}</div></div>`;
      if (actions) actions.hidden = true;
    }

    async function refreshCertStatus() {
      const l = selectedListener();
      const sslOn = l ? l.ssl === 1 : base.ssl === 1;
      const dom = resolveDomain();
      const seq = ++certSeq;
      if (!sslOn || !dom) {
        currentCertMatch = null;
        renderCertCard(null);
        return;
      }
      const cid = currentCertMode === 'manual' ? (inst.q('#sd-cert-id').value || '') : '';
      const params = { domain: dom, mode: currentCertMode };
      if (cid) params.cert_id = cid;
      const res = await MG.get('proxy_cert_match', params);
      if (seq !== certSeq) return;
      const info = (res && (res.matched !== undefined ? res : (res.data || res))) || { matched: false };
      if (info.matched) {
        if (info.days_left === undefined || info.days_left === null) {
          const local = state.certs.find(c => c.id === (info.cert_id || cid));
          if (local) {
            info.name = info.name || local.name;
            if (local.days_left !== null) info.days_left = local.days_left;
            if (local.is_staging) info.is_staging = true;
          }
        }
        currentCertMatch = {
          id: info.cert_id || cid, name: info.name || '', match_type: info.match_type || '',
          is_staging: info.is_staging || String(info.env || '').toLowerCase() === 'staging',
          days_left: info.days_left !== undefined ? info.days_left : null
        };
      } else {
        currentCertMatch = null;
      }
      renderCertCard(info);
    }
    const debouncedCert = MG.debounce(refreshCertStatus, 350);

    async function handleIssueCert() {
      const statusEl = inst.q('#sd-cert-issue-status');
      const btn = inst.q('#sd-cert-issue-btn');
      const dom = resolveDomain();
      if (!dom) { statusEl.textContent = '请先填写访问域名'; return; }
      if (!state.acmeInstalled) { statusEl.textContent = '尚未安装 acme.sh，请先前往 SSL 证书页安装'; return; }
      const provider = inst.q('#sd-provider').value;
      if (!provider) { statusEl.textContent = '请先添加支持 DNS-01 的 DNS 服务商'; return; }
      const domains = [dom];
      if (inst.q('#sd-cert-wildcard').checked) {
        const baseDom = getBaseDomain(dom);
        if (baseDom) {
          if (!domains.includes('*.' + baseDom)) domains.push('*.' + baseDom);
          if (!domains.includes(baseDom)) domains.push(baseDom);
        }
      }
      btn.disabled = true;
      statusEl.textContent = '正在提交证书申请…';
      const res = await MG.post('cert_save', { name: dom, source: 'acme_dns', provider, domains, issue_now: 1 });
      if (!res || res.success === false || !res.job_name) {
        btn.disabled = false;
        statusEl.textContent = (res && res.message) || '提交证书申请失败';
        return;
      }
      statusEl.textContent = '证书签发中，请稍候…';
      MG.pollJob(res.job_name, {
        interval: 1500,
        onProgress: st => {
          if (!statusEl) return;
          const msg = (st && (st.message || st.stage)) || '处理中…';
          statusEl.textContent = '证书签发中：' + msg;
        },
        onDone: async st => {
          btn.disabled = false;
          if (!st || st.success === false) {
            statusEl.textContent = '签发失败：' + ((st && st.message) || '请查看证书页日志');
            MG.toast('err', '证书签发失败');
            return;
          }
          statusEl.textContent = '证书已签发，正在刷新匹配…';
          const cres = await MG.get('cert_list');
          if (cres && cres.success !== false) state.certs = MG.list(cres.certs).map(normalizeCert);
          const certSel = inst.q('#sd-cert-id');
          if (certSel) {
            certSel.innerHTML = '<option value="">请选择已有证书</option>' + state.certs.map(c => `<option value="${MG.esc(c.id)}">${MG.esc(c.name || c.id)}</option>`).join('');
          }
          await refreshCertStatus();
          MG.toast('ok', '证书已签发并匹配');
        },
        onError: err => {
          btn.disabled = false;
          statusEl.textContent = '状态查询失败：' + ((err && err.message) || '网络错误');
        }
      });
    }

    async function handleSave(modalInst, btn) {
      const draft = collectDraft();
      const errEl = modalInst.q('#sd-summary');
      const fail = (msg, sel) => {
        if (errEl) {
          errEl.hidden = false;
          errEl.className = 'mg-ios-note is-err';
          errEl.innerHTML = `<div class="mg-ios-note-main">${MG.esc(msg)}</div>`;
        }
        if (sel && modalInst.q(sel) && modalInst.q(sel).focus) modalInst.q(sel).focus();
        MG.toast('err', msg);
      };
      const selVal = modalInst.q('#sd-listener').value;
      if (selVal !== '__legacy__' && !selectedListener()) {
        fail(state.listeners.length ? '请先选择所属 Web 服务' : '请先新建 Web 服务后再添加子规则', '#sd-listener');
        return;
      }
      if (!draft.domain) { fail('请填写前端域名', '#sd-domain'); return; }
      if (draft.service_type === 'proxy') {
        if (!draft.target_addr) { fail('请填写后端地址', '#sd-addr'); return; }
        if (!draft.target_port || draft.target_port < 1 || draft.target_port > 65535) { fail('请输入有效的后端端口', '#sd-port'); return; }
      } else if (draft.service_type === 'redirect') {
        if (!draft.redirect_url || !/^https?:\/\/\S+$/.test(draft.redirect_url)) {
          fail('请填写有效的重定向目标 URL（以 http:// 或 https:// 开头）', '#sd-redirect-url');
          return;
        }
      } else if (draft.service_type === 'static') {
        if (!draft.static_root || !draft.static_root.startsWith('/') || draft.static_root.includes('..')) {
          fail('请填写合法的静态文件绝对路径（如 /www/site）', '#sd-static-root');
          return;
        }
      }
      if (draft.max_body_size && !(draft.max_body_size === '0' || /^\d+[kKmMgG]?$/.test(draft.max_body_size))) {
        fail('上传大小格式无效（例如 100m、10g 或 0）', '#sd-max-body-custom');
        return;
      }
      const authUser = modalInst.q('#sd-auth-user').value.trim();
      const authPass = modalInst.q('#sd-auth-pass').value;
      if ((authUser && !authPass) || (!authUser && authPass)) {
        fail('新增账号时用户名与密码需同时填写', authUser ? '#sd-auth-pass' : '#sd-auth-user');
        return;
      }
      btn.disabled = true;
      const res = await MG.post('proxy_save', draft);
      btn.disabled = false;
      if (!res || res.success === false) {
        fail((res && res.message) || '保存子规则失败');
        return;
      }
      modalInst.close();
      const warns = MG.list(res.warnings);
      if (warns.length) MG.toast('warn', `已保存，但有提醒：${warns[0]}`);
      else MG.toast('ok', res.message || (editing ? '子规则已保存并应用' : '子规则已添加并应用'));
      await loadProxy(true);
      await loadPfList(true);
    }

    /* Bind site drawer events */
    const listenerSel = inst.q('#sd-listener');
    listenerSel.addEventListener('change', () => {
      updateListenerUi();
      debouncedCert();
      debouncedIssues();
    });
    const ddnsSel = inst.q('#sd-ddns');
    if (ddnsSel) ddnsSel.addEventListener('change', () => {
      syncDomainUi();
      debouncedCert();
      debouncedIssues();
    });
    inst.q('#sd-domain').addEventListener('input', () => {
      currentDomainSource = 'custom';
      currentDdnsRef = '';
      if (inst.q('#sd-ddns')) inst.q('#sd-ddns').value = '';
      debouncedCert();
      debouncedIssues();
    });
    if (inst.q('#sd-subprefix')) inst.q('#sd-subprefix').addEventListener('input', () => {
      debouncedCert();
      debouncedIssues();
    });
    inst.q('#sd-aliases').addEventListener('input', debouncedIssues);
    inst.q('#sd-scheme').addEventListener('change', () => {
      const sc = inst.q('#sd-scheme').value;
      inst.q('#sd-upstream-tls').hidden = !(sc === 'https' || sc === 'grpcs');
    });
    inst.q('#sd-addr').addEventListener('input', debouncedIssues);
    inst.q('#sd-port').addEventListener('input', debouncedIssues);
    inst.q('#sd-probe').addEventListener('click', async () => {
      const resEl = inst.q('#sd-probe-res');
      const scheme = inst.q('#sd-scheme').value || 'http';
      const addr = inst.q('#sd-addr').value.trim();
      const port = toInt(inst.q('#sd-port').value, 0);
      if (!addr || !port) { resEl.textContent = '请先填写地址和端口'; return; }
      const verify = (scheme === 'https' || scheme === 'grpcs') ? (inst.q('#sd-ignore-ssl').checked ? 0 : 1) : 0;
      const btn = inst.q('#sd-probe');
      btn.disabled = true;
      resEl.textContent = '正在测试连接…';
      const r = await MG.post('proxy_probe', { scheme, addr, port, ssl_verify: verify });
      btn.disabled = false;
      const ok = !!(r && (r.ok === true || (r.success === true && r.ok !== false)));
      const ms = toInt(r && r.latency_ms, 0);
      resEl.className = 'mg-ios-hint ' + (ok ? 'mg-ok' : 'mg-err');
      resEl.textContent = ok ? `可达 · ${ms}ms` : ('连接失败：' + ((r && r.message) || '请检查地址与端口'));
    });
    inst.q('#sd-cert-mode').addEventListener('change', () => {
      currentCertMode = inst.q('#sd-cert-mode').value === 'manual' ? 'manual' : 'auto';
      inst.q('#sd-manual-cert-wrap').hidden = currentCertMode !== 'manual';
      refreshCertStatus();
    });
    inst.q('#sd-cert-id').addEventListener('change', () => { refreshCertStatus(); debouncedIssues(); });
    inst.q('#sd-hsts').addEventListener('change', debouncedIssues);
    inst.q('#sd-cert-issue-btn').addEventListener('click', handleIssueCert);
    inst.q('#sd-cert-issue-cancel').addEventListener('click', () => { inst.q('#sd-cert-issue-wrap').hidden = true; });
    inst.q('#sd-max-body').addEventListener('change', () => {
      inst.q('#sd-max-body-custom-wrap').hidden = inst.q('#sd-max-body').value !== '__custom__';
    });
    inst.q('#sd-timeout-mode').addEventListener('change', () => {
      const v = inst.q('#sd-timeout-mode').value;
      inst.q('#sd-timeout-custom-wrap').hidden = v !== 'custom';
      if (v === 'custom') {
        if (!inst.q('#sd-cto').value) inst.q('#sd-cto').value = '10';
        if (!inst.q('#sd-rto').value) inst.q('#sd-rto').value = '300';
        if (!inst.q('#sd-sto').value) inst.q('#sd-sto').value = '300';
      }
    });
    inst.q('#sd-auth-enabled').addEventListener('change', () => {
      inst.q('#sd-auth-box').hidden = !inst.q('#sd-auth-enabled').checked;
    });
    inst.q('#sd-add-loc').addEventListener('click', () => addLocationRow(null));
    inst.q('#sd-extra-enabled').addEventListener('change', async () => {
      const on = inst.q('#sd-extra-enabled').checked;
      inst.q('#sd-extra-box').hidden = !on;
      if (on && editing && !extraConfLoaded) {
        extraConfLoaded = true;
        const ta = inst.q('#sd-extra-conf');
        ta.placeholder = '正在加载已保存的片段…';
        const r = await MG.get('proxy_extra_get', { id: base.id });
        if (r && r.success !== false) ta.value = String(r.content || '');
        ta.placeholder = '# 例如：\nproxy_hide_header X-Powered-By;\nexpires 7d;';
      }
    });
    inst.q('#sd-extra-conf').addEventListener('input', () => { extraConfDirty = true; });
    const previewBtn = inst.q('#sd-preview-btn');
    if (previewBtn) previewBtn.addEventListener('click', async () => {
      if (!editing) return;
      const r = await MG.get('proxy_preview', { id: base.id });
      const cfg = (r && r.config) || '';
      const m = MG.modal({
        title: '生效 Nginx 配置',
        subtitle: base.domain || base.name,
        size: 'lg',
        body: `<pre class="mg-ios-code">${MG.esc(cfg || '暂无配置预览')}</pre>`,
        footer: [{ label: '关闭', close: true }]
      });
      return m;
    });

    // Region picker (single #sd-access listener: toggle visibility + lazily create picker)
    const accessSel = inst.q('#sd-access');
    accessSel.addEventListener('change', () => {
      const isGeo = accessSel.value === 'geo';
      const wrap = inst.q('#sd-region-wrap');
      if (wrap) wrap.hidden = !isGeo;
      if (isGeo && !siteRegionPicker && inst.q('#sd-region-picker')) {
        siteRegionPicker = MG.renderRegionPicker(inst.q('#sd-region-picker'), {
          selected: base.access_regions,
          autoDetectClient: true,
          collapsible: false
        });
      }
    });
    if (base.access_mode === 'geo' && inst.q('#sd-region-picker')) {
      siteRegionPicker = MG.renderRegionPicker(inst.q('#sd-region-picker'), {
        selected: base.access_regions,
        autoDetectClient: true,
        collapsible: false
      });
    }
    const quickListenerBtn = inst.q('#sd-quick-listener');
    if (quickListenerBtn) {
      quickListenerBtn.addEventListener('click', () => {
        openListenerDrawer(null, {
          presetPort: 8443,
          presetMode: state.streamModuleOk ? 'mux' : 'https',
          onSaved: (lid) => {
            if (ensureListenerOption(lid)) {
              refreshCertStatus();
              debouncedIssues();
            }
          }
        });
      });
    }

    // Hydrate lists
    base.locations.forEach(l => addLocationRow(l));
    updateLocCount();
    renderAuthUsers();
    updateListenerUi();
    syncServiceTypeUi();
    if (base.extra_conf_enabled && editing) {
      inst.q('#sd-extra-enabled').dispatchEvent(new Event('change'));
    }
    if (state.certs.length && currentCertMode === 'manual' && !inst.q('#sd-cert-id').value && base.cert_id) {
      inst.q('#sd-cert-id').value = base.cert_id;
    }
    refreshCertStatus();
    if (editing || defaultListenerId) debouncedIssues();
  }


    return { openSiteDrawer };
  };
})();
