(function () {
  'use strict';

  const BASE = String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '');
  const SERVICES_URL = BASE.replace(/\/minigate$/, '');
  const GUIDE_STORAGE_KEY = 'mg_onboarding_hidden_v2';

  const state = {
    status: null,
    statusLoading: false,
    togglingMaster: false,
    syncingDdns: false,
    visitors: [],
    visResult: 'all',
    visDomain: 'all',
    geoTask: null,
    updateState: null,
    updatePollTimer: null,
    updateStarted: false,
    updateReloading: false,
    drawer: null,
    diagData: null,
    diagLoading: false,
    cronData: null,
    cronLoading: false,
    backupDryRunOk: false,
    backupDryRunContent: '',
    pollTimer: null
  };

  function tabUrl(path) {
    if (!path) return BASE;
    if (/^(https?:)?\/\//i.test(path) || path.startsWith('/')) return path;
    return BASE + '/' + String(path).replace(/^\/+/, '');
  }

  function isTruthyFlag(v) {
    return v === true || v === 1 || v === '1' || v === 'true';
  }

  function getGuideHidden() {
    try { return localStorage.getItem(GUIDE_STORAGE_KEY) === '1'; } catch (e) { return false; }
  }

  function setGuideHidden(val) {
    try {
      if (val) localStorage.setItem(GUIDE_STORAGE_KEY, '1');
      else localStorage.removeItem(GUIDE_STORAGE_KEY);
    } catch (e) { /* ignore */ }
  }

  function triggerDownload(url) {
    const a = document.createElement('a');
    a.href = url;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { if (a.parentNode) a.parentNode.removeChild(a); }, 500);
  }

  function initStaticLinks() {
    const map = {
      'ov-ddns-link': 'ddns',
      'ov-cert-link': 'acme',
      'ov-proxy-link': 'proxy',
      'ov-lg-link': 'login_guard'
    };
    Object.keys(map).forEach(id => {
      const el = document.getElementById(id);
      if (el) el.href = tabUrl(map[id]);
    });
    const verEl = document.getElementById('ov-ver-text');
    if (verEl && window.MG_VERSION) {
      verEl.textContent = 'v' + window.MG_VERSION;
    }
  }

  /* ============== 1. Top Control Bar & Global Switch ============== */

  function renderHeader(d) {
    const enabled = isTruthyFlag(d.enabled);
    const ver = d.version || window.MG_VERSION || '--';
    const verText = document.getElementById('ov-ver-text');
    if (verText) verText.textContent = ver.startsWith('v') ? ver : ('v' + ver);

    const sw = document.getElementById('ov-global-switch');
    const lbl = document.getElementById('ov-global-label');
    const ctl = document.getElementById('ov-master-ctl');
    if (sw && !state.togglingMaster) {
      sw.disabled = false;
      sw.checked = enabled;
    }
    if (lbl) lbl.textContent = enabled ? 'MiniGate 已启用' : 'MiniGate 已停用';
    if (ctl) {
      ctl.classList.toggle('is-on', enabled);
      ctl.classList.toggle('is-off', !enabled);
    }

    const pubTag = document.getElementById('ov-public-tag');
    if (pubTag) {
      pubTag.hidden = !d.is_public_access;
    }

    const lastEl = document.getElementById('ov-last-updated');
    if (lastEl) {
      lastEl.textContent = '上次刷新 ' + MG.fmtTime(Date.now());
    }
  }

  async function handleGlobalToggle(nextOn) {
    const sw = document.getElementById('ov-global-switch');
    const d = state.status || {};
    if (!nextOn && d.is_public_access) {
      if (sw) sw.checked = true;
      const ok = await MG.confirm({
        title: '高危操作：确认关闭 MiniGate？',
        danger: true,
        warning: '检测到你当前正在通过公网或反向代理访问路由器管理界面！关闭 MiniGate 总开关后，反向代理和动态 DNS 会立即停止，当前会话将断开且可能无法从公网重新连接。',
        message: '请确认你可以通过局域网或其他备用通道访问路由器后再执行关闭。',
        confirmText: '确认关闭（已知悉断连风险）',
        cancelText: '取消'
      });
      if (!ok) return;
      if (sw) sw.checked = false;
    }

    state.togglingMaster = true;
    if (sw) sw.disabled = true;
    const lbl = document.getElementById('ov-global-label');
    if (lbl) lbl.textContent = nextOn ? '正在启用...' : '正在停用...';

    const res = await MG.post('global_toggle', { enabled: nextOn ? 1 : 0 }, { timeout: 20000 });
    state.togglingMaster = false;
    if (sw) sw.disabled = false;

    if (res && res.success !== false && !res._networkError) {
      MG.toast('ok', res.message || (nextOn ? 'MiniGate 已启用并重载服务' : 'MiniGate 已停用'));
      loadStatus();
    } else {
      if (sw) sw.checked = !nextOn;
      MG.toast('err', (res && res.message) || '切换总开关失败，请稍后重试');
      if (state.status) renderHeader(state.status);
    }
  }

  /* ============== 2. Onboarding 5-Step Stepper ============== */

  const ONBOARDING_STEPS = [
    { key: 'provider', num: 1, title: '添加服务商', desc: '配置 DNS 服务商与通知渠道', tab: 'provider' },
    { key: 'ddns', num: 2, title: '配置 DDNS', desc: '绑定动态公网 IPv4 / IPv6', tab: 'ddns' },
    { key: 'cert', num: 3, title: '签发证书', desc: '自动签发或导入 SSL 证书', tab: 'acme' },
    { key: 'proxy', num: 4, title: '添加反代', desc: '发布内网服务到 HTTPS 域名', tab: 'proxy' },
    { key: 'login_guard', num: 5, title: '开启登录防护', desc: '自动封禁 SSH / LuCI 爆破', tab: 'login_guard' }
  ];

  function renderOnboarding(d) {
    const box = document.getElementById('ov-stepper');
    const listEl = document.getElementById('ov-step-list');
    const progEl = document.getElementById('ov-step-progress');
    const showBtn = document.getElementById('ov-show-guide');
    if (!box || !listEl) return;

    const ob = d.onboarding || {};
    let doneCount = 0;
    let firstPendingIdx = -1;
    ONBOARDING_STEPS.forEach((step, idx) => {
      const done = isTruthyFlag(ob[step.key]);
      if (done) doneCount++;
      else if (firstPendingIdx === -1) firstPendingIdx = idx;
    });

    const allDone = doneCount >= ONBOARDING_STEPS.length;
    const hiddenByUser = getGuideHidden();

    if (allDone || hiddenByUser) {
      box.hidden = true;
      if (showBtn) showBtn.hidden = allDone || !hiddenByUser;
      return;
    }

    if (showBtn) showBtn.hidden = true;
    box.hidden = false;
    if (progEl) progEl.textContent = `已完成 ${doneCount} / ${ONBOARDING_STEPS.length}`;

    listEl.innerHTML = ONBOARDING_STEPS.map((step, idx) => {
      const done = isTruthyFlag(ob[step.key]);
      const active = !done && idx === firstPendingIdx;
      const cls = 'mg-step' + (done ? ' is-done' : (active ? ' is-active' : ''));
      const numText = done ? '✓' : String(step.num);
      return (
        `<a class="${cls}" href="${MG.esc(tabUrl(step.tab))}">` +
          `<div class="mg-step-top">` +
            `<span class="mg-step-num">${numText}</span>` +
            `<span class="mg-step-title">${MG.esc(step.title)}</span>` +
          `</div>` +
          `<div class="mg-step-desc">${MG.esc(step.desc)}</div>` +
        `</a>`
      );
    }).join('');
  }

  /* ============== 3. Aggregated Alerts Bar ============== */

  function normalizeAlertLevel(lvl) {
    const s = String(lvl || 'info').toLowerCase();
    if (s === 'err' || s === 'error' || s === 'danger' || s === 'critical') return 'err';
    if (s === 'warn' || s === 'warning') return 'warn';
    if (s === 'ok' || s === 'success') return 'ok';
    return 'info';
  }

  function renderAlerts(d) {
    const wrap = document.getElementById('ov-alerts');
    if (!wrap) return;
    const items = [];

    if (!isTruthyFlag(d.enabled)) {
      items.push({
        level: 'warn',
        module: '全局',
        title: 'MiniGate 总开关尚未开启',
        message: '动态 DNS 定时同步、证书续期与反向代理服务已暂停（登录防护由自身开关独立控制）。',
        actionEnable: true
      });
    }

    const apiAlerts = MG.list(d.alerts);
    apiAlerts.forEach(a => {
      if (!a) return;
      items.push({
        level: normalizeAlertLevel(a.level),
        module: a.module || '',
        title: a.title || '',
        message: a.message || '',
        link: a.link || ''
      });
    });

    if (!items.length) {
      wrap.hidden = true;
      wrap.innerHTML = '';
      return;
    }

    wrap.hidden = false;
    wrap.innerHTML = items.map(it => {
      const modTag = it.module ? `<span class="mg-badge is-${it.level}" style="margin-right:6px">${MG.esc(it.module)}</span>` : '';
      let actionHtml = '';
      if (it.actionEnable) {
        actionHtml = `<button type="button" class="mg-btn mg-btn-primary mg-btn-sm" data-ov-act="enable-master">立即启用</button>`;
      } else if (it.link) {
        actionHtml = `<a class="mg-btn mg-btn-secondary mg-btn-sm" href="${MG.esc(tabUrl(it.link))}">查看详情 →</a>`;
      }
      return (
        `<div class="mg-alert is-${it.level}" role="${it.level === 'err' ? 'alert' : 'status'}">` +
          `<div class="mg-alert-body">` +
            `<div class="mg-alert-title">${modTag}${MG.esc(it.title || '系统告警')}</div>` +
            (it.message ? `<div class="mg-small mg-soft">${MG.esc(it.message)}</div>` : '') +
          `</div>` +
          (actionHtml ? `<div class="mg-alert-actions">${actionHtml}</div>` : '') +
        `</div>`
      );
    }).join('');
  }

  /* ============== 4. 4-Card Health Grid ============== */

  function setCardTone(cardId, badgeId, tone, badgeText) {
    const card = document.getElementById(cardId);
    const badge = document.getElementById(badgeId);
    const cls = ['is-ok', 'is-warn', 'is-err', 'is-info', 'is-muted'];
    if (card) {
      cls.forEach(c => card.classList.remove(c));
      card.classList.add('is-' + tone);
    }
    if (badge) {
      cls.forEach(c => badge.classList.remove(c));
      badge.classList.add('is-' + tone);
      badge.textContent = badgeText;
    }
  }

  function renderDdnsCard(d) {
    const records = MG.list(d.ddns_records && d.ddns_records.length !== undefined ? d.ddns_records : d.ddns_list);
    const valEl = document.getElementById('ov-ddns-val');
    const bodyEl = document.getElementById('ov-ddns-body');
    const syncBtn = document.getElementById('ov-ddns-sync');

    if (syncBtn) syncBtn.disabled = state.syncingDdns || !records.length;

    if (!records.length) {
      setCardTone('ov-card-ddns', 'ov-ddns-badge', 'muted', '未配置');
      valEl.textContent = '0 条记录';
      bodyEl.innerHTML = '<div class="mg-muted">尚未添加动态 DNS 记录，点击下方前往配置。</div>';
      return;
    }

    let okCount = 0;
    let errCount = 0;
    let warnCount = 0;
    let enabledCount = 0;

    records.forEach(r => {
      const on = isTruthyFlag(r.enabled);
      const st = String((r.state && r.state.status) || r.status || (on ? 'unknown' : 'disabled')).toLowerCase();
      if (!on) return;
      enabledCount++;
      if (st === 'ok') okCount++;
      else if (st === 'error') errCount++;
      else if (st === 'partial') warnCount++;
    });

    let tone = 'ok';
    let badge = d.ddns_running === false ? '已停止' : '运行正常';
    if (enabledCount === 0) { tone = 'muted'; badge = '全部停用'; }
    else if (errCount > 0) { tone = 'err'; badge = `${errCount} 条异常`; }
    else if (warnCount > 0) { tone = 'warn'; badge = `${warnCount} 条警告`; }
    else if (okCount === 0) { tone = 'info'; badge = '待同步'; }

    setCardTone('ov-card-ddns', 'ov-ddns-badge', tone, badge);
    valEl.innerHTML =
      `<span class="mg-ok">${okCount}</span> <span class="mg-small mg-muted">正常</span>` +
      (errCount > 0 ? ` <span class="mg-muted">·</span> <span class="mg-err">${errCount}</span> <span class="mg-small mg-muted">异常</span>` : '') +
      ` <span class="mg-small mg-muted">/ 共 ${records.length} 条</span>`;

    const shown = records.slice(0, 3);
    const rowsHtml = shown.map(r => {
      const on = isTruthyFlag(r.enabled);
      const stObj = r.state || {};
      const st = String(stObj.status || r.status || (on ? 'unknown' : 'disabled')).toLowerCase();
      const dotCls = !on ? 'is-muted' : (st === 'ok' ? 'is-ok' : (st === 'error' ? 'is-err' : (st === 'partial' ? 'is-warn' : 'is-info')));
      const ip4 = stObj.ip4 || r.last_ip || '';
      const ip6 = stObj.ip6 || r.last_ip6 || '';
      const val = stObj.value || r.value || '';
      const ipText = [ip4, ip6].filter(Boolean).join(' / ') || val || (on ? '未同步' : '已停用');
      return (
        `<div class="ov-card-row">` +
          `<div class="ov-card-row-main">` +
            `<span class="mg-dot ${dotCls}"></span>` +
            `<span class="mg-bold mg-truncate" title="${MG.esc(r.domain)}">${MG.esc(r.domain || '--')}</span>` +
          `</div>` +
          `<span class="ov-card-row-sub" title="${MG.esc(ipText)}">${MG.esc(ipText)}</span>` +
        `</div>`
      );
    }).join('');

    const more = records.length > 3
      ? `<div class="mg-xs mg-muted" style="margin-top:2px">+${records.length - 3} 条更多记录</div>`
      : '';
    bodyEl.innerHTML = `<div class="ov-card-list">${rowsHtml}</div>${more}`;
  }

  function renderCertCard(d) {
    const certs = MG.list(d.certs);
    const valEl = document.getElementById('ov-cert-val');
    const bodyEl = document.getElementById('ov-cert-body');
    const metaEl = document.getElementById('ov-cert-foot-meta');

    if (!certs.length) {
      setCardTone('ov-card-cert', 'ov-cert-badge', 'muted', '暂无证书');
      valEl.textContent = '0 张证书';
      bodyEl.innerHTML = '<div class="mg-muted">尚未签发或导入 SSL 证书。</div>';
      if (metaEl) metaEl.textContent = 'ACME 自动续期';
      return;
    }

    let valid = 0;
    let expiring = 0;
    let expired = 0;
    let staging = 0;
    let nearest = null;

    certs.forEach(c => {
      const left = typeof c.days_left === 'number' ? c.days_left : null;
      const isStg = isTruthyFlag(c.is_staging) || isTruthyFlag(c.staging);
      const st = String(c.status || '').toLowerCase();
      if (isStg) staging++;
      if (st === 'expired' || (left !== null && left < 0)) expired++;
      else if (st === 'expiring' || (left !== null && left < 14)) expiring++;
      else if (st === 'valid' || (left !== null && left >= 14)) valid++;

      if (left !== null && (!nearest || left < nearest.days_left)) {
        nearest = c;
      }
    });

    let tone = 'ok';
    let badge = '全部有效';
    if (expired > 0) { tone = 'err'; badge = `${expired} 张已过期`; }
    else if (expiring > 0) { tone = 'warn'; badge = `${expiring} 张将到期`; }
    else if (staging > 0) { tone = 'warn'; badge = '含测试证书'; }

    setCardTone('ov-card-cert', 'ov-cert-badge', tone, badge);
    valEl.innerHTML = `${certs.length} <span class="mg-small mg-muted">张证书</span>`;

    const pills = [
      `<span class="mg-badge is-ok">有效 ${valid}</span>`,
      expiring > 0 ? `<span class="mg-badge is-warn">将到期 ${expiring}</span>` : '',
      expired > 0 ? `<span class="mg-badge is-err">过期 ${expired}</span>` : '',
      staging > 0 ? `<span class="mg-badge is-warn">测试 ${staging}</span>` : ''
    ].filter(Boolean).join('');

    let meterHtml = '';
    if (nearest) {
      const left = nearest.days_left;
      const pct = left < 0 ? 100 : Math.max(4, Math.min(100, Math.round((left / 90) * 100)));
      const barCls = left < 0 ? 'is-err' : (left < 14 ? 'is-warn' : 'is-ok');
      const name = nearest.domain || (Array.isArray(nearest.domains) && nearest.domains[0]) || nearest.name || '--';
      const label = left < 0 ? `已过期 ${Math.abs(left)} 天` : `剩余 ${left} 天`;
      meterHtml =
        `<div class="ov-cert-meter">` +
          `<div class="mg-between" style="gap:6px">` +
            `<span class="mg-xs mg-bold mg-truncate" title="${MG.esc(name)}">最近到期：${MG.esc(name)}</span>` +
            `<span class="mg-xs ${left < 0 ? 'mg-err' : (left < 14 ? 'mg-warn' : 'mg-ok')}">${MG.esc(label)}</span>` +
          `</div>` +
          `<div class="mg-progress mg-progress-sm"><span class="mg-progress-bar ${barCls}" style="width:${pct}%"></span></div>` +
        `</div>`;
    }

    bodyEl.innerHTML = `<div class="ov-stat-pills">${pills}</div>${meterHtml}`;
    if (metaEl) metaEl.textContent = nearest && (nearest.not_after || nearest.expires_date)
      ? `到期 ${nearest.expires_date || MG.fmtTime(nearest.not_after)}`
      : `共 ${certs.length} 张`;
  }

  function renderProxyCard(d) {
    const sites = MG.list(d.proxy_sites && d.proxy_sites.length !== undefined ? d.proxy_sites : d.proxy_rules);
    const warnings = MG.list(d.proxy_warnings);
    const ports = MG.list(d.proxy_ports);
    const running = !!d.proxy_running;
    const pfCount = Number(d.port_forwards_count) || 0;
    const pfTotal = Number(d.port_forwards_total) || 0;
    const valEl = document.getElementById('ov-proxy-val');
    const bodyEl = document.getElementById('ov-proxy-body');
    const portsEl = document.getElementById('ov-proxy-ports');

    const enabledSites = sites.filter(s => s.enabled === undefined || isTruthyFlag(s.enabled));
    let tone = running ? 'ok' : 'muted';
    let badge = running ? 'Nginx 运行中' : '已停止';
    if (running && d.proxy_check === 'error') { tone = 'err'; badge = '配置异常'; }
    else if (running && warnings.length > 0) { tone = 'warn'; badge = `${warnings.length} 条告警`; }

    setCardTone('ov-card-proxy', 'ov-proxy-badge', tone, badge);
    const pfCountText = (pfCount > 0 && pfCount < pfTotal) ? `${pfCount}/${pfTotal}` : `${pfTotal}`;
    const pfLinkHtml = pfTotal > 0
      ? ` <span class="mg-small mg-muted">·</span> <a class="mg-link mg-small" href="${MG.esc(tabUrl('proxy?tab=forward'))}" title="已启用 ${pfCount} / 共 ${pfTotal} 条 TCP/UDP 端口转发">端口转发 ${pfCountText} 条</a>`
      : '';
    valEl.innerHTML = `${enabledSites.length} <span class="mg-small mg-muted">启用 / 共 ${sites.length} 个站点</span>${pfLinkHtml}`;

    if (portsEl) {
      if (ports.length) {
        portsEl.textContent = '端口 ' + ports.map(p => ':' + p).join(' ');
      } else {
        const inferred = Array.from(new Set(enabledSites.map(s => String(s.listen_port || '443')))).slice(0, 4);
        portsEl.textContent = inferred.length ? ('端口 ' + inferred.map(p => ':' + p).join(' ')) : '无监听端口';
      }
    }

    if (!enabledSites.length) {
      bodyEl.innerHTML = pfTotal > 0
        ? `<div class="mg-muted">${running ? 'Nginx 运行中' : 'Nginx 已停止'}，暂无启用的 HTTP 反代站点；已配置 <a class="mg-link" href="${MG.esc(tabUrl('proxy?tab=forward'))}">${pfTotal} 条端口转发</a>（${pfCount} 条启用）。</div>`
        : `<div class="mg-muted">${running ? 'Nginx 运行中，暂无启用的反代站点。' : '尚未配置反向代理站点。'}</div>`;
      return;
    }

    const shown = enabledSites.slice(0, 4);
    const rowsHtml = shown.map(s => {
      const scheme = s.scheme || (s.ssl === undefined || isTruthyFlag(s.ssl) ? 'https' : 'http');
      const port = String(s.listen_port || (scheme === 'https' ? '443' : '80'));
      const portPart = ((scheme === 'https' && port === '443') || (scheme === 'http' && port === '80')) ? '' : (':' + port);
      const url = `${scheme}://${s.domain || ''}${portPart}`;
      const displayHost = `${s.domain || '--'}${portPart}`;
      return (
        `<div class="ov-card-row">` +
          `<div class="ov-card-row-main">` +
            `<span class="mg-dot ${running ? 'is-ok' : 'is-muted'}"></span>` +
            `<a class="mg-link mg-truncate" href="${MG.esc(url)}" target="_blank" rel="noopener noreferrer" title="${MG.esc(url)}">${MG.esc(displayHost)}</a>` +
          `</div>` +
          `<button type="button" class="mg-btn mg-btn-ghost ov-copy-btn" data-copy-url="${MG.esc(url)}" title="复制访问地址">复制</button>` +
        `</div>`
      );
    }).join('');

    const more = enabledSites.length > 4
      ? `<div class="mg-xs mg-muted">+${enabledSites.length - 4} 个更多站点</div>`
      : '';
    bodyEl.innerHTML = `<div class="ov-card-list">${rowsHtml}</div>${more}`;
  }

  function renderLoginGuardCard(d) {
    const lg = d.login_guard || {};
    const valEl = document.getElementById('ov-lg-val');
    const bodyEl = document.getElementById('ov-lg-body');
    const metaEl = document.getElementById('ov-lg-foot-meta');

    const enabled = isTruthyFlag(lg.enabled);
    const running = !!lg.running;
    const banned = Number(lg.banned_count) || 0;
    const failing = Number(lg.failing_count) || 0;
    const todayBans = lg.today_bans !== undefined ? Number(lg.today_bans) : null;

    let tone = 'muted';
    let badge = '未启用';
    if (enabled && running) {
      tone = banned > 0 ? 'warn' : 'ok';
      badge = '防护运行中';
    } else if (enabled && !running) {
      tone = 'err';
      badge = '进程异常';
    }

    setCardTone('ov-card-lg', 'ov-lg-badge', tone, badge);
    valEl.innerHTML =
      `<span class="${banned > 0 ? 'mg-err' : ''}">${banned}</span> <span class="mg-small mg-muted">已封禁</span>` +
      ` <span class="mg-muted">·</span> <span class="${failing > 0 ? 'mg-warn' : ''}">${failing}</span> <span class="mg-small mg-muted">计数中</span>`;

    const lines = [];
    if (!enabled) {
      lines.push('<div class="mg-muted">登录防护未开启，建议启用以拦截公网 SSH 与 LuCI 爆破。</div>');
    } else if (!running) {
      lines.push('<div class="mg-err">配置已启用但后台监控进程未运行，请进入防护页或检查日志。</div>');
    } else {
      lines.push(`<div class="ov-stat-pills">` +
        `<span class="mg-badge ${banned > 0 ? 'is-err' : 'is-ok'}">当前封禁 ${banned}</span>` +
        `<span class="mg-badge ${failing > 0 ? 'is-warn' : 'is-muted'}">失败计数 ${failing}</span>` +
        (todayBans !== null ? `<span class="mg-badge is-info">今日封禁 ${todayBans}</span>` : '') +
      `</div>`);
      lines.push('<div class="mg-xs mg-muted" style="margin-top:4px">实时守护 SSH (dropbear) 与 LuCI 网页登录</div>');
    }
    bodyEl.innerHTML = lines.join('');
    if (metaEl) metaEl.textContent = d.client_ip ? `当前 IP ${d.client_ip}` : 'SSH / LuCI';
  }

  /* ============== 5. Recent Visitors Table ============== */

  function normalizeVisitor(v) {
    const rawRes = String(v.result || v.outcome || '').toLowerCase();
    const status = Number(v.status) || 0;
    let bucket = rawRes;
    if (!bucket) {
      if (status === 444 || status === 403) bucket = 'blocked';
      else if (status >= 500 || status === 499 || status >= 400) bucket = 'error';
      else if (status >= 100 && status < 400) bucket = 'forwarded';
      else bucket = 'other';
    }
    if (bucket === 'responded') bucket = 'forwarded';
    return {
      time: v.time || v.last_time || '',
      ip: v.ip || '',
      domain: v.domain || '',
      status,
      result: bucket,
      path: v.path || '',
      count: v.count || 0
    };
  }

  function renderVisitorDomainOptions() {
    const sel = document.getElementById('ov-vis-domain');
    if (!sel) return;
    const domains = Array.from(new Set(state.visitors.map(v => v.domain).filter(d => d && d !== '_'))).sort();
    const prev = state.visDomain;
    let html = '<option value="all">全部域名</option>';
    domains.forEach(dom => {
      html += `<option value="${MG.esc(dom)}">${MG.esc(dom)}</option>`;
    });
    sel.innerHTML = html;
    if (prev !== 'all' && domains.includes(prev)) {
      sel.value = prev;
    } else {
      state.visDomain = 'all';
      sel.value = 'all';
    }
  }

  function resultBadgeHtml(result, status) {
    const code = status ? ` ${status}` : '';
    if (result === 'forwarded') return `<span class="mg-badge is-ok">已转发${code}</span>`;
    if (result === 'blocked') return `<span class="mg-badge is-err">已拦截${code}</span>`;
    if (result === 'error') return `<span class="mg-badge is-warn">失败${code}</span>`;
    return `<span class="mg-badge is-muted">${MG.esc(result || '未知')}${code}</span>`;
  }

  function renderVisitors() {
    const wrap = document.getElementById('ov-vis-wrap');
    const countEl = document.getElementById('ov-vis-count');
    if (!wrap) return;

    if (state.geoTask && typeof state.geoTask.cancel === 'function') {
      state.geoTask.cancel();
      state.geoTask = null;
    }

    const filtered = state.visitors.filter(v => {
      if (state.visResult !== 'all' && v.result !== state.visResult) return false;
      if (state.visDomain !== 'all' && v.domain !== state.visDomain) return false;
      return true;
    });

    if (countEl) countEl.textContent = String(filtered.length);

    if (!filtered.length) {
      wrap.innerHTML =
        `<div class="mg-empty">` +
          `<div class="mg-empty-title">${state.visitors.length ? '没有符合筛选条件的访客记录' : '暂无近期访客记录'}</div>` +
          `<div class="mg-empty-desc">${state.visitors.length ? '尝试切换结果或域名筛选条件。' : '反向代理产生外部访问后，将在此实时展示来访 IP、归属地与处理结果。'}</div>` +
        `</div>`;
      return;
    }

    const rows = filtered.map(v => {
      const logUrl = tabUrl('log') + '?source=nginx&q=' + encodeURIComponent(v.ip);
      const cachedGeo = MG.geo.getCached(v.ip);
      const geoText = cachedGeo || (MG.geo.isPrivate(v.ip) ? '局域网/私网' : '查询中...');
      const hostStr = v.domain && v.domain !== '_' ? v.domain : '默认/未匹配域名';
      const pathPart = v.path ? `<div class="mg-xs mg-muted ov-path-cell" title="${MG.esc(v.path)}">${MG.esc(v.path)}</div>` : '';
      const cntPart = v.count > 1 ? ` <span class="mg-badge is-muted">${v.count} 次</span>` : '';
      return (
        `<tr>` +
          `<td data-label="时间" class="mg-mono mg-small mg-muted">${MG.esc(MG.fmtTime(v.time))}</td>` +
          `<td data-label="来源 IP" class="mg-col-primary"><span class="mg-ip">${MG.esc(v.ip)}</span>${cntPart}</td>` +
          `<td data-label="归属地"><span class="mg-small mg-soft" data-geo-ip="${MG.esc(v.ip)}">${MG.esc(geoText)}</span></td>` +
          `<td data-label="访问目标"><div class="mg-bold mg-small">${MG.esc(hostStr)}</div>${pathPart}</td>` +
          `<td data-label="结果">${resultBadgeHtml(v.result, v.status)}</td>` +
          `<td data-label="操作" class="mg-col-actions">` +
            `<div class="mg-btn-group">` +
              `<button type="button" class="mg-btn mg-btn-danger-outline mg-btn-xs" data-ov-ban="${MG.esc(v.ip)}">一键封禁</button>` +
              `<a class="mg-btn mg-btn-secondary mg-btn-xs" href="${MG.esc(logUrl)}">查日志</a>` +
            `</div>` +
          `</td>` +
        `</tr>`
      );
    }).join('');

    wrap.innerHTML =
      `<table class="mg-table">` +
        `<thead><tr><th>时间</th><th>来源 IP</th><th>归属地</th><th>访问域名 / 路径</th><th>结果</th><th class="mg-col-actions">操作</th></tr></thead>` +
        `<tbody>${rows}</tbody>` +
      `</table>`;

    state.geoTask = MG.geo.fill(wrap);
  }

  async function quickBanVisitor(ip) {
    if (!ip) return;
    const selfIp = (state.status && state.status.client_ip) || window.MG_CLIENT_IP || '';
    const isSelf = selfIp && selfIp === ip;
    const ok = await MG.confirm({
      title: `一键封禁 ${ip}`,
      danger: true,
      warning: isSelf
        ? '警告：该 IP 正是你当前的客户端 IP！后台具备防自封保护，仍请谨慎操作。'
        : (MG.geo.isPrivate(ip) ? '提示：该 IP 属于局域网私有地址，通常受白名单豁免。' : undefined),
      message: `确认将 ${ip} 加入登录防护黑名单？封禁后该 IP 的访问将被防火墙拦截。`,
      confirmText: '确认封禁',
      cancelText: '取消'
    });
    if (!ok) return;

    const res = await MG.post('lg_ban', { ip, note: '总览访客一键封禁' });
    if (res && res.success !== false && !res._networkError) {
      MG.toast('ok', res.message || `已封禁 ${ip}`);
      loadStatus();
    } else {
      MG.toast('err', (res && res.message) || `封禁 ${ip} 失败`);
    }
  }

  /* ============== 6. Load Status & DDNS Quick Sync ============== */

  async function loadStatus() {
    if (state.statusLoading) return;
    state.statusLoading = true;
    try {
      const res = await MG.get('status', null, {
        arrayFields: ['ddns_records', 'ddns_list', 'certs', 'proxy_sites', 'proxy_rules', 'proxy_warnings', 'proxy_ports', 'alerts', 'visitors']
      });
      if (!res || res._networkError || res._ok === false) {
        if (!state.status) {
          ['ov-ddns-val', 'ov-cert-val', 'ov-proxy-val', 'ov-lg-val'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = '<span class="mg-err">读取失败</span>';
          });
        }
        return;
      }
      state.status = res;
      renderHeader(res);
      renderOnboarding(res);
      renderAlerts(res);
      renderDdnsCard(res);
      renderCertCard(res);
      renderProxyCard(res);
      renderLoginGuardCard(res);

      const visRaw = MG.list(res.visitors);
      if (visRaw.length > 0 || res.visitors !== undefined) {
        state.visitors = visRaw.map(normalizeVisitor);
        renderVisitorDomainOptions();
        renderVisitors();
      } else {
        // Fallback for legacy controller if visitors wasn't embedded in status
        const acc = await MG.get('proxy_access', { limit: 20 }, { arrayFields: ['visitors'] });
        state.visitors = MG.list(acc && acc.visitors).map(normalizeVisitor);
        renderVisitorDomainOptions();
        renderVisitors();
      }
    } finally {
      state.statusLoading = false;
    }
  }

  async function triggerDdnsSyncAll() {
    if (state.syncingDdns) return;
    state.syncingDdns = true;
    const btn = document.getElementById('ov-ddns-sync');
    if (btn) { btn.disabled = true; btn.textContent = '同步中...'; }

    const res = await MG.post('ddns_sync', {});
    if (!res || res.success === false || res._networkError) {
      state.syncingDdns = false;
      if (btn) { btn.disabled = false; btn.textContent = '全部同步'; }
      MG.toast('err', (res && res.message) || '启动 DDNS 同步失败');
      return;
    }

    MG.toast('info', res.message || '已启动全部 DDNS 同步任务');
    const jobName = res.job_name || 'ddns-all';
    MG.pollJob(jobName, {
      interval: 1500,
      onDone: job => {
        state.syncingDdns = false;
        if (btn) { btn.disabled = false; btn.textContent = '全部同步'; }
        if (job.success) MG.toast('ok', job.message || 'DDNS 全部同步完成');
        else MG.toast('warn', job.message || 'DDNS 同步结束，部分记录可能存在异常');
        loadStatus();
      },
      onError: () => {
        state.syncingDdns = false;
        if (btn) { btn.disabled = false; btn.textContent = '全部同步'; }
        loadStatus();
      }
    });
  }

  /* ============== 7. Silent Cached Update Check ============== */

  function syncUpdateBadge(u) {
    const badge = document.getElementById('ov-ver-badge');
    if (!badge || !u) return;
    const hasNew = !!u.available && !!u.latest;
    badge.classList.toggle('has-update', hasNew);
    badge.title = hasNew ? `发现新版本 v${u.latest}，点击查看更新说明` : '查看版本、更新与卸载';
  }

  async function loadCachedUpdateStatus(isPoll) {
    const res = await MG.get('update_status', null, { timeout: 10000 });
    if (!res || res._networkError) {
      if (isPoll && state.updatePollTimer !== null) {
        state.updatePollTimer = setTimeout(() => loadCachedUpdateStatus(true), 2200);
      }
      return;
    }
    state.updateState = res;
    syncUpdateBadge(res);
    renderUpdatePane();

    if (res.running) {
      clearTimeout(state.updatePollTimer);
      state.updatePollTimer = setTimeout(() => loadCachedUpdateStatus(true), 1200);
    } else {
      clearTimeout(state.updatePollTimer);
      state.updatePollTimer = null;
      if (res.status === 'success' && state.updateStarted && !state.updateReloading) {
        state.updateReloading = true;
        MG.toast('ok', '更新完成！3 秒后自动刷新页面...');
        setTimeout(() => window.location.reload(), 3000);
      }
    }
  }

  /* ============== 8. System Maintenance 4-Tab Drawer ============== */

  function openMaintenanceDrawer(initialTab) {
    if (state.drawer) {
      state.drawer.setTab(initialTab || 'diag');
      return;
    }
    state.drawer = MG.drawer({
      title: '系统维护',
      subtitle: '环境诊断 · 备份恢复 · 计划任务 · 更新与卸载',
      width: 620,
      activeTab: initialTab || 'diag',
      tabs: [
        {
          id: 'diag',
          label: '环境诊断',
          content: '<div id="ov-pane-diag" class="mg-stack"><div class="mg-muted">准备检测运行环境...</div></div>',
          onActivate: () => loadDiagnostics(false)
        },
        {
          id: 'backup',
          label: '备份与恢复',
          content: '<div id="ov-pane-backup" class="mg-stack"></div>',
          onActivate: () => renderBackupPane()
        },
        {
          id: 'cron',
          label: '计划任务',
          content: '<div id="ov-pane-cron" class="mg-stack"><div class="mg-muted">读取计划任务中...</div></div>',
          onActivate: () => loadCronStatus()
        },
        {
          id: 'update',
          label: '更新与卸载',
          content: '<div id="ov-pane-update" class="mg-stack"></div>',
          onActivate: () => {
            renderUpdatePane();
            loadCachedUpdateStatus(false);
          }
        }
      ],
      onClose: () => {
        state.drawer = null;
      }
    });
  }

  /* ---- Drawer Tab 1: Diagnostics ---- */

  async function loadDiagnostics(force) {
    if (state.diagLoading) return;
    if (state.diagData && !force) {
      renderDiagnosticsPane();
      return;
    }
    state.diagLoading = true;
    const pane = state.drawer && state.drawer.q('#ov-pane-diag');
    if (pane) {
      pane.innerHTML =
        `<div class="mg-between">` +
          `<span class="mg-small mg-muted"><span class="mg-spin"></span> 正在检测系统依赖、网络、端口与定时任务...</span>` +
          `<button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" disabled>检测中...</button>` +
        `</div>`;
    }
    const res = await MG.get('diagnostics', null, { arrayFields: ['items'], timeout: 25000 });
    state.diagLoading = false;
    if (res && !res._networkError && res._ok !== false) {
      state.diagData = res;
    } else {
      state.diagData = { success: false, message: (res && res.message) || '环境诊断请求失败', items: [] };
    }
    renderDiagnosticsPane();
  }

  function renderDiagnosticsPane() {
    const pane = state.drawer && state.drawer.q('#ov-pane-diag');
    if (!pane) return;
    const d = state.diagData;
    if (!d) return;

    const items = MG.list(d.items);
    let okN = 0; let warnN = 0; let errN = 0;
    items.forEach(it => {
      const s = String(it.status || '').toLowerCase();
      if (s === 'ok') okN++;
      else if (s === 'warn' || s === 'warning') warnN++;
      else if (s === 'err' || s === 'error') errN++;
    });

    const head =
      `<div class="mg-between">` +
        `<div class="ov-stat-pills">` +
          `<span class="mg-badge is-ok">通过 ${okN}</span>` +
          `<span class="mg-badge is-warn">警告 ${warnN}</span>` +
          `<span class="mg-badge is-err">异常 ${errN}</span>` +
        `</div>` +
        `<button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" id="ov-diag-rerun">一键重测</button>` +
      `</div>`;

    let listHtml = '';
    if (!items.length) {
      listHtml = `<div class="mg-alert is-err"><div class="mg-alert-body">${MG.esc(d.message || '未返回诊断项')}</div></div>`;
    } else {
      listHtml = `<div class="ov-diag-list">` + items.map(it => {
        const s = String(it.status || 'muted').toLowerCase();
        const tone = s === 'ok' ? 'ok' : (s === 'warn' || s === 'warning' ? 'warn' : (s === 'err' || s === 'error' ? 'err' : 'muted'));
        const lbl = tone === 'ok' ? '正常' : (tone === 'warn' ? '警告' : (tone === 'err' ? '异常' : '信息'));
        return (
          `<div class="ov-diag-item is-${tone}">` +
            `<div class="mg-between" style="gap:8px">` +
              `<span class="mg-bold">${MG.esc(it.name || it.id || '检查项')}</span>` +
              `<span class="mg-badge is-${tone}">${lbl}</span>` +
            `</div>` +
            (it.detail ? `<div class="mg-small mg-soft">${MG.esc(it.detail)}</div>` : '') +
            (it.fix ? `<div class="ov-diag-fix"><strong>修复建议：</strong>${MG.esc(it.fix)}</div>` : '') +
          `</div>`
        );
      }).join('') + `</div>`;
    }

    pane.innerHTML = head + listHtml;
    const rerun = pane.querySelector('#ov-diag-rerun');
    if (rerun) rerun.addEventListener('click', () => loadDiagnostics(true));
  }

  /* ---- Drawer Tab 2: Backup & Restore ---- */

  function renderBackupPane() {
    const pane = state.drawer && state.drawer.q('#ov-pane-backup');
    if (!pane) return;

    pane.innerHTML =
      `<div class="ov-drawer-card">` +
        `<div class="ov-drawer-card-title"><span>导出配置与迁移包</span><span class="mg-badge is-info">支持跨设备迁移</span></div>` +
        `<div class="mg-small mg-muted">纯配置 JSON 适合备份与审查；完整迁移包包含 UCI 配置、SSL 证书、Basic Auth 与自定义 Nginx 片段。</div>` +
        `<label class="mg-confirm-box" style="padding:8px 10px">` +
          `<input type="checkbox" id="ov-bk-secrets" />` +
          `<span class="mg-small">导出纯配置 JSON 时包含服务商 API 密钥与通知凭据（默认脱敏）</span>` +
        `</label>` +
        `<div class="mg-btn-group">` +
          `<button type="button" id="ov-bk-export-json" class="mg-btn mg-btn-secondary">导出纯配置 JSON</button>` +
          `<button type="button" id="ov-bk-export-tar" class="mg-btn mg-btn-primary">导出完整迁移包 (.tar.gz)</button>` +
        `</div>` +
      `</div>` +
      `<div class="ov-drawer-card">` +
        `<div class="ov-drawer-card-title"><span>恢复 JSON 配置</span><span class="mg-badge is-warn">原子写入 · 失败回滚</span></div>` +
        `<div class="mg-row">` +
          `<input type="file" id="ov-bk-file" accept=".json,application/json" class="mg-input" style="padding:4px 8px" />` +
          `<span class="mg-xs mg-muted">选择 JSON 文件或直接粘贴至下方</span>` +
        `</div>` +
        `<textarea id="ov-bk-json" class="mg-textarea" rows="7" placeholder='粘贴 MiniGate 导出的 JSON 配置内容...'></textarea>` +
        `<div id="ov-bk-preview" hidden></div>` +
        `<div class="mg-btn-group">` +
          `<button type="button" id="ov-bk-dryrun" class="mg-btn mg-btn-secondary">预检配置 (Dry Run)</button>` +
          `<button type="button" id="ov-bk-apply" class="mg-btn mg-btn-primary" disabled>确认恢复配置</button>` +
        `</div>` +
      `</div>`;

    const fileInput = pane.querySelector('#ov-bk-file');
    const textarea = pane.querySelector('#ov-bk-json');
    const previewEl = pane.querySelector('#ov-bk-preview');
    const applyBtn = pane.querySelector('#ov-bk-apply');

    const resetDryRun = () => {
      state.backupDryRunOk = false;
      state.backupDryRunContent = '';
      if (applyBtn) applyBtn.disabled = true;
    };

    if (textarea) {
      textarea.addEventListener('input', resetDryRun);
    }

    if (fileInput) {
      fileInput.addEventListener('change', () => {
        const f = fileInput.files && fileInput.files[0];
        if (!f) return;
        const reader = new FileReader();
        reader.onload = () => {
          if (textarea) textarea.value = String(reader.result || '');
          resetDryRun();
          MG.toast('info', `已载入 ${f.name}，请先点击「预检配置」`);
        };
        reader.onerror = () => MG.toast('err', '读取备份文件失败');
        reader.readAsText(f);
      });
    }

    pane.querySelector('#ov-bk-export-json').addEventListener('click', () => {
      const inc = pane.querySelector('#ov-bk-secrets').checked ? '1' : '0';
      triggerDownload(tabUrl('backup_export') + `?mode=json&include_secrets=${inc}`);
      MG.toast('ok', '开始下载 JSON 配置文件');
    });

    pane.querySelector('#ov-bk-export-tar').addEventListener('click', () => {
      triggerDownload(tabUrl('backup_export') + '?mode=tar&include_secrets=1');
      MG.toast('ok', '开始下载完整迁移包 (.tar.gz)');
    });

    pane.querySelector('#ov-bk-dryrun').addEventListener('click', async e => {
      const btn = e.currentTarget;
      const content = (textarea.value || '').trim();
      if (!content) {
        MG.toast('warn', '请先上传或粘贴 JSON 配置内容');
        return;
      }
      try {
        JSON.parse(content);
      } catch (err) {
        MG.toast('err', 'JSON 格式无效，请检查内容是否完整');
        return;
      }
      btn.disabled = true;
      btn.textContent = '预检中...';
      const res = await MG.post('backup_import', { content, dry_run: true });
      btn.disabled = false;
      btn.textContent = '预检配置 (Dry Run)';

      previewEl.hidden = false;
      if (res && res.success !== false && !res._networkError) {
        state.backupDryRunOk = true;
        state.backupDryRunContent = content;
        applyBtn.disabled = false;
        const detail = res.summary || res.preview || res.data || res.message || '预检通过，可执行恢复。';
        const detailStr = typeof detail === 'string' ? detail : JSON.stringify(detail, null, 2);
        previewEl.innerHTML =
          `<div class="mg-alert is-ok"><div class="mg-alert-body">` +
            `<div class="mg-alert-title">预检通过</div>` +
            `<pre class="mg-code is-wrap" style="max-height:180px;margin-top:6px">${MG.esc(detailStr)}</pre>` +
          `</div></div>`;
        MG.toast('ok', '配置预检通过，可点击「确认恢复配置」');
      } else {
        resetDryRun();
        previewEl.innerHTML =
          `<div class="mg-alert is-err"><div class="mg-alert-body">` +
            `<div class="mg-alert-title">预检未通过</div>` +
            `<div class="mg-small">${MG.esc((res && res.message) || '配置校验失败')}</div>` +
          `</div></div>`;
      }
    });

    applyBtn.addEventListener('click', async () => {
      if (!state.backupDryRunOk || !state.backupDryRunContent) return;
      const ok = await MG.confirm({
        title: '确认恢复 MiniGate 配置？',
        danger: true,
        warning: '恢复操作将替换当前 /etc/config/minigate 配置并自动重载服务（校验失败将自动回滚）。',
        message: '确认要应用已预检通过的配置内容吗？',
        confirmText: '确认恢复',
        cancelText: '取消'
      });
      if (!ok) return;

      applyBtn.disabled = true;
      applyBtn.textContent = '恢复中...';
      const res = await MG.post('backup_import', { content: state.backupDryRunContent, dry_run: false }, { timeout: 25000 });
      applyBtn.textContent = '确认恢复配置';

      if (res && res.success !== false && !res._networkError) {
        MG.toast('ok', res.message || '配置恢复成功并已重载服务');
        resetDryRun();
        loadStatus();
      } else {
        applyBtn.disabled = false;
        MG.toast('err', (res && res.message) || '恢复配置失败');
      }
    });
  }

  /* ---- Drawer Tab 3: Cron Jobs ---- */

  async function loadCronStatus() {
    if (state.cronLoading) return;
    state.cronLoading = true;
    const pane = state.drawer && state.drawer.q('#ov-pane-cron');
    if (pane && !state.cronData) {
      pane.innerHTML = '<div class="mg-small mg-muted"><span class="mg-spin"></span> 正在读取计划任务状态...</div>';
    }
    const res = await MG.get('cron_status', null, { arrayFields: ['jobs'] });
    state.cronLoading = false;
    if (res && !res._networkError && res._ok !== false) {
      state.cronData = res;
    } else {
      state.cronData = { success: false, crond_running: false, jobs: [], message: (res && res.message) || '读取计划任务失败' };
    }
    renderCronPane();
  }

  function renderCronPane() {
    const pane = state.drawer && state.drawer.q('#ov-pane-cron');
    if (!pane || !state.cronData) return;
    const d = state.cronData;
    const jobs = MG.list(d.jobs);

    let topBanner = '';
    if (!d.crond_running) {
      topBanner =
        `<div class="mg-alert is-err">` +
          `<div class="mg-alert-body">` +
            `<div class="mg-alert-title">crond 定时任务服务未运行</div>` +
            `<div class="mg-small">DDNS 周期同步、SSL 证书自动续期与日志定期清理依赖 crond，请立即启动。</div>` +
          `</div>` +
          `<div class="mg-alert-actions">` +
            `<button type="button" class="mg-btn mg-btn-danger mg-btn-sm" data-cron-run="start_crond">一键启动</button>` +
          `</div>` +
        `</div>`;
    } else {
      topBanner =
        `<div class="mg-between">` +
          `<div class="mg-row"><span class="mg-dot is-ok is-pulse"></span><span class="mg-bold">crond 服务运行正常</span></div>` +
          `<button type="button" id="ov-cron-refresh" class="mg-btn mg-btn-secondary mg-btn-sm">刷新</button>` +
        `</div>`;
    }

    const jobsHtml = jobs.length
      ? jobs.map(j => {
          const st = String(j.last_status || '').toLowerCase();
          const stCls = st === 'ok' || st === 'success' ? 'is-ok' : (st === 'error' || st === 'fail' ? 'is-err' : 'is-muted');
          const stText = st === 'ok' || st === 'success' ? '上次成功' : (st === 'error' || st === 'fail' ? '上次失败' : (j.last_status || '未记录'));
          return (
            `<div class="ov-cron-row">` +
              `<div class="ov-cron-info">` +
                `<div class="mg-row">` +
                  `<span class="mg-bold">${MG.esc(j.name || j.id)}</span>` +
                  `<span class="mg-badge ${stCls}">${MG.esc(stText)}</span>` +
                `</div>` +
                `<div class="mg-xs mg-muted">周期：<span class="mg-code-inline">${MG.esc(j.schedule || '--')}</span></div>` +
                `<div class="mg-xs mg-muted">上次执行：${MG.esc(j.last_run ? MG.fmtTime(j.last_run, { full: true }) : '暂无记录')}</div>` +
              `</div>` +
              `<button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" data-cron-run="${MG.esc(j.id)}">立即执行</button>` +
            `</div>`
          );
        }).join('')
      : `<div class="mg-empty"><div class="mg-empty-desc">${MG.esc(d.message || '暂无已注册的计划任务')}</div></div>`;

    pane.innerHTML = topBanner + `<div class="mg-stack">${jobsHtml}</div>`;

    const refBtn = pane.querySelector('#ov-cron-refresh');
    if (refBtn) refBtn.addEventListener('click', () => loadCronStatus());

    pane.querySelectorAll('[data-cron-run]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-cron-run');
        const orig = btn.textContent;
        btn.disabled = true;
        btn.textContent = '执行中...';
        const res = await MG.post('cron_run', { id }, { timeout: 25000 });
        btn.disabled = false;
        btn.textContent = orig;
        if (res && res.success !== false && !res._networkError) {
          MG.toast('ok', res.message || '任务已触发');
          loadCronStatus();
          if (id === 'ddns' || id === 'acme') loadStatus();
        } else {
          MG.toast('err', (res && res.message) || '执行任务失败');
        }
      });
    });
  }

  /* ---- Drawer Tab 4: Update & Uninstall ---- */

  function renderUpdatePane() {
    const pane = state.drawer && state.drawer.q('#ov-pane-update');
    if (!pane) return;

    const u = state.updateState || {};
    const curVer = u.current || (state.status && state.status.version) || window.MG_VERSION || '--';
    const latest = u.latest || '';
    const available = !!u.available && !!latest;
    const running = !!u.running;
    const pct = Math.max(0, Math.min(100, Number(u.progress) || 0));
    const barCls = u.success === false ? 'is-err' : (u.status === 'success' ? 'is-ok' : 'is-info');
    const msgCls = u.success === false ? 'mg-err' : (u.status === 'success' ? 'mg-ok' : 'mg-muted');
    const msg = u.message || '点击「检查更新」获取 GitHub 最新版本（首屏不会自动外连打扰）。';
    const notes = u.release_notes || '';

    pane.innerHTML =
      `<div class="ov-drawer-card">` +
        `<div class="ov-drawer-card-title">` +
          `<span>软件更新</span>` +
          `<span class="mg-badge ${available ? 'is-primary' : 'is-muted'}">${available ? ('新版本 v' + MG.esc(latest)) : ('当前 v' + MG.esc(curVer))}</span>` +
        `</div>` +
        `<div class="mg-small mg-soft">当前版本：<strong class="mg-mono">v${MG.esc(curVer)}</strong>` +
          (latest ? ` · 最新版本：<strong class="mg-mono">v${MG.esc(latest)}</strong>` : '') +
        `</div>` +
        `<div class="mg-small ${msgCls}">${MG.esc(msg)}</div>` +
        `<div class="mg-progress"><span class="mg-progress-bar ${barCls}" style="width:${pct}%"></span></div>` +
        (available && notes
          ? `<div><div class="mg-xs mg-muted" style="margin-bottom:4px">${MG.esc(u.release_title || ('v' + latest + ' 更新说明'))}</div>` +
            `<pre class="mg-code is-wrap" style="max-height:200px">${MG.esc(notes)}</pre></div>`
          : '') +
        `<div class="mg-btn-group">` +
          `<button type="button" id="ov-upd-check" class="mg-btn mg-btn-secondary" ${running ? 'disabled' : ''}>${running ? '更新进行中...' : '检查更新'}</button>` +
          (available
            ? `<button type="button" id="ov-upd-install" class="mg-btn mg-btn-primary" ${running ? 'disabled' : ''}>确认并安装 v${MG.esc(latest)}</button>`
            : '') +
        `</div>` +
      `</div>` +
      `<details class="ov-danger-details">` +
        `<summary><span>危险操作：卸载 MiniGate</span><span class="mg-xs">展开 ▾</span></summary>` +
        `<div class="ov-danger-details-body">` +
          `<div class="mg-small mg-soft">卸载将停止动态 DNS、SSL 证书续期、反向代理和登录防护，并移除程序及 LuCI 界面。默认保留配置与证书，便于日后重装。</div>` +
          (state.status && state.status.is_public_access
            ? `<div class="mg-alert is-err"><div class="mg-alert-body"><strong>公网访问高危警告：</strong>当前正通过公网访问路由器，卸载后公网反代入口将立即中断！</div></div>`
            : '') +
          `<div><button type="button" id="ov-uninstall-btn" class="mg-btn mg-btn-danger-outline" ${running ? 'disabled' : ''}>卸载 MiniGate...</button></div>` +
        `</div>` +
      `</details>`;

    const checkBtn = pane.querySelector('#ov-upd-check');
    if (checkBtn) {
      checkBtn.addEventListener('click', handleCheckUpdate);
    }
    const installBtn = pane.querySelector('#ov-upd-install');
    if (installBtn) {
      installBtn.addEventListener('click', () => handleConfirmInstallUpdate(u));
    }
    const uninstallBtn = pane.querySelector('#ov-uninstall-btn');
    if (uninstallBtn) {
      uninstallBtn.addEventListener('click', handleUninstall);
    }
  }

  async function handleCheckUpdate() {
    const btn = state.drawer && state.drawer.q('#ov-upd-check');
    if (btn) { btn.disabled = true; btn.textContent = '检查中...'; }
    let res = await MG.post('update_check', {}, { timeout: 20000 });
    if (res && (res._status === 404 || res._status === 405)) {
      res = await MG.get('update_check', null, { timeout: 20000 });
    }
    if (res && !res._networkError) {
      state.updateState = res;
      syncUpdateBadge(res);
      renderUpdatePane();
      if (res.available) MG.toast('info', `发现新版本 v${res.latest}`);
      else if (res.success === false) MG.toast('warn', res.message || '检查更新失败');
      else MG.toast('ok', res.message || '当前已是最新版本');
    } else {
      if (btn) { btn.disabled = false; btn.textContent = '检查更新'; }
      MG.toast('err', (res && res.message) || '检查更新失败，请确认路由器可访问 GitHub');
    }
  }

  async function handleConfirmInstallUpdate(u) {
    if (!u || !u.available || !u.latest) return;
    const notesText = u.release_notes || 'GitHub Release 未提供本次更新说明。';
    const bodyHtml =
      `<div class="mg-stack">` +
        `<div class="mg-small">目标版本：<strong class="mg-mono">v${MG.esc(u.latest)}</strong>（当前 v${MG.esc(u.current || window.MG_VERSION || '--')}）</div>` +
        `<pre class="mg-code is-wrap" style="max-height:240px">${MG.esc(notesText)}</pre>` +
        `<div class="mg-hint">更新过程会自动备份现有程序并在失败时回滚；期间反代与 LuCI 可能短暂重启。</div>` +
      `</div>`;

    const ok = await MG.confirm({
      title: u.release_title || `确认更新到 v${u.latest}`,
      size: 'md',
      html: bodyHtml,
      confirmText: `确认更新到 v${u.latest}`,
      cancelText: '取消'
    });
    if (!ok) return;

    let res = await MG.post('update_install', { version: u.latest }, { timeout: 20000 });
    if (res && res._status === 404) {
      res = await MG.post('update_apply', { version: u.latest }, { rawForm: true, timeout: 20000 });
    }
    if (!res || res.success === false || res._networkError) {
      MG.toast('err', (res && res.message) || '无法启动更新任务');
      return;
    }

    state.updateStarted = true;
    MG.toast('info', res.message || '更新任务已启动，正在跟踪进度...');
    clearTimeout(state.updatePollTimer);
    state.updatePollTimer = setTimeout(() => loadCachedUpdateStatus(true), 800);
  }

  async function handleUninstall() {
    const isPub = !!(state.status && state.status.is_public_access);
    const res = await MG.confirm({
      title: '确认卸载 MiniGate',
      danger: true,
      warning: isPub
        ? '⚠ 公网高危预警：你当前正在通过公网访问，卸载将立即停止反向代理并断开当前连接，无法远程恢复！'
        : '卸载将停止所有 MiniGate 服务（DDNS、证书续期、反代、登录防护）并移除程序文件。',
      message: '请确认你确实需要卸载 MiniGate：',
      checkbox: {
        label: '同时彻底清除所有配置、SSL 证书、封禁记录与日志',
        checked: false,
        detail: '默认保留 /etc/config/minigate 与 /etc/minigate 数据，方便日后重装恢复。',
        checkedDetail: '危险：勾选后将永久删除全部配置与证书文件，无法恢复！',
        checkedConfirmText: '确认彻底清除并卸载'
      },
      requireInput: {
        match: 'uninstall-minigate',
        label: '请输入 "uninstall-minigate" 以完成二次确认',
        placeholder: 'uninstall-minigate'
      },
      confirmText: '确认卸载（保留数据）',
      cancelText: '取消'
    });
    if (!res || !res.ok) return;

    const purgeVal = res.checked ? '1' : '0';
    const apiRes = await MG.post('uninstall', { confirm: 'uninstall-minigate', purge: purgeVal }, { timeout: 15000 });
    if (!apiRes || apiRes.success === false || apiRes._networkError) {
      MG.toast('err', (apiRes && apiRes.message) || '启动卸载任务失败');
      return;
    }

    MG.toast('warn', '卸载任务已启动，即将返回服务列表...', 5000);
    if (state.drawer) state.drawer.close();
    setTimeout(() => { window.location.href = SERVICES_URL; }, 3200);
  }

  /* ============== 9. Events & Polling Lifecycle ============== */

  function bindEvents() {
    const sw = document.getElementById('ov-global-switch');
    if (sw) {
      sw.addEventListener('change', () => handleGlobalToggle(sw.checked));
    }

    const verBadge = document.getElementById('ov-ver-badge');
    if (verBadge) verBadge.addEventListener('click', () => openMaintenanceDrawer('update'));

    const btnDiag = document.getElementById('ov-btn-diag');
    if (btnDiag) btnDiag.addEventListener('click', () => openMaintenanceDrawer('diag'));

    const btnMaint = document.getElementById('ov-btn-maint');
    if (btnMaint) btnMaint.addEventListener('click', () => openMaintenanceDrawer('diag'));

    const hideGuide = document.getElementById('ov-hide-guide');
    if (hideGuide) {
      hideGuide.addEventListener('click', () => {
        setGuideHidden(true);
        if (state.status) renderOnboarding(state.status);
      });
    }

    const showGuide = document.getElementById('ov-show-guide');
    if (showGuide) {
      showGuide.addEventListener('click', () => {
        setGuideHidden(false);
        if (state.status) renderOnboarding(state.status);
      });
    }

    const ddnsSync = document.getElementById('ov-ddns-sync');
    if (ddnsSync) ddnsSync.addEventListener('click', triggerDdnsSyncAll);

    // Delegated click for alerts, proxy copy buttons, visitor ban buttons
    const app = document.getElementById('ov-app');
    if (app) {
      app.addEventListener('click', e => {
        const enableBtn = e.target.closest('[data-ov-act="enable-master"]');
        if (enableBtn) {
          handleGlobalToggle(true);
          return;
        }
        const copyBtn = e.target.closest('[data-copy-url]');
        if (copyBtn) {
          const url = copyBtn.getAttribute('data-copy-url');
          if (url) MG.copy(url, `已复制 ${url}`);
          return;
        }
        const banBtn = e.target.closest('[data-ov-ban]');
        if (banBtn) {
          quickBanVisitor(banBtn.getAttribute('data-ov-ban'));
        }
      });
    }

    const pills = document.getElementById('ov-vis-result-pills');
    if (pills) {
      pills.addEventListener('click', e => {
        const btn = e.target.closest('[data-result]');
        if (!btn) return;
        state.visResult = btn.getAttribute('data-result') || 'all';
        pills.querySelectorAll('.mg-pill').forEach(p => {
          p.classList.toggle('is-active', p === btn);
        });
        renderVisitors();
      });
    }

    const domSel = document.getElementById('ov-vis-domain');
    if (domSel) {
      domSel.addEventListener('change', () => {
        state.visDomain = domSel.value || 'all';
        renderVisitors();
      });
    }

    const visRef = document.getElementById('ov-vis-refresh');
    if (visRef) visRef.addEventListener('click', () => loadStatus());
  }

  const POLL_INTERVAL_MS = 15000;

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function schedulePolling() {
    stopPolling();
    if (document.hidden) return;
    state.pollTimer = setInterval(() => {
      if (!document.hidden) loadStatus();
    }, POLL_INTERVAL_MS);
  }

  function startPolling() {
    schedulePolling();
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        stopPolling();
      } else {
        loadStatus();
        schedulePolling();
      }
    });
  }

  initStaticLinks();
  bindEvents();
  loadStatus();
  loadCachedUpdateStatus(false);
  startPolling();
})();
