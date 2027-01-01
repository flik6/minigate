(function () {
  'use strict';

  const BASE = String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '');
  const PRIVATE_CIDRS = [
    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
    '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'
  ];

  const state = {
    data: null,
    loading: false,
    saving: false,
    configHydrated: false,
    activeTab: 'records',
    sourceFilter: '',
    searchQuery: '',
    page: 1,
    limit: 20,
    selectedIps: new Set(),
    bannedGeoTask: null,
    failingGeoTask: null,
    pollTimer: null
  };

  function setActiveTab(tab) {
    const next = (tab === 'policy' || tab === 'whitelist') ? tab : 'records';
    state.activeTab = next;
    document.querySelectorAll('#lg-tabs [data-lg-tab]').forEach(btn => {
      const active = btn.getAttribute('data-lg-tab') === next;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    const panes = { records: 'lg-pane-records', policy: 'lg-pane-policy', whitelist: 'lg-pane-whitelist' };
    Object.keys(panes).forEach(k => {
      const el = document.getElementById(panes[k]);
      if (el) el.hidden = k !== next;
    });
  }

  function tabUrl(path) {
    return BASE + '/' + String(path || '').replace(/^\/+/, '');
  }

  function isTruthy(v) {
    return v === true || v === 1 || v === '1' || v === 'true';
  }

  function looksLikeIpQuery(q) {
    return /^[0-9a-fA-F.:/\-]+$/.test(q);
  }

  function sourceBadgeHtml(src) {
    const s = String(src || '').toLowerCase();
    if (s === 'ssh') return '<span class="mg-badge is-warn">SSH</span>';
    if (s === 'luci') return '<span class="mg-badge is-primary">LuCI</span>';
    if (s === 'manual') return '<span class="mg-badge is-info">手动</span>';
    return '<span class="mg-badge is-muted">未记录</span>';
  }

  function initStatic() {
    const link = document.getElementById('lg-notifier-link');
    if (link) link.href = tabUrl('provider');

    const privEl = document.getElementById('lg-private-nets');
    if (privEl) {
      privEl.innerHTML = PRIVATE_CIDRS.map(c => `<span class="mg-ip">${MG.esc(c)}</span>`).join('');
    }
  }

  /* ============== 1. Config Form Hydration & Instant Save ============== */

  function isEditingPolicy() {
    const panel = document.getElementById('lg-policy-panel');
    const active = document.activeElement;
    return !!(panel && active && panel.contains(active) && (active.tagName === 'INPUT' || active.tagName === 'SELECT'));
  }

  function syncChipActive(containerId, val) {
    const box = document.getElementById(containerId);
    if (!box) return;
    box.querySelectorAll('.mg-chip').forEach(c => {
      c.classList.toggle('is-active', String(c.getAttribute('data-val')) === String(val));
    });
  }

  function hydrateConfig(cfg, force) {
    if (!cfg) return;
    if (!force && state.configHydrated && isEditingPolicy()) return;
    state.configHydrated = true;

    const enabled = isTruthy(cfg.enabled);
    const sshEnabled = cfg.ssh_enabled === undefined ? true : isTruthy(cfg.ssh_enabled);
    const luciEnabled = cfg.luci_enabled === undefined ? true : isTruthy(cfg.luci_enabled);
    const defTh = Number(cfg.threshold) || 3;
    const sshTh = Number(cfg.ssh_threshold) || defTh;
    const luciTh = Number(cfg.luci_threshold) || defTh;
    const winSec = Number(cfg.window) || 600;
    const banSec = Number(cfg.bantime) || 43200;
    const recidive = isTruthy(cfg.recidive_enabled);
    const notifyOn = isTruthy(cfg.notify_enabled);
    const notifyWin = cfg.notify_window !== undefined ? Number(cfg.notify_window) : 300;

    document.getElementById('lg-enabled').checked = enabled;
    document.getElementById('lg-ssh-enabled').checked = sshEnabled;
    document.getElementById('lg-luci-enabled').checked = luciEnabled;
    document.getElementById('lg-ssh-threshold').value = sshTh;
    document.getElementById('lg-luci-threshold').value = luciTh;
    document.getElementById('lg-window').value = winSec;
    document.getElementById('lg-bantime').value = banSec;
    document.getElementById('lg-recidive').checked = recidive;
    document.getElementById('lg-notify-enabled').checked = notifyOn;
    document.getElementById('lg-notify-window').value = Number.isFinite(notifyWin) ? notifyWin : 300;

    syncChipActive('lg-window-chips', winSec);
    syncChipActive('lg-bantime-chips', banSec);
    updateMasterControlVisual(enabled);
  }

  function updateMasterControlVisual(enabled) {
    const ctl = document.getElementById('lg-master-ctl');
    const lbl = document.getElementById('lg-enabled-label');
    if (ctl) {
      ctl.classList.toggle('is-on', enabled);
      ctl.classList.toggle('is-off', !enabled);
    }
    if (lbl) lbl.textContent = enabled ? '已开启' : '已关闭';
  }

  function collectPolicyPayload() {
    const sshTh = Math.max(1, Math.min(100, parseInt(document.getElementById('lg-ssh-threshold').value, 10) || 3));
    const luciTh = Math.max(1, Math.min(100, parseInt(document.getElementById('lg-luci-threshold').value, 10) || 3));
    const winSec = Math.max(30, Math.min(86400, parseInt(document.getElementById('lg-window').value, 10) || 600));
    const banSec = Math.max(60, Math.min(2592000, parseInt(document.getElementById('lg-bantime').value, 10) || 43200));
    const notifyWin = Math.max(0, Math.min(86400, parseInt(document.getElementById('lg-notify-window').value, 10) || 0));
    const existingWl = MG.list(state.data && state.data.config && state.data.config.whitelist);

    return {
      enabled: document.getElementById('lg-enabled').checked ? 1 : 0,
      ssh_enabled: document.getElementById('lg-ssh-enabled').checked ? 1 : 0,
      luci_enabled: document.getElementById('lg-luci-enabled').checked ? 1 : 0,
      threshold: Math.min(sshTh, luciTh),
      ssh_threshold: sshTh,
      luci_threshold: luciTh,
      window: winSec,
      bantime: banSec,
      recidive_enabled: document.getElementById('lg-recidive').checked ? 1 : 0,
      notify_enabled: document.getElementById('lg-notify-enabled').checked ? 1 : 0,
      notify_window: notifyWin,
      whitelist: existingWl
    };
  }

  function setSaveBadge(tone, text) {
    const el = document.getElementById('lg-save-state');
    if (!el) return;
    el.className = 'mg-badge is-' + tone;
    el.textContent = text;
  }

  async function savePolicy(silentToast) {
    if (state.saving) return;
    const payload = collectPolicyPayload();
    updateMasterControlVisual(payload.enabled === 1);
    syncChipActive('lg-window-chips', payload.window);
    syncChipActive('lg-bantime-chips', payload.bantime);

    state.saving = true;
    setSaveBadge('info', '正在保存…');
    const res = await MG.post('lg_save', payload, { timeout: 15000 });
    state.saving = false;

    if (res && res.success !== false && !res._networkError) {
      setSaveBadge('ok', '已生效');
      if (!silentToast) MG.toast('ok', res.message || '策略已保存');
      loadStatus(true);
    } else {
      setSaveBadge('err', '保存失败');
      MG.toast('err', (res && res.message) || '保存防护策略失败');
    }
  }

  const debouncedSavePolicy = MG.debounce(() => savePolicy(false), 600);

  /* ============== 2. Render Summary, Whitelist, Banned, Failing ============== */

  function renderSummary(d) {
    const enabled = isTruthy(d.enabled || (d.config && d.config.enabled));
    const running = !!d.running;
    const badge = document.getElementById('lg-run-badge');
    const sumEl = document.getElementById('lg-summary');

    let level = '';
    let text = '已停用';
    if (enabled && running) { level = 'ok'; text = '运行中'; }
    else if (enabled && !running) { level = 'err'; text = '进程未运行'; }

    if (badge) badge.innerHTML = MG.statusDot(level, text);

    const cfg = d.config || {};
    const bannedTotal = Number(d.banned_total !== undefined ? d.banned_total : MG.list(d.banned).length) || 0;
    const failingList = MG.list(d.failing);
    const parts = [];
    if (cfg.ssh_enabled === undefined || isTruthy(cfg.ssh_enabled)) parts.push(`SSH ≥${cfg.ssh_threshold || cfg.threshold || 3}`);
    if (cfg.luci_enabled === undefined || isTruthy(cfg.luci_enabled)) parts.push(`LuCI ≥${cfg.luci_threshold || cfg.threshold || 3}`);
    parts.push(`封禁 ${MG.fmtDuration(cfg.bantime || 43200)}`);
    if (isTruthy(cfg.recidive_enabled)) parts.push('递进封禁');
    if (failingList.length) parts.push(`${failingList.length} 个观察中`);

    if (sumEl) sumEl.textContent = parts.join(' · ');

    const tabBanCnt = document.getElementById('lg-tab-banned-count');
    if (tabBanCnt) tabBanCnt.textContent = String(bannedTotal);
    const banBadge = document.getElementById('lg-banned-badge');
    if (banBadge) banBadge.textContent = String(bannedTotal);
    const failBadge = document.getElementById('lg-failing-badge');
    if (failBadge) failBadge.textContent = String(failingList.length);
    const failPanel = document.getElementById('lg-failing-panel');
    if (failPanel) failPanel.hidden = failingList.length === 0;

    const flushBtn = document.getElementById('lg-flush-btn');
    if (flushBtn) flushBtn.disabled = bannedTotal === 0;
  }

  function renderWhitelist(d) {
    const clientIp = d.client_ip || window.MG_CLIENT_IP || '';
    const whitelisted = !!d.client_whitelisted || MG.geo.isPrivate(clientIp);

    // Top lockout warning (only shown when accessing from non-whitelisted public IP)
    const lockout = document.getElementById('lg-lockout-alert');
    if (lockout) {
      if (!whitelisted && clientIp) {
        lockout.hidden = false;
        lockout.innerHTML =
          `<div class="mg-alert is-warn">` +
            `<div class="mg-alert-body">` +
              `<div class="mg-alert-title">当前访问 IP <span class="mg-ip">${MG.esc(clientIp)}</span> 未在白名单中</div>` +
            `</div>` +
            `<div class="mg-alert-actions"><button type="button" class="mg-btn mg-btn-primary mg-btn-xs" id="lg-top-add-self">加入白名单</button></div>` +
          `</div>`;
        const topBtn = lockout.querySelector('#lg-top-add-self');
        if (topBtn) topBtn.addEventListener('click', () => addWhitelistCidr(clientIp));
      } else {
        lockout.hidden = true;
        lockout.innerHTML = '';
      }
    }

    const banner = document.getElementById('lg-self-banner');
    if (banner) {
      if (whitelisted) {
        banner.className = 'mg-alert is-ok';
        banner.innerHTML =
          `<div class="mg-alert-body">` +
            `<div class="mg-alert-title">当前客户端 IP：<span class="mg-ip">${MG.esc(clientIp || '未知')}</span> <span class="mg-badge is-ok" style="margin-left:6px">已受保护</span></div>` +
          `</div>`;
      } else {
        banner.className = 'mg-alert is-warn';
        banner.innerHTML =
          `<div class="mg-alert-body">` +
            `<div class="mg-alert-title">当前客户端 IP：<span class="mg-ip">${MG.esc(clientIp || '未知')}</span> <span class="mg-badge is-warn" style="margin-left:6px">未加白</span></div>` +
          `</div>` +
          (clientIp
            ? `<div class="mg-alert-actions"><button type="button" class="mg-btn mg-btn-primary mg-btn-sm" id="lg-add-self-wl">加入白名单</button></div>`
            : '');
        const selfBtn = banner.querySelector('#lg-add-self-wl');
        if (selfBtn) selfBtn.addEventListener('click', () => addWhitelistCidr(clientIp));
      }
    }

    const lan6El = document.getElementById('lg-lan6-nets');
    const lan6List = MG.list(d.lan6_nets);
    if (lan6El) {
      lan6El.innerHTML = lan6List.length
        ? lan6List.map(net => `<span class="mg-ip">${MG.esc(net)}</span>`).join('')
        : '<span class="mg-xs mg-muted">未探测到局域网 IPv6 前缀</span>';
    }

    const wl = MG.list(d.config && d.config.whitelist);
    const wlCount = document.getElementById('lg-wl-count');
    if (wlCount) wlCount.textContent = String(wl.length);
    const tabWlCnt = document.getElementById('lg-tab-wl-count');
    if (tabWlCnt) tabWlCnt.textContent = String(wl.length);

    const chipsEl = document.getElementById('lg-wl-chips');
    if (chipsEl) {
      if (!wl.length) {
        chipsEl.innerHTML = '<span class="mg-xs mg-muted">暂无自定义白名单</span>';
      } else {
        chipsEl.innerHTML = wl.map(cidr =>
          `<span class="mg-chip is-active">` +
            `<span class="mg-mono">${MG.esc(cidr)}</span>` +
            `<button type="button" class="mg-chip-remove" data-wl-rm="${MG.esc(cidr)}" aria-label="移除 ${MG.esc(cidr)}">&times;</button>` +
          `</span>`
        ).join('');
      }
    }
  }

  function syncBulkBar() {
    const bar = document.getElementById('lg-bulk-bar');
    const cnt = document.getElementById('lg-bulk-count');
    const n = state.selectedIps.size;
    if (bar) bar.hidden = n === 0;
    if (cnt) cnt.textContent = String(n);
  }

  function renderBannedTable(d) {
    const wrap = document.getElementById('lg-banned-wrap');
    if (!wrap) return;

    if (state.bannedGeoTask && typeof state.bannedGeoTask.cancel === 'function') {
      state.bannedGeoTask.cancel();
      state.bannedGeoTask = null;
    }

    let items = MG.list(d.banned);
    const rawQ = state.searchQuery.trim().toLowerCase();

    // If search query is non-IP text (e.g. geo province/country or note), apply client-side filter
    if (rawQ && !looksLikeIpQuery(rawQ)) {
      items = items.filter(it => {
        const geo = (MG.geo.getCached(it.ip) || '').toLowerCase();
        const note = String(it.note || '').toLowerCase();
        const ip = String(it.ip || '').toLowerCase();
        return ip.includes(rawQ) || geo.includes(rawQ) || note.includes(rawQ);
      });
    }

    // Keep pagination info updated
    const page = Number(d.banned_page) || state.page;
    const pages = Math.max(1, Number(d.banned_pages) || 1);
    const total = Number(d.banned_total !== undefined ? d.banned_total : items.length) || 0;
    state.page = Math.min(page, pages);

    document.getElementById('lg-page-info').textContent = `第 ${state.page} / ${pages} 页（共 ${total} 条）`;
    document.getElementById('lg-prev-page').disabled = state.page <= 1;
    document.getElementById('lg-next-page').disabled = state.page >= pages;

    // Prune selectedIps no longer present in visible items
    const visibleSet = new Set(items.map(it => it.ip));
    Array.from(state.selectedIps).forEach(ip => {
      if (!visibleSet.has(ip)) state.selectedIps.delete(ip);
    });
    syncBulkBar();

    if (!items.length) {
      wrap.innerHTML =
        `<div class="mg-empty">` +
          `<div class="mg-empty-title">${rawQ || state.sourceFilter ? '没有匹配的已封禁 IP' : '当前没有被封禁的 IP'}</div>` +
          `<div class="mg-empty-desc">${rawQ || state.sourceFilter ? '尝试清除搜索关键字或切换来源筛选。' : '当外部攻击源触发登录失败阈值或手动添加后，将展示在此列表。'}</div>` +
        `</div>`;
      return;
    }

    const allSelected = items.length > 0 && items.every(it => state.selectedIps.has(it.ip));

    const rowsHtml = items.map(it => {
      const ip = it.ip || '';
      const src = it.source || it.kind || '';
      const checked = state.selectedIps.has(ip) ? 'checked' : '';
      const cachedGeo = MG.geo.getCached(ip);
      const geoText = cachedGeo || (MG.geo.isPrivate(ip) ? '局域网/私网' : '查询中...');
      const remText = it.remaining !== undefined ? MG.fmtDuration(it.remaining) : '--';
      const expText = it.expire_at ? MG.fmtTime(it.expire_at) : '';
      const logUrl = tabUrl('log') + '?source=login_guard&q=' + encodeURIComponent(ip);

      return (
        `<tr>` +
          `<td class="mg-col-check"><input type="checkbox" data-ban-chk="${MG.esc(ip)}" ${checked} aria-label="选择 ${MG.esc(ip)}" /></td>` +
          `<td data-label="IP 地址" class="mg-col-primary"><span class="mg-ip is-err">${MG.esc(ip)}</span></td>` +
          `<td data-label="来源">${sourceBadgeHtml(src)}</td>` +
          `<td data-label="归属地"><span class="mg-small mg-soft" data-geo-ip="${MG.esc(ip)}">${MG.esc(geoText)}</span></td>` +
          `<td data-label="剩余时间">` +
            `<div class="mg-mono mg-bold mg-small">${MG.esc(remText)}</div>` +
            (expText ? `<div class="mg-xs mg-muted">到期 ${MG.esc(expText)}</div>` : '') +
          `</td>` +
          `<td data-label="备注"><span class="mg-small mg-muted">${MG.esc(it.note || '--')}</span></td>` +
          `<td data-label="操作" class="mg-col-actions">` +
            `<div class="mg-btn-group">` +
              `<button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-act="unban" data-ip="${MG.esc(ip)}">解封</button>` +
              `<button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-act="unban-wl" data-ip="${MG.esc(ip)}">解封并加白</button>` +
              `<a class="mg-btn mg-btn-ghost mg-btn-xs" href="${MG.esc(logUrl)}">查日志</a>` +
            `</div>` +
          `</td>` +
        `</tr>`
      );
    }).join('');

    wrap.innerHTML =
      `<table class="mg-table">` +
        `<thead><tr>` +
          `<th class="mg-col-check"><input type="checkbox" id="lg-chk-all" ${allSelected ? 'checked' : ''} aria-label="全选当前页" /></th>` +
          `<th>IP 地址</th><th>来源</th><th>归属地</th><th>剩余时间</th><th>备注</th><th class="mg-col-actions">操作</th>` +
        `</tr></thead>` +
        `<tbody>${rowsHtml}</tbody>` +
      `</table>`;

    state.bannedGeoTask = MG.geo.fill(wrap);
  }

  function renderFailingTable(d) {
    const wrap = document.getElementById('lg-failing-wrap');
    if (!wrap) return;

    if (state.failingGeoTask && typeof state.failingGeoTask.cancel === 'function') {
      state.failingGeoTask.cancel();
      state.failingGeoTask = null;
    }

    const items = MG.list(d.failing);
    if (!items.length) {
      wrap.innerHTML =
        `<div class="mg-empty">` +
          `<div class="mg-empty-desc">当前没有正在计数的异常登录来源。</div>` +
        `</div>`;
      return;
    }

    const cfg = d.config || {};
    const defTh = Number(cfg.threshold) || 3;
    const sshTh = Number(cfg.ssh_threshold) || defTh;
    const luciTh = Number(cfg.luci_threshold) || defTh;

    const rowsHtml = items.map(it => {
      const ip = it.ip || '';
      const src = String(it.source || it.kind || '').toLowerCase();
      const th = src === 'ssh' ? sshTh : (src === 'luci' ? luciTh : defTh);
      const count = Number(it.count) || 0;
      const pct = Math.max(8, Math.min(100, Math.round((count / Math.max(1, th)) * 100)));
      const cachedGeo = MG.geo.getCached(ip);
      const geoText = cachedGeo || (MG.geo.isPrivate(ip) ? '局域网/私网' : '查询中...');
      const remText = it.remaining !== undefined ? MG.fmtDuration(it.remaining) : '--';

      return (
        `<tr>` +
          `<td data-label="IP 地址" class="mg-col-primary"><span class="mg-ip">${MG.esc(ip)}</span></td>` +
          `<td data-label="来源">${sourceBadgeHtml(src)}</td>` +
          `<td data-label="失败次数 / 阈值">` +
            `<div class="lg-count-meter">` +
              `<span class="mg-mono mg-bold ${count >= th - 1 ? 'mg-err' : 'mg-warn'}">${count} / ${th}</span>` +
              `<span class="mg-progress mg-progress-sm lg-mini-bar"><span class="mg-progress-bar ${count >= th - 1 ? 'is-err' : 'is-warn'}" style="width:${pct}%"></span></span>` +
            `</div>` +
          `</td>` +
          `<td data-label="归属地"><span class="mg-small mg-soft" data-geo-ip="${MG.esc(ip)}">${MG.esc(geoText)}</span></td>` +
          `<td data-label="剩余窗口" class="mg-mono mg-small mg-muted">${MG.esc(remText)}</td>` +
          `<td data-label="操作" class="mg-col-actions">` +
            `<div class="mg-btn-group">` +
              `<button type="button" class="mg-btn mg-btn-danger-outline mg-btn-xs" data-fail-act="ban" data-ip="${MG.esc(ip)}">立即封禁</button>` +
              `<button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-fail-act="reset" data-ip="${MG.esc(ip)}">清除计数</button>` +
              `<button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-fail-act="wl" data-ip="${MG.esc(ip)}">加白名单</button>` +
            `</div>` +
          `</td>` +
        `</tr>`
      );
    }).join('');

    wrap.innerHTML =
      `<table class="mg-table">` +
        `<thead><tr><th>IP 地址</th><th>来源</th><th>失败次数 / 阈值</th><th>归属地</th><th>剩余窗口时间</th><th class="mg-col-actions">操作</th></tr></thead>` +
        `<tbody>${rowsHtml}</tbody>` +
      `</table>`;

    state.failingGeoTask = MG.geo.fill(wrap);
  }

  /* ============== 3. API Actions ============== */

  async function loadStatus(forceConfig) {
    if (state.loading) return;
    state.loading = true;
    try {
      const q = state.searchQuery.trim();
      const params = {
        q: q && looksLikeIpQuery(q) ? q : '',
        source: state.sourceFilter,
        page: state.page,
        limit: state.limit
      };
      const res = await MG.get('lg_status', params, {
        arrayFields: ['lan6_nets', 'banned', 'failing']
      });
      if (!res || res._networkError || res._ok === false) {
        if (!state.data) {
          MG.toast('err', (res && res.message) || '读取登录防护状态失败');
        }
        return;
      }
      if (res.config && res.config.whitelist !== undefined) {
        res.config.whitelist = MG.list(res.config.whitelist);
      }
      state.data = res;
      hydrateConfig(res.config, !!forceConfig);
      renderSummary(res);
      renderWhitelist(res);
      renderBannedTable(res);
      renderFailingTable(res);
    } finally {
      state.loading = false;
    }
  }

  async function addWhitelistCidr(cidr) {
    const val = String(cidr || '').trim();
    if (!val) {
      MG.toast('warn', '请输入要加入白名单的 IP 或 CIDR');
      return false;
    }
    const res = await MG.post('lg_whitelist_add', { cidr: val });
    if (res && res.success !== false && !res._networkError) {
      MG.toast('ok', res.message || `已将 ${val} 加入白名单`);
      const input = document.getElementById('lg-wl-input');
      if (input && input.value.trim() === val) input.value = '';
      await loadStatus(true);
      return true;
    }
    MG.toast('err', (res && res.message) || `添加白名单 ${val} 失败`);
    return false;
  }

  async function removeWhitelistCidr(cidr) {
    if (!cidr) return;
    const selfIp = (state.data && state.data.client_ip) || window.MG_CLIENT_IP || '';
    const ok = await MG.confirm({
      title: '移除白名单条目',
      danger: selfIp && (cidr === selfIp || cidr.startsWith(selfIp + '/')),
      warning: selfIp && (cidr === selfIp || cidr.startsWith(selfIp + '/'))
        ? `警告：${cidr} 可能正在保护你当前的客户端 IP（${selfIp}），移除后输错密码可能触发封禁。`
        : undefined,
      message: `确认从白名单移除 ${cidr} 吗？`,
      confirmText: '确认移除',
      cancelText: '取消'
    });
    if (!ok) return;

    const res = await MG.post('lg_whitelist_remove', { cidr });
    if (res && res.success !== false && !res._networkError) {
      MG.toast('ok', res.message || `已移除白名单 ${cidr}`);
      loadStatus(true);
    } else {
      MG.toast('err', (res && res.message) || '移除白名单失败');
    }
  }

  function openManualBanModal(prefillIp) {
    let selectedDuration = 43200;
    const selfIp = (state.data && state.data.client_ip) || window.MG_CLIENT_IP || '';

    const bodyHtml =
      `<div class="mg-stack">` +
        `<div class="mg-field">` +
          `<label class="mg-label" for="lg-m-ip">目标 IP 地址 <span class="is-req">*</span></label>` +
          `<input type="text" id="lg-m-ip" class="mg-input mg-input-full mg-mono" placeholder="输入 IPv4 或 IPv6，例如 203.0.113.88 或 2001:db8::1" value="${MG.esc(prefillIp || '')}" />` +
          `<div id="lg-m-ip-warn" class="mg-field-error" hidden></div>` +
        `</div>` +
        `<div class="mg-field">` +
          `<label class="mg-label">封禁时长</label>` +
          `<div class="mg-chips" id="lg-m-dur-chips">` +
            `<button type="button" class="mg-chip" data-dur="3600">1h</button>` +
            `<button type="button" class="mg-chip is-active" data-dur="43200">12h</button>` +
            `<button type="button" class="mg-chip" data-dur="86400">24h</button>` +
            `<button type="button" class="mg-chip" data-dur="604800">7d</button>` +
            `<button type="button" class="mg-chip" data-dur="custom">自定义</button>` +
          `</div>` +
          `<div id="lg-m-custom-wrap" class="mg-row" style="margin-top:6px" hidden>` +
            `<input type="number" id="lg-m-custom-sec" class="mg-input" style="width:140px" min="60" max="2592000" value="43200" />` +
            `<span class="mg-xs mg-muted">秒（60 秒 – 30 天）</span>` +
          `</div>` +
        `</div>` +
        `<div class="mg-field">` +
          `<label class="mg-label" for="lg-m-note">备注（可选）</label>` +
          `<input type="text" id="lg-m-note" class="mg-input mg-input-full" maxlength="160" placeholder="例如：持续扫描 SSH 端口" />` +
        `</div>` +
      `</div>`;

    const m = MG.modal({
      title: '手动封禁 IP',
      subtitle: '立即加入防火墙黑名单集合，后端自动校验防自封保护',
      size: 'sm',
      body: bodyHtml,
      footer: [
        { label: '取消', cls: 'mg-btn-secondary' },
        {
          id: 'lg-m-submit',
          label: '立即封禁',
          danger: true,
          onClick: async (inst, btn) => {
            const ip = (inst.q('#lg-m-ip').value || '').trim();
            const note = (inst.q('#lg-m-note').value || '').trim();
            const isCustom = selectedDuration === 'custom';
            const dur = isCustom
              ? (parseInt(inst.q('#lg-m-custom-sec').value, 10) || 43200)
              : selectedDuration;
            if (!ip) {
              inst.setStatus('请输入有效的 IPv4 或 IPv6 地址', 'err');
              inst.q('#lg-m-ip').focus();
              return;
            }
            if (dur < 60 || dur > 2592000) {
              inst.setStatus('封禁时长需在 60 秒至 30 天之间', 'err');
              return;
            }
            btn.disabled = true;
            btn.textContent = '封禁中...';
            inst.setStatus('正在写入防火墙规则...', 'info');
            const res = await MG.post('lg_ban', { ip, duration: dur, note });
            if (res && res.success !== false && !res._networkError) {
              inst.close();
              MG.toast('ok', res.message || `已封禁 ${ip}（${MG.fmtDuration(dur)}）`);
              loadStatus(false);
            } else {
              btn.disabled = false;
              btn.textContent = '立即封禁';
              inst.setStatus((res && res.message) || '封禁失败，请检查 IP 格式或白名单状态', 'err');
            }
          }
        }
      ]
    });

    const ipInput = m.q('#lg-m-ip');
    const warnEl = m.q('#lg-m-ip-warn');
    const checkIpWarn = () => {
      const v = ipInput.value.trim();
      if (v && selfIp && v === selfIp) {
        warnEl.hidden = false;
        warnEl.textContent = '警告：这是你当前的客户端 IP，后端会拒绝自封操作。';
      } else if (v && MG.geo.isPrivate(v)) {
        warnEl.hidden = false;
        warnEl.textContent = '提示：该 IP 属于私有局域网地址，默认受豁免保护。';
      } else {
        warnEl.hidden = true;
      }
    };
    ipInput.addEventListener('input', checkIpWarn);
    checkIpWarn();

    const chipsBox = m.q('#lg-m-dur-chips');
    const customWrap = m.q('#lg-m-custom-wrap');
    chipsBox.addEventListener('click', e => {
      const chip = e.target.closest('[data-dur]');
      if (!chip) return;
      const val = chip.getAttribute('data-dur');
      chipsBox.querySelectorAll('.mg-chip').forEach(c => c.classList.toggle('is-active', c === chip));
      if (val === 'custom') {
        selectedDuration = 'custom';
        customWrap.hidden = false;
        m.q('#lg-m-custom-sec').focus();
      } else {
        selectedDuration = parseInt(val, 10) || 43200;
        customWrap.hidden = true;
      }
    });
  }

  async function unbanIps(ips, alsoWhitelist) {
    const arr = Array.isArray(ips) ? ips.filter(Boolean) : [ips].filter(Boolean);
    if (!arr.length) return;

    if (alsoWhitelist && arr.length === 1) {
      const added = await addWhitelistCidr(arr[0]);
      if (!added) return;
    }

    const payload = arr.length === 1 ? { ip: arr[0] } : { ips: arr };
    const res = await MG.post('lg_unban', payload);
    if (res && res.success !== false && !res._networkError) {
      arr.forEach(ip => state.selectedIps.delete(ip));
      syncBulkBar();
      MG.toast('ok', res.message || (arr.length === 1 ? `已解封 ${arr[0]}` : `已批量解封 ${arr.length} 个 IP`));
      loadStatus(false);
    } else {
      MG.toast('err', (res && res.message) || '解封操作失败');
    }
  }

  async function flushAllBans() {
    const total = Number(state.data && state.data.banned_total) || 0;
    const ok = await MG.confirm({
      title: '清空全部已封禁 IP',
      danger: true,
      warning: `即将立即解除全部 ${total} 个被封禁 IP 的防火墙拦截，此操作不可撤销。`,
      message: '确认要清空登录防护黑名单吗？',
      confirmText: '确认清空',
      cancelText: '取消'
    });
    if (!ok) return;

    let res = await MG.post('lg_flush', {});
    if (res && res._status === 404) {
      const allIps = MG.list(state.data && state.data.banned).map(it => it.ip).filter(Boolean);
      if (allIps.length) res = await MG.post('lg_unban', { ips: allIps });
    }
    if (res && res.success !== false && !res._networkError) {
      state.selectedIps.clear();
      syncBulkBar();
      MG.toast('ok', res.message || '已清空全部封禁记录');
      loadStatus(false);
    } else {
      MG.toast('err', (res && res.message) || '清空封禁失败');
    }
  }

  async function resetFailingCount(ip) {
    if (!ip) return;
    const res = await MG.post('lg_reset_count', { ip });
    if (res && res.success !== false && !res._networkError) {
      MG.toast('ok', res.message || `已清除 ${ip} 的失败计数`);
      loadStatus(false);
    } else {
      MG.toast('err', (res && res.message) || '清除计数失败');
    }
  }

  /* ============== 4. Events & Polling ============== */

  function bindEvents() {
    document.querySelectorAll('#lg-tabs [data-lg-tab]').forEach(btn => {
      btn.addEventListener('click', () => setActiveTab(btn.getAttribute('data-lg-tab')));
    });
    document.getElementById('lg-refresh').addEventListener('click', () => loadStatus(true));
    document.getElementById('lg-open-ban-modal').addEventListener('click', () => openManualBanModal(''));
    document.getElementById('lg-save-btn').addEventListener('click', () => {
      debouncedSavePolicy.cancel();
      savePolicy(false);
    });

    // Instant save on switches
    ['lg-enabled', 'lg-ssh-enabled', 'lg-luci-enabled', 'lg-recidive', 'lg-notify-enabled'].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener('change', () => {
          debouncedSavePolicy.cancel();
          savePolicy(false);
        });
      }
    });

    // Debounced instant save on numeric inputs
    ['lg-ssh-threshold', 'lg-luci-threshold', 'lg-window', 'lg-bantime', 'lg-notify-window'].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener('change', () => debouncedSavePolicy());
      }
    });

    // Preset chips for window & bantime
    document.getElementById('lg-window-chips').addEventListener('click', e => {
      const chip = e.target.closest('[data-val]');
      if (!chip) return;
      document.getElementById('lg-window').value = chip.getAttribute('data-val');
      debouncedSavePolicy.cancel();
      savePolicy(false);
    });
    document.getElementById('lg-bantime-chips').addEventListener('click', e => {
      const chip = e.target.closest('[data-val]');
      if (!chip) return;
      document.getElementById('lg-bantime').value = chip.getAttribute('data-val');
      debouncedSavePolicy.cancel();
      savePolicy(false);
    });

    // Whitelist add / remove
    document.getElementById('lg-wl-add-btn').addEventListener('click', () => {
      addWhitelistCidr(document.getElementById('lg-wl-input').value);
    });
    document.getElementById('lg-wl-input').addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addWhitelistCidr(e.currentTarget.value);
      }
    });
    document.getElementById('lg-wl-chips').addEventListener('click', e => {
      const btn = e.target.closest('[data-wl-rm]');
      if (btn) removeWhitelistCidr(btn.getAttribute('data-wl-rm'));
    });

    // Banned source pills
    const srcPills = document.getElementById('lg-source-pills');
    srcPills.addEventListener('click', e => {
      const pill = e.target.closest('[data-src]');
      if (!pill) return;
      state.sourceFilter = pill.getAttribute('data-src') || '';
      state.page = 1;
      srcPills.querySelectorAll('.mg-pill').forEach(p => p.classList.toggle('is-active', p === pill));
      loadStatus(false);
    });

    // Banned search (debounced)
    const onSearch = MG.debounce(() => {
      state.searchQuery = document.getElementById('lg-search').value;
      state.page = 1;
      loadStatus(false);
    }, 260);
    document.getElementById('lg-search').addEventListener('input', onSearch);

    // Pagination & page size
    document.getElementById('lg-prev-page').addEventListener('click', () => {
      if (state.page > 1) { state.page--; loadStatus(false); }
    });
    document.getElementById('lg-next-page').addEventListener('click', () => {
      const pages = Math.max(1, Number(state.data && state.data.banned_pages) || 1);
      if (state.page < pages) { state.page++; loadStatus(false); }
    });
    document.getElementById('lg-page-size').addEventListener('change', e => {
      state.limit = parseInt(e.currentTarget.value, 10) || 20;
      state.page = 1;
      loadStatus(false);
    });

    // Bulk bar
    document.getElementById('lg-bulk-unban').addEventListener('click', async () => {
      const ips = Array.from(state.selectedIps);
      if (!ips.length) return;
      const ok = await MG.confirm({
        title: `批量解封 ${ips.length} 个 IP`,
        danger: true,
        message: `确认解封选中的 ${ips.length} 个 IP 吗？\n${ips.slice(0, 8).join(', ')}${ips.length > 8 ? ' 等...' : ''}`,
        confirmText: '确认批量解封',
        cancelText: '取消'
      });
      if (ok) unbanIps(ips, false);
    });
    document.getElementById('lg-bulk-clear').addEventListener('click', () => {
      state.selectedIps.clear();
      syncBulkBar();
      document.querySelectorAll('#lg-banned-wrap input[type="checkbox"]').forEach(c => { c.checked = false; });
    });

    document.getElementById('lg-flush-btn').addEventListener('click', flushAllBans);

    // Delegated actions inside banned table
    const bannedWrap = document.getElementById('lg-banned-wrap');
    bannedWrap.addEventListener('change', e => {
      if (e.target.id === 'lg-chk-all') {
        const checked = e.target.checked;
        bannedWrap.querySelectorAll('[data-ban-chk]').forEach(chk => {
          chk.checked = checked;
          const ip = chk.getAttribute('data-ban-chk');
          if (checked) state.selectedIps.add(ip);
          else state.selectedIps.delete(ip);
        });
        syncBulkBar();
        return;
      }
      const ip = e.target.getAttribute && e.target.getAttribute('data-ban-chk');
      if (ip) {
        if (e.target.checked) state.selectedIps.add(ip);
        else state.selectedIps.delete(ip);
        const allBoxes = Array.from(bannedWrap.querySelectorAll('[data-ban-chk]'));
        const allChk = bannedWrap.querySelector('#lg-chk-all');
        if (allChk) allChk.checked = allBoxes.length > 0 && allBoxes.every(b => b.checked);
        syncBulkBar();
      }
    });

    bannedWrap.addEventListener('click', async e => {
      const btn = e.target.closest('[data-act]');
      if (!btn) return;
      const act = btn.getAttribute('data-act');
      const ip = btn.getAttribute('data-ip');
      if (!ip) return;
      if (act === 'unban') {
        unbanIps([ip], false);
      } else if (act === 'unban-wl') {
        const ok = await MG.confirm({
          title: `解封并加入白名单`,
          message: `将 ${ip} 解除封禁并永久加入白名单（此后不再被自动封禁），确认继续？`,
          confirmText: '确认执行',
          cancelText: '取消'
        });
        if (ok) unbanIps([ip], true);
      }
    });

    // Delegated actions inside failing table
    const failWrap = document.getElementById('lg-failing-wrap');
    failWrap.addEventListener('click', async e => {
      const btn = e.target.closest('[data-fail-act]');
      if (!btn) return;
      const act = btn.getAttribute('data-fail-act');
      const ip = btn.getAttribute('data-ip');
      if (!ip) return;
      if (act === 'ban') {
        openManualBanModal(ip);
      } else if (act === 'reset') {
        resetFailingCount(ip);
      } else if (act === 'wl') {
        const added = await addWhitelistCidr(ip);
        if (added) resetFailingCount(ip);
      }
    });
  }

  const POLL_INTERVAL_MS = 12000;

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
      if (!document.hidden && !state.saving) loadStatus(false);
    }, POLL_INTERVAL_MS);
  }

  function startPolling() {
    schedulePolling();
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        stopPolling();
      } else {
        if (!state.saving) loadStatus(false);
        schedulePolling();
      }
    });
  }

  initStatic();
  bindEvents();
  loadStatus(true);
  startPolling();
})();
