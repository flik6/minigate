(function () {
  'use strict';

  const PROVIDER_URL = (MG.ui ? MG.ui.url('provider') : (String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '') + '/provider'));
  const LOG_DDNS_URL = ((MG.ui ? MG.ui.url('log') : (String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '') + '/log')) + '?source=ddns');

  const VENDOR_META = {
    cloudflare: { label: 'Cloudflare', cls: 'is-warn' },
    aliyun: { label: '阿里云', cls: 'is-info' },
    dnspod: { label: '腾讯云', cls: 'is-primary' },
    duckdns: { label: 'DuckDNS', cls: 'is-accent' },
    webhook: { label: 'Webhook', cls: 'is-muted' }
  };

  const IP4_URL_PRESETS = [
    { label: '内置高可用轮询', url: '' },
    { label: '花生壳 (Oray)', url: 'https://ddns.oray.com/checkip' },
    { label: 'ipify', url: 'https://api.ipify.org' },
    { label: 'ipw.cn', url: 'https://4.ipw.cn' }
  ];

  const IP6_URL_PRESETS = [
    { label: '内置高可用轮询', url: '' },
    { label: 'ipify IPv6', url: 'https://api6.ipify.org' },
    { label: 'ipw.cn IPv6', url: 'https://6.ipw.cn' },
    { label: 'ident.me', url: 'https://v6.ident.me' }
  ];

  const INTERVAL_PRESETS = [1, 5, 10, 30, 60];
  const TTL_PRESETS = [
    { val: 120, label: '120s（推荐）' },
    { val: 300, label: '300s' },
    { val: 600, label: '600s' },
    { val: 3600, label: '3600s' }
  ];

  const state = {
    providers: [],
    records: [],
    interfaces: ['wan', 'wan6', 'lan'],
    statusFilter: 'all',
    providerFilter: 'all',
    search: '',
    activeJob: null,
    historyOpen: false,
    historyLoaded: false,
    historyRecords: [],
    historySections: [],
    domainsCache: Object.create(null)
  };

  const dom = {
    summaryBadge: document.getElementById('mg-ddns-summary-badge'),
    refreshBtn: document.getElementById('mg-ddns-refresh'),
    syncAllBtn: document.getElementById('mg-ddns-sync-all'),
    addBtn: document.getElementById('mg-ddns-add-btn'),
    jobCard: document.getElementById('mg-ddns-job-card'),
    jobSpin: document.getElementById('mg-ddns-job-spin'),
    jobTitle: document.getElementById('mg-ddns-job-title'),
    jobStage: document.getElementById('mg-ddns-job-stage'),
    jobBar: document.getElementById('mg-ddns-job-bar'),
    jobMsg: document.getElementById('mg-ddns-job-msg'),
    jobCancel: document.getElementById('mg-ddns-job-cancel'),
    statusPills: document.getElementById('mg-ddns-status-pills'),
    cntAll: document.getElementById('mg-cnt-all'),
    cntOk: document.getElementById('mg-cnt-ok'),
    cntErr: document.getElementById('mg-cnt-err'),
    cntDis: document.getElementById('mg-cnt-dis'),
    providerFilter: document.getElementById('mg-ddns-provider-filter'),
    searchInput: document.getElementById('mg-ddns-search'),
    groups: document.getElementById('mg-ddns-groups'),
    histHead: document.getElementById('mg-hist-head'),
    histBadge: document.getElementById('mg-hist-badge'),
    histToggleText: document.getElementById('mg-hist-toggle-text'),
    histBodyWrap: document.getElementById('mg-hist-body-wrap'),
    histFilter: document.getElementById('mg-hist-filter'),
    histSummary: document.getElementById('mg-hist-summary'),
    histRefresh: document.getElementById('mg-hist-refresh'),
    histTableWrap: document.getElementById('mg-hist-table-wrap'),
    histTbody: document.getElementById('mg-hist-tbody'),
    histEmpty: document.getElementById('mg-hist-empty')
  };

  function isEnabled(val) {
    return val !== 0 && val !== '0' && val !== false;
  }

  function recordStatusKey(r) {
    if (!isEnabled(r.enabled)) return 'disabled';
    const st = (r.state && r.state.status) || '';
    if (st === 'ok') return 'ok';
    if (st === 'error' || st === 'partial') return 'error';
    return 'pending';
  }

  function findProvider(id) {
    return state.providers.find(p => p.id === id) || null;
  }

  function getProviderDomains(provId) {
    if (state.domainsCache[provId]) return state.domainsCache[provId];
    const p = findProvider(provId);
    return p ? MG.list(p.domains_cache) : [];
  }

  async function fetchProviderDomains(provId) {
    if (!provId) return [];
    const existing = getProviderDomains(provId);
    if (existing.length) return existing;
    const res = await MG.get('provider_domains', { id: provId }, { arrayFields: ['domains'] });
    const doms = (res && res.success) ? MG.list(res.domains) : [];
    state.domainsCache[provId] = doms;
    return doms;
  }

  function updateCountsAndFilters() {
    let ok = 0, err = 0, dis = 0;
    state.records.forEach(r => {
      const k = recordStatusKey(r);
      if (k === 'ok') ok++;
      else if (k === 'error') err++;
      else if (k === 'disabled') dis++;
    });
    dom.cntAll.textContent = String(state.records.length);
    dom.cntOk.textContent = String(ok);
    dom.cntErr.textContent = String(err);
    dom.cntDis.textContent = String(dis);
    dom.summaryBadge.textContent = `${state.records.length} 条记录 · ${ok} 正常${err ? ` · ${err} 异常` : ''}`;
    dom.summaryBadge.className = 'mg-badge ' + (err ? 'is-err' : (ok ? 'is-ok' : 'is-info'));

    const prev = dom.providerFilter.value;
    dom.providerFilter.innerHTML = '<option value="all">全部服务商</option>' +
      state.providers.map(p => `<option value="${MG.esc(p.id)}">${MG.esc(p.name || p.id)}</option>`).join('');
    dom.providerFilter.value = state.providers.some(p => p.id === prev) ? prev : 'all';
    state.providerFilter = dom.providerFilter.value;
  }

  function formatSourceSummary(r) {
    const rt = (r.record_type || 'A').toUpperCase();
    const parts = [];
    if (rt === 'A' || rt === 'A+AAAA') {
      const s4 = r.ip4_source || 'url';
      parts.push('v4:' + (s4 === 'interface' ? `接口(${r.ip4_interface || 'wan'})` : 'URL'));
    }
    if (rt === 'AAAA' || rt === 'A+AAAA') {
      const s6 = r.ip6_source || 'interface';
      if (s6 === 'lan_suffix') parts.push(`v6:LAN(${r.ip6_lan_iface || 'lan'})`);
      else if (s6 === 'url') parts.push('v6:URL');
      else parts.push(`v6:接口(${r.ip6_interface || 'wan6'})`);
    }
    if (rt === 'CNAME' || rt === 'TXT') {
      parts.push('静态记录');
    }
    const interval = Number(r.check_interval) || 5;
    const ttl = Number(r.ttl) || 120;
    return {
      source: parts.join(' · '),
      timing: `每 ${interval} 分钟 · TTL ${ttl}s`
    };
  }

  function renderRecordValues(r) {
    const st = r.state || {};
    const rt = (r.record_type || 'A').toUpperCase();
    const vals = [];
    if (rt === 'CNAME' || rt === 'TXT') {
      const v = st.value || r.value || '';
      if (v) vals.push({ tag: rt, text: v });
    } else {
      if (st.ip4) vals.push({ tag: 'v4', text: st.ip4 });
      if (st.ip6) vals.push({ tag: 'v6', text: st.ip6 });
      if (!vals.length && st.value) vals.push({ tag: rt, text: st.value });
    }
    if (!vals.length) {
      return '<span class="mg-xs mg-muted">尚未解析</span>';
    }
    return '<div class="mg-ddns-cell-stack">' + vals.map(v => `
      <div class="mg-ddns-ip-row">
        <code class="mg-ip">${MG.esc(v.text)}</code>
        <button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-action="copy-val" data-val="${MG.esc(v.text)}" title="复制解析值">复制</button>
      </div>
    `).join('') + '</div>';
  }

  function renderRecordStatus(r) {
    const enabled = isEnabled(r.enabled);
    const st = r.state || {};
    if (!enabled) {
      return '<span class="mg-badge is-muted">已停用</span>';
    }
    let badge = '<span class="mg-badge is-info">待同步</span>';
    if (st.status === 'ok') badge = '<span class="mg-badge is-ok">同步正常</span>';
    else if (st.status === 'partial') badge = '<span class="mg-badge is-warn">部分成功</span>';
    else if (st.status === 'error') badge = '<span class="mg-badge is-err">同步失败</span>';
    else if (st.status === 'stopped') badge = '<span class="mg-badge is-muted">已停止</span>';

    const errText = (st.status === 'error' || st.status === 'partial') ? (st.error || st.message || '') : '';
    const updated = st.updated ? `<span class="mg-xs mg-muted">${MG.esc(MG.fmtTime(st.updated))}</span>` : '';
    const errHtml = errText
      ? `<div class="mg-xs mg-err">${MG.esc(errText)} <a class="mg-link" href="${LOG_DDNS_URL}">查日志</a></div>`
      : '';
    return `<div class="mg-ddns-cell-stack"><div class="mg-ddns-inline">${badge}${updated}</div>${errHtml}</div>`;
  }

  function renderRecordRow(r) {
    const enabled = isEnabled(r.enabled);
    const rt = (r.record_type || 'A').toUpperCase();
    const isCf = (r.provider_type || '') === 'cloudflare';
    const proxied = isCf && (r.cf_proxied === 1 || r.cf_proxied === '1' || r.cf_proxied === true);
    const srcInfo = formatSourceSummary(r);

    return `<tr class="${enabled ? '' : 'is-disabled'}" data-id="${MG.esc(r.id)}">
      <td data-label="启用">
        <label class="mg-switch mg-switch-sm" title="${enabled ? '点击停用' : '点击启用'}">
          <input type="checkbox" data-action="toggle" data-id="${MG.esc(r.id)}" ${enabled ? 'checked' : ''} />
          <span class="mg-switch-track"></span>
        </label>
      </td>
      <td class="mg-col-primary" data-label="域名与记录">
        <div class="mg-ddns-cell-stack">
          <div class="mg-ddns-inline">
            <span class="mg-bold mg-mono">${MG.esc(r.domain)}</span>
            <span class="mg-badge is-primary">${MG.esc(rt)}</span>
            ${proxied ? '<span class="mg-badge mg-ddns-cloud" title="Cloudflare 小黄云代理已开启">☁ 代理</span>' : ''}
          </div>
          ${r.note ? `<span class="mg-xs mg-muted">${MG.esc(r.note)}</span>` : ''}
        </div>
      </td>
      <td data-label="当前解析值">${renderRecordValues(r)}</td>
      <td data-label="同步状态">${renderRecordStatus(r)}</td>
      <td data-label="来源与间隔">
        <div class="mg-ddns-cell-stack">
          <span class="mg-small">${MG.esc(srcInfo.source)}</span>
          <span class="mg-xs mg-muted">${MG.esc(srcInfo.timing)}</span>
        </div>
      </td>
      <td class="mg-col-actions" data-label="操作">
        <div class="mg-btn-group">
          <button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-action="sync-one" data-id="${MG.esc(r.id)}">同步</button>
          ${(r.record_type || 'A') !== 'TXT' ? `<button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-action="goto-acme" data-id="${MG.esc(r.id)}" title="为该域名申请 SSL 证书">申请证书</button>` : ''}
          <button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-action="edit" data-id="${MG.esc(r.id)}">编辑</button>
          <button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-action="duplicate" data-id="${MG.esc(r.id)}">复制</button>
          <button type="button" class="mg-btn mg-btn-danger-outline mg-btn-xs" data-action="delete" data-id="${MG.esc(r.id)}">删除</button>
        </div>
      </td>
    </tr>`;
  }

  function renderGroups() {
    if (!state.providers.length && !state.records.length) {
      dom.groups.innerHTML = `
        <div class="mg-panel">
          <div class="mg-empty">
            <div class="mg-empty-icon">🌐</div>
            <div class="mg-empty-title">尚未配置 DNS 服务商</div>
            <div class="mg-empty-desc">添加动态 DNS 记录前，需要先配置至少一个 DNS 服务商凭证（Cloudflare / 阿里云 / 腾讯云 / DuckDNS / 自定义 Webhook）。</div>
            <div class="mg-empty-actions">
              <button type="button" class="mg-btn mg-btn-primary" id="mg-ddns-empty-new-prov">+ 新建服务商</button>
              <a class="mg-btn mg-btn-secondary" href="${PROVIDER_URL}">前往服务商管理</a>
            </div>
          </div>
        </div>
      `;
      const btn = document.getElementById('mg-ddns-empty-new-prov');
      if (btn) btn.addEventListener('click', () => openQuickProviderModal(null));
      return;
    }

    const q = state.search.trim().toLowerCase();
    const filtered = state.records.filter(r => {
      if (state.providerFilter !== 'all' && r.provider !== state.providerFilter) return false;
      if (state.statusFilter !== 'all' && recordStatusKey(r) !== state.statusFilter) return false;
      if (!q) return true;
      const st = r.state || {};
      return (r.domain || '').toLowerCase().includes(q) ||
        (r.note || '').toLowerCase().includes(q) ||
        (r.provider_name || '').toLowerCase().includes(q) ||
        (st.ip4 || '').toLowerCase().includes(q) ||
        (st.ip6 || '').toLowerCase().includes(q) ||
        (st.value || '').toLowerCase().includes(q);
    });

    const grouped = new Map();
    state.providers.forEach(p => {
      if (state.providerFilter !== 'all' && p.id !== state.providerFilter) return;
      grouped.set(p.id, { provider: p, items: [] });
    });

    const orphans = [];
    filtered.forEach(r => {
      if (r.provider && grouped.has(r.provider)) {
        grouped.get(r.provider).items.push(r);
      } else {
        orphans.push(r);
      }
    });

    const cards = [];
    const hasFilter = state.statusFilter !== 'all' || !!q;

    grouped.forEach(({ provider, items }) => {
      if (hasFilter && !items.length) return;
      const vm = VENDOR_META[provider.type] || { label: provider.type || 'DNS', cls: 'is-muted' };
      const bodyHtml = items.length
        ? `<div class="mg-table-wrap">
            <table class="mg-table" aria-label="${MG.esc(provider.name || provider.id)} 的 DDNS 记录">
              <thead>
                <tr>
                  <th>启用</th>
                  <th>域名与记录</th>
                  <th>当前解析值</th>
                  <th>同步状态</th>
                  <th>来源与间隔</th>
                  <th class="mg-col-actions">操作</th>
                </tr>
              </thead>
              <tbody>${items.map(renderRecordRow).join('')}</tbody>
            </table>
          </div>`
        : `<div class="mg-empty">
            <div class="mg-empty-desc">该服务商下暂无 DDNS 记录。</div>
            <div class="mg-empty-actions">
              <button type="button" class="mg-btn mg-btn-primary mg-btn-sm" data-action="add-for-provider" data-provider="${MG.esc(provider.id)}">+ 为此服务商添加记录</button>
            </div>
          </div>`;

      cards.push(`
        <div class="mg-group-card">
          <div class="mg-group-head">
            <div class="mg-group-title">
              <span>${MG.esc(provider.name || provider.id)}</span>
              <span class="mg-badge ${vm.cls}">${MG.esc(vm.label)}</span>
              <span class="mg-pill-count">${items.length} 条</span>
            </div>
            <div class="mg-group-meta">
              <button type="button" class="mg-btn mg-btn-primary mg-btn-sm" data-action="add-for-provider" data-provider="${MG.esc(provider.id)}">+ 添加记录</button>
            </div>
          </div>
          <div class="mg-group-body">${bodyHtml}</div>
        </div>
      `);
    });

    if (orphans.length) {
      cards.push(`
        <div class="mg-group-card">
          <div class="mg-group-head">
            <div class="mg-group-title">
              <span>未绑定服务商 / 旧版记录</span>
              <span class="mg-badge is-warn">建议迁移绑定</span>
              <span class="mg-pill-count">${orphans.length} 条</span>
            </div>
          </div>
          <div class="mg-group-body">
            <div class="mg-table-wrap">
              <table class="mg-table" aria-label="未绑定服务商记录">
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>域名与记录</th>
                    <th>当前解析值</th>
                    <th>同步状态</th>
                    <th>来源与间隔</th>
                    <th class="mg-col-actions">操作</th>
                  </tr>
                </thead>
                <tbody>${orphans.map(renderRecordRow).join('')}</tbody>
              </table>
            </div>
          </div>
        </div>
      `);
    }

    if (!cards.length) {
      dom.groups.innerHTML = `
        <div class="mg-panel">
          <div class="mg-empty">
            <div class="mg-empty-title">没有符合筛选条件的 DDNS 记录</div>
            <div class="mg-empty-desc">尝试清除搜索词或切换状态/服务商筛选。</div>
          </div>
        </div>
      `;
      return;
    }

    dom.groups.innerHTML = cards.join('');
  }

  async function loadDdns(silent) {
    dom.refreshBtn.disabled = true;
    const res = await MG.get('ddns_list', null, { arrayFields: ['providers', 'records', 'interfaces'] });
    dom.refreshBtn.disabled = false;
    if (!res || res.success === false) {
      if (!silent) MG.toast('err', (res && res.message) || '加载 DDNS 数据失败');
      return;
    }
    state.providers = MG.list(res.providers);
    state.records = MG.list(res.records);
    const ifaces = MG.list(res.interfaces);
    if (ifaces.length) state.interfaces = ifaces;

    updateCountsAndFilters();
    renderGroups();
  }

  /* ============== Background Sync Job Poller ============== */

  function startJobWatch(jobName, title) {
    if (state.activeJob) state.activeJob.stop();
    dom.jobCard.hidden = false;
    dom.jobCard.className = 'mg-alert is-info';
    dom.jobSpin.hidden = false;
    dom.jobTitle.textContent = title || '正在执行 DDNS 同步...';
    dom.jobStage.textContent = '队列中';
    dom.jobMsg.textContent = '正在获取公网 IP 并提交 DNS 服务商...';
    dom.jobBar.className = 'mg-progress-bar is-indeterminate';
    dom.jobBar.style.width = '';
    dom.jobCancel.hidden = false;
    dom.jobCancel.disabled = false;

    state.activeJob = MG.pollJob(jobName, {
      interval: 1200,
      onProgress(st) {
        dom.jobStage.textContent = st.stage || (st.running ? '同步中' : '已完成');
        if (st.message) dom.jobMsg.textContent = st.message;
        if (st.progress > 0 && st.progress < 100) {
          dom.jobBar.className = 'mg-progress-bar';
          dom.jobBar.style.width = st.progress + '%';
        }
      },
      onDone(st) {
        state.activeJob = null;
        dom.jobSpin.hidden = true;
        dom.jobCancel.hidden = true;
        dom.jobBar.className = 'mg-progress-bar ' + (st.success ? 'is-ok' : 'is-err');
        dom.jobBar.style.width = '100%';
        dom.jobCard.className = 'mg-alert ' + (st.success ? 'is-ok' : 'is-err');
        dom.jobTitle.textContent = st.success ? 'DDNS 同步完成' : 'DDNS 同步存在异常';
        dom.jobMsg.textContent = st.message || (st.success ? '已刷新最新解析状态' : '请查看记录状态或 DDNS 日志');
        MG.toast(st.success ? 'ok' : 'warn', st.message || (st.success ? 'DDNS 同步完成' : 'DDNS 同步完成（部分异常）'));
        loadDdns(true);
        if (state.historyOpen) loadHistory();
        setTimeout(() => {
          if (!state.activeJob) dom.jobCard.hidden = true;
        }, 4500);
      },
      onError(err) {
        state.activeJob = null;
        dom.jobSpin.hidden = true;
        dom.jobCancel.hidden = true;
        dom.jobCard.className = 'mg-alert is-err';
        dom.jobTitle.textContent = '轮询同步状态失败';
        dom.jobMsg.textContent = (err && err.message) || '请刷新页面确认同步结果';
      }
    });
  }

  async function triggerSync(recordId, btn) {
    if (btn) btn.disabled = true;
    const res = await MG.post('ddns_sync', recordId ? { id: recordId } : {});
    if (btn) btn.disabled = false;
    if (!res || !res.success) {
      MG.toast('err', (res && res.message) || '启动同步失败');
      return;
    }
    if (res.job_name) {
      startJobWatch(res.job_name, recordId ? '正在同步单条 DDNS 记录...' : '正在批量同步全部 DDNS 记录...');
    } else {
      MG.toast('ok', res.message || '同步已完成');
      loadDdns(true);
    }
  }

  /* ============== Inline Quick-Create Provider Modal ============== */

  function openQuickProviderModal(onCreated) {
    let type = 'cloudflare';
    let authMode = 'v3';
    let m = null;

    const bodyHtml = `
      <div class="mg-stack">
        <div class="mg-form-grid">
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-qp-name">服务商名称 <span class="is-req">*</span></label>
            <input type="text" id="mg-qp-name" class="mg-input mg-input-full" placeholder="例如：Cloudflare 主账号" />
          </div>
          <div class="mg-field is-full">
            <label class="mg-label">厂商</label>
            <div class="mg-segmented" id="mg-qp-seg">
              <button type="button" class="mg-seg-btn is-active" data-v="cloudflare">Cloudflare</button>
              <button type="button" class="mg-seg-btn" data-v="aliyun">阿里云</button>
              <button type="button" class="mg-seg-btn" data-v="dnspod">腾讯云</button>
              <button type="button" class="mg-seg-btn" data-v="duckdns">DuckDNS</button>
              <button type="button" class="mg-seg-btn" data-v="webhook">Webhook</button>
            </div>
          </div>
        </div>
        <div id="mg-qp-fields" class="mg-stack"></div>
      </div>
    `;

    function renderFields() {
      const box = m.q('#mg-qp-fields');
      if (type === 'cloudflare') {
        box.innerHTML = `
          <div class="mg-field"><label class="mg-label" for="mg-qp-s1">API Token <span class="is-req">*</span></label><input type="password" id="mg-qp-s1" class="mg-input mg-input-full mg-mono" placeholder="Zone:Read + DNS:Edit API Token" /></div>
          <div class="mg-field"><label class="mg-label" for="mg-qp-zone">Zone ID（可选，留空自动反查）</label><input type="text" id="mg-qp-zone" class="mg-input mg-input-full mg-mono" placeholder="留空自动反查" /></div>
        `;
      } else if (type === 'aliyun') {
        box.innerHTML = `
          <div class="mg-form-grid">
            <div class="mg-field"><label class="mg-label" for="mg-qp-s1">AccessKey ID <span class="is-req">*</span></label><input type="text" id="mg-qp-s1" class="mg-input mg-input-full mg-mono" /></div>
            <div class="mg-field"><label class="mg-label" for="mg-qp-s2">AccessKey Secret <span class="is-req">*</span></label><input type="password" id="mg-qp-s2" class="mg-input mg-input-full mg-mono" /></div>
          </div>
        `;
      } else if (type === 'dnspod') {
        box.innerHTML = `
          <div class="mg-segmented" id="mg-qp-dp-mode">
            <button type="button" class="mg-seg-btn ${authMode !== 'legacy' ? 'is-active' : ''}" data-m="v3">API v3</button>
            <button type="button" class="mg-seg-btn ${authMode === 'legacy' ? 'is-active' : ''}" data-m="legacy">旧版 Token</button>
          </div>
          <div class="mg-form-grid">
            <div class="mg-field"><label class="mg-label" for="mg-qp-s1">${authMode === 'legacy' ? 'DNSPod ID' : 'SecretId'} <span class="is-req">*</span></label><input type="text" id="mg-qp-s1" class="mg-input mg-input-full mg-mono" /></div>
            <div class="mg-field"><label class="mg-label" for="mg-qp-s2">${authMode === 'legacy' ? 'DNSPod Token' : 'SecretKey'} <span class="is-req">*</span></label><input type="password" id="mg-qp-s2" class="mg-input mg-input-full mg-mono" /></div>
          </div>
        `;
        box.querySelectorAll('#mg-qp-dp-mode .mg-seg-btn').forEach(b => {
          b.addEventListener('click', () => {
            authMode = b.getAttribute('data-m');
            renderFields();
          });
        });
      } else if (type === 'duckdns') {
        box.innerHTML = `
          <div class="mg-field"><label class="mg-label" for="mg-qp-s1">DuckDNS Token <span class="is-req">*</span></label><input type="password" id="mg-qp-s1" class="mg-input mg-input-full mg-mono" /></div>
          <div class="mg-field"><label class="mg-label" for="mg-qp-domains">子域名（可选）</label><input type="text" id="mg-qp-domains" class="mg-input mg-input-full mg-mono" placeholder="myhome.duckdns.org" /></div>
        `;
      } else {
        box.innerHTML = `
          <div class="mg-field"><label class="mg-label" for="mg-qp-wurl">Webhook URL <span class="is-req">*</span></label><input type="text" id="mg-qp-wurl" class="mg-input mg-input-full mg-mono" placeholder="https://example.com/nic/update?hostname=#{domain}&myip=#{ip}" /></div>
          <div class="mg-hint">高级请求头/Body 模板可在「服务商」页面进一步定制。</div>
        `;
      }
    }

    m = MG.modal({
      title: '快速新建 DNS 服务商',
      size: 'md',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        {
          label: '保存并使用',
          primary: true,
          onClick: async (inst, btn) => {
            const name = (inst.q('#mg-qp-name').value || '').trim();
            if (!name) { inst.setStatus('请填写服务商名称', 'err'); return; }
            const payload = { name, type, enabled: 1, secrets: {} };
            if (type === 'cloudflare') {
              const t = (inst.q('#mg-qp-s1').value || '').trim();
              if (!t) { inst.setStatus('请填写 API Token', 'err'); return; }
              payload.secrets.api_token = t;
              payload.zone_id = (inst.q('#mg-qp-zone').value || '').trim();
            } else if (type === 'aliyun') {
              const s1 = (inst.q('#mg-qp-s1').value || '').trim();
              const s2 = (inst.q('#mg-qp-s2').value || '').trim();
              if (!s1 || !s2) { inst.setStatus('请填写 AccessKey ID 和 Secret', 'err'); return; }
              payload.secrets.access_key_id = s1;
              payload.secrets.access_key_secret = s2;
            } else if (type === 'dnspod') {
              payload.auth_mode = authMode;
              const s1 = (inst.q('#mg-qp-s1').value || '').trim();
              const s2 = (inst.q('#mg-qp-s2').value || '').trim();
              if (!s1 || !s2) { inst.setStatus('请填写完整密钥', 'err'); return; }
              if (authMode === 'legacy') { payload.secrets.dp_id = s1; payload.secrets.dp_key = s2; }
              else { payload.secrets.secret_id = s1; payload.secrets.secret_key = s2; }
            } else if (type === 'duckdns') {
              const s1 = (inst.q('#mg-qp-s1').value || '').trim();
              if (!s1) { inst.setStatus('请填写 DuckDNS Token', 'err'); return; }
              payload.secrets.token = s1;
              const dm = (inst.q('#mg-qp-domains').value || '').trim();
              if (dm) { payload.domains = dm; payload.secrets.domain_name = dm; }
            } else {
              const wu = (inst.q('#mg-qp-wurl').value || '').trim();
              if (!/^https?:\/\//i.test(wu)) { inst.setStatus('请输入有效的 http(s):// Webhook URL', 'err'); return; }
              payload.webhook_method = 'GET';
              payload.webhook_url = wu;
            }

            btn.disabled = true;
            inst.setStatus('正在保存...', '');
            const res = await MG.post('provider_save', payload);
            btn.disabled = false;
            if (!res || !res.success) {
              inst.setStatus((res && res.message) || '创建失败', 'err');
              return;
            }
            MG.toast('ok', '服务商已创建');
            inst.close();
            await loadDdns(true);
            if (typeof onCreated === 'function' && res.id) onCreated(res.id);
          }
        }
      ],
      onOpen: inst => {
        inst.qa('#mg-qp-seg .mg-seg-btn').forEach(b => {
          b.addEventListener('click', () => {
            type = b.getAttribute('data-v');
            inst.qa('#mg-qp-seg .mg-seg-btn').forEach(x => x.classList.toggle('is-active', x === b));
            renderFields();
          });
        });
        renderFields();
      }
    });
  }

  /* ============== Add / Edit DDNS Record Modal (2-Tab) ============== */

  function openDdnsModal(record, opts) {
    const o = opts || {};
    const isEdit = !!(record && record.id && !o.duplicate);
    const src = record || {};
    const defaultProv = src.provider || o.providerId || (state.providers[0] && state.providers[0].id) || '';
    let selectedProviderId = defaultProv;
    let recordType = (src.record_type || 'A').toUpperCase();
    if (!['A', 'AAAA', 'A+AAAA', 'CNAME', 'TXT'].includes(recordType)) recordType = 'A';

    const initIp4Src = src.ip4_source || 'url';
    const initIp6Src = src.ip6_source || 'interface';
    const ifaceOpts = Array.from(new Set(state.interfaces.concat([src.ip4_interface, src.ip6_interface, src.ip6_lan_iface, 'wan', 'wan6', 'lan'].filter(Boolean))));

    function renderIfaceOptions(selectedVal) {
      return ifaceOpts.map(i => `<option value="${MG.esc(i)}" ${i === selectedVal ? 'selected' : ''}>${MG.esc(i)}</option>`).join('');
    }

    const tabBasicHtml = `
      <div class="mg-stack">
        <div class="mg-field">
          <label class="mg-label" for="mg-df-provider">DNS 服务商 <span class="is-req">*</span></label>
          <div class="mg-ddns-provider-row">
            <select id="mg-df-provider" class="mg-select"></select>
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" id="mg-df-new-prov">+ 新建服务商</button>
          </div>
        </div>

        <div class="mg-field">
          <label class="mg-label" for="mg-df-domain">目标域名 <span class="is-req">*</span></label>
          <div id="mg-df-root-helper" class="mg-ddns-domain-join" hidden>
            <input type="text" id="mg-df-prefix" class="mg-input mg-mono mg-ddns-domain-prefix" placeholder="主机前缀（如 home、@、*）" />
            <span class="mg-muted mg-bold">.</span>
            <select id="mg-df-root-select" class="mg-select mg-mono mg-ddns-domain-root"></select>
          </div>
          <input type="text" id="mg-df-domain" class="mg-input mg-input-full mg-mono" placeholder="例如：home.example.com 或 *.example.com" value="${MG.esc(src.domain || '')}" />
          <div class="mg-hint" id="mg-df-domain-hint">支持子域名、根域名及通配符（*.example.com）；若上方服务商已缓存根域名，可直接填前缀自动拼接。</div>
        </div>

        <div class="mg-field">
          <label class="mg-label">记录类型</label>
          <div class="mg-segmented" id="mg-df-rtype-seg">
            ${['A', 'AAAA', 'A+AAAA', 'CNAME', 'TXT'].map(t => `<button type="button" class="mg-seg-btn ${t === recordType ? 'is-active' : ''}" data-rtype="${t}">${t}</button>`).join('')}
          </div>
        </div>

        <!-- Static Value (CNAME / TXT) -->
        <div class="mg-field" id="mg-df-static-wrap" hidden>
          <label class="mg-label" for="mg-df-value">记录值 <span class="is-req">*</span></label>
          <input type="text" id="mg-df-value" class="mg-input mg-input-full mg-mono" placeholder="CNAME 目标域名或 TXT 文本内容" value="${MG.esc(src.value || '')}" />
          <div class="mg-hint" id="mg-df-static-hint">禁止对 _acme-challenge.* 创建手动 TXT 记录以免干扰 SSL 签发。</div>
        </div>

        <!-- Independent IPv4 & IPv6 Source Cards -->
        <div class="mg-ddns-source-grid" id="mg-df-sources-grid">
          <!-- IPv4 Card -->
          <div class="mg-ddns-src-card" id="mg-df-ip4-card">
            <div class="mg-ddns-src-head">
              <span class="mg-bold">IPv4 (A) 来源配置</span>
              <button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" id="mg-df-probe4">即时探测</button>
            </div>
            <div class="mg-field">
              <label class="mg-label" for="mg-df-ip4-src">获取方式</label>
              <select id="mg-df-ip4-src" class="mg-select mg-select-full">
                <option value="url" ${initIp4Src === 'url' ? 'selected' : ''}>外部查询 URL（推荐，穿透 NAT）</option>
                <option value="interface" ${initIp4Src === 'interface' ? 'selected' : ''}>路由器网络接口 IP</option>
              </select>
            </div>
            <div class="mg-field" id="mg-df-ip4-url-wrap">
              <label class="mg-label" for="mg-df-ip4-url">查询 URL（留空使用内置多节点高可用）</label>
              <input type="text" id="mg-df-ip4-url" class="mg-input mg-input-full mg-mono" placeholder="留空自动轮询高可用节点，或逗号分隔多个 URL" value="${MG.esc(src.ip4_url || '')}" />
              <div class="mg-chips">
                ${IP4_URL_PRESETS.map(p => `<button type="button" class="mg-chip" data-ip4-url="${MG.esc(p.url)}">${MG.esc(p.label)}</button>`).join('')}
              </div>
            </div>
            <div class="mg-field" id="mg-df-ip4-iface-wrap" hidden>
              <label class="mg-label" for="mg-df-ip4-iface">网络接口</label>
              <select id="mg-df-ip4-iface" class="mg-select mg-select-full">${renderIfaceOptions(src.ip4_interface || 'wan')}</select>
            </div>
            <div id="mg-df-probe4-out" class="mg-ddns-probe-out" hidden></div>
          </div>

          <!-- IPv6 Card -->
          <div class="mg-ddns-src-card" id="mg-df-ip6-card">
            <div class="mg-ddns-src-head">
              <span class="mg-bold">IPv6 (AAAA) 来源配置</span>
              <button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" id="mg-df-probe6">即时探测</button>
            </div>
            <div class="mg-field">
              <label class="mg-label" for="mg-df-ip6-src">获取方式</label>
              <select id="mg-df-ip6-src" class="mg-select mg-select-full">
                <option value="interface" ${initIp6Src === 'interface' ? 'selected' : ''}>路由器网络接口 IPv6</option>
                <option value="url" ${initIp6Src === 'url' ? 'selected' : ''}>外部查询 URL</option>
                <option value="lan_suffix" ${initIp6Src === 'lan_suffix' ? 'selected' : ''}>LAN 动态前缀 + 后缀 / MAC</option>
              </select>
            </div>
            <div class="mg-field" id="mg-df-ip6-url-wrap" hidden>
              <label class="mg-label" for="mg-df-ip6-url">IPv6 查询 URL</label>
              <input type="text" id="mg-df-ip6-url" class="mg-input mg-input-full mg-mono" placeholder="留空自动轮询 IPv6 节点" value="${MG.esc(src.ip6_url || '')}" />
              <div class="mg-chips">
                ${IP6_URL_PRESETS.map(p => `<button type="button" class="mg-chip" data-ip6-url="${MG.esc(p.url)}">${MG.esc(p.label)}</button>`).join('')}
              </div>
            </div>
            <div class="mg-field" id="mg-df-ip6-iface-wrap">
              <label class="mg-label" for="mg-df-ip6-iface">网络接口</label>
              <select id="mg-df-ip6-iface" class="mg-select mg-select-full">${renderIfaceOptions(src.ip6_interface || 'wan6')}</select>
            </div>
            <div class="mg-stack" id="mg-df-ip6-lan-wrap" hidden>
              <div class="mg-field">
                <label class="mg-label" for="mg-df-ip6-lan-iface">LAN 前缀接口</label>
                <select id="mg-df-ip6-lan-iface" class="mg-select mg-select-full">${renderIfaceOptions(src.ip6_lan_iface || 'lan')}</select>
              </div>
              <div class="mg-field">
                <label class="mg-label" for="mg-df-ip6-suffix">目标设备后缀或 MAC 地址 <span class="is-req">*</span></label>
                <input type="text" id="mg-df-ip6-suffix" class="mg-input mg-input-full mg-mono" placeholder="如 ::100、::1:2:3:4 或 AA:BB:CC:DD:EE:FF" value="${MG.esc(src.ip6_suffix || '')}" />
                <div class="mg-hint">将自动拼接路由器下发给 LAN 的公网 IPv6 前缀与内网主机后缀（或按 MAC 反查邻居表）。</div>
              </div>
            </div>
            <div id="mg-df-probe6-out" class="mg-ddns-probe-out" hidden></div>
          </div>
        </div>
      </div>
    `;

    const tabAdvHtml = `
      <div class="mg-stack">
        <div class="mg-form-grid">
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-df-interval">检查间隔（分钟）</label>
            <div class="mg-row">
              <input type="number" id="mg-df-interval" class="mg-input mg-ddns-compact-input" min="1" max="1440" value="${Number(src.check_interval) || 5}" />
              <div class="mg-chips">
                ${INTERVAL_PRESETS.map(v => `<button type="button" class="mg-chip" data-interval="${v}">${v} 分钟</button>`).join('')}
              </div>
            </div>
          </div>

          <div class="mg-field is-full">
            <label class="mg-label" for="mg-df-ttl">记录 TTL（秒）</label>
            <div class="mg-row">
              <input type="number" id="mg-df-ttl" class="mg-input mg-ddns-compact-input" min="60" max="86400" value="${Number(src.ttl) || 120}" />
              <div class="mg-chips">
                ${TTL_PRESETS.map(t => `<button type="button" class="mg-chip" data-ttl="${t.val}">${MG.esc(t.label)}</button>`).join('')}
              </div>
            </div>
          </div>

          <div class="mg-field is-full" id="mg-df-cf-wrap" hidden>
            <label class="mg-switch">
              <input type="checkbox" id="mg-df-cf-proxied" ${(src.cf_proxied === 1 || src.cf_proxied === '1' || src.cf_proxied === true) ? 'checked' : ''} />
              <span class="mg-switch-track"></span>
              <span class="mg-switch-label">开启 Cloudflare 小黄云代理（CDN 隐藏源站 IP）</span>
            </label>
            <div class="mg-hint">仅适用于 Cloudflare A/AAAA/CNAME 记录；若该域名用于非标准端口或 SSH/TCP 转发请关闭。</div>
          </div>

          <div class="mg-field is-full" id="mg-df-line-wrap" hidden>
            <label class="mg-label" for="mg-df-line">解析线路（阿里云 / 腾讯云）</label>
            <div class="mg-row">
              <input type="text" id="mg-df-line" class="mg-input" placeholder="留空表示默认线路" value="${MG.esc(src.dns_line || '')}" />
              <div class="mg-chips">
                ${['默认', '电信', '联通', '移动', '境外'].map(l => `<button type="button" class="mg-chip" data-line="${l === '默认' ? '' : l}">${l}</button>`).join('')}
              </div>
            </div>
          </div>
        </div>

        <div class="mg-section-title">行为控制</div>
        <div class="mg-ddns-switches">
          <label class="mg-switch">
            <input type="checkbox" id="mg-df-enabled" ${(!src.id || isEnabled(src.enabled)) ? 'checked' : ''} />
            <span class="mg-switch-track"></span>
            <span class="mg-switch-label">启用此 DDNS 记录</span>
          </label>
          <label class="mg-switch">
            <input type="checkbox" id="mg-df-cleanup" ${(src.cleanup_duplicates === undefined || isEnabled(src.cleanup_duplicates)) ? 'checked' : ''} />
            <span class="mg-switch-track"></span>
            <span class="mg-switch-label">自动清理同名重复记录</span>
          </label>
          <label class="mg-switch">
            <input type="checkbox" id="mg-df-private" ${(src.allow_private_ip === 1 || src.allow_private_ip === '1' || src.allow_private_ip === true) ? 'checked' : ''} />
            <span class="mg-switch-track"></span>
            <span class="mg-switch-label">允许推送内网/私网 IP</span>
          </label>
          <label class="mg-switch">
            <input type="checkbox" id="mg-df-notify" ${(src.notify_enabled === undefined || isEnabled(src.notify_enabled)) ? 'checked' : ''} />
            <span class="mg-switch-track"></span>
            <span class="mg-switch-label">IP 变更/失败触发事件通知</span>
          </label>
        </div>

        <div class="mg-field">
          <label class="mg-label" for="mg-df-note">备注（可选）</label>
          <input type="text" id="mg-df-note" class="mg-input mg-input-full" placeholder="例如：群晖 NAS 入口" value="${MG.esc(src.note || '')}" />
        </div>
      </div>
    `;

    let m = null;

    function populateProviderSelect(selectId) {
      const sel = m.q('#mg-df-provider');
      if (!sel) return;
      sel.innerHTML = (state.providers.length
        ? state.providers.map(p => {
          const vm = VENDOR_META[p.type] || { label: p.type };
          return `<option value="${MG.esc(p.id)}">${MG.esc(p.name || p.id)} (${MG.esc(vm.label)})</option>`;
        }).join('')
        : '<option value="">-- 暂无服务商 --</option>') +
        '<option value="__new__">+ 新建服务商...</option>';
      if (selectId && state.providers.some(p => p.id === selectId)) {
        sel.value = selectId;
        selectedProviderId = selectId;
      } else if (state.providers.length) {
        sel.value = state.providers[0].id;
        selectedProviderId = state.providers[0].id;
      } else {
        sel.value = '';
        selectedProviderId = '';
      }
      onProviderChanged();
    }

    async function onProviderChanged() {
      const p = findProvider(selectedProviderId);
      const ptype = p ? p.type : '';
      m.q('#mg-df-cf-wrap').hidden = ptype !== 'cloudflare';
      m.q('#mg-df-line-wrap').hidden = !(ptype === 'aliyun' || ptype === 'dnspod');
      updatePreview();

      const helper = m.q('#mg-df-root-helper');
      const rootSel = m.q('#mg-df-root-select');
      const prefixEl = m.q('#mg-df-prefix');
      const domEl = m.q('#mg-df-domain');
      if (!selectedProviderId) {
        helper.hidden = true;
        return;
      }
      const doms = await fetchProviderDomains(selectedProviderId);
      if (doms.length) {
        helper.hidden = false;
        rootSel.innerHTML = '<option value="">手动输入完整域名</option>' +
          doms.map(d => `<option value="${MG.esc(d)}">${MG.esc(d)}</option>`).join('');
        // Sync existing domain into prefix + root if matched
        const cur = (domEl.value || '').trim().toLowerCase();
        const matched = doms.slice().sort((a, b) => b.length - a.length).find(d => cur === d.toLowerCase() || cur.endsWith('.' + d.toLowerCase()));
        if (matched) {
          rootSel.value = matched;
          prefixEl.value = cur === matched.toLowerCase() ? '@' : cur.slice(0, cur.length - matched.length - 1);
        }
      } else {
        helper.hidden = true;
      }
    }

    function syncRecordTypeUI() {
      const need4 = recordType === 'A' || recordType === 'A+AAAA';
      const need6 = recordType === 'AAAA' || recordType === 'A+AAAA';
      const isStatic = recordType === 'CNAME' || recordType === 'TXT';
      m.q('#mg-df-static-wrap').hidden = !isStatic;
      const grid = m.q('#mg-df-sources-grid');
      grid.hidden = isStatic;
      m.q('#mg-df-ip4-card').hidden = !need4;
      m.q('#mg-df-ip6-card').hidden = !need6;
      grid.classList.toggle('is-single', !(need4 && need6));
      updatePreview();
    }

    function syncSourceInputs() {
      const s4 = m.q('#mg-df-ip4-src').value;
      m.q('#mg-df-ip4-url-wrap').hidden = s4 !== 'url';
      m.q('#mg-df-ip4-iface-wrap').hidden = s4 !== 'interface';

      const s6 = m.q('#mg-df-ip6-src').value;
      m.q('#mg-df-ip6-url-wrap').hidden = s6 !== 'url';
      m.q('#mg-df-ip6-iface-wrap').hidden = s6 !== 'interface';
      m.q('#mg-df-ip6-lan-wrap').hidden = s6 !== 'lan_suffix';
    }

    function updatePreview() {
      if (!m) return;
      const domVal = (m.q('#mg-df-domain').value || '').trim() || 'your.domain.com';
      const p = findProvider(selectedProviderId);
      const pLabel = p ? (p.name || p.id) : '未选服务商';
      const intv = Number(m.q('#mg-df-interval').value) || 5;
      m.setPreview(`${domVal}  ·  ${recordType}  ·  ${pLabel}  ·  每 ${intv} 分钟检查`);
    }

    async function runProbe(family, btn) {
      const is4 = family === '4';
      const out = m.q(is4 ? '#mg-df-probe4-out' : '#mg-df-probe6-out');
      const payload = is4
        ? {
          family: '4',
          source: m.q('#mg-df-ip4-src').value,
          interface: m.q('#mg-df-ip4-iface').value,
          url: (m.q('#mg-df-ip4-url').value || '').trim()
        }
        : {
          family: '6',
          source: m.q('#mg-df-ip6-src').value,
          interface: m.q('#mg-df-ip6-iface').value,
          url: (m.q('#mg-df-ip6-url').value || '').trim(),
          lan_iface: m.q('#mg-df-ip6-lan-iface').value,
          suffix: (m.q('#mg-df-ip6-suffix').value || '').trim()
        };
      btn.disabled = true;
      out.hidden = false;
      out.className = 'mg-ddns-probe-out';
      out.innerHTML = '<span class="mg-spin"></span> 正在探测当前 IP...';
      const res = await MG.post('ddns_probe', payload);
      btn.disabled = false;
      if (res && res.success && res.ip) {
        const isPub = res.public !== false;
        out.className = 'mg-ddns-probe-out ' + (isPub ? 'is-ok' : 'is-warn');
        out.innerHTML = `<div class="mg-between"><code class="mg-ip">${MG.esc(res.ip)}</code><span class="mg-badge ${isPub ? 'is-ok' : 'is-warn'}">${isPub ? '公网地址' : '内网/非公网'}</span></div>`;
      } else {
        out.className = 'mg-ddns-probe-out is-err';
        out.textContent = (res && res.message) || '未能探测到有效 IP 地址';
      }
    }

    function collectRecord(syncNow) {
      m.clearTabErrors();
      if (!selectedProviderId) {
        m.focusError('basic', '#mg-df-provider');
        m.setStatus('请先选择或新建一个 DNS 服务商', 'err');
        return null;
      }
      const domain = (m.q('#mg-df-domain').value || '').trim().toLowerCase();
      if (!domain || !domain.includes('.')) {
        m.focusError('basic', '#mg-df-domain');
        m.setStatus('请输入有效的目标域名（如 home.example.com）', 'err');
        return null;
      }
      if (recordType === 'TXT' && /(^|\.)_acme-challenge(\.|$)/i.test(domain)) {
        m.focusError('basic', '#mg-df-domain');
        m.setStatus('禁止手动管理 _acme-challenge.* TXT 记录，以免破坏证书签发', 'err');
        return null;
      }
      const staticVal = (m.q('#mg-df-value').value || '').trim();
      if ((recordType === 'CNAME' || recordType === 'TXT') && !staticVal) {
        m.focusError('basic', '#mg-df-value');
        m.setStatus(`请填写 ${recordType} 记录值`, 'err');
        return null;
      }
      const ip6Src = m.q('#mg-df-ip6-src').value;
      const ip6Suffix = (m.q('#mg-df-ip6-suffix').value || '').trim();
      if ((recordType === 'AAAA' || recordType === 'A+AAAA') && ip6Src === 'lan_suffix' && !ip6Suffix) {
        m.focusError('basic', '#mg-df-ip6-suffix');
        m.setStatus('使用 LAN 动态前缀模式时，必须填写目标设备后缀或 MAC 地址', 'err');
        return null;
      }

      const payload = {
        provider: selectedProviderId,
        domain,
        record_type: recordType,
        ip4_source: m.q('#mg-df-ip4-src').value,
        ip4_interface: m.q('#mg-df-ip4-iface').value,
        ip4_url: (m.q('#mg-df-ip4-url').value || '').trim(),
        ip6_source: ip6Src,
        ip6_interface: m.q('#mg-df-ip6-iface').value,
        ip6_url: (m.q('#mg-df-ip6-url').value || '').trim(),
        ip6_lan_iface: m.q('#mg-df-ip6-lan-iface').value,
        ip6_suffix: ip6Suffix,
        value: staticVal,
        check_interval: Math.max(1, parseInt(m.q('#mg-df-interval').value, 10) || 5),
        ttl: Math.max(60, parseInt(m.q('#mg-df-ttl').value, 10) || 120),
        cf_proxied: m.q('#mg-df-cf-proxied').checked ? 1 : 0,
        dns_line: (m.q('#mg-df-line').value || '').trim(),
        cleanup_duplicates: m.q('#mg-df-cleanup').checked ? 1 : 0,
        allow_private_ip: m.q('#mg-df-private').checked ? 1 : 0,
        notify_enabled: m.q('#mg-df-notify').checked ? 1 : 0,
        enabled: m.q('#mg-df-enabled').checked ? 1 : 0,
        note: (m.q('#mg-df-note').value || '').trim(),
        sync_now: !!syncNow
      };
      if (isEdit) payload.id = src.id;
      return payload;
    }

    async function submitRecord(syncNow, btn) {
      const payload = collectRecord(syncNow);
      if (!payload) return;
      btn.disabled = true;
      m.setStatus(syncNow ? '正在保存并启动同步...' : '正在保存记录...', '');
      const res = await MG.post('ddns_save', payload);
      btn.disabled = false;
      if (!res || !res.success) {
        m.setStatus((res && res.message) || '保存失败', 'err');
        return;
      }
      m.close();
      MG.toast('ok', res.message || 'DDNS 记录已保存');
      await loadDdns(true);
      if (res.job_name) {
        startJobWatch(res.job_name, `正在同步 ${payload.domain}...`);
      } else if (syncNow && res.id) {
        triggerSync(res.id, null);
      }
    }

    m = MG.modal({
      title: isEdit ? `编辑 DDNS 记录：${src.domain}` : (o.duplicate ? `复制新建 DDNS 记录` : '添加 DDNS 记录'),
      size: 'lg',
      preview: ' ',
      tabs: [
        { id: 'basic', label: '基础配置', content: tabBasicHtml },
        { id: 'advanced', label: '高级选项', content: tabAdvHtml }
      ],
      activeTab: 'basic',
      status: '',
      footer: [
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        { label: '保存', cls: 'mg-btn-secondary', onClick: (inst, btn) => submitRecord(false, btn) },
        { label: '保存并立即同步', primary: true, onClick: (inst, btn) => submitRecord(true, btn) }
      ],
      onOpen: inst => {
        const provSel = inst.q('#mg-df-provider');
        provSel.addEventListener('change', () => {
          if (provSel.value === '__new__') {
            provSel.value = selectedProviderId;
            openQuickProviderModal(newId => populateProviderSelect(newId));
            return;
          }
          selectedProviderId = provSel.value;
          onProviderChanged();
        });

        inst.q('#mg-df-new-prov').addEventListener('click', () => {
          openQuickProviderModal(newId => populateProviderSelect(newId));
        });

        const combineDomain = () => {
          const root = inst.q('#mg-df-root-select').value;
          const pref = (inst.q('#mg-df-prefix').value || '').trim().replace(/\.+$/, '');
          if (!root) return;
          inst.q('#mg-df-domain').value = (!pref || pref === '@') ? root : `${pref}.${root}`;
          updatePreview();
        };
        inst.q('#mg-df-prefix').addEventListener('input', combineDomain);
        inst.q('#mg-df-root-select').addEventListener('change', combineDomain);
        inst.q('#mg-df-domain').addEventListener('input', updatePreview);

        inst.qa('#mg-df-rtype-seg .mg-seg-btn').forEach(btn => {
          btn.addEventListener('click', () => {
            recordType = btn.getAttribute('data-rtype');
            inst.qa('#mg-df-rtype-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
            syncRecordTypeUI();
          });
        });

        inst.q('#mg-df-ip4-src').addEventListener('change', syncSourceInputs);
        inst.q('#mg-df-ip6-src').addEventListener('change', syncSourceInputs);
        inst.qa('[data-ip4-url]').forEach(btn => {
          btn.addEventListener('click', () => { inst.q('#mg-df-ip4-url').value = btn.getAttribute('data-ip4-url'); });
        });
        inst.qa('[data-ip6-url]').forEach(btn => {
          btn.addEventListener('click', () => { inst.q('#mg-df-ip6-url').value = btn.getAttribute('data-ip6-url'); });
        });

        inst.q('#mg-df-probe4').addEventListener('click', e => runProbe('4', e.currentTarget));
        inst.q('#mg-df-probe6').addEventListener('click', e => runProbe('6', e.currentTarget));

        inst.qa('[data-interval]').forEach(btn => {
          btn.addEventListener('click', () => {
            inst.q('#mg-df-interval').value = btn.getAttribute('data-interval');
            updatePreview();
          });
        });
        inst.q('#mg-df-interval').addEventListener('input', updatePreview);
        inst.qa('[data-ttl]').forEach(btn => {
          btn.addEventListener('click', () => { inst.q('#mg-df-ttl').value = btn.getAttribute('data-ttl'); });
        });
        inst.qa('[data-line]').forEach(btn => {
          btn.addEventListener('click', () => { inst.q('#mg-df-line').value = btn.getAttribute('data-line'); });
        });

        populateProviderSelect(selectedProviderId);
        syncRecordTypeUI();
        syncSourceInputs();
        updatePreview();
      }
    });
  }

  /* ============== 24h IP History ============== */

  function renderHistory() {
    const selected = dom.histFilter.value;
    const rows = state.historyRecords.filter(it => !selected || it.section === selected);
    dom.histSummary.textContent = `最近 24 小时 · ${rows.length} 段 IP 记录`;
    dom.histBadge.textContent = `${state.historyRecords.length} 条变化`;
    if (!rows.length) {
      dom.histTableWrap.hidden = true;
      dom.histEmpty.hidden = false;
      return;
    }
    dom.histTableWrap.hidden = false;
    dom.histEmpty.hidden = true;
    dom.histTbody.innerHTML = rows.map(it => {
      const is6 = it.family === 'ipv6';
      return `<tr>
        <td class="mg-col-primary mg-mono mg-bold" data-label="域名">${MG.esc(it.domain || it.section)}</td>
        <td data-label="协议"><span class="mg-badge ${is6 ? 'is-ok' : 'is-info'}">${is6 ? 'IPv6' : 'IPv4'}</span></td>
        <td data-label="IP 地址"><code class="mg-ip">${MG.esc(it.ip)}</code></td>
        <td data-label="开始时间">${MG.esc(MG.fmtTime(it.start_time, { full: true }))}</td>
        <td data-label="结束时间">${it.active ? '<span class="mg-badge is-ok">使用中</span>' : MG.esc(MG.fmtTime(it.end_time, { full: true }))}</td>
        <td data-label="持续时间">${MG.esc(MG.fmtDuration(it.duration))}</td>
      </tr>`;
    }).join('');
  }

  async function loadHistory() {
    dom.histRefresh.disabled = true;
    dom.histSummary.textContent = '正在读取 24h IP 变化明细...';
    const res = await MG.get('ddns_history', { hours: 24 }, { arrayFields: ['records', 'sections'] });
    dom.histRefresh.disabled = false;
    state.historyLoaded = true;
    if (!res || res.success === false) {
      state.historyRecords = [];
      dom.histSummary.textContent = (res && res.message) || '读取失败';
      renderHistory();
      return;
    }
    state.historyRecords = MG.list(res.records);
    state.historySections = MG.list(res.sections);

    // Build filter options including disabled & historical sections
    const seen = new Map();
    state.historySections.forEach(s => {
      seen.set(s.name, { label: s.domain + (isEnabled(s.enabled) ? '' : '（已停用）') });
    });
    state.historyRecords.forEach(r => {
      if (r.section && !seen.has(r.section)) {
        seen.set(r.section, { label: (r.domain || r.section) + '（历史记录）' });
      }
    });
    const prev = dom.histFilter.value;
    dom.histFilter.innerHTML = '<option value="">全部记录（含已停用）</option>' +
      Array.from(seen.entries()).map(([sec, info]) => `<option value="${MG.esc(sec)}">${MG.esc(info.label)}</option>`).join('');
    dom.histFilter.value = seen.has(prev) ? prev : '';
    renderHistory();
  }

  function toggleHistory() {
    state.historyOpen = !state.historyOpen;
    dom.histBodyWrap.hidden = !state.historyOpen;
    dom.histHead.setAttribute('aria-expanded', state.historyOpen ? 'true' : 'false');
    dom.histToggleText.textContent = state.historyOpen ? '收起 ▴' : '展开 ▾';
    if (state.historyOpen && !state.historyLoaded) {
      loadHistory();
    }
  }

  /* ============== Event Listeners ============== */

  dom.refreshBtn.addEventListener('click', () => loadDdns(false));
  dom.syncAllBtn.addEventListener('click', () => triggerSync('', dom.syncAllBtn));
  dom.addBtn.addEventListener('click', () => openDdnsModal(null, { providerId: state.providerFilter !== 'all' ? state.providerFilter : '' }));
  dom.jobCancel.addEventListener('click', async () => {
    if (!state.activeJob) return;
    dom.jobCancel.disabled = true;
    await state.activeJob.cancel();
    state.activeJob = null;
    dom.jobSpin.hidden = true;
    dom.jobCard.className = 'mg-alert is-warn';
    dom.jobTitle.textContent = '已取消同步任务';
    dom.jobCancel.hidden = true;
  });

  dom.statusPills.addEventListener('click', e => {
    const pill = e.target.closest('.mg-pill[data-status]');
    if (!pill) return;
    state.statusFilter = pill.getAttribute('data-status');
    dom.statusPills.querySelectorAll('.mg-pill').forEach(p => p.classList.toggle('is-active', p === pill));
    renderGroups();
  });

  dom.providerFilter.addEventListener('change', () => {
    state.providerFilter = dom.providerFilter.value;
    renderGroups();
  });

  dom.searchInput.addEventListener('input', MG.debounce(() => {
    state.search = dom.searchInput.value;
    renderGroups();
  }, 150));

  dom.groups.addEventListener('change', async e => {
    const cb = e.target.closest('input[data-action="toggle"]');
    if (!cb) return;
    const id = cb.getAttribute('data-id');
    const nextVal = cb.checked ? 1 : 0;
    cb.disabled = true;
    const res = await MG.post('ddns_toggle', { id, enabled: nextVal });
    cb.disabled = false;
    if (!res || !res.success) {
      cb.checked = !cb.checked;
      MG.toast('err', (res && res.message) || '切换状态失败');
      return;
    }
    const rec = state.records.find(r => r.id === id);
    if (rec) rec.enabled = nextVal;
    updateCountsAndFilters();
    renderGroups();
    MG.toast('ok', nextVal ? '已启用该 DDNS 记录' : '已停用该 DDNS 记录');
  });

  dom.groups.addEventListener('click', async e => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const action = btn.getAttribute('data-action');
    if (action === 'add-for-provider') {
      openDdnsModal(null, { providerId: btn.getAttribute('data-provider') });
      return;
    }
    if (action === 'copy-val') {
      MG.copy(btn.getAttribute('data-val'), '已复制解析值');
      return;
    }
    const id = btn.getAttribute('data-id');
    const rec = state.records.find(r => r.id === id);
    if (!rec) return;

    if (action === 'sync-one') {
      triggerSync(id, btn);
    } else if (action === 'goto-acme') {
      const baseAcme = MG.ui ? MG.ui.url('acme') : (String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '') + '/acme');
      const qs = new URLSearchParams({ action: 'apply', domain: rec.domain || '' });
      if (rec.provider) qs.set('provider', rec.provider);
      window.location.href = baseAcme + '?' + qs.toString();
    } else if (action === 'edit') {
      openDdnsModal(rec);
    } else if (action === 'duplicate') {
      openDdnsModal(rec, { duplicate: true });
    } else if (action === 'delete') {
      const ok = await MG.confirm({
        title: '删除 DDNS 记录',
        message: `确定要删除动态 DNS 记录「${rec.domain}」(${rec.record_type || 'A'}) 吗？`,
        warning: '若有反向代理站点关联了此 DDNS 记录，系统将自动解除关联并降级为自定义域名，不会影响站点运行。',
        danger: true,
        confirmText: '确认删除'
      });
      if (!ok) return;
      const res = await MG.post('ddns_delete', { id });
      if (res && res.success) {
        MG.toast('ok', res.message || 'DDNS 记录已删除');
        loadDdns(true);
      } else {
        MG.toast('err', (res && res.message) || '删除失败');
      }
    }
  });

  dom.histHead.addEventListener('click', toggleHistory);
  dom.histHead.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      toggleHistory();
    }
  });
  dom.histFilter.addEventListener('change', renderHistory);
  dom.histRefresh.addEventListener('click', loadHistory);

  loadDdns(false);
})();
