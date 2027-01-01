(function () {
  'use strict';

  const VENDORS = {
    cloudflare: {
      label: 'Cloudflare',
      badgeCls: 'is-warn',
      caps: ['ddns', 'ssl'],
      desc: '全球主流 DNS，支持 API Token 自动反查 Zone ID 与小黄云代理'
    },
    aliyun: {
      label: '阿里云 DNS',
      badgeCls: 'is-info',
      caps: ['ddns', 'ssl'],
      desc: '阿里云解析 Alidns，使用 RAM AccessKey（建议仅授 AliyunDNSFullAccess）'
    },
    dnspod: {
      label: '腾讯云 DNSPod',
      badgeCls: 'is-primary',
      caps: ['ddns', 'ssl'],
      desc: '支持新版腾讯云 API v3 (TC3) 密钥以及旧版 DNSPod Token'
    },
    duckdns: {
      label: 'DuckDNS',
      badgeCls: 'is-accent',
      caps: ['ddns', 'ssl'],
      desc: '免费动态域名服务（*.duckdns.org），支持 DDNS 与 DNS-01 证书'
    },
    webhook: {
      label: '自定义 Webhook',
      badgeCls: 'is-muted',
      caps: ['ddns'],
      desc: '通过自定义 HTTP 请求更新任意 DDNS 网关，不支持 SSL DNS-01 签发'
    }
  };

  const WEBHOOK_TEMPLATES = {
    dyndns2: {
      label: 'DynDNS2 标准模板',
      method: 'GET',
      url: 'https://dynupdate.example.com/nic/update?hostname=#{domain}&myip=#{ip}',
      headers: 'Authorization: Basic YOUR_BASE64_USER_PASS\nUser-Agent: MiniGate-DDNS/2.0',
      body: '',
      success_match: 'good|nochg'
    },
    json_api: {
      label: 'JSON API 模板',
      method: 'POST',
      url: 'https://api.example.com/dns/update',
      headers: 'Content-Type: application/json\nAuthorization: Bearer YOUR_API_TOKEN',
      body: '{"domain":"#{domain}","type":"#{record_type}","ip4":"#{ip4}","ip6":"#{ip6}","ttl":#{ttl}}',
      success_match: 'ok|success|true'
    }
  };

  const WEBHOOK_VARS = [
    { key: '#{domain}', desc: '完整域名' },
    { key: '#{host}', desc: '主机记录' },
    { key: '#{root_domain}', desc: '根域名' },
    { key: '#{record_type}', desc: '记录类型' },
    { key: '#{ip}', desc: '当前更新值' },
    { key: '#{ip4}', desc: 'IPv4 地址' },
    { key: '#{ip6}', desc: 'IPv6 地址' },
    { key: '#{ttl}', desc: 'TTL 秒数' }
  ];

  const NOTIFIER_PRESETS = {
    feishu: {
      label: '飞书',
      badgeCls: 'is-info',
      urlLabel: '飞书自定义机器人 Webhook URL',
      urlPlaceholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx',
      secretLabel: '签名校验密钥（可选）',
      secretPlaceholder: '若机器人开启了签名校验请填写 Secret',
      showSecret: true
    },
    dingtalk: {
      label: '钉钉',
      badgeCls: 'is-primary',
      urlLabel: '钉钉自定义机器人 Webhook URL',
      urlPlaceholder: 'https://oapi.dingtalk.com/robot/send?access_token=xxxxxxxx',
      secretLabel: '加签密钥 SEC...（可选）',
      secretPlaceholder: 'SECxxxxxxxxxxxxxxxx',
      showSecret: true
    },
    wecom: {
      label: '企业微信',
      badgeCls: 'is-ok',
      urlLabel: '企业微信群机器人 Webhook URL',
      urlPlaceholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxxxxxx',
      showSecret: false
    },
    telegram: {
      label: 'Telegram',
      badgeCls: 'is-info',
      urlLabel: 'Bot Token 或完整 API URL',
      urlPlaceholder: '123456:ABC-DEF... 或 https://api.telegram.org/bot<TOKEN>/sendMessage',
      showChatId: true,
      showSecret: false
    },
    bark: {
      label: 'Bark',
      badgeCls: 'is-warn',
      urlLabel: 'Bark 推送地址',
      urlPlaceholder: 'https://api.day.app/YOUR_DEVICE_KEY/',
      showSecret: false
    },
    serverchan: {
      label: 'Server酱',
      badgeCls: 'is-accent',
      urlLabel: 'Server酱 / PushPlus 推送地址',
      urlPlaceholder: 'https://sctapi.ftqq.com/SCTxxxxxxxx.send',
      showSecret: false
    },
    custom: {
      label: '自定义 HTTP',
      badgeCls: 'is-muted',
      urlLabel: '目标 Webhook URL',
      urlPlaceholder: 'https://hooks.example.com/minigate',
      showCustom: true,
      showSecret: false
    }
  };

  const NOTIFY_EVENTS = [
    { id: 'ddns_ip_changed', label: 'DDNS IP 变更', desc: '公网 IPv4/IPv6 发生变化并更新成功' },
    { id: 'ddns_failed', label: 'DDNS 同步失败', desc: '连续失败时告警（恢复后自动发送恢复通知）' },
    { id: 'cert_expiring', label: 'SSL 证书即将到期', desc: '证书剩余有效期不足告警阈值' },
    { id: 'cert_renewed', label: 'SSL 证书续期成功', desc: '证书自动续期并重载 Nginx 完成' },
    { id: 'cert_renew_failed', label: 'SSL 证书续期失败', desc: 'ACME 签发或续期失败（恢复后自动通知）' },
    { id: 'lg_ip_banned', label: '登录防护封禁 IP', desc: '触发防爆破封禁恶意来源 IP 时通知' }
  ];

  const COOLDOWN_PRESETS = [
    { val: 0, label: '不限 (0秒)' },
    { val: 600, label: '10 分钟' },
    { val: 3600, label: '1 小时' },
    { val: 21600, label: '6 小时' },
    { val: 86400, label: '24 小时' }
  ];

  const state = {
    activeTab: 'dns',
    vendorFilter: 'all',
    search: '',
    providers: [],
    notifiers: [],
    loading: false
  };

  const dom = {
    summaryBadge: document.getElementById('mg-prov-summary-badge'),
    refreshBtn: document.getElementById('mg-prov-refresh'),
    addBtn: document.getElementById('mg-prov-add-btn'),
    dnsCount: document.getElementById('mg-dns-count'),
    notifierCount: document.getElementById('mg-notifier-count'),
    paneDns: document.getElementById('mg-pane-dns'),
    paneNotifier: document.getElementById('mg-pane-notifier'),
    vendorPills: document.getElementById('mg-dns-vendor-pills'),
    dnsSearch: document.getElementById('mg-dns-search'),
    dnsTableWrap: document.getElementById('mg-dns-table-wrap'),
    dnsTbody: document.getElementById('mg-dns-tbody'),
    dnsEmpty: document.getElementById('mg-dns-empty'),
    dnsEmptyAdd: document.getElementById('mg-dns-empty-add'),
    notifierTableWrap: document.getElementById('mg-notifier-table-wrap'),
    notifierTbody: document.getElementById('mg-notifier-tbody'),
    notifierEmpty: document.getElementById('mg-notifier-empty'),
    notifierEmptyAdd: document.getElementById('mg-notifier-empty-add')
  };

  function getCaps(p) {
    const caps = MG.list(p && p.capabilities);
    if (caps.length) return caps;
    const v = VENDORS[p && p.type];
    return v ? v.caps : ['ddns'];
  }

  function hasAnySecret(p) {
    if (!p) return false;
    if (p.type === 'webhook') return !!(p.webhook_url);
    const set = p.secrets_set || {};
    return Object.keys(set).some(k => !!set[k]);
  }

  function setSubtab(tab) {
    state.activeTab = tab === 'notifier' ? 'notifier' : 'dns';
    document.querySelectorAll('.mg-subtab[data-subtab]').forEach(btn => {
      const active = btn.getAttribute('data-subtab') === state.activeTab;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    dom.paneDns.hidden = state.activeTab !== 'dns';
    dom.paneNotifier.hidden = state.activeTab !== 'notifier';
    dom.addBtn.textContent = state.activeTab === 'dns' ? '+ 添加 DNS 服务商' : '+ 添加通知通道';
  }

  function updateSummary() {
    dom.dnsCount.textContent = String(state.providers.length);
    dom.notifierCount.textContent = String(state.notifiers.length);
    dom.summaryBadge.textContent = `${state.providers.length} 个 DNS 服务商 · ${state.notifiers.length} 个通知通道`;
  }

  function renderProviders() {
    const q = state.search.trim().toLowerCase();
    const list = state.providers.filter(p => {
      if (state.vendorFilter !== 'all' && p.type !== state.vendorFilter) return false;
      if (!q) return true;
      const domains = MG.list(p.domains_cache).join(' ').toLowerCase();
      return (p.name || '').toLowerCase().includes(q) ||
        (p.type || '').toLowerCase().includes(q) ||
        (p.note || '').toLowerCase().includes(q) ||
        domains.includes(q);
    });

    if (!state.providers.length) {
      dom.dnsTableWrap.hidden = true;
      dom.dnsEmpty.hidden = false;
      return;
    }

    dom.dnsTableWrap.hidden = false;
    dom.dnsEmpty.hidden = true;

    if (!list.length) {
      dom.dnsTbody.innerHTML = '<tr><td colspan="6"><div class="mg-empty"><div class="mg-empty-title">没有匹配的服务商</div><div class="mg-empty-desc">尝试调整厂商筛选或搜索关键词。</div></div></td></tr>';
      return;
    }

    dom.dnsTbody.innerHTML = list.map(p => {
      const v = VENDORS[p.type] || { label: p.type || '未知', badgeCls: 'is-muted', caps: ['ddns'] };
      const caps = getCaps(p);
      const ddnsCnt = Number(p.ddns_count) || 0;
      const certCnt = Number(p.cert_count) || 0;
      const enabled = p.enabled !== 0 && p.enabled !== '0' && p.enabled !== false;
      const credOk = hasAnySecret(p);
      const domains = MG.list(p.domains_cache);
      const capHtml =
        (caps.includes('ddns') ? '<span class="mg-badge is-info">DDNS</span>' : '') +
        (caps.includes('ssl')
          ? '<span class="mg-badge is-ok">SSL</span>'
          : '<span class="mg-badge is-muted" title="仅支持 DDNS，不支持 ACME DNS-01">不支持 SSL</span>');

      const domainPreview = domains.length
        ? `<div class="mg-xs mg-muted mg-truncate" title="${MG.esc(domains.join(', '))}">域名：${MG.esc(domains.slice(0, 3).join(', '))}${domains.length > 3 ? ` 等 ${domains.length} 个` : ''}</div>`
        : '';

      return `<tr class="${enabled ? '' : 'is-disabled'}" data-id="${MG.esc(p.id)}">
        <td class="mg-col-primary" data-label="服务商名称">
          <div class="mg-prov-cell-stack">
            <div class="mg-prov-meta-row">
              <span class="mg-dot ${enabled ? 'is-ok' : 'is-muted'}"></span>
              <span class="mg-bold">${MG.esc(p.name || p.id)}</span>
            </div>
            ${p.note ? `<span class="mg-xs mg-muted">${MG.esc(p.note)}</span>` : ''}
          </div>
        </td>
        <td data-label="厂商">
          <span class="mg-badge ${v.badgeCls}">${MG.esc(v.label)}</span>
          ${p.type === 'dnspod' ? `<span class="mg-xs mg-muted">${p.auth_mode === 'legacy' ? '旧版Token' : 'API v3'}</span>` : ''}
        </td>
        <td data-label="能力标签"><div class="mg-prov-meta-row">${capHtml}</div></td>
        <td data-label="引用与域名">
          <div class="mg-prov-refs">
            <span class="mg-small">${ddnsCnt} 条 DDNS · ${certCnt} 张证书</span>
            ${domainPreview}
          </div>
        </td>
        <td data-label="状态">
          <div class="mg-prov-meta-row">
            <span class="mg-badge ${enabled ? 'is-ok' : 'is-muted'}">${enabled ? '已启用' : '已停用'}</span>
            ${credOk ? '' : '<span class="mg-badge is-warn">待配凭证</span>'}
          </div>
        </td>
        <td class="mg-col-actions" data-label="操作">
          <div class="mg-btn-group">
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" data-action="test-provider" data-id="${MG.esc(p.id)}">测试连接</button>
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" data-action="edit-provider" data-id="${MG.esc(p.id)}">编辑</button>
            <button type="button" class="mg-btn mg-btn-danger-outline mg-btn-sm" data-action="delete-provider" data-id="${MG.esc(p.id)}">删除</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  function renderNotifiers() {
    if (!state.notifiers.length) {
      dom.notifierTableWrap.hidden = true;
      dom.notifierEmpty.hidden = false;
      return;
    }

    dom.notifierTableWrap.hidden = false;
    dom.notifierEmpty.hidden = true;

    const evMap = Object.create(null);
    NOTIFY_EVENTS.forEach(ev => { evMap[ev.id] = ev.label; });

    dom.notifierTbody.innerHTML = state.notifiers.map(n => {
      const preset = NOTIFIER_PRESETS[n.type] || { label: n.type || '自定义', badgeCls: 'is-muted' };
      const enabled = n.enabled !== 0 && n.enabled !== '0' && n.enabled !== false;
      const events = MG.list(n.events);
      const evHtml = events.length
        ? events.map(e => `<span class="mg-badge is-muted">${MG.esc(evMap[e] || e)}</span>`).join('')
        : '<span class="mg-xs mg-muted">未订阅事件</span>';
      const cd = Number(n.cooldown);
      const cdText = (!Number.isFinite(cd) || cd <= 0) ? '无冷却' : MG.fmtDuration(cd);

      return `<tr class="${enabled ? '' : 'is-disabled'}" data-id="${MG.esc(n.id)}">
        <td class="mg-col-primary" data-label="通道名称">
          <div class="mg-prov-cell-stack">
            <div class="mg-prov-meta-row">
              <span class="mg-dot ${enabled ? 'is-ok' : 'is-muted'}"></span>
              <span class="mg-bold">${MG.esc(n.name || n.id)}</span>
            </div>
            ${n.url_mask ? `<span class="mg-xs mg-mono mg-muted mg-truncate" title="${MG.esc(n.url_mask)}">${MG.esc(n.url_mask)}</span>` : ''}
          </div>
        </td>
        <td data-label="推送平台">
          <span class="mg-badge ${preset.badgeCls}">${MG.esc(preset.label)}</span>
        </td>
        <td data-label="订阅事件">
          <div class="mg-prov-meta-row">${evHtml}</div>
        </td>
        <td data-label="冷却时间">
          <span class="mg-small">${MG.esc(cdText)}</span>
        </td>
        <td data-label="状态">
          <span class="mg-badge ${enabled ? 'is-ok' : 'is-muted'}">${enabled ? '已启用' : '已停用'}</span>
        </td>
        <td class="mg-col-actions" data-label="操作">
          <div class="mg-btn-group">
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" data-action="test-notifier" data-id="${MG.esc(n.id)}">发送测试</button>
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" data-action="edit-notifier" data-id="${MG.esc(n.id)}">编辑</button>
            <button type="button" class="mg-btn mg-btn-danger-outline mg-btn-sm" data-action="delete-notifier" data-id="${MG.esc(n.id)}">删除</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  async function loadAll(silent) {
    state.loading = true;
    dom.refreshBtn.disabled = true;
    const [pRes, nRes] = await Promise.all([
      MG.get('provider_list', null, { arrayFields: ['providers'] }),
      MG.get('notifier_list', null, { arrayFields: ['notifiers'] })
    ]);
    state.loading = false;
    dom.refreshBtn.disabled = false;

    if (pRes && pRes.success !== false) {
      state.providers = MG.list(pRes.providers);
    } else if (!silent) {
      MG.toast('err', (pRes && pRes.message) || '加载 DNS 服务商列表失败');
    }

    if (nRes && nRes.success !== false) {
      state.notifiers = MG.list(nRes.notifiers);
    } else if (!silent) {
      MG.toast('err', (nRes && nRes.message) || '加载通知通道列表失败');
    }

    updateSummary();
    renderProviders();
    renderNotifiers();
  }

  /* ============== DNS Provider Modal ============== */

  function openProviderModal(existing) {
    const isEdit = !!(existing && existing.id);
    let currentId = isEdit ? existing.id : '';
    let currentType = (existing && existing.type) || 'cloudflare';
    let currentAuthMode = (existing && existing.auth_mode) || 'v3';
    const setMap = (existing && existing.secrets_set) || {};
    const maskMap = (existing && existing.secrets_mask) || {};

    function secretPh(key, fallback) {
      if (isEdit && setMap[key]) {
        return maskMap[key] || '••••••••（已保存，留空保持不变）';
      }
      return fallback;
    }

    function secretHint(key, extra) {
      const keep = (isEdit && setMap[key]) ? '已配置密钥，留空保持原密钥不变。' : '';
      return keep + (extra || '');
    }

    const bodyHtml = `
      <div class="mg-stack">
        <div class="mg-form-grid">
          <div class="mg-field">
            <label class="mg-label" for="mg-pf-name">服务商名称 <span class="is-req">*</span></label>
            <input type="text" id="mg-pf-name" class="mg-input mg-input-full" placeholder="例如：主站 Cloudflare" value="${MG.esc((existing && existing.name) || '')}" />
          </div>
          <div class="mg-field">
            <label class="mg-label">启用状态</label>
            <label class="mg-switch mg-prov-switch-pad">
              <input type="checkbox" id="mg-pf-enabled" ${(!existing || existing.enabled !== 0 && existing.enabled !== '0' && existing.enabled !== false) ? 'checked' : ''} />
              <span class="mg-switch-track"></span>
              <span class="mg-switch-label">启用此服务商</span>
            </label>
          </div>
          <div class="mg-field is-full">
            <label class="mg-label">服务商厂商 <span class="is-req">*</span></label>
            <div class="mg-segmented" id="mg-pf-vendor-seg">
              ${Object.keys(VENDORS).map(k => `<button type="button" class="mg-seg-btn ${k === currentType ? 'is-active' : ''}" data-vendor="${k}">${MG.esc(VENDORS[k].label)}</button>`).join('')}
            </div>
            <div class="mg-hint" id="mg-pf-vendor-desc">${MG.esc((VENDORS[currentType] || {}).desc || '')}</div>
          </div>
        </div>

        <div id="mg-pf-dynamic" class="mg-stack"></div>

        <div class="mg-field">
          <label class="mg-label" for="mg-pf-note">备注（可选）</label>
          <input type="text" id="mg-pf-note" class="mg-input mg-input-full" placeholder="例如：家用宽带域名账号" value="${MG.esc((existing && existing.note) || '')}" />
        </div>

        <div id="mg-pf-test-result" hidden></div>
      </div>
    `;

    let m = null;

    function renderDynamicFields() {
      const box = m.q('#mg-pf-dynamic');
      const desc = m.q('#mg-pf-vendor-desc');
      if (desc) desc.textContent = (VENDORS[currentType] || {}).desc || '';

      if (currentType === 'cloudflare') {
        box.innerHTML = `
          <div class="mg-form-grid">
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-api-token">API Token ${isEdit && setMap.api_token ? '' : '<span class="is-req">*</span>'}</label>
              <input type="password" id="mg-pf-api-token" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${MG.esc(secretPh('api_token', '粘贴 Cloudflare API Token（需 Zone:Read + DNS:Edit 权限）'))}" />
              <div class="mg-hint">${MG.esc(secretHint('api_token', '建议使用最小权限 API Token（Zone:Zone:Read 与 Zone:DNS:Edit）。'))}</div>
            </div>
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-zone-id">Zone ID（可选）</label>
              <input type="text" id="mg-pf-zone-id" class="mg-input mg-input-full mg-mono" placeholder="可留空，系统将按域名自动反查 Zone ID" value="${MG.esc((existing && existing.zone_id) || '')}" />
              <div class="mg-hint">可留空自动反查；仅当令牌无 Zone:Read 权限时才需要手动填写。</div>
            </div>
          </div>
        `;
      } else if (currentType === 'aliyun') {
        box.innerHTML = `
          <div class="mg-form-grid">
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-ak-id">AccessKey ID ${isEdit && setMap.access_key_id ? '' : '<span class="is-req">*</span>'}</label>
              <input type="text" id="mg-pf-ak-id" class="mg-input mg-input-full mg-mono" autocomplete="off" placeholder="${MG.esc(secretPh('access_key_id', 'LTAI...'))}" />
              <div class="mg-hint">${MG.esc(secretHint('access_key_id', ''))}</div>
            </div>
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-ak-secret">AccessKey Secret ${isEdit && setMap.access_key_secret ? '' : '<span class="is-req">*</span>'}</label>
              <input type="password" id="mg-pf-ak-secret" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${MG.esc(secretPh('access_key_secret', '输入 AccessKey Secret'))}" />
              <div class="mg-hint">${MG.esc(secretHint('access_key_secret', ''))}</div>
            </div>
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-region">区域 Region（可选）</label>
              <input type="text" id="mg-pf-region" class="mg-input mg-input-full" placeholder="默认 cn-hangzhou" value="${MG.esc((existing && existing.region) || '')}" />
            </div>
          </div>
        `;
      } else if (currentType === 'dnspod') {
        const isLegacy = currentAuthMode === 'legacy';
        box.innerHTML = `
          <div class="mg-field">
            <label class="mg-label">鉴权模式</label>
            <div class="mg-segmented" id="mg-pf-dp-mode">
              <button type="button" class="mg-seg-btn ${!isLegacy ? 'is-active' : ''}" data-mode="v3">腾讯云 API v3（推荐）</button>
              <button type="button" class="mg-seg-btn ${isLegacy ? 'is-active' : ''}" data-mode="legacy">旧版 DNSPod Token</button>
            </div>
          </div>
          ${!isLegacy ? `
          <div class="mg-form-grid">
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-secret-id">SecretId ${isEdit && setMap.secret_id ? '' : '<span class="is-req">*</span>'}</label>
              <input type="text" id="mg-pf-secret-id" class="mg-input mg-input-full mg-mono" autocomplete="off" placeholder="${MG.esc(secretPh('secret_id', 'AKID...'))}" />
              <div class="mg-hint">${MG.esc(secretHint('secret_id', '腾讯云控制台访问管理 CAM API 密钥。'))}</div>
            </div>
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-secret-key">SecretKey ${isEdit && setMap.secret_key ? '' : '<span class="is-req">*</span>'}</label>
              <input type="password" id="mg-pf-secret-key" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${MG.esc(secretPh('secret_key', '输入 SecretKey'))}" />
              <div class="mg-hint">${MG.esc(secretHint('secret_key', ''))}</div>
            </div>
          </div>` : `
          <div class="mg-form-grid">
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-dp-id">DNSPod ID ${isEdit && setMap.dp_id ? '' : '<span class="is-req">*</span>'}</label>
              <input type="text" id="mg-pf-dp-id" class="mg-input mg-input-full mg-mono" autocomplete="off" placeholder="${MG.esc(secretPh('dp_id', '数字 ID'))}" />
              <div class="mg-hint">${MG.esc(secretHint('dp_id', '旧版 DNSPod Token 的 ID 部分。'))}</div>
            </div>
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-dp-key">DNSPod Token ${isEdit && setMap.dp_key ? '' : '<span class="is-req">*</span>'}</label>
              <input type="password" id="mg-pf-dp-key" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${MG.esc(secretPh('dp_key', '输入 Token 密钥'))}" />
              <div class="mg-hint">${MG.esc(secretHint('dp_key', ''))}</div>
            </div>
          </div>`}
        `;
        box.querySelectorAll('#mg-pf-dp-mode .mg-seg-btn').forEach(btn => {
          btn.addEventListener('click', () => {
            currentAuthMode = btn.getAttribute('data-mode');
            renderDynamicFields();
          });
        });
      } else if (currentType === 'duckdns') {
        const existingDomains = MG.list(existing && existing.domains_cache).join(', ');
        box.innerHTML = `
          <div class="mg-form-grid">
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-duck-token">DuckDNS Token ${isEdit && setMap.token ? '' : '<span class="is-req">*</span>'}</label>
              <input type="password" id="mg-pf-duck-token" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${MG.esc(secretPh('token', '粘贴 DuckDNS 账号 Token'))}" />
              <div class="mg-hint">${MG.esc(secretHint('token', ''))}</div>
            </div>
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-duck-domains">关联子域名（可选）</label>
              <input type="text" id="mg-pf-duck-domains" class="mg-input mg-input-full mg-mono" placeholder="myhome.duckdns.org（多个用逗号分隔，用于快捷选择）" value="${MG.esc(existingDomains)}" />
            </div>
          </div>
        `;
      } else if (currentType === 'webhook') {
        box.innerHTML = `
          <div class="mg-alert is-warn">
            <div class="mg-alert-body">自定义 Webhook 通道仅支持 <strong>DDNS</strong> 更新，不支持 SSL 证书 DNS-01 自动签发。</div>
          </div>
          <div class="mg-field">
            <label class="mg-label">一键套用模板</label>
            <div class="mg-chips">
              <button type="button" class="mg-chip" data-tpl="dyndns2">DynDNS2 标准模板</button>
              <button type="button" class="mg-chip" data-tpl="json_api">JSON API 模板</button>
            </div>
          </div>
          <div class="mg-form-grid">
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-wh-method">请求方法</label>
              <select id="mg-pf-wh-method" class="mg-select mg-select-full">
                ${['GET', 'POST', 'PUT', 'PATCH'].map(me => `<option value="${me}" ${((existing && existing.webhook_method) || 'GET').toUpperCase() === me ? 'selected' : ''}>${me}</option>`).join('')}
              </select>
            </div>
            <div class="mg-field">
              <label class="mg-label" for="mg-pf-wh-match">成功响应匹配词（可选）</label>
              <input type="text" id="mg-pf-wh-match" class="mg-input mg-input-full mg-mono" placeholder="例如：good|nochg 或 ok|success" value="${MG.esc((existing && existing.webhook_success_match) || '')}" />
            </div>
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-wh-url">Webhook URL <span class="is-req">*</span></label>
              <input type="text" id="mg-pf-wh-url" class="mg-input mg-input-full mg-mono" placeholder="https://api.example.com/update?host=#{domain}&ip=#{ip}" value="${MG.esc((existing && existing.webhook_url) || '')}" />
            </div>
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-wh-headers">请求头 Headers（可选，每行一条 Key: Value）</label>
              <textarea id="mg-pf-wh-headers" class="mg-textarea" rows="3" placeholder="Content-Type: application/json&#10;Authorization: Bearer YOUR_TOKEN">${MG.esc((existing && existing.webhook_headers) || '')}</textarea>
            </div>
            <div class="mg-field is-full">
              <label class="mg-label" for="mg-pf-wh-body">请求体 Body（POST/PUT/PATCH 可选）</label>
              <textarea id="mg-pf-wh-body" class="mg-textarea" rows="3" placeholder='{"domain":"#{domain}","type":"#{record_type}","ip4":"#{ip4}","ip6":"#{ip6}","ttl":#{ttl}}'>${MG.esc((existing && existing.webhook_body) || '')}</textarea>
            </div>
          </div>
          <div class="mg-field">
            <label class="mg-label">可用模板变量（点击复制）</label>
            <div class="mg-prov-vars">
              ${WEBHOOK_VARS.map(v => `<button type="button" class="mg-chip mg-mono" data-copy-var="${MG.esc(v.key)}" title="${MG.esc(v.desc)}">${MG.esc(v.key)} · ${MG.esc(v.desc)}</button>`).join('')}
            </div>
          </div>
        `;
        box.querySelectorAll('[data-tpl]').forEach(btn => {
          btn.addEventListener('click', () => {
            const tpl = WEBHOOK_TEMPLATES[btn.getAttribute('data-tpl')];
            if (!tpl) return;
            m.q('#mg-pf-wh-method').value = tpl.method;
            m.q('#mg-pf-wh-url').value = tpl.url;
            m.q('#mg-pf-wh-headers').value = tpl.headers;
            m.q('#mg-pf-wh-body').value = tpl.body;
            m.q('#mg-pf-wh-match').value = tpl.success_match;
            MG.toast('info', `已套用「${tpl.label}」，请替换其中的占位密钥`);
          });
        });
        box.querySelectorAll('[data-copy-var]').forEach(btn => {
          btn.addEventListener('click', () => MG.copy(btn.getAttribute('data-copy-var'), '已复制变量占位符'));
        });
      }
    }

    function collectPayload() {
      const name = (m.q('#mg-pf-name').value || '').trim();
      if (!name) {
        m.focusError(null, '#mg-pf-name');
        m.setStatus('请填写服务商名称', 'err');
        return null;
      }
      const payload = {
        name,
        type: currentType,
        enabled: m.q('#mg-pf-enabled').checked ? 1 : 0,
        note: (m.q('#mg-pf-note').value || '').trim(),
        secrets: {}
      };
      if (currentId) payload.id = currentId;

      if (currentType === 'cloudflare') {
        const token = (m.q('#mg-pf-api-token').value || '').trim();
        if (!isEdit && !currentId && !token) {
          m.focusError(null, '#mg-pf-api-token');
          m.setStatus('请填写 Cloudflare API Token', 'err');
          return null;
        }
        if (token) payload.secrets.api_token = token;
        payload.zone_id = (m.q('#mg-pf-zone-id').value || '').trim();
      } else if (currentType === 'aliyun') {
        const akId = (m.q('#mg-pf-ak-id').value || '').trim();
        const akSec = (m.q('#mg-pf-ak-secret').value || '').trim();
        if (!isEdit && !currentId && (!akId || !akSec)) {
          m.focusError(null, !akId ? '#mg-pf-ak-id' : '#mg-pf-ak-secret');
          m.setStatus('请填写阿里云 AccessKey ID 与 Secret', 'err');
          return null;
        }
        if (akId) payload.secrets.access_key_id = akId;
        if (akSec) payload.secrets.access_key_secret = akSec;
        payload.region = (m.q('#mg-pf-region').value || '').trim();
      } else if (currentType === 'dnspod') {
        payload.auth_mode = currentAuthMode;
        if (currentAuthMode === 'legacy') {
          const id = (m.q('#mg-pf-dp-id').value || '').trim();
          const key = (m.q('#mg-pf-dp-key').value || '').trim();
          if (!isEdit && !currentId && (!id || !key)) {
            m.focusError(null, !id ? '#mg-pf-dp-id' : '#mg-pf-dp-key');
            m.setStatus('请填写旧版 DNSPod ID 与 Token', 'err');
            return null;
          }
          if (id) payload.secrets.dp_id = id;
          if (key) payload.secrets.dp_key = key;
        } else {
          const sid = (m.q('#mg-pf-secret-id').value || '').trim();
          const skey = (m.q('#mg-pf-secret-key').value || '').trim();
          if (!isEdit && !currentId && (!sid || !skey)) {
            m.focusError(null, !sid ? '#mg-pf-secret-id' : '#mg-pf-secret-key');
            m.setStatus('请填写腾讯云 SecretId 与 SecretKey', 'err');
            return null;
          }
          if (sid) payload.secrets.secret_id = sid;
          if (skey) payload.secrets.secret_key = skey;
        }
      } else if (currentType === 'duckdns') {
        const tok = (m.q('#mg-pf-duck-token').value || '').trim();
        const doms = (m.q('#mg-pf-duck-domains').value || '').trim();
        if (!isEdit && !currentId && !tok) {
          m.focusError(null, '#mg-pf-duck-token');
          m.setStatus('请填写 DuckDNS Token', 'err');
          return null;
        }
        if (tok) payload.secrets.token = tok;
        if (doms) {
          payload.domains = doms;
          payload.secrets.domain_name = doms;
        }
      } else if (currentType === 'webhook') {
        const url = (m.q('#mg-pf-wh-url').value || '').trim();
        if (!/^https?:\/\//i.test(url)) {
          m.focusError(null, '#mg-pf-wh-url');
          m.setStatus('Webhook URL 必须以 http:// 或 https:// 开头', 'err');
          return null;
        }
        payload.webhook_method = m.q('#mg-pf-wh-method').value;
        payload.webhook_url = url;
        payload.webhook_headers = m.q('#mg-pf-wh-headers').value;
        payload.webhook_body = m.q('#mg-pf-wh-body').value;
        payload.webhook_success_match = (m.q('#mg-pf-wh-match').value || '').trim();
      }
      return payload;
    }

    async function saveProvider(closeAfter, btn) {
      const payload = collectPayload();
      if (!payload) return null;
      if (btn) btn.disabled = true;
      m.setStatus('正在保存服务商配置...', '');
      const res = await MG.post('provider_save', payload);
      if (btn) btn.disabled = false;
      if (!res || !res.success) {
        m.setStatus((res && res.message) || '保存失败', 'err');
        return null;
      }
      if (res.id) currentId = res.id;
      await loadAll(true);
      if (closeAfter) {
        m.close();
        MG.toast('ok', res.message || '服务商已保存');
      } else {
        m.setStatus('已保存，正在测试连接...', '');
      }
      return currentId;
    }

    async function testInModal(btn) {
      const id = await saveProvider(false, btn);
      if (!id) return;
      btn.disabled = true;
      const box = m.q('#mg-pf-test-result');
      box.hidden = false;
      box.className = 'mg-prov-test-box';
      box.innerHTML = '<span class="mg-spin"></span> 正在连接服务商 API 验证凭证并拉取域名列表...';
      const res = await MG.post('provider_test', { id }, { arrayFields: ['domains'] });
      btn.disabled = false;
      if (res && res.success) {
        const doms = MG.list(res.domains);
        box.className = 'mg-prov-test-box is-ok';
        box.innerHTML = `<div class="mg-bold mg-ok">✓ ${MG.esc(res.message || '连接测试成功')}</div>` +
          (doms.length
            ? `<div class="mg-small mg-muted mg-prov-mt-sm">已拉取到 ${doms.length} 个托管域名：</div><div class="mg-chips mg-prov-mt-sm">${doms.map(d => `<span class="mg-chip is-active mg-mono">${MG.esc(d)}</span>`).join('')}</div>`
            : '<div class="mg-xs mg-muted mg-prov-mt-sm">未返回域名列表（可直接手动输入域名使用）。</div>');
        m.setStatus('连接测试通过', 'ok');
        loadAll(true);
      } else {
        box.className = 'mg-prov-test-box is-err';
        box.innerHTML = `<div class="mg-bold mg-err">✕ ${MG.esc((res && res.message) || '连接测试失败')}</div>`;
        m.setStatus('连接测试未通过', 'err');
      }
    }

    m = MG.modal({
      title: isEdit ? `编辑 DNS 服务商：${existing.name || existing.id}` : '添加 DNS 服务商',
      subtitle: '同一服务商凭证可同时用于多条 DDNS 记录与 SSL 通配符证书',
      size: 'lg',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '测试连接', cls: 'mg-btn-secondary', onClick: (inst, btn) => testInModal(btn) },
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        { label: '保存', primary: true, onClick: (inst, btn) => saveProvider(true, btn) }
      ],
      onOpen: inst => {
        inst.qa('#mg-pf-vendor-seg .mg-seg-btn').forEach(btn => {
          btn.addEventListener('click', () => {
            currentType = btn.getAttribute('data-vendor');
            inst.qa('#mg-pf-vendor-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
            renderDynamicFields();
          });
        });
        renderDynamicFields();
      }
    });
  }

  async function handleTestProviderRow(id, btn) {
    btn.disabled = true;
    const orig = btn.textContent;
    btn.innerHTML = '<span class="mg-spin"></span> 测试中';
    const res = await MG.post('provider_test', { id }, { arrayFields: ['domains'] });
    btn.disabled = false;
    btn.textContent = orig;
    if (res && res.success) {
      const doms = MG.list(res.domains);
      MG.toast('ok', (res.message || '连接成功') + (doms.length ? `（拉取到 ${doms.length} 个域名）` : ''));
      loadAll(true);
    } else {
      MG.toast('err', (res && res.message) || '连接测试失败');
    }
  }

  function showBlockedDeleteModal(providerName, refs, message) {
    const ddnsRefs = MG.list(refs && refs.ddns);
    const certRefs = MG.list(refs && refs.certs);
    const html = `
      <div class="mg-stack">
        <div class="mg-alert is-err">
          <div class="mg-alert-body">${MG.esc(message || `服务商「${providerName}」仍被以下资源引用，请先解绑或删除关联项后再删除服务商。`)}</div>
        </div>
        ${ddnsRefs.length ? `
          <div class="mg-field">
            <div class="mg-label">关联的动态 DNS 记录 (${ddnsRefs.length})</div>
            <div class="mg-ref-list">
              ${ddnsRefs.map(r => `<div class="mg-row"><span class="mg-badge is-info">DDNS</span><span class="mg-mono">${MG.esc(typeof r === 'string' ? r : (r.domain || r.id))}</span></div>`).join('')}
            </div>
          </div>` : ''}
        ${certRefs.length ? `
          <div class="mg-field">
            <div class="mg-label">关联的 SSL 证书 (${certRefs.length})</div>
            <div class="mg-ref-list">
              ${certRefs.map(c => `<div class="mg-row"><span class="mg-badge is-ok">SSL</span><span class="mg-mono">${MG.esc(typeof c === 'string' ? c : (c.name || c.id))}</span></div>`).join('')}
            </div>
          </div>` : ''}
      </div>
    `;
    MG.modal({
      title: '无法删除正在使用的服务商',
      size: 'sm',
      body: html,
      footer: [{ label: '我知道了', primary: true }]
    });
  }

  async function handleDeleteProvider(p) {
    const ok = await MG.confirm({
      title: '删除 DNS 服务商',
      message: `确定要删除服务商「${p.name || p.id}」吗？此操作将永久移除其已保存的 API 凭证。`,
      warning: (Number(p.ddns_count) > 0 || Number(p.cert_count) > 0)
        ? `当前检测到 ${p.ddns_count || 0} 条 DDNS 与 ${p.cert_count || 0} 张证书引用此服务商，系统将阻止误删并列出关联项。`
        : undefined,
      danger: true,
      confirmText: '确认删除'
    });
    if (!ok) return;

    const res = await MG.post('provider_delete', { id: p.id });
    if (res && res.success) {
      MG.toast('ok', res.message || '服务商已删除');
      loadAll(true);
    } else if (res && res.refs && (MG.list(res.refs.ddns).length || MG.list(res.refs.certs).length)) {
      showBlockedDeleteModal(p.name || p.id, res.refs, res.message);
    } else {
      MG.toast('err', (res && res.message) || '删除失败');
    }
  }

  /* ============== Event Notifier Modal ============== */

  function openNotifierModal(existing) {
    const isEdit = !!(existing && existing.id);
    let currentId = isEdit ? existing.id : '';
    let currentType = (existing && existing.type) || 'feishu';
    const selectedEvents = new Set(isEdit ? MG.list(existing.events) : ['ddns_failed', 'cert_expiring', 'cert_renew_failed', 'lg_ip_banned']);
    const initialCooldown = (existing && existing.cooldown !== undefined && existing.cooldown !== '') ? Number(existing.cooldown) : 3600;

    const bodyHtml = `
      <div class="mg-stack">
        <div class="mg-field">
          <label class="mg-label">一键选择推送平台预设</label>
          <div class="mg-chips" id="mg-nf-presets">
            ${Object.keys(NOTIFIER_PRESETS).map(k => `<button type="button" class="mg-chip ${k === currentType ? 'is-active' : ''}" data-preset="${k}">${MG.esc(NOTIFIER_PRESETS[k].label)}</button>`).join('')}
          </div>
        </div>

        <div class="mg-form-grid">
          <div class="mg-field">
            <label class="mg-label" for="mg-nf-name">通道名称 <span class="is-req">*</span></label>
            <input type="text" id="mg-nf-name" class="mg-input mg-input-full" placeholder="例如：运维飞书群" value="${MG.esc((existing && existing.name) || '')}" />
          </div>
          <div class="mg-field">
            <label class="mg-label">启用状态</label>
            <label class="mg-switch mg-prov-switch-pad">
              <input type="checkbox" id="mg-nf-enabled" ${(!existing || existing.enabled !== 0 && existing.enabled !== '0' && existing.enabled !== false) ? 'checked' : ''} />
              <span class="mg-switch-track"></span>
              <span class="mg-switch-label">启用此通知通道</span>
            </label>
          </div>
        </div>

        <div id="mg-nf-dynamic" class="mg-stack"></div>

        <div class="mg-field">
          <label class="mg-label">订阅事件</label>
          <div class="mg-event-grid">
            ${NOTIFY_EVENTS.map(ev => `
              <label class="mg-event-item">
                <input type="checkbox" class="mg-nf-event-cb" value="${MG.esc(ev.id)}" ${selectedEvents.has(ev.id) ? 'checked' : ''} />
                <span class="mg-event-item-text">
                  <span class="mg-bold mg-small">${MG.esc(ev.label)}</span>
                  <span class="mg-xs mg-muted">${MG.esc(ev.desc)}</span>
                </span>
              </label>
            `).join('')}
          </div>
        </div>

        <div class="mg-field">
          <label class="mg-label" for="mg-nf-cooldown">告警冷却时间（秒）</label>
          <div class="mg-row">
            <input type="number" id="mg-nf-cooldown" class="mg-input mg-prov-cooldown-input" min="0" max="604800" step="60" value="${Number.isFinite(initialCooldown) ? initialCooldown : 3600}" />
            <div class="mg-chips">
              ${COOLDOWN_PRESETS.map(p => `<button type="button" class="mg-chip" data-cd="${p.val}">${MG.esc(p.label)}</button>`).join('')}
            </div>
          </div>
          <div class="mg-hint">同类告警在冷却时间内不会重复刷屏；恢复事件不受冷却限制。</div>
        </div>
      </div>
    `;

    let m = null;

    function renderNotifierFields() {
      const preset = NOTIFIER_PRESETS[currentType] || NOTIFIER_PRESETS.custom;
      const urlPh = (isEdit && existing.url_set)
        ? (existing.url_mask || '已保存推送地址，留空保持不变')
        : preset.urlPlaceholder;
      const urlHint = (isEdit && existing.url_set) ? '已保存 Webhook URL，留空保持原地址不变。' : '';
      const secPh = (isEdit && existing.secret_set)
        ? '••••••••（已保存，留空保持不变）'
        : (preset.secretPlaceholder || '');

      let html = `
        <div class="mg-form-grid">
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-nf-url">${MG.esc(preset.urlLabel)} ${isEdit && existing.url_set ? '' : '<span class="is-req">*</span>'}</label>
            <input type="text" id="mg-nf-url" class="mg-input mg-input-full mg-mono" autocomplete="off" placeholder="${MG.esc(urlPh)}" />
            ${urlHint ? `<div class="mg-hint">${MG.esc(urlHint)}</div>` : ''}
          </div>
      `;

      if (preset.showSecret) {
        html += `
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-nf-secret">${MG.esc(preset.secretLabel)}</label>
            <input type="password" id="mg-nf-secret" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${MG.esc(secPh)}" />
            ${isEdit && existing.secret_set ? '<div class="mg-hint">已保存签名密钥，留空保持不变。</div>' : ''}
          </div>
        `;
      }

      if (preset.showChatId) {
        html += `
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-nf-chat-id">Telegram Chat ID <span class="is-req">*</span></label>
            <input type="text" id="mg-nf-chat-id" class="mg-input mg-input-full mg-mono" placeholder="例如：123456789 或 -100xxxxxxxxxx" value="${MG.esc((existing && existing.chat_id) || '')}" />
          </div>
        `;
      }

      if (preset.showCustom) {
        html += `
          <div class="mg-field">
            <label class="mg-label" for="mg-nf-method">HTTP 方法</label>
            <select id="mg-nf-method" class="mg-select mg-select-full">
              ${['POST', 'PUT', 'PATCH', 'GET'].map(me => `<option value="${me}" ${((existing && existing.method) || 'POST').toUpperCase() === me ? 'selected' : ''}>${me}</option>`).join('')}
            </select>
          </div>
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-nf-headers">自定义 Headers（可选，每行一条 Key: Value）</label>
            <textarea id="mg-nf-headers" class="mg-textarea" rows="2" placeholder="Content-Type: application/json">${MG.esc((existing && existing.headers) || '')}</textarea>
          </div>
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-nf-body">请求体模板（可选，支持 #{event} #{title} #{message} #{time} #{host}）</label>
            <textarea id="mg-nf-body" class="mg-textarea" rows="3" placeholder='{"event":"#{event}","title":"#{title}","message":"#{message}","time":"#{time}","host":"#{host}"}'>${MG.esc((existing && existing.body_template) || '')}</textarea>
          </div>
        `;
      }

      html += '</div>';
      m.q('#mg-nf-dynamic').innerHTML = html;
    }

    function collectNotifier() {
      const name = (m.q('#mg-nf-name').value || '').trim();
      if (!name) {
        m.focusError(null, '#mg-nf-name');
        m.setStatus('请填写通道名称', 'err');
        return null;
      }
      const urlEl = m.q('#mg-nf-url');
      const url = urlEl ? urlEl.value.trim() : '';
      if (!isEdit && !currentId && !url) {
        m.focusError(null, '#mg-nf-url');
        m.setStatus('请填写推送 URL / Token', 'err');
        return null;
      }
      const events = m.qa('.mg-nf-event-cb:checked').map(cb => cb.value);
      const cooldown = Math.max(0, parseInt(m.q('#mg-nf-cooldown').value, 10) || 0);
      const payload = {
        name,
        type: currentType,
        enabled: m.q('#mg-nf-enabled').checked ? 1 : 0,
        events,
        cooldown
      };
      if (currentId) payload.id = currentId;
      if (url) payload.url = url;
      const secEl = m.q('#mg-nf-secret');
      if (secEl && secEl.value.trim()) payload.secret = secEl.value.trim();
      const chatEl = m.q('#mg-nf-chat-id');
      if (chatEl) {
        const cid = chatEl.value.trim();
        if (currentType === 'telegram' && !cid) {
          m.focusError(null, '#mg-nf-chat-id');
          m.setStatus('Telegram 通道必须填写 Chat ID', 'err');
          return null;
        }
        payload.chat_id = cid;
      }
      const methodEl = m.q('#mg-nf-method');
      if (methodEl) payload.method = methodEl.value;
      const headersEl = m.q('#mg-nf-headers');
      if (headersEl) payload.headers = headersEl.value;
      const bodyEl = m.q('#mg-nf-body');
      if (bodyEl) payload.body_template = bodyEl.value;
      return payload;
    }

    async function saveNotifier(closeAfter, btn) {
      const payload = collectNotifier();
      if (!payload) return null;
      if (btn) btn.disabled = true;
      m.setStatus('正在保存通知通道...', '');
      const res = await MG.post('notifier_save', payload);
      if (btn) btn.disabled = false;
      if (!res || !res.success) {
        m.setStatus((res && res.message) || '保存失败', 'err');
        return null;
      }
      if (res.id) currentId = res.id;
      await loadAll(true);
      if (closeAfter) {
        m.close();
        MG.toast('ok', res.message || '通知通道已保存');
      }
      return currentId;
    }

    async function testNotifierInModal(btn) {
      const id = await saveNotifier(false, btn);
      if (!id) return;
      btn.disabled = true;
      m.setStatus('正在发送测试通知...', '');
      const res = await MG.post('notifier_test', { id });
      btn.disabled = false;
      if (res && res.success) {
        m.setStatus('✓ ' + (res.message || '测试通知已发送'), 'ok');
        MG.toast('ok', res.message || '测试通知已发送');
      } else {
        m.setStatus('✕ ' + ((res && res.message) || '发送失败'), 'err');
      }
    }

    m = MG.modal({
      title: isEdit ? `编辑通知通道：${existing.name || existing.id}` : '添加事件通知通道',
      subtitle: '支持飞书 / 钉钉 / 企业微信 / Telegram / Bark / Server酱 / 自定义 HTTP',
      size: 'lg',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '发送测试', cls: 'mg-btn-secondary', onClick: (inst, btn) => testNotifierInModal(btn) },
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        { label: '保存', primary: true, onClick: (inst, btn) => saveNotifier(true, btn) }
      ],
      onOpen: inst => {
        inst.qa('#mg-nf-presets .mg-chip').forEach(btn => {
          btn.addEventListener('click', () => {
            currentType = btn.getAttribute('data-preset');
            inst.qa('#mg-nf-presets .mg-chip').forEach(b => b.classList.toggle('is-active', b === btn));
            const nameInput = inst.q('#mg-nf-name');
            if (!isEdit && nameInput && !nameInput.value.trim()) {
              nameInput.value = (NOTIFIER_PRESETS[currentType] || {}).label + '通知';
            }
            renderNotifierFields();
          });
        });
        inst.qa('[data-cd]').forEach(btn => {
          btn.addEventListener('click', () => {
            inst.q('#mg-nf-cooldown').value = btn.getAttribute('data-cd');
          });
        });
        renderNotifierFields();
      }
    });
  }

  async function handleTestNotifierRow(id, btn) {
    btn.disabled = true;
    const orig = btn.textContent;
    btn.innerHTML = '<span class="mg-spin"></span> 发送中';
    const res = await MG.post('notifier_test', { id });
    btn.disabled = false;
    btn.textContent = orig;
    if (res && res.success) {
      MG.toast('ok', res.message || '测试消息已发送');
    } else {
      MG.toast('err', (res && res.message) || '测试消息发送失败');
    }
  }

  async function handleDeleteNotifier(n) {
    const ok = await MG.confirm({
      title: '删除通知通道',
      message: `确定要删除通知通道「${n.name || n.id}」吗？删除后将不再接收该通道的事件推送。`,
      danger: true,
      confirmText: '确认删除'
    });
    if (!ok) return;
    const res = await MG.post('notifier_delete', { id: n.id });
    if (res && res.success) {
      MG.toast('ok', res.message || '通知通道已删除');
      loadAll(true);
    } else {
      MG.toast('err', (res && res.message) || '删除失败');
    }
  }

  /* ============== Event Wiring ============== */

  document.querySelectorAll('.mg-subtab[data-subtab]').forEach(btn => {
    btn.addEventListener('click', () => setSubtab(btn.getAttribute('data-subtab')));
  });

  dom.vendorPills.addEventListener('click', e => {
    const pill = e.target.closest('.mg-pill[data-vendor]');
    if (!pill) return;
    state.vendorFilter = pill.getAttribute('data-vendor');
    dom.vendorPills.querySelectorAll('.mg-pill').forEach(el => el.classList.toggle('is-active', el === pill));
    renderProviders();
  });

  dom.dnsSearch.addEventListener('input', MG.debounce(() => {
    state.search = dom.dnsSearch.value;
    renderProviders();
  }, 150));

  dom.refreshBtn.addEventListener('click', () => loadAll(false));
  dom.addBtn.addEventListener('click', () => {
    if (state.activeTab === 'dns') openProviderModal(null);
    else openNotifierModal(null);
  });
  dom.dnsEmptyAdd.addEventListener('click', () => openProviderModal(null));
  dom.notifierEmptyAdd.addEventListener('click', () => openNotifierModal(null));

  dom.dnsTbody.addEventListener('click', e => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const id = btn.getAttribute('data-id');
    const action = btn.getAttribute('data-action');
    const p = state.providers.find(item => item.id === id);
    if (!p) return;
    if (action === 'test-provider') handleTestProviderRow(id, btn);
    else if (action === 'edit-provider') openProviderModal(p);
    else if (action === 'delete-provider') handleDeleteProvider(p);
  });

  dom.notifierTbody.addEventListener('click', e => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const id = btn.getAttribute('data-id');
    const action = btn.getAttribute('data-action');
    const n = state.notifiers.find(item => item.id === id);
    if (!n) return;
    if (action === 'test-notifier') handleTestNotifierRow(id, btn);
    else if (action === 'edit-notifier') openNotifierModal(n);
    else if (action === 'delete-notifier') handleDeleteNotifier(n);
  });

  // Support deep link ?tab=notifier or #notifier
  const params = new URLSearchParams(window.location.search || '');
  if (params.get('tab') === 'notifier' || window.location.hash === '#notifier') {
    setSubtab('notifier');
  }

  loadAll(false);
})();
