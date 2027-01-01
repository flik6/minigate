(function () {
  'use strict';

  const CA_LABELS = {
    letsencrypt: "Let's Encrypt",
    zerossl: 'ZeroSSL'
  };

  const KEY_LABELS = {
    'ec-256': 'ECC-256',
    'ec-384': 'ECC-384',
    'rsa-2048': 'RSA-2048',
    '2048': 'RSA-2048',
    'rsa-4096': 'RSA-4096',
    '4096': 'RSA-4096'
  };

  const SOURCE_META = {
    acme_dns: { label: 'ACME DNS-01', cls: 'is-info' },
    acme_http: { label: 'ACME HTTP-01', cls: 'is-primary' },
    custom: { label: '手动上传', cls: 'is-accent' }
  };

  const VENDOR_LABELS = {
    cloudflare: 'Cloudflare',
    aliyun: '阿里云 DNS',
    dnspod: '腾讯云 DNSPod',
    duckdns: 'DuckDNS',
    webhook: '自定义 Webhook'
  };

  const MAX_PEM_BYTES = 64 * 1024;

  const state = {
    acmeInstalled: false,
    acmeVersion: '',
    acmeConfig: {
      enabled: 1,
      ca: 'letsencrypt',
      email: '',
      key_type: 'ec-256',
      auto_renew: 1,
      renew_days: 30,
      eab_kid: '',
      eab_hmac_set: false
    },
    providers: [],
    ddnsDomains: [],
    proxyDomains: [],
    certs: [],
    filter: 'all',
    search: '',
    expandedProxyCerts: new Set(),
    globalJob: null,
    urlPrefillHandled: false
  };

  const dom = {
    binBadge: document.getElementById('mg-acme-bin-badge'),
    installBtn: document.getElementById('mg-acme-install-btn'),
    settingsBtn: document.getElementById('mg-acme-settings-btn'),
    renewAllBtn: document.getElementById('mg-acme-renew-all-btn'),
    uploadBtn: document.getElementById('mg-acme-upload-btn'),
    applyBtn: document.getElementById('mg-acme-apply-btn'),
    refreshBtn: document.getElementById('mg-acme-refresh'),
    jobCard: document.getElementById('mg-acme-job-card'),
    jobSpin: document.getElementById('mg-acme-job-spin'),
    jobTitle: document.getElementById('mg-acme-job-title'),
    jobStage: document.getElementById('mg-acme-job-stage'),
    jobBar: document.getElementById('mg-acme-job-bar'),
    jobMsg: document.getElementById('mg-acme-job-msg'),
    jobCancel: document.getElementById('mg-acme-job-cancel'),
    pills: document.getElementById('mg-acme-pills'),
    cntAll: document.getElementById('mg-cert-cnt-all'),
    cntValid: document.getElementById('mg-cert-cnt-valid'),
    cntExp: document.getElementById('mg-cert-cnt-exp'),
    cntErr: document.getElementById('mg-cert-cnt-err'),
    searchInput: document.getElementById('mg-acme-search'),
    tableWrap: document.getElementById('mg-cert-table-wrap'),
    tbody: document.getElementById('mg-cert-tbody'),
    empty: document.getElementById('mg-cert-empty'),
    emptyApply: document.getElementById('mg-cert-empty-apply'),
    emptyUpload: document.getElementById('mg-cert-empty-upload')
  };

  function isTruthy(v) {
    return v === true || v === 1 || v === '1';
  }

  function providerSupportsSsl(p) {
    if (!p) return false;
    if (p.type === 'webhook') return false;
    const caps = MG.list(p.capabilities);
    if (caps.length) return caps.includes('ssl');
    return true;
  }

  function certBucket(c) {
    const st = c.status || 'missing';
    if (st === 'valid') return 'valid';
    if (st === 'expiring') return 'expiring';
    return 'error';
  }

  function extractRootCandidate(domain) {
    const clean = String(domain || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    const last2 = parts.slice(-2).join('.');
    const multiTlds = ['com.cn', 'net.cn', 'org.cn', 'gov.cn', 'co.uk', 'com.hk', 'com.tw', 'co.jp', 'com.au', 'eu.org', 'us.kg'];
    if (multiTlds.includes(last2) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return last2;
  }

  function matchProviderByDomains(domains) {
    const sslProvs = state.providers.filter(providerSupportsSsl);
    if (!sslProvs.length) return '';
    const list = MG.list(domains).map(d => String(d || '').toLowerCase().replace(/^\*\./, ''));
    for (let i = 0; i < list.length; i++) {
      const dom = list[i];
      if (!dom) continue;
      for (let j = 0; j < sslProvs.length; j++) {
        const p = sslProvs[j];
        const cache = MG.list(p.domains_cache).map(x => String(x || '').toLowerCase());
        if (cache.some(root => dom === root || dom.endsWith('.' + root))) {
          return p.id;
        }
        if (p.type === 'duckdns' && dom.endsWith('.duckdns.org')) {
          return p.id;
        }
      }
    }
    return sslProvs.length === 1 ? sslProvs[0].id : '';
  }

  function diagnoseAcmeText(tail, message) {
    const txt = (String(message || '') + '\n' + String(tail || '')).toLowerCase();
    if (/invalid.*token|unauthorized|authentication|invalid access|signaturedoesnotmatch|authfailure/.test(txt)) {
      return '服务商 API 凭证无效或权限不足：请前往「服务商」页面核对密钥并执行「测试连接」。';
    }
    if (/zone.*not found|domain.*not found|invalid domain/.test(txt)) {
      return '未在所选 DNS 服务商账号下找到该域名或 Zone ID 不匹配，请确认域名托管在该服务商。';
    }
    if (/too many certificates|ratelimit|rate limit/.test(txt)) {
      return '已触发 CA 签发频率限制：建议稍后再试，或在全局设置中临时切换至 ZeroSSL。';
    }
    if (/txt record|dns problem|nxdomain|timeout|propagation/.test(txt)) {
      return 'DNS-01 TXT 验证未生效或传播超时：可在「高级选项」中适当增大 DNS 等待秒数（如 60~120 秒）后重试。';
    }
    if (/eab|external account binding|email/.test(txt)) {
      return '所选 CA（如 ZeroSSL）需要先在「ACME 全局设置」中配置有效的账户邮箱或 EAB 凭证。';
    }
    if (/port 80|http-01|well-known/.test(txt)) {
      return 'HTTP-01 验证失败：请确认路由器公网 80 端口可达，或改用更可靠的 DNS-01 验证方式。';
    }
    return message || '证书签发失败，请展开下方日志定位具体报错原因。';
  }

  function renderLogLines(container, text) {
    const lines = String(text || '').split(/\r?\n/).filter(l => l.length > 0);
    if (!lines.length) {
      container.innerHTML = '<div class="mg-log-line mg-muted">等待任务输出日志...</div>';
      return;
    }
    container.innerHTML = lines.map(line => {
      let cls = '';
      if (/error|fail|invalid|denied|timeout|失败|异常|错误/i.test(line)) cls = ' is-error';
      else if (/warn|staging|retry|skip|警告|跳过/i.test(line)) cls = ' is-warn';
      else if (/success|cert success|成功|完成|installed/i.test(line)) cls = ' is-ok';
      return `<div class="mg-log-line${cls}">${MG.esc(line)}</div>`;
    }).join('');
    container.scrollTop = container.scrollHeight;
  }

  function updateHeaderStats() {
    if (state.acmeInstalled) {
      dom.binBadge.className = 'mg-badge is-ok';
      dom.binBadge.textContent = `acme.sh ${state.acmeVersion ? 'v' + state.acmeVersion : ''} 已就绪`.trim();
      dom.installBtn.hidden = true;
    } else {
      dom.binBadge.className = 'mg-badge is-warn';
      dom.binBadge.textContent = 'acme.sh 未安装';
      dom.installBtn.hidden = false;
    }

    let valid = 0, exp = 0, err = 0;
    state.certs.forEach(c => {
      const b = certBucket(c);
      if (b === 'valid') valid++;
      else if (b === 'expiring') exp++;
      else err++;
    });
    dom.cntAll.textContent = String(state.certs.length);
    dom.cntValid.textContent = String(valid);
    dom.cntExp.textContent = String(exp);
    dom.cntErr.textContent = String(err);
  }

  function renderCertTable() {
    if (!state.certs.length) {
      dom.tableWrap.hidden = true;
      dom.empty.hidden = false;
      return;
    }
    dom.tableWrap.hidden = false;
    dom.empty.hidden = true;

    const q = state.search.trim().toLowerCase();
    const list = state.certs.filter(c => {
      if (state.filter !== 'all' && certBucket(c) !== state.filter) return false;
      if (!q) return true;
      const doms = MG.list(c.san).concat(MG.list(c.domains)).join(' ').toLowerCase();
      return (c.name || '').toLowerCase().includes(q) ||
        (c.issuer || '').toLowerCase().includes(q) ||
        (c.provider_name || '').toLowerCase().includes(q) ||
        doms.includes(q);
    });

    if (!list.length) {
      dom.tbody.innerHTML = '<tr><td colspan="6"><div class="mg-empty"><div class="mg-empty-title">没有匹配的证书</div><div class="mg-empty-desc">尝试切换上方状态筛选或清除搜索关键词。</div></div></td></tr>';
      return;
    }

    dom.tbody.innerHTML = list.map(c => {
      const srcMeta = SOURCE_META[c.source] || SOURCE_META.acme_dns;
      const isCustom = c.source === 'custom';
      const isStaging = isTruthy(c.is_staging) || isTruthy(c.staging);
      const domains = MG.list(c.san).length ? MG.list(c.san) : MG.list(c.domains);
      const shownDomains = domains.slice(0, 4);
      const extraCount = Math.max(0, domains.length - shownDomains.length);

      const days = Number.isFinite(Number(c.days_left)) ? Number(c.days_left) : null;
      const status = c.status || 'missing';
      let pct = 0;
      let barCls = 'is-ok';
      let daysLabel = '尚未签发';
      let daysBadgeCls = 'is-muted';

      if (status === 'missing') {
        pct = 0;
        barCls = 'is-err';
        daysLabel = '待签发';
        daysBadgeCls = 'is-warn';
      } else if (status === 'error') {
        pct = days !== null && days > 0 ? Math.min(100, Math.round((days / 90) * 100)) : 0;
        barCls = 'is-err';
        daysLabel = days !== null && days > 0 ? `剩余 ${days} 天（续期异常）` : '签发失败';
        daysBadgeCls = 'is-err';
      } else if (status === 'expired' || (days !== null && days <= 0)) {
        pct = 4;
        barCls = 'is-err';
        daysLabel = '已过期';
        daysBadgeCls = 'is-err';
      } else {
        pct = Math.max(6, Math.min(100, Math.round(((days || 0) / 90) * 100)));
        if (days <= 14 || status === 'expiring') {
          barCls = 'is-warn';
          daysBadgeCls = 'is-warn';
        } else {
          barCls = 'is-ok';
          daysBadgeCls = 'is-ok';
        }
        daysLabel = `剩余 ${days} 天`;
      }

      const caText = c.issuer || CA_LABELS[c.ca] || CA_LABELS[state.acmeConfig.ca] || "Let's Encrypt";
      const keyText = KEY_LABELS[c.key_type] || c.key_type || KEY_LABELS[state.acmeConfig.key_type] || 'ECC-256';
      const proxies = MG.list(c.bound_proxies);
      const expanded = state.expandedProxyCerts.has(c.id);
      const autoRenew = !isCustom && (c.auto_renew === undefined || isTruthy(c.auto_renew));

      const issueBtnText = (status === 'missing' || status === 'error') ? '立即签发' : '续期';

      return `<tr data-id="${MG.esc(c.id)}">
        <td class="mg-col-primary" data-label="证书名称与覆盖域名">
          <div class="mg-acme-cell-stack">
            <div class="mg-acme-inline">
              <span class="mg-bold">${MG.esc(c.name || domains[0] || c.id)}</span>
              <span class="mg-badge ${srcMeta.cls}">${MG.esc(srcMeta.label)}</span>
              ${isStaging ? '<span class="mg-badge is-warn">⚠ 测试证书 Staging</span>' : ''}
              ${isStaging && !isCustom ? `<button type="button" class="mg-btn mg-btn-primary mg-btn-xs" data-action="issue-prod" data-id="${MG.esc(c.id)}">签发正式证书</button>` : ''}
            </div>
            <div class="mg-acme-sans">
              ${shownDomains.map(d => `<span class="mg-acme-san-tag ${d.startsWith('*.') ? 'is-wild' : ''}">${MG.esc(d)}</span>`).join('')}
              ${extraCount ? `<span class="mg-badge is-muted" title="${MG.esc(domains.join(', '))}">+${extraCount} 更多</span>` : ''}
            </div>
            ${c.provider_name && !isCustom ? `<span class="mg-xs mg-muted">服务商：${MG.esc(c.provider_name)}</span>` : ''}
            ${c.last_error && (status === 'error' || status === 'missing') ? `<span class="mg-xs mg-err">${MG.esc(c.last_error)}</span>` : ''}
          </div>
        </td>
        <td data-label="有效期">
          <div class="mg-acme-expiry">
            <div class="mg-between">
              <span class="mg-badge ${daysBadgeCls}">${MG.esc(daysLabel)}</span>
            </div>
            <div class="mg-progress mg-progress-sm">
              <span class="mg-progress-bar ${barCls}" style="width:${pct}%"></span>
            </div>
            <span class="mg-xs mg-muted">${c.not_after ? '到期：' + MG.esc(MG.fmtTime(c.not_after, { full: true })) : '未生成有效证书'}</span>
          </div>
        </td>
        <td data-label="CA 与算法">
          <div class="mg-acme-cell-stack">
            <span class="mg-small mg-truncate" title="${MG.esc(caText)}">${MG.esc(caText)}</span>
            <span class="mg-badge is-muted">${MG.esc(keyText)}</span>
          </div>
        </td>
        <td data-label="已绑定反代站点">
          <div class="mg-acme-proxy-wrap">
            ${proxies.length
              ? `<button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-action="toggle-proxies" data-id="${MG.esc(c.id)}" title="${MG.esc(proxies.map(p => (p.name || p.domain) + ':' + (p.listen_port || '')).join('\n'))}">
                  <span class="mg-badge is-info">${proxies.length} 个反代站点 ${expanded ? '▴' : '▾'}</span>
                </button>` +
                (expanded ? `<div class="mg-acme-proxy-pop">${proxies.map(p => `<div class="mg-mono">${MG.esc(p.domain || p.name)}${p.listen_port ? ':' + MG.esc(p.listen_port) : ''}</div>`).join('')}</div>` : '')
              : '<span class="mg-xs mg-muted">未绑定</span>'}
          </div>
        </td>
        <td data-label="自动续期">
          ${isCustom
            ? '<span class="mg-badge is-muted">手动维护</span>'
            : `<span class="mg-badge ${autoRenew ? 'is-ok' : 'is-muted'}">${autoRenew ? '已开启' : '已关闭'}</span>`}
        </td>
        <td class="mg-col-actions" data-label="操作">
          <div class="mg-btn-group">
            ${!isCustom ? `<button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-action="issue" data-id="${MG.esc(c.id)}">${issueBtnText}</button>` : ''}
            ${domains.length ? `<button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" data-action="goto-proxy" data-id="${MG.esc(c.id)}" title="使用此证书域名添加反向代理站点">配置反代</button>` : ''}
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-action="inspect" data-id="${MG.esc(c.id)}">详情与下载</button>
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-xs" data-action="edit" data-id="${MG.esc(c.id)}">编辑</button>
            <button type="button" class="mg-btn mg-btn-danger-outline mg-btn-xs" data-action="delete" data-id="${MG.esc(c.id)}">删除</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  async function loadCerts(silent) {
    dom.refreshBtn.disabled = true;
    const res = await MG.get('cert_list', null, { arrayFields: ['providers', 'ddns_domains', 'proxy_domains', 'certs'] });
    dom.refreshBtn.disabled = false;
    if (!res || res.success === false) {
      if (!silent) MG.toast('err', (res && res.message) || '加载 SSL 证书列表失败');
      return;
    }
    state.acmeInstalled = !!res.acme_installed;
    state.acmeVersion = res.acme_version || '';
    if (res.acme_config && typeof res.acme_config === 'object') {
      state.acmeConfig = Object.assign({}, state.acmeConfig, res.acme_config);
    }
    state.providers = MG.list(res.providers);
    state.ddnsDomains = MG.list(res.ddns_domains);
    state.proxyDomains = MG.list(res.proxy_domains);
    state.certs = MG.list(res.certs);

    updateHeaderStats();
    renderCertTable();

    if (!state.urlPrefillHandled) {
      state.urlPrefillHandled = true;
      const prefillDomain = new URLSearchParams(window.location.search || '').get('domain');
      if (prefillDomain && prefillDomain.trim()) {
        openCertWizard(null, { prefillDomain: prefillDomain.trim() });
      }
    }
  }

  /* ============== Global Job Banner (Install / Renew All) ============== */

  function watchGlobalJob(jobName, title, doneMsg) {
    if (state.globalJob) state.globalJob.stop();
    dom.jobCard.hidden = false;
    dom.jobCard.className = 'mg-alert is-info';
    dom.jobSpin.hidden = false;
    dom.jobTitle.textContent = title;
    dom.jobStage.textContent = '执行中';
    dom.jobMsg.textContent = '请耐心等待，切勿关闭路由电源...';
    dom.jobBar.className = 'mg-progress-bar is-indeterminate';
    dom.jobBar.style.width = '';
    dom.jobCancel.hidden = false;
    dom.jobCancel.disabled = false;

    state.globalJob = MG.pollJob(jobName, {
      interval: 1500,
      onProgress(st) {
        dom.jobStage.textContent = st.stage || '执行中';
        if (st.message) dom.jobMsg.textContent = st.message;
        if (st.progress > 0 && st.progress < 100) {
          dom.jobBar.className = 'mg-progress-bar';
          dom.jobBar.style.width = st.progress + '%';
        }
      },
      onDone(st) {
        state.globalJob = null;
        dom.jobSpin.hidden = true;
        dom.jobCancel.hidden = true;
        dom.jobBar.className = 'mg-progress-bar ' + (st.success ? 'is-ok' : 'is-err');
        dom.jobBar.style.width = '100%';
        dom.jobCard.className = 'mg-alert ' + (st.success ? 'is-ok' : 'is-err');
        dom.jobTitle.textContent = st.success ? doneMsg : '任务执行失败';
        dom.jobMsg.textContent = st.message || (st.success ? '操作已完成' : '请查看 ACME 日志排查');
        MG.toast(st.success ? 'ok' : 'err', st.message || (st.success ? doneMsg : '任务执行失败'));
        loadCerts(true);
        setTimeout(() => {
          if (!state.globalJob) dom.jobCard.hidden = true;
        }, 5000);
      },
      onError(err) {
        state.globalJob = null;
        dom.jobSpin.hidden = true;
        dom.jobCancel.hidden = true;
        dom.jobCard.className = 'mg-alert is-err';
        dom.jobTitle.textContent = '轮询任务状态失败';
        dom.jobMsg.textContent = (err && err.message) || '请刷新页面确认最新状态';
      }
    });
  }

  /* ============== In-Modal Live Certificate Issuance Progress ============== */

  function mountIssuanceProgress(modalInst, jobName, certLabel, certId, retryForce) {
    let poller = null;
    modalInst.setTitle(`正在签发证书：${certLabel}`);
    modalInst.setPreview('');
    modalInst.setBody(`
      <div class="mg-stack">
        <div class="mg-acme-stages" id="mg-iss-stages">
          <div class="mg-acme-stage is-active" data-step="0">1. 准备环境</div>
          <div class="mg-acme-stage" data-step="1">2. 提交验证</div>
          <div class="mg-acme-stage" data-step="2">3. 签发安装</div>
          <div class="mg-acme-stage" data-step="3">4. 完成重载</div>
        </div>
        <div class="mg-progress mg-progress-lg">
          <span class="mg-progress-bar is-indeterminate" id="mg-iss-bar"></span>
        </div>
        <div class="mg-between">
          <span class="mg-small mg-bold" id="mg-iss-stage-text">正在初始化 ACME 签发流程...</span>
          <span class="mg-xs mg-muted" id="mg-iss-hint">DNS-01 验证通常需要 30~90 秒，请保持耐心</span>
        </div>
        <div id="mg-iss-alert" hidden></div>
        <div class="mg-log-box is-wrap mg-acme-log-mini" id="mg-iss-log">
          <div class="mg-log-line mg-muted">正在连接后台任务日志流...</div>
        </div>
      </div>
    `);

    const actionsEl = modalInst.actionsEl;
    function setFooterButtons(running, failed) {
      if (!actionsEl) return;
      actionsEl.innerHTML = '';
      if (running) {
        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.className = 'mg-btn mg-btn-danger-outline';
        cancelBtn.textContent = '取消签发';
        cancelBtn.addEventListener('click', async () => {
          cancelBtn.disabled = true;
          if (poller) await poller.cancel();
          poller = null;
          modalInst.setStatus('已取消本次签发任务', 'warn');
          setFooterButtons(false, true);
        });
        actionsEl.appendChild(cancelBtn);
      } else {
        if (failed && certId) {
          const retryBtn = document.createElement('button');
          retryBtn.type = 'button';
          retryBtn.className = 'mg-btn mg-btn-secondary';
          retryBtn.textContent = '重试签发';
          retryBtn.addEventListener('click', async () => {
            retryBtn.disabled = true;
            const res = await MG.post('cert_issue', { id: certId, force: !!retryForce });
            if (res && res.success && res.job_name) {
              mountIssuanceProgress(modalInst, res.job_name, certLabel, certId, retryForce);
            } else {
              retryBtn.disabled = false;
              MG.toast('err', (res && res.message) || '重试启动失败');
            }
          });
          actionsEl.appendChild(retryBtn);
        }
        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'mg-btn mg-btn-primary';
        closeBtn.textContent = '完成并关闭';
        closeBtn.addEventListener('click', () => modalInst.close());
        actionsEl.appendChild(closeBtn);
      }
    }

    function updateStageUI(stepIdx, isError, isSuccess) {
      modalInst.qa('#mg-iss-stages .mg-acme-stage').forEach(el => {
        const idx = Number(el.getAttribute('data-step'));
        el.classList.remove('is-active', 'is-done', 'is-err');
        if (isSuccess) el.classList.add('is-done');
        else if (isError && idx === stepIdx) el.classList.add('is-err');
        else if (idx < stepIdx) el.classList.add('is-done');
        else if (idx === stepIdx) el.classList.add('is-active');
      });
    }

    function detectStep(st) {
      const s = (String(st.stage || '') + ' ' + String(st.tailLog || '')).toLowerCase();
      if (/reload|nginx|证书安装成功|certs\.cache/.test(s)) return 3;
      if (/cert success|installing cert|saving to|fullchain/.test(s)) return 2;
      if (/txt|dns|sleep|challenge|verif|pending/.test(s)) return 1;
      return 0;
    }

    setFooterButtons(true, false);
    modalInst.setStatus('任务运行中...', '');

    const origClose = modalInst.close;
    modalInst.close = function () {
      if (poller) {
        poller.stop();
        poller = null;
      }
      origClose.call(modalInst);
    };

    poller = MG.pollJob(jobName, {
      interval: 1400,
      onProgress(st) {
        const step = detectStep(st);
        updateStageUI(step, false, false);
        const bar = modalInst.q('#mg-iss-bar');
        const txt = modalInst.q('#mg-iss-stage-text');
        const logEl = modalInst.q('#mg-iss-log');
        if (txt) txt.textContent = st.stage || st.message || '正在向 CA 申请并验证域名所有权...';
        if (bar && st.progress > 0 && st.progress < 100) {
          bar.className = 'mg-progress-bar';
          bar.style.width = st.progress + '%';
        }
        if (logEl) renderLogLines(logEl, st.tailLog);
      },
      onDone(st) {
        poller = null;
        const bar = modalInst.q('#mg-iss-bar');
        const txt = modalInst.q('#mg-iss-stage-text');
        const alertEl = modalInst.q('#mg-iss-alert');
        const logEl = modalInst.q('#mg-iss-log');
        if (logEl && st.tailLog) renderLogLines(logEl, st.tailLog);

        if (st.success) {
          updateStageUI(3, false, true);
          if (bar) { bar.className = 'mg-progress-bar is-ok'; bar.style.width = '100%'; }
          if (txt) txt.textContent = '证书签发并部署成功！';
          if (alertEl) {
            alertEl.hidden = false;
            alertEl.className = 'mg-alert is-ok';
            alertEl.innerHTML = `<div class="mg-alert-body"><div class="mg-alert-title">✓ 签发成功</div><div>${MG.esc(st.message || '证书已自动写入并刷新反向代理配置。')}</div></div>`;
          }
          modalInst.setStatus('签发成功', 'ok');
          MG.toast('ok', `证书「${certLabel}」签发成功`);
          setFooterButtons(false, false);
          loadCerts(true);
        } else {
          const step = detectStep(st);
          updateStageUI(step, true, false);
          if (bar) { bar.className = 'mg-progress-bar is-err'; bar.style.width = '100%'; }
          if (txt) txt.textContent = '证书签发失败';
          const diag = diagnoseAcmeText(st.tailLog, st.message);
          if (alertEl) {
            alertEl.hidden = false;
            alertEl.className = 'mg-alert is-err';
            alertEl.innerHTML = `<div class="mg-alert-body"><div class="mg-alert-title">✕ 签发失败诊断</div><div>${MG.esc(diag)}</div></div>`;
          }
          modalInst.setStatus('签发失败，请根据诊断提示排查', 'err');
          setFooterButtons(false, true);
          loadCerts(true);
        }
      },
      onError(err) {
        poller = null;
        modalInst.setStatus((err && err.message) || '轮询任务状态出错', 'err');
        setFooterButtons(false, true);
      }
    });
  }

  function openStandaloneIssueModal(jobName, certLabel, certId, force) {
    const m = MG.modal({
      title: `正在签发证书：${certLabel}`,
      size: 'lg',
      body: '',
      status: '',
      closeOnBackdrop: false,
      footer: []
    });
    mountIssuanceProgress(m, jobName, certLabel, certId, force);
  }

  /* ============== Quick-Create SSL Provider Modal ============== */

  function openQuickSslProviderModal(onCreated) {
    let type = 'cloudflare';
    let authMode = 'v3';
    let m = null;

    const bodyHtml = `
      <div class="mg-stack">
        <div class="mg-field">
          <label class="mg-label" for="mg-qsp-name">服务商名称 <span class="is-req">*</span></label>
          <input type="text" id="mg-qsp-name" class="mg-input mg-input-full" placeholder="例如：主域名 Cloudflare" />
        </div>
        <div class="mg-field">
          <label class="mg-label">选择支持 SSL DNS-01 的厂商</label>
          <div class="mg-segmented" id="mg-qsp-seg">
            <button type="button" class="mg-seg-btn is-active" data-v="cloudflare">Cloudflare</button>
            <button type="button" class="mg-seg-btn" data-v="aliyun">阿里云</button>
            <button type="button" class="mg-seg-btn" data-v="dnspod">腾讯云</button>
            <button type="button" class="mg-seg-btn" data-v="duckdns">DuckDNS</button>
          </div>
        </div>
        <div id="mg-qsp-fields" class="mg-stack"></div>
      </div>
    `;

    function renderFields() {
      const box = m.q('#mg-qsp-fields');
      if (type === 'cloudflare') {
        box.innerHTML = `
          <div class="mg-field"><label class="mg-label" for="mg-qsp-s1">API Token <span class="is-req">*</span></label><input type="password" id="mg-qsp-s1" class="mg-input mg-input-full mg-mono" placeholder="Zone:Read + DNS:Edit API Token" /></div>
          <div class="mg-field"><label class="mg-label" for="mg-qsp-zone">Zone ID（可选，留空自动反查）</label><input type="text" id="mg-qsp-zone" class="mg-input mg-input-full mg-mono" placeholder="留空自动反查" /></div>
        `;
      } else if (type === 'aliyun') {
        box.innerHTML = `
          <div class="mg-form-grid">
            <div class="mg-field"><label class="mg-label" for="mg-qsp-s1">AccessKey ID <span class="is-req">*</span></label><input type="text" id="mg-qsp-s1" class="mg-input mg-input-full mg-mono" /></div>
            <div class="mg-field"><label class="mg-label" for="mg-qsp-s2">AccessKey Secret <span class="is-req">*</span></label><input type="password" id="mg-qsp-s2" class="mg-input mg-input-full mg-mono" /></div>
          </div>
        `;
      } else if (type === 'dnspod') {
        box.innerHTML = `
          <div class="mg-segmented" id="mg-qsp-dp-mode">
            <button type="button" class="mg-seg-btn ${authMode !== 'legacy' ? 'is-active' : ''}" data-m="v3">腾讯云 API v3</button>
            <button type="button" class="mg-seg-btn ${authMode === 'legacy' ? 'is-active' : ''}" data-m="legacy">旧版 DNSPod Token</button>
          </div>
          <div class="mg-form-grid">
            <div class="mg-field"><label class="mg-label" for="mg-qsp-s1">${authMode === 'legacy' ? 'DNSPod ID' : 'SecretId'} <span class="is-req">*</span></label><input type="text" id="mg-qsp-s1" class="mg-input mg-input-full mg-mono" /></div>
            <div class="mg-field"><label class="mg-label" for="mg-qsp-s2">${authMode === 'legacy' ? 'DNSPod Token' : 'SecretKey'} <span class="is-req">*</span></label><input type="password" id="mg-qsp-s2" class="mg-input mg-input-full mg-mono" /></div>
          </div>
        `;
        box.querySelectorAll('#mg-qsp-dp-mode .mg-seg-btn').forEach(b => {
          b.addEventListener('click', () => {
            authMode = b.getAttribute('data-m');
            renderFields();
          });
        });
      } else {
        box.innerHTML = `
          <div class="mg-field"><label class="mg-label" for="mg-qsp-s1">DuckDNS Token <span class="is-req">*</span></label><input type="password" id="mg-qsp-s1" class="mg-input mg-input-full mg-mono" /></div>
        `;
      }
    }

    m = MG.modal({
      title: '快速新建 SSL DNS 服务商',
      size: 'md',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        {
          label: '保存并选中',
          primary: true,
          onClick: async (inst, btn) => {
            const name = (inst.q('#mg-qsp-name').value || '').trim();
            if (!name) { inst.setStatus('请填写服务商名称', 'err'); return; }
            const payload = { name, type, enabled: 1, secrets: {} };
            if (type === 'cloudflare') {
              const t = (inst.q('#mg-qsp-s1').value || '').trim();
              if (!t) { inst.setStatus('请填写 API Token', 'err'); return; }
              payload.secrets.api_token = t;
              payload.zone_id = (inst.q('#mg-qsp-zone').value || '').trim();
            } else if (type === 'aliyun') {
              const s1 = (inst.q('#mg-qsp-s1').value || '').trim();
              const s2 = (inst.q('#mg-qsp-s2').value || '').trim();
              if (!s1 || !s2) { inst.setStatus('请填写完整 AccessKey', 'err'); return; }
              payload.secrets.access_key_id = s1;
              payload.secrets.access_key_secret = s2;
            } else if (type === 'dnspod') {
              payload.auth_mode = authMode;
              const s1 = (inst.q('#mg-qsp-s1').value || '').trim();
              const s2 = (inst.q('#mg-qsp-s2').value || '').trim();
              if (!s1 || !s2) { inst.setStatus('请填写完整密钥', 'err'); return; }
              if (authMode === 'legacy') { payload.secrets.dp_id = s1; payload.secrets.dp_key = s2; }
              else { payload.secrets.secret_id = s1; payload.secrets.secret_key = s2; }
            } else {
              const s1 = (inst.q('#mg-qsp-s1').value || '').trim();
              if (!s1) { inst.setStatus('请填写 DuckDNS Token', 'err'); return; }
              payload.secrets.token = s1;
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
            await loadCerts(true);
            if (typeof onCreated === 'function' && res.id) onCreated(res.id);
          }
        }
      ],
      onOpen: inst => {
        inst.qa('#mg-qsp-seg .mg-seg-btn').forEach(b => {
          b.addEventListener('click', () => {
            type = b.getAttribute('data-v');
            inst.qa('#mg-qsp-seg .mg-seg-btn').forEach(x => x.classList.toggle('is-active', x === b));
            renderFields();
          });
        });
        renderFields();
      }
    });
  }

  /* ============== Apply / Edit Certificate Wizard Modal ============== */

  function openCertWizard(existing, opts) {
    const o = opts || {};
    const isEdit = !!(existing && existing.id);
    const src = existing || {};
    const existingDomains = MG.list(src.domains).length ? MG.list(src.domains) : MG.list(src.san);

    // Determine initial mode
    let mode = 'wildcard';
    let initRoot = '';
    let initIncludeRoot = true;
    let initSanList = [];

    if (isEdit) {
      const wild = existingDomains.find(d => d.startsWith('*.'));
      if (wild && existingDomains.length <= 2) {
        mode = 'wildcard';
        initRoot = wild.slice(2);
        initIncludeRoot = existingDomains.includes(initRoot);
      } else {
        mode = 'san';
        initSanList = existingDomains.slice();
      }
    } else if (o.prefillDomain) {
      const pd = o.prefillDomain.toLowerCase();
      if (pd.startsWith('*.')) {
        mode = 'wildcard';
        initRoot = pd.slice(2);
        initIncludeRoot = true;
      } else {
        mode = 'san';
        initSanList = [pd];
        initRoot = extractRootCandidate(pd);
      }
    }

    let valMethod = (src.source === 'acme_http') ? 'acme_http' : 'acme_dns';
    let selectedProvider = src.provider || o.provider || '';
    const sanSet = new Set(initSanList);
    const importCandidates = Array.from(new Set(
      state.ddnsDomains.concat(state.proxyDomains).map(d => String(d || '').trim().toLowerCase()).filter(Boolean)
    ));

    const bodyHtml = `
      <div class="mg-stack">
        <!-- Step 1: Domain Mode -->
        <div class="mg-field">
          <label class="mg-label">1. 选择证书覆盖模式</label>
          <div class="mg-segmented" id="mg-cw-mode-seg">
            <button type="button" class="mg-seg-btn ${mode === 'wildcard' ? 'is-active' : ''}" data-mode="wildcard">通配符证书（推荐）</button>
            <button type="button" class="mg-seg-btn ${mode === 'san' ? 'is-active' : ''}" data-mode="san">单域名 / 多域名 SAN</button>
          </div>
        </div>

        <!-- Wildcard Mode Pane -->
        <div class="mg-stack" id="mg-cw-wild-pane" ${mode !== 'wildcard' ? 'hidden' : ''}>
          <div class="mg-field">
            <label class="mg-label" for="mg-cw-root">根域名 <span class="is-req">*</span></label>
            <input type="text" id="mg-cw-root" class="mg-input mg-input-full mg-mono" placeholder="输入根域名，例如：example.com（无需填 *.）" value="${MG.esc(initRoot)}" />
          </div>
          <label class="mg-switch">
            <input type="checkbox" id="mg-cw-inc-root" ${initIncludeRoot ? 'checked' : ''} />
            <span class="mg-switch-track"></span>
            <span class="mg-switch-label" id="mg-cw-inc-root-label">同时包含根域名（推荐，使主域与所有子域共用一张证书）</span>
          </label>
          <div class="mg-acme-preview-box" id="mg-cw-wild-preview"></div>
        </div>

        <!-- SAN Mode Pane -->
        <div class="mg-stack" id="mg-cw-san-pane" ${mode !== 'san' ? 'hidden' : ''}>
          <div class="mg-field">
            <label class="mg-label" for="mg-cw-san-text">证书域名列表（每行或逗号分隔，支持 *.example.com） <span class="is-req">*</span></label>
            <textarea id="mg-cw-san-text" class="mg-textarea" rows="3" placeholder="app.example.com&#10;nas.example.com">${MG.esc(initSanList.join('\n'))}</textarea>
          </div>
          ${o.prefillDomain && !o.prefillDomain.startsWith('*.') && initRoot ? `
            <div class="mg-alert is-info">
              <div class="mg-alert-body">
                <span>提示：也可以直接申请通配符证书 <code class="mg-code-inline">*.${MG.esc(initRoot)}</code> + <code class="mg-code-inline">${MG.esc(initRoot)}</code>，覆盖所有二级子域。</span>
              </div>
              <div class="mg-alert-actions">
                <button type="button" class="mg-btn mg-btn-primary mg-btn-xs" id="mg-cw-switch-wild">转为通配符</button>
              </div>
            </div>` : ''}
          ${importCandidates.length ? `
            <div class="mg-acme-import-box">
              <div class="mg-small mg-bold">从现有 DDNS / 反代域名一键勾选导入</div>
              <div class="mg-chips" id="mg-cw-import-chips">
                ${importCandidates.map(d => `<button type="button" class="mg-chip mg-mono ${sanSet.has(d) ? 'is-active' : ''}" data-import-dom="${MG.esc(d)}">${MG.esc(d)}</button>`).join('')}
              </div>
            </div>` : ''}
        </div>

        <!-- Step 2: Validation & Provider -->
        <div class="mg-field">
          <label class="mg-label">2. 验证方式与 DNS 服务商</label>
          <div class="mg-segmented" id="mg-cw-val-seg">
            <button type="button" class="mg-seg-btn ${valMethod === 'acme_dns' ? 'is-active' : ''}" data-val="acme_dns">DNS-01 自动验证（支持通配符）</button>
            <button type="button" class="mg-seg-btn ${valMethod === 'acme_http' ? 'is-active' : ''}" data-val="acme_http" id="mg-cw-http-btn">HTTP-01 网页验证（需 80 端口）</button>
          </div>
          <div class="mg-hint" id="mg-cw-val-hint"></div>
        </div>

        <div class="mg-field" id="mg-cw-prov-wrap">
          <label class="mg-label" for="mg-cw-provider">DNS 服务商（用于自动写入 _acme-challenge TXT 记录） <span class="is-req">*</span></label>
          <div class="mg-acme-provider-row">
            <select id="mg-cw-provider" class="mg-select"></select>
            <button type="button" class="mg-btn mg-btn-secondary mg-btn-sm" id="mg-cw-new-prov">+ 新建服务商</button>
          </div>
          <div class="mg-hint" id="mg-cw-prov-hint">自定义 Webhook 等不支持 SSL DNS-01 的通道已自动置灰。</div>
        </div>

        <!-- Step 3: Collapsible Advanced Options -->
        <details class="mg-acme-adv">
          <summary>高级选项（CA、加密算法、DNS 等待、别名、单次 Staging 测试模式）</summary>
          <div class="mg-acme-adv-body">
            <div class="mg-form-grid">
              <div class="mg-field">
                <label class="mg-label" for="mg-cw-name">证书显示名称（留空自动取主域名）</label>
                <input type="text" id="mg-cw-name" class="mg-input mg-input-full" placeholder="例如：example.com 通配符" value="${MG.esc(src.name || '')}" />
              </div>
              <div class="mg-field">
                <label class="mg-label" for="mg-cw-ca">签发机构 CA</label>
                <select id="mg-cw-ca" class="mg-select mg-select-full">
                  <option value="" ${!src.ca ? 'selected' : ''}>跟随全局设置（当前：${MG.esc(CA_LABELS[state.acmeConfig.ca] || state.acmeConfig.ca)}）</option>
                  <option value="letsencrypt" ${src.ca === 'letsencrypt' ? 'selected' : ''}>Let's Encrypt</option>
                  <option value="zerossl" ${src.ca === 'zerossl' ? 'selected' : ''}>ZeroSSL</option>
                </select>
              </div>
              <div class="mg-field">
                <label class="mg-label" for="mg-cw-keytype">密钥算法</label>
                <select id="mg-cw-keytype" class="mg-select mg-select-full">
                  <option value="ec-256" ${(src.key_type || 'ec-256') === 'ec-256' ? 'selected' : ''}>ECC-256（推荐，握手更快）</option>
                  <option value="ec-384" ${src.key_type === 'ec-384' ? 'selected' : ''}>ECC-384</option>
                  <option value="rsa-2048" ${(src.key_type === 'rsa-2048' || src.key_type === '2048') ? 'selected' : ''}>RSA-2048（兼容老旧客户端）</option>
                  <option value="rsa-4096" ${(src.key_type === 'rsa-4096' || src.key_type === '4096') ? 'selected' : ''}>RSA-4096</option>
                </select>
              </div>
              <div class="mg-field">
                <label class="mg-label" for="mg-cw-sleep">DNS 传播等待秒数（可选）</label>
                <input type="number" id="mg-cw-sleep" class="mg-input mg-input-full" min="10" max="600" placeholder="默认按服务商自动等待（如 30~60）" value="${MG.esc(src.dns_sleep || '')}" />
              </div>
              <div class="mg-field is-full">
                <label class="mg-label" for="mg-cw-alias">DNS Challenge Alias 别名域名（可选）</label>
                <input type="text" id="mg-cw-alias" class="mg-input mg-input-full mg-mono" placeholder="将 _acme-challenge CNAME 委托至其他域时填写" value="${MG.esc(src.challenge_alias || '')}" />
              </div>
              <div class="mg-field is-full">
                <label class="mg-switch">
                  <input type="checkbox" id="mg-cw-autorenew" ${(src.auto_renew === undefined || isTruthy(src.auto_renew)) ? 'checked' : ''} />
                  <span class="mg-switch-track"></span>
                  <span class="mg-switch-label">开启到期自动续期并热重载 Nginx</span>
                </label>
              </div>
              <div class="mg-field is-full">
                <label class="mg-switch">
                  <input type="checkbox" id="mg-cw-staging" ${isTruthy(src.staging) ? 'checked' : ''} />
                  <span class="mg-switch-track"></span>
                  <span class="mg-switch-label">单次测试模式（Staging，默认关闭）</span>
                </label>
                <div class="mg-hint">警告：测试模式签发的证书不受浏览器信任，仅用于排错验证；正常部署请务必保持关闭！</div>
              </div>
              <div class="mg-field is-full">
                <label class="mg-label" for="mg-cw-note">备注（可选）</label>
                <input type="text" id="mg-cw-note" class="mg-input mg-input-full" value="${MG.esc(src.note || '')}" />
              </div>
            </div>
          </div>
        </details>
      </div>
    `;

    let m = null;

    function getActiveDomains() {
      if (mode === 'wildcard') {
        const root = (m.q('#mg-cw-root').value || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
        if (!root) return [];
        const doms = [`*.${root}`];
        if (m.q('#mg-cw-inc-root').checked) doms.push(root);
        return doms;
      }
      const raw = (m.q('#mg-cw-san-text').value || '');
      const seen = new Set();
      return raw.split(/[\s,;]+/).map(s => s.trim().toLowerCase().replace(/\.$/, '')).filter(d => {
        if (!d || seen.has(d)) return false;
        seen.add(d);
        return true;
      });
    }

    function populateProviderSelect(forceId) {
      const sel = m.q('#mg-cw-provider');
      if (!sel) return;
      const optsHtml = state.providers.length
        ? state.providers.map(p => {
          const okSsl = providerSupportsSsl(p);
          const vLabel = VENDOR_LABELS[p.type] || p.type;
          const suffix = okSsl ? `(${vLabel})` : `(${vLabel} - 不支持 SSL DNS-01)`;
          return `<option value="${MG.esc(p.id)}" ${okSsl ? '' : 'disabled'}>${MG.esc(p.name || p.id)} ${MG.esc(suffix)}</option>`;
        }).join('')
        : '<option value="" disabled>-- 暂无支持 SSL 的服务商 --</option>';

      sel.innerHTML = '<option value="">请选择 DNS 服务商...</option>' + optsHtml + '<option value="__new__">+ 新建服务商...</option>';

      const targetId = forceId || selectedProvider || matchProviderByDomains(getActiveDomains());
      if (targetId && state.providers.some(p => p.id === targetId && providerSupportsSsl(p))) {
        sel.value = targetId;
        selectedProvider = targetId;
      } else {
        sel.value = '';
      }
    }

    function syncWizardState(autoPickProvider) {
      const doms = getActiveDomains();
      const hasWildcard = doms.some(d => d.startsWith('*.'));

      // Wildcard preview
      const prevBox = m.q('#mg-cw-wild-preview');
      if (prevBox) {
        const root = (m.q('#mg-cw-root').value || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
        const lbl = m.q('#mg-cw-inc-root-label');
        if (lbl) lbl.textContent = root ? `同时包含根域名 ${root}（推荐）` : '同时包含根域名（推荐，使主域与所有子域共用一张证书）';
        if (root) {
          const out = [`*.${root}`].concat(m.q('#mg-cw-inc-root').checked ? [root] : []);
          prevBox.innerHTML = '<span class="mg-xs mg-muted">将覆盖域名：</span>' +
            out.map(d => `<span class="mg-acme-san-tag ${d.startsWith('*.') ? 'is-wild' : ''}">${MG.esc(d)}</span>`).join('');
        } else {
          prevBox.innerHTML = '<span class="mg-xs mg-muted">输入根域名后将自动生成 *.example.com + example.com</span>';
        }
      }

      // Lock DNS-01 if wildcard present
      const httpBtn = m.q('#mg-cw-http-btn');
      const valHint = m.q('#mg-cw-val-hint');
      if (hasWildcard) {
        valMethod = 'acme_dns';
        if (httpBtn) httpBtn.disabled = true;
        if (valHint) valHint.textContent = '包含通配符域名 (*.xxx)，ACME 协议强制要求使用 DNS-01 验证，已自动锁定。';
      } else {
        if (httpBtn) httpBtn.disabled = false;
        if (valHint) valHint.textContent = valMethod === 'acme_dns'
          ? 'DNS-01 通过服务商 API 自动添加 TXT 验证记录，无需开放 80 端口。'
          : 'HTTP-01 需公网 80 端口能直达路由器 MiniGate Nginx，不支持通配符域名。';
      }

      m.qa('#mg-cw-val-seg .mg-seg-btn').forEach(b => {
        b.classList.toggle('is-active', b.getAttribute('data-val') === valMethod);
      });
      m.q('#mg-cw-prov-wrap').hidden = valMethod !== 'acme_dns';

      if (autoPickProvider && !selectedProvider && doms.length) {
        const matched = matchProviderByDomains(doms);
        if (matched) {
          selectedProvider = matched;
          const sel = m.q('#mg-cw-provider');
          if (sel) sel.value = matched;
        }
      }

      // Sync import chips active state
      const domSet = new Set(doms);
      m.qa('#mg-cw-import-chips [data-import-dom]').forEach(ch => {
        ch.classList.toggle('is-active', domSet.has(ch.getAttribute('data-import-dom')));
      });

      m.setPreview(doms.length
        ? `${doms.join(', ')}  ·  ${valMethod === 'acme_dns' ? 'DNS-01' : 'HTTP-01'}`
        : '请输入要签发的域名');
    }

    function collectCert(issueNow) {
      const domains = getActiveDomains();
      if (!domains.length) {
        m.focusError(null, mode === 'wildcard' ? '#mg-cw-root' : '#mg-cw-san-text');
        m.setStatus('请至少填写一个有效域名', 'err');
        return null;
      }
      const badDom = domains.find(d => !d.includes('.') || /\s/.test(d));
      if (badDom) {
        m.setStatus(`域名格式不合法：${badDom}`, 'err');
        return null;
      }
      if (valMethod === 'acme_dns') {
        const sel = m.q('#mg-cw-provider');
        const pid = sel ? sel.value : '';
        if (!pid || pid === '__new__') {
          m.focusError(null, '#mg-cw-provider');
          m.setStatus('DNS-01 验证必须选择一个支持 SSL 的 DNS 服务商', 'err');
          return null;
        }
        selectedProvider = pid;
      }
      const nameVal = (m.q('#mg-cw-name').value || '').trim() || domains[0];
      const sleepRaw = (m.q('#mg-cw-sleep').value || '').trim();
      const payload = {
        name: nameVal,
        enabled: 1,
        source: valMethod,
        provider: valMethod === 'acme_dns' ? selectedProvider : '',
        domains,
        ca: m.q('#mg-cw-ca').value,
        key_type: m.q('#mg-cw-keytype').value,
        staging: m.q('#mg-cw-staging').checked ? 1 : 0,
        dns_sleep: sleepRaw ? Math.max(10, parseInt(sleepRaw, 10) || 0) : '',
        challenge_alias: (m.q('#mg-cw-alias').value || '').trim(),
        auto_renew: m.q('#mg-cw-autorenew').checked ? 1 : 0,
        note: (m.q('#mg-cw-note').value || '').trim(),
        issue_now: !!issueNow
      };
      if (isEdit) payload.id = src.id;
      return payload;
    }

    async function submitCert(issueNow, btn) {
      const payload = collectCert(issueNow);
      if (!payload) return;
      btn.disabled = true;
      m.setStatus(issueNow ? '正在保存配置并启动签发任务...' : '正在保存证书配置...', '');
      const res = await MG.post('cert_save', payload);
      btn.disabled = false;
      if (!res || !res.success) {
        m.setStatus((res && res.message) || '保存失败', 'err');
        return;
      }
      loadCerts(true);
      if (issueNow) {
        const cid = res.id || payload.id;
        if (res.job_name) {
          mountIssuanceProgress(m, res.job_name, payload.name, cid, false);
        } else if (cid) {
          const iRes = await MG.post('cert_issue', { id: cid });
          if (iRes && iRes.success && iRes.job_name) {
            mountIssuanceProgress(m, iRes.job_name, payload.name, cid, false);
          } else {
            m.setStatus((iRes && iRes.message) || '启动签发任务失败', 'err');
          }
        }
      } else {
        m.close();
        MG.toast('ok', res.message || '证书配置已保存');
      }
    }

    m = MG.modal({
      title: isEdit ? `编辑证书配置：${src.name || src.id}` : '申请 SSL 证书',
      subtitle: '推荐使用通配符证书 + DNS-01，一张证书覆盖全站二级子域',
      size: 'lg',
      preview: ' ',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        { label: '仅保存配置', cls: 'mg-btn-secondary', onClick: (inst, btn) => submitCert(false, btn) },
        { label: '保存并立即签发', primary: true, onClick: (inst, btn) => submitCert(true, btn) }
      ],
      onOpen: inst => {
        inst.qa('#mg-cw-mode-seg .mg-seg-btn').forEach(btn => {
          btn.addEventListener('click', () => {
            mode = btn.getAttribute('data-mode');
            inst.qa('#mg-cw-mode-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
            inst.q('#mg-cw-wild-pane').hidden = mode !== 'wildcard';
            inst.q('#mg-cw-san-pane').hidden = mode !== 'san';
            syncWizardState(true);
          });
        });

        const swWild = inst.q('#mg-cw-switch-wild');
        if (swWild) {
          swWild.addEventListener('click', () => {
            mode = 'wildcard';
            inst.qa('#mg-cw-mode-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b.getAttribute('data-mode') === 'wildcard'));
            inst.q('#mg-cw-wild-pane').hidden = false;
            inst.q('#mg-cw-san-pane').hidden = true;
            syncWizardState(true);
          });
        }

        inst.q('#mg-cw-root').addEventListener('input', () => syncWizardState(true));
        inst.q('#mg-cw-inc-root').addEventListener('change', () => syncWizardState(false));
        inst.q('#mg-cw-san-text').addEventListener('input', () => syncWizardState(true));

        inst.qa('#mg-cw-import-chips [data-import-dom]').forEach(chip => {
          chip.addEventListener('click', () => {
            const d = chip.getAttribute('data-import-dom');
            const cur = getActiveDomains();
            const idx = cur.indexOf(d);
            if (idx >= 0) cur.splice(idx, 1);
            else cur.push(d);
            inst.q('#mg-cw-san-text').value = cur.join('\n');
            syncWizardState(true);
          });
        });

        inst.qa('#mg-cw-val-seg .mg-seg-btn').forEach(btn => {
          btn.addEventListener('click', () => {
            if (btn.disabled) return;
            valMethod = btn.getAttribute('data-val');
            syncWizardState(false);
          });
        });

        const provSel = inst.q('#mg-cw-provider');
        provSel.addEventListener('change', () => {
          if (provSel.value === '__new__') {
            provSel.value = selectedProvider;
            openQuickSslProviderModal(newId => {
              selectedProvider = newId;
              populateProviderSelect(newId);
            });
            return;
          }
          selectedProvider = provSel.value;
        });

        inst.q('#mg-cw-new-prov').addEventListener('click', () => {
          openQuickSslProviderModal(newId => {
            selectedProvider = newId;
            populateProviderSelect(newId);
          });
        });

        populateProviderSelect(selectedProvider);
        syncWizardState(true);
      }
    });
  }

  /* ============== Upload Certificate Modal ============== */

  function openUploadModal(existing) {
    const isEdit = !!(existing && existing.id);
    const bodyHtml = `
      <div class="mg-stack">
        <div class="mg-form-grid">
          <div class="mg-field">
            <label class="mg-label" for="mg-up-name">证书名称 <span class="is-req">*</span></label>
            <input type="text" id="mg-up-name" class="mg-input mg-input-full" placeholder="例如：企业自有通配符证书" value="${MG.esc((existing && existing.name) || '')}" />
          </div>
          <div class="mg-field">
            <label class="mg-label" for="mg-up-note">备注（可选）</label>
            <input type="text" id="mg-up-note" class="mg-input mg-input-full" value="${MG.esc((existing && existing.note) || '')}" />
          </div>
        </div>

        <div class="mg-field">
          <div class="mg-acme-file-row">
            <label class="mg-label" for="mg-up-cert">证书链 PEM (fullchain.pem / .crt) <span class="is-req">*</span></label>
            <label class="mg-btn mg-btn-secondary mg-btn-xs" for="mg-up-cert-file">选择本地文件</label>
            <input type="file" id="mg-up-cert-file" class="mg-acme-file-input" accept=".pem,.crt,.cer,.txt" />
          </div>
          <textarea id="mg-up-cert" class="mg-textarea" rows="5" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"></textarea>
        </div>

        <div class="mg-field">
          <div class="mg-acme-file-row">
            <label class="mg-label" for="mg-up-key">私钥 PEM (key.pem / .key) <span class="is-req">*</span></label>
            <label class="mg-btn mg-btn-secondary mg-btn-xs" for="mg-up-key-file">选择本地文件</label>
            <input type="file" id="mg-up-key-file" class="mg-acme-file-input" accept=".key,.pem,.txt" />
          </div>
          <textarea id="mg-up-key" class="mg-textarea" rows="5" placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"></textarea>
          <div class="mg-hint">单文件上限 64KB；提交后服务端将使用 OpenSSL 强校验 PEM 合法性与公私钥匹配关系。</div>
        </div>
      </div>
    `;

    function bindFileReader(fileInput, textarea, modalInst) {
      fileInput.addEventListener('change', () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        if (file.size > MAX_PEM_BYTES) {
          modalInst.setStatus(`文件「${file.name}」超过 64KB 上限`, 'err');
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          textarea.value = String(reader.result || '').trim();
          modalInst.setStatus(`已载入文件：${file.name}`, 'ok');
        };
        reader.onerror = () => modalInst.setStatus('读取本地文件失败', 'err');
        reader.readAsText(file);
      });
    }

    MG.modal({
      title: isEdit ? `替换上传证书：${existing.name || existing.id}` : '上传自定义 SSL 证书',
      subtitle: '支持手动导入外部申请或自签的 PEM 格式证书与未加密私钥',
      size: 'md',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        {
          label: '校验并导入',
          primary: true,
          onClick: async (inst, btn) => {
            const name = (inst.q('#mg-up-name').value || '').trim();
            const certPem = (inst.q('#mg-up-cert').value || '').trim();
            const keyPem = (inst.q('#mg-up-key').value || '').trim();
            if (!name) { inst.focusError(null, '#mg-up-name'); inst.setStatus('请填写证书名称', 'err'); return; }
            if (!certPem.includes('BEGIN CERTIFICATE')) { inst.focusError(null, '#mg-up-cert'); inst.setStatus('证书 PEM 必须包含 BEGIN CERTIFICATE 块', 'err'); return; }
            if (!keyPem.includes('PRIVATE KEY')) { inst.focusError(null, '#mg-up-key'); inst.setStatus('私钥 PEM 必须包含 PRIVATE KEY 块', 'err'); return; }
            if (certPem.length > MAX_PEM_BYTES || keyPem.length > MAX_PEM_BYTES) {
              inst.setStatus('证书或私钥文本超过 64KB 大小限制', 'err');
              return;
            }
            const payload = {
              name,
              cert_pem: certPem,
              key_pem: keyPem,
              note: (inst.q('#mg-up-note').value || '').trim()
            };
            if (isEdit) payload.id = existing.id;

            btn.disabled = true;
            inst.setStatus('正在校验公私钥配对并导入...', '');
            const res = await MG.post('cert_upload', payload);
            btn.disabled = false;
            if (!res || !res.success) {
              inst.setStatus((res && res.message) || '证书校验失败', 'err');
              return;
            }
            inst.close();
            MG.toast('ok', res.message || '证书导入成功');
            loadCerts(true);
          }
        }
      ],
      onOpen: inst => {
        bindFileReader(inst.q('#mg-up-cert-file'), inst.q('#mg-up-cert'), inst);
        bindFileReader(inst.q('#mg-up-key-file'), inst.q('#mg-up-key'), inst);
      }
    });
  }

  /* ============== Certificate Inspect & Download Modal ============== */

  async function openInspectModal(cert) {
    const dlFull = `${window.MG_BASE}/cert_download?id=${encodeURIComponent(cert.id)}&part=fullchain`;
    const dlKey = `${window.MG_BASE}/cert_download?id=${encodeURIComponent(cert.id)}&part=key`;

    const m = MG.modal({
      title: `证书详情：${cert.name || cert.id}`,
      size: 'md',
      body: '<div class="mg-empty"><span class="mg-spin"></span><div class="mg-small mg-muted">正在解析 X.509 证书元数据...</div></div>',
      footer: [
        { label: '关闭', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        {
          label: '下载 key.pem',
          cls: 'mg-btn-secondary',
          onClick: () => { window.location.href = dlKey; }
        },
        {
          label: '下载 fullchain.pem',
          primary: true,
          onClick: () => { window.location.href = dlFull; }
        }
      ]
    });

    const res = await MG.get('cert_inspect', { id: cert.id }, { arrayFields: ['sans'] });
    if (!res || !res.success) {
      m.setBody(`<div class="mg-alert is-warn"><div class="mg-alert-body">${MG.esc((res && res.message) || '当前尚未生成有效证书文件，请先执行签发。')}</div></div>`);
      return;
    }

    const sans = MG.list(res.sans);
    const fp = res.fingerprint || '';
    const html = `
      <div class="mg-stack">
        ${res.staging ? '<div class="mg-alert is-warn"><div class="mg-alert-body">当前为 Staging 测试证书，不被浏览器信任，请点击列表中的「签发正式证书」。</div></div>' : ''}
        <div class="mg-acme-kv">
          <div class="mg-acme-kv-k">主体 (Subject)</div>
          <div class="mg-acme-kv-v mg-mono">${MG.esc(res.subject || '--')}</div>
          <div class="mg-acme-kv-k">覆盖域名 (SAN)</div>
          <div class="mg-acme-kv-v"><div class="mg-acme-sans">${sans.length ? sans.map(d => `<span class="mg-acme-san-tag ${d.startsWith('*.') ? 'is-wild' : ''}">${MG.esc(d)}</span>`).join('') : '--'}</div></div>
          <div class="mg-acme-kv-k">颁发者 (Issuer)</div>
          <div class="mg-acme-kv-v">${MG.esc(res.issuer || '--')}</div>
          <div class="mg-acme-kv-k">生效时间</div>
          <div class="mg-acme-kv-v mg-mono">${MG.esc(res.not_before || '--')}</div>
          <div class="mg-acme-kv-k">过期时间</div>
          <div class="mg-acme-kv-v mg-mono">${MG.esc(res.not_after || '--')}（剩余 ${MG.esc(res.days_left)} 天）</div>
          <div class="mg-acme-kv-k">公钥算法</div>
          <div class="mg-acme-kv-v">${MG.esc(res.key_algorithm || '--')}</div>
          <div class="mg-acme-kv-k">SHA-256 指纹</div>
          <div class="mg-acme-kv-v">
            <div class="mg-acme-inline">
              <code class="mg-code-inline">${MG.esc(fp || '--')}</code>
              ${fp ? '<button type="button" class="mg-btn mg-btn-ghost mg-btn-xs" id="mg-ins-copy-fp">复制</button>' : ''}
            </div>
          </div>
          ${res.cert_dir ? `<div class="mg-acme-kv-k">存放目录</div><div class="mg-acme-kv-v mg-mono">${MG.esc(res.cert_dir)}</div>` : ''}
        </div>
      </div>
    `;
    m.setBody(html);
    const copyBtn = m.q('#mg-ins-copy-fp');
    if (copyBtn) copyBtn.addEventListener('click', () => MG.copy(fp, '已复制 SHA-256 指纹'));
  }

  /* ============== ACME Global Settings Modal ============== */

  function openGlobalSettingsModal() {
    const cfg = state.acmeConfig || {};
    const bodyHtml = `
      <div class="mg-stack">
        <label class="mg-switch">
          <input type="checkbox" id="mg-gs-enabled" ${isTruthy(cfg.enabled) ? 'checked' : ''} />
          <span class="mg-switch-track"></span>
          <span class="mg-switch-label">启用 ACME 定时续期服务</span>
        </label>

        <div class="mg-form-grid">
          <div class="mg-field">
            <label class="mg-label" for="mg-gs-ca">默认签发机构 CA</label>
            <select id="mg-gs-ca" class="mg-select mg-select-full">
              <option value="letsencrypt" ${(cfg.ca || 'letsencrypt') === 'letsencrypt' ? 'selected' : ''}>Let's Encrypt（免费，无需 EAB）</option>
              <option value="zerossl" ${cfg.ca === 'zerossl' ? 'selected' : ''}>ZeroSSL（需账户邮箱或 EAB）</option>
            </select>
          </div>
          <div class="mg-field">
            <label class="mg-label" for="mg-gs-keytype">默认密钥算法</label>
            <select id="mg-gs-keytype" class="mg-select mg-select-full">
              <option value="ec-256" ${(cfg.key_type || 'ec-256') === 'ec-256' ? 'selected' : ''}>ECC-256（推荐）</option>
              <option value="ec-384" ${cfg.key_type === 'ec-384' ? 'selected' : ''}>ECC-384</option>
              <option value="rsa-2048" ${cfg.key_type === 'rsa-2048' ? 'selected' : ''}>RSA-2048</option>
              <option value="rsa-4096" ${cfg.key_type === 'rsa-4096' ? 'selected' : ''}>RSA-4096</option>
            </select>
          </div>
          <div class="mg-field is-full">
            <label class="mg-label" for="mg-gs-email">ACME 账户邮箱</label>
            <input type="email" id="mg-gs-email" class="mg-input mg-input-full" placeholder="admin@example.com（ZeroSSL 必填，Let's Encrypt 建议填写）" value="${MG.esc(cfg.email || '')}" />
          </div>
          <div class="mg-field">
            <label class="mg-label" for="mg-gs-renew-days">提前续期天数</label>
            <input type="number" id="mg-gs-renew-days" class="mg-input mg-acme-compact-input" min="1" max="60" value="${Number(cfg.renew_days) || 30}" />
            <div class="mg-hint">证书剩余有效期低于该天数时自动续期（默认 30 天）。</div>
          </div>
          <div class="mg-field">
            <label class="mg-label">自动续期策略</label>
            <label class="mg-switch">
              <input type="checkbox" id="mg-gs-autorenew" ${(cfg.auto_renew === undefined || isTruthy(cfg.auto_renew)) ? 'checked' : ''} />
              <span class="mg-switch-track"></span>
              <span class="mg-switch-label">每日自动检查并续期</span>
            </label>
          </div>
        </div>

        <div class="mg-form-grid" id="mg-gs-eab-wrap" ${cfg.ca !== 'zerossl' ? 'hidden' : ''}>
          <div class="mg-field">
            <label class="mg-label" for="mg-gs-eab-kid">ZeroSSL EAB KID（可选）</label>
            <input type="text" id="mg-gs-eab-kid" class="mg-input mg-input-full mg-mono" value="${MG.esc(cfg.eab_kid || '')}" placeholder="留空时由邮箱自动注册" />
          </div>
          <div class="mg-field">
            <label class="mg-label" for="mg-gs-eab-hmac">ZeroSSL EAB HMAC Key（可选）</label>
            <input type="password" id="mg-gs-eab-hmac" class="mg-input mg-input-full mg-mono" autocomplete="new-password" placeholder="${cfg.eab_hmac_set ? '••••••••（已配置，留空保持不变）' : '留空时由邮箱自动注册'}" />
          </div>
        </div>
      </div>
    `;

    MG.modal({
      title: 'ACME 全局设置',
      subtitle: '配置默认 CA、账号邮箱、密钥算法与续期策略',
      size: 'md',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '取消', cls: 'mg-btn-ghost', onClick: inst => inst.close() },
        {
          label: '保存设置',
          primary: true,
          onClick: async (inst, btn) => {
            const ca = inst.q('#mg-gs-ca').value;
            const email = (inst.q('#mg-gs-email').value || '').trim();
            if (ca === 'zerossl' && !email && !(inst.q('#mg-gs-eab-kid').value || '').trim()) {
              inst.focusError(null, '#mg-gs-email');
              inst.setStatus('使用 ZeroSSL 时必须填写账户邮箱或 EAB 凭证', 'err');
              return;
            }
            const payload = {
              enabled: inst.q('#mg-gs-enabled').checked ? 1 : 0,
              ca,
              email,
              key_type: inst.q('#mg-gs-keytype').value,
              auto_renew: inst.q('#mg-gs-autorenew').checked ? 1 : 0,
              renew_days: Math.max(1, Math.min(60, parseInt(inst.q('#mg-gs-renew-days').value, 10) || 30)),
              eab_kid: (inst.q('#mg-gs-eab-kid').value || '').trim()
            };
            const hmac = (inst.q('#mg-gs-eab-hmac').value || '').trim();
            if (hmac) payload.eab_hmac_key = hmac;

            btn.disabled = true;
            inst.setStatus('正在保存全局配置...', '');
            const res = await MG.post('acme_config_save', payload);
            btn.disabled = false;
            if (!res || !res.success) {
              inst.setStatus((res && res.message) || '保存失败', 'err');
              return;
            }
            inst.close();
            MG.toast('ok', res.message || 'ACME 全局设置已保存');
            loadCerts(true);
          }
        }
      ],
      onOpen: inst => {
        inst.q('#mg-gs-ca').addEventListener('change', e => {
          inst.q('#mg-gs-eab-wrap').hidden = e.target.value !== 'zerossl';
        });
      }
    });
  }

  /* ============== Row Actions ============== */

  async function handleIssueRow(cert) {
    const days = Number(cert.days_left);
    const isStaging = isTruthy(cert.is_staging) || isTruthy(cert.staging);
    let force = false;

    if (!isStaging && cert.status === 'valid' && Number.isFinite(days) && days > 30) {
      const ok = await MG.confirm({
        title: '确认强制重新签发证书',
        message: `证书「${cert.name || cert.id}」当前仍然有效且剩余 ${days} 天（超过 30 天）。\n确定要强制重新签发吗？频繁强制签发可能触发 CA 频率限制。`,
        confirmText: '确认强制续期'
      });
      if (!ok) return;
      force = true;
    }

    const res = await MG.post('cert_issue', { id: cert.id, force });
    if (!res || !res.success) {
      MG.toast('err', (res && res.message) || '启动签发失败');
      return;
    }
    if (res.job_name) {
      openStandaloneIssueModal(res.job_name, cert.name || cert.id, cert.id, force);
    } else {
      MG.toast('ok', res.message || '签发已完成');
      loadCerts(true);
    }
  }

  async function handleSwitchToProd(cert) {
    const ok = await MG.confirm({
      title: '切换为正式受信任证书',
      message: `将关闭证书「${cert.name || cert.id}」的 Staging 测试模式，并立即向正式 CA 签发受浏览器信任的正式证书。`,
      confirmText: '立即签发正式证书'
    });
    if (!ok) return;

    const saveRes = await MG.post('cert_save', {
      id: cert.id,
      name: cert.name || cert.id,
      enabled: 1,
      source: cert.source || 'acme_dns',
      provider: cert.provider || '',
      domains: MG.list(cert.domains).length ? MG.list(cert.domains) : MG.list(cert.san),
      ca: cert.ca || '',
      key_type: cert.key_type || 'ec-256',
      staging: 0,
      dns_sleep: cert.dns_sleep || '',
      challenge_alias: cert.challenge_alias || '',
      auto_renew: cert.auto_renew === undefined ? 1 : (isTruthy(cert.auto_renew) ? 1 : 0),
      note: cert.note || '',
      issue_now: true
    });
    if (!saveRes || !saveRes.success) {
      MG.toast('err', (saveRes && saveRes.message) || '切换正式模式失败');
      return;
    }
    if (saveRes.job_name) {
      openStandaloneIssueModal(saveRes.job_name, cert.name || cert.id, cert.id, true);
    } else {
      const iRes = await MG.post('cert_issue', { id: cert.id, force: true });
      if (iRes && iRes.success && iRes.job_name) {
        openStandaloneIssueModal(iRes.job_name, cert.name || cert.id, cert.id, true);
      } else {
        MG.toast('err', (iRes && iRes.message) || '启动正式签发失败');
      }
    }
  }

  async function handleDeleteCert(cert) {
    const ok = await MG.confirm({
      title: '删除 SSL 证书',
      message: `确定要删除证书「${cert.name || cert.id}」及其本地 PEM 文件吗？`,
      danger: true,
      confirmText: '确认删除'
    });
    if (!ok) return;

    const res = await MG.post('cert_delete', { id: cert.id, force: false });
    if (res && res.success) {
      MG.toast('ok', res.message || '证书已删除');
      loadCerts(true);
      return;
    }

    const refs = MG.list((res && res.refs) || (res && res.bound_proxies) || cert.bound_proxies);
    if (res && res._status === 400 && refs.length) {
      const refHtml = `<div class="mg-stack">
        <div class="mg-small">${MG.esc(res.message || '该证书正被以下反向代理站点手动绑定：')}</div>
        <div class="mg-acme-proxy-pop">${refs.map(p => `<div class="mg-mono">${MG.esc(typeof p === 'string' ? p : ((p.name || p.domain) + (p.listen_port ? ':' + p.listen_port : '')))}</div>`).join('')}</div>
      </div>`;
      const forceOk = await MG.confirm({
        title: '证书已被反代站点绑定',
        html: refHtml,
        warning: '若强制删除，关联站点将失去此手动绑定证书并尝试回退自动匹配。',
        danger: true,
        confirmText: '仍要强制删除'
      });
      if (!forceOk) return;
      const fRes = await MG.post('cert_delete', { id: cert.id, force: true });
      if (fRes && fRes.success) {
        MG.toast('ok', fRes.message || '证书已强制删除');
        loadCerts(true);
      } else {
        MG.toast('err', (fRes && fRes.message) || '强制删除失败');
      }
    } else {
      MG.toast('err', (res && res.message) || '删除失败');
    }
  }

  /* ============== Event Wiring ============== */

  dom.refreshBtn.addEventListener('click', () => loadCerts(false));
  dom.applyBtn.addEventListener('click', () => openCertWizard(null));
  dom.emptyApply.addEventListener('click', () => openCertWizard(null));
  dom.uploadBtn.addEventListener('click', () => openUploadModal(null));
  dom.emptyUpload.addEventListener('click', () => openUploadModal(null));
  dom.settingsBtn.addEventListener('click', openGlobalSettingsModal);

  dom.installBtn.addEventListener('click', async () => {
    dom.installBtn.disabled = true;
    const res = await MG.post('acme_install', {});
    dom.installBtn.disabled = false;
    if (!res || !res.success) {
      MG.toast('err', (res && res.message) || '启动 acme.sh 安装失败');
      return;
    }
    if (res.job_name) {
      watchGlobalJob(res.job_name, '正在下载并校验安装 acme.sh...', 'acme.sh 安装完成');
    } else {
      MG.toast('ok', res.message || 'acme.sh 已安装');
      loadCerts(true);
    }
  });

  dom.renewAllBtn.addEventListener('click', async () => {
    dom.renewAllBtn.disabled = true;
    const res = await MG.post('cert_renew_all', {});
    dom.renewAllBtn.disabled = false;
    if (!res || !res.success) {
      MG.toast('err', (res && res.message) || '启动续期检查失败');
      return;
    }
    if (res.job_name) {
      watchGlobalJob(res.job_name, '正在检查全部证书有效期与自动续期...', '全部证书续期检查完成');
    } else {
      MG.toast('ok', res.message || '续期检查完成');
      loadCerts(true);
    }
  });

  dom.jobCancel.addEventListener('click', async () => {
    if (!state.globalJob) return;
    dom.jobCancel.disabled = true;
    await state.globalJob.cancel();
    state.globalJob = null;
    dom.jobSpin.hidden = true;
    dom.jobCancel.hidden = true;
    dom.jobCard.className = 'mg-alert is-warn';
    dom.jobTitle.textContent = '已取消后台任务';
  });

  dom.pills.addEventListener('click', e => {
    const pill = e.target.closest('.mg-pill[data-filter]');
    if (!pill) return;
    state.filter = pill.getAttribute('data-filter');
    dom.pills.querySelectorAll('.mg-pill').forEach(el => el.classList.toggle('is-active', el === pill));
    renderCertTable();
  });

  dom.searchInput.addEventListener('input', MG.debounce(() => {
    state.search = dom.searchInput.value;
    renderCertTable();
  }, 150));

  dom.tbody.addEventListener('click', e => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const id = btn.getAttribute('data-id');
    const action = btn.getAttribute('data-action');
    const cert = state.certs.find(c => c.id === id);
    if (!cert) return;

    if (action === 'toggle-proxies') {
      if (state.expandedProxyCerts.has(id)) state.expandedProxyCerts.delete(id);
      else state.expandedProxyCerts.add(id);
      renderCertTable();
    } else if (action === 'issue') {
      handleIssueRow(cert);
    } else if (action === 'goto-proxy') {
      const doms = MG.list(cert.san).length ? MG.list(cert.san) : MG.list(cert.domains);
      const picked = doms.find(d => !String(d).startsWith('*.')) || (doms[0] ? String(doms[0]).replace(/^\*\./, '') : '');
      const baseProxy = MG.ui ? MG.ui.url('proxy') : (String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '') + '/proxy');
      const qs = new URLSearchParams({ action: 'add' });
      if (picked) qs.set('domain', picked);
      window.location.href = baseProxy + '?' + qs.toString();
    } else if (action === 'issue-prod') {
      handleSwitchToProd(cert);
    } else if (action === 'inspect') {
      openInspectModal(cert);
    } else if (action === 'edit') {
      if (cert.source === 'custom') openUploadModal(cert);
      else openCertWizard(cert);
    } else if (action === 'delete') {
      handleDeleteCert(cert);
    }
  });

  loadCerts(false).then(() => {
    try {
      const sp = new URLSearchParams(window.location.search || '');
      if (sp.get('action') === 'apply') {
        openCertWizard(null, {
          prefillDomain: sp.get('domain') || '',
          provider: sp.get('provider') || ''
        });
      }
    } catch (e) { /* ignore malformed URL */ }
  });
})();
