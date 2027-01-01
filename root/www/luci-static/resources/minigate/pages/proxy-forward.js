(function () {
  'use strict';
  const root = window.MG_PROXY || (window.MG_PROXY = {});
  root.createForward = function (ctx) {
    const { MG, state, toBool, toInt, toTokens, formatHost, escapeAttrSel } = ctx;

  /* ============== Port Forwarding (preserved) ============== */

  const pfState = {
    activeSubtab: 'forward',
    loading: true,
    loaded: false,
    nginxRunning: false,
    streamModuleOk: true,
    nftAvailable: false,
    hwOffloadStatus: 'none',
    ipv6Listen: 0,
    warnings: [],
    forwards: [],
    protoFilter: 'all',
    search: '',
    alertsOpen: false,
    probeCache: Object.create(null)
  };

  function normalizeForward(raw) {
    const f = raw || {};
    const protoRaw = String(f.protocol || 'tcp').toLowerCase();
    const protocol = (protoRaw === 'udp' || protoRaw === 'tcp_udp') ? protoRaw : 'tcp';
    const ip6Raw = String(f.ipv6_listen !== undefined ? f.ipv6_listen : 'inherit');
    const ipv6Listen = (ip6Raw === '0' || ip6Raw === '1' || ip6Raw === 'inherit') ? ip6Raw : 'inherit';
    const accRaw = String(f.access_mode || 'public').toLowerCase();
    const accessMode = (accRaw === 'lan_only' || accRaw === 'allow_list') ? accRaw : 'public';
    const fmRaw = String(f.forward_mode || 'auto').toLowerCase();
    const forwardMode = (fmRaw === 'kernel' || fmRaw === 'stream') ? fmRaw : 'auto';
    const hwOffload = f.hw_offload === undefined ? 1 : (toBool(f.hw_offload) ? 1 : 0);
    const rtEngineRaw = String(f.runtime_engine || '').toLowerCase();
    const runtimeEngine = (rtEngineRaw === 'hybrid' || rtEngineRaw === 'kernel' || rtEngineRaw === 'stream') ? rtEngineRaw : '';
    const rtOffloadRaw = String(f.runtime_offload || '').toLowerCase();
    const runtimeOffload = (rtOffloadRaw === 'hw' || rtOffloadRaw === 'sw' || rtOffloadRaw === 'kernel' || rtOffloadRaw === 'none') ? rtOffloadRaw : '';

    return {
      id: String(f.id || ''),
      enabled: f.enabled === undefined ? 1 : (toBool(f.enabled) ? 1 : 0),
      name: String(f.name || ''),
      protocol,
      listen_port: toInt(f.listen_port, 0),
      ipv6_listen: ipv6Listen,
      target_addr: String(f.target_addr || ''),
      target_port: toInt(f.target_port, 0),
      forward_mode: forwardMode,
      hw_offload: hwOffload,
      runtime_engine: runtimeEngine,
      runtime_offload: runtimeOffload,
      runtime_note: String(f.runtime_note || ''),
      proxy_protocol: toBool(f.proxy_protocol) ? 1 : 0,
      connect_timeout: String(f.connect_timeout || '10s'),
      idle_timeout: String(f.idle_timeout || '300s'),
      access_mode: accessMode,
      allow_ip: toTokens(f.allow_ip),
      deny_ip: toTokens(f.deny_ip),
      fw_open: f.fw_open === undefined ? 1 : (toBool(f.fw_open) ? 1 : 0),
      note: String(f.note || '')
    };
  }

  function pfProtoLabel(proto) {
    if (proto === 'udp') return 'UDP';
    if (proto === 'tcp_udp') return 'TCP+UDP';
    return 'TCP';
  }

  function pfEffectiveIpv6(pf) {
    if (pf.ipv6_listen === '1') return true;
    if (pf.ipv6_listen === '0') return false;
    return !!(pfState.ipv6Listen || state.global.ipv6_listen);
  }

  async function loadPfList(silent) {
    pfState.loading = true;
    const res = await MG.get('pf_list', null, {
      arrayFields: ['warnings', 'forwards']
    });
    pfState.loading = false;

    if (!res || res.success === false) {
      if (!silent && pfState.activeSubtab === 'forward') {
        MG.toast('err', (res && res.message) || '加载端口转发规则失败');
      }
      renderPfAll();
      return;
    }

    pfState.loaded = true;
    pfState.nginxRunning = toBool(res.nginx_running);
    pfState.streamModuleOk = res.stream_module_ok === undefined ? true : toBool(res.stream_module_ok);
    pfState.nftAvailable = toBool(res.nft_available);
    const hwStat = String(res.hw_offload_status || 'none').toLowerCase();
    pfState.hwOffloadStatus = (hwStat === 'hw' || hwStat === 'sw' || hwStat === 'kernel') ? hwStat : 'none';
    pfState.ipv6Listen = toBool(res.ipv6_listen) ? 1 : 0;
    pfState.warnings = MG.list(res.warnings);
    pfState.forwards = MG.list(res.forwards).map(normalizeForward);

    const pfCntEl = document.getElementById('mg-subtab-pf-count');
    if (pfCntEl) pfCntEl.textContent = String(pfState.forwards.length);

    renderPfAll();
  }

  function computePfDiagnostics() {
    const issuesByPf = Object.create(null);
    const alertItems = [];
    const seen = new Set();

    function pushIssue(pfId, level, message) {
      const key = level + '|' + (pfId || '') + '|' + message;
      if (seen.has(key)) return;
      seen.add(key);
      alertItems.push({ pfId: pfId || '', level, message });
      if (pfId) {
        if (!issuesByPf[pfId]) issuesByPf[pfId] = [];
        issuesByPf[pfId].push({ level, message });
      }
    }

    pfState.warnings.forEach(w => {
      const msg = typeof w === 'string' ? w : String((w && (w.message || w.text)) || '');
      if (!msg) return;
      let pfId = (typeof w === 'object' && w) ? String(w.id || w.pf_id || '') : '';
      const level = (typeof w === 'object' && w && (w.level === 'error' || w.severity === 'error')) ? 'error' : 'warn';
      if (!pfId) {
        const hit = pfState.forwards.find(f =>
          (f.id && msg.includes(f.id)) ||
          (f.name && msg.includes(f.name)) ||
          (f.listen_port && msg.includes(':' + f.listen_port))
        );
        if (hit) pfId = hit.id;
      }
      pushIssue(pfId, level, msg);
    });

    // Client-side port conflict check among enabled forwards & enabled HTTP proxy sites
    const httpPorts = new Set(state.sites.filter(s => s.enabled && s.listen_port).map(s => String(s.listen_port)));
    const tcpPorts = Object.create(null);
    const udpPorts = Object.create(null);

    pfState.forwards.forEach(pf => {
      if (!pf.enabled || !pf.listen_port) return;
      const pKey = String(pf.listen_port);
      const label = pf.name || (':' + pKey);
      const usesTcp = pf.protocol === 'tcp' || pf.protocol === 'tcp_udp';
      const usesUdp = pf.protocol === 'udp' || pf.protocol === 'tcp_udp';

      if (usesTcp) {
        if (httpPorts.has(pKey)) {
          pushIssue(pf.id, 'error', `${label}：TCP 端口 :${pKey} 与已启用的 HTTP 反向代理监听端口冲突`);
        }
        if (tcpPorts[pKey] && tcpPorts[pKey] !== pf.id) {
          pushIssue(pf.id, 'error', `${label}：TCP 端口 :${pKey} 与其他已启用的端口转发规则冲突`);
        } else {
          tcpPorts[pKey] = pf.id;
        }
      }
      if (usesUdp) {
        if (udpPorts[pKey] && udpPorts[pKey] !== pf.id) {
          pushIssue(pf.id, 'error', `${label}：UDP 端口 :${pKey} 与其他已启用的端口转发规则冲突`);
        } else {
          udpPorts[pKey] = pf.id;
        }
      }
    });

    return { issuesByPf, alertItems };
  }

  function renderPfHeader(diag) {
    const pfCntEl = document.getElementById('mg-subtab-pf-count');
    if (pfCntEl) pfCntEl.textContent = String(pfState.forwards.length);

    if (pfState.activeSubtab === 'forward') {
      const badge = document.getElementById('mg-proxy-status-badge');
      const running = pfState.loaded ? pfState.nginxRunning : state.nginxRunning;
      if (badge) {
        if (running) {
          badge.className = 'mg-badge is-ok';
          badge.innerHTML = '<span class="mg-dot is-ok is-pulse"></span>Nginx 运行中';
        } else {
          badge.className = 'mg-badge is-err';
          badge.innerHTML = '<span class="mg-dot is-err"></span>Nginx 已停止';
        }
      }

      const accelBadge = document.getElementById('mg-pf-accel-badge');
      if (accelBadge) {
        if (!pfState.loaded) {
          accelBadge.className = 'mg-badge is-muted';
          accelBadge.innerHTML = '<span class="mg-dot is-muted"></span>加速引擎检测中...';
          accelBadge.title = '';
        } else if (pfState.nftAvailable && pfState.hwOffloadStatus === 'hw') {
          accelBadge.className = 'mg-badge is-ok';
          accelBadge.innerHTML = '<span class="mg-dot is-ok"></span>⚡ 硬件加速已开启（不影响上外网）';
          accelBadge.title = '端口转发流量已启用独立硬件卸载，不改动全局网络开关，不影响上外网插件';
        } else if (pfState.nftAvailable && pfState.hwOffloadStatus === 'sw') {
          accelBadge.className = 'mg-badge is-info';
          accelBadge.innerHTML = '<span class="mg-dot is-info"></span>⚡ 内核高速转发已开启';
          accelBadge.title = '端口转发流量已启用内核软件高速转发通道';
        } else if (pfState.nftAvailable && pfState.hwOffloadStatus === 'kernel') {
          accelBadge.className = 'mg-badge is-info';
          accelBadge.innerHTML = '<span class="mg-dot is-info"></span>⚡ 防火墙内核转发';
          accelBadge.title = '端口转发流量由路由器防火墙内核直接转发';
        } else {
          accelBadge.className = 'mg-badge is-muted';
          accelBadge.innerHTML = '<span class="mg-dot is-muted"></span>🔄 兼容模式 (Nginx)';
          accelBadge.title = pfState.nftAvailable
            ? '当前生效规则均运行在 Nginx 兼容模式'
            : '当前路由器未检测到 nftables，自动使用 Nginx 兼容模式转发';
        }
      }

      const streamBadge = document.getElementById('mg-pf-stream-badge');
      if (streamBadge) {
        if (!pfState.loaded) {
          streamBadge.className = 'mg-badge is-muted';
          streamBadge.innerHTML = '<span class="mg-dot is-muted"></span>stream 模块检查中...';
        } else if (pfState.streamModuleOk) {
          streamBadge.className = 'mg-badge is-ok';
          streamBadge.innerHTML = '<span class="mg-dot is-ok"></span>nginx-mod-stream 就绪';
        } else {
          streamBadge.className = 'mg-badge is-err';
          streamBadge.innerHTML = '<span class="mg-dot is-err"></span>缺少 nginx-mod-stream';
        }
      }
    }

    const summary = document.getElementById('mg-pf-summary');
    if (summary) {
      const enabledList = pfState.forwards.filter(f => f.enabled);
      const portSet = new Set(enabledList.filter(f => f.listen_port).map(f => String(f.listen_port)));
      const portsArr = Array.from(portSet).sort((a, b) => Number(a) - Number(b));
      let portsHtml = '';
      if (portsArr.length) {
        const shown = portsArr.slice(0, 6).map(p => `<span class="mg-proxy-port-tag">:${MG.esc(p)}</span>`).join('');
        const more = portsArr.length > 6 ? `<span class="mg-proxy-port-tag">+${portsArr.length - 6}</span>` : '';
        portsHtml = `<span class="mg-proxy-ports">${shown}${more}</span>`;
      }
      const hints = [];
      if (pfState.ipv6Listen || state.global.ipv6_listen) hints.push('全局 IPv6 监听');
      hints.push(pfState.nftAvailable ? '智能加速转发（内核 / Nginx）' : '兼容模式转发 (Nginx)');

      summary.innerHTML =
        `<span class="mg-proxy-meta-item">生效转发 <strong>${enabledList.length}</strong> / ${pfState.forwards.length}</span>` +
        `<span class="mg-proxy-meta-item">监听端口 <strong>${portsArr.length}</strong> 个 ${portsHtml}</span>` +
        `<span class="mg-proxy-meta-item">${MG.esc(hints.join(' · '))}</span>`;
    }

    // Missing stream module banner
    const streamAlert = document.getElementById('mg-pf-stream-alert');
    if (streamAlert) {
      if (pfState.loaded && !pfState.streamModuleOk) {
        streamAlert.hidden = false;
        const streamTip = pfState.nftAvailable
          ? '纯内核转发可正常使用；若需使用「兼容模式」、域名目标或 6转4 / 4转6 自动兼容，请先在路由器终端执行 <code>opkg update && opkg install nginx-mod-stream</code>（或 <code>apk add nginx-mod-stream</code>）后点击右上角「重载」。'
          : 'TCP / UDP 端口转发在兼容模式下依赖 Nginx Stream 动态模块，请先在路由器终端执行 <code>opkg update && opkg install nginx-mod-stream</code>（或 <code>apk add nginx-mod-stream</code>）后点击右上角「重载」。';
        streamAlert.innerHTML =
          `<div class="mg-alert is-err" role="alert">` +
            `<div class="mg-alert-body">` +
              `<div class="mg-alert-title">未检测到 nginx-mod-stream 模块</div>` +
              `<div class="mg-small mg-soft">${streamTip}</div>` +
            `</div>` +
          `</div>`;
      } else {
        streamAlert.hidden = true;
        streamAlert.innerHTML = '';
      }
    }

    // Collapsible warnings
    const alertsHost = document.getElementById('mg-pf-alerts');
    if (!alertsHost) return;
    const items = diag.alertItems;
    if (!items.length) {
      alertsHost.hidden = true;
      alertsHost.innerHTML = '';
      return;
    }

    const errCount = items.filter(i => i.level === 'error').length;
    alertsHost.hidden = false;
    alertsHost.innerHTML =
      `<div class="mg-proxy-alert-box${errCount > 0 ? ' has-err' : ''}">` +
        `<button type="button" class="mg-proxy-alert-head" id="mg-pf-alert-toggle" aria-expanded="${pfState.alertsOpen ? 'true' : 'false'}">` +
          `<span>${errCount > 0 ? '⚠ 发现 ' + errCount + ' 项异常' + (items.length > errCount ? '、' + (items.length - errCount) + ' 项提醒' : '') : '⚠ 发现 ' + items.length + ' 项配置提醒'}（点击条目定位规则）</span>` +
          `<span class="mg-muted mg-xs">${pfState.alertsOpen ? '收起 ▴' : '展开详情 ▾'}</span>` +
        `</button>` +
        `<div class="mg-proxy-alert-list" id="mg-pf-alert-list"${pfState.alertsOpen ? '' : ' hidden'}>` +
          items.map(it =>
            `<div class="mg-proxy-alert-item${it.pfId ? ' is-clickable' : ''}" data-pf-alert-id="${MG.esc(it.pfId)}">` +
              `<div class="mg-row" style="gap:8px;flex:1;min-width:0">` +
                `<span class="mg-badge ${it.level === 'error' ? 'is-err' : 'is-warn'}">${it.level === 'error' ? '异常' : '提醒'}</span>` +
                `<span style="word-break:break-word">${MG.esc(it.message)}</span>` +
              `</div>` +
              (it.pfId ? `<span class="mg-link mg-xs" style="flex-shrink:0">定位规则 →</span>` : '') +
            `</div>`
          ).join('') +
        `</div>` +
      `</div>`;

    const toggleBtn = document.getElementById('mg-pf-alert-toggle');
    if (toggleBtn) {
      toggleBtn.addEventListener('click', () => {
        pfState.alertsOpen = !pfState.alertsOpen;
        const listEl = document.getElementById('mg-pf-alert-list');
        if (listEl) listEl.hidden = !pfState.alertsOpen;
        toggleBtn.setAttribute('aria-expanded', pfState.alertsOpen ? 'true' : 'false');
        const label = toggleBtn.querySelector('.mg-muted');
        if (label) label.textContent = pfState.alertsOpen ? '收起 ▴' : '展开详情 ▾';
      });
    }

    alertsHost.querySelectorAll('[data-pf-alert-id]').forEach(el => {
      const id = el.getAttribute('data-pf-alert-id');
      if (!id) return;
      el.addEventListener('click', () => locatePfRow(id));
    });
  }

  function locatePfRow(pfId) {
    if (!pfId) return;
    if (pfState.protoFilter !== 'all' || pfState.search) {
      pfState.protoFilter = 'all';
      pfState.search = '';
      const searchEl = document.getElementById('mg-pf-search');
      if (searchEl) searchEl.value = '';
      renderPfAll();
    }
    const row = document.querySelector(`tr[data-pf-id="${escapeAttrSel(pfId)}"]`);
    if (row) {
      if (typeof row.scrollIntoView === 'function') {
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
      row.classList.remove('mg-proxy-flash');
      void row.offsetWidth;
      row.classList.add('mg-proxy-flash');
      setTimeout(() => row.classList.remove('mg-proxy-flash'), 2400);
    }
  }

  function renderPfToolbar() {
    const counts = {
      all: pfState.forwards.length,
      tcp: pfState.forwards.filter(f => f.protocol === 'tcp').length,
      udp: pfState.forwards.filter(f => f.protocol === 'udp').length,
      tcp_udp: pfState.forwards.filter(f => f.protocol === 'tcp_udp').length
    };
    document.querySelectorAll('#mg-pf-pills .mg-pill').forEach(btn => {
      const key = btn.getAttribute('data-pf-proto');
      btn.classList.toggle('is-active', pfState.protoFilter === key);
      const cntEl = btn.querySelector('[data-pf-count]');
      if (cntEl) cntEl.textContent = String(counts[key] || 0);
    });
  }

  function getFilteredForwards() {
    const q = pfState.search.trim().toLowerCase();
    return pfState.forwards.filter(pf => {
      if (pfState.protoFilter !== 'all' && pf.protocol !== pfState.protoFilter) return false;
      if (q) {
        const hay = [
          pf.name,
          pf.note,
          pfProtoLabel(pf.protocol),
          String(pf.listen_port),
          pf.target_addr,
          String(pf.target_port)
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderPfProbeCell(pf) {
    if (pf.protocol === 'udp') {
      return '<span class="mg-proxy-probe-line">UDP 暂不支持探测</span>';
    }
    const p = pfState.probeCache[pf.id];
    if (!p) {
      return '<span class="mg-proxy-probe-line">未探测</span>';
    }
    if (p.loading) {
      return '<span class="mg-proxy-probe-line"><span class="mg-spin" style="width:11px;height:11px"></span> 探测中...</span>';
    }
    if (p.ok) {
      return `<span class="mg-proxy-probe-line mg-ok" title="${MG.esc(p.message || '')}"><span class="mg-dot is-ok"></span>${MG.esc(String(p.latency_ms))}ms · TCP</span>`;
    }
    return `<span class="mg-proxy-probe-line mg-err" title="${MG.esc(p.message || '连接失败')}"><span class="mg-dot is-err"></span>不可达</span>`;
  }

  function renderPfAclCell(pf) {
    const badges = [];
    if (pf.access_mode === 'lan_only') {
      badges.push('<span class="mg-tag-micro is-info">🏠 仅局域网</span>');
    } else if (pf.access_mode === 'allow_list') {
      const cnt = pf.allow_ip.length;
      badges.push(`<span class="mg-tag-micro is-primary" title="${MG.esc(pf.allow_ip.join(', '))}">🛡 IP白名单${cnt ? '(' + cnt + ')' : ''}</span>`);
    } else {
      badges.push('<span class="mg-tag-micro is-ok">🌐 公开</span>');
      if (pf.deny_ip.length) {
        badges.push(`<span class="mg-tag-micro is-err" title="${MG.esc(pf.deny_ip.join(', '))}">⛔ 黑名单(${pf.deny_ip.length})</span>`);
      }
    }
    return badges.join('');
  }

  function renderPfEngineBadge(pf) {
    const engine = pf.runtime_engine;
    const offload = pf.runtime_offload;
    const note = pf.runtime_note || '';
    const isIpv6Target = pf.target_addr && pf.target_addr.includes(':');
    const crossTag = note.includes('4转6') || note.includes('4 转 6')
      ? '4转6'
      : (note.includes('6转4') || note.includes('6 转 4')
        ? '6转4'
        : (isIpv6Target ? '4转6' : '6转4'));

    if (engine === 'hybrid') {
      if (offload === 'hw') {
        const tip = note || `同栈流量走硬件加速，跨栈流量自动通过兼容模式实现 ${crossTag}`;
        return `<span class="mg-tag-micro is-ok" title="${MG.esc(tip)}">⚡ 硬件加速 + ${crossTag}</span>`;
      }
      const tip = note || `同栈流量走内核加速，跨栈流量自动通过兼容模式实现 ${crossTag}`;
      return `<span class="mg-tag-micro is-info" title="${MG.esc(tip)}">⚡ 内核加速 + ${crossTag}</span>`;
    }
    if (engine === 'kernel') {
      if (offload === 'hw') {
        const tip = note || '由路由器防火墙内核直接转发，并已开启独立硬件加速';
        return `<span class="mg-tag-micro is-ok" title="${MG.esc(tip)}">⚡ 硬件加速</span>`;
      }
      const tip = note || '由路由器防火墙内核直接转发，省 CPU 且保留真实 IP';
      return `<span class="mg-tag-micro is-info" title="${MG.esc(tip)}">⚡ 内核加速</span>`;
    }
    if (engine === 'stream') {
      const tip = note || '由 Nginx 兼容模式转发';
      return `<span class="mg-tag-micro" title="${MG.esc(tip)}">🔄 兼容模式</span>`;
    }

    const idleTip = pf.enabled ? '等待应用生效' : '规则已停用';
    if (pf.forward_mode === 'stream') {
      return `<span class="mg-tag-micro" title="${idleTip}">🔄 兼容模式</span>`;
    }
    if (pf.forward_mode === 'kernel') {
      return `<span class="mg-tag-micro" title="${idleTip}">⚡ 纯内核加速</span>`;
    }
    return `<span class="mg-tag-micro" title="${idleTip}">⚡ 智能加速</span>`;
  }

  function renderPfRow(pf, diag) {
    const issues = diag.issuesByPf[pf.id] || [];
    const hasErr = issues.some(i => i.level === 'error');
    const rowCls = [
      !pf.enabled ? 'is-disabled' : '',
      hasErr ? 'is-highlight' : ''
    ].filter(Boolean).join(' ');

    const protoCls = pf.protocol === 'tcp_udp' ? 'is-primary' : (pf.protocol === 'udp' ? 'is-warn' : 'is-info');
    const ipv6On = pfEffectiveIpv6(pf);
    const targetText = `${formatHost(pf.target_addr) || '--'}:${pf.target_port || '--'}`;
    const canProbe = pf.protocol === 'tcp' || pf.protocol === 'tcp_udp';

    const portTags = [];
    if (ipv6On) {
      portTags.push('<span class="mg-tag-micro is-info" title="同时监听 IPv4 与 IPv6">IPv6</span>');
    } else if (pf.ipv6_listen === '0') {
      portTags.push('<span class="mg-tag-micro" title="仅监听 IPv4">仅IPv4</span>');
    }
    if (pf.access_mode === 'lan_only') {
      portTags.push('<span class="mg-tag-micro" title="仅允许内网网段访问">内网访问</span>');
    } else {
      portTags.push('<span class="mg-tag-micro" title="若需公网直连，请确保防火墙已放行该端口">外部访问</span>');
    }

    return (
      `<tr data-pf-id="${MG.esc(pf.id)}"${rowCls ? ' class="' + rowCls + '"' : ''}>` +
        `<td class="mg-col-primary" data-label="规则">` +
          `<div class="mg-proxy-name-cell">` +
            `<label class="mg-switch mg-switch-sm" title="${pf.enabled ? '点击停用' : '点击启用'}">` +
              `<input type="checkbox" class="mg-pf-toggle" data-pf-id="${MG.esc(pf.id)}"${pf.enabled ? ' checked' : ''} />` +
              `<span class="mg-switch-track"></span>` +
            `</label>` +
            `<div class="mg-proxy-name-text">` +
              `<span class="mg-proxy-rule-name" title="${MG.esc(pf.name || '未命名转发')}">${MG.esc(pf.name || '未命名转发')}</span>` +
              (pf.note ? `<span class="mg-pf-note" title="${MG.esc(pf.note)}">${MG.esc(pf.note)}</span>` : '') +
              (issues.length ? `<span class="mg-xs ${hasErr ? 'mg-err' : 'mg-warn'}" title="${MG.esc(issues.map(i => i.message).join('；'))}">⚠ ${issues.length} 项提醒</span>` : '') +
            `</div>` +
          `</div>` +
        `</td>` +
        `<td data-label="协议">` +
          `<div class="mg-pf-proto-cell">` +
            `<span class="mg-badge ${protoCls}">${MG.esc(pfProtoLabel(pf.protocol))}</span>` +
            renderPfEngineBadge(pf) +
            (pf.proxy_protocol && canProbe ? `<span class="mg-tag-micro is-accent" title="已开启 PROXY Protocol">PP</span>` : '') +
          `</div>` +
        `</td>` +
        `<td data-label="监听端口">` +
          `<div class="mg-pf-port-cell">` +
            `<span class="mg-pf-port-num">:${MG.esc(String(pf.listen_port || '--'))}</span>` +
            `<div class="mg-proxy-tags">${portTags.join('')}</div>` +
          `</div>` +
        `</td>` +
        `<td data-label="转发目标">` +
          `<div class="mg-proxy-target-cell">` +
            `<span class="mg-code-inline">${MG.esc(targetText)}</span>` +
            `<div data-pf-probe-slot="${MG.esc(pf.id)}">${renderPfProbeCell(pf)}</div>` +
          `</div>` +
        `</td>` +
        `<td data-label="访问控制">` +
          `<div class="mg-proxy-acl-cell">${renderPfAclCell(pf)}</div>` +
        `</td>` +
        `<td class="mg-col-actions" data-label="操作">` +
          `<div class="mg-btn-group">` +
            (canProbe ? `<button type="button" class="mg-btn mg-btn-xs mg-btn-secondary" data-pf-act="probe" data-pf-id="${MG.esc(pf.id)}">测连通</button>` : '') +
            `<button type="button" class="mg-btn mg-btn-xs mg-btn-secondary" data-pf-act="edit" data-pf-id="${MG.esc(pf.id)}">编辑</button>` +
            `<button type="button" class="mg-btn mg-btn-xs mg-btn-ghost" data-pf-act="clone" data-pf-id="${MG.esc(pf.id)}">克隆</button>` +
            `<button type="button" class="mg-btn mg-btn-xs mg-btn-danger-outline" data-pf-act="delete" data-pf-id="${MG.esc(pf.id)}">删除</button>` +
          `</div>` +
        `</td>` +
      `</tr>`
    );
  }

  function renderPfContent(diag) {
    const container = document.getElementById('mg-pf-content');
    if (!container) return;

    if (pfState.loading && !pfState.loaded) {
      container.innerHTML =
        `<div class="mg-panel">` +
          `<div class="mg-empty">` +
            `<span class="mg-spin"></span>` +
            `<div class="mg-empty-desc">正在加载端口转发规则...</div>` +
          `</div>` +
        `</div>`;
      return;
    }

    if (pfState.forwards.length === 0) {
      container.innerHTML =
        `<div class="mg-panel">` +
          `<div class="mg-empty">` +
            `<div class="mg-empty-icon">⇆</div>` +
            `<div class="mg-empty-title">还没有配置 TCP / UDP 端口转发</div>` +
            `<div class="mg-empty-desc">将内网 SSH、远程桌面、数据库、游戏服务器、WireGuard 等 TCP/UDP 端口转发到外网，优先走硬件/内核加速，支持 IPv6 双栈（6转4 / 4转6）与 IP 访问控制。</div>` +
            `<div class="mg-empty-actions">` +
              `<button type="button" class="mg-btn mg-btn-primary" id="mg-pf-empty-add">+ 添加端口转发</button>` +
            `</div>` +
          `</div>` +
        `</div>`;
      const addBtn = document.getElementById('mg-pf-empty-add');
      if (addBtn) addBtn.addEventListener('click', () => openPfModal(null, false));
      return;
    }

    const filtered = getFilteredForwards();
    if (!filtered.length) {
      container.innerHTML =
        `<div class="mg-panel">` +
          `<div class="mg-empty">` +
            `<div class="mg-empty-icon">🔍</div>` +
            `<div class="mg-empty-title">没有匹配当前筛选条件的端口转发规则</div>` +
            `<div class="mg-empty-desc">尝试清空搜索关键词或切换协议筛选查看全部 ${pfState.forwards.length} 条规则。</div>` +
            `<div class="mg-empty-actions">` +
              `<button type="button" class="mg-btn mg-btn-secondary" id="mg-pf-filter-reset">重置筛选</button>` +
            `</div>` +
          `</div>` +
        `</div>`;
      const resetBtn = document.getElementById('mg-pf-filter-reset');
      if (resetBtn) {
        resetBtn.addEventListener('click', () => {
          pfState.protoFilter = 'all';
          pfState.search = '';
          const searchEl = document.getElementById('mg-pf-search');
          if (searchEl) searchEl.value = '';
          renderPfAll();
        });
      }
      return;
    }

    container.innerHTML =
      `<div class="mg-panel">` +
        `<div class="mg-table-wrap">` +
          `<table class="mg-table">` +
            `<thead>` +
              `<tr>` +
                `<th>状态 / 名称</th>` +
                `<th>协议</th>` +
                `<th>监听端口</th>` +
                `<th>转发目标</th>` +
                `<th>访问控制</th>` +
                `<th class="mg-col-actions">操作</th>` +
              `</tr>` +
            `</thead>` +
            `<tbody>` +
              filtered.map(pf => renderPfRow(pf, diag)).join('') +
            `</tbody>` +
          `</table>` +
        `</div>` +
      `</div>`;

    bindPfTableEvents(container);
  }

  function renderPfAll() {
    const diag = computePfDiagnostics();
    renderPfHeader(diag);
    renderPfToolbar();
    renderPfContent(diag);
  }

  function bindPfTableEvents(container) {
    container.querySelectorAll('.mg-pf-toggle').forEach(box => {
      box.addEventListener('change', async () => {
        const id = box.getAttribute('data-pf-id');
        const next = box.checked ? 1 : 0;
        box.disabled = true;
        const res = await MG.post('pf_toggle', { id, enabled: next });
        box.disabled = false;
        if (!res || res.success === false) {
          box.checked = !box.checked;
          MG.toast('err', (res && res.message) || '切换转发规则状态失败');
          return;
        }
        MG.toast('ok', next ? '端口转发已启用并重载' : '端口转发已停用并重载');
        await loadPfList(true);
      });
    });

    container.querySelectorAll('[data-pf-act]').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        const act = btn.getAttribute('data-pf-act');
        const id = btn.getAttribute('data-pf-id');
        const pf = pfState.forwards.find(f => f.id === id);
        if (!pf) return;
        if (act === 'probe') {
          probePfRow(pf, btn);
        } else if (act === 'edit') {
          openPfModal(pf, false);
        } else if (act === 'clone') {
          const cloned = JSON.parse(JSON.stringify(pf));
          cloned.id = '';
          cloned.name = (pf.name || '端口转发') + ' (副本)';
          openPfModal(cloned, true);
        } else if (act === 'delete') {
          confirmDeletePf(pf);
        }
      });
    });
  }

  async function probePfRow(pf, btn) {
    pfState.probeCache[pf.id] = { loading: true };
    const slot = document.querySelector(`[data-pf-probe-slot="${escapeAttrSel(pf.id)}"]`);
    if (slot) slot.innerHTML = renderPfProbeCell(pf);
    if (btn) btn.disabled = true;

    const res = await MG.post('pf_probe', {
      addr: pf.target_addr,
      port: pf.target_port
    });

    if (btn) btn.disabled = false;
    const ok = !!(res && (res.ok === true || (res.success === true && res.ok !== false)));
    pfState.probeCache[pf.id] = {
      loading: false,
      ok,
      latency_ms: toInt(res && res.latency_ms, 0),
      message: (res && res.message) || (ok ? 'TCP 连通正常' : '连接失败')
    };
    const slotAfter = document.querySelector(`[data-pf-probe-slot="${escapeAttrSel(pf.id)}"]`);
    if (slotAfter) slotAfter.innerHTML = renderPfProbeCell(pf);
    MG.toast(
      ok ? 'ok' : 'warn',
      `${pf.name || (':' + pf.listen_port)} 上游探测：${ok ? pfState.probeCache[pf.id].latency_ms + 'ms ' : ''}${pfState.probeCache[pf.id].message}`
    );
  }

  async function confirmDeletePf(pf) {
    const label = pf.name || (pfProtoLabel(pf.protocol) + ' :' + pf.listen_port);
    const ok = await MG.confirm({
      title: '删除端口转发规则',
      message: `确定要删除端口转发「${label}」（${pfProtoLabel(pf.protocol)} :${pf.listen_port} → ${formatHost(pf.target_addr)}:${pf.target_port}）吗？\n删除后将立即移除对应转发规则并重新加载生效。`,
      danger: true,
      confirmText: '确认删除'
    });
    if (!ok) return;
    const res = await MG.post('pf_delete', { id: pf.id });
    if (!res || res.success === false) {
      MG.toast('err', (res && res.message) || '删除端口转发失败');
      return;
    }
    MG.toast('ok', '端口转发规则已删除');
    await loadPfList(true);
  }

  const PF_FORWARD_MODE_HINTS = {
    auto: '优先走路由器硬件/内核转发（快、省 CPU、保留真实 IP），支持 6 转 4 与 4 转 6 自动兼容，遇到不支持的情况自动回退，不影响上外网。',
    kernel: '仅走防火墙内核转发，不占用额外进程内存。',
    stream: '统一由 Nginx 转发（适合填域名目标或需要 Proxy Protocol 时）。'
  };

  function openPfModal(rawPf, isClone) {
    const isNew = !rawPf || !rawPf.id || !!isClone;
    const base = normalizeForward(Object.assign({
      enabled: 1,
      name: '',
      protocol: 'tcp',
      listen_port: '',
      ipv6_listen: 'inherit',
      target_addr: '',
      target_port: '',
      forward_mode: 'auto',
      hw_offload: 1,
      proxy_protocol: 0,
      connect_timeout: '10s',
      idle_timeout: '300s',
      access_mode: 'public',
      allow_ip: [],
      deny_ip: [],
      note: ''
    }, rawPf || {}));

    let currentProto = base.protocol;
    let currentIpv6 = base.ipv6_listen;
    let currentAccess = base.access_mode;
    let currentForwardMode = base.forward_mode;

    const lanDatalistHtml = state.lanHosts.length
      ? `<datalist id="pf-lan-hosts-list">` +
          state.lanHosts.map(h => {
            const ip = typeof h === 'string' ? h : (h.ip || h.addr || '');
            const label = typeof h === 'string' ? h : [h.name || h.hostname || '', ip].filter(Boolean).join(' · ');
            return ip ? `<option value="${MG.esc(ip)}">${MG.esc(label)}</option>` : '';
          }).join('') +
        `</datalist>`
      : '';

    const advHasCustom = !!(base.proxy_protocol || (base.connect_timeout && base.connect_timeout !== '10s') || (base.idle_timeout && base.idle_timeout !== '300s') || base.note);

    const bodyHtml =
      `<div class="mg-stack">` +
        `<div class="mg-form-grid">` +
          `<div class="mg-field">` +
            `<label class="mg-label">规则名称</label>` +
            `<input type="text" id="pf-name" class="mg-input mg-input-full" value="${MG.esc(base.name)}" placeholder="例如 PVE SSH 转发、游戏服" />` +
          `</div>` +
          `<div class="mg-field" style="justify-content:center">` +
            `<label class="mg-label">规则状态</label>` +
            `<label class="mg-switch">` +
              `<input type="checkbox" id="pf-enabled"${base.enabled ? ' checked' : ''} />` +
              `<span class="mg-switch-track"></span>` +
              `<span class="mg-switch-label">启用该端口转发</span>` +
            `</label>` +
          `</div>` +

          `<div class="mg-field">` +
            `<label class="mg-label">转发协议 <span class="is-req">*</span></label>` +
            `<div class="mg-segmented" id="pf-proto-seg">` +
              `<button type="button" class="mg-seg-btn${currentProto === 'tcp' ? ' is-active' : ''}" data-pf-p="tcp">TCP</button>` +
              `<button type="button" class="mg-seg-btn${currentProto === 'udp' ? ' is-active' : ''}" data-pf-p="udp">UDP</button>` +
              `<button type="button" class="mg-seg-btn${currentProto === 'tcp_udp' ? ' is-active' : ''}" data-pf-p="tcp_udp">TCP+UDP</button>` +
            `</div>` +
          `</div>` +
          `<div class="mg-field">` +
            `<label class="mg-label">对外监听端口${isNew ? '（支持多端口批量）' : ''} <span class="is-req">*</span></label>` +
            (isNew
              ? `<input type="text" id="pf-listen-port" class="mg-input mg-input-full mg-mono" value="${base.listen_port ? MG.esc(String(base.listen_port)) : ''}" placeholder="如 6379 或 6379, 5000, 2200:22, 8000-8003" />` +
                `<div class="mg-hint">支持逗号分隔多个端口、<code>外:内</code> 映射或 <code>起-止</code> 范围（单次最多 32 个）。</div>`
              : `<input type="number" id="pf-listen-port" class="mg-input mg-input-full mg-mono" min="1" max="65535" value="${base.listen_port ? MG.esc(String(base.listen_port)) : ''}" placeholder="1 - 65535，例如 2200" />`) +
          `</div>` +

          `<div class="mg-field is-full">` +
            `<label class="mg-label">转发目标地址与端口 <span class="is-req">*</span></label>` +
            `<div class="mg-proxy-inline-row">` +
              `<input type="text" id="pf-target-addr" class="mg-input mg-mono" style="flex:2 1 180px"${state.lanHosts.length ? ' list="pf-lan-hosts-list"' : ''} value="${MG.esc(base.target_addr)}" placeholder="IPv4 / IPv6 / 内网主机名，如 192.168.2.10" />` +
              `<input type="number" id="pf-target-port" class="mg-input mg-mono" style="flex:0 0 130px" min="1" max="65535" value="${base.target_port ? MG.esc(String(base.target_port)) : ''}" placeholder="${isNew ? '留空同监听端口' : '目标端口'}" />` +
              `<button type="button" class="mg-btn mg-btn-sm mg-btn-secondary" id="pf-probe-btn">测试连通</button>` +
            `</div>` +
            lanDatalistHtml +
            `<div id="pf-probe-result" class="mg-hint" style="margin-top:2px"></div>` +
          `</div>` +

          `<div class="mg-field is-full">` +
            `<label class="mg-label">转发模式</label>` +
            `<div class="mg-segmented" id="pf-fm-seg">` +
              `<button type="button" class="mg-seg-btn${currentForwardMode === 'auto' ? ' is-active' : ''}" data-pf-fm="auto">智能加速（推荐）</button>` +
              `<button type="button" class="mg-seg-btn${currentForwardMode === 'kernel' ? ' is-active' : ''}" data-pf-fm="kernel">纯内核加速</button>` +
              `<button type="button" class="mg-seg-btn${currentForwardMode === 'stream' ? ' is-active' : ''}" data-pf-fm="stream">兼容模式</button>` +
            `</div>` +
            `<div class="mg-hint" id="pf-fm-hint">${MG.esc(PF_FORWARD_MODE_HINTS[currentForwardMode] || PF_FORWARD_MODE_HINTS.auto)}</div>` +
          `</div>` +

          `<div class="mg-field is-full" id="pf-hw-offload-wrap"${currentForwardMode === 'stream' ? ' hidden' : ''}>` +
            `<label class="mg-switch">` +
              `<input type="checkbox" id="pf-hw-offload"${base.hw_offload ? ' checked' : ''} />` +
              `<span class="mg-switch-track"></span>` +
              `<span class="mg-switch-label">单独开启硬件加速</span>` +
            `</label>` +
            `<div class="mg-hint">只给端口转发流量加速，不动路由器全局开关，不影响 HomeProxy 等上外网插件。</div>` +
          `</div>` +

          `<div class="mg-field is-full">` +
            `<label class="mg-switch">` +
              `<input type="checkbox" id="pf-fw-open"${base.fw_open !== 0 ? ' checked' : ''} />` +
              `<span class="mg-switch-track"></span>` +
              `<span class="mg-switch-label">自动放行防火墙（WAN 入站）</span>` +
            `</label>` +
            `<div class="mg-hint">自动适配 fw4 / UFW / iptables 放行对应端口，停用或删除规则时自动回收。</div>` +
          `</div>` +

          `<div class="mg-field">` +
            `<label class="mg-label">IPv6 监听</label>` +
            `<div class="mg-segmented" id="pf-ipv6-seg">` +
              `<button type="button" class="mg-seg-btn${currentIpv6 === 'inherit' ? ' is-active' : ''}" data-pf-ip6="inherit">跟随全局</button>` +
              `<button type="button" class="mg-seg-btn${currentIpv6 === '1' ? ' is-active' : ''}" data-pf-ip6="1">开启</button>` +
              `<button type="button" class="mg-seg-btn${currentIpv6 === '0' ? ' is-active' : ''}" data-pf-ip6="0">关闭</button>` +
            `</div>` +
          `</div>` +

          `<div class="mg-field">` +
            `<label class="mg-label">访问控制</label>` +
            `<div class="mg-segmented" id="pf-access-seg">` +
              `<button type="button" class="mg-seg-btn${currentAccess === 'public' ? ' is-active' : ''}" data-pf-acc="public">公开访问</button>` +
              `<button type="button" class="mg-seg-btn${currentAccess === 'lan_only' ? ' is-active' : ''}" data-pf-acc="lan_only">仅局域网</button>` +
              `<button type="button" class="mg-seg-btn${currentAccess === 'allow_list' ? ' is-active' : ''}" data-pf-acc="allow_list">仅允许白名单 IP</button>` +
            `</div>` +
          `</div>` +

          `<div class="mg-field is-full" id="pf-allow-ip-wrap"${currentAccess === 'allow_list' ? '' : ' hidden'}>` +
            `<label class="mg-label">IP / CIDR 白名单 <span class="is-req">*</span></label>` +
            `<textarea id="pf-allow-ip" class="mg-textarea mg-mono" rows="2" placeholder="每行或用逗号分隔，例如 192.168.1.0/24, 10.0.0.5, 2001:db8::/32">${MG.esc(base.allow_ip.join('\n'))}</textarea>` +
            `<div class="mg-hint">仅允许列出的 IP / 网段连接此端口，其余连接将被直接拒绝。</div>` +
          `</div>` +

          `<div class="mg-field is-full" id="pf-deny-ip-wrap"${currentAccess === 'public' ? '' : ' hidden'}>` +
            `<label class="mg-label">IP / CIDR 黑名单（可选）</label>` +
            `<textarea id="pf-deny-ip" class="mg-textarea mg-mono" rows="2" placeholder="可选，每行或用逗号分隔要拒绝的 IP / CIDR">${MG.esc(base.deny_ip.join('\n'))}</textarea>` +
            `<div class="mg-hint">公开访问模式下拒绝指定恶意 IP 或网段。</div>` +
          `</div>` +
        `</div>` +

        `<details class="mg-pf-advanced"${advHasCustom ? ' open' : ''}>` +
          `<summary>高级选项（Proxy Protocol、超时与备注）</summary>` +
          `<div class="mg-pf-advanced-body">` +
            `<div class="mg-field">` +
              `<label class="mg-switch">` +
                `<input type="checkbox" id="pf-proxy-protocol"${base.proxy_protocol ? ' checked' : ''}${currentProto === 'udp' ? ' disabled' : ''} />` +
                `<span class="mg-switch-track"></span>` +
                `<span class="mg-switch-label">启用 Proxy Protocol（透传客户端真实 IP）</span>` +
              `</label>` +
              `<div class="mg-hint" id="pf-pp-hint">${currentProto === 'udp' ? '仅对 TCP 转发生效（当前为纯 UDP，已自动禁用）。' : '仅对 TCP 转发生效，需要上游服务同步开启 PROXY Protocol 支持，否则将无法握手。'}</div>` +
            `</div>` +
            `<div class="mg-form-grid">` +
              `<div class="mg-field">` +
                `<label class="mg-label">连接超时</label>` +
                `<input type="text" id="pf-connect-timeout" class="mg-input mg-input-full mg-mono" value="${MG.esc(base.connect_timeout || '10s')}" placeholder="10s" />` +
                `<div class="mg-hint">与上游建立连接的超时时间，默认 10s。</div>` +
              `</div>` +
              `<div class="mg-field">` +
                `<label class="mg-label">空闲超时</label>` +
                `<input type="text" id="pf-idle-timeout" class="mg-input mg-input-full mg-mono" value="${MG.esc(base.idle_timeout || '300s')}" placeholder="300s" />` +
                `<div class="mg-hint">连接无数据传输断开时间（proxy_timeout），默认 300s。</div>` +
              `</div>` +
              `<div class="mg-field is-full">` +
                `<label class="mg-label">备注</label>` +
                `<input type="text" id="pf-note" class="mg-input mg-input-full" value="${MG.esc(base.note)}" placeholder="可选，记录用途或防火墙端口说明" />` +
              `</div>` +
            `</div>` +
          `</div>` +
        `</details>` +
      `</div>`;

    const modalInst = MG.modal({
      size: 'md',
      title: isClone ? '克隆端口转发规则' : (isNew ? '添加端口转发' : '编辑端口转发'),
      subtitle: '配置 TCP / UDP 端口转发，默认优先走硬件/内核加速并自动兼容 6转4 / 4转6，保存后立即生效',
      preview: '正在生成转发流向预览...',
      body: bodyHtml,
      status: '',
      footer: [
        { label: '取消', close: true },
        {
          label: isNew ? '创建并生效' : '保存并生效',
          primary: true,
          onClick: (inst, btn) => handlePfSave(inst, btn)
        }
      ]
    });

    function parseClientPortPreview(rawListen, rawTarget) {
      const cleaned = String(rawListen || '').replace(/[，；;\r\n\t]+/g, ',').trim();
      if (!cleaned) return [];
      const defTarget = String(rawTarget || '').trim();
      const out = [];
      cleaned.split(/[,\s]+/).filter(Boolean).forEach(tok => {
        const mMap = tok.match(/^(\d+):(\d+)$/);
        const mRange = tok.match(/^(\d+)-(\d+)$/);
        if (mMap) {
          out.push(`${mMap[1]}→${mMap[2]}`);
        } else if (mRange) {
          const a = parseInt(mRange[1], 10), b = parseInt(mRange[2], 10);
          if (a >= 1 && b >= a && (b - a) < 32) {
            for (let p = a; p <= b; p++) out.push(`${p}→${defTarget || p}`);
          }
        } else if (/^\d+$/.test(tok)) {
          out.push(`${tok}→${defTarget || tok}`);
        }
      });
      return out;
    }

    function updatePfPreview() {
      const lpRaw = modalInst.q('#pf-listen-port').value.trim();
      const tAddr = formatHost(modalInst.q('#pf-target-addr').value.trim()) || '<目标地址>';
      const tPortRaw = modalInst.q('#pf-target-port').value.trim();
      const ip6On = currentIpv6 === '1' || (currentIpv6 === 'inherit' && !!(pfState.ipv6Listen || state.global.ipv6_listen));
      const ip6Tag = ip6On ? ` <span class="mg-tag-micro is-info">IPv6</span>` : '';
      const hwOn = !!(modalInst.q('#pf-hw-offload') && modalInst.q('#pf-hw-offload').checked);
      const modeTag = currentForwardMode === 'stream'
        ? ` <span class="mg-tag-micro">🔄 兼容模式</span>`
        : (currentForwardMode === 'kernel'
          ? ` <span class="mg-tag-micro ${hwOn ? 'is-ok' : 'is-info'}">⚡ 纯内核${hwOn ? '·硬件加速' : ''}</span>`
          : ` <span class="mg-tag-micro ${hwOn ? 'is-ok' : 'is-info'}">⚡ 智能加速</span>`);
      const batchList = isNew ? parseClientPortPreview(lpRaw, tPortRaw) : [];
      if (isNew && batchList.length > 1) {
        const shown = batchList.slice(0, 4).join('、') + (batchList.length > 4 ? ` 等 ${batchList.length} 个` : '');
        modalInst.setPreview(
          `<span class="mg-bold">批量 ${batchList.length} 条 · ${MG.esc(pfProtoLabel(currentProto))}</span>` +
          `<span class="mg-proxy-preview-arrow">→</span>` +
          `<span>${MG.esc(tAddr)} (${MG.esc(shown)})</span>` +
          ip6Tag + modeTag
        );
        return;
      }
      const lp = lpRaw || '<端口>';
      const tPort = tPortRaw || (isNew && /^\d+$/.test(lpRaw) ? lpRaw : '<端口>');
      modalInst.setPreview(
        `<span class="mg-bold">${MG.esc(pfProtoLabel(currentProto))} :${MG.esc(lp)}</span>` +
        `<span class="mg-proxy-preview-arrow">→</span>` +
        `<span>${MG.esc(tAddr)}:${MG.esc(tPort)}</span>` +
        ip6Tag +
        modeTag
      );
    }

    function syncProtoUi() {
      const isUdp = currentProto === 'udp';
      const ppBox = modalInst.q('#pf-proxy-protocol');
      const ppHint = modalInst.q('#pf-pp-hint');
      if (ppBox) {
        ppBox.disabled = isUdp;
        if (isUdp) ppBox.checked = false;
      }
      if (ppHint) {
        ppHint.textContent = isUdp
          ? '仅对 TCP 转发生效（当前为纯 UDP，已自动禁用）。'
          : '仅对 TCP 转发生效，需要上游服务同步开启 PROXY Protocol 支持，否则将无法握手。';
      }
      const probeBtn = modalInst.q('#pf-probe-btn');
      if (probeBtn) {
        probeBtn.title = isUdp ? '连通性测试基于 TCP 握手，纯 UDP 服务可能显示不可达' : '测试目标主机 TCP 端口连通性';
      }
    }

    function syncForwardModeUi() {
      const hintEl = modalInst.q('#pf-fm-hint');
      if (hintEl) {
        hintEl.textContent = PF_FORWARD_MODE_HINTS[currentForwardMode] || PF_FORWARD_MODE_HINTS.auto;
      }
      const hwWrap = modalInst.q('#pf-hw-offload-wrap');
      if (hwWrap) {
        hwWrap.hidden = currentForwardMode === 'stream';
      }
    }

    async function handlePfSave(inst, btn) {
      const listenRaw = inst.q('#pf-listen-port').value.trim();
      const targetAddr = inst.q('#pf-target-addr').value.trim();
      const targetPortRaw = inst.q('#pf-target-port').value.trim();
      const allowIp = toTokens(inst.q('#pf-allow-ip').value);
      const denyIp = toTokens(inst.q('#pf-deny-ip').value);

      if (!listenRaw) {
        inst.q('#pf-listen-port').focus();
        inst.setStatus('请输入对外监听端口（支持 8080、8080,8081、2200:22 或 8000-8005）', 'err');
        return;
      }
      if (!isNew) {
        const listenPort = toInt(listenRaw, 0);
        if (!listenPort || listenPort < 1 || listenPort > 65535) {
          inst.q('#pf-listen-port').focus();
          inst.setStatus('请输入有效的对外监听端口 (1-65535)', 'err');
          return;
        }
      }
      if (!targetAddr) {
        inst.q('#pf-target-addr').focus();
        inst.setStatus('请填写转发目标 IP 或主机名', 'err');
        return;
      }
      if (!isNew) {
        const targetPort = toInt(targetPortRaw, 0);
        if (!targetPort || targetPort < 1 || targetPort > 65535) {
          inst.q('#pf-target-port').focus();
          inst.setStatus('请输入有效的目标端口 (1-65535)', 'err');
          return;
        }
      } else if (targetPortRaw) {
        const tp = toInt(targetPortRaw, 0);
        if (!tp || tp < 1 || tp > 65535) {
          inst.q('#pf-target-port').focus();
          inst.setStatus('目标端口无效（1-65535，或留空与监听端口相同）', 'err');
          return;
        }
      }
      if (currentAccess === 'allow_list' && !allowIp.length) {
        inst.q('#pf-allow-ip').focus();
        inst.setStatus('「仅允许白名单 IP」模式下请至少填写一个 IP 或 CIDR 网段', 'err');
        return;
      }

      const payload = {
        id: isNew ? '' : base.id,
        enabled: inst.q('#pf-enabled').checked ? 1 : 0,
        name: inst.q('#pf-name').value.trim(),
        protocol: currentProto,
        listen_port: isNew ? listenRaw : toInt(listenRaw, 0),
        ipv6_listen: currentIpv6,
        target_addr: targetAddr,
        target_port: targetPortRaw ? toInt(targetPortRaw, 0) : '',
        forward_mode: currentForwardMode,
        hw_offload: inst.q('#pf-hw-offload').checked ? 1 : 0,
        fw_open: inst.q('#pf-fw-open').checked ? 1 : 0,
        proxy_protocol: currentProto === 'udp' ? 0 : (inst.q('#pf-proxy-protocol').checked ? 1 : 0),
        connect_timeout: inst.q('#pf-connect-timeout').value.trim() || '10s',
        idle_timeout: inst.q('#pf-idle-timeout').value.trim() || '300s',
        access_mode: currentAccess,
        allow_ip: currentAccess === 'allow_list' ? allowIp : [],
        deny_ip: currentAccess === 'public' ? denyIp : [],
        note: inst.q('#pf-note').value.trim()
      };

      btn.disabled = true;
      inst.setStatus('正在保存配置并校验生效...', '');
      const res = await MG.post('pf_save', payload);
      btn.disabled = false;

      if (!res || res.success === false) {
        const msg = (res && res.message) || '保存端口转发规则失败';
        inst.setStatus('✕ ' + msg, 'err');
        MG.toast('err', msg);
        return;
      }

      const warns = MG.list(res.warnings);
      inst.close();
      if (warns.length) {
        MG.toast('warn', `已保存，但有 ${warns.length} 条提醒：${warns[0]}`);
      } else {
        MG.toast('ok', res.message || (isNew ? '端口转发已创建并生效' : '端口转发已保存并生效'));
      }
      await loadPfList(true);
    }

    // Bind modal events
    modalInst.qa('#pf-proto-seg .mg-seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        currentProto = btn.getAttribute('data-pf-p');
        modalInst.qa('#pf-proto-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
        syncProtoUi();
        updatePfPreview();
      });
    });

    modalInst.qa('#pf-fm-seg .mg-seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        currentForwardMode = btn.getAttribute('data-pf-fm');
        modalInst.qa('#pf-fm-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
        syncForwardModeUi();
        updatePfPreview();
      });
    });

    modalInst.q('#pf-hw-offload').addEventListener('change', updatePfPreview);

    modalInst.qa('#pf-ipv6-seg .mg-seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        currentIpv6 = btn.getAttribute('data-pf-ip6');
        modalInst.qa('#pf-ipv6-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
        updatePfPreview();
      });
    });

    modalInst.qa('#pf-access-seg .mg-seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        currentAccess = btn.getAttribute('data-pf-acc');
        modalInst.qa('#pf-access-seg .mg-seg-btn').forEach(b => b.classList.toggle('is-active', b === btn));
        modalInst.q('#pf-allow-ip-wrap').hidden = currentAccess !== 'allow_list';
        modalInst.q('#pf-deny-ip-wrap').hidden = currentAccess !== 'public';
      });
    });

    ['#pf-listen-port', '#pf-target-addr', '#pf-target-port'].forEach(sel => {
      modalInst.q(sel).addEventListener('input', updatePfPreview);
    });

    modalInst.q('#pf-probe-btn').addEventListener('click', async () => {
      const btn = modalInst.q('#pf-probe-btn');
      const resEl = modalInst.q('#pf-probe-result');
      const addr = modalInst.q('#pf-target-addr').value.trim();
      const port = toInt(modalInst.q('#pf-target-port').value, 0);
      if (!addr || !port) {
        resEl.innerHTML = '<span class="mg-warn">请先填写目标地址和目标端口</span>';
        return;
      }
      btn.disabled = true;
      resEl.innerHTML = '<span class="mg-spin" style="width:11px;height:11px"></span> 正在测试 TCP 端口连通性...';
      const r = await MG.post('pf_probe', { addr, port });
      btn.disabled = false;
      const ok = !!(r && (r.ok === true || (r.success === true && r.ok !== false)));
      const ms = toInt(r && r.latency_ms, 0);
      resEl.innerHTML = ok
        ? `<span class="mg-ok">✓ TCP 连通正常 · 延迟 ${ms}ms（${MG.esc((r && r.message) || '可达')}）</span>`
        : `<span class="mg-err">✕ 连接失败：${MG.esc((r && r.message) || '请检查目标主机、端口及防火墙')}</span>`;
    });

    syncProtoUi();
    syncForwardModeUi();
    updatePfPreview();
  }


    return { pfState, loadPfList, renderPfAll, openPfModal };
  };
})();
