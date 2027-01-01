(function () {
  'use strict';

  const BASE = String(window.MG_BASE || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '');
  const WRAP_KEY = 'mg_log_wrap_v2';

  const MODULES = [
    { id: 'all', label: '全部' },
    { id: 'ddns', label: '动态DNS' },
    { id: 'acme', label: 'SSL证书' },
    { id: 'proxy', label: '反向代理' },
    { id: 'nginx', label: 'Nginx' },
    { id: 'login_guard', label: '登录防护' },
    { id: 'update', label: '更新' }
  ];
  const MODULE_LABEL = Object.create(null);
  MODULES.forEach(m => { MODULE_LABEL[m.id] = m.label; });

  const VALID_SOURCES = new Set(MODULES.map(m => m.id));
  const VALID_LEVELS = new Set(['all', 'error', 'warn']);

  const state = {
    source: 'all',
    level: 'all',
    q: '',
    limit: 300,
    refreshMs: 0,
    wrap: true,
    loading: false,
    entries: [],
    counts: {},
    moduleErrors: Object.create(null),
    errorLines: [],
    errCursor: -1,
    hitLines: [],
    hitCursor: -1,
    activeLineIndex: -1,
    refreshTimer: null
  };

  function tabUrl(path) {
    return BASE + '/' + String(path || '').replace(/^\/+/, '');
  }

  function loadWrapPref() {
    try {
      const v = localStorage.getItem(WRAP_KEY);
      if (v === '0') return false;
      if (v === '1') return true;
    } catch (e) { /* ignore */ }
    return true;
  }

  function saveWrapPref(on) {
    try { localStorage.setItem(WRAP_KEY, on ? '1' : '0'); } catch (e) { /* ignore */ }
  }

  /* ============== 1. URL Query Initialization & Sync ============== */

  function initFromUrl() {
    try {
      const params = new URLSearchParams(window.location.search || '');
      const src = (params.get('source') || '').trim();
      const lvl = (params.get('level') || '').trim();
      const q = (params.get('q') || '').trim();
      if (VALID_SOURCES.has(src)) state.source = src;
      if (VALID_LEVELS.has(lvl)) state.level = lvl;
      if (q) state.q = q;
    } catch (e) { /* ignore */ }

    state.wrap = loadWrapPref();
    document.getElementById('log-search').value = state.q;
    document.getElementById('log-limit').value = String(state.limit);
    document.getElementById('log-refresh-rate').value = String(state.refreshMs);
    document.getElementById('log-wrap-toggle').checked = state.wrap;
    document.getElementById('log-box').classList.toggle('is-wrap', state.wrap);
    syncLevelButtons();
    syncSearchControls();
  }

  function syncUrlQuery() {
    try {
      const url = new URL(window.location.href);
      if (state.source && state.source !== 'all') url.searchParams.set('source', state.source);
      else url.searchParams.delete('source');
      if (state.level && state.level !== 'all') url.searchParams.set('level', state.level);
      else url.searchParams.delete('level');
      if (state.q.trim()) url.searchParams.set('q', state.q.trim());
      else url.searchParams.delete('q');
      window.history.replaceState(null, '', url.toString());
    } catch (e) { /* ignore */ }
  }

  /* ============== 2. Semantic Line Classification & Normalization ============== */

  function normalizeSourceTag(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return '';
    if (s === 'ddns' || s.includes('动态')) return 'ddns';
    if (s === 'acme' || s.includes('证书') || s === 'ssl') return 'acme';
    if (s === 'proxy' || s.includes('反代') || s.includes('代理')) return 'proxy';
    if (s === 'nginx') return 'nginx';
    if (s === 'login_guard' || s === 'login-guard' || s.includes('防护')) return 'login_guard';
    if (s === 'update' || s.includes('更新')) return 'update';
    return s;
  }

  function classifyLine(entry) {
    const lvl = String(entry.level || '').toLowerCase();
    const txt = String(entry.text || '');
    const lower = txt.toLowerCase();

    if (
      lvl === 'error' || lvl === 'err' || lvl === 'crit' || lvl === 'emerg' || lvl === 'fatal' ||
      /\[(error|err|crit|emerg|alert|fatal)\]/i.test(txt) ||
      /(?:^|\s)(error|failed|fatal|exception|traceback|错误|失败|异常)(?:\s|:|$|：)/i.test(txt)
    ) {
      return 'error';
    }
    if (
      /\b(banned|ban|blocked|drop|rejected)\b/i.test(lower) ||
      /(已封禁|封禁|拦截|拉黑)/.test(txt)
    ) {
      return 'ban';
    }
    if (
      lvl === 'warn' || lvl === 'warning' ||
      /\[(warn|warning)\]/i.test(txt) ||
      /(?:^|\s)(warn|warning|timeout|retry|警告|超时|重试)(?:\s|:|$|：)/i.test(txt)
    ) {
      return 'warn';
    }
    if (
      lvl === 'ok' || lvl === 'success' ||
      /\b(success|succeeded|unbanned|reloaded)\b/i.test(lower) ||
      /(成功|已同步|已解封|已生效|签发完成|更新完成)/.test(txt)
    ) {
      return 'ok';
    }
    return 'info';
  }

  function parseRawLogFallback(raw) {
    if (!raw || typeof raw !== 'string') return [];
    const lines = raw.split(/\r?\n/).filter(l => l.length > 0);
    return lines.map(line => {
      let rest = line;
      let src = state.source === 'all' ? '' : state.source;
      const mSrc = rest.match(/^\[([^\]]+)\]\s*(.*)$/);
      if (mSrc) {
        const mapped = normalizeSourceTag(mSrc[1]);
        if (VALID_SOURCES.has(mapped)) {
          src = mapped;
          rest = mSrc[2];
        }
      }
      let time = '';
      const mTime = rest.match(/^(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})\s*(.*)$/);
      if (mTime) {
        time = mTime[1].replace(/\//g, '-');
        rest = mTime[2];
      }
      const item = { time, source: src, level: 'info', text: rest };
      item.kind = classifyLine(item);
      return item;
    });
  }

  function normalizeEntries(res) {
    const rawEntries = MG.list(res && res.entries);
    if (rawEntries.length > 0 || (res && Array.isArray(res.entries))) {
      return rawEntries.map(e => {
        const src = normalizeSourceTag(e.source);
        const item = {
          time: e.time || '',
          source: src || (state.source === 'all' ? '' : state.source),
          level: String(e.level || 'info').toLowerCase(),
          text: String(e.text || '')
        };
        item.kind = classifyLine(item);
        return item;
      });
    }
    const rawStr = (res && (typeof res.raw === 'string' ? res.raw : res.log)) || '';
    return parseRawLogFallback(rawStr);
  }

  /* ============== 3. Rendering ============== */

  function renderSourcePills() {
    const host = document.getElementById('log-source-pills');
    if (!host) return;
    const counts = state.counts || {};
    const errMap = (counts.errors && typeof counts.errors === 'object') ? counts.errors : state.moduleErrors;

    host.innerHTML = MODULES.map(m => {
      const active = state.source === m.id ? ' is-active' : '';
      const errCnt = Number(errMap[m.id]) || 0;
      const totalCnt = counts[m.id] !== undefined ? Number(counts[m.id]) : null;
      let badgeHtml = '';
      if (errCnt > 0) {
        badgeHtml = `<span class="log-err-badge" title="${errCnt} 条错误">${errCnt > 99 ? '99+' : errCnt}</span>`;
      } else if (totalCnt !== null && totalCnt > 0) {
        badgeHtml = `<span class="mg-pill-count">${totalCnt > 999 ? '999+' : totalCnt}</span>`;
      }
      return (
        `<button type="button" class="mg-pill${active}" role="tab" aria-selected="${state.source === m.id ? 'true' : 'false'}" data-src="${m.id}">` +
          `<span>${MG.esc(m.label)}</span>${badgeHtml}` +
        `</button>`
      );
    }).join('');
  }

  function syncLevelButtons() {
    const seg = document.getElementById('log-level-seg');
    if (!seg) return;
    seg.querySelectorAll('[data-level]').forEach(btn => {
      btn.classList.toggle('is-active', btn.getAttribute('data-level') === state.level);
    });
  }

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function highlightText(text, query) {
    const raw = String(text || '');
    if (!query) return MG.esc(raw);
    const re = new RegExp(escapeRegex(query), 'gi');
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(raw)) !== null) {
      if (m.index > last) out += MG.esc(raw.slice(last, m.index));
      out += `<mark class="mg-log-mark">${MG.esc(m[0])}</mark>`;
      last = m.index + m[0].length;
      if (m[0].length === 0) break;
    }
    if (last < raw.length) out += MG.esc(raw.slice(last));
    return out;
  }

  function isAtBottom(el) {
    return el.scrollHeight - el.scrollTop - el.clientHeight < 28;
  }

  function updateFollowHint(following) {
    const hint = document.getElementById('log-follow-hint');
    const toBottomBtn = document.getElementById('log-to-bottom');
    if (following) {
      if (hint) hint.textContent = state.refreshMs > 0 ? `自动刷新中（${state.refreshMs / 1000}s）· 跟随底部` : '已暂停自动刷新';
      if (toBottomBtn) toBottomBtn.hidden = true;
    } else {
      if (hint) hint.textContent = '已暂停跟随最新日志，滚动到底部恢复';
      if (toBottomBtn) toBottomBtn.hidden = false;
    }
  }

  function syncSearchControls() {
    const q = state.q.trim();
    const stat = document.getElementById('log-hit-stat');
    const prev = document.getElementById('log-hit-prev');
    const next = document.getElementById('log-hit-next');
    const clr = document.getElementById('log-search-clear');
    const hasQ = q.length > 0;
    const total = state.hitLines.length;

    if (clr) clr.hidden = !hasQ;
    if (stat) {
      stat.hidden = !hasQ;
      stat.textContent = total > 0
        ? `${state.hitCursor >= 0 ? (state.hitCursor + 1) : 0} / ${total} 命中`
        : '0 命中';
    }
    if (prev) { prev.hidden = !hasQ; prev.disabled = total === 0; }
    if (next) { next.hidden = !hasQ; next.disabled = total === 0; }
  }

  function syncErrorBar() {
    const bar = document.getElementById('log-err-bar');
    const sum = document.getElementById('log-err-summary');
    const cur = document.getElementById('log-err-cursor');
    const total = state.errorLines.length;
    if (!bar) return;
    if (total === 0) {
      bar.hidden = true;
      return;
    }
    bar.hidden = false;
    if (sum) sum.textContent = `检测到 ${total} 条错误日志`;
    if (cur) {
      cur.textContent = state.errCursor >= 0 ? `当前定位：第 ${state.errCursor + 1} / ${total} 条` : '';
    }
  }

  function renderLogLines(forceJumpBottom) {
    const box = document.getElementById('log-box');
    const totalBadge = document.getElementById('log-total-badge');
    if (!box) return;

    const wasAtBottom = forceJumpBottom || isAtBottom(box);
    const prevTop = box.scrollTop;
    const q = state.q.trim();
    const qLower = q.toLowerCase();

    state.errorLines = [];
    state.hitLines = [];

    const visible = state.entries.filter(item => {
      if (state.level === 'error' && item.kind !== 'error') return false;
      if (state.level === 'warn' && item.kind !== 'error' && item.kind !== 'warn') return false;
      return true;
    });

    if (totalBadge) totalBadge.textContent = `${visible.length} 行`;

    if (!visible.length) {
      box.innerHTML =
        `<div class="mg-empty">` +
          `<div class="mg-empty-title">${q || state.level !== 'all' ? '当前筛选条件下无匹配日志' : '暂无日志记录'}</div>` +
          `<div class="mg-empty-desc">${q || state.level !== 'all' ? '尝试切换日志级别、模块或清除搜索关键字。' : '模块运行产生输出后将实时展示于此。'}</div>` +
        `</div>`;
      state.errCursor = -1;
      state.hitCursor = -1;
      state.activeLineIndex = -1;
      syncSearchControls();
      syncErrorBar();
      return;
    }

    const showSrc = state.source === 'all';
    const htmlParts = [];

    for (let i = 0; i < visible.length; i++) {
      const it = visible[i];
      const lineCls = ['mg-log-line'];
      if (it.kind === 'error') {
        lineCls.push('is-error');
        state.errorLines.push(i);
      } else if (it.kind === 'warn') {
        lineCls.push('is-warn');
      } else if (it.kind === 'ban') {
        lineCls.push('is-ban');
      } else if (it.kind === 'ok') {
        lineCls.push('is-ok');
      }

      if (qLower) {
        const hay = `${it.time} ${it.source} ${it.text}`.toLowerCase();
        if (hay.includes(qLower)) state.hitLines.push(i);
      }

      if (i === state.activeLineIndex) lineCls.push('is-active');

      const srcLabel = MODULE_LABEL[it.source] || it.source;
      const srcHtml = showSrc && srcLabel
        ? `<span class="log-src-tag">${MG.esc(srcLabel)}</span>`
        : '';
      const timeHtml = it.time
        ? `<span class="log-time">${MG.esc(it.time)}</span>`
        : '';

      htmlParts.push(
        `<div class="${lineCls.join(' ')}" data-line-idx="${i}">` +
          `<span class="log-lno">${i + 1}</span>` +
          timeHtml +
          srcHtml +
          `<span class="log-text">${highlightText(it.text, q)}</span>` +
        `</div>`
      );
    }

    box.innerHTML = htmlParts.join('');

    if (state.errCursor >= state.errorLines.length) state.errCursor = -1;
    if (state.hitCursor >= state.hitLines.length) state.hitCursor = state.hitLines.length > 0 ? 0 : -1;

    syncSearchControls();
    syncErrorBar();

    if (wasAtBottom && state.activeLineIndex < 0) {
      box.scrollTop = box.scrollHeight;
      updateFollowHint(true);
    } else {
      box.scrollTop = prevTop;
      updateFollowHint(isAtBottom(box));
    }
  }

  function focusLineIndex(lineIdx) {
    const box = document.getElementById('log-box');
    if (!box || lineIdx < 0) return;
    state.activeLineIndex = lineIdx;
    box.querySelectorAll('.mg-log-line.is-active').forEach(el => el.classList.remove('is-active'));
    const target = box.querySelector(`.mg-log-line[data-line-idx="${lineIdx}"]`);
    if (target) {
      target.classList.add('is-active');
      if (typeof target.scrollIntoView === 'function') {
        target.scrollIntoView({ block: 'center', behavior: 'smooth' });
      }
      updateFollowHint(isAtBottom(box));
    }
  }

  function jumpError(delta) {
    if (!state.errorLines.length) return;
    if (state.errCursor < 0) {
      state.errCursor = delta >= 0 ? 0 : state.errorLines.length - 1;
    } else {
      state.errCursor = (state.errCursor + delta + state.errorLines.length) % state.errorLines.length;
    }
    focusLineIndex(state.errorLines[state.errCursor]);
    syncErrorBar();
  }

  function jumpHit(delta) {
    if (!state.hitLines.length) return;
    if (state.hitCursor < 0) {
      state.hitCursor = delta >= 0 ? 0 : state.hitLines.length - 1;
    } else {
      state.hitCursor = (state.hitCursor + delta + state.hitLines.length) % state.hitLines.length;
    }
    focusLineIndex(state.hitLines[state.hitCursor]);
    syncSearchControls();
  }

  /* ============== 4. Fetch, Copy, Export, Clear ============== */

  async function fetchLogs(forceJumpBottom) {
    if (state.loading) return;
    state.loading = true;
    try {
      const res = await MG.get('get_log', {
        source: state.source,
        level: state.level,
        q: state.q.trim(),
        limit: state.limit
      });
      if (!res || res._networkError || res._ok === false) {
        if (!state.entries.length) {
          document.getElementById('log-box').innerHTML =
            `<div class="mg-empty"><div class="mg-empty-title">无法读取日志</div><div class="mg-empty-desc">${MG.esc((res && res.message) || '请检查路由器连接状态后重试')}</div></div>`;
        }
        return;
      }

      state.entries = normalizeEntries(res);
      if (res.counts && typeof res.counts === 'object') {
        state.counts = res.counts;
      }

      // Prefer backend per-module error counts so deep-linked single-module views still show badges on all pills
      if (res.module_errors && typeof res.module_errors === 'object') {
        const freshErrs = Object.create(null);
        let allErrs = 0;
        Object.keys(res.module_errors).forEach(k => {
          const n = Number(res.module_errors[k]) || 0;
          freshErrs[k] = n;
          allErrs += n;
        });
        freshErrs.all = typeof state.counts.errors === 'number' ? state.counts.errors : allErrs;
        state.moduleErrors = freshErrs;
      } else if (state.source === 'all') {
        const freshErrs = Object.create(null);
        let allErrs = 0;
        state.entries.forEach(it => {
          if (it.kind === 'error') {
            allErrs++;
            if (it.source) freshErrs[it.source] = (freshErrs[it.source] || 0) + 1;
          }
        });
        freshErrs.all = typeof state.counts.errors === 'number' ? state.counts.errors : allErrs;
        state.moduleErrors = freshErrs;
      } else {
        const curErrs = state.entries.filter(it => it.kind === 'error').length;
        state.moduleErrors[state.source] = curErrs;
      }

      renderSourcePills();
      renderLogLines(!!forceJumpBottom);

      const upd = document.getElementById('log-updated-at');
      if (upd) upd.textContent = '更新于 ' + MG.fmtTime(Date.now());
    } finally {
      state.loading = false;
    }
  }

  function copyVisibleLogs() {
    if (!state.entries.length) {
      MG.toast('warn', '当前没有可复制的日志内容');
      return;
    }
    const text = state.entries.map(it => {
      const parts = [];
      if (it.time) parts.push(it.time);
      if (it.source) parts.push(`[${MODULE_LABEL[it.source] || it.source}]`);
      parts.push(it.text);
      return parts.join(' ');
    }).join('\n');
    MG.copy(text, `已复制 ${state.entries.length} 行日志`);
  }

  function exportSanitizedBundle() {
    const url = tabUrl('export_log') + '?source=' + encodeURIComponent(state.source);
    const a = document.createElement('a');
    a.href = url;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { if (a.parentNode) a.parentNode.removeChild(a); }, 500);
    MG.toast('ok', '正在下载已自动脱敏的诊断日志包');
  }

  async function clearCurrentLogs() {
    const modName = MODULE_LABEL[state.source] || state.source;
    const ok = await MG.confirm({
      title: `清空「${modName}」日志`,
      danger: true,
      warning: state.source === 'all'
        ? '此操作将清空 MiniGate 全部模块的运行日志，清空后无法恢复。'
        : `此操作将清空「${modName}」模块的日志文件，清空后无法恢复。`,
      message: '建议排查问题前先点击「导出脱敏诊断包」留存现场。确认继续清空吗？',
      confirmText: '确认清空',
      cancelText: '取消'
    });
    if (!ok) return;

    const res = await MG.post('clear_log', { source: state.source });
    if (res && res.success !== false && !res._networkError) {
      MG.toast('ok', res.message || `已清空「${modName}」日志`);
      state.activeLineIndex = -1;
      state.errCursor = -1;
      state.hitCursor = -1;
      fetchLogs(true);
    } else {
      MG.toast('err', (res && res.message) || '清空日志失败');
    }
  }

  /* ============== 5. Auto Refresh & Events ============== */

  function restartAutoRefresh() {
    if (state.refreshTimer) {
      clearInterval(state.refreshTimer);
      state.refreshTimer = null;
    }
    if (state.refreshMs > 0 && !document.hidden) {
      state.refreshTimer = setInterval(() => {
        if (!document.hidden) fetchLogs(false);
      }, state.refreshMs);
    }
    updateFollowHint(isAtBottom(document.getElementById('log-box')));
  }

  function bindEvents() {
    document.getElementById('log-source-pills').addEventListener('click', e => {
      const btn = e.target.closest('[data-src]');
      if (!btn) return;
      const next = btn.getAttribute('data-src');
      if (!VALID_SOURCES.has(next) || next === state.source) return;
      state.source = next;
      state.activeLineIndex = -1;
      state.errCursor = -1;
      state.hitCursor = -1;
      renderSourcePills();
      syncUrlQuery();
      fetchLogs(true);
    });

    document.getElementById('log-level-seg').addEventListener('click', e => {
      const btn = e.target.closest('[data-level]');
      if (!btn) return;
      const next = btn.getAttribute('data-level');
      if (!VALID_LEVELS.has(next) || next === state.level) return;
      state.level = next;
      state.activeLineIndex = -1;
      state.errCursor = -1;
      state.hitCursor = -1;
      syncLevelButtons();
      syncUrlQuery();
      fetchLogs(true);
    });

    const debouncedSearch = MG.debounce(() => {
      state.q = document.getElementById('log-search').value;
      state.activeLineIndex = -1;
      state.hitCursor = -1;
      syncUrlQuery();
      fetchLogs(false);
    }, 240);

    const searchInput = document.getElementById('log-search');
    searchInput.addEventListener('input', () => {
      state.q = searchInput.value;
      syncSearchControls();
      debouncedSearch();
    });
    searchInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (state.hitLines.length > 0) jumpHit(e.shiftKey ? -1 : 1);
        else {
          debouncedSearch.cancel();
          fetchLogs(false);
        }
      }
    });

    document.getElementById('log-search-clear').addEventListener('click', () => {
      debouncedSearch.cancel();
      searchInput.value = '';
      state.q = '';
      state.hitCursor = -1;
      state.activeLineIndex = -1;
      syncUrlQuery();
      fetchLogs(false);
      searchInput.focus();
    });

    document.getElementById('log-hit-prev').addEventListener('click', () => jumpHit(-1));
    document.getElementById('log-hit-next').addEventListener('click', () => jumpHit(1));
    document.getElementById('log-err-prev').addEventListener('click', () => jumpError(-1));
    document.getElementById('log-err-next').addEventListener('click', () => jumpError(1));

    document.getElementById('log-limit').addEventListener('change', e => {
      state.limit = parseInt(e.currentTarget.value, 10) || 300;
      fetchLogs(true);
    });

    document.getElementById('log-refresh-rate').addEventListener('change', e => {
      state.refreshMs = parseInt(e.currentTarget.value, 10) || 0;
      restartAutoRefresh();
    });

    document.getElementById('log-wrap-toggle').addEventListener('change', e => {
      state.wrap = !!e.currentTarget.checked;
      saveWrapPref(state.wrap);
      document.getElementById('log-box').classList.toggle('is-wrap', state.wrap);
    });

    document.getElementById('log-refresh-btn').addEventListener('click', () => fetchLogs(false));
    document.getElementById('log-copy-btn').addEventListener('click', copyVisibleLogs);
    document.getElementById('log-export-btn').addEventListener('click', exportSanitizedBundle);
    document.getElementById('log-clear-btn').addEventListener('click', clearCurrentLogs);

    const logBox = document.getElementById('log-box');
    logBox.addEventListener('scroll', () => {
      updateFollowHint(isAtBottom(logBox));
    });

    document.getElementById('log-to-bottom').addEventListener('click', () => {
      state.activeLineIndex = -1;
      logBox.scrollTop = logBox.scrollHeight;
      updateFollowHint(true);
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        if (state.refreshTimer) {
          clearInterval(state.refreshTimer);
          state.refreshTimer = null;
        }
      } else if (state.refreshMs > 0) {
        fetchLogs(false);
        restartAutoRefresh();
      }
    });
  }

  initFromUrl();
  renderSourcePills();
  bindEvents();
  fetchLogs(true);
  restartAutoRefresh();
})();
