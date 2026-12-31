/* MiniGate Frontend Foundation (window.MG)
 * Zero-dependency ES6 library for OpenWrt LuCI views and Node vm tests.
 */
(function (root) {
  'use strict';

  const hasDoc = () => typeof document !== 'undefined' && document !== null;
  const hasWin = () => typeof window !== 'undefined' && window !== null;

  /* ============== 1. Core Data & String Utilities ============== */

  const ESC_MAP = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  };

  function esc(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"']/g, ch => ESC_MAP[ch]);
  }

  function list(val) {
    if (Array.isArray(val)) return val;
    if (val === null || val === undefined) return [];
    if (typeof val === 'object' && Object.keys(val).length === 0) return [];
    return [];
  }

  function debounce(fn, ms) {
    const delay = Number(ms) || 200;
    let timer = null;
    function debounced(...args) {
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        fn.apply(this, args);
      }, delay);
    }
    debounced.cancel = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };
    return debounced;
  }

  function fmtDuration(sec) {
    const n = Math.floor(Number(sec));
    if (!Number.isFinite(n) || n < 0) return '--';
    if (n >= 86400) {
      const d = Math.floor(n / 86400);
      const h = Math.floor((n % 86400) / 3600);
      return h > 0 ? `${d}d${h}h` : `${d}d`;
    }
    if (n >= 3600) {
      const h = Math.floor(n / 3600);
      const m = Math.floor((n % 3600) / 60);
      return m > 0 ? `${h}h${m}m` : `${h}h`;
    }
    if (n >= 60) {
      const m = Math.floor(n / 60);
      const s = n % 60;
      return s > 0 ? `${m}m${s}s` : `${m}m`;
    }
    return `${n}s`;
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function fmtTime(ts, opts) {
    if (ts === null || ts === undefined || ts === '') return '--';
    const full = !!(opts && opts.full);
    if (typeof ts === 'string') {
      const m = ts.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})/);
      if (m) {
        return full
          ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]}`
          : `${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]}`;
      }
      if (/^\d+$/.test(ts.trim())) {
        ts = Number(ts.trim());
      } else {
        const parsed = Date.parse(ts);
        if (!Number.isFinite(parsed)) return ts;
        ts = parsed;
      }
    }
    let d;
    if (ts instanceof Date) {
      d = ts;
    } else if (typeof ts === 'number' && Number.isFinite(ts)) {
      const ms = ts > 1e12 ? ts : ts * 1000;
      d = new Date(ms);
    } else {
      return '--';
    }
    if (Number.isNaN(d.getTime())) return '--';
    const y = d.getFullYear();
    const mo = pad2(d.getMonth() + 1);
    const da = pad2(d.getDate());
    const hh = pad2(d.getHours());
    const mm = pad2(d.getMinutes());
    const ss = pad2(d.getSeconds());
    return full ? `${y}-${mo}-${da} ${hh}:${mm}:${ss}` : `${mo}-${da} ${hh}:${mm}:${ss}`;
  }

  /* ============== 2. Theme Auto-Detection ============== */

  function parseRgba(colorStr) {
    if (!colorStr || typeof colorStr !== 'string') return null;
    const m = colorStr.match(/rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[\s,/]+([\d.]+))?\s*\)/i);
    if (!m) return null;
    const a = m[4] === undefined ? 1 : parseFloat(m[4]);
    return { r: parseFloat(m[1]), g: parseFloat(m[2]), b: parseFloat(m[3]), a: Number.isFinite(a) ? a : 1 };
  }

  function relativeLuminance(r, g, b) {
    const toLinear = c => {
      const v = c / 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
  }

  function detectTheme() {
    if (!hasDoc() || !document.documentElement) return 'light';
    const html = document.documentElement;
    const body = document.body;
    let theme = null;

    // 1. Sample actual rendered background luminance (solves Argon / custom themes)
    if (typeof getComputedStyle === 'function') {
      const candidates = [
        body,
        document.querySelector && document.querySelector('.main-right, .main, #maincontent, #maincontainer'),
        html
      ].filter(Boolean);
      for (let i = 0; i < candidates.length; i++) {
        try {
          const bg = getComputedStyle(candidates[i]).backgroundColor;
          const rgba = parseRgba(bg);
          if (rgba && rgba.a > 0.15) {
            theme = relativeLuminance(rgba.r, rgba.g, rgba.b) < 0.36 ? 'dark' : 'light';
            break;
          }
        } catch (e) { /* ignore */ }
      }
    }

    // 2. Fallback to explicit LuCI / theme DOM attributes
    if (!theme) {
      const dm = html.getAttribute && html.getAttribute('data-darkmode');
      const dt = (html.getAttribute && html.getAttribute('data-theme')) ||
        (body && body.getAttribute && body.getAttribute('data-theme'));
      if (dm === 'true' || dt === 'dark' || (body && body.classList && body.classList.contains('dark')) ||
          (html.classList && html.classList.contains('dark'))) {
        theme = 'dark';
      } else if (dm === 'false' || dt === 'light') {
        theme = 'light';
      }
    }

    // 3. Fallback to system prefers-color-scheme
    if (!theme && hasWin() && typeof window.matchMedia === 'function') {
      try {
        theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      } catch (e) { /* ignore */ }
    }

    theme = theme || 'light';
    if (html.setAttribute && html.getAttribute('data-mg-theme') !== theme) {
      html.setAttribute('data-mg-theme', theme);
    }
    return theme;
  }

  function currentTheme() {
    if (hasDoc() && document.documentElement && document.documentElement.getAttribute) {
      return document.documentElement.getAttribute('data-mg-theme') || detectTheme();
    }
    return 'light';
  }

  function color(name) {
    if (!hasDoc() || !document.documentElement || typeof getComputedStyle !== 'function') return '';
    try {
      return getComputedStyle(document.documentElement).getPropertyValue('--mg-' + name).trim();
    } catch (e) {
      return '';
    }
  }

  function initThemeWatcher() {
    if (!hasDoc()) return;
    const run = debounce(() => detectTheme(), 40);
    if (document.body) {
      detectTheme();
    } else if (typeof document.addEventListener === 'function') {
      document.addEventListener('DOMContentLoaded', () => detectTheme(), { once: true });
    }
    if (hasWin() && typeof window.matchMedia === 'function') {
      try {
        const mq = window.matchMedia('(prefers-color-scheme: dark)');
        if (typeof mq.addEventListener === 'function') mq.addEventListener('change', run);
        else if (typeof mq.addListener === 'function') mq.addListener(run);
      } catch (e) { /* ignore */ }
    }
    if (typeof MutationObserver === 'function' && document.documentElement) {
      try {
        const obs = new MutationObserver(records => {
          for (let i = 0; i < records.length; i++) {
            if (records[i].attributeName !== 'data-mg-theme') {
              run();
              break;
            }
          }
        });
        obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-darkmode', 'data-theme', 'class', 'style'] });
        if (document.body) {
          obs.observe(document.body, { attributes: true, attributeFilter: ['data-darkmode', 'data-theme', 'class', 'style'] });
        }
      } catch (e) { /* ignore */ }
    }
  }

  /* ============== 3. API Client (MG.api) ============== */

  function buildUrl(endpoint) {
    const ep = String(endpoint || '');
    if (/^(https?:)?\/\//i.test(ep) || ep.startsWith('/')) return ep;
    const base = String((hasWin() ? window.MG_BASE : root.MG_BASE) || '/cgi-bin/luci/admin/services/minigate').replace(/\/+$/, '');
    return base + '/' + ep.replace(/^\/+/, '');
  }

  function encodeQuery(params) {
    if (!params || typeof params !== 'object') return '';
    const parts = [];
    Object.keys(params).forEach(key => {
      const val = params[key];
      if (val === undefined || val === null) return;
      if (Array.isArray(val)) {
        val.forEach(item => {
          if (item !== undefined && item !== null) {
            parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(String(item)));
          }
        });
      } else {
        parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(String(val)));
      }
    });
    return parts.join('&');
  }

  function normalizeLuaResponse(data, opts) {
    if (!opts) return data;
    if (opts.expectArray) return list(data);
    if (data && typeof data === 'object' && Array.isArray(opts.arrayFields)) {
      opts.arrayFields.forEach(field => {
        if (field in data) data[field] = list(data[field]);
      });
    }
    return data;
  }

  async function api(method, endpoint, payload, opts) {
    const options = opts || {};
    const verb = String(method || 'GET').toUpperCase();
    let url = buildUrl(endpoint);
    const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
    const fetchOpts = {
      method: verb,
      credentials: 'same-origin',
      headers
    };

    if (verb === 'GET' || verb === 'HEAD') {
      const qs = encodeQuery(payload);
      if (qs) url += (url.includes('?') ? '&' : '?') + qs;
    } else {
      headers['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8';
      const csrf = options.token !== undefined
        ? options.token
        : ((hasWin() ? window.MG_CSRF : root.MG_CSRF) || '');
      const formParts = [];
      if (csrf !== undefined && csrf !== null) {
        formParts.push('token=' + encodeURIComponent(String(csrf)));
      }
      if (options.rawForm && payload && typeof payload === 'object') {
        const extra = encodeQuery(payload);
        if (extra) formParts.push(extra);
      } else if (payload !== undefined && payload !== null) {
        formParts.push('payload=' + encodeURIComponent(typeof payload === 'string' ? payload : JSON.stringify(payload)));
      }
      fetchOpts.body = formParts.join('&');
    }

    const timeoutMs = options.timeout !== undefined ? Number(options.timeout) : 30000;
    let controller = null;
    let timer = null;
    let timedOut = false;

    if (timeoutMs > 0 && typeof AbortController === 'function') {
      controller = new AbortController();
      fetchOpts.signal = controller.signal;
      timer = setTimeout(() => {
        timedOut = true;
        try { controller.abort(); } catch (e) { /* ignore */ }
      }, timeoutMs);
    }

    const fetchFn = options.fetch || (typeof fetch === 'function' ? fetch : root.fetch);
    if (typeof fetchFn !== 'function') {
      if (timer) clearTimeout(timer);
      const errResult = { success: false, message: '当前环境不支持 fetch 请求', _networkError: true };
      if (options.throwOnError) throw Object.assign(new Error(errResult.message), { data: errResult });
      return errResult;
    }

    try {
      const res = await fetchFn(url, fetchOpts);
      if (timer) clearTimeout(timer);
      const status = typeof res.status === 'number' ? res.status : (res.ok ? 200 : 500);
      let rawText = '';
      try {
        rawText = await res.text();
      } catch (e) {
        rawText = '';
      }

      let parsed = null;
      if (rawText) {
        try {
          parsed = JSON.parse(rawText);
        } catch (e) {
          parsed = null;
        }
      }

      let result;
      if (parsed !== null && typeof parsed === 'object') {
        result = normalizeLuaResponse(parsed, options);
        if (!res.ok) {
          if (Array.isArray(result)) {
            result = { success: false, message: `请求失败 (HTTP ${status})`, data: result };
          } else {
            if (result.success === undefined) result.success = false;
            if (!result.message) result.message = result.error || `请求失败 (HTTP ${status})`;
          }
        }
      } else if (res.ok) {
        result = options.expectArray ? [] : (rawText ? { success: true, raw: rawText } : {});
      } else {
        result = {
          success: false,
          message: status === 403
            ? '会话已过期或 CSRF 校验失败，请刷新页面后重试'
            : `请求失败 (HTTP ${status})`
        };
      }

      if (result && typeof result === 'object' && !Array.isArray(result)) {
        Object.defineProperty(result, '_status', { value: status, enumerable: false, configurable: true });
        Object.defineProperty(result, '_ok', { value: !!res.ok, enumerable: false, configurable: true });
      }

      if (!res.ok && options.throwOnError) {
        const err = new Error((result && result.message) || `HTTP ${status}`);
        err.status = status;
        err.data = result;
        throw err;
      }
      return result;
    } catch (err) {
      if (timer) clearTimeout(timer);
      if (err && err.data && options.throwOnError) throw err;
      const isTimeout = timedOut || (err && err.name === 'AbortError');
      const result = {
        success: false,
        message: isTimeout ? '请求超时，请检查路由器连接状态' : '网络异常，无法连接到路由器',
        _networkError: true,
        _timeout: isTimeout
      };
      if (options.throwOnError) {
        const wrapped = new Error(result.message);
        wrapped.data = result;
        wrapped.cause = err;
        throw wrapped;
      }
      return result;
    }
  }

  function apiGet(endpoint, params, opts) {
    return api('GET', endpoint, params, opts);
  }

  function apiPost(endpoint, payload, opts) {
    return api('POST', endpoint, payload, opts);
  }

  /* ============== 4. Toast Notifications (MG.toast) ============== */

  const TOAST_TYPE_MAP = {
    ok: 'ok',
    success: 'ok',
    warn: 'warn',
    warning: 'warn',
    err: 'err',
    error: 'err',
    danger: 'err',
    info: 'info'
  };
  const TOAST_ICONS = { ok: '✓', warn: '⚠', err: '✕', info: 'ℹ' };

  function ensureToastStack() {
    if (!hasDoc() || !document.body) return null;
    let stack = document.getElementById('mg-toast-stack');
    if (!stack) {
      stack = document.createElement('div');
      stack.id = 'mg-toast-stack';
      stack.className = 'mg-toast-stack';
      stack.setAttribute('aria-live', 'polite');
      stack.setAttribute('aria-atomic', 'false');
      document.body.appendChild(stack);
    }
    return stack;
  }

  function toast(type, message, duration) {
    if (message === undefined && typeof type === 'string') {
      message = type;
      type = 'info';
    }
    const kind = TOAST_TYPE_MAP[String(type || 'info').toLowerCase()] || 'info';
    const stack = ensureToastStack();
    if (!stack) return { close() {} };

    // Keep at most 5 visible toasts
    while (stack.children.length >= 5 && stack.firstElementChild) {
      stack.firstElementChild.remove();
    }

    const item = document.createElement('div');
    item.className = `mg-toast is-${kind}`;
    item.setAttribute('role', kind === 'err' ? 'alert' : 'status');
    item.innerHTML =
      `<span class="mg-toast-icon" aria-hidden="true">${TOAST_ICONS[kind]}</span>` +
      `<div class="mg-toast-text">${esc(message)}</div>` +
      '<button type="button" class="mg-toast-close" aria-label="关闭">&times;</button>';

    let closed = false;
    let timer = null;
    const ms = duration !== undefined ? Number(duration) : (kind === 'err' ? 4800 : 3200);

    function close() {
      if (closed) return;
      closed = true;
      if (timer) clearTimeout(timer);
      item.classList.add('is-leaving');
      setTimeout(() => {
        if (item.parentNode) item.parentNode.removeChild(item);
      }, 200);
    }

    function schedule() {
      if (ms > 0 && !closed) {
        timer = setTimeout(close, ms);
      }
    }

    item.querySelector('.mg-toast-close').addEventListener('click', close);
    item.addEventListener('mouseenter', () => { if (timer) clearTimeout(timer); });
    item.addEventListener('mouseleave', schedule);

    stack.appendChild(item);
    schedule();
    return { close, el: item };
  }

  /* ============== 5. Overlay Stack (Modal & Drawer Focus Trap) ============== */

  const overlayStack = [];
  let savedBodyOverflow = '';
  let keyListenerBound = false;

  function lockBodyScroll() {
    if (!hasDoc() || !document.body) return;
    if (overlayStack.length === 1) {
      savedBodyOverflow = document.body.style.overflow || '';
      document.body.style.overflow = 'hidden';
    }
  }

  function unlockBodyScroll() {
    if (!hasDoc() || !document.body) return;
    if (overlayStack.length === 0) {
      document.body.style.overflow = savedBodyOverflow;
    }
  }

  function getFocusable(container) {
    if (!container || typeof container.querySelectorAll !== 'function') return [];
    const selector = 'a[href],button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
    return Array.from(container.querySelectorAll(selector)).filter(el => {
      return !el.hidden && el.offsetParent !== null;
    });
  }

  function bindGlobalKeyHandler() {
    if (keyListenerBound || !hasDoc() || typeof document.addEventListener !== 'function') return;
    keyListenerBound = true;
    document.addEventListener('keydown', e => {
      if (!overlayStack.length) return;
      const top = overlayStack[overlayStack.length - 1];
      if (!top) return;
      if (e.key === 'Escape' && top.closeOnEsc) {
        e.preventDefault();
        top.close();
        return;
      }
      if (e.key === 'Tab') {
        const items = getFocusable(top.trapRoot);
        if (!items.length) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && (document.activeElement === first || !top.trapRoot.contains(document.activeElement))) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (document.activeElement === last || !top.trapRoot.contains(document.activeElement))) {
          e.preventDefault();
          first.focus();
        }
      }
    });
  }

  function mountContent(target, content) {
    if (!target) return;
    if (content === null || content === undefined) {
      target.innerHTML = '';
      return;
    }
    if (typeof content === 'string') {
      target.innerHTML = content;
    } else if (typeof content === 'function') {
      mountContent(target, content());
    } else if (content && typeof content === 'object' && content.nodeType) {
      target.innerHTML = '';
      target.appendChild(content);
    }
  }

  function renderFooterButtons(container, footer, instance) {
    if (!container) return;
    if (Array.isArray(footer)) {
      container.innerHTML = '';
      footer.forEach(spec => {
        if (!spec) return;
        const btn = document.createElement('button');
        btn.type = spec.type || 'button';
        const variant = spec.danger
          ? 'mg-btn-danger'
          : (spec.primary ? 'mg-btn-primary' : (spec.cls || 'mg-btn-secondary'));
        btn.className = 'mg-btn ' + variant;
        if (spec.id) btn.id = spec.id;
        if (spec.disabled) btn.disabled = true;
        btn.textContent = spec.label || '';
        btn.addEventListener('click', e => {
          if (typeof spec.onClick === 'function') {
            spec.onClick(instance, btn, e);
          } else if (spec.close !== false) {
            instance.close();
          }
        });
        container.appendChild(btn);
      });
    } else {
      mountContent(container, footer);
    }
  }

  /* ============== 6. Modal Component (MG.modal) ============== */

  let modalSeq = 0;

  function modal(opts) {
    if (!hasDoc() || !document.body) return null;
    const o = opts || {};
    const id = 'mg-modal-' + (++modalSeq);
    const opener = document.activeElement;
    const size = ['sm', 'md', 'lg', 'xl'].includes(o.size) ? o.size : 'md';
    const closeOnBackdrop = o.closeOnBackdrop !== false;
    const closeOnEsc = o.closeOnEsc !== false;

    const rootEl = document.createElement('div');
    rootEl.id = id;
    rootEl.className = 'mg-modal is-open' + (o.className ? ' ' + o.className : '');
    rootEl.setAttribute('role', 'dialog');
    rootEl.setAttribute('aria-modal', 'true');
    rootEl.setAttribute('aria-labelledby', id + '-title');

    const dialog = document.createElement('div');
    dialog.className = `mg-modal-dialog mg-modal-${size}`;

    // Header
    const head = document.createElement('div');
    head.className = 'mg-modal-head';
    head.innerHTML =
      `<div class="mg-modal-title-wrap">` +
        `<h3 id="${id}-title" class="mg-modal-title">${esc(o.title || '')}</h3>` +
        (o.subtitle ? `<div class="mg-modal-subtitle">${esc(o.subtitle)}</div>` : '') +
      `</div>` +
      `<button type="button" class="mg-modal-close" aria-label="关闭">&times;</button>`;
    dialog.appendChild(head);

    // Optional Live Preview Strip
    const previewEl = document.createElement('div');
    previewEl.className = 'mg-modal-preview';
    if (o.preview) {
      mountContent(previewEl, o.preview);
    } else {
      previewEl.hidden = true;
    }
    dialog.appendChild(previewEl);

    // Optional Tabs Bar
    let tabsBar = null;
    const tabMap = new Map();
    const tabs = Array.isArray(o.tabs) && o.tabs.length ? o.tabs : null;
    let activeTabId = null;

    if (tabs) {
      tabsBar = document.createElement('div');
      tabsBar.className = 'mg-modal-tabs';
      tabsBar.setAttribute('role', 'tablist');
      dialog.appendChild(tabsBar);
    }

    // Body
    const bodyEl = document.createElement('div');
    bodyEl.className = 'mg-modal-body';
    if (tabs) {
      tabs.forEach((tab, idx) => {
        const tid = tab.id || ('tab-' + idx);
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'mg-modal-tab';
        btn.setAttribute('role', 'tab');
        btn.setAttribute('data-tab', tid);
        btn.innerHTML = esc(tab.label || tid) +
          (tab.badge !== undefined && tab.badge !== '' ? ` <span class="mg-pill-count">${esc(tab.badge)}</span>` : '');
        tabsBar.appendChild(btn);

        const pane = document.createElement('div');
        pane.className = 'mg-modal-pane';
        pane.setAttribute('role', 'tabpanel');
        pane.setAttribute('data-tab-pane', tid);
        mountContent(pane, tab.content);
        bodyEl.appendChild(pane);

        tabMap.set(tid, { btn, pane, spec: tab });
      });
    } else {
      mountContent(bodyEl, o.body);
    }
    dialog.appendChild(bodyEl);

    // Footer
    let footerEl = null;
    let statusEl = null;
    let actionsEl = null;
    if (o.footer !== null && (o.footer !== undefined || o.status !== undefined)) {
      footerEl = document.createElement('div');
      footerEl.className = 'mg-modal-footer';
      statusEl = document.createElement('div');
      statusEl.className = 'mg-modal-status';
      if (o.status) mountContent(statusEl, o.status);
      else statusEl.hidden = true;
      actionsEl = document.createElement('div');
      actionsEl.className = 'mg-modal-actions';
      footerEl.appendChild(statusEl);
      footerEl.appendChild(actionsEl);
      dialog.appendChild(footerEl);
    }

    rootEl.appendChild(dialog);

    let closed = false;
    const entry = { trapRoot: dialog, closeOnEsc, close: null };

    const instance = {
      el: rootEl,
      dialog,
      bodyEl,
      previewEl,
      footerEl,
      statusEl,
      actionsEl,
      q: sel => dialog.querySelector(sel),
      qa: sel => Array.from(dialog.querySelectorAll(sel)),
      setTitle(text) {
        const el = head.querySelector('.mg-modal-title');
        if (el) el.textContent = text;
      },
      setPreview(content) {
        if (!content) {
          previewEl.hidden = true;
          previewEl.innerHTML = '';
        } else {
          previewEl.hidden = false;
          mountContent(previewEl, content);
        }
      },
      setBody(content) {
        mountContent(bodyEl, content);
      },
      setStatus(content, type) {
        if (!statusEl) return;
        statusEl.className = 'mg-modal-status' + (type ? ' is-' + type : '');
        if (!content) {
          statusEl.hidden = true;
          statusEl.innerHTML = '';
        } else {
          statusEl.hidden = false;
          mountContent(statusEl, content);
        }
      },
      setTab(tid) {
        if (!tabMap.has(tid)) return;
        activeTabId = tid;
        tabMap.forEach((item, key) => {
          const active = key === tid;
          item.btn.classList.toggle('is-active', active);
          item.btn.setAttribute('aria-selected', active ? 'true' : 'false');
          item.pane.classList.toggle('is-active', active);
        });
        const spec = tabMap.get(tid).spec;
        if (spec && typeof spec.onActivate === 'function') spec.onActivate(instance);
        if (typeof o.onTabChange === 'function') o.onTabChange(tid, instance);
      },
      getTab() {
        return activeTabId;
      },
      setTabError(tid, hasErr) {
        const item = tabMap.get(tid);
        if (item) item.btn.classList.toggle('has-error', !!hasErr);
      },
      clearTabErrors() {
        tabMap.forEach(item => item.btn.classList.remove('has-error'));
      },
      focusError(tid, target) {
        if (tid && tabMap.has(tid)) {
          this.setTab(tid);
          this.setTabError(tid, true);
        }
        const el = typeof target === 'string' ? dialog.querySelector(target) : target;
        if (el) {
          el.classList.add('is-error');
          if (typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'center', behavior: 'smooth' });
          if (typeof el.focus === 'function') el.focus();
        }
      },
      close() {
        if (closed) return;
        closed = true;
        const idx = overlayStack.indexOf(entry);
        if (idx >= 0) overlayStack.splice(idx, 1);
        unlockBodyScroll();
        if (rootEl.parentNode) rootEl.parentNode.removeChild(rootEl);
        if (opener && typeof opener.focus === 'function') {
          try { opener.focus(); } catch (e) { /* ignore */ }
        }
        if (typeof o.onClose === 'function') o.onClose(instance);
      }
    };

    entry.close = instance.close;

    if (actionsEl && o.footer !== undefined) {
      renderFooterButtons(actionsEl, o.footer, instance);
    }

    if (tabs) {
      tabMap.forEach((item, tid) => {
        item.btn.addEventListener('click', () => instance.setTab(tid));
      });
      const initial = (o.activeTab && tabMap.has(o.activeTab))
        ? o.activeTab
        : (tabs[0].id || 'tab-0');
      instance.setTab(initial);
    }

    head.querySelector('.mg-modal-close').addEventListener('click', () => instance.close());
    rootEl.addEventListener('click', e => {
      if (closeOnBackdrop && e.target === rootEl) instance.close();
    });

    bindGlobalKeyHandler();
    document.body.appendChild(rootEl);
    overlayStack.push(entry);
    lockBodyScroll();

    const focusables = getFocusable(dialog);
    if (focusables.length && typeof focusables[0].focus === 'function') {
      focusables[0].focus();
    }

    if (typeof o.onOpen === 'function') o.onOpen(instance);
    return instance;
  }

  /* ============== 7. Right Drawer (MG.drawer) ============== */

  let drawerSeq = 0;

  function drawer(opts) {
    if (!hasDoc() || !document.body) return null;
    const o = opts || {};
    const id = 'mg-drawer-' + (++drawerSeq);
    const opener = document.activeElement;
    const closeOnBackdrop = o.closeOnBackdrop !== false;
    const closeOnEsc = o.closeOnEsc !== false;

    const rootEl = document.createElement('div');
    rootEl.id = id;
    rootEl.className = 'mg-drawer is-open' + (o.className ? ' ' + o.className : '');
    rootEl.setAttribute('role', 'dialog');
    rootEl.setAttribute('aria-modal', 'true');
    rootEl.setAttribute('aria-labelledby', id + '-title');

    const panel = document.createElement('div');
    panel.className = 'mg-drawer-panel';
    if (o.width) panel.style.width = typeof o.width === 'number' ? o.width + 'px' : String(o.width);

    const head = document.createElement('div');
    head.className = 'mg-drawer-head';
    head.innerHTML =
      `<div class="mg-modal-title-wrap">` +
        `<h3 id="${id}-title" class="mg-modal-title">${esc(o.title || '')}</h3>` +
        (o.subtitle ? `<div class="mg-modal-subtitle">${esc(o.subtitle)}</div>` : '') +
      `</div>` +
      `<button type="button" class="mg-modal-close" aria-label="关闭">&times;</button>`;
    panel.appendChild(head);

    let tabsBar = null;
    const tabMap = new Map();
    const tabs = Array.isArray(o.tabs) && o.tabs.length ? o.tabs : null;
    let activeTabId = null;

    if (tabs) {
      tabsBar = document.createElement('div');
      tabsBar.className = 'mg-modal-tabs';
      tabsBar.setAttribute('role', 'tablist');
      panel.appendChild(tabsBar);
    }

    const bodyEl = document.createElement('div');
    bodyEl.className = 'mg-drawer-body';
    if (tabs) {
      tabs.forEach((tab, idx) => {
        const tid = tab.id || ('dtab-' + idx);
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'mg-modal-tab';
        btn.setAttribute('role', 'tab');
        btn.setAttribute('data-tab', tid);
        btn.textContent = tab.label || tid;
        tabsBar.appendChild(btn);

        const pane = document.createElement('div');
        pane.className = 'mg-modal-pane';
        pane.setAttribute('role', 'tabpanel');
        pane.setAttribute('data-tab-pane', tid);
        mountContent(pane, tab.content);
        bodyEl.appendChild(pane);

        tabMap.set(tid, { btn, pane, spec: tab });
      });
    } else {
      mountContent(bodyEl, o.body);
    }
    panel.appendChild(bodyEl);

    let footerEl = null;
    if (o.footer !== undefined && o.footer !== null) {
      footerEl = document.createElement('div');
      footerEl.className = 'mg-drawer-footer';
      panel.appendChild(footerEl);
    }

    rootEl.appendChild(panel);

    let closed = false;
    const entry = { trapRoot: panel, closeOnEsc, close: null };

    const instance = {
      el: rootEl,
      panel,
      bodyEl,
      footerEl,
      q: sel => panel.querySelector(sel),
      qa: sel => Array.from(panel.querySelectorAll(sel)),
      setTitle(text) {
        const el = head.querySelector('.mg-modal-title');
        if (el) el.textContent = text;
      },
      setBody(content) {
        mountContent(bodyEl, content);
      },
      setTab(tid) {
        if (!tabMap.has(tid)) return;
        activeTabId = tid;
        tabMap.forEach((item, key) => {
          const active = key === tid;
          item.btn.classList.toggle('is-active', active);
          item.btn.setAttribute('aria-selected', active ? 'true' : 'false');
          item.pane.classList.toggle('is-active', active);
        });
        const spec = tabMap.get(tid).spec;
        if (spec && typeof spec.onActivate === 'function') spec.onActivate(instance);
        if (typeof o.onTabChange === 'function') o.onTabChange(tid, instance);
      },
      getTab() {
        return activeTabId;
      },
      getPane(tid) {
        const item = tabMap.get(tid);
        return item ? item.pane : null;
      },
      close() {
        if (closed) return;
        closed = true;
        const idx = overlayStack.indexOf(entry);
        if (idx >= 0) overlayStack.splice(idx, 1);
        unlockBodyScroll();
        if (rootEl.parentNode) rootEl.parentNode.removeChild(rootEl);
        if (opener && typeof opener.focus === 'function') {
          try { opener.focus(); } catch (e) { /* ignore */ }
        }
        if (typeof o.onClose === 'function') o.onClose(instance);
      }
    };

    entry.close = instance.close;

    if (footerEl) {
      renderFooterButtons(footerEl, o.footer, instance);
    }

    if (tabs) {
      tabMap.forEach((item, tid) => {
        item.btn.addEventListener('click', () => instance.setTab(tid));
      });
      const initial = (o.activeTab && tabMap.has(o.activeTab))
        ? o.activeTab
        : (tabs[0].id || 'dtab-0');
      instance.setTab(initial);
    }

    head.querySelector('.mg-modal-close').addEventListener('click', () => instance.close());
    rootEl.addEventListener('click', e => {
      if (closeOnBackdrop && e.target === rootEl) instance.close();
    });

    bindGlobalKeyHandler();
    document.body.appendChild(rootEl);
    overlayStack.push(entry);
    lockBodyScroll();

    const focusables = getFocusable(panel);
    if (focusables.length && typeof focusables[0].focus === 'function') {
      focusables[0].focus();
    }

    if (typeof o.onOpen === 'function') o.onOpen(instance);
    return instance;
  }

  /* ============== 8. Confirm Dialog (MG.confirm) ============== */

  function confirm(opts) {
    const o = typeof opts === 'string' ? { message: opts } : (opts || {});
    if (!hasDoc() || !document.body) return Promise.resolve(false);

    return new Promise(resolve => {
      let settled = false;
      const done = val => {
        if (settled) return;
        settled = true;
        resolve(val);
      };

      const body = document.createElement('div');
      body.className = 'mg-stack';

      if (o.warning) {
        const warn = document.createElement('div');
        warn.className = 'mg-alert is-' + (o.danger ? 'err' : 'warn');
        warn.innerHTML = `<div class="mg-alert-body">${esc(o.warning)}</div>`;
        body.appendChild(warn);
      }

      if (o.html) {
        const box = document.createElement('div');
        mountContent(box, o.html);
        body.appendChild(box);
      } else if (o.message) {
        const p = document.createElement('p');
        p.className = 'mg-confirm-msg';
        p.textContent = o.message;
        body.appendChild(p);
      }

      let checkInput = null;
      let checkDetailEl = null;
      if (o.checkbox) {
        const cb = typeof o.checkbox === 'string' ? { label: o.checkbox } : o.checkbox;
        const label = document.createElement('label');
        label.className = 'mg-confirm-box';
        checkInput = document.createElement('input');
        checkInput.type = 'checkbox';
        checkInput.checked = !!cb.checked;
        const span = document.createElement('span');
        span.textContent = cb.label || '';
        label.appendChild(checkInput);
        label.appendChild(span);
        body.appendChild(label);

        if (cb.detail || cb.checkedDetail) {
          checkDetailEl = document.createElement('div');
          checkDetailEl.className = 'mg-hint';
          checkDetailEl.textContent = checkInput.checked
            ? (cb.checkedDetail || cb.detail || '')
            : (cb.detail || '');
          body.appendChild(checkDetailEl);
        }
      }

      let textInput = null;
      if (o.requireInput) {
        const req = typeof o.requireInput === 'string'
          ? { match: o.requireInput, label: `请输入 "${o.requireInput}" 以确认` }
          : o.requireInput;
        const field = document.createElement('div');
        field.className = 'mg-field';
        const lbl = document.createElement('label');
        lbl.className = 'mg-label';
        lbl.textContent = req.label || (req.match ? `请输入 "${req.match}" 以继续` : '确认输入');
        textInput = document.createElement('input');
        textInput.type = 'text';
        textInput.className = 'mg-input mg-input-full';
        textInput.placeholder = req.placeholder || req.match || '';
        textInput.autocomplete = 'off';
        field.appendChild(lbl);
        field.appendChild(textInput);
        if (req.hint) {
          const hint = document.createElement('div');
          hint.className = 'mg-hint';
          hint.textContent = req.hint;
          field.appendChild(hint);
        }
        body.appendChild(field);
      }

      const okLabel = o.confirmText || (o.danger ? '确认执行' : '确认');
      const m = modal({
        title: o.title || '确认操作',
        size: o.size || 'sm',
        body,
        closeOnBackdrop: o.closeOnBackdrop !== undefined ? o.closeOnBackdrop : !o.danger,
        footer: [
          {
            label: o.cancelText || '取消',
            cls: 'mg-btn-secondary',
            onClick: inst => {
              inst.close();
              done(false);
            }
          },
          {
            id: 'mg-confirm-ok-btn',
            label: okLabel,
            primary: !o.danger,
            danger: !!o.danger,
            onClick: inst => {
              const res = (o.checkbox || o.requireInput)
                ? { ok: true, checked: checkInput ? checkInput.checked : false, value: textInput ? textInput.value : '' }
                : true;
              inst.close();
              done(res);
            }
          }
        ],
        onClose: () => done(false)
      });

      const okBtn = m && m.q('#mg-confirm-ok-btn');
      if (checkInput && o.checkbox && typeof o.checkbox === 'object') {
        const cb = o.checkbox;
        checkInput.addEventListener('change', () => {
          if (checkDetailEl) {
            checkDetailEl.textContent = checkInput.checked
              ? (cb.checkedDetail || cb.detail || '')
              : (cb.detail || '');
          }
          if (okBtn && cb.checkedConfirmText) {
            okBtn.textContent = checkInput.checked ? cb.checkedConfirmText : okLabel;
          }
        });
      }

      if (textInput && okBtn) {
        const req = typeof o.requireInput === 'string' ? { match: o.requireInput } : o.requireInput;
        const validate = () => {
          const val = textInput.value.trim();
          const valid = req.match ? val === req.match : val.length > 0;
          okBtn.disabled = !valid;
        };
        textInput.addEventListener('input', validate);
        validate();
      }
    });
  }

  /* ============== 9. Background Job Poller (MG.pollJob) ============== */

  function normalizeJobState(name, raw) {
    const d = (raw && typeof raw === 'object') ? raw : {};
    const status = String(d.status || (d.running ? 'running' : (d.done ? (d.success === false ? 'error' : 'done') : 'idle')));
    const stage = String(d.stage || '');
    const running = d.running !== undefined ? !!d.running : (status === 'running' || status === 'pending');
    const done = d.done !== undefined
      ? !!d.done
      : (!running && ['done', 'success', 'ok', 'error', 'failed', 'cancelled', 'canceled'].includes(status));
    const code = (d.code !== undefined && d.code !== null && d.code !== '') ? Number(d.code) : null;
    const failedByCode = Number.isFinite(code) && code !== 0;
    const failedByState = ['error', 'failed', 'cancelled', 'canceled'].includes(status)
      || ['error', 'failed', 'cancelled', 'canceled'].includes(stage);
    let success;
    if (failedByCode || failedByState) {
      success = false;
    } else if (d.job_success !== undefined) {
      success = !!d.job_success;
    } else if (d.ok !== undefined) {
      success = !!d.ok;
    } else if (d.success !== undefined) {
      success = !!d.success;
    } else {
      success = (status === 'done' || status === 'success' || status === 'ok');
    }
    return {
      name,
      status,
      running,
      done,
      success,
      progress: Number.isFinite(Number(d.progress)) ? Number(d.progress) : (done ? 100 : 0),
      stage,
      message: d.message || '',
      tailLog: d.tail_log !== undefined ? d.tail_log : (d.tailLog !== undefined ? d.tailLog : (d.log || '')),
      pid: d.pid || null,
      code: Number.isFinite(code) ? code : null,
      raw: d
    };
  }

  function pollJob(name, callbacks) {
    const cb = callbacks || {};
    const activeInterval = Number(cb.interval) || 1500;
    const hiddenInterval = Number(cb.hiddenInterval) || 8000;
    const endpoint = cb.endpoint || 'job_status';
    const cancelEndpoint = cb.cancelEndpoint || 'job_cancel';
    const maxErrors = Number(cb.maxErrors) || 3;

    let stopped = false;
    let inFlight = false;
    let timer = null;
    let consecutiveErrors = 0;

    function clearTimer() {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    }

    function schedule() {
      clearTimer();
      if (stopped) return;
      const hidden = hasDoc() && !!document.hidden;
      timer = setTimeout(() => tick(), hidden ? hiddenInterval : activeInterval);
    }

    function stop() {
      if (stopped) return;
      stopped = true;
      clearTimer();
      if (hasDoc() && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', onVisChange);
      }
    }

    async function tick() {
      if (stopped || inFlight) return;
      inFlight = true;
      clearTimer();
      try {
        const res = await api('GET', endpoint, { name }, { timeout: cb.timeout || 12000 });
        inFlight = false;
        if (stopped) return;
        if (!res || res._networkError || res._ok === false) {
          consecutiveErrors++;
          if (consecutiveErrors >= maxErrors) {
            stop();
            if (typeof cb.onError === 'function') cb.onError(res || { success: false, message: '轮询任务状态失败' });
            return;
          }
          schedule();
          return;
        }
        consecutiveErrors = 0;
        const state = normalizeJobState(name, res);
        if (typeof cb.onProgress === 'function') cb.onProgress(state);
        if (state.done || !state.running) {
          stop();
          if (typeof cb.onDone === 'function') cb.onDone(state);
          return;
        }
        schedule();
      } catch (err) {
        inFlight = false;
        if (stopped) return;
        consecutiveErrors++;
        if (consecutiveErrors >= maxErrors) {
          stop();
          if (typeof cb.onError === 'function') cb.onError(err);
        } else {
          schedule();
        }
      }
    }

    function onVisChange() {
      if (!stopped && hasDoc() && !document.hidden) {
        tick();
      }
    }

    if (hasDoc() && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', onVisChange);
    }

    if (cb.immediate !== false) {
      tick();
    } else {
      schedule();
    }

    return {
      stop,
      refresh: () => tick(),
      async cancel() {
        const res = await api('POST', cancelEndpoint, { name });
        stop();
        return res;
      }
    };
  }

  /* ============== 10. IP Geolocation Queue & Cache (MG.geo) ============== */

  const GEO_STORAGE_PREFIX = 'mg_geo_v1:';
  const geoMem = Object.create(null);
  const geoPending = Object.create(null);
  const geoQueue = [];
  let geoActive = 0;

  function geoStorageGet(ip) {
    try {
      if (typeof sessionStorage !== 'undefined' && sessionStorage) {
        return sessionStorage.getItem(GEO_STORAGE_PREFIX + ip);
      }
    } catch (e) { /* storage blocked */ }
    return null;
  }

  function geoStorageSet(ip, val) {
    try {
      if (typeof sessionStorage !== 'undefined' && sessionStorage) {
        sessionStorage.setItem(GEO_STORAGE_PREFIX + ip, val);
      }
    } catch (e) { /* quota or blocked */ }
  }

  function isPrivateIp(ip) {
    if (!ip || typeof ip !== 'string') return false;
    const s = ip.trim().toLowerCase();
    return (
      s === '127.0.0.1' || s === '::1' || s === 'localhost' ||
      /^10\./.test(s) ||
      /^192\.168\./.test(s) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(s) ||
      /^169\.254\./.test(s) ||
      /^(fc|fd|fe80:)/.test(s)
    );
  }

  const geo = {
    endpoint: 'ip_geo',
    fallbackEndpoint: 'geo_lookup',
    concurrency: 1,
    spacingMs: 120,

    isPrivate: isPrivateIp,

    getCached(ip) {
      if (!ip) return null;
      if (geoMem[ip]) return geoMem[ip];
      const stored = geoStorageGet(ip);
      if (stored) {
        geoMem[ip] = stored;
        return stored;
      }
      return null;
    },

    clearCache() {
      Object.keys(geoMem).forEach(k => delete geoMem[k]);
      try {
        if (typeof sessionStorage !== 'undefined' && sessionStorage) {
          const toRemove = [];
          for (let i = 0; i < sessionStorage.length; i++) {
            const k = sessionStorage.key(i);
            if (k && k.startsWith(GEO_STORAGE_PREFIX)) toRemove.push(k);
          }
          toRemove.forEach(k => sessionStorage.removeItem(k));
        }
      } catch (e) { /* ignore */ }
    },

    lookup(ip) {
      const clean = String(ip || '').trim();
      if (!clean) return Promise.resolve('未知');
      const cached = geo.getCached(clean);
      if (cached) return Promise.resolve(cached);

      if (geoPending[clean]) {
        return new Promise(resolve => geoPending[clean].push(resolve));
      }

      return new Promise(resolve => {
        geoPending[clean] = [resolve];
        geoQueue.push(clean);
        pumpGeoQueue();
      });
    },

    lookupMany(ips, onItem) {
      let cancelled = false;
      const unique = Array.from(new Set(list(ips).filter(Boolean)));
      (async () => {
        for (let i = 0; i < unique.length; i++) {
          if (cancelled) return;
          const ip = unique[i];
          const loc = await geo.lookup(ip);
          if (cancelled) return;
          if (typeof onItem === 'function') onItem(ip, loc);
        }
      })();
      return { cancel() { cancelled = true; } };
    },

    fill(container, selector) {
      if (!container || typeof container.querySelectorAll !== 'function') return { cancel() {} };
      const nodes = Array.from(container.querySelectorAll(selector || '[data-geo-ip]'));
      const map = new Map();
      nodes.forEach(node => {
        const ip = (node.getAttribute('data-geo-ip') || '').trim();
        if (!ip) return;
        const cached = geo.getCached(ip);
        if (cached) {
          node.textContent = cached;
        } else {
          if (!map.has(ip)) map.set(ip, []);
          map.get(ip).push(node);
        }
      });
      return geo.lookupMany(Array.from(map.keys()), (ip, loc) => {
        const targets = map.get(ip) || [];
        targets.forEach(el => { el.textContent = loc; });
      });
    }
  };

  function pumpGeoQueue() {
    while (geoActive < geo.concurrency && geoQueue.length > 0) {
      const ip = geoQueue.shift();
      geoActive++;
      (async () => {
        let loc = '未知';
        try {
          let res = await api('GET', geo.endpoint, { ip }, { timeout: 6000 });
          if (res && res._status === 404 && geo.fallbackEndpoint && geo.endpoint !== geo.fallbackEndpoint) {
            geo.endpoint = geo.fallbackEndpoint;
            res = await api('GET', geo.endpoint, { ip }, { timeout: 6000 });
          }
          if (res && typeof res.geo === 'string' && res.geo.trim()) {
            loc = res.geo.trim();
            geoMem[ip] = loc;
            geoStorageSet(ip, loc);
          }
        } catch (e) { /* keep 未知 */ }

        const waiters = geoPending[ip] || [];
        delete geoPending[ip];
        waiters.forEach(fn => {
          try { fn(loc); } catch (e) { /* ignore */ }
        });

        setTimeout(() => {
          geoActive--;
          pumpGeoQueue();
        }, geo.spacingMs);
      })();
    }
  }

  /* ============== 11. Clipboard Copy (MG.copy) ============== */

  async function copy(text, successMsg) {
    const val = String(text === null || text === undefined ? '' : text);
    let ok = false;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(val);
        ok = true;
      }
    } catch (e) { /* fallback below */ }

    if (!ok && hasDoc() && document.body) {
      try {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.setAttribute('readonly', 'readonly');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        ta.setSelectionRange(0, val.length);
        ok = typeof document.execCommand === 'function' && document.execCommand('copy');
        document.body.removeChild(ta);
      } catch (e) {
        ok = false;
      }
    }

    if (ok) toast('ok', successMsg || '已复制到剪贴板');
    else toast('err', '复制失败，请手动选中复制');
    return ok;
  }

  /* ============== 12. Provincial Region Picker (MG.renderRegionPicker) ============== */

  const REGION_GROUPS = [
    {
      name: '华北',
      mainland: true,
      items: [
        { code: '110000', name: '北京市', short: '北京' },
        { code: '120000', name: '天津市', short: '天津' },
        { code: '130000', name: '河北省', short: '河北' },
        { code: '140000', name: '山西省', short: '山西' },
        { code: '150000', name: '内蒙古', short: '内蒙古' }
      ]
    },
    {
      name: '东北',
      mainland: true,
      items: [
        { code: '210000', name: '辽宁省', short: '辽宁' },
        { code: '220000', name: '吉林省', short: '吉林' },
        { code: '230000', name: '黑龙江省', short: '黑龙江' }
      ]
    },
    {
      name: '华东',
      mainland: true,
      items: [
        { code: '310000', name: '上海市', short: '上海' },
        { code: '320000', name: '江苏省', short: '江苏' },
        { code: '330000', name: '浙江省', short: '浙江' },
        { code: '340000', name: '安徽省', short: '安徽' },
        { code: '350000', name: '福建省', short: '福建' },
        { code: '360000', name: '江西省', short: '江西' },
        { code: '370000', name: '山东省', short: '山东' }
      ]
    },
    {
      name: '华中',
      mainland: true,
      items: [
        { code: '410000', name: '河南省', short: '河南' },
        { code: '420000', name: '湖北省', short: '湖北' },
        { code: '430000', name: '湖南省', short: '湖南' }
      ]
    },
    {
      name: '华南',
      mainland: true,
      items: [
        { code: '440000', name: '广东省', short: '广东' },
        { code: '450000', name: '广西', short: '广西' },
        { code: '460000', name: '海南省', short: '海南' }
      ]
    },
    {
      name: '西南',
      mainland: true,
      items: [
        { code: '500000', name: '重庆市', short: '重庆' },
        { code: '510000', name: '四川省', short: '四川' },
        { code: '520000', name: '贵州省', short: '贵州' },
        { code: '530000', name: '云南省', short: '云南' },
        { code: '540000', name: '西藏', short: '西藏' }
      ]
    },
    {
      name: '西北',
      mainland: true,
      items: [
        { code: '610000', name: '陕西省', short: '陕西' },
        { code: '620000', name: '甘肃省', short: '甘肃' },
        { code: '630000', name: '青海省', short: '青海' },
        { code: '640000', name: '宁夏', short: '宁夏' },
        { code: '650000', name: '新疆', short: '新疆' }
      ]
    },
    {
      name: '港澳台',
      mainland: false,
      items: [
        { code: '710000', name: '台湾省', short: '台湾' },
        { code: '810000', name: '香港特别行政区', short: '香港' },
        { code: '820000', name: '澳门特别行政区', short: '澳门' }
      ]
    }
  ];

  function parseCodeList(val) {
    if (Array.isArray(val)) return val.map(v => String(v).trim()).filter(Boolean);
    if (typeof val === 'string') return val.trim().split(/[\s,]+/).filter(Boolean);
    return [];
  }

  function matchProvinceCode(groups, hint) {
    if (!hint) return null;
    const text = String(hint).trim();
    if (!text) return null;
    for (let g = 0; g < groups.length; g++) {
      const items = groups[g].items;
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        if (text === it.code || text.includes(it.name) || (it.short && text.includes(it.short))) {
          return it.code;
        }
      }
    }
    return null;
  }

  function renderRegionPicker(container, opts) {
    if (!hasDoc()) return null;
    const host = typeof container === 'string' ? document.querySelector(container) : container;
    if (!host) return null;

    const o = opts || {};
    const groups = Array.isArray(o.groups) && o.groups.length ? o.groups : REGION_GROUPS;
    const allItems = [];
    const codeToItem = Object.create(null);
    const mainlandCodes = [];

    groups.forEach(g => {
      g.items.forEach(it => {
        allItems.push(it);
        codeToItem[it.code] = it;
        if (g.mainland !== false) mainlandCodes.push(it.code);
      });
    });

    const selectedSet = new Set(parseCodeList(o.selected).filter(c => !!codeToItem[c]));
    let clientCode = matchProvinceCode(groups, o.clientProvince);
    const collapsible = !!o.collapsible;
    let panelOpen = !collapsible;

    host.innerHTML = '';
    const rootEl = document.createElement('div');
    rootEl.className = 'mg-region-picker';

    const summaryEl = document.createElement('div');
    summaryEl.className = 'mg-region-summary' + (collapsible ? ' is-collapsible' : '');
    if (collapsible) {
      summaryEl.setAttribute('role', 'button');
      summaryEl.setAttribute('tabindex', '0');
    }
    rootEl.appendChild(summaryEl);

    const panelEl = document.createElement('div');
    panelEl.className = 'mg-region-panel';
    panelEl.hidden = !panelOpen;
    rootEl.appendChild(panelEl);

    // Search + Mainland + Clear toolbar
    const toolbar = document.createElement('div');
    toolbar.className = 'mg-region-toolbar';
    toolbar.innerHTML =
      '<input type="text" class="mg-input mg-region-search" placeholder="搜索省份、大区或编码，如 四川、华东" aria-label="搜索省级地区" />' +
      '<button type="button" class="mg-btn mg-btn-sm mg-btn-secondary" data-act="mainland">全选中国大陆</button>' +
      '<button type="button" class="mg-btn mg-btn-sm mg-btn-ghost" data-act="clear">清空</button>';
    panelEl.appendChild(toolbar);

    // Macro-region quick toggle chips
    const macroBar = document.createElement('div');
    macroBar.className = 'mg-region-macros';
    const macroButtons = new Map();
    groups.forEach(g => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'mg-chip';
      btn.textContent = g.name;
      btn.setAttribute('data-macro', g.name);
      btn.addEventListener('click', () => {
        const codes = g.items.map(i => i.code);
        const allSelected = codes.every(c => selectedSet.has(c));
        codes.forEach(c => {
          if (allSelected) selectedSet.delete(c);
          else selectedSet.add(c);
        });
        syncUI(true);
      });
      macroBar.appendChild(btn);
      macroButtons.set(g.name, { btn, group: g });
    });
    panelEl.appendChild(macroBar);

    // Groups & checkboxes
    const groupsEl = document.createElement('div');
    groupsEl.className = 'mg-region-groups';
    const checkboxMap = new Map();
    const labelMap = new Map();
    const groupNodes = [];

    groups.forEach(g => {
      const gRow = document.createElement('div');
      gRow.className = 'mg-region-group';
      gRow.setAttribute('data-group', g.name);

      const gName = document.createElement('div');
      gName.className = 'mg-region-gname';
      const gBtn = document.createElement('button');
      gBtn.type = 'button';
      gBtn.className = 'mg-region-gbtn';
      gBtn.textContent = g.name;
      gBtn.title = `点击全选/取消「${g.name}」`;
      gBtn.addEventListener('click', () => {
        const codes = g.items.map(i => i.code);
        const allSelected = codes.every(c => selectedSet.has(c));
        codes.forEach(c => {
          if (allSelected) selectedSet.delete(c);
          else selectedSet.add(c);
        });
        syncUI(true);
      });
      gName.appendChild(gBtn);

      const itemsEl = document.createElement('div');
      itemsEl.className = 'mg-region-items';

      g.items.forEach(it => {
        const lbl = document.createElement('label');
        lbl.className = 'mg-region-item';
        lbl.setAttribute('data-code', it.code);
        lbl.setAttribute('data-name', it.name);
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.value = it.code;
        box.checked = selectedSet.has(it.code);
        box.addEventListener('change', () => {
          if (box.checked) selectedSet.add(it.code);
          else selectedSet.delete(it.code);
          syncUI(true);
        });
        const txt = document.createElement('span');
        txt.textContent = it.name;
        lbl.appendChild(box);
        lbl.appendChild(txt);
        itemsEl.appendChild(lbl);
        checkboxMap.set(it.code, box);
        labelMap.set(it.code, lbl);
      });

      gRow.appendChild(gName);
      gRow.appendChild(itemsEl);
      groupsEl.appendChild(gRow);
      groupNodes.push({ row: gRow, btn: gBtn, group: g });
    });

    const emptyEl = document.createElement('div');
    emptyEl.className = 'mg-muted mg-small';
    emptyEl.style.padding = '8px 4px';
    emptyEl.textContent = '没有匹配的省级地区';
    emptyEl.hidden = true;
    groupsEl.appendChild(emptyEl);

    panelEl.appendChild(groupsEl);
    host.appendChild(rootEl);

    const searchInput = toolbar.querySelector('.mg-region-search');
    searchInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') e.preventDefault();
    });
    searchInput.addEventListener('input', () => {
      const q = searchInput.value.replace(/\s+/g, '').toLowerCase();
      let shownGroups = 0;
      groupNodes.forEach(({ row, group }) => {
        const groupHit = !q || group.name.toLowerCase().includes(q);
        let any = false;
        group.items.forEach(it => {
          const hit = groupHit ||
            it.name.toLowerCase().includes(q) ||
            (it.short && it.short.toLowerCase().includes(q)) ||
            it.code.includes(q);
          const lbl = labelMap.get(it.code);
          if (lbl) lbl.hidden = !hit;
          if (hit) any = true;
        });
        row.hidden = !any;
        if (any) shownGroups++;
      });
      emptyEl.hidden = shownGroups > 0;
    });

    toolbar.querySelector('[data-act="mainland"]').addEventListener('click', () => {
      mainlandCodes.forEach(c => selectedSet.add(c));
      syncUI(true);
    });
    toolbar.querySelector('[data-act="clear"]').addEventListener('click', () => {
      selectedSet.clear();
      syncUI(true);
    });

    if (collapsible) {
      const togglePanel = () => {
        panelOpen = !panelOpen;
        panelEl.hidden = !panelOpen;
        summaryEl.setAttribute('aria-expanded', panelOpen ? 'true' : 'false');
        if (panelOpen) searchInput.focus();
      };
      summaryEl.addEventListener('click', togglePanel);
      summaryEl.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          togglePanel();
        }
      });
    }

    function applyClientHighlight() {
      labelMap.forEach((lbl, code) => {
        const isClient = clientCode === code;
        lbl.classList.toggle('is-client', isClient);
        const existing = lbl.querySelector('.mg-region-here');
        if (isClient && !existing) {
          const tag = document.createElement('span');
          tag.className = 'mg-region-here';
          tag.textContent = '当前';
          lbl.appendChild(tag);
        } else if (!isClient && existing) {
          existing.remove();
        }
      });
    }

    function getSelected() {
      return allItems.filter(it => selectedSet.has(it.code)).map(it => it.code);
    }

    function syncUI(notify) {
      checkboxMap.forEach((box, code) => {
        box.checked = selectedSet.has(code);
      });

      groupNodes.forEach(({ btn, group }) => {
        const allIn = group.items.every(it => selectedSet.has(it.code));
        btn.classList.toggle('is-all', allIn);
        const mb = macroButtons.get(group.name);
        if (mb) mb.btn.classList.toggle('is-active', allIn);
      });

      // Render summary chips
      summaryEl.innerHTML = '';
      const selected = getSelected();
      if (!selected.length) {
        const ph = document.createElement('span');
        ph.className = 'mg-muted mg-small';
        ph.textContent = o.emptyText || '尚未选择任何地区';
        summaryEl.appendChild(ph);
      } else if (selected.length === mainlandCodes.length && mainlandCodes.every(c => selectedSet.has(c))) {
        const chip = document.createElement('span');
        chip.className = 'mg-chip is-active';
        chip.textContent = '中国大陆全部 31 省市';
        summaryEl.appendChild(chip);
      } else {
        const maxChips = 10;
        selected.slice(0, maxChips).forEach(code => {
          const it = codeToItem[code];
          const chip = document.createElement('span');
          chip.className = 'mg-chip is-active';
          chip.appendChild(document.createTextNode(it.short || it.name));
          const rm = document.createElement('button');
          rm.type = 'button';
          rm.className = 'mg-chip-remove';
          rm.setAttribute('aria-label', '移除' + it.name);
          rm.textContent = '×';
          rm.addEventListener('click', e => {
            e.stopPropagation();
            selectedSet.delete(code);
            syncUI(true);
          });
          chip.appendChild(rm);
          summaryEl.appendChild(chip);
        });
        if (selected.length > maxChips) {
          const more = document.createElement('span');
          more.className = 'mg-badge is-info';
          more.textContent = `+${selected.length - maxChips} 个`;
          summaryEl.appendChild(more);
        }
      }

      const countEl = document.createElement('span');
      countEl.className = 'mg-region-summary-count';
      countEl.textContent = `已选 ${selected.length} 个` + (collapsible ? (panelOpen ? ' ▴' : ' ▾') : '');
      summaryEl.appendChild(countEl);

      applyClientHighlight();

      if (notify && typeof o.onChange === 'function') {
        o.onChange(selected);
      }
    }

    syncUI(false);

    // Auto-detect client province if public MG_CLIENT_IP is available
    const clientIp = (hasWin() ? window.MG_CLIENT_IP : root.MG_CLIENT_IP) || '';
    if (!clientCode && o.autoDetectClient !== false && clientIp && !isPrivateIp(clientIp)) {
      geo.lookup(clientIp).then(loc => {
        const matched = matchProvinceCode(groups, loc);
        if (matched) {
          clientCode = matched;
          applyClientHighlight();
        }
      });
    }

    return {
      el: rootEl,
      getSelected,
      getValue: () => getSelected().join(' '),
      setSelected(codes) {
        selectedSet.clear();
        parseCodeList(codes).forEach(c => {
          if (codeToItem[c]) selectedSet.add(c);
        });
        syncUI(false);
      },
      setClientProvince(hint) {
        clientCode = matchProvinceCode(groups, hint);
        applyClientHighlight();
      },
      destroy() {
        host.innerHTML = '';
      }
    };
  }

  function statusDot(level, text) {
    const lv = ['ok', 'warn', 'err', 'info'].includes(level) ? level : '';
    const cls = lv ? ' is-' + lv : '';
    return `<span class="mg-ios-status${cls}"><span class="mg-ios-dot${cls}"></span>${esc(text || '')}</span>`;
  }

  /* ============== 13. Export window.MG ============== */

  const MG = {
    version: (hasWin() ? window.MG_VERSION : root.MG_VERSION) || '',
    detectTheme,
    theme: currentTheme,
    color,
    api,
    get: apiGet,
    post: apiPost,
    list,
    esc,
    statusDot,
    modal,
    drawer,
    confirm,
    toast,
    pollJob,
    geo,
    copy,
    fmtDuration,
    fmtTime,
    debounce,
    REGIONS: REGION_GROUPS,
    renderRegionPicker
  };

  if (hasWin()) window.MG = MG;
  if (root && typeof root === 'object') root.MG = MG;
  if (typeof module !== 'undefined' && module.exports) module.exports = MG;

  initThemeWatcher();
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
