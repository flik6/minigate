/* MiniGate Shared UI Primitives (window.MG.ui)
 * Zero-build, lightweight NPM/Tabler-inspired helpers for OpenWrt LuCI views.
 */
(function (root) {
  'use strict';

  var MG = root.MG || (root.MG = {});
  var esc = MG.esc || function (s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  };

  function baseUrl() {
    var base = (typeof window !== 'undefined' && window.MG_BASE)
      || root.MG_BASE
      || '/cgi-bin/luci/admin/services/minigate';
    return String(base).replace(/\/+$/, '');
  }

  function url(subpath) {
    var clean = String(subpath || '').replace(/^\/+/, '');
    return clean ? (baseUrl() + '/' + clean) : baseUrl();
  }

  function toneClass(tone) {
    var t = String(tone || 'muted');
    if (t === 'ok' || t === 'warn' || t === 'err' || t === 'info' || t === 'muted' || t === 'primary' || t === 'accent') {
      return 'is-' + t;
    }
    return 'is-muted';
  }

  function badge(text, tone, opts) {
    opts = opts || {};
    var tc = toneClass(tone);
    var dot = opts.dot ? '<span class="mg-dot ' + tc + '"></span>' : '';
    var title = opts.title ? ' title="' + esc(opts.title) + '"' : '';
    return '<span class="mg-badge ' + tc + '"' + title + '>' + dot + esc(text) + '</span>';
  }

  function tag(text, tone, opts) {
    opts = opts || {};
    var tc = tone ? (' ' + toneClass(tone)) : '';
    var title = opts.title ? ' title="' + esc(opts.title) + '"' : '';
    return '<span class="mg-tag-micro' + tc + '"' + title + '>' + esc(text) + '</span>';
  }

  function empty(title, desc, actionHtml) {
    return '<div class="mg-panel"><div class="mg-empty">'
      + (title ? '<div class="mg-empty-title">' + esc(title) + '</div>' : '')
      + (desc ? '<div class="mg-empty-desc">' + esc(desc) + '</div>' : '')
      + (actionHtml ? '<div class="mg-empty-actions">' + actionHtml + '</div>' : '')
      + '</div></div>';
  }

  function loading(text) {
    return '<div class="mg-panel"><div class="mg-empty">'
      + '<span class="mg-spin"></span>'
      + '<div class="mg-empty-desc">' + esc(text || '正在加载...') + '</div>'
      + '</div></div>';
  }

  function bindTabs(container, attrName, onChange) {
    var el = typeof container === 'string' ? document.querySelector(container) : container;
    if (!el) return function () {};
    var selector = '[' + attrName + ']';
    function activate(val, notify) {
      el.querySelectorAll(selector).forEach(function (btn) {
        var active = btn.getAttribute(attrName) === val;
        btn.classList.toggle('is-active', active);
        if (btn.getAttribute('role') === 'tab') {
          btn.setAttribute('aria-selected', active ? 'true' : 'false');
        }
      });
      if (notify && typeof onChange === 'function') onChange(val);
    }
    el.querySelectorAll(selector).forEach(function (btn) {
      btn.addEventListener('click', function () {
        activate(btn.getAttribute(attrName), true);
      });
    });
    return activate;
  }

  async function copy(text, label) {
    var value = String(text == null ? '' : text);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        var ta = document.createElement('textarea');
        ta.value = value;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      if (MG.toast) MG.toast('ok', label ? ('已复制' + label) : '已复制到剪贴板');
      return true;
    } catch (e) {
      if (MG.toast) MG.toast('err', '复制失败，请手动复制');
      return false;
    }
  }

  MG.ui = {
    url: url,
    badge: badge,
    tag: tag,
    empty: empty,
    loading: loading,
    bindTabs: bindTabs,
    copy: copy
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = MG.ui;
  }
})(typeof window !== 'undefined' ? window : globalThis);
