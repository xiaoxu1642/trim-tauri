// sub-toast.js —— 独立子窗口轻量提示共用件（审查 L3 2026-10-01 NEW-6 收敛）
//
// 为什么独立成件而不是委托 window.app.toast：功能子窗**不加载 app.js**（刻意设计，
// 见 process-manager-window.js 头注），window.app
// 在子窗不存在。此前三窗各自复制一份本地 toast（NEW-6：重复实现），现收敛到这里，
// 各窗的 toast() 只剩一行薄委托。两种形态：
//   hintLine：写入窗内既有提示行宿主，按 type 染 token 色，5 秒后内容未变则清空
//             （models-window / process-manager-window 范式）；
//   stack   ：.toast-container + .toast 堆叠，按 DEFAULT_AUTO_CLOSE_MS 自动退场（复用 main.css 既有的
//             .toast-container / .toast 件，宿主容器懒创建）。
// 全部 textContent 写入、颜色走 main.css token，与主窗 window.app.toast 口径一致。
// 加载序：本文件必须在各窗主脚本之前（与 ds.js 同层，由三份子窗 HTML 显式挂载；
// 窗口清单以 engine::guard::APP_WINDOWS 的子窗集合为准，不在此点名，防退役窗口腐烂）。
(function () {
  'use strict';

  var TYPE_COLORS = { error: 'var(--danger)', success: 'var(--success)', warning: 'var(--warning)' };

  // F3-L07：stack 形态补同屏上限，口径与主窗 app.js 的 MAX_VISIBLE_TOASTS 一致 ——
  // 子窗原先无上限，一批并行失败会把窗口压成一整列提示。超出的对最旧一条走退场动画。
  var MAX_VISIBLE_TOASTS = 4;
  var EXIT_MS = 300;
  // 与主窗 app.js 的 toast 默认 duration 同口径（P1 门禁 check-css-tokens.mjs 对拍）
  var DEFAULT_AUTO_CLOSE_MS = 3000;
  // 与 main.css 的 --toast-peek/h/gap 同口径
  var TOAST_PEEK = 12;
  var TOAST_H = 54;
  var TOAST_GAP = 4;
  var hintToken = 0;
  var stackToken = 0;

  function reindexToasts(host) {
    // 逐条删选而非 querySelectorAll：子窗桩/真机都不依赖选择器引擎差异
    var cards = [];
    Array.prototype.forEach.call(host.children, function (child) {
      if (child.classList && !child.classList.contains('removing') && child.classList.contains('toast')) cards.push(child);
    });
    var expanded = host.classList.contains('is-expanded');
    // 最新一条在最上（--i=0）：DOM 顺序是从旧到新，索引必须反向赋
    for (var i = 0; i < cards.length; i++) cards[i].style.setProperty('--i', String(cards.length - 1 - i));
    // 宿主高度只按 is-expanded 与条数算；.expanded 单卡只放宽文案，不改绝对定位
    if (!cards.length) {
      host.style.height = '0px';
      return;
    }
    if (expanded) {
      host.style.height = (cards.length * TOAST_H + (cards.length - 1) * TOAST_GAP) + 'px';
    } else {
      host.style.height = (TOAST_H + (cards.length - 1) * TOAST_PEEK) + 'px';
    }
  }

  // 懒创建时只绑一次：宿主被后续 stack 调用复用，不重复注册
  function bindHost(host) {
    host.addEventListener('pointerenter', function () {
      host.classList.add('is-expanded');
      reindexToasts(host);
    });
    host.addEventListener('pointerleave', function () {
      host.classList.remove('is-expanded');
      reindexToasts(host);
    });
    host.addEventListener('click', function (event) {
      var target = event.target;
      if (!target || !target.closest) return;
      // 关闭按钮（当前 subToast 无 close，留判断防将来加）不触发展开
      if (target.closest('.toast-close')) return;
      var toast = target.closest('.toast');
      if (!toast || !host.contains(toast)) return;
      var expanded = toast.classList.toggle('expanded');
      toast.setAttribute('aria-expanded', expanded ? 'true' : 'false');
      reindexToasts(host);
    });
  }

  function retire(el) {
    if (!el || el.classList.contains('removing')) return;
    clearTimeout(el.__trimTimer);
    el.classList.add('removing');
    setTimeout(function () { el.remove(); }, EXIT_MS);
  }

  function trim(host) {
    var alive = [];
    Array.prototype.forEach.call(host.children, function (child) {
      if (!child.classList.contains('removing')) alive.push(child);
    });
    // 退场中的条目不占名额：它们已在动画里、即将离开文档
    for (var i = 0; i < alive.length - MAX_VISIBLE_TOASTS; i++) retire(alive[i]);
  }

  // 提示行形态：宿主元素 id 由调用方给定（各窗 HTML 各有一行专属提示位）。
  // F3-L17：清空只认「文案 + 当轮 token」，同一文案重入会更新 token，旧定时器不误清新提示。
  function hintLine(hostId, type, message) {
    var host = document.getElementById(hostId);
    if (!host) return;
    var token = ++hintToken;
    host.textContent = message || '';
    if (host.dataset) host.dataset.trimSubToastToken = String(token);
    host.style.color = TYPE_COLORS[type] || 'var(--fg-tertiary)';
    if (message) {
      setTimeout(function () {
        if (host.dataset && host.dataset.trimSubToastToken === String(token) && host.textContent === message) {
          host.textContent = '';
        }
      }, 5000);
    }
  }

  // 堆叠形态：宿主容器缺失时懒创建
  function stack(type, message) {
    if (!message) return;
    var host = document.getElementById('subToastHost');
    if (!host) {
      host = document.createElement('div');
      host.id = 'subToastHost';
      host.className = 'toast-container';
      // P3-1（可达性）：运行时创建的提示容器也要能被读屏播报（主窗那份静态容器已有）
      host.setAttribute('role', 'status');
      host.setAttribute('aria-live', 'polite');
      host.setAttribute('aria-atomic', 'false');
      bindHost(host);
      document.body.appendChild(host);
    }
    var existing = null;
    Array.prototype.forEach.call(host.children, function (child) {
      if (!existing && child.dataset && child.dataset.trimSubToastMessage === String(message)) existing = child;
    });
    var token = ++stackToken;
    if (existing) {
      existing.dataset.trimSubToastToken = String(token);
      trim(host);
      reindexToasts(host);
      clearTimeout(existing.__trimTimer);
      existing.__trimTimer = setTimeout(function () {
        if (existing.dataset.trimSubToastToken === String(token)) retire(existing);
      }, DEFAULT_AUTO_CLOSE_MS);
      return;
    }
    var el = document.createElement('div');
    el.className = 'toast ' + (['success', 'error', 'warning', 'info'].indexOf(type) !== -1 ? type : 'info');
    if (el.dataset) {
      el.dataset.trimSubToastMessage = String(message);
      el.dataset.trimSubToastToken = String(token);
      el.setAttribute('aria-expanded', 'false');
    }
    var text = document.createElement('div');
    text.className = 'toast-message';
    text.textContent = String(message);
    el.appendChild(text);
    host.appendChild(el);
    trim(host);
    reindexToasts(host);
    el.__trimTimer = setTimeout(function () {
      if (el.dataset.trimSubToastToken === String(token)) retire(el);
    }, DEFAULT_AUTO_CLOSE_MS);
    // v3.7.0 同口径：悬停暂停退场、移出后续计 —— 读长文案不该被计时器抽走
    el.addEventListener('pointerenter', function () { clearTimeout(el.__trimTimer); });
    el.addEventListener('pointerleave', function () {
      clearTimeout(el.__trimTimer);
      el.__trimTimer = setTimeout(function () { retire(el); }, 1500);
    });
  }

  window.subToast = { hintLine: hintLine, stack: stack };
})();
