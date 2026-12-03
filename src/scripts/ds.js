// ds.js - Trim Design-System 高频 API（Badge / Progress / Slider / Tooltip）
// 行为规格参考 shadcn/ui（Radix）源码直译；视觉见 styles/ds.css（Fluent token）。
// Dialog（确认弹窗）的行为层在 modal.js 内实现（B10 焦点陷阱），不经过本文件。
// 零依赖、零框架；window.ds 暴露，任意窗口引入 ds.css + ds.js 即可使用。
(function () {
  'use strict';

  // ---------- ⓪ localStorage 键前缀迁移（winclean-* → trim-*，2026-10-07） ----------
  // 历史前缀来自 Electron 时代的项目名，与现在身份不一致。
  // 成立前提**不是**「ds.js 是全窗最先执行的脚本」（主窗 theme-boot/tauri-api/splash、
  // 三份子窗 tauri-api/window-material 都排在它之前），而是：ds.js 是 4 个窗口都挂的最早
  // 公共件之一，且排在它前面的脚本都不读写 `winclean-` 键（现算该前缀全仓只在本文件出现；
  // splash 用的是 `trim_splash_seen`，不在迁移命名空间内）——仍保证任何业务读写发生前旧值已搬进新键。
  // **无条件覆盖**：用户降级回旧版时旧版
  // 仍读写 winclean- 键，再升级回来那才是最新数据，以旧键为准才不丢尾部写入。
  // 正常单次迁移后旧键已删、后续加载 olds 为空，重复执行是幂等的。
  try {
    const olds = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.indexOf('winclean-') === 0) olds.push(k);
    }
    for (const k of olds) {
      localStorage.setItem('trim-' + k.slice('winclean-'.length), localStorage.getItem(k));
      localStorage.removeItem(k);
    }
  } catch (e) { /* 存储不可用不拦启动 */ }

  const ds = {};

  // reduced-motion 的唯一求值口径：缓存 MediaQueryList **对象**（监听 change 需要同一对象），
  // 每次读它的 .matches 仍是实时值。所有脚本一律走 window.ds.reducedMotion()，
  // 不许各自再写 matchMedia('(prefers-reduced-motion: reduce)')（A3-L06）。
  let reducedMotionMQ = null;
  function reducedMotionQuery() {
    if (!reducedMotionMQ && window.matchMedia) {
      reducedMotionMQ = window.matchMedia('(prefers-reduced-motion: reduce)');
    }
    return reducedMotionMQ;
  }
  function reducedMotion() {
    const mq = reducedMotionQuery();
    return !!(mq && mq.matches);
  }
  function reducedMotionFallback() {
    try {
      return !!window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    } catch (_) {
      return true;
    }
  }

  // 审查 v2-L7：这里曾有**第二张转义表**（`'` → `&#039;`）与下方 ⑩ 唯一真源 `esc()`（`&#39;`）并存——
  // 解码结果相同但 §2 要「一张表」（两份表的下场是改一处漏一处）。ds.js 内部一律走 esc()：
  // 函数声明提升，调用点都在 IIFE 执行完之后，无前向引用问题。

  // ---------- ① Badge ----------
  // 语义类型 → ds.css 变体类；文本经 textContent/转义，防注入。
  // v7-F1b-L03：`dotless` 旋钮已退役——除本文件签名外零调用方，ds.css 也无对应规则。
  const BADGE_VARIANT = {
    ok: 'ok', success: 'ok',
    warn: 'warn', warning: 'warn',
    bad: 'bad', danger: 'bad',
    neutral: 'neutral', accent: 'accent'
  };

  // 徽章 class 组装单一真源：DOM 形态（badge）与 HTML 形态（badgeHtml）共用。
  // 原先两处逐字重复同一串拼接，改变体或 sm 规则要同步改两处、漏一处就漂。
  function badgeClass(type, small) {
    return 'ds-badge ' + (BADGE_VARIANT[type] || 'neutral') + (small ? ' sm' : '');
  }

  function badge(type, text, { title = '', small = false } = {}) {
    const el = document.createElement('span');
    el.className = badgeClass(type, small);
    if (title) el.setAttribute('data-tip', title); // LG-3（2026-09-15）：data-tip 替代原生 title（下方委托收敛；badgeHtml 同款）
    el.textContent = text == null ? '' : String(text);
    return el;
  }

  function badgeHtml(type, text, { title = '', small = false } = {}) {
    const cls = badgeClass(type, small);
    return `<span class="${cls}"${title ? ` data-tip="${escAttr(title)}"` : ''}>${esc(text)}</span>`;
  }

  // ---------- ② Progress ----------
  // 线形：与 main.css .progress-bar/.progress-fill 结构配合，负责钳值与 ARIA 回填。
  function setFill(fillEl, pct) {
    if (!fillEl) return;
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    fillEl.style.width = p + '%';
    const host = fillEl.closest('[role="progressbar"]') || fillEl.parentElement;
    if (host && host.getAttribute('role') === 'progressbar') {
      host.setAttribute('aria-valuenow', String(Math.round(p)));
    }
  }

  // 环形：SVG stroke-dashoffset 实现；返回 { el, set(pct, text?, color?) }。
  // set 的 color 用于阈值变色（如内存占用 ≥70% 琥珀 / ≥90% 红），缺省保持强调色。
  function circle({ size = 56, stroke = 6, label = '进度', className = '' } = {}) {
    const s = Math.max(24, Number(size) || 56);
    const w = Math.max(2, Number(stroke) || 6);
    const r = (s - w) / 2;
    const c = 2 * Math.PI * r;

    const el = document.createElement('div');
    el.className = ('ds-ring ' + className).trim();
    el.style.width = el.style.height = s + 'px';
    el.setAttribute('role', 'progressbar');
    el.setAttribute('aria-label', label);
    el.setAttribute('aria-valuemin', '0');
    el.setAttribute('aria-valuemax', '100');
    el.setAttribute('aria-valuenow', '0');
    el.innerHTML =
      `<svg class="ds-ring-svg" width="${s}" height="${s}" viewBox="0 0 ${s} ${s}" aria-hidden="true">` +
      `<circle class="ds-ring-track" cx="${s / 2}" cy="${s / 2}" r="${r}" style="stroke-width:${w}"></circle>` +
      `<circle class="ds-ring-fill" cx="${s / 2}" cy="${s / 2}" r="${r}" style="stroke-width:${w}"></circle>` +
      `</svg><span class="ds-ring-text">--</span>`;

    const fill = el.querySelector('.ds-ring-fill');
    const text = el.querySelector('.ds-ring-text');
    fill.style.strokeDasharray = `${c} ${c}`;
    fill.style.strokeDashoffset = String(c);

    let value = null;
    return {
      el,
      get value() { return value; },
      set(pct, textOverride, color) {
        const p = Math.max(0, Math.min(100, Number(pct) || 0));
        fill.style.strokeDashoffset = String(c * (1 - p / 100));
        if (color) fill.style.stroke = color; else fill.style.stroke = '';
        el.setAttribute('aria-valuenow', String(Math.round(p)));
        text.textContent = textOverride != null ? String(textOverride) : Math.round(p) + '%';
        value = p;
      }
    };
  }

  // ---------- ③ Slider ----------
  // 维护 --val（轨道填充百分比）与 ARIA；只改样式变量，不干涉业务取值。
  function syncSlider(el) {
    if (!el || el.type !== 'range') return;
    const min = el.min === '' ? 0 : Number(el.min);
    const max = el.max === '' ? 100 : Number(el.max);
    const v = Number(el.value) || 0;
    const span = max - min;
    el.style.setProperty('--val', (span > 0 ? ((v - min) / span) * 100 : 0) + '%');
    el.setAttribute('aria-valuemin', String(min));
    el.setAttribute('aria-valuemax', String(max));
    el.setAttribute('aria-valuenow', String(v));
  }

  // 自动接管规则：仅初始化「裸 range」（无任何 class）——例如背景透明度滑块；
  // 已有专属样式的（fm-slider 等）一律不碰，需要时手动加 .ds-slider 类并调用 sync。
  function initSliders(root) {
    (root || document).querySelectorAll('input[type="range"]').forEach(el => {
      if (el.classList.length > 0 || el.__dsSlider) return;
      el.__dsSlider = true;
      el.classList.add('ds-slider');
      syncSlider(el);
      el.addEventListener('input', () => syncSlider(el));
    });
  }

  // ---------- ⑤ Tooltip（data-tip 委托，替代原生 title 避免双气泡） ----------
  // 用法：<button data-tip="提示文本">…</button>。单例浮层：pointer 延迟 300ms、
  // focus 即时；边界自动上下翻转 + 水平钳制；Esc/滚动/外点即隐。
  const tooltip = { el: null, target: null, timer: null };

  // 只摘本提示写入的描述 ID：aria-describedby 可含多个空格分隔的 ID，目标自带的
  // 其他说明不在此列，切换/关闭时不得整体 removeAttribute 把它们一起带走。
  function stripTooltipDesc(el) {
    if (!el || !el.ownerDocument) return;
    const raw = el.getAttribute('aria-describedby');
    if (!raw || !tooltip.el || !tooltip.el.id) return;
    const ids = raw.split(/\s+/).filter((id) => id && id !== tooltip.el.id);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  }

  function tooltipHide() {
    clearTimeout(tooltip.timer);
    tooltip.timer = null;
    if (tooltip.target) {
      // 目标可能已被重渲染或移出 DOM（无文档时）：摘引用照常收尾，不悬着旧 target。
      stripTooltipDesc(tooltip.target);
      tooltip.target = null;
    }
    if (tooltip.el) tooltip.el.classList.remove('on');
  }

  function tooltipShow(target) {
    const text = target.getAttribute('data-tip');
    if (!text) return;
    // 播放前复检：focusin 同步触发时目标可能已被重渲染/移除（此时旧定时器才轮到它执行，
    // 或目标节点已不在文档）。复检不过就只收尾，不写 getter、不碰浮层几何。
    if (!target.ownerDocument || !target.isConnected) { tooltipHide(); return; }
    if (!tooltip.el) {
      tooltip.el = document.createElement('div');
      tooltip.el.className = 'ds-tooltip';
      tooltip.el.setAttribute('role', 'tooltip');
      document.body.appendChild(tooltip.el);
    }
    // 切换目标前先摘旧目标上由本提示写入的描述 ID（目标自带的其他说明保持原样）：
    // tooltipHide 已在旧目标被替换时处理过，这里兜住「同目标重复 show」之外的残留路径。
    if (tooltip.target && tooltip.target !== target) stripTooltipDesc(tooltip.target);
    tooltip.target = target;
    tooltip.el.id = tooltip.el.id || 'dsTooltipId';
    // 写入新目标时合并目标自带的描述，不整体覆盖：B 原有 aria-describedby 要保持。
    const own = target.getAttribute('aria-describedby');
    target.setAttribute('aria-describedby', (own ? own + ' ' : '') + tooltip.el.id);
    tooltip.el.textContent = text;
    const r = target.getBoundingClientRect();
    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    tooltip.el.classList.add('on');
    const tw = tooltip.el.offsetWidth;
    const th = tooltip.el.offsetHeight;
    let left = r.left + r.width / 2 - tw / 2;
    left = Math.max(8, Math.min(left, vw - tw - 8));
    let top = r.top - th - 8;                 // 默认在上方
    if (top < 8) top = r.bottom + 8;          // 上方放不下 → 翻到下方
    if (top + th > vh - 8) top = Math.max(8, vh - th - 8);
    tooltip.el.style.left = left + 'px';
    tooltip.el.style.top = top + 'px';
  }

  function tooltipSchedule(target) {
    clearTimeout(tooltip.timer);
    tooltip.timer = setTimeout(() => {
      tooltip.timer = null;
      // 定时器回调里目标可能已被重渲染或移除：只读复检，失败即收尾，不写 getter。
      if (!target || !target.isConnected || !target.ownerDocument) { tooltipHide(); return; }
      tooltipShow(target);
    }, 300);
  }

  document.addEventListener('pointerover', e => {
    const t = e.target.closest && e.target.closest('[data-tip]');
    if (t && t !== tooltip.target) tooltipSchedule(t);
    else if (!t) tooltipHide();
  });
  document.addEventListener('pointerdown', () => tooltipHide());
  document.addEventListener('focusin', e => {
    const t = e.target.closest && e.target.closest('[data-tip]');
    if (t) tooltipShow(t);                    // 键盘聚焦即时显示（无延迟）
  });
  document.addEventListener('focusout', () => tooltipHide());
  window.addEventListener('scroll', () => tooltipHide(), true);
  document.addEventListener('keydown', e => { if (e.key === 'Escape') tooltipHide(); });

  // ---------- ⑥ DropdownMenu ----------
  // ds.menu({ trigger, items, onSelect, align }) → { open, close, destroy }
  // items: [{ label, value, danger?, disabled? }]；键盘：↑↓/Home/End 移动、Enter 确认、
  // Esc/Tab/外点关闭并还焦点；ARIA：menu/menuitem + aria-expanded/haspopup。
  function menu({ trigger, items, onSelect, align = 'start' } = {}) {
    let pop = null;
    let current = [];
    // trigger 缺失（页面无此元素）时返回空实现，保证调用方无需判空
    if (!trigger) {
      return { open() {}, close() {}, destroy() {}, get isOpen() { return false; } };
    }

    function close() {
      if (!pop) return;
      pop.remove();
      pop = null;
      trigger.setAttribute('aria-expanded', 'false');
      document.removeEventListener('pointerdown', onDocDown, true);
      document.removeEventListener('keydown', onKey, true);
      if (trigger instanceof HTMLElement) trigger.focus();
    }
    function onDocDown(e) {
      if (pop && !pop.contains(e.target) && e.target !== trigger && !trigger.contains(e.target)) close();
    }
    function choose(it) {
      close();
      if (typeof onSelect === 'function') onSelect(it.value, it);
    }
    function focusAt(idx) {
      const els = pop ? Array.from(pop.querySelectorAll('.ds-menu-item:not([aria-disabled="true"])')) : [];
      if (!els.length) return;
      const i = (idx + els.length) % els.length;
      els[i].focus();
    }
    function onKey(e) {
      if (!pop) return;
      const els = Array.from(pop.querySelectorAll('.ds-menu-item:not([aria-disabled="true"])'));
      const idx = els.indexOf(document.activeElement);
      if (e.key === 'Escape') { e.stopPropagation(); close(); }
      else if (e.key === 'ArrowDown') { e.preventDefault(); focusAt(idx + 1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); focusAt(idx - 1); }
      else if (e.key === 'Home') { e.preventDefault(); focusAt(0); }
      else if (e.key === 'End') { e.preventDefault(); focusAt(els.length - 1); }
      else if (e.key === 'Tab') { close(); }
    }

    function open() {
      if (pop) { close(); return; }
      current = Array.isArray(items) ? items : [];
      pop = document.createElement('div');
      pop.className = 'ds-menu';
      pop.setAttribute('role', 'menu');
      pop.innerHTML = current.map((it, i) => `
        <button type="button" class="ds-menu-item${it.danger ? ' danger' : ''}"
          role="menuitem" ${it.disabled ? 'aria-disabled="true"' : ''}
          data-menu-index="${i}">${esc(it.label)}</button>`).join('');
      document.body.appendChild(pop);
      const r = trigger.getBoundingClientRect();
      const vw = document.documentElement.clientWidth;
      const vh = document.documentElement.clientHeight;
      const pw = pop.offsetWidth;
      const ph = pop.offsetHeight;
      let left = align === 'end' ? r.right - pw : r.left;
      left = Math.max(8, Math.min(left, vw - pw - 8));
      let top = r.bottom + 6;
      if (top + ph > vh - 8) top = Math.max(8, r.top - ph - 6);
      pop.style.left = left + 'px';
      pop.style.top = top + 'px';
      trigger.setAttribute('aria-expanded', 'true');
      pop.addEventListener('click', e => {
        const btn = e.target.closest('.ds-menu-item');
        if (!btn || btn.getAttribute('aria-disabled') === 'true') return;
        /* 审查 F1b-L02：按 DOM 生成时的下标回填，而不是按 value 反查——
           调用方允许省略 value，反查时缺省值/重复值都会选错第一项。 */
        const it = current[Number(btn.dataset.menuIndex)];
        if (it) choose(it);
      });
      document.addEventListener('pointerdown', onDocDown, true);
      document.addEventListener('keydown', onKey, true);
      focusAt(0);
    }

    trigger.setAttribute('aria-haspopup', 'menu');
    trigger.setAttribute('aria-expanded', 'false');
    trigger.addEventListener('click', open);
    return {
      open,
      close,
      destroy() { close(); trigger.removeEventListener('click', open); },
      get isOpen() { return !!pop; }
    };
  }

  // ---------- ⑦ Skeleton（加载骨架） ----------
  // ds.skeletonRows(n)：列表型骨架（方图标 + 双行文字条），扫描/加载期间占位。
  function skeletonRows(n = 5) {
    const count = Math.max(1, Math.min(20, Number(n) || 5));
    let html = '<div class="ds-skeleton" aria-hidden="true">';
    for (let i = 0; i < count; i++) {
      const w = [92, 76, 84, 68, 88][i % 5];
      html += `<div class="ds-skeleton-row">
        <span class="ds-skeleton-block icon"></span>
        <span class="ds-skeleton-block line" style="width:${w}%"></span>
        <span class="ds-skeleton-block line short" style="width:12%"></span>
      </div>`;
    }
    return html + '</div>';
  }

  // ---------- ⑧ Accordion（为既有「collapsed class」折叠补 ARIA） ----------
  // 不改视觉逻辑，只同步 aria-expanded / aria-hidden；调用方仍用原来的 class 切换。
  function accordionEnhance(toggle, panel, { collapsedClass = 'collapsed' } = {}) {
    if (!toggle || !panel) return;
    const panelId = panel.id || 'ds-panel-' + Math.random().toString(36).slice(2, 7);
    panel.id = panelId;
    toggle.setAttribute('aria-controls', panelId);
    const sync = () => {
      const collapsed = panel.classList.contains(collapsedClass) || panel.style.display === 'none';
      toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      panel.setAttribute('aria-hidden', collapsed ? 'true' : 'false');
    };
    toggle.addEventListener('click', () => setTimeout(sync, 0));
    sync();
  }

  // ---------- ⑨ focusTrap（弹出层统一焦点管理） ----------
  // modal.js 与各自定义弹窗共用：打开时移焦点入容器（initialFocus 选择器优先），
  // Tab 循环限制在容器内，release() 时归还焦点。
  // 事件挂 **document** 而非容器（v7-F1b-M01）：focusin/keydown 只从被聚焦元素向上冒泡，容器不是
  // 「容器外那个元素」的祖先 ⇒ 容器级 onFocusIn 的 contains() 恒真、外逃拉回是恒不生效的 no-op，
  // 焦点一离开容器 Tab 圈闭也同时失效。挂 document 后叠窗（详情弹窗+高危确认框）会互抢焦点，
  // 故用活动栈只认最上层那一个。
  const activeTraps = [];
  function focusTrap(container, { initialFocus = null, active = true } = {}) {
    if (!container) return { release() {} };
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const handle = { release: null };
    const isTop = () => activeTraps[activeTraps.length - 1] === handle;
    function focusables() {
      // 弹窗链路存在 fixed 定位，offsetParent 不可靠，用 getClientRects 判可见
      return Array.from(container.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
      )).filter(n => !n.disabled && n.getClientRects().length > 0);
    }
    function onFocusIn() {
      if (!isTop()) return;
      if (!container.contains(document.activeElement)) {
        const target = focusables()[0];
        if (target) target.focus();
      }
    }
    function onKey(e) {
      if (!isTop()) return;
      if (e.key !== 'Tab') return;
      const f = focusables();
      if (!f.length) return;
      const first = f[0];
      const last = f[f.length - 1];
      const cur = document.activeElement;
      if (e.shiftKey && (cur === first || !container.contains(cur))) { last.focus(); e.preventDefault(); }
      else if (!e.shiftKey && (cur === last || !container.contains(cur))) { first.focus(); e.preventDefault(); }
    }
    function initial() {
      const target = (initialFocus && container.querySelector(initialFocus)) || focusables()[0];
      if (target instanceof HTMLElement) target.focus();
    }
    function release() {
      document.removeEventListener('focusin', onFocusIn);
      document.removeEventListener('keydown', onKey);
      const at = activeTraps.indexOf(handle);
      if (at >= 0) activeTraps.splice(at, 1);
      // ⚠️ 焦点归还判据（审查 M-14，2026-10-03 L4 修订）：
      //
      // 「焦点被劫持」只应指一种状态：容器**还开着**（仍在文档里），而用户已经把
      // 焦点点到/移到了容器之外 —— 此时抢回焦点才会制造干扰。其余形态都该归还：
      // 容器已从文档移除（backdrop.remove() 后 activeElement 按规范回落 body）或
      // 聚焦元素被隐藏（display:none 同样回落 body），这个 body 是**瞬时态**，不是
      // 「用户点了别处」；activeElement 为 null 亦同理。
      //
      // 2026-10-03 上一版把「!cur || cur === body」也判成劫持，导致 close() 里
      // 「先 remove 后 release」的固定顺序下归还路径整体死亡（回归，M-14）。
      // 曾据此防的「高危确认框一闪而过」真实根因是 optimizer.js 连续弹确认框时
      // 相邻两帧互抢焦点，已在同批「合并成一次弹框」根治（optimizer.js 确认执行
      // 处注释）；叠层确认场景归还目标在仍开着的详情弹窗内，本来就是正确落点。
      const cur = document.activeElement;
      const focusStolenElsewhere = !!cur && cur !== document.body
        && !container.contains(cur) && container.isConnected;
      if (prevFocus && prevFocus.isConnected && !focusStolenElsewhere) {
        prevFocus.focus();
      }
    }
    if (active) {
      activeTraps.push(handle);
      document.addEventListener('focusin', onFocusIn);
      document.addEventListener('keydown', onKey);
      initial();
    }
    handle.release = release;
    return handle;
  }

  // ---------- ⑩ 横向滚动容器滚轮映射 ----------
  // 需求：横向滚动条容器内，滚轮向下 = 内容向左滚（露出右侧），滚轮向上 = 向右滚。
  // 仅当元素实际横向可滚时才拦截 wheel（否则放行页面竖向滚动）。
  function hWheel(el) {
    if (!el || el.__dsHWheel) return el;
    el.__dsHWheel = true;
    el.addEventListener('wheel', e => {
      if (el.scrollWidth <= el.clientWidth + 1) return;
      const delta = Math.abs(e.deltaY) >= Math.abs(e.deltaX) ? e.deltaY : e.deltaX;
      if (!delta) return;
      const maxScroll = el.scrollWidth - el.clientWidth;
      const atStart = el.scrollLeft <= 0 && delta < 0;
      const atEnd = el.scrollLeft >= maxScroll - 1 && delta > 0;
      if (atStart || atEnd) return;
      e.preventDefault();
      el.scrollLeft += delta;
    }, { passive: false });
    return el;
  }
  // 自动接管：.filter-tabs--scroll（分段栏横向滚动变体）与显式标注的 .ds-hwheel
  function hWheelAll(root) {
    (root || document).querySelectorAll('.filter-tabs--scroll, .ds-hwheel').forEach(hWheel);
  }

  ds.badge = badge;
  ds.badgeHtml = badgeHtml;
  ds.progress = { setFill, circle };
  ds.slider = { sync: syncSlider, initAll: initSliders };
  ds.menu = menu;
  ds.skeletonRows = skeletonRows;
  ds.accordion = { enhance: accordionEnhance };
  ds.focusTrap = focusTrap;
  ds.hWheel = hWheel;

  // ---------- ⑫ react-select 共用控件层（ds.ui） ----------
  // 薄工厂：DOM 出口返回节点，HTML 出口返回静态标记；两者共用同一取值与状态规则。
  // 只复用既有类（.btn/.field-input/.checkbox/.toggle-switch/.ds-slider），不新增样式。
  // 动态文本一律 textContent 或 esc/escAttr；回调由 DOM 出口直挂，HTML 出口由宿主委托。
  function attr(name, value) {
    return value == null || value === '' ? '' : ` ${name}="${escAttr(value)}"`;
  }
  function boolAttr(name, value) {
    return value ? ` ${name}` : '';
  }
  const BTN_VARIANT = { primary: 1, secondary: 1, warning: 1, danger: 1, accent: 1 };
  function buttonClass(variant, size) {
    const v = BTN_VARIANT[variant] ? variant : 'secondary';
    return 'btn btn-' + v + (size === 'small' ? ' btn-small' : '');
  }
  function button(opts = {}) {
    const el = document.createElement('button');
    el.className = buttonClass(opts.variant, opts.size);
    el.type = opts.type || 'button';
    if (opts.tip) el.setAttribute('data-tip', opts.tip);
    const label = opts.text != null ? String(opts.text) : '';
    if (opts.ariaLabel) el.setAttribute('aria-label', opts.ariaLabel);
    else if (!label && opts.tip) el.setAttribute('aria-label', opts.tip);
    el.textContent = label;
    if (opts.loading || opts.disabled) el.disabled = true;
    if (opts.loading) el.setAttribute('aria-busy', 'true');
    if (typeof opts.onClick === 'function') el.addEventListener('click', opts.onClick);
    return el;
  }
  function buttonHtml(opts = {}) {
    const label = opts.text != null ? String(opts.text) : '';
    const name = opts.ariaLabel || (!label && opts.tip) || '';
    return `<button class="${buttonClass(opts.variant, opts.size)}" type="${escAttr(opts.type || 'button')}"` +
      attr('data-tip', opts.tip) + attr('aria-label', name) +
      boolAttr('disabled', opts.loading || opts.disabled) +
      (opts.loading ? ' aria-busy="true"' : '') + `>${esc(label)}</button>`;
  }
  const INPUT_TYPE = { text: 1, search: 1, password: 1, number: 1 };
  function inputValue(value) {
    return value == null || value === '' ? '' : String(value);
  }
  function input(opts = {}) {
    const el = document.createElement('input');
    el.type = INPUT_TYPE[opts.type] ? opts.type : 'text';
    el.className = 'field-input';
    if (opts.id) el.id = opts.id;
    el.value = inputValue(opts.value);
    if (opts.placeholder != null) el.placeholder = String(opts.placeholder);
    if (opts.ariaLabel) el.setAttribute('aria-label', opts.ariaLabel);
    el.disabled = !!opts.disabled;
    if (typeof opts.onInput === 'function') el.addEventListener('input', opts.onInput);
    if (typeof opts.onChange === 'function') el.addEventListener('change', opts.onChange);
    return el;
  }
  function inputHtml(opts = {}) {
    return `<input class="field-input" type="${INPUT_TYPE[opts.type] ? opts.type : 'text'}"` +
      attr('id', opts.id) + ` value="${escAttr(inputValue(opts.value))}"` +
      attr('placeholder', opts.placeholder) +
      ` aria-label="${escAttr(opts.ariaLabel || '')}"` +
      boolAttr('disabled', opts.disabled) + '>';
  }
  function checkboxState(opts) {
    if (opts.disabled) return { cls: 'disabled', aria: opts.indeterminate ? 'mixed' : (opts.checked ? 'true' : 'false') };
    if (opts.indeterminate) return { cls: 'indeterminate', aria: 'mixed' };
    return { cls: opts.checked ? 'checked' : '', aria: opts.checked ? 'true' : 'false' };
  }
  function checkbox(opts = {}) {
    const el = document.createElement('span');
    const st = checkboxState(opts);
    el.className = ('checkbox ' + st.cls).trim();
    el.setAttribute('role', 'checkbox');
    el.tabIndex = 0;
    el.setAttribute('aria-checked', st.aria);
    if (opts.ariaLabel) el.setAttribute('aria-label', opts.ariaLabel);
    if (opts.disabled) el.setAttribute('aria-disabled', 'true');
    if (opts.text != null) el.textContent = String(opts.text);
    const apply = (ev) => {
      if (opts.disabled) return;
      const mixed = el.classList.contains('indeterminate');
      const next = mixed ? true : !el.classList.contains('checked');
      el.classList.toggle('checked', next);
      el.classList.remove('indeterminate');
      el.setAttribute('aria-checked', next ? 'true' : 'false');
      if (typeof opts.onChange === 'function') opts.onChange(next, ev);
    };
    el.addEventListener('click', apply);
    ds.bindCheckboxKeys(el, '.checkbox');
    return el;
  }
  function checkboxHtml(opts = {}) {
    const st = checkboxState(opts);
    const label = opts.text != null ? String(opts.text) : '';
    return `<span class="checkbox ${st.cls}" role="checkbox" tabindex="0" aria-checked="${st.aria}"` +
      boolAttr('aria-disabled', opts.disabled) + attr('aria-label', opts.ariaLabel) +
      `>${esc(label)}</span>`;
  }
  function radio(opts = {}) {
    const el = document.createElement('input');
    el.type = 'radio';
    if (opts.name) el.name = opts.name;
    if (opts.value != null) el.value = String(opts.value);
    el.checked = !!opts.checked;
    el.disabled = !!opts.disabled;
    if (opts.id) el.id = opts.id;
    if (opts.ariaLabel) el.setAttribute('aria-label', opts.ariaLabel);
    if (typeof opts.onChange === 'function') el.addEventListener('change', opts.onChange);
    return el;
  }
  function radioGroup(opts = {}) {
    const el = document.createElement('div');
    el.setAttribute('role', 'radiogroup');
    if (opts.name) el.setAttribute('aria-label', opts.ariaLabel || opts.name);
    const name = opts.name || 'ds-radio-' + Math.random().toString(36).slice(2, 8);
    (opts.options || []).forEach((o, i) => {
      const label = document.createElement('label');
      const r = radio({ name, value: o.value, checked: o.value === opts.value, disabled: o.disabled,
        ariaLabel: o.ariaLabel, onChange: opts.onChange });
      if (o.id) r.id = o.id;
      label.appendChild(r);
      const text = document.createElement('span');
      text.textContent = o.label != null ? String(o.label) : String(o.value);
      label.appendChild(text);
      el.appendChild(label);
    });
    return el;
  }
  function toggleSwitch(opts = {}) {
    const label = document.createElement('label');
    label.className = 'toggle-switch';
    if (opts.ariaLabel) label.setAttribute('aria-label', opts.ariaLabel);
    const inputEl = document.createElement('input');
    inputEl.type = 'checkbox';
    inputEl.checked = !!opts.checked;
    inputEl.disabled = !!opts.disabled;
    if (opts.name) inputEl.name = opts.name;
    const track = document.createElement('span');
    track.className = 'toggle-track';
    label.appendChild(inputEl);
    label.appendChild(track);
    if (typeof opts.onChange === 'function') {
      inputEl.addEventListener('change', () => opts.onChange(inputEl.checked));
    }
    return label;
  }
  function select(opts = {}) {
    const el = document.createElement('select');
    el.className = 'field-input';
    if (opts.id) el.id = opts.id;
    if (opts.ariaLabel) el.setAttribute('aria-label', opts.ariaLabel);
    el.disabled = !!opts.disabled;
    if (opts.placeholder) {
      const ph = document.createElement('option');
      ph.value = '';
      ph.disabled = true;
      ph.hidden = true;
      ph.textContent = String(opts.placeholder);
      el.appendChild(ph);
    }
    (opts.options || []).forEach((o) => {
      const op = document.createElement('option');
      op.value = String(o.value);
      op.textContent = o.label != null ? String(o.label) : String(o.value);
      op.disabled = !!o.disabled;
      el.appendChild(op);
    });
    if (opts.value != null) el.value = String(opts.value);
    else if (opts.placeholder) el.value = '';
    if (typeof opts.onChange === 'function') el.addEventListener('change', opts.onChange);
    return el;
  }
  function slider(opts = {}) {
    const el = document.createElement('input');
    el.type = 'range';
    el.className = 'ds-slider';
    const min = Number(opts.min);
    const max = Number(opts.max);
    if (Number.isFinite(min)) el.min = String(min);
    if (Number.isFinite(max)) el.max = String(max);
    if (opts.step != null) el.step = String(opts.step);
    el.value = String(opts.value != null ? opts.value : 0);
    el.disabled = !!opts.disabled;
    if (opts.ariaLabel) el.setAttribute('aria-label', opts.ariaLabel);
    syncSlider(el);
    el.addEventListener('input', () => syncSlider(el));
    if (typeof opts.onInput === 'function') el.addEventListener('input', opts.onInput);
    if (typeof opts.onChange === 'function') el.addEventListener('change', opts.onChange);
    return el;
  }
  const MSG_TYPE = { success: 1, warning: 1, info: 1, error: 1 };
  function message(opts = {}) {
    const type = MSG_TYPE[opts.type] ? opts.type : 'info';
    const text = opts.text == null ? '' : String(opts.text);
    if (!text) return;
    if (window.app && typeof window.app.toast === 'function') {
      window.app.toast(type, text);
    } else if (window.subToast && typeof window.subToast.stack === 'function') {
      window.subToast.stack(type, text);
    }
  }
  ds.ui = {
    button, buttonHtml, input, inputHtml, checkbox, checkboxHtml,
    radio, radioGroup, switch: toggleSwitch, select, slider, message
  };

  // ---------- ⑩ 转义与字节格式化的唯一真源（审查 M18） ----------
  // 全仓曾有 32 个本地 escape/escapeAttr、7 份字节格式化、7 份 toast —— 两派编码
  // （`&#39;` 与 `&#039;`）并存，其中 5 个 escapeAttr 连单引号都不转义。
  // 新代码一律用这三个；本地那份只作历史存量，不再扩散。
  const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (m) => ESC_MAP[m]);
  }
  // 属性位专用：与 esc 同一套字符集（含单引号），因为「哪个引号包属性」是调用方决定的，
  // 只按当前写法转一半等于把另一半留给下一次改动踩雷。
  function escAttr(s) {
    return esc(s);
  }
  // 字节数唯一真源（v6-K14）：1024 进制 B/KB/MB/GB/TB；B/KB 取整、MB 起 1 位；
  // 非有限值与 ≤0 走 opts.zero（缺省 '0 B'，卸载域用 '—'）。
  // 各页只许薄封装（`fmtBytes = ds.fmtBytes`）或带 opts 的调用——cleanup/finder 的
  // formatSize、overview/memoryclean/processes/updater-ui 的本地同名函数都已是薄封装。
  function fmtBytes(bytes, opts) {
    const n = Number(bytes);
    const zero = (opts && opts.zero !== undefined) ? opts.zero : '0 B';
    if (!Number.isFinite(n) || n <= 0) return zero;
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0, v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    const dp = i <= 1 ? 0 : 1;
    // 档位按「原值 < 1024」决定、显示值却还要再取整/留一位小数 ⇒ 1023.5~1024 这一段会让
    // KB 档显示成 1024（MB 档同理显示成 1024.0）；显示值越界时单位跟着进一档（v7-F1b-M04）。
    const shown = Number(v.toFixed(dp));
    if (shown >= 1024 && i < units.length - 1) {
      const ni = i + 1, nv = shown / 1024, nd = ni <= 1 ? 0 : 1;
      return (nd === 0 ? String(Math.round(nv)) : nv.toFixed(nd)) + ' ' + units[ni];
    }
    return (dp === 0 ? String(Math.round(v)) : v.toFixed(dp)) + ' ' + units[i];
  }
  // 速率（v6-K14）：与 fmtBytes 同真源同精度，只加 '/s'。realtime/netspeed/updater 的
  // 本地速率实现已收编到这里——此前三份各自定义小数位与单位上限，同一数字三处不同样子。
  function fmtRate(bytesPerSec) {
    return fmtBytes(bytesPerSec) + '/s';
  }
  ds.esc = esc;
  ds.escAttr = escAttr;
  ds.fmtBytes = fmtBytes;
  ds.fmtRate = fmtRate;

  // ---------- ⑪ 全局未处理 rejection 兜底（审查 v2-M22）----------
  // 为什么真源在 ds 而不是 app.js：兜底此前只在 app.js 里有一份，而 **app.js + logger.js
  // 只有主窗 index.html 加载**——三份子窗（models / processManager / residue）一条 rejection
  // 监听都没有，漏 catch 的异步调用在子窗里既不留痕也不报错。§2 已把「子窗必须挂 ds.css +
  // ds.js」钉成硬线，ds.js 因此是唯一能同时到达全部 4 个窗口的落点；再往各窗脚本里各写一份，
  // 等于回到「漏窗」的原点。
  // 落盘路径按窗口分档，两档都走**已有**通道，不开新 IPC：
  //   · 主窗：window.logger.write（logger.js 已在，行为与此前 app.js 那份完全一致）；
  //   · 子窗：window.api.log.write —— log_write 命令体是 guard_readonly 档，guard::APP_WINDOWS 的
  //     4 个 label 全放行，所以子窗写得进去；写失败只能 console，**这里再挂 .catch 兜自己**，
  //     否则兜底本身制造一条新 rejection（自我放大）。
  // 出口：F4a1-M18 起除落盘/console 外也给可见 toast（不再是「只记日志」），
  // 限流思路保留——toast 归 app.toast 的 FIFO 护栏管。
  // 该给用户看错的调用点各自补显式 catch（v2-M22 ① 已逐个补）。
  // 防双写：window.__dsErrGuard 是认领标记，主窗 app.js 见到就不再重复注册
  // ——ds.js 在 index.html 里先于 app.js 加载（§2 的加载序），所以主窗走的就是这一份。
  function describeReason(reason) {
    if (reason && reason.message) return String(reason.message);
    if (typeof reason === 'object' && reason !== null) {
      try { return JSON.stringify(reason); } catch (_) { return String(reason); }
    }
    return String(reason);
  }

  // F1b-01：兜底出口与 ds.ui.message() 同一选择（主窗 app.toast → 子窗 subToast.stack），
  // 复用而不是抄第二份——两处各写一次出口选择，下一次加窗必漏一处。出口未就绪（子窗早期
  // 脚本阶段）时只留 console，不报「无出口」这种用户看不懂的东西。
  function guardToast(text) {
    try { message({ type: 'error', text }); } catch (_) { /* 出口自身抛错：只留 console */ }
  }

  // 日志按宿主分档：主窗 window.logger.write（返回 Promise）、子窗 window.api.log.write
  // （guard_readonly 档，4 个 label 全放行）。同步抛错与异步拒绝各自独立处理，
  // 任一路径失效时其余路径仍执行，兜底失败只留控制台（防兜底自身制造新 rejection）。
  function guardWriteLog(text) {
    try {
      if (window.logger && typeof window.logger.write === 'function') {
        Promise.resolve(window.logger.write('error', text)).catch(() => {});
        return;
      }
      if (window.api && window.api.log && typeof window.api.log.write === 'function') {
        Promise.resolve(window.api.log.write('error', text)).catch(() => {});
      }
    } catch (_) { /* 写日志路径自身抛错：console 已留痕 */ }
  }

  function installErrorGuard() {
    if (window.__dsErrGuard) return;               // 已有兜底（理论上不会发生，防重入）
    window.__dsErrGuard = true;
    window.addEventListener('unhandledrejection', (event) => {
      const text = describeReason(event && event.reason);
      console.error('[Trim] 未处理的 Promise 拒绝:', event && event.reason);
      // 一条异常最多一次可见提示 + 一条应用日志；提示/日志各自独立兜底，互不拖累。
      guardToast('发生未处理的错误，请重试');
      guardWriteLog('未处理的 Promise 拒绝: ' + text);
    });
  }

  installErrorGuard();
  ds.installErrorGuard = installErrorGuard;         // 供未来新增窗口显式调用（幂等）

  // 自动初始化（裸 range 接管 + 横向滚动容器滚轮映射）
  const boot = () => { initSliders(document); hWheelAll(document); };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }

  // 玻璃磨砂上限（GLASS_MAX_BLUR_PX）已随表面实色化退役（方案 v1.6 §6.2）；
  // 壁纸层模糊（设置页那条「背景模糊度」滑块 → --bg-blur）的真源收在这里：
  // theme.js 启动期要按存好的百分比算 px，pathbinding.js 设置页拖动时也算同一个值，
  // 两处各写一个数字必然漂移。
  ds.WALLPAPER_MAX_BLUR_PX = 20;

  // 首次启动（localStorage 里根本没这个键）的外观默认值。判据一律是「键不存在」而不是
  // 「值为空」——用户显式选了「无背景」会存 ''、拖到 0% 会存 0，那些都是选择而不是缺省。
  ds.DEFAULT_PRESET_BG = 'wp-doll';
  ds.DEFAULT_WALLPAPER_BLUR = 20;

  // M-4（2026-10-03 L3）：把实时求值的 reducedMotion 挂到 window.ds。
  // 背景：CSS 的 prefers-reduced-motion 通配归零只影响 CSS animation，管不到 JS 传进
  // WAAPI/scrollIntoView 的选项；各文件此前各写各的 matchMedia 求值。挂到 ds 后，
  // 新交互统一走 window.ds.reducedMotion()（AGENTS §2「新交互先查 ds 有没有现成件」）。
  ds.reducedMotion = reducedMotion;
  ds.reducedMotionQuery = reducedMotionQuery;
  ds.reducedMotionFallback = reducedMotionFallback;

  // ---------- ⑫ 列表逐项滑入（2026-11-12 用户点名）----------
  // 「软件卸载 / 系统维护 / 启动项管理 / 网络检测」四张列表统一走这一件：从右向左
  // 逐项滑入（动画本体取用户给的参考代码 —— 时长/曲线/fill 与起点位移，见 main.css
  // 的 `ds-slide-in` 关键帧；这里只负责按渲染顺序排延迟）。
  //
  // 为什么是 JS 而不是纯 CSS 的 :nth-child：列表由 innerHTML 整块重建，条目数从 6 到
  // 200 不等，写死 nth-child 既会漏项，也会在「只改一项状态」的局部重绘里重播整套动画。
  // 这里用内联 animation-delay 按**渲染顺序**排延迟，并给容器打一次记号 —— 同一个容器
  // 的后续重渲染（勾选、执行中、进度回填）不再重播，只有进入页面或用户主动重扫时
  // 才由调用方清掉记号重新播放。
  //
  // 降级：RM 下不挂任何动画（不靠「时长 0」糊过去——冻结帧会让条目停在 from 态的位移上）。
  const SLIDE_STEP_MS = 50;
  // 尾部封顶：再往后延迟会排到十几秒，用户会以为页面卡死；档位压到个位数，最迟一档仍在半秒内起播。
  const SLIDE_CAP = 8;

  // 动画结束后摘类：参考代码用 `both`，末帧 `transform: translateX(0)` 会一直挂住，
  // 把 .row-card:hover 的 translateY(-4px) 压死（列表项悬停不再上浮）。摘类后元素回到
  // 自己的默认/hover 态，视觉上等价，但动画本体与用户给的参考代码逐字一致。
  function clearSlideOnEnd(n) {
    if (n.dataset.dsSlideBound === '1') return;
    n.dataset.dsSlideBound = '1';
    n.addEventListener('animationend', (e) => {
      if (e.animationName !== 'ds-slide-in') return;
      n.classList.remove('ds-slide-in');
      n.style.animationDelay = '';
    });
  }
  function slideInList(host, selector, { force = false } = {}) {
    if (!host) return;
    if (host.dataset.dsSlid === '1' && !force) return;
    const nodes = Array.from(host.querySelectorAll(selector));
    if (!nodes.length) return;
    if (reducedMotion()) {
      // RM：清掉可能残留的内联延迟与类名，条目保持默认可见态
      for (const n of nodes) {
        n.classList.remove('ds-slide-in');
        n.style.animationDelay = '';
      }
      host.dataset.dsSlid = '1';
      return;
    }
    // 摘类整组做，只支付一次回流：逐项读 offsetWidth 是写后读，每条都要把上一条的
    // 类变更布局掉（长列表实测：整页同步布局近百毫秒）。首渲染没有旧类，一次都不用读。
    let hadSlide = false;
    for (const n of nodes) {
      clearSlideOnEnd(n);
      if (n.classList.contains('ds-slide-in')) hadSlide = true;
      n.classList.remove('ds-slide-in');
    }
    if (hadSlide) void host.offsetWidth;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      n.style.animationDelay = (i < SLIDE_CAP ? i * SLIDE_STEP_MS : SLIDE_CAP * SLIDE_STEP_MS) + 'ms';
      n.classList.add('ds-slide-in');
    }
    host.dataset.dsSlid = '1';
  }
  ds.slideInList = slideInList;

  /**
   * C-W3 / A3-L02：分段栏键盘与 ARIA 桩。
   * 调用形态：ds.bindTablist(nav, { panelSelector: '[data-tab-panel]' })。
   * tab 必须有 id，静态 tab 在 HTML 补 aria-controls；panelSelector 缺省为空时
   * 只做 roving tabindex、方向键与 aria-selected 同步，panel 状态仍归页面主控。
   */
  function bindTablist(nav, { panelSelector } = {}) {
    if (!nav) return;
    if (nav.__dsTablist) return;
    nav.__dsTablist = true;
    const tabs = () => Array.from(nav.querySelectorAll('[role="tab"]'));
    const panels = () => {
      if (!panelSelector) return [];
      return Array.from(document.querySelectorAll(panelSelector)).filter(p => p.id);
    };
    const select = (tab, focus) => {
      if (!tab) return;
      tabs().forEach(t => {
        const on = t === tab;
        t.classList.toggle('active', on);
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.tabIndex = on ? 0 : -1;
      });
      const targetId = tab.getAttribute('aria-controls');
      panels().forEach(p => {
        const on = !!targetId && p.id === targetId;
        p.classList.toggle('active', on);
        p.setAttribute('aria-hidden', on ? 'false' : 'true');
      });
      if (focus) tab.focus();
    };
    const focusAt = (index) => {
      const items = tabs();
      if (!items.length) return;
      const next = items[(index + items.length) % items.length];
      select(next, true);
    };
    nav.addEventListener('keydown', (e) => {
      const items = tabs();
      const current = items.indexOf(document.activeElement);
      if (current < 0) return;
      if (e.key === 'ArrowLeft') { e.preventDefault(); focusAt(current - 1); }
      else if (e.key === 'ArrowRight') { e.preventDefault(); focusAt(current + 1); }
      else if (e.key === 'Home') { e.preventDefault(); focusAt(0); }
      else if (e.key === 'End') { e.preventDefault(); focusAt(items.length - 1); }
    });
    nav.addEventListener('click', (e) => {
      const tab = e.target && e.target.closest ? e.target.closest('[role="tab"]') : null;
      if (!tab || !nav.contains(tab)) return;
      select(tab, false);
    });
    tabs().forEach((tab, index) => {
      if (!tab.id) tab.id = 'ds-tab-' + (index + 1);
      tab.tabIndex = tab.classList.contains('active') ? 0 : -1;
      if (!tab.hasAttribute('aria-controls')) tab.setAttribute('aria-controls', tab.id);
    });
    const active = tabs().find(tab => tab.classList.contains('active')) || tabs()[0];
    if (active) select(active, false);
  }
  ds.bindTablist = bindTablist;

  /**
   * P3-1（可达性）：`span/div.checkbox` 伪装控件的键盘激活。
   * 宿主上挂一次即可；Space/Enter 合成一次**真实 click**，复用各页既有的 click 委托
   *（不另写激活逻辑，避免两套判定漂移）。各页勾选框模板仍须自带
   * role="checkbox" tabindex="0" aria-checked（门禁 check-a11y 强制）。
   */
  ds.bindCheckboxKeys = function (host, selector) {
    if (!host) return;
    if (host.__dsCheckboxKeys) return;
    host.__dsCheckboxKeys = true;
    host.addEventListener('keydown', (e) => {
      if (e.key !== ' ' && e.key !== 'Enter') return;
      // F1b-M01：长按 Space/Enter 只触发一次，避免重复翻转。
      if (e.repeat) return;
      const t = e.target && e.target.closest ? e.target.closest(selector) : null;
      if (!t || !host.contains(t)) return;
      e.preventDefault();
      t.click();
    });
  };

    /**
     * C-08（F4b-L06）：async 事件处理器的统一收口（单一真源）。
     *
     * 为什么收在这里：async 事件处理器一旦 reject 就是浮动 Promise —— 用户侧表现为
     * 「点了没反应」，只有一条渲染层未处理拒绝进日志。此前 `optimizer.js` 与 `finder.js`
     * 各写了一份**逐字相同**的 `guardAsync`，改一处就漂一处；两份实现散在业务文件里，
     * 也没有任何门禁看得见「又出现了第三份」。
     *
     * 语义：包装整段 async 处理器 → 捕获 reject → 落 toast + 日志，绝不静默。
     * 与各文件 init 里的 guardBatch（v2-M22）同一口径。
     */
    ds.guardAsync = function (label, handler) {
      return (...args) => {
        Promise.resolve(handler(...args)).catch((e) => {
          const msg = (e && e.message) || e;
          window.app?.toast?.('error', label + '失败: ' + msg);
          window.app?.log?.('error', label + '异常: ' + msg);
        });
      };
    };

  window.ds = ds;
})();
