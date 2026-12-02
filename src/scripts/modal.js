// modal.js - 统一弹窗服务与弹窗 IPC 通道
// 1) IPC 接入：MutationObserver 监听 document.body，任何模块的弹窗（动态增删的 *-backdrop 容器，含由
//    window.modal.create 生成的 #usageBackdrop 使用说明）打开/关闭都自动经 window.api.modal IPC 记录日志，各模块零改造。
// 2) 统一骨架：window.modal.create()/confirm() 生成与「设置 → 安装路径绑定」一致的 usage-backdrop > usage-modal
//    三段式弹窗（header/body/footer），供新弹窗直接复用。
(function () {
  'use strict';

  function escapeHtml(text) { return window.ds.esc(text); }

  // 空状态组件（扫描型页面统一空态视觉）
  // 用法：emptyState({ icon, title, desc, cta: { text, target } })
  // icon: 'search' | 'box' | 'shield' | 'disk'；cta.target 为要触发的按钮 id，
  // 由 app.js 的全局委托点击转发到目标按钮（如 btnScan / btnScanStartup）。
  const EMPTY_ICONS = {
    search: '<path d="M15.5 14h-.79l-.28-.27A6.47 6.47 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z"/>',
    box: '<path d="M20 2H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h4v3l4-3h8c1.1 0 2-.9 2-2V4c0-1.1-.9-2-2-2zm-2 11H6v-2h12v2zm0-4H6V7h12v2z"/>',
    shield: '<path d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z"/>',
    disk: '<path d="M6 2h12c1.1 0 2 .9 2 2v16c0 1.1-.9 2-2 2H6c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2zm6 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12zm0 3a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM6 18v2h2v-2H6zm4 0v2h2v-2h-2z"/>'
  };

  function emptyState({ icon = 'search', title = '', desc = '', cta = null } = {}) {
    const svgPath = EMPTY_ICONS[icon] || EMPTY_ICONS.search;
    return [
      '<div class="empty-state">',
      `<div class="empty-state-icon"><svg viewBox="0 0 24 24" width="28" height="28" fill="currentColor">${svgPath}</svg></div>`,
      title ? `<div class="empty-state-title">${escapeHtml(title)}</div>` : '',
      desc ? `<div class="empty-state-desc">${escapeHtml(desc)}</div>` : '',
      (cta && cta.text)
        ? `<div class="empty-state-cta"><button class="btn btn-primary" type="button" data-empty-cta="${escapeHtml(cta.target || '')}">${escapeHtml(cta.text)}</button></div>`
        : '',
      '</div>'
    ].join('');
  }

  // A1-L07（v7.2 P1）：读取失败与「确实为空」必须外观可分——旧实现全仓只有空态件，失败只能用空态表达；
  // 这里补一个共享的失败态件，由各域复用（role=alert 让读屏也能认领）。
  const ERROR_ICON = '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/>';
  function errorState({ title = '读取失败', desc = '', cta = null } = {}) {
    return [
      '<div class="empty-state empty-state--error" role="alert">',
      `<div class="empty-state-icon"><svg viewBox="0 0 24 24" width="28" height="28" fill="currentColor">${ERROR_ICON}</svg></div>`,
      title ? `<div class="empty-state-title">${escapeHtml(title)}</div>` : '',
      desc ? `<div class="empty-state-desc">${escapeHtml(desc)}</div>` : '',
      (cta && cta.text)
        ? `<div class="empty-state-cta"><button class="btn btn-primary" type="button" data-empty-cta="${escapeHtml(cta.target || '')}">${escapeHtml(cta.text)}</button></div>`
        : '',
      '</div>'
    ].join('');
  }

  // F3-M06：modal:* 在契约层按「动态派发」放行 —— invoke 的 reject 不进同步 catch，每次弹窗开/关各挂一条未捕获
  // Promise；档位一收紧或通道改名，症状是按弹窗次数刷错误日志而非当场暴露。持有返回值显式吞掉（不阻塞弹窗），
  // 计数只有**读得到**才算留痕：首次失败发一条告警，之后只累加、不刷屏。
  var _reportFailures = 0;
  // F4a1-M18：create 抛错时不能静默。主窗由 app.confirm 消费这条记录并 toast；
  // 子窗没有 app.js，直接走 subToast。modal.js 本身不得引用 window.app。
  var _createFailure = null;
  function report(method, info) {
    try {
      var p = window.api?.modal?.[method]?.(info || {});
      if (p && typeof p.catch === 'function') p.catch(function () {
        if (_reportFailures++ !== 0) return; // 只报首次，之后只累加
        var msg = '弹窗开合上报失败（modal:* 通道不可用，后续同类失败只计数）';
        // 子窗不加载 logger.js，退到 console（ds.js 的全局未捕获网仍在）
        if (window.logger?.write) window.logger.write('warn', msg); else console.warn('[Trim] ' + msg);
      });
    } catch (e) { /* 同步失败同样不阻塞弹窗 */ }
  }

  function isModalNode(node) {
    return node.nodeType === 1 && node.classList &&
      Array.from(node.classList).some(c => c.endsWith('backdrop'));
  }

  function infoOf(node) {
    const title = node.querySelector('h2')?.textContent?.trim() || '';
    return { id: node.id || '', title: title.slice(0, 40) };
  }

  // 弹窗 IPC：监听全部弹窗的打开/关闭
  const visible = new WeakSet();
  // F3-L04：create() 出厂的 ctrl 登记表 —— closeAll 据此逐个走各弹窗自己的 close()
  // 终点（escHandler 解绑 / 焦点陷阱释放 / onClose 回调），不再用 display:none 绕行。
  const liveCtrls = new Set();

  function syncNode(node) {
    if (!isModalNode(node)) return;
    const shown = node.style.display !== 'none';
    if (shown && !visible.has(node)) {
      visible.add(node);
      report('open', infoOf(node));
    } else if (!shown && visible.has(node)) {
      visible.delete(node);
      report('close', infoOf(node));
    }
  }

  const observer = new MutationObserver(mutations => {
    for (const m of mutations) {
      if (m.type === 'attributes') {
        syncNode(m.target);
        continue;
      }
      m.addedNodes.forEach(node => syncNode(node));
      m.removedNodes.forEach(node => {
        if (isModalNode(node) && visible.has(node)) {
          visible.delete(node);
          report('close', infoOf(node));
        }
      });
    }
  });

  function startObserver() {
    // P3-4（F3-M02）：必须开 subtree —— 无 subtree 时 attributes 只观察 body 自身，仍存在的静态 display 弹窗（body
    // 的直接子元素）display 切换属**子元素**的属性变更，观察不到；动态 create() 弹窗虽走 childList，仍保留 attributes
    // 路径服务其它静态弹窗。subtree 下全树的 style 变更都会过一遍 syncNode（非 backdrop 节点即时跳过，开销可忽略）。
    observer.observe(document.body, {
      childList: true,
      attributes: true,
      attributeFilter: ['style'],
      subtree: true,
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startObserver);
  } else {
    startObserver();
  }

  // M2（v3.6.5）M2-5：补销毁契约——observer 与 DOMContentLoaded 监听原本没有解绑路径。本模块的 MutationObserver 与
  // 弹窗 open/close 的 IPC 上报在渲染进程整个生命周期内都需要存在（弹窗可在任意时刻打开），静态下不存在「观察器可以
  // 安全摘除」的确定时机；因此只提供 destroy 契约供窗口级回收复用，由调用方按需调用、不在此猜测时机自行调用。重复调用安全。
  function stopObserver() {
    try { observer.disconnect(); } catch (e) { /* 尚未开始观察时断开无副作用 */ }
    document.removeEventListener('DOMContentLoaded', startObserver);
  }

  // 统一弹窗骨架工厂
  // opts: { id, title, bodyHtml, footerHtml, backdropClass, modalClass, bodyClass, footerClass, width,
  //         onRequestClose(reason)->false 可阻止关闭, iconSvg, metaHtml }（v3.2.0 弹窗统一批次：header 左侧可选图标 +
  //         标题下元信息行，供优化中心详情等带徽章头的弹窗复用；iconSvg/metaHtml 为调用方生成的可信 HTML）
  // 返回 { backdrop, modal, body, footer, close(reason) }；关闭时触发 opts.onClose(reason)
  // （未传原因按 'close' 结算，见 ctrl.close 的注释）
  function create(opts = {}) {
    const id = opts.id || 'modal-' + Date.now();
    // F3-L06：同 id 重开必须是「替换」而不是「摘节点」——裸 remove 会让旧 ctrl 的 escHandler 与
    // 焦点陷阱留在文档上、onClose 不触发（confirm 的 Promise 永不 resolve），liveCtrls 也继续持有死条目。
    // 按登记表找回旧 ctrl 走它自己的 close()；不在登记表里的静态同 id 节点仍走 remove 兜底。
    const previous = Array.from(liveCtrls).find(function (c) { return c.backdrop && c.backdrop.id === id; });
    if (previous) previous.close('replace');
    document.getElementById(id)?.remove();

    const backdrop = document.createElement('div');
    backdrop.id = id;
    backdrop.className = 'usage-backdrop ' + (opts.backdropClass || '');

    const modalEl = document.createElement('div');
    modalEl.className = 'usage-modal ' + (opts.modalClass || '');
    modalEl.setAttribute('role', 'dialog');
    modalEl.setAttribute('aria-modal', 'true');
    modalEl.setAttribute('aria-labelledby', id + 'Title');
    if (opts.width) modalEl.style.maxWidth = typeof opts.width === 'number' ? opts.width + 'px' : String(opts.width);

    const useFooter = opts.footerHtml !== undefined;
    modalEl.innerHTML = `
      <div class="usage-header">
        ${opts.iconSvg ? `<span class="usage-header-icon" aria-hidden="true">${opts.iconSvg}</span>` : ''}
        <div class="usage-header-titlewrap">
          <h2 id="${id}Title">${escapeHtml(opts.title || '')}</h2>
          ${opts.metaHtml ? `<div class="usage-header-meta">${opts.metaHtml}</div>` : ''}
        </div>
        <button class="usage-close" type="button" data-tip="关闭" aria-label="关闭">&times;</button>
      </div>
      <div class="usage-body ${opts.bodyClass || ''}">${opts.bodyHtml || ''}</div>
      ${useFooter ? `<div class="usage-footer ${opts.footerClass || ''}">${opts.footerHtml}</div>` : ''}
    `;
    backdrop.appendChild(modalEl);
    document.body.appendChild(backdrop);

    let closed = false;
    let escHandler = null;

    // 焦点管理统一走 ds.focusTrap（design-system 单一实现）。
    // 打开时移焦点入弹窗（opts.initialFocus 选择器优先；AGENTS §2 裁定：高危确认
    // 统一落主按钮，见 confirm() 的 '[data-confirm="ok"]'）、Tab 循环限制在弹窗内、
    // 关闭时归还焦点给触发元素；ds.js 缺席时优雅降级为无陷阱。
    const trap = (window.ds && typeof window.ds.focusTrap === 'function')
      ? window.ds.focusTrap(modalEl, { initialFocus: opts.initialFocus || null })
      : { release() {} };

    const ctrl = {
      backdrop,
      modal: modalEl,
      body: modalEl.querySelector('.usage-body'),
      footer: useFooter ? modalEl.querySelector('.usage-footer') : null,
      close(reason) {
        if (closed) return;
        closed = true;
        liveCtrls.delete(ctrl); // F3-L04：关闭即出登记表
        document.removeEventListener('keydown', escHandler);
        backdrop.remove();
        trap.release();
        // F3-L06：真实关闭原因透传给 onClose（es / btn / backdrop / replace 由 requestClose 等传入），
        // 外部直接调 close() 时保持旧口径 'close'
        if (opts.onClose) opts.onClose(reason || 'close');
      }
    };
    liveCtrls.add(ctrl);

    function requestClose(reason) {
      if (closed) return;
      if (opts.onRequestClose && opts.onRequestClose(reason) === false) return;
      ctrl.close(reason);
    }

    modalEl.querySelector('.usage-close').addEventListener('click', () => requestClose('btn'));
    // Esc 只关最顶层（2026-10-15：面板内再开详情时原先 Esc 双触发把两层全关、勾选态丢失）
    escHandler = e => {
      if (e.key !== 'Escape') return;
      const all = document.querySelectorAll('.usage-backdrop');
      if (all.length && all[all.length - 1] !== backdrop) return;
      requestClose('esc');
    };
    document.addEventListener('keydown', escHandler);
    backdrop.addEventListener('click', e => { if (e.target === backdrop) requestClose('backdrop'); });

    return ctrl;
  }

  // 便捷确认框：返回 Promise<boolean>（任意方式关闭都 resolve false）。danger=true 渲染红色确认按钮（规范要求：
  // 高风险操作必须红色二次确认）；D10：warning=true 渲染黄色确认按钮（中风险操作），与 danger 互斥。
  // dangerHint/warningHint 为结构化警示文案：纯文本由模板统一转义渲染，调用方禁止自行拼接 HTML 字符串（会被 escapeHtml 转义成字面文本）。
  // consequences=[{name,text}] 渲染「删除后果」区；默认只展前 foldAfter 条，其余收进展开按钮
  // （理由见下面 rowsHtml 处的注释）。
  function confirm({ title = '确认', message = '', confirmText = '确认', cancelText = '取消', danger = false, warning = false, dangerHint = '', warningHint = '', consequences = null, foldAfter = 3 }) {
    return new Promise(resolve => {
      let settled = false;
      const finish = v => { if (!settled) { settled = true; resolve(v); } };
      const severity = danger ? 'danger' : (warning ? 'warning' : '');
      // 两种警示块共用同一枚图标（原先各抄一份 path）
      const icon = '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor" aria-hidden="true"><path d="M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z"/></svg>';
      const hintHtml = (dangerHint && danger) ? `<div class="confirm-danger-hint" role="alert">${icon}<span>${escapeHtml(dangerHint)}</span></div>`
        : ((warningHint && warning) ? `<div class="confirm-warning-hint" role="alert">${icon}<span>${escapeHtml(warningHint)}</span></div>` : '');
      // 默认只展三条（实测 1609px 对可视 659px，按钮常驻 ⇒ 能一行不读就确认）；零新增 CSS：
      // 复用 .confirm-message 与 btn-secondary，折叠切 display。
      const rows = Array.isArray(consequences) ? consequences.filter(c => c && c.name && c.text) : [];
      const li = (c) => `<li><b>${escapeHtml(c.name)}</b>：${escapeHtml(c.text)}</li>`;
      const rest = rows.slice(foldAfter);
      const label = `展开其余 ${rest.length} 条后果`;
      const rowsHtml = rows.length
        ? `<b>删除后果：</b><ul>${rows.slice(0, foldAfter).map(li).join('')}</ul>` +
          (rest.length ? `<button class="btn btn-secondary" type="button" data-more>${label}</button><ul data-more-p>${rest.map(li).join('')}</ul>` : '')
        : '';
      let ctrl;
      try {
        ctrl = create({
        // 每个确认框使用唯一 id：允许多个确认框并存（如连续的批量高危确认），
        // 避免固定 id 互相顶掉导致前一个 Promise 永不 resolve
        id: 'confirmModal-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6),
        title,
        bodyHtml: `<div class="confirm-message">${escapeHtml(message).replace(/\n/g, '<br>')}${rowsHtml}</div>${hintHtml}`,
        footerHtml: `
          <span class="model-picker-spacer"></span>
          <button class="btn btn-secondary" data-confirm="cancel" type="button">${escapeHtml(cancelText)}</button>
          <button class="btn ${severity === 'danger' ? 'btn-danger' : (severity === 'warning' ? 'btn-warning' : 'btn-primary')}" data-confirm="ok" type="button">${escapeHtml(confirmText)}</button>`,
        // ⚠️ 焦点落点：统一落在**主按钮**（含高危的红色「仍然执行」）。原口径是高危聚焦「取消」（B10，防回车误触），
        // 2026-10-03 用户实测后推翻：能走到这一步的前提是已经主动点了「立即执行」、确认意愿已表达，
        // 这时把焦点扣在「取消」上，等于用默认焦点替用户拒绝 —— 用户按回车
        // （肌肉记忆）就变成「拒绝」，表现为「怎么点都不执行」。风险并未丢失，护栏换了更强的位置：① 按钮本身是红色 +
        // 文案是「仍然执行」，不是无脑回车能滑过去的「确定」；② Esc 与点击遮罩/取消键都仍是取消；③ 警示文案由
        // dangerHint 结构化渲染在正文下方，不需要靠焦点位置强调。
        initialFocus: '[data-confirm="ok"]',
          onClose() { finish(false); }
        });
      } catch (e) {
        // F4a1-M18：create 抛错时 Promise 必须落 false，不能把调用方永久挂起。
        console.error('[Trim] 确认框创建失败:', e);
        _createFailure = e;
        try { window.subToast?.stack?.('error', '确认框创建失败，本次不执行任何改动'); } catch (_) { /* 提示失败不得再抛 */ }
        finish(false);
        return;
      }
      ctrl.footer.querySelector('[data-confirm="ok"]').addEventListener('click', () => { finish(true); ctrl.close(); });
      ctrl.footer.querySelector('[data-confirm="cancel"]').addEventListener('click', () => ctrl.close());
      // 展开件：初态折叠（display:none 也移出 Tab 序），ARIA 交给 ds.accordion
      const more = ctrl.modal.querySelector('[data-more]');
      if (more) {
        const panel = ctrl.modal.querySelector('[data-more-p]');
        panel.style.display = 'none';
        if (window.ds && window.ds.accordion) window.ds.accordion.enhance(more, panel);
        more.addEventListener('click', () => {
          const show = panel.style.display === 'none';
          panel.style.display = show ? '' : 'none';
          more.textContent = show ? '收起' : label;
        });
      }
    });
  }

  // 关闭当前全部弹窗（退出/全局收起时用）。F3-L04：create() 出厂的弹窗必须走各自 ctrl.close() —— 旧实现只置
  // display:none，escHandler 解绑 / 焦点陷阱释放 / onClose（confirm 的 resolve）全都不走，一旦接线就是
  // 「Promise 永不 resolve + 监听泄漏」。不经 create() 的静态 display 弹窗保留 display:none 处理，
  // 开合日志由观察器按 style 变更上报。
  function closeAll() {
    Array.from(liveCtrls).forEach(function (ctrl) {
      try { ctrl.close(); } catch (e) { /* 单个失败不阻断其余 */ }
    });
    Array.from(document.body.children).forEach(function (node) {
      if (isModalNode(node) && node.style.display !== 'none') {
        node.style.display = 'none';
      }
    });
  }

  // M2（v3.6.5）M2-6：统一销毁契约（destroy 解绑 MutationObserver + DOMContentLoaded）
  // C-06（F4a1-L13）：**高危确认的按钮文案单一真源**。
  //
  // 为什么按钮不能写动作名（清理 / 删除 / 还原 / 结束进程…）：AGENTS §3 定的高危确认
  // 口径是「红色按钮 + 『仍然执行』措辞 + 结构化警示 + Esc/遮罩/取消可退」。
  // 红色按钮上的字一旦写成动作名，用户会把它读成「这是一个『清理』按钮」，
  // 而不是「这一步不可逆，你确认要执行」——护栏的位置对了，牌子却挂错了。
  // 动作名（清理/登记/清空回收站…）应当放进**正文**，由正文说清「将要做什么」。
  //
  // 例外：按钮直陈其名确实更少歧义的动作（如「清空回收站」——用户要清的是那个具名容器），
  // 在 tools/check-confirm-danger.mjs 的 DANGER_BUTTON_EXCEPTIONS 里登记理由。
  var DANGER_CONFIRM_TEXT = '仍然执行';

  // 正文里的动作措辞表：给「确认要 XX」这类正文用同一份字，避免各处自己拼。
  var DANGER_ACTION_PHRASES = {
    '清理': '确认要清理',
    '删除': '确认要删除',
    '还原': '确认要还原',
    '恢复': '确认要恢复',
    '卸载': '确认要卸载',
    '结束进程': '确认要结束该进程',
    '重启': '确认要重启',
    '禁用': '确认要禁用',
    '隐藏': '确认要隐藏',
    '应用': '确认要应用',
    '修复': '确认要修复',
    '执行': '确认要执行',
    '创建': '确认要创建',
    '清空': '确认要清空'
  };

  // 取动作短语：未登记的动作按原样拼「确认要 XX」。
  function dangerActionPhrase(action) {
    return DANGER_ACTION_PHRASES[action] || ('确认要' + action);
  }

  window.modal = {
    create,
    confirm,
    closeAll,
    DANGER_CONFIRM_TEXT: DANGER_CONFIRM_TEXT,
    dangerActionPhrase: dangerActionPhrase,
    destroy: stopObserver,
    consumeCreateFailure: function () {
      var failure = _createFailure;
      _createFailure = null;
      return failure;
    }
  };
  window.emptyState = emptyState;
  window.errorState = errorState;
})();
