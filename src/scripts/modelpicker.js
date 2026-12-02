// modelpicker.js - 各模块「联网 AI 简介」模型选择
// 三个模块（电脑优化中心 / 启动项管理 / 右键管理）各自记录自己使用的模型，
// 改一个模块不会影响另外两个；模型本身的启用状态与接口参数统一在
// 「设置 - 大模型管理」中维护，此处只做选择。
// 弹窗样式与「设置 - 使用说明」保持一致。
(function () {
  'use strict';

  const SCOPE_META = {
    optimizer: { label: '电脑优化中心' },
    startup: { label: '启动项管理' },
    contextmenu: { label: '右键管理' },
    memoryclean: { label: '内存清理' },
    // v0.7.0：漏这档不会报错，只会在残留窗里静默按「右键管理」显示模型选择器标题
    residue: { label: '应用卸载残留' },
    // 2026-11-12：软件卸载页「应用详情」二级页；漏这档会静默显示成「右键管理」
    uninstallapp: { label: '软件卸载·应用详情' }
  };

  let settingsCache = null;
  let openResolve = null;
  let pickerCtrl = null;     // v3.2.0：弹窗工厂 ctrl
  let pickerChanged = false; // 本次弹窗内是否切换了模型（close 时交给 resolve）
  let opening = false;       // F4b-L11：骨架只在 .then 里建成，在途期间 pickerCtrl 恒为 null，
                             // 只靠 pickerCtrl 判重入挡不住快速连点（两个 .then 各建一份）

  function escapeHtml(text) { return window.ds.esc(text); }

  // 反馈出口必须两窗可用（F3-M07）：本件除主窗外还挂在残留副窗，那里没有 window.app
  // （主窗才有 toast/log），原先那 8 处 `window.app?.toast` 在副窗是**静默 no-op** ——
  // 用户点「选择模型」看到弹窗、保存失败却什么提示都没有。副窗的出口是 subToast
  // （与 intro.js 的 toastOut 同口径，AGENTS §2「子窗高危确认要有反馈」）。
  // 工厂按窗口自动选宿主，调用方不再自己判 app/subToast。
  function toastOut(type, msg) {
    window.ds.ui.message({ type, text: msg });
  }
  function logOut(level, msg) {
    if (window.app?.log) window.app.log(level, msg);
    else { try { window.api?.log?.write?.(level, msg); } catch (e) { /* 日志通道不可用则静默 */ } }
  }

  async function loadSettings(force) {
    if (settingsCache && !force) return settingsCache;
    try {
      if (window.api?.settings?.load) {
        const resp = await window.api.settings.load();
        if (resp && resp.success && resp.data) {
          // F4b-M13：degraded=配置损坏或解密失败。这里不能落成「空配置」——
          // 下游 normalize() 会画出五项「未启用」，与「这台机器还没配」完全同形。
          if (resp.degraded === true) {
            toastOut('error', '本机模型配置读取异常（文件损坏或解密失败），下面按空配置显示，请勿直接保存');
            logOut('warn', 'settings:load 返回 degraded=true，模型选择器已按空配置降级显示');
          }
          settingsCache = resp.data;
          return settingsCache;
        }
        logOut('warn', '读取模型配置失败：' + ((resp && resp.message) || '无回执'));
      }
    } catch (e) {
      logOut('warn', '读取模型配置失败：' + ((e && e.message) || e));
    }
    settingsCache = { models: {}, aiScopes: {}, modelList: [] };
    return settingsCache;
  }

  function normalize(data) {
    const list = Array.isArray(data.modelList) && data.modelList.length
      ? data.modelList
      : [
        { key: 'baidu', label: '百度千帆·普通版', displayName: '百度千帆·普通版', kind: 'baidu_web', enabled: false, verified: false },
        { key: 'baidu_pro', label: '百度千帆·高性能版', displayName: '百度千帆·高性能版', kind: 'baidu_web_summary', enabled: false, verified: false },
        { key: 'zhihu', label: '知乎直答', displayName: '知乎直答', kind: 'openai', enabled: false, verified: false },
        { key: 'metaso', label: '秘塔 AI', displayName: '秘塔 AI', kind: 'openai', enabled: false, verified: false },
        { key: 'custom', label: '自定义模型', displayName: '自定义模型', kind: 'openai', enabled: false, verified: false }
      ];
    const scopes = data.aiScopes || {};
    return { list, scopes };
  }

  function close(changed) {
    // v3.2.0：骨架由工厂创建，关闭统一走 ctrl.close()（Esc/遮罩/× 触发 onClose 同样结算 Promise）
    if (typeof changed === 'boolean') pickerChanged = changed;
    if (pickerCtrl) { const c = pickerCtrl; pickerCtrl = null; c.close(); return; }
    if (openResolve) { openResolve(pickerChanged); openResolve = null; }
  }

  // 打开模型选择弹窗；返回 Promise<boolean>，true 表示用户切换了模型
  function open(scope) {
    // F4b-L11：入口重入防护。弹窗骨架要等 loadSettings 回来才存在，期间 pickerCtrl 仍是 null，
    // 连点两次会让两个 .then 各建一份骨架；modal 工厂的同 id 去重只摘 DOM、不走 close()
    // （document keydown 不摘、焦点陷阱不归还）。第二次直接按「未切换」结算，不开第二份。
    if (opening) return Promise.resolve(false);
    const scopeKey = SCOPE_META[scope] ? scope : 'contextmenu';
    const meta = SCOPE_META[scopeKey];
    close(false);
    opening = true;
    return new Promise(resolve => {
      openResolve = resolve;
      loadSettings(true).then(data => {
        opening = false;
        // 同名 DOM 残留兜底（骨架登记丢失、只剩节点时）：正常路径下入口标志位已挡住重入
        document.getElementById('modelPickerBackdrop')?.remove();
        const { list, scopes } = normalize(data || {});
        const current = (scopes && scopes[scopeKey]) || 'metaso';
        pickerChanged = false;

        const bodyHtml = `
            <div class="model-picker-list">
              ${list.map(m => {
                const stateText = m.enabled ? (m.verified ? '已启用 · 已验证' : '已启用') : '未启用';
                const stateCls = m.enabled ? (m.verified ? 'ok' : 'warn') : 'off';
                const unusable = !m.enabled;
                return `
                  <label class="model-picker-item${m.key === current ? ' active' : ''}${unusable ? ' unusable' : ''}">
                    <input type="radio" name="modelPickerChoice" value="${escapeHtml(m.key)}" ${m.key === current ? 'checked' : ''} ${unusable ? 'disabled' : ''} />
                    <span class="model-picker-radio"></span>
                    <span class="model-picker-copy">
                      <span class="model-picker-name">${escapeHtml(m.displayName || m.label)}</span>
                      <span class="model-picker-desc" data-tip="${m.builtin ? `这里只选择「${escapeHtml(meta.label)}」使用的模型，不会影响其它模块；模型是否启用、接口地址与密钥请在「设置 - 大模型管理」中维护` : `用户自定义模型走 OpenAI 兼容接口（chat/completions）。这里只选择「${escapeHtml(meta.label)}」使用的模型，不会影响其它模块；模型是否启用、接口地址与密钥请在「设置 - 大模型管理」中维护`}">${escapeHtml(m.builtin ? '内置模型' : '用户自定义')}</span>
                    </span>
                    <span class="model-picker-state ${stateCls}">${escapeHtml(stateText)}</span>
                  </label>`;
              }).join('')}
            </div>`;
        const footerHtml = `
              <span data-role="manageBtn">${ds.ui.buttonHtml({ variant: 'secondary', text: '去设置' })}</span>
              <span class="model-picker-spacer"></span>
              <span data-role="cancelBtn">${ds.ui.buttonHtml({ variant: 'secondary', text: '取消' })}</span>
              <span data-role="saveBtn">${ds.ui.buttonHtml({ variant: 'primary', text: '保存' })}</span>`;

        // v3.2.0 弹窗统一批次：骨架改由 modal.js 工厂生成（Esc/遮罩/× 关闭 + 焦点陷阱 + 日志统一）
        pickerChanged = false;
        pickerCtrl = window.modal.create({
          id: 'modelPickerBackdrop',
          title: `选择 AI 简介模型 · ${meta.label}`,
          backdropClass: 'model-picker-backdrop',
          modalClass: 'model-picker-modal',
          bodyClass: 'model-picker-body',
          bodyHtml,
          footerClass: 'model-picker-footer',
          footerHtml,
          onClose() {
            pickerCtrl = null;
            if (openResolve) { openResolve(pickerChanged); openResolve = null; }
          }
        });
        const backdrop = pickerCtrl.backdrop;

        backdrop.querySelectorAll('.model-picker-item').forEach(item => {
          item.addEventListener('click', () => {
            if (item.classList.contains('unusable')) {
              toastOut('warning', '该模型尚未启用，请先到「设置 - 大模型管理」中启用并保存');
              return;
            }
            backdrop.querySelectorAll('.model-picker-item').forEach(i => i.classList.remove('active'));
            item.classList.add('active');
          });
        });

        backdrop.querySelector('[data-role="cancelBtn"]').addEventListener('click', () => close(false));
        backdrop.querySelector('[data-role="manageBtn"]').addEventListener('click', () => {
          // 审查 v2-M22（v1 L13 未修）：浮动 Promise ⇒ 开窗失败时用户侧「点了没反应」。
          // 关窗/开窗这类出口动作必须给可见回执。
          if (window.api?.modelsWindow?.open) {
            window.api.modelsWindow.open().catch((e) => {
              toastOut('error', '打开「大模型管理」窗口失败：' + ((e && e.message) || e));
            });
          } else {
            toastOut('warning', '当前环境不支持打开大模型管理窗口');
          }
        });

        backdrop.querySelector('[data-role="saveBtn"]').addEventListener('click', async () => {
          const checked = backdrop.querySelector('input[name="modelPickerChoice"]:checked');
          const key = checked ? checked.value : current;
          if (key === current) { close(false); return; }
          try {
            if (window.api?.models?.setScope) {
              const resp = await window.api.models.setScope(scopeKey, key);
              if (resp && resp.success) {
                toastOut('success', `「${meta.label}」AI 简介模型已切换`);
                logOut('info', `切换 ${meta.label} AI 简介模型: ${key}`);
                close(true);
                return;
              }
              toastOut('error', (resp && resp.message) || '保存失败');
              return;
            }
            toastOut('warning', '当前环境不支持保存模型选择');
          } catch (e) {
            toastOut('error', '保存失败: ' + e.message);
          }
        });
      }).catch((e) => {
        // NEW-4（L3 2026-10-01）：设置加载/弹窗渲染链失败必须结算 open() 的 Promise，
        // 否则调用方 await 永久挂起（「点了没反应」）；此时弹窗可能尚未创建，
        // 按「未切换」结算并显性留痕。
        logOut('warn', '模型选择弹窗打开失败: ' + ((e && e.message) || e));
        opening = false;
        pickerCtrl = null;
        if (openResolve) { openResolve(false); openResolve = null; }
      });
    });
  }

  function init() {
    const buttons = [
      ['btnOptimizerAiIntro', 'optimizer'],
      ['btnStartupAiIntro', 'startup'],
      ['btnContextAiIntro', 'contextmenu']
    ];
    buttons.forEach(([id, scope]) => {
      document.getElementById(id)?.addEventListener('click', () => open(scope));
    });
    loadSettings(false);
  }

  window.modelpicker = { init, open };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
