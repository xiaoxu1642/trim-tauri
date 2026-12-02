// models-window.js - 设置 → 大模型管理 独立窗口
// 由 models-modal.js（应用内弹窗）迁移而来：渲染逻辑与配置项保持不变，
// 去掉 backdrop 遮罩，改为铺满窗口的页面容器；「完成」按钮调用 IPC 关闭窗口。
// 配置存取仍复用 window.api.models.save / setScope / test（与弹窗版一致）。
(function () {
  'use strict';

  const MODEL_META = {
    baidu_pro: {
      name: '百度千帆',
      icon: '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm3 15H9v-1.5h6zm.5-3.5H8.5v-1h7zm0-3.5h-7V8.5h7z"/></svg>',
      needsModel: true,
      modelMode: 'select'
    },
    zhihu: {
      name: '知乎直答',
      icon: '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm3 15H9v-1.5h6zm.5-3.5H8.5v-1h7zm0-3.5h-7V8.5h7z"/></svg>',
      needsModel: true,
      modelMode: 'text'
    },
    metaso: {
      name: '秘塔 AI',
      icon: '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 4a6 6 0 0 1 6 6 6 6 0 0 1-6 6 6 6 0 0 1-6-6 6 6 0 0 1 6-6zm0 3a3 3 0 1 0 3 3 3 3 0 0 0-3-3z"/></svg>',
      needsModel: true,
      modelMode: 'text'
    },
    custom: {
      name: '自定义模型',
      icon: '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm3.5 6.5c0-1.1.9-2 2-2s2 .9 2 2-.9 2-2 2-2-.9-2-2zm-11 0c0-1.1.9-2 2-2s2 .9 2 2-.9 2-2 2-2-.9-2-2zM12 19c-3.87 0-7-3.13-7-7h2c0 2.76 2.24 5 5 5s5-2.24 5-5h2c0 3.87-3.13 7-7 7z"/></svg>',
      needsModel: true,
      modelMode: 'text'
    }
  };
  const ORDER = ['baidu_pro', 'zhihu', 'metaso', 'custom'];
  const VERIFY_TEXT = 'api是什么，用三十个字简略回答';

  // 各模型 API 文档入口（显示在分组标题名称右侧，点击用系统浏览器打开）。
  // 这里刻意只留 key→文案：真实地址的唯一真源在 `commands/app.rs` 的 DOC_LINKS 表，
  // 渲染层传不动 URL（app:open-doc 只认白名单 key）。两侧键集由
  // tools/check-native-hygiene.mjs 的 N14 对账。
  const DOC_LINKS = {
    baidu_pro: {
      label: '还没有？去获取API',
      tip: '获取百度千帆 Access Key（打开 API 文档）'
    },
    zhihu: {
      label: 'API 文档',
      tip: '查看知乎直答 API 文档'
    },
    metaso: {
      label: 'API 文档',
      tip: '查看秘塔 AI 搜索 API 文档'
    }
  };

  let models = {};
  let defaults = {};
  let collapsed = {};
  let body = null;         // #mwBody 页面容器
  let els = {};            // 关键元素缓存

  function $(id) { return document.getElementById(id); }
  function escapeAttr(s) { return window.ds.escAttr(s); }
  function escapeHtml(text) { return window.ds.esc(text); }

  // 独立窗口的轻量提示 —— NEW-6（L3 2026-10-01）收敛：实现统一在 scripts/sub-toast.js
  // （子窗不加载 app.js，window.app 不存在），此处仅薄委托。
  function toast(type, message) { window.subToast?.hintLine('mwGlobalHint', type, message); }

  /**
   * 自绘确认弹窗（2026-10-03 用户裁定「本窗弹窗改自绘」）。
   *
   * 为什么不走 window.app.confirm：本窗是子窗口，**不加载 app.js**，`window.app` 不存在。
   * 之前唯一的路径是 window.modal.confirm，而当时 modal.js 在本窗压根没挂载（此句是历史
   * 成因不是现状——2026-10-03 起 models-window.html 已挂上 modal.js）——
   * 结果是本窗**一个弹窗骨架都没有**，覆盖已有密钥这类破坏性动作连二次确认都没有，
   * 用户点一下就直接落盘。本函数是本窗唯一的确认出口。
   *
   * modal.js 缺席时**明确降级为 false（不执行）**，不退回原生 window.confirm：
   * 原生框会冻住整个子窗口（Tauri 里同步阻塞）。而「弹不出来」比「不确认」更危险 ——
   * 静默放行等于没有护栏，所以宁可中止并在日志里说清。
   */
  async function selfConfirm({ title, message, okText = '确认', danger = false, hint = '' }) {
    if (!window.modal?.confirm) {
      toast('error', '弹窗组件未就绪，已中止该操作以免无确认覆盖');
      return false;
    }
    return window.modal.confirm({ title, message, confirmText: okText, cancelText: '取消', danger, dangerHint: hint });
  }

  function stateBadge(key) {
    const cfg = models[key] || {};
    if (cfg.enabled && cfg.verified) return '<span class="mw-state ok">已启用 · 已验证</span>';
    if (cfg.enabled) return '<span class="mw-state warn">已启用 · 未验证</span>';
    return '<span class="mw-state">未启用</span>';
  }

  function render() {
    if (!body) return;
    body.innerHTML = ORDER.map(key => {
      const meta = MODEL_META[key];
      const cfg = models[key] || {};
      const isCustom = key === 'custom';
      const isBaiduPro = key === 'baidu_pro';
      const thinkValues = ['thinking', 'auto_thinking', 'non_thinking'];
      return `
        <section class="mw-group${collapsed[key] ? ' collapsed' : ''}" data-model="${key}">
          <div class="mw-group-head" data-toggle="${key}" role="button" tabindex="0" aria-expanded="${collapsed[key] ? 'false' : 'true'}">
            <svg class="mw-group-chevron" viewBox="0 0 24 24" width="14" height="14" fill="currentColor"><path d="M7 10l5 5 5-5z"/></svg>
            <span class="mw-group-icon">${meta.icon}</span>
            <div>
              <div class="mw-group-title">${escapeHtml(meta.name)}${DOC_LINKS[key] ? `<button class="mw-doc-link" type="button" data-doc-key="${escapeAttr(key)}" data-tip="${escapeAttr(DOC_LINKS[key].tip)}">${escapeHtml(DOC_LINKS[key].label)}</button>` : ''}</div>
            </div>
            <span class="mw-group-meta">${stateBadge(key)}</span>
          </div>
          <div class="mw-group-content">
            <div class="mw-field">
              <span class="mw-field-label">启用AI简介</span>
              <div class="mw-field-main">
                <div class="mw-row">
                  <label class="toggle-switch" data-tip="开启后，该模型可被各模块的「获取AI简介」调用；关闭后，选择该模型时不会发起任何联网请求">
                    <input type="checkbox" data-role="enabled" data-model="${key}" ${cfg.enabled ? 'checked' : ''} />
                    <span class="toggle-track"><span class="toggle-thumb"></span></span>
                  </label>
                </div>
              </div>
            </div>
            <div class="mw-field">
              <span class="mw-field-label">API 接口地址</span>
              <div class="mw-field-main">
                <input type="text" class="field-input" data-role="apiUrl" data-model="${key}"
                       value="${escapeAttr(cfg.apiUrl || '')}" placeholder="https://..." spellcheck="false" />
                <span class="mw-field-tip" data-tip="${isBaiduPro ? '百度千帆：固定为 /v2/ai_search/web_summary' : 'OpenAI 兼容地址，需以 /chat/completions 结尾'}"></span>
              </div>
            </div>
            <div class="mw-field">
              <span class="mw-field-label">Access Key / API Key</span>
              <div class="mw-field-main">
                <div class="mw-row">
                  <input type="password" class="field-input" data-role="apiKey" data-model="${key}"
                         value="${escapeAttr(cfg.apiKey || '')}" placeholder="请输入密钥（默认留空，保存后校验通过方可启用）" autocomplete="off" />
                  <button class="btn btn-secondary btn-small" data-role="toggleKey" data-model="${key}" type="button" aria-pressed="false">显示</button>
                </div>
                <span class="mw-field-tip" data-tip="密钥仅保存在本机的应用数据目录内，不会写入日志；留空保存时不会发起校验"></span>
              </div>
            </div>
            ${isBaiduPro ? `
            <div class="mw-field">
              <span class="mw-field-label">模型（思考能力）</span>
              <div class="mw-field-main">
                <select class="field-input" data-role="model" data-model="${key}">
                  ${thinkValues.map(v => `<option value="${v}" ${(cfg.model || 'thinking') === v ? 'selected' : ''}>${v === 'thinking' ? 'thinking' : v === 'auto_thinking' ? 'auto_thinking' : 'non_thinking'}</option>`).join('')}
                </select>
                <span class="mw-field-tip" data-tip="百度千帆使用固定枚举：thinking / auto_thinking / non_thinking"></span>
              </div>
            </div>` : `
            <div class="mw-field">
              <span class="mw-field-label">模型名称</span>
              <div class="mw-field-main">
                <input type="text" class="field-input" data-role="model" data-model="${key}"
                       value="${escapeAttr(cfg.model || '')}" placeholder="${isCustom ? '例如 Qwen2.5-72B-Instruct、gpt-4o-mini' : '例如 fast_thinking、zhida-fast-1p5'}" spellcheck="false" />
                <span class="mw-field-tip" data-tip="${isCustom ? '此处填写的名称会直接显示在各模块的模型选择列表中' : '按服务商提供的模型档位填写'}"></span>
              </div>
            </div>`}
            ${isCustom ? `
            <div class="mw-field">
              <span class="mw-field-label">展示名称（可选）</span>
              <div class="mw-field-main">
                <input type="text" class="field-input" data-role="customName" data-model="custom"
                       value="${escapeAttr(cfg.customName || '')}" placeholder="留空则直接使用「模型名称」" spellcheck="false" />
                <span class="mw-field-tip" data-tip="用于在选择列表中显示一个更好记的名字"></span>
              </div>
            </div>` : ''}
            <div class="mw-field">
              <span class="mw-field-label">超时时间（秒）</span>
              <div class="mw-field-main">
                <input type="number" class="field-input mw-timeout" data-role="timeout" data-model="${key}"
                       value="${escapeAttr(cfg.timeout || 30)}" min="5" max="120" step="1" />
                <span class="mw-field-tip" data-tip="取值范围 5 ~ 120 秒，默认 30 秒"></span>
              </div>
            </div>
            <div class="mw-actions">
              <button class="btn btn-primary btn-small" data-role="save" data-model="${key}" type="button">保存</button>
              <button class="btn btn-secondary btn-small" data-role="test" data-model="${key}" type="button">测试连接</button>
              <button class="btn btn-secondary btn-small" data-role="reset" data-model="${key}" type="button">恢复默认</button>
            </div>
            <div class="mw-log" data-role="log" data-model="${key}" role="status" aria-live="polite" hidden></div>
          </div>
        </section>`;
    }).join('');
    bind();
  }

  function log(key, text, type) {
    if (!body) return;
    const box = body.querySelector(`[data-role="log"][data-model="${key}"]`);
    if (!box) return;
    box.hidden = false;
    box.textContent = text;
    box.style.color = type === 'error' ? 'var(--danger)'
      : type === 'success' ? 'var(--success)' : 'var(--fg-secondary)';
  }

  function readForm(key) {
    if (!body) return {};
    const pick = role => body.querySelector(`[data-role="${role}"][data-model="${key}"]`);
    const enabledEl = pick('enabled');
    const modelEl = pick('model');
    const customNameEl = pick('customName');
    return {
      enabled: enabledEl ? !!enabledEl.checked : false,
      apiUrl: (pick('apiUrl') || {}).value || '',
      apiKey: (pick('apiKey') || {}).value || '',
      model: modelEl ? modelEl.value : '',
      customName: customNameEl ? customNameEl.value : '',
      timeout: Number((pick('timeout') || {}).value) || 30
    };
  }

  function bind() {
    if (!body) return;
    const toggleGroup = head => {
      const key = head.dataset.toggle;
      const group = head.closest('.mw-group');
      collapsed[key] = !group.classList.contains('collapsed');
      group.classList.toggle('collapsed', !!collapsed[key]);
      // F4b-L14：折叠态对读屏可见，不再只靠三角图标的视觉旋转
      head.setAttribute('aria-expanded', collapsed[key] ? 'false' : 'true');
    };
    body.querySelectorAll('[data-toggle]').forEach(head => {
      head.addEventListener('click', e => {
        // 点标题里的「API 文档 / 去获取API」不触发折叠，交给下面的 openDoc 处理
        if (e.target.closest('a, button')) return;
        toggleGroup(head);
      });
      // F4b-L14：分组头是 div + click，没有键盘等价就完全无法折叠/展开
      head.addEventListener('keydown', e => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        if (e.target.closest('a, button')) return;
        e.preventDefault();
        toggleGroup(head);
      });
    });
    body.querySelectorAll('[data-doc-key]').forEach(btn => {
      btn.addEventListener('click', async () => {
        // 地址不在这一侧：只把白名单 key 交给 app:open-doc，URL 由 Rust 常量表决定。
        // openDoc 返回 Promise，同步 try/catch 抓不到 reject（A2-L01 同口径）。
        try {
          const resp = await window.api?.app?.openDoc?.(btn.dataset.docKey);
          if (resp && resp.ok === false) {
            toast('error', '打开文档失败：' + ((resp && (resp.message || resp.reason)) || '未知原因'));
          }
        } catch (e) {
          toast('error', '打开文档失败：' + ((e && e.message) || e));
        }
      });
    });
    body.querySelectorAll('[data-role="toggleKey"]').forEach(btn => {
      const btnEl = btn.querySelector('button') || btn;
      btnEl?.setAttribute('aria-pressed', 'false');
      btn.addEventListener('click', () => {
        const input = body.querySelector(`[data-role="apiKey"][data-model="${btn.dataset.model}"]`);
        if (!input || !btnEl) return;
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        btnEl.textContent = show ? '隐藏' : '显示';
        // F4b-L14：这是切换按钮而非一次性动作，按下态要能被读屏读到
        btnEl.setAttribute('aria-pressed', show ? 'true' : 'false');
      });
    });
    body.querySelectorAll('[data-role="reset"]').forEach(btn => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.model;
        const def = (defaults && defaults[key]) || null;
        if (!def) { log(key, '未获取到默认配置，请点击「重新载入」', 'error'); return; }
        models[key] = { ...models[key], ...def, apiKey: (models[key] || {}).apiKey || '' };
        render();
        log(key, `已恢复「${MODEL_META[key].name}」的默认配置（点击保存后生效）`);
      });
    });
    body.querySelectorAll('[data-role="test"]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const btnEl = btn.querySelector('button') || btn;
        const key = btn.dataset.model;
        const cfg = readForm(key);
        btnEl.disabled = true;
        btnEl.textContent = '测试中…';
        log(key, `正在发送确认消息：「${VERIFY_TEXT}」…`);
        try {
          const resp = await window.api.models.test(key, cfg);
          if (resp && resp.success) {
            log(key, `连接成功（${resp.latencyMs ?? '--'} ms）\n模型回复：${(resp.data && resp.data.reply) || ''}`, 'success');
          } else {
            log(key, `连接失败：${(resp && resp.message) || '未获得有效响应'}`, 'error');
          }
        } catch (e) {
          log(key, `测试异常：${e.message}`, 'error');
        } finally {
          btnEl.disabled = false;
          btnEl.textContent = '测试连接';
        }
      });
    });
    body.querySelectorAll('[data-role="save"]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const btnEl = btn.querySelector('button') || btn;
        const key = btn.dataset.model;
        const cfg = readForm(key);
        if (key !== 'baidu_pro' && !/^https?:\/\//i.test(String(cfg.apiUrl || '').trim())) {
          log(key, 'API 接口地址格式无效，请以 http(s):// 开头', 'error');
          return;
        }
        if (key === 'custom' && !String(cfg.model || '').trim()) {
          log(key, '自定义模型需要填写模型名称', 'error');
          return;
        }
        // 覆盖已有密钥前拦一道自绘确认（2026-10-03 用户裁定）。
        // 只在**已有非空密钥**时拦：首次填写直接放行，否则每次配置都要多点一次，
        // 护栏就变成了骚扰（与「不可逆动作才确认」同一条原则）。
        const prevKey = String((models[key] || {}).apiKey || '').trim();
        const newKey = String(cfg.apiKey || '').trim();
        // F4b-M14：把输入框清空再保存，后端按「清除密钥」落盘（commands/models.rs 的空串语义），
        // 破坏面比覆盖更大 —— 旧判据只罩覆盖支，等于护栏只守了较轻的那一半。
        const clearingKey = !!prevKey && !newKey;
        // P1-7：确认件这一步原先在 try **之外** —— selfConfirm 的 Promise reject 会直接变成
        // unhandled rejection，用户看到「点保存没反应」。现在确认段自己带出口，拒了就如实
        // 记一条并停手（不带着一个不确定的 `go` 继续往下写密钥）。
        if (prevKey && (clearingKey || newKey !== prevKey)) {
          let go;
          try {
            go = await selfConfirm(clearingKey ? {
              title: `清除「${MODEL_META[key].name}」的密钥`,
              message: '将删除已保存的密钥。\n\n清除后依赖该密钥的联网功能会立即失败，旧密钥无法在本应用内找回。',
              okText: '清除密钥',
              danger: true,
              hint: '清除后需重新填写密钥并通过校验，才能恢复联网功能。'
            } : {
              title: `覆盖「${MODEL_META[key].name}」的密钥`,
              message: `将用新密钥替换已保存的密钥。\n\n覆盖后，依赖旧密钥的联网功能会立即改用新密钥，旧密钥无法在本应用内找回。`,
              okText: '覆盖保存',
              danger: true,
              // F4b-M06：这里的隐私承诺必须与同页机制一致。旧文案「密钥不会离开本机」与
              // 本窗第 3 行的「校验会把 Key 发往所填接口地址」直接冲突（同一对话框两半互斥），
              // 而接口地址允许 http://，链路可明文——不可逆动作的决策点不给错承诺。
              hint: '密钥只发送给上面填写的接口地址，不写入日志、也不上传到其它地方。接口地址填 http:// 时，密钥会明文经过网络链路。'
            });
          } catch (e) {
            log(key, '密钥确认流程中断，未做改动：' + ((e && e.message) || e), 'error');
            return;
          }
          if (!go) {
            log(key, clearingKey ? '用户取消清除密钥，未做改动' : '用户取消覆盖密钥，未做改动', 'info');
            return;
          }
        }
        btnEl.disabled = true;
        btnEl.textContent = '保存中…';
        const hasKey = !!(cfg.apiKey || '').trim();
        log(key, hasKey ? `正在保存并发送确认消息：「${VERIFY_TEXT}」…` : '正在保存配置（密钥为空，未启用，暂不发起校验）…');
        try {
          const resp = await window.api.models.save(key, cfg);
          if (resp && resp.success) {
            await load();
            const ok = !!(resp.data && resp.data.verified);
            if (ok) {
              log(key, `保存成功，模型已返回确认内容${resp.data.reply ? '：\n' + resp.data.reply : ''}\n该模型已可用于各模块的「获取AI简介」`, 'success');
              toast('success', `「${MODEL_META[key].name}」保存成功`);
            } else if (resp.data && resp.data.emptyKey) {
              log(key, '配置已保存，但密钥为空：该模型暂未启用。请填入 Access Key / API Key 后再次保存并校验', 'error');
              toast('warning', `「${MODEL_META[key].name}」已保存，填密钥后可启用`);
            } else {
              log(key, '配置已保存，但模型未返回内容，请检查地址、密钥与模型名称后再试', 'error');
              toast('warning', `「${MODEL_META[key].name}」已保存但未通过校验`);
            }
          } else {
            log(key, `保存失败：${(resp && resp.message) || '未知错误'}`, 'error');
            toast('error', `「${MODEL_META[key].name}」保存失败`);
          }
        } catch (e) {
          log(key, `保存异常：${e.message}`, 'error');
        } finally {
          btnEl.disabled = false;
          btnEl.textContent = '保存';
        }
      });
    });
  }

  async function load() {
    try {
      const resp = await window.api.settings.load();
      if (resp && resp.success && resp.data) {
        models = resp.data.models || {};
        defaults = resp.data.modelDefaults || {};
        // F4b-M13：后端为「Corrupt ≠ Absent」专留 degraded 位。不接它就把「配置读坏了」
        // 画成「还没配」——用户会去重复填写而不是查日志，且后续保存会覆盖掉可恢复的原文件。
        if (resp.degraded === true) {
          toast('error', '本机模型配置读取异常（文件损坏或解密失败），下面是空配置，请勿直接保存');
        }
      } else {
        toast('error', '读取模型配置失败：' + ((resp && resp.message) || '无回执') + '（下面是空配置，请勿直接保存）');
      }
    } catch (e) {
      toast('error', '读取模型配置失败：' + ((e && e.message) || e));
    }
    render();
  }

  function closeWindow() {
    // 审查 v2-M22（v1 L13 未修）：关窗是浮动 Promise，子窗此前一条 rejection 监听都没有
    // —— 失败时窗口留着、界面什么都不说。出口动作必须给可见回执。
    if (window.api?.modelsWindow?.close) {
      window.api.modelsWindow.close().catch((e) => toast('error', '关闭窗口失败：' + ((e && e.message) || e)));
    } else {
      window.close();
    }
  }

  // 恒浅色（v2.1：应用固定浅色，不再跟随系统主题；v2.8.0 清理死代码不再 remove theme-dark）
  function applyTheme() {
    document.body.classList.add('theme-light');
  }

  function init() {
    body = $('mwBody');
    els.refresh = $('mwRefreshBtn');
    els.close = $('mwCloseBtn');
    els.refresh?.addEventListener('click', () => load());
    els.close?.addEventListener('click', closeWindow);
    // A3-M03：Esc 只关最上层——本窗会起 modal.confirm（.usage-backdrop），确认框开着时
    // Esc 归它，不能连子窗一起关。同 residue-window/process-manager 的守卫口径。
    document.addEventListener('keydown', e => {
      if (e.key !== 'Escape') return;
      if (document.querySelector('.usage-backdrop')) return;
      closeWindow();
    });
    applyTheme();
    load();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();