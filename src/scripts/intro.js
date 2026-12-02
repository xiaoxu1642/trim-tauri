// intro.js - 本地简介库 + 联网 AI 简介面板
// 1) 本地简介：随应用分发的离线简介库（src-tauri/data/item-intro.json，编译期内嵌），覆盖
//    电脑优化中心全部优化项、启动项管理（按名称关键字/来源）、右键管理（按分类）。
// 2) 联网 AI 简介：默认不发起任何请求；只有在详情/简介弹窗打开后，
//    由用户再次点击「获取AI简介」才调用所选大模型生成，三个模块各自独立。
(function () {
  'use strict';

  let introData = null;
  let loading = null;

  const SCOPE_LABEL = {
    optimizer: '电脑优化中心',
    startup: '启动项管理',
    contextmenu: '右键管理',
    memoryclean: '内存清理',
    maintenance: '系统维护',
    residue: '应用卸载残留',
    uninstallapp: '软件卸载·应用详情'
  };

  function escapeHtml(text) { return window.ds.esc(text); }

  // 加载本地简介库（主进程读取 src-tauri/data/item-intro.json）
  function load() {
    if (introData) return Promise.resolve(introData);
    if (loading) return loading;
    // F3-K01：失败不写缓存也不留 loading。旧写法把空库写进 introData 且 loading 永不复位，
    // 一次瞬时失败就让本窗口的简介永久为空；现在失败/未命中只给本次调用返回空库，
    // 下一次 load() 重新读取（成功时 introData 已就位，复位无副作用）。
    const pending = (async () => {
      try {
        if (window.api?.intro?.load) {
          const resp = await window.api.intro.load();
          if (resp && resp.success && resp.data) {
            introData = resp.data;
            uninstallKeys = null;
            return introData;
          }
        }
      } catch (e) { /* 读取失败时回落为空库，由各模块使用兜底文案 */ }
      return { scopes: {} };
    })();
    loading = pending;
    pending.finally(() => { if (loading === pending) loading = null; });
    return pending;
  }

  function scopeConfig(scope) {
    const scopes = (introData && introData.scopes) || {};
    return scopes[scope] || {};
  }

  function compact(text, maxLength) {
    const value = String(text || '').replace(/\s+/g, ' ').trim();
    return value.length > maxLength ? value.slice(0, maxLength - 1) + '…' : value;
  }

  function appendFacts(base, facts) {
    const detail = facts.filter(Boolean).join('；');
    return detail ? `${base} 条目信息：${detail}。` : base;
  }

  // 电脑优化中心：按优化项 id 精确匹配，其次按所属分组，最后兜底
  // v0.4.9 RAINZ 对标 §3.4：byId 值兼容两种形状 ——
  //   · 旧：`"一段简介文本"`（string）
  //   · 新：`{desc, tips?}`（对象；tips 是 {normal, game, office} 三档场景建议）
  // 迁移窗口内两种都吃，之后新增项一律走 {desc} 对象；`check-item-intro.mjs` ① 会盯形状。
  function normalizeIntro(entry) {
    if (typeof entry === 'string') return { desc: entry, tips: null };
    if (entry && typeof entry === 'object' && typeof entry.desc === 'string') {
      return { desc: entry.desc, tips: entry.tips || null };
    }
    return { desc: '', tips: null };
  }

  function getOptimizer(item) {
    const cfg = scopeConfig('optimizer');
    const byId = cfg.byId || {};
    const byGroup = cfg.byGroup || {};
    const id = String((item && (item.id || item.optionId)) || '').trim();
    if (id && byId[id]) {
      const n = normalizeIntro(byId[id]);
      return { text: n.desc, level: 'item', label: '本项简介' };
    }
    if (item && item.desc) return { text: String(item.desc), level: 'item', label: '本项简介' };
    const group = String((item && (item.group || item.category)) || '').trim();
    if (group && byGroup[group]) return { text: byGroup[group], level: 'group', label: group + '（分组简介）' };
    return { text: cfg.default || '', level: 'default', label: '通用说明' };
  }

  // 三档场景建议：只在 byId 里显式填了 tips 的项返回对象；其他一律 null（面板不渲染空壳）。
  // 与 check-item-intro ② 契约绑定：三档要么全在、要么整段没有。
  function getOptimizerTips(item) {
    const cfg = scopeConfig('optimizer');
    const byId = cfg.byId || {};
    const id = String((item && (item.id || item.optionId)) || '').trim();
    if (!id || !byId[id]) return null;
    const n = normalizeIntro(byId[id]);
    return n.tips;
  }

  // 启动项管理：按名称关键字匹配，其次按来源（注册表/启动文件夹/计划任务），最后兜底
  function getStartup(item) {
    const cfg = scopeConfig('startup');
    const byName = cfg.byName || {};
    const bySource = cfg.bySource || {};
    const name = String((item && item.name) || '').toLowerCase();
    if (name) {
      const keys = Object.keys(byName);
      // 优先匹配最长的关键词，避免「QQ」被更短的通用词抢占
      keys.sort((a, b) => b.length - a.length);
      for (const key of keys) {
        if (name.includes(String(key).toLowerCase())) {
          return {
            text: appendFacts(byName[key], [
              item.publisher ? `发布者为 ${compact(item.publisher, 60)}` : '',
              item.enabled === false ? '当前已禁用' : item.enabled === true ? '当前已启用' : '',
              item.location ? `来源位置为 ${compact(item.location, 100)}` : ''
            ]),
            level: 'name',
            label: '本项简介'
          };
        }
      }
    }
    const source = String((item && item.source) || '').trim();
    const base = (source && bySource[source]) || cfg.default || '';
    return {
      text: appendFacts(base, [
        item.name ? `名称为 ${compact(item.name, 80)}` : '',
        item.publisher ? `发布者为 ${compact(item.publisher, 60)}` : '',
        item.enabled === false ? '当前已禁用' : item.enabled === true ? '当前已启用' : '',
        item.command ? `登录时执行 ${compact(item.command, 140)}` : '',
        item.location ? `来源位置为 ${compact(item.location, 100)}` : ''
      ]),
      level: source && bySource[source] ? 'source' : 'default',
      label: '条目简介'
    };
  }

  // 右键管理：按分类匹配，其次按是否第三方，最后兜底
  function getContextmenu(item) {
    const cfg = scopeConfig('contextmenu');
    const byCategory = cfg.byCategory || {};
    const category = String((item && item.category) || '').trim();
    const base = (category && byCategory[category]) || cfg.default || '';
    return {
      text: appendFacts(base, [
        item.name ? `菜单项为 ${compact(item.name, 80)}` : '',
        item.company ? `发布者为 ${compact(item.company, 60)}` : '',
        item.isThirdParty === true ? '属于第三方扩展' : item.isThirdParty === false ? '属于系统或已注册组件' : '',
        item.risk === 'protected' ? '受系统保护' : '',
        item.enabled === false ? '当前已禁用' : item.enabled === true ? '当前已启用' : '',
        (item.regPath || item.location) ? `注册位置为 ${compact(item.regPath || item.location, 120)}` : ''
      ]),
      level: category && byCategory[category] ? 'category' : 'default',
      label: '条目简介'
    };
  }

  // 内存清理：按区域 id 精确匹配，其次兜底
  function getMemoryclean(item) {
    const cfg = scopeConfig('memoryclean');
    const byId = cfg.byId || {};
    const id = String((item && (item.id || item.name)) || '').trim();
    if (id && byId[id]) return { text: byId[id], level: 'item', label: '本项简介' };
    return { text: cfg.default || '', level: 'default', label: '通用说明' };
  }

  // 应用卸载残留（v0.7.0）：按后端给的稳定 `class` 命中，其次按来源链 origin，最后兜底。
  // 为什么按 class/origin 而不按 target 文本：target 是本机路径，逐台不同、也最不适合当键；
  // 而 contribs 的 code 与 class 是后端稳定标识（方案 §6：按 code 寻址不按文案寻址）。
  function getResidue(item) {
    const cfg = scopeConfig('residue');
    const byClass = cfg.byClass || {};
    const cls = String((item && (item.class || item.deadClass)) || '').trim();
    const origin = String((item && item.origin) || '').trim();
    const hit = (cls && byClass[cls]) || (origin && byClass[origin]) || '';
    const base = hit || cfg.default || '';
    const facts = [
      item && item.target ? `落点为 ${compact(item.target, 140)}` : '',
      item && item.kind ? `形状为 ${compact(KIND_TEXT[item.kind] || item.kind, 24)}` : '',
      item && item.reason ? `本轮判定：${compact(item.reason, 90)}` : '',
      // 勾选初值自 2026-10-15 起读后端 `defaultChecked`（生产者只在 residue.rs / residue_update.rs，
      // 不是规则库里的字段）——「默认不勾」这个事实要在简介里说清，否则用户以为整表都会删
      item && item.defaultChecked === false ? '该项默认不勾选，需手动勾上才会删' : ''
    ];
    return {
      text: appendFacts(base, facts),
      level: hit ? 'class' : 'default',
      label: hit ? '本类残留说明' : '通用说明'
    };
  }

  const KIND_TEXT = { reg_key: '注册表项', reg_value: '注册表值', folder: '目录', file: '文件', shortcut: '快捷方式' };

  // 软件卸载页「应用详情」：按显示名关键字匹配（长关键字优先），与 startup.byName 同一套
  // 命中口径。为什么按关键字而不是精确名：卸载列表里的显示名带版本号与语言后缀
  // （`7-Zip 26.04 (x64)`、`WPS Office (12.1.0.29670)`），精确名匹配几乎必然落空。
  let uninstallKeys = null;
  function getUninstallApp(item) {
    const cfg = scopeConfig('uninstallapp');
    const byName = cfg.byName || {};
    const name = String((item && item.name) || '').toLowerCase();
    if (name) {
      if (!uninstallKeys) {
        uninstallKeys = Object.keys(byName).sort((a, b) => b.length - a.length);
      }
      for (const key of uninstallKeys) {
        if (name.includes(String(key).toLowerCase())) {
          return { text: byName[key], level: 'name', label: '本应用简介' };
        }
      }
    }
    return { text: cfg.default || '', level: 'default', label: '通用说明' };
  }

  function getLocal(scope, item) {
    if (scope === 'optimizer') return getOptimizer(item);
    if (scope === 'startup') return getStartup(item);
    if (scope === 'memoryclean') return getMemoryclean(item);
    // 必须显式列出 residue：这里原本只有三条分支 + 落到 getContextmenu 的兜底，
    // 新 scope 不加分支的话不会报错，而是**静默拿右键管理的简介**去解释一个服务键。
    if (scope === 'residue') return getResidue(item);
    // 同理显式列出 uninstallapp：漏了会静默拿「右键管理」的简介去解释一个已安装应用。
    if (scope === 'uninstallapp') return getUninstallApp(item);
    return getContextmenu(item);
  }

  // 当前生效模型（统筹全局：读取「大模型管理」设置的全局模型，未取到时回落为「未选择」）
  async function currentModelName(scope) {
    try {
      if (window.api?.settings?.load) {
        const resp = await window.api.settings.load();
        // F3-M09：配置读坏 ≠ 确未配置——前者给错误态+重试，不回落「未启用」也不自动开窗。
        if (!resp || resp.degraded === true || resp.success === false) {
          return { key: '', name: '', enabled: false, verified: false, degraded: true, error: (resp && (resp.message || resp.degradedReason)) || '配置读取失败' };
        }
        const scopes = (resp && resp.data && resp.data.aiScopes) || {};
        const models = (resp && resp.data && resp.data.models) || {};
        const list = (resp && resp.data && resp.data.modelList) || [];
        const key = scopes.global || '';
        if (!key) return { key: '', name: '未启用', enabled: false, verified: false, unconfigured: true };
        const meta = list.find(m => m.key === key);
        if (meta) return { key, name: meta.displayName || meta.label, enabled: !!meta.enabled, verified: !!meta.verified };
        const cfg = models[key] || {};
        if (!meta && !cfg.label && !cfg.customName) {
          return { key, name: '未启用', enabled: false, verified: false, unconfigured: true };
        }
        const name = key === 'custom' ? (cfg.customName || '自定义模型')
          : key === 'baidu_pro' ? '百度千帆'
            : (cfg.label || key);
        return { key, name, enabled: !!cfg.enabled, verified: !!cfg.verified };
      }
    } catch (e) {
      // F3-M09：IPC 拒绝同样是「读取失败」，不能静默回落成「未配置」。
      return { key: '', name: '', enabled: false, verified: false, degraded: true, error: (e && e.message) || '配置读取失败' };
    }
    return { key: '', name: '未启用', enabled: false, verified: false, unconfigured: true };
  }

  // ==================== 简介面板（三个模块共用） ====================
  // 行为：打开详情时只展示本地简介；联网 AI 简介必须再次点击「获取AI简介」才请求大模型。
  async function mountIntroPanel(opts) {
    const mount = opts && opts.mount;
    if (!mount) return;
    const scope = (opts && opts.scope) || 'contextmenu';
    const name = String((opts && opts.name) || '').trim();
    const company = String((opts && opts.company) || '').trim();
    const item = (opts && opts.item) || { name, company };
    // 外发明细（只有 residue 档用得上）：{target,kind,class} 三键，
    // 白名单在后端 residue_detail_line 里再过一遍 —— 前端列全不等于能发全。
    const detail = (opts && opts.detail) || null;

    await load();
    const local = getLocal(scope, item);
    // 三档场景建议：只对 optimizer 生效；未填 tips 的项返回 null，本段整块不渲染（不留空壳）。
    const tips = scope === 'optimizer' ? getOptimizerTips(item) : null;
    const tipsHtml = tips
      ? `
        <div class="intro-block intro-tips" role="group" aria-label="按场景看建议">
          <div class="intro-block-head">
            <span class="intro-block-title">按场景看建议</span>
          </div>
          <div class="intro-tips-list">
            <div class="intro-tips-row"><span class="intro-tips-key">日常</span><span class="intro-tips-val">${escapeHtml(tips.normal || '')}</span></div>
            <div class="intro-tips-row"><span class="intro-tips-key">游戏</span><span class="intro-tips-val">${escapeHtml(tips.game || '')}</span></div>
            <div class="intro-tips-row"><span class="intro-tips-key">办公</span><span class="intro-tips-val">${escapeHtml(tips.office || '')}</span></div>
          </div>
        </div>`
      : '';

    mount.innerHTML = `
      <div class="intro-panel" data-scope="${escapeHtml(scope)}">
        <div class="intro-block intro-local">
          <div class="intro-block-head">
            <span class="intro-block-title">本地简介</span>
          </div>
          <div class="intro-local-text">${escapeHtml(local.text || '暂无本地简介')}</div>
        </div>
        ${tipsHtml}
        <div class="intro-block intro-ai">
          <div class="intro-block-head">
            <span class="intro-block-title">联网 AI 简介</span>
          </div>
          <div class="intro-ai-content" data-role="content"></div>
          <div class="intro-ai-actions">
            <span data-role="fetch">${ds.ui.buttonHtml({ variant: 'secondary', size: 'small', text: '获取AI简介' })}</span>
            <span data-role="pick">${ds.ui.buttonHtml({ variant: 'secondary', size: 'small', text: '选择模型' })}</span>
            <span data-role="manage">${ds.ui.buttonHtml({ variant: 'secondary', size: 'small', text: '去设置' })}</span>
          </div>
        </div>
      </div>
    `;

    const contentEl = mount.querySelector('[data-role="content"]');
    const fetchBtn = mount.querySelector('[data-role="fetch"] button');
    const pickBtn = mount.querySelector('[data-role="pick"] button');
    const manageBtn = mount.querySelector('[data-role="manage"] button');

    // 审查 v2-M22（v1 L13 未修部分）：开窗是**面向用户**的动作，原先是浮动 Promise ——
    // open 失败既不提示也不落日志，用户点了就是「没反应」，事后日志里也查不到。
    // 统一走这个出口：失败必给 toast + 落日志。
    // P3-5（F3-G-3）：本面板在主窗与残留副窗都会挂载 —— 反馈出口必须两窗可用：
    // 主窗有 window.app（toast/log），副窗只有 subToast 与 log_write 通道。
    function toastOut(type, msg) {
      window.ds.ui.message({ type, text: msg });
    }
    function logOut(level, msg) {
      if (window.app?.log) window.app.log(level, msg);
      else {
        // F3-L02：log_write 的 reject 不进同步 catch，须显式吞掉（副窗日志通道不可用
        // 属环境降级，不该把「记一条日志失败」再变成一条全局未捕获拒绝）
        try { window.api?.log?.write?.(level, msg)?.catch?.(function () {}); } catch (e) { /* 日志通道不可用则静默 */ }
      }
    }
    function openModelsWindow() {
      if (!window.api?.modelsWindow?.open) {
        toastOut('warning', '当前环境不支持打开大模型管理窗口');
        return;
      }
      Promise.resolve(window.api.modelsWindow.open()).catch((e) => {
        const msg = (e && e.message) || String(e);
        toastOut('error', '打开「大模型管理」窗口失败：' + msg);
        logOut('error', '打开大模型管理窗口失败: ' + msg);
      });
    }

    async function fetchAi(force) {
      if (!window.api?.aidesc) {
        contentEl.innerHTML = '<div class="intro-ai-fail">当前环境不支持联网 AI 简介</div>';
        return;
      }
      const modelInfo = await currentModelName(scope);
      if (modelInfo.degraded) {
        // F3-M09：配置损坏/读取失败时不自动打开管理窗，给可见错误与重试。
        contentEl.innerHTML = `
          <div class="intro-ai-fail">配置读取失败：${escapeHtml(modelInfo.error || '未知错误')}</div>
          <button class="intro-ai-retry" data-role="retry-read" type="button">重试读取</button>`;
        contentEl.querySelector('[data-role="retry-read"]')?.addEventListener('click', () => fetchAi(!!force));
        return;
      }
      // 确未配置 → 停在「未启用」，由用户手动打开模型管理（不自动弹窗）。
      if (!modelInfo.enabled) {
        contentEl.innerHTML = `
          <div class="intro-ai-fail">${modelInfo.unconfigured ? '尚未配置可用模型' : `「${escapeHtml(modelInfo.name)}」未启用`}，请在「设置 - 大模型管理」中配置后重试。</div>
          <button class="intro-ai-retry" data-role="open-models" type="button">打开大模型管理</button>`;
        contentEl.querySelector('[data-role="open-models"]')?.addEventListener('click', openModelsWindow);
        return;
      }
      fetchBtn.disabled = true;
      fetchBtn.textContent = '获取中…';
      contentEl.innerHTML = '<div class="intro-ai-skeleton"><span></span><span></span></div>';
      try {
        const resp = await window.api.aidesc.get(name, company, !!force, scope, detail);
        if (resp && resp.success && resp.data && resp.data.desc) {
          contentEl.innerHTML = `
            <div class="intro-ai-text">${escapeHtml(resp.data.desc)}</div>
            <div class="intro-ai-meta">来源：${escapeHtml(resp.data.source || modelInfo.name)}${resp.data.cached ? ' · 缓存' : ''}</div>`;
        } else if (resp && (resp.state === 'disabled' || resp.message === 'disabled')) {
          const disabledText = resp.message === 'disabled'
            ? `「${escapeHtml(modelInfo.name)}」未启用，请在「设置 - 大模型管理」中启用后重试。`
            : escapeHtml(resp.message || '大模型尚未配置，请在「设置 - 大模型管理」中配置后重试。');
          contentEl.innerHTML = `<div class="intro-ai-fail">${disabledText}</div>`;
        } else {
          contentEl.innerHTML = `
            <div class="intro-ai-fail">${escapeHtml((resp && resp.message) || '暂时无法获取该条目的简介')}</div>
            <button class="intro-ai-retry" data-role="retry" type="button">🔄 重新获取</button>`;
          contentEl.querySelector('[data-role="retry"]')?.addEventListener('click', () => fetchAi(true));
        }
      } catch (e) {
        contentEl.innerHTML = `<div class="intro-ai-fail">获取失败：${escapeHtml(e.message)}</div>`;
      } finally {
        fetchBtn.disabled = false;
        fetchBtn.textContent = '获取AI简介';
      }
    }

    // fetchAi 内部已有 try/catch，但 await currentModelName 之前就抛的话仍是浮动 Promise
    // （v2-M22：点了没反应、日志里也查不到）—— 两个异步出口统一在此兜一手，只落日志不叠弹窗。
    fetchBtn.addEventListener('click', () => {
      Promise.resolve(fetchAi(false)).catch((e) => {
        logOut('error', 'AI 简介获取异常: ' + ((e && e.message) || e));
      });
    });
    pickBtn.addEventListener('click', async () => {
      if (window.modelpicker && typeof window.modelpicker.open === 'function') {
        try {
          await window.modelpicker.open(scope);
        } catch (e) {
          const msg = (e && e.message) || String(e);
          toastOut('error', '打开模型选择器失败：' + msg);
          logOut('error', '打开模型选择器失败: ' + msg);
        }
      } else {
        toastOut('warning', '模型选择暂不可用，请稍后重试');
      }
    });
    manageBtn.addEventListener('click', () => openModelsWindow());
  }

  window.intro = { load, getLocal, getOptimizer, getOptimizerTips, getStartup, getContextmenu, getMemoryclean, getUninstallApp, mountIntroPanel, currentModelName, SCOPE_LABEL };
})();
