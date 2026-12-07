// app.js - 主应用逻辑
// 负责页面路由、模态框、Toast、IPC 桥接、设置
(function () {
  'use strict';

  // 启动黑闪修复：首帧上报只由 tauri-api.js 在自身末尾调用一次 notifyFirstPaint()。
  // C-05（F3-L11）口径订正：不是「等 DOMContentLoaded 才发首帧」——本文件以 defer 加载，
  // 执行时 `document.readyState` 已是 `interactive`，走的是 `arm()` **立即**双 rAF + 200ms 竞速（取数命令：读 src/scripts/tauri-api.js 的 arm() 里 setTimeout(send, …) 的实参）；
  // 只有 `readyState === 'loading'` 时才挂 DCL 监听兜底（正常路径走不到）。
  // 本文件原先在第 8 行又调了一次（F3-M08）：tauri-api 在 defer 序中先于
  // app.js，那次就是第二次——两份 DCL 监听 + 两次 invoke，而「尽早触发」的前提并不成立（真正发送本来就要等 DCL）。

  // 审查 L13 → v2-M22：全局兜底 unhandledrejection 的真源已挪进 ds.js（⑪ 节）——原先只有主窗这一份，四个子窗
  // 一条监听都没有，子窗里的异步失败零痕迹。ds.js 在 index.html 里先于 app.js 加载并置 window.__dsErrGuard，
  // 故正常路径不在此注册（免得一条 rejection 落两行日志），只在 ds.js 缺席（裸浏览器预览/加载失败）时就地补装。
  if (!window.__dsErrGuard) {
    window.addEventListener('unhandledrejection', (event) => {
      const reason = event && event.reason;
      const text = reason && reason.message ? reason.message : String(reason);
      console.error('[Trim] 未处理的 Promise 拒绝:', reason);
      try { window.logger?.write?.('error', '未处理的 Promise 拒绝: ' + text); } catch (e) {}
    });
  }

  // F3-L03：IPC 订阅的返回值是同步退订函数（tauri-api.js 的 onEvent 契约），此前注册后即弃——接线一旦复用
  // （init 重跑/窗口级回收）订阅只增不减。统一收账并提供退订出口；当前 init() 单次执行无叠加，出口属窗口级
  // 回收时的保险，不主动调用（与 modal.destroy 同口径：时机由调用方定，不在这里猜）。
  const _ipcDisposers = [];
  function trackSubscription(unsub) {
    if (typeof unsub === 'function') _ipcDisposers.push(unsub);
  }
  function teardownSubscriptions() {
    while (_ipcDisposers.length) {
      try { _ipcDisposers.pop()(); } catch (e) { /* 重复退订无副作用，忽略 */ }
    }
  }

  // 侧边栏折叠/展开
  const SIDEBAR_KEY = 'trim-sidebar-collapsed';

  function getSidebarCollapsed() {
    try { return localStorage.getItem(SIDEBAR_KEY) === 'true'; } catch (e) { return false; }
  }

  function setSidebarCollapsed(collapsed) {
    try { localStorage.setItem(SIDEBAR_KEY, String(collapsed)); } catch (e) {}
  }

  function applySidebarState(collapsed) {
    const sidebar = document.getElementById('sidebar');
    if (!sidebar) return;
    sidebar.classList.toggle('collapsed', collapsed);
  }

  function toggleSidebar() {
    const sidebar = document.getElementById('sidebar');
    if (!sidebar) return;
    const collapsed = sidebar.classList.toggle('collapsed');
    setSidebarCollapsed(collapsed);
    // v3.2.0（侧边岛滑块）：折叠剧变菜单项尺寸/位置，滑块坐标必须立即重算（瞬切不动画）
    window.liquidBar?.refreshAll?.(false);
  }

  // Motion.Lab ripple-click：事件委托覆盖动态创建的弹窗按钮。波纹节点绝对定位脱离文档流（见 main.css 的
  // .btn > .btn-ripple），在 animationend 与兜底定时器双重保障下移除，避免 DOM 累积。
  var RIPPLE_DURATION = 480;
  function setupButtonMotion() {
    document.addEventListener('pointerdown', (event) => {
      const button = event.target?.closest?.('.btn');
      if (!button || button.disabled || button.getAttribute('aria-disabled') === 'true') return;
      // 偏好减弱动效时完全不建节点，避免 animationend 不触发造成的泄漏
      if (window.ds?.reducedMotion?.()) return;
      const rect = button.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const ripple = document.createElement('span');
      ripple.className = 'btn-ripple';
      ripple.style.left = `${event.clientX - rect.left}px`;
      ripple.style.top = `${event.clientY - rect.top}px`;
      const diameter = Math.max(rect.width, rect.height) * 1.35;
      ripple.style.width = `${diameter}px`;
      ripple.style.height = `${diameter}px`;
      const remove = () => ripple.remove();
      ripple.addEventListener('animationend', remove, { once: true });
      // 兜底：若动画被浏览器跳过（标签页后台、reduced-motion 中途切换等），仍能清理节点
      setTimeout(remove, RIPPLE_DURATION + 200);
      button.appendChild(ripple);
    }, { passive: true });
  }

  // 侧边栏子菜单（父级条目箭头）展开/折叠状态持久化
  const NAVSUB_KEY_PREFIX = 'trim-navsub-';

  // 返回 null 表示用户从未手动设置过；业务层据此决定默认展开策略
  function getNavSubExpanded(key) {
    try {
      const val = localStorage.getItem(NAVSUB_KEY_PREFIX + key);
      if (val === null) return null;
      return val === 'true';
    } catch (e) { return null; }
  }

  function setNavSubExpanded(key, expanded) {
    try { localStorage.setItem(NAVSUB_KEY_PREFIX + key, String(expanded)); } catch (e) {}
  }

  // 默认展开策略：所有父级分组默认折叠；右键管理分类树的展开/收起由页面切换驱动
  function getNavSubDefaultExpanded(key) {
    return false;
  }

  function applyNavSubState(key, expanded) {
    const item = document.querySelector(`[data-nav-toggle="${key}"]`);
    const submenu = document.querySelector(`[data-nav-submenu="${key}"]`);
    item?.classList.toggle('expanded', expanded);
    submenu?.classList.toggle('expanded', expanded);
    // P3-1（可达性）：展开态同步给箭头按钮（读屏据此播报「已展开/已折叠」）
    item?.querySelector('.nav-parent-toggle')?.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    if (submenu) {
      // 审查 M-12：折叠态的 max-height:0 + opacity:0 只裁剪绘制，内部按钮仍在 Tab 序列里——默认全折叠的子菜单
      // （磁盘测速/网络测速/网络检测）会收下看不见的焦点。inert 是语义级「不可交互」，焦点与读屏都跳过整个子树，
      // 且不像 visibility:hidden 那样要管 transitionend 时机（inert 不参与 max-height 过渡）。
      submenu.inert = !expanded;
      // 展开时回填带缓冲的 max-height：内容高度 + 缓冲，避免展开后滚动条出现/文本回流导致的轻微裁切
      // （收起时清空内联样式，回退到 CSS 的 max-height:0）
      if (expanded) {
        // 只为内容高度增加少量缓冲，避免固定 600px 把侧栏黑底撑到页底。
        // 上限仍保留，防止极长分类树把底部设置区推出可视范围。
        submenu.style.maxHeight = Math.min(600, submenu.scrollHeight + 16) + 'px';
      } else {
        submenu.style.maxHeight = '';
      }
    }
    // v3.2.0（侧边岛滑块）：子菜单展开/收起推开下方菜单项，滑块坐标立即重算（瞬切不动画，
    // 选项切换的滑动动画由点击 .nav-item 的 click 捕获另行触发）
    window.liquidBar?.refreshAll?.(false);
  }

  function toggleNavSub(key) {
    const item = document.querySelector(`[data-nav-toggle="${key}"]`);
    const expanded = !item?.classList.contains('expanded');
    applyNavSubState(key, expanded);
    setNavSubExpanded(key, expanded);
    if (expanded) {
      // 展开后将子菜单滚动到导航可见区域，避免窗口较矮时看不到全部分类
      // 审查 L16：CSS 的 prefers-reduced-motion 通配归零管不到 JS 传进去的 scroll 选项，
      // 必须在这里自己求值 —— 否则系统关掉动画的用户仍会被这段 smooth 滚动推着走。
      const reduce = !!window.ds?.reducedMotion?.();
      document.querySelector(`[data-nav-submenu="${key}"]`)?.scrollIntoView({
        block: 'nearest',
        behavior: reduce ? 'auto' : 'smooth',
      });
    }
    return expanded;
  }

  // 渲染脚本按需加载（v3.7.0 议题五）：非首屏脚本从 index.html 摘出，进入对应页面（或首帧空闲）时动态注入；
  // 改造前 38 个脚本标签全部同步加载、启动时一次性 init，首屏解析量级约 0.8 MB。
  // 选型：动态 script 注入与现有 CSP（script-src 只允许 self）完全兼容，无需把现盘 IIFE 脚本
  // （src/scripts/*.js，现算：rg -c "^\s*\(function" src/scripts/*.js）改成 ESM、无需构建步骤、
  // 零新增依赖（AGENTS.md §2 红线）。数组内按依赖顺序排列，先加载的先执行（如 modelpicker ← intro ← contextmenu）。
  // P1（2026-11-17）：cleanup 依赖组收敛为单一定义 CLEANUP_BUNDLE —— backups 是独立路由但钩子住在
  // cleanup.js（onBackupsEnter），依赖与 cleanup 完全同组；原先两份逐字清单靠「改一边必须改另一边」的
  // 注释约束同步，现在共享同一常量，改一处两条路由同时生效。
  const CLEANUP_BUNDLE = [
    // v3 C（2026-10-02）：磁盘清理域两份脚本从 index.html 摘出，进页时按需注入（首屏最重的两块）。
    // 顺序固定 —— fallback 先于 cleanup：cleanup.js 的顶层 IIFE 要读 window.CLEANUP_RULES_FALLBACK 构建分类。
    // 性能批次①(a)：xtable.js 摘出首屏后前置到本清单最前 —— cleanup.js 调它的 sortItems / renderHeader /
    // buildLayout / bindHeader / createVirtualList / middleEllipsis，不在 cleanup.js 之前就 ReferenceError。
    'scripts/xtable.js', 'scripts/cleanup-fallback.generated.js', 'vendor/litebox.js', 'scripts/cleanup.js'
  ];
  const PAGE_SCRIPTS = {
    cleanup: CLEANUP_BUNDLE,
    backups: CLEANUP_BUNDLE,
    // 查找器子视图（重复文件/空文件/磁盘分析）才需要 finder.js
    'cleanup-finder': ['scripts/finder.js'],
    // 软件卸载（卸载域 MVP 2026-09-28）：进页加载，脚本自初始化（readyState 守卫）
    // 2026-11-12：应用详情二级页要读本地简介库（window.intro），故前置 modelpicker + intro
    // ——顺序即依赖序，与 contextmenu/startup 同口径（intro 依赖 modelpicker 的 SCOPE_META）。
    uninstall: ['scripts/modelpicker.js', 'scripts/intro.js', 'scripts/uninstall.js'],
    // sysrestore.js 的入口按钮（btnSysRestore）挂在「系统优化」页内，故随 optimizer 一并加载；peripheral.js 提供
    // 「更多调优项」的应用内弹窗（window.peripheral.open），也随本页注入。
    // 性能批次①(a) 的漏项补票（2026-10-14 用户报「看板列叠在一起」）：xtable.js 摘出首屏时只按「读不到会抛
    // ReferenceError」的消费方补了 cleanup/backups，漏了 optimizer/contextmenu——这两页读 window.kanbanMasonry，
    // 而读不到时静默跳过，于是 .opt-col / .ctx-col 保持 position:absolute 却没有行内 left/top、全部叠在原点
    // （症状是整页文字两层错位重影，看着像 GPU 花屏，实际是布局引擎根本没跑）。
    optimizer: ['scripts/xtable.js', 'scripts/optimizer.js', 'scripts/peripheral.js', 'scripts/sysrestore.js'],
    // 性能批次①(a)：icon-fallback.js 摘出首屏后前置到这里和 startup —— contextmenu.js 的 openDetail() 与
    // startup.js 的 applyStartupIcons() 都在运行时读 window.iconFallback，读不到时静默 return（不抛错），
    // 症状是「图标兜底失效、整页只剩 SVG 色块」，比崩更难查 ⇒ 必须前置才不留坑。
    contextmenu: ['scripts/xtable.js', 'scripts/icon-fallback.js', 'scripts/modelpicker.js', 'scripts/intro.js', 'scripts/contextmenu.js'],
    startup: ['scripts/icon-fallback.js', 'scripts/modelpicker.js', 'scripts/intro.js', 'scripts/startup.js'],
    maintenance: ['scripts/maintenance.js'],
    memoryclean: ['scripts/modelpicker.js', 'scripts/intro.js', 'scripts/memoryclean.js'],
    diskbench: ['scripts/diskbench.js'],
    netspeed: ['scripts/netspeed-detector.js', 'scripts/realtime.js', 'scripts/netspeed.js'],
    netcheck: ['scripts/netcheck.js'],
    runtimes: ['scripts/runtimes.js'],
    quickcmds: ['scripts/quickcmds-data.js', 'scripts/quickcmds.js'],
    // 设置页：路径绑定 + 三个外观面。顺序即依赖序（外观层最先，入口最后装配）；
    // 两个清单（本表与 IDLE_SCRIPTS）必须同序列全，见 IDLE_SCRIPTS 上方的说明。
    settings: ['scripts/pathbinding-appearance.js',
      'scripts/pathbinding-background.js',
      'scripts/pathbinding-wallpaper.js', 'scripts/pathbinding.js'],
    // Windows设置 页：syspanel.js + 「Windows 更新」三态（走 optimizer.js 的 executeOption；看板渲染依赖 xtable，须前置同注入）。
    'windows-settings': ['scripts/xtable.js', 'scripts/optimizer.js', 'scripts/syspanel.js']
  };
  // 需要显式调用 init() 的模块：这些文件加载时不会自执行 init。
  // 未列入的是自初始化件（DOMContentLoaded 自执行或纯数据/工具）——再调一次会重复绑定监听器。
  // F3-L02：fontmanager / intro 不在本集合——两者都没有 init 导出（入口分别是
  // fontmanager.restore() 与按需懒加载的面板），留在集合里只是记一笔空账。
  const MODULES_NEEDING_INIT = new Set([
    'cleanup', 'contextmenu', 'deviceinfo', 'diskbench',
    'maintenance', 'memoryclean', 'netcheck', 'netspeed', 'optimizer', 'overview',
    'pathbinding', 'quickcmds', 'realtime', 'runtimes', 'startup', 'syspanel', 'sysrestore'
  ]);
  // 首帧后空闲加载：视觉增强 + 自动更新 UI（不阻塞首帧）。pathbinding 家族也放这里——cleanup.js 的
  // QQ/微信文件清理会读它的路径配置，空闲期预取可避免用户点扫描时配置还没就位。
  // 家族内五项的先后就是依赖序：外观层（镜像/真源口径）最先，入口 pathbinding.js 最后装配；
  // 入口若排前面，init 会在面板模块求值前跑，各面 init 全是 undefined。
  const IDLE_SCRIPTS = [
    'scripts/a11y-live.js',
    'scripts/mouse-trail.js',
    'scripts/tilt.js',
    // 极光琉璃 B-P3：氛围场与首屏入场编排。放空闲清单而不是首屏 —— 它只做装饰，
    // 晚一拍挂上正好接在开屏退场之后，也避免给首屏关键路径加字节（check-first-paint）。
    'scripts/aurora.js',
    // 提案 V1：星云环境层。同 aurora 的「装饰走空闲清单」口径（百毫秒级节拍重绘，无首屏字节）。
    'scripts/nebula.js',
    // P1（2026-11-02）：液态玻璃从首屏移入空闲清单（视觉增强、全部 `?.` 调用）；
    // 仍排在 spotlight.js 之前 —— 首屏 tag 顺序的既有约束在这里继续成立。
    'scripts/liquid-glass.js',
    'scripts/spotlight.js',
    'scripts/updater-ui.js',
    'scripts/pathbinding-appearance.js',
    'scripts/pathbinding-background.js',
    'scripts/pathbinding-wallpaper.js',
    'scripts/pathbinding.js'
  ];
  const _scriptLoaded = new Set();
  const _scriptLoading = new Map();
  // 审查 K3：模块 init 必须「一次」。ensurePageScripts 每次进页都会重跑（脚本本身去重，init 没有），于是第 N 次
  // 进页就有 N 个 click handler —— 磁盘基准/内存清理这类带真实 IO 的按钮会被并发触发 N 遍，监听与 IPC 订阅只增不减。
  // 记账放在调用前：init 抛错也不重试 —— 抛错时往往已绑了一半监听，重试正好把重复绑定从 N+1 变成 N+2，幂等责任留给模块自己的守卫。
  const _initedModules = new Set();

  // P3-4（F3-M01）：三态返回 —— true=已加载（或本次加载成功）/ false=本次注入失败。失败**不记账**（不进
  // _scriptLoaded），下次进页会重新注入重试；旧实现失败也 resolve()，上游无条件 initModuleOf 会把模块名写进
  // _initedModules —— 空 init 占台账，此后即使补载成功也永不再初始化。
  function loadScript(src) {
    if (_scriptLoaded.has(src)) return Promise.resolve(true);
    if (_scriptLoading.has(src)) return _scriptLoading.get(src); // 快速连点去重：同一 src 只注入一次
    const p = new Promise((resolve) => {
      const s = document.createElement('script');
      s.src = src;
      s.onload = () => { _scriptLoaded.add(src); _scriptLoading.delete(src); resolve(true); };
      // 注入失败不能让 switchPage 永久挂起：标记失败并放行（不占 loaded，可重试），
      // 页面自身会优雅降级
      s.onerror = () => {
        _scriptLoading.delete(src);
        console.warn('[Trim] 脚本加载失败（不记账，下次进页重试）: ' + src);
        // F3-L03：页面脚本注入失败也要落盘留痕 —— 空闲预取路径已走 log，本路径只有 console，
        // 表现是「整页功能消失而日志干净」。失败仍 resolve(false) 放行，由页面自己降级。
        window.app?.log?.('warn', '页面脚本加载失败（不记账，下次进页重试）: ' + src);
        resolve(false);
      };
      document.body.appendChild(s);
    });
    _scriptLoading.set(src, p);
    return p;
  }

  // 已完成整组加载的页面台账：重复进页直接短路。整组全部成功才记账 —— 组内任一脚本失败时
  // 该脚本不进 _scriptLoaded（见 loadScript 头注），下次进页仍会逐条重试。
  const _loadedPages = new Set();

  async function ensurePageScripts(page) {
    if (_loadedPages.has(page)) return true;
    const list = PAGE_SCRIPTS[page];
    if (!list || !list.length) return true;
    let allOk = true;
    for (const src of list) {
      const ok = await loadScript(src); // 顺序加载，保证依赖序
      // P3-4（F3-M01）：只有加载成功才 init —— 失败时 window.X 尚不存在，
      // 空 init 占了台账后补载成功也不再初始化（见 loadScript 头注）
      if (ok) initModuleOf(src);
      else allOk = false;
    }
    if (allOk) _loadedPages.add(page);
    return allOk;
  }

  // 查找器子视图统一入口（P1 2026-11-17）：补脚本与 finder.init 收进同一条路径，
  // 切页与分段切换不再各自 ensurePageScripts + ensureInit 分叉。finder 内部幂等。
  async function ensureCleanupFinder() {
    await ensurePageScripts('cleanup-finder');
    window.finder?.ensureInit?.();
  }

  // 脚本加载完成后补一次 init（此前由启动时的 safeInit 统一调用，改成按需加载后必须在这里补，
  // 否则模块只挂了 window.X 却没绑任何事件）。审查 K3：按模块名记账、只放第一次过去 ——
  // IDLE_SCRIPTS 与 PAGE_SCRIPTS 有交集（pathbinding 家族六项同时在两侧），单靠「脚本是否新加载」判不住重复。
  function initModuleByName(name) {
    if (!MODULES_NEEDING_INIT.has(name) || _initedModules.has(name)) return;
    _initedModules.add(name);
    // LG-7（2026-09-15）：init 必须逐个 try/catch——此前裸调用，任一模块抛错会让
    // window.app 未及时挂载、所有 window.app?.toast?.() 静默变空操作，比卡死更难诊断。
    try {
      window[name]?.init?.();
    } catch (e) {
      // A2-L02：只 console.warn 的话日志页看不到「哪个模块初始化失败」——
      // 用户界面像卡住，日志页也是空的，排查只能靠复现。
      console.warn(`[Trim] 模块 ${name} 初始化失败:`, e);
      window.app?.log?.('error', `模块 ${name} 初始化失败: ${(e && e.message) || e}`);
    }
  }

  function initModuleOf(src) {
    initModuleByName(String(src).split('/').pop().replace(/\.js$/, ''));
  }

  // 首帧空闲后预取的非关键脚本清单见上方 IDLE_SCRIPTS。
  // 取数并发、init 按数组序：原先每条脚本各自挂 .then，init 的执行序跟的是**完成序**，
  // 而上面 IDLE_SCRIPTS 的注释声称「家族内先后就是依赖序」——那条约束从来没被强制过，
  // 外观层晚完成一步，pathbinding 的 init 就读 window.pathbindingAppearance.load() 当场抛。
  function scheduleIdleLoads() {
    const idle = window.requestIdleCallback || ((cb) => setTimeout(cb, 1000));
    idle(() => {
      const loads = IDLE_SCRIPTS.map((src) => ({ src, p: loadScript(src) }));
      (async () => {
        for (const { src, p } of loads) {
          let ok = false;
          try { ok = await p; } catch (e) {
            // NEW-4（L3 2026-01）：空闲预取脚本加载失败必须留痕——模块不 init 且无声 = 「功能消失」无从排查
            window.app?.log?.('warn', '空闲脚本加载失败 ' + src + ': ' + ((e && e.message) || e));
            continue;
          }
          if (ok) initModuleOf(src);
          else window.app?.log?.('warn', '空闲脚本加载失败（未占 init 台账，下次进页重试） ' + src);
        }
      })();
    });
  }

  // 路由
  const ACTIVE_PAGE_KEY = 'trim-active-page';

  // 磁盘清理五合一：原五个独立页面收拢为 page-cleanup 内的分段视图
  // C1-1（2026-10-16）：第 5 个子视图 'cleanup-locked'（占用查询，主窗内嵌卡片）
  const CLEANUP_VIEWS = ['cleanup', 'cleanup-dups', 'cleanup-empty', 'cleanup-analyze', 'cleanup-locked'];
  const CLEANUP_VIEW_KEY = 'trim-cleanup-view';

  function getCleanupView() {
    try {
      const v = localStorage.getItem(CLEANUP_VIEW_KEY);
      return CLEANUP_VIEWS.indexOf(v) > -1 ? v : 'cleanup';
    } catch (e) { return 'cleanup'; }
  }

  function setCleanupView(name, persist = true) {
    const view = CLEANUP_VIEWS.indexOf(name) > -1 ? name : 'cleanup';
    const tabs = document.getElementById('cleanupTabs');
    tabs?.querySelectorAll('.filter-tab').forEach(t => {
      const on = t.dataset.cleanupView === view;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.cleanup-view').forEach(v => {
      v.classList.toggle('active', v.dataset.cleanupPanel === view);
    });
    // 操作行与分段栏同行（窗口界面升级3）：仅显示当前子视图的操作按钮。选择器必须锁在 #page-cleanup 内 ——
    // `.cleanup-toolbar-actions` 这个类名软件卸载页也在用（残留扫描面板同样借用它），全局选会把卸载页工具栏的
    // active 一并摘掉，表现为「刷新列表 / 清理报告 / 残留扫描」整排凭空消失（2026-09-30 用户截图反馈）。
    document.querySelectorAll('#page-cleanup .cleanup-toolbar-actions').forEach(el => {
      el.classList.toggle('active', el.dataset.actionsFor === view);
    });
    if (persist) {
      try { localStorage.setItem(CLEANUP_VIEW_KEY, view); } catch (e) {}
    }
    // 带动画刷新液态滑块（升级3：修复切换分段无动效——此前 refreshAll(false)
    // 在点击动画调度之后执行并把 schedulePlace 改写为无动画落位）
    window.liquidBar?.refreshAll?.(true);
  }

  // F3-M01：导航序号令牌。switchPageInner 有两处 await（本页脚本注入 / 清理查找器的子视图脚本），
  // 而全部落笔动作都在 await 之后：重页首次进入要注入 1~4 个脚本，首屏页的 loadScript 只让出一个微任务。
  // 于是「先点重页、再点轻页」时轻页先落笔，重页的续体后到会把导航高亮、页面 active 与
  // ACTIVE_PAGE_KEY 整块覆写回重页（下次启动继续恢复错页；反向顺序恰好正确，故症状偶发）。
  // 判据固定为「最后一次点击赢」：每次调用入口领一个序号，任一 await 之后发现序号已过期就整体放弃，
  // 落笔与进页钩子只归最新那一次；后来者再加 await 也必须沿用同一判据。
  let navSeq = 0;

  // 提案 V1 落地：切页编排收类定时器。快速连点时先撤销上一次回调，防中途摘类截断错峰动画。
  // （离场幽灵层已按真机调优退役——旧页瞬时隐藏，不再有离场收尾。）
  let pageEnterTimer = 0;

  // v3.7.0：switchPage 改 async（需先 await 本页脚本加载）。外层吞掉异常，
  // 避免导航点击处未 await 的 Promise 变成 unhandledrejection。
  function switchPage(pageName) {
    return switchPageInner(pageName).catch((e) => { console.warn('[Trim] 切换页面失败:', e); });
  }

  async function switchPageInner(pageName) {
    const seq = ++navSeq;
    const prevPage = document.querySelector('.page.active')?.id?.replace(/^page-/, '') || '';
    // 磁盘清理四合一：旧子页地址（cleanup-dups 等）统一映射到主页并恢复对应分段
    let cleanupView = 'cleanup';
    if (CLEANUP_VIEWS.indexOf(pageName) > -1) {
      cleanupView = pageName === 'cleanup' ? getCleanupView() : pageName;
      setCleanupView(cleanupView, false);
      pageName = 'cleanup';
    }
    // v3.7.0 议题五：先补齐本页脚本，再执行页面进入逻辑（否则 load()/onEnter() 是空操作）
    await ensurePageScripts(pageName);
    // F3-M01：等待期间又点了别的页 ⇒ 本次已过期，不落笔、不进页（否则旧结果会盖掉最后一次点击）
    if (seq !== navSeq) return;
    if (cleanupView && cleanupView !== 'cleanup') {
      await ensureCleanupFinder();
      if (seq !== navSeq) return;
    }
    // 持久化活跃页（窗口状态记忆：启动恢复上次页面）。走到这里的一定是最新那次点击 ——
    // 过期续体已在上面两处 return，故本行是 ACTIVE_PAGE_KEY 的唯一写入口，只会写最终生效页。
    try { localStorage.setItem(ACTIVE_PAGE_KEY, pageName); } catch (e) {}
    const applyActivePage = (name) => {
      const next = document.getElementById('page-' + name);
      const prev = document.querySelector('.page.active');
      // 清残留编排类（幂等）；子项 --i 不清：仅 is-entering 消费，且每次进入整组覆写。
      document.querySelectorAll('.page.is-entering').forEach(el => {
        el.classList.remove('is-entering');
      });
      document.querySelectorAll('.nav-item').forEach(el => {
        el.classList.toggle('active', el.dataset.page === name);
      });
      document.querySelectorAll('.page').forEach(el => {
        el.classList.toggle('active', el.id === 'page-' + name);
      });
      document.querySelectorAll('.nav-subitem').forEach(el => {
        if (el.dataset.category !== undefined) return;
        el.classList.toggle('active', el.dataset.page === name);
      });
      const sp = document.querySelector('[data-nav-toggle="speed"]');
      if (sp) sp.classList.toggle('active', name === 'netspeed' || name === 'diskbench' || name === 'netcheck');

      // 编排：仅真实换页时播（同页点击不重播）。旧页按既有语义瞬时隐藏（幽灵层已退役，
      // 见 main.css 切页编排段）；新页内容错峰入场。
      if (next && prev && prev !== next) {
        next.classList.add('is-entering');
        // --i 错峰序号：上限 4 档、步长与 main.css 相配（最迟 4 档延迟后起播）；
        // 摘类须晚于最后一档动画收尾（4 档延迟 + --dur-2），留一档余量。
        Array.prototype.forEach.call(next.children, (child, i) => {
          child.style.setProperty('--i', Math.min(i, 4));
        });
        clearTimeout(pageEnterTimer);
        pageEnterTimer = setTimeout(() => {
          if (next.classList.contains('active')) next.classList.remove('is-entering');
        }, 420);
      }
    };
    applyActivePage(pageName);
    if (prevPage !== pageName) clearToastsFromPage(prevPage);

    // 页面进入逻辑
    // v3.7.0 议题五第 0 步：此处原本是裸变量（logger.load() / startup.load()），
    // 脚本未加载即 ReferenceError 并中断整个 app.js。改 window.xxx?. 后模块才可被移出首屏。
    try {
    if (pageName === 'logs') await window.logger?.load?.();
    if (pageName === 'startup') await window.startup?.load?.();
    // F4a1-L17：卸载页每次进入都要重新枚举安装列表；
    // 只在 init 时读一次的话，第二次进页仍是首次缓存。
    if (pageName === 'uninstall') await window.uninstall?.refresh?.();
    // 审查 K3：这两处原本是裸 `?.init?.()`，与 ensurePageScripts 的那次 init 叠在一起，
    // 第一次进页就会绑两份监听器。quickcmds 的 renderTabs/renderList 只在首绑时需要
    // （页面 DOM 是 display 切换、不重建）。
    if (pageName === 'quickcmds') initModuleByName('quickcmds');
    // v3.2.1：首次进入磁盘清理页自动检测规则库云端版本（右上角 toast 提示更新）
    // U1-d：一级「备份还原」页（cleanup.js 是首屏脚本，无需懒加载；每次进页重读列表）
    if (pageName === 'backups') await window.cleanup?.onBackupsEnter?.();
    if (pageName === 'memoryclean') {
      await window.memoryclean?.loadInfo?.();
    }
    // 审查 K3-1：settings 页此前裸调 pathbinding.init()，绕过 _initedModules 台账，
    // 重复进页会叠加 IPC 订阅。pathbinding 在 MODULES_NEEDING_INIT 里，走台账统一收口。
    if (pageName === 'settings') initModuleByName('pathbinding');
    // v3.7.0：「默认应用接管」页面与模块已整块删除（含专家模式），进页钩子随之移除
    // 运行库修复（v3.3.0）：首次进入自动扫描一次（只读）
    if (pageName === 'runtimes') await window.runtimes?.onEnter?.();
    // 网络检测（v3.0）：进入页面展示上次结果（不自动重跑）
    if (pageName === 'netcheck') await window.netcheck?.onEnter?.();
    // 实时网速（已并入网络测速页）：进入网络测速页启动采集，离开停止，避免后台空耗 CPU
    if (pageName === 'netspeed') await window.realtime?.start?.();
    else window.realtime?.stop?.();
    // 系统概览：进入启动实时指标轮询，离开停止
    if (pageName === 'overview') await window.overview?.start?.();
    else window.overview?.stop?.();
    // 网络测速：仅点击"开始测速"按钮后才加载网页；离开本页回收 iframe 与采样定时器
    if (pageName !== 'netspeed') window.netspeed?.stop?.();
    // 液态玻璃滑块：页面重新显示后重新对齐（隐藏页内的滑块尺寸此前为 0）
    // v3.3.0 修复「侧边岛切页无动效」：此处原为 refreshAll(false)，会在 click 捕获排好的
    // animate=true 落位帧之后把滑块瞬位到终点（lg-no-anim），动画被整体杀掉。
    // 改为 true：切页时侧边岛坐标必变 → 弹簧滑动；unchanged 的栏（如 cleanupTabs active 未变）
    // 由方案 A 的坐标判定跳过挤压，隐藏页 0 尺寸栏 placeThumb 自动跳过、待下次刷新。
    window.liquidBar?.refreshAll?.(true);
    } catch (e) {
      // F3-M10：钩子失败不留在半激活页；回滚 active/记忆并给可见提示。
      console.error('[Trim] 切页钩子失败:', e);
      window.app?.log?.('error', `切页到 ${pageName} 失败: ${(e && e.message) || e}`);
      window.app?.toast?.('error', '页面初始化失败，已回滚到上一页');
      try { if (prevPage) localStorage.setItem(ACTIVE_PAGE_KEY, prevPage); } catch (_) {}
      if (prevPage) applyActivePage(prevPage);
    }
  }

  // 模态确认：统一代理到 modal.confirm（单一实现），支持 danger 红色二次确认。
  // options: { danger: boolean, dangerHint: string, warning: boolean, warningHint: string }
  // dangerHint 为纯文本红色警示、warningHint 为纯文本黄色警示，
  // 均由弹窗模板统一转义渲染；调用方禁止自行拼接 HTML（会被转义成字面文本）。
  function confirm(title, message, confirmText = '确认', cancelText = '取消', options = {}) {
    const opts = options || {};
    if (!window.modal?.confirm) {
      // fail-closed（J3，2026-10-15）：缺席即报错不执行（覆盖提权/服务/电源/更新，
      // 退原生框=绕过统一确认件）；false 不 throw：调用点全按假值早退。
      toast('error', '确认组件未加载，本次不执行任何改动');
      return Promise.resolve(false);
    }
    return window.modal.confirm({
      title,
      message,
      confirmText,
      cancelText,
      danger: !!opts.danger,
      dangerHint: String(opts.dangerHint || ''),
      warning: !!opts.warning,
      warningHint: String(opts.warningHint || ''),
      // 删除后果区：结构化传入、缺席即不渲染
      consequences: Array.isArray(opts.consequences) ? opts.consequences : null
    }).then((ok) => {
      // F4a1-M18：modal.create 抛错时 modal.confirm 落 false；这里补主窗可见提示。
      if (window.modal.consumeCreateFailure?.()) {
        toast('error', '确认框创建失败，本次不执行任何改动');
      }
      return ok;
    });
  }

  // 高风险操作语义化入口（规范：高风险清理项、内存深度清理、高危优化项、
  // 删除类操作必须红色二次确认）。新增高危确认一律走这里，避免遗漏 danger 标记。
  // NEW-1 归一兜底：首参误传单对象（L3 审查 2026-10-01 回归形态）时按字段还原为位置参数，
  // 防止对象被当 title 渲染成 "[object Object]"、message 与「不可恢复」警示整段丢失；
  // 调用形态回归由 tools/check-confirm-danger.mjs 静态拦截，这里是运行时最后防线。
  function confirmDanger(title, message, confirmText = '确认', cancelText = '取消', dangerHint = '', consequences = null) {
    if (title && typeof title === 'object' && !Array.isArray(title)) {
      const o = title;
      return confirmDanger(o.title, o.message,
        o.confirmText != null ? o.confirmText : confirmText,
        o.cancelText != null ? o.cancelText : cancelText,
        o.dangerHint != null ? o.dangerHint : dangerHint,
        o.consequences != null ? o.consequences : consequences);
    }
    return confirm(title, message, confirmText, cancelText, { danger: true, dangerHint, consequences });
  }

  // D10：中风险操作语义化入口（黄色确认）。中风险清理项勾选清理前的二次确认，
  // 与高风险红色确认分级，视觉与文案均低一档。归一兜底同 confirmDanger（NEW-1）。
  function confirmWarning(title, message, confirmText = '确认', cancelText = '取消', warningHint = '', consequences = null) {
    if (title && typeof title === 'object' && !Array.isArray(title)) {
      const o = title;
      return confirmWarning(o.title, o.message,
        o.confirmText != null ? o.confirmText : confirmText,
        o.cancelText != null ? o.cancelText : cancelText,
        o.warningHint != null ? o.warningHint : warningHint,
        o.consequences != null ? o.consequences : consequences);
    }
    return confirm(title, message, confirmText, cancelText, { danger: false, warning: true, warningHint, consequences });
  }

  // 审查v4-L8：浏览器预览模式（preload 未注入 window.api）的全局提示横幅。
  // 一次性告知「当前为模拟展示」，替代逐条 [模拟] toast 前缀，避免用户把模拟结果当真。
  function showPreviewModeBanner() {
    if (document.getElementById('previewModeBanner')) return;
    const bar = document.createElement('div');
    bar.id = 'previewModeBanner';
    bar.className = 'preview-mode-banner';
    bar.setAttribute('role', 'alert');
    bar.textContent = '浏览器预览模式：未接入应用主进程，页面数据与操作结果均为模拟展示，不会产生实际变更';
    document.body.appendChild(bar);
  }

  // 应用状态（管理员权限等）
  const appState = { isAdmin: null };

  // 请求 UAC 提权（弹出系统 UAC 对话框，成功后应用以管理员重启）
  async function requestElevation(reason) {
    if (!window.api?.elevate) {
      toast('warning', '当前环境不支持权限提升');
      return false;
    }
    // 已是管理员就别走「确认 → UAC → 重启」：那次重启什么权限也没换来，还会把主窗交接进两个实例重叠建窗的路径
    // （2026-10-14 提权后合成层花屏）。后端有同一判据兜底，这里只是提前省掉那句「应用会以管理员身份重启」的误导文案。
    const ADMIN_ALREADY_TIP = '当前已是管理员权限，无需重启应用';
    if (appState.isAdmin === true) {
      toast('info', ADMIN_ALREADY_TIP);
      return true;
    }
    const ok = await confirm(
      '提升管理员权限',
      (reason || '部分操作需要管理员权限才能完成。') + '\n\n点击"提升权限"将弹出系统 UAC 确认框，应用会以管理员身份重启。',
      '提升权限',
      '取消'
    );
    if (!ok) return false;
    try {
      const resp = await window.api.elevate.request();
      if (resp.success) {
        // alreadyAdmin：启动信息还没读回来时走到这里，回执是「本来就有权限」，不是「即将重启」
        toast('info', resp.alreadyAdmin ? ADMIN_ALREADY_TIP : '提权成功，应用即将以管理员身份重启');
        return true;
      }
      toast('warning', resp.message || '提权请求已取消');
      return false;
    } catch (e) {
      toast('error', '提权失败: ' + e.message);
      return false;
    }
  }

  // Toast 通知
  // 活动中的 Toast 注册表（用于点击空白区域时关闭最顶层 Toast）
  const activeToasts = [];
  // v3.7.0 议题一：同屏最大可见数。容器无滚动、无 max-height 时，批量任务的 Toast
  // 会一路堆到视口下沿并遮挡内容（实测 8~10 条铺满右缘）。超出上限按 FIFO 挤出最旧的。
  const MAX_VISIBLE_TOASTS = 4;
  // 堆叠几何：与 main.css 的 --toast-peek / --toast-h / --toast-gap 同值，改一处必须同步另一处。
  const TOAST_PEEK = 12;
  const TOAST_H = 54;
  const TOAST_GAP = 4;

  // 最新卡片在最上（--i=0）；removing 卡片不占位，剩余卡片立即回填。
  function reindexToasts(container) {
    const host = container || document.getElementById('toastContainer');
    if (!host) return;
    const cards = [...host.querySelectorAll('.toast:not(.removing)')];
    const expanded = host.classList.contains('is-expanded');
    cards.forEach((card, i) => card.style.setProperty('--i', String(cards.length - 1 - i)));
    const height = cards.length
      ? expanded
        ? cards.length * TOAST_H + (cards.length - 1) * TOAST_GAP
        : TOAST_H + (cards.length - 1) * TOAST_PEEK
      : 0;
    host.style.height = `${height}px`;
  }

  function bindToastContainer(container) {
    if (!container || container.dataset.stackBound === '1') return;
    container.dataset.stackBound = '1';
    container.addEventListener('pointerenter', () => {
      container.classList.add('is-expanded');
      reindexToasts(container);
    });
    container.addEventListener('pointerleave', () => {
      container.classList.remove('is-expanded');
      reindexToasts(container);
    });
    container.addEventListener('click', (e) => {
      if (!(e.target instanceof Element) || e.target.closest('.toast-close')) return;
      const card = e.target.closest('.toast');
      if (!card || !container.contains(card)) return;
      const open = card.classList.toggle('expanded');
      card.setAttribute('aria-expanded', String(open));
      reindexToasts(container);
    });
  }

  function toast(type, message, duration = 3000, options = {}) {
    const container = document.getElementById('toastContainer');
    if (!container) return;
    bindToastContainer(container);
    const icons = {
      success: '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/></svg>',
      error: '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor"><path d="M12 2C6.47 2 2 6.47 2 12s4.47 10 10 10 10-4.47 10-10S17.53 2 12 2zm5 13.59L15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59 15.59 7 17 8.41 13.41 12 17 15.59z"/></svg>',
      warning: '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor"><path d="M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z"/></svg>',
      info: '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z"/></svg>'
    };

    const el = document.createElement('div');
    el.className = `toast ${type}${options.guide ? ' toast-guide' : ''}`;
    el.setAttribute('aria-expanded', 'false');
    const sourcePage = document.querySelector('.page.active')?.id || '';
    if (sourcePage) el.dataset.sourcePage = sourcePage;
    const messageHtml = escapeHtml(message).replace(/\n/g, '<br>');
    el.innerHTML = `
      <div class="toast-icon">${icons[type] || icons.info}</div>
      <div class="toast-message">
        ${options.title ? `<div class="toast-title">${escapeHtml(options.title)}</div>` : ''}
        <div>${messageHtml}</div>
      </div>
      ${options.closable ? '<button class="toast-close" type="button" aria-label="关闭通知" data-tip="关闭">&times;</button>' : ''}
    `;
    container.appendChild(el);
    reindexToasts(container);

    let removeTimer;
    // F3-L15：pinned 条目（进度 Toast）常驻，普通提示的 FIFO 挤出不得动它。
    const entry = { el, pinned: options.pinned === true, replaceKey: options.replaceKey || '' };
    entry.remove = () => {
      clearTimeout(removeTimer);
      const i = activeToasts.indexOf(entry);
      if (i > -1) activeToasts.splice(i, 1);
      if (el.classList.contains('removing')) return;
      el.classList.add('removing');
      el.setAttribute('aria-expanded', 'false');
      reindexToasts(container);
      // v3.5.1 动效审查 H4：出场动画 --duration-base 为 220ms，原先 200ms 就移除节点，
      // 尾巴被硬切；延到 260ms 留出余量（reduced-motion 下动画只剩 0.01ms，不影响）。
      setTimeout(() => el.remove(), 260);
    };
    el.querySelector('.toast-close')?.addEventListener('click', entry.remove);
    removeTimer = setTimeout(entry.remove, duration);
    // v3.7.0：悬停暂停计时、移出后续 1.5s —— 用户正在读的提示不该被计时器抽走
    el.addEventListener('pointerenter', () => clearTimeout(removeTimer));
    el.addEventListener('pointerleave', () => {
      clearTimeout(removeTimer);
      removeTimer = setTimeout(entry.remove, 1500);
    });
    return registerToast(entry);
  }

  // v3.7.0 议题一：FIFO 挤出最旧的 Toast，保证同屏不超过 MAX_VISIBLE_TOASTS。
  function clearToastsFromPage(pageName) {
    if (!pageName) return;
    const pageId = `page-${pageName}`;
    [...activeToasts].forEach((entry) => {
      if (entry.pinned || entry.el?.dataset.sourcePage !== pageId) return;
      entry.remove();
    });
  }

  function trimToasts() {
    let guard = activeToasts.length + 1;
    while (activeToasts.length > MAX_VISIBLE_TOASTS && guard-- > 0) {
      const idx = activeToasts.findIndex((t) => t && t.el && !t.pinned);
      if (idx < 0) return;
      const oldest = activeToasts[idx];
      if (typeof oldest.remove === 'function') oldest.remove();
      else { activeToasts.splice(idx, 1); try { oldest.el.remove(); } catch (_) { /* 已脱离文档 */ } }
    }
  }

  // v3.7.0：外部自管 Toast（如 optimizer 的进度 Toast）挂进同一注册表，
  // 让「点击空白关最顶层」够得到它，也让条数护栏能统一计数。
  function registerToast(entry) {
    if (!entry || !entry.el) return entry;
    if (entry.replaceKey && !entry.pinned) {
      [...activeToasts].forEach((existing) => {
        if (!existing.pinned && existing.replaceKey === entry.replaceKey) existing.remove();
      });
    }
    activeToasts.push(entry);
    trimToasts();
    return entry;
  }
  function unregisterToast(entry) {
    if (!entry) return;
    const i = activeToasts.indexOf(entry);
    if (i > -1) activeToasts.splice(i, 1);
  }

  // 点击窗口内空白区域关闭最顶层 Toast（超时自动关闭逻辑保留，此为额外手动关闭方式）
  function dismissTopToastOnClick(e) {
    if (!activeToasts.length) return;
    const t = e.target;
    if (!(t instanceof Element)) return;
    // 点击交互控件 / 弹窗 / Toast 本体时保留原有功能，不触发关闭
    if (t.closest('button, a, input, select, textarea, label, .toast, .usage-backdrop, .nav-item, .nav-subitem, .filter-tab, .checkbox, .context-item, .category-item, .ctx-cat-header, [contenteditable]')) return;
    // 自顶向下找最近添加且未移除的 Toast
    for (let i = activeToasts.length - 1; i >= 0; i--) {
      const entry = activeToasts[i];
      if (entry.el) {
        entry.remove();
        return;
      }
    }
  }

  // 轻量 Markdown 渲染（支持标题/表格/列表/引用/粗体/行内代码/分隔线/链接，满足 readme.md 需要）
  function renderMarkdown(md) {
    // 行内元素：**粗体**、`代码`、链接、图片。顺序要紧 —— 图片先于链接被吃掉，
    // 否则 `![alt](url)` 会被链接规则拆成裸 `!`+锚点。
    // 外链图（readme 顶部的 shields 徽章）一律**剔除**：CSP 的 img-src 不放行 https，渲染出来只会是碎图；
    // `<a href>` 只对 http(s) 生效，相对链接（如 update.md）降级成纯文本，避免点出一个走不通的死链。
    const escapeHtmlInline = (text) => escapeHtml(text)
      .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
      .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
      .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');
    // readme.md 顶部用的是**字面 HTML 标题**（`<h1>Trim</h1>`）。本渲染器不解析内联 HTML，
    // 原样透传会把标签显示成源码，所以先逐行把成对的 <hN>…</hN> 折成等价的 Markdown 标题。
    const src = String(md || '').replace(
      /^[ \t]*<h([1-6])>(.*?)<\/h\1>[ \t]*$/gim,
      (m, lv, text) => '#'.repeat(Number(lv)) + ' ' + text
    );
    const lines = src.split(/\r?\n/);
    let html = '';
    let listType = null; // 'ol' | 'ul'
    let inTable = false;

    const closeList = () => {
      if (listType) { html += `</${listType}>`; listType = null; }
    };
    const closeTable = () => {
      if (inTable) { html += '</tbody></table>'; inTable = false; }
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].replace(/\r$/, '');
      const trimmed = line.trim();
      if (!trimmed) { closeList(); closeTable(); html += '\n'; continue; }
      // 纯图片行（readme 顶部三行 shields 徽章）：外层链接穿透后本行只剩空串，
      // 不作为段落输出，避免每条徽章留一个空 <p>。
      if (/^!\[[^\]]*\]\([^)]*\)$/.test(trimmed)) continue;

      // 分隔线
      if (/^(-{3,}|\*{3,})$/.test(trimmed)) { closeList(); closeTable(); html += '<hr>'; continue; }
      // 标题
      const hm = trimmed.match(/^(#{1,6})\s+(.*)$/);
      if (hm) { closeList(); closeTable(); const lv = hm[1].length; html += `<h${lv}>${escapeHtmlInline(hm[2])}</h${lv}>`; continue; }
      // 引用
      if (trimmed.startsWith('> ')) { closeList(); closeTable(); html += `<blockquote>${escapeHtmlInline(trimmed.slice(2))}</blockquote>`; continue; }
      // 表格：表头行 + 分隔行 + 数据行（一次性收集整块）
      if (trimmed.startsWith('|') && trimmed.endsWith('|') && i + 1 < lines.length) {
        const next = lines[i + 1].trim();
        const isSepNext = /^\|[\s:|-]+\|$/.test(next) && /-/.test(next);
        if (isSepNext) {
          closeList(); closeTable();
          const headerCells = trimmed.slice(1, -1).split('|').map(c => escapeHtmlInline(c.trim()));
          html += `<table><thead><tr>${headerCells.map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>`;
          inTable = true;
          i += 2; // 跳过表头行与分隔行
          while (i < lines.length) {
            const row = lines[i].trim();
            if (!(row.startsWith('|') && row.endsWith('|'))) break;
            const dataCells = row.slice(1, -1).split('|').map(c => escapeHtmlInline(c.trim()));
            html += `<tr>${dataCells.map(c => `<td>${c}</td>`).join('')}</tr>`;
            i++;
          }
          i--; // 外层 for 会再次 ++
          closeTable();
          continue;
        }
      }
      // 有序列表
      const olm = trimmed.match(/^\d+[.)]\s+(.*)$/);
      if (olm) { closeTable(); if (listType !== 'ol') { closeList(); html += '<ol>'; listType = 'ol'; } html += `<li>${escapeHtmlInline(olm[1])}</li>`; continue; }
      // 无序列表
      const uls = trimmed.match(/^[-*+]\s+(.*)$/);
      if (uls) { closeTable(); if (listType !== 'ul') { closeList(); html += '<ul>'; listType = 'ul'; } html += `<li>${escapeHtmlInline(uls[1])}</li>`; continue; }

      // 普通段落
      closeList(); closeTable();
      html += `<p>${escapeHtmlInline(trimmed)}</p>`;
    }
    closeList(); closeTable();
    return html;
  }

  async function showUsageGuide() {
    if (!window.modal || typeof window.modal.create !== 'function') {
      window.app?.toast?.('warning', '弹窗组件未就绪，请稍后重试');
      return;
    }
    let ctrl;
    try {
      ctrl = window.modal.create({
        id: 'usageBackdrop',
        title: '使用说明',
        bodyClass: 'markdown-body',
        initialFocus: '.usage-close',
        bodyHtml: '<div class="empty-state"><p>正在加载使用说明…</p></div>'
      });
    } catch (e) {
      window.app?.toast?.('error', '打开使用说明失败：' + ((e && e.message) || e));
      return;
    }
    const body = ctrl.body;
    // 异步回执只写当前弹窗；同 ID 重开或关闭后旧请求一律丢弃。
    const current = () => document.getElementById('usageBackdrop') === ctrl.backdrop && ctrl.backdrop.isConnected;
    if (!window.api?.app?.readUsage) {
      if (current()) body.innerHTML = '<div class="empty-state"><p>使用说明未能加载：本地接口未就绪（window.api 缺失），请重启应用后再试</p></div>';
      return;
    }
    try {
      const resp = await window.api.app.readUsage();
      if (!current()) return;
      if (resp && resp.success) {
        body.innerHTML = renderMarkdown(resp.content);
        // 外链一律走受控出口（`app:open-external` 只放行 https）；只认回执 ok===true，
        // {ok:false}、回执缺席与 Promise reject 都进同一失败路径。
        body.querySelectorAll('a[href]').forEach((a) => {
          a.addEventListener('click', async (ev) => {
            ev.preventDefault();
            const url = a.getAttribute('href') || '';
            if (!/^https?:\/\//i.test(url)) return;
            try {
              const r = await window.api?.app?.openExternal?.(url);
              if (!r || r.ok !== true) {
                window.app?.toast?.('error', '打开链接失败：' + ((r && (r.message || r.reason)) || '本地拒绝'));
              }
            } catch (e) {
              window.app?.toast?.('error', '打开链接失败：' + ((e && e.message) || e));
            }
          });
        });
      } else {
        body.innerHTML = `<div class="empty-state"><p>${escapeHtml((resp && resp.message) || '加载使用说明失败')}</p></div>`;
      }
    } catch (e) {
      if (current()) body.innerHTML = `<div class="empty-state"><p>加载使用说明失败: ${escapeHtml(e.message)}</p></div>`;
    }
  }

  function escapeHtml(text) { return window.ds.esc(text); }

  // 日志（暴露给其它模块）
  function log(level, message) {
    return window.logger?.write?.(level, message);
  }

  // 加载应用信息
  async function loadAppInfo() {
    if (!window.api?.app) {
      // 浏览器预览模式（F3-L05：这里不写版本号——预览态没有权威来源，手写字面量会变成
      // 版本同步四处口径之外的又一个源，与 check-version-sync 逐渐分叉）
      setInfo('infoVersion', '预览模式 · 版本未知');
      setInfo('infoPortable', '标准安装');
      setInfo('infoRuntime', 'N/A');
      setInfo('infoNode', 'N/A');
      setInfo('infoChrome', navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1] || 'N/A');
      setInfo('infoOS', navigator.platform);
      setInfo('infoBuild', 'N/A');
      setInfo('infoFluent', '基础支持');
      setInfo('infoMica', '未启用');
      setInfo('infoUser', '本地用户');
      setInfo('infoAdmin', '否');
      refreshCdpRow();
      return;
    }
    try {
      const info = await window.api.app.getInfo();
      setInfo('infoVersion', info.version);
      // v2.6.0（P2-9）：数据目录形态（程序目录存在 Trim.portable 标记 = 便携模式）
      // 审查 M16：这里原先写死「标准安装（%APPDATA%\Trim）」—— 那是 **Electron 轨**的目录名，
      // 本应用真实目录是 `%APPDATA%\com.xiaoxu.trim`（后端 info.dataDir 早就回传了，只是没人用）。
      // 用户照着界面提示去找目录会找不到自己的配置，故改成回传的真实路径。
      setInfo('infoPortable', info.portable
        ? `便携模式（${info.dataDir || '程序目录\\data'}）`
        : `标准安装（${info.dataDir || '%APPDATA%\\com.xiaoxu.trim'}）`);
      // 审查 M16：`electron` 字段恒为 N/A（本实现没有 Electron），改为显示运行时（后端 runtime）
      setInfo('infoRuntime', info.runtime || info.electron || 'N/A');
      setInfo('infoNode', info.node || 'N/A');
      setInfo('infoChrome', info.chrome || 'N/A');
      setInfo('infoOS', `${info.osVersion} (${info.arch})`);
      setInfo('infoBuild', `Build ${info.osBuild || '未知'}`);
      // A1-L02：unknown 是「查不到」这一档，必须显示「未知」；
      // 少了它时查询失败会被后面的兜底折成「不支持」（none 档），等于谎报。
      const fluentText = { full: '完整支持 (Mica + Acrylic)', partial: '部分支持 (基础 Mica)', unknown: '未知', none: '不支持' };
      setInfo('infoFluent', fluentText[info.fluentSupport] || info.fluentSupport || '未知');
      setInfo('infoMica', info.micaEnabled ? '已启用（原生）' : '未启用');
      setInfo('infoUser', info.username);
      setInfo('infoAdmin', info.isAdmin ? '是 ✓' : '否 ✗');
      // 全局记录管理员状态（供清理失败时建议提权）
      appState.isAdmin = !!info.isAdmin;
      refreshCdpRow();
    } catch (e) {
      console.error('加载应用信息失败:', e);
    }
  }

  function setInfo(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  // ---------- CDP 远程调试行（2026-10-22 用户点名） ----------
  // 三态分开显示是刻意的：`activeNow`（本进程是否真开着端口）与 `wantOnNextStart`（下次启动会怎样）
  // 不一致时，界面只写「已开启」就是骗人——WebView2 的调试端口只能在浏览器进程创建前定下。
  // 本行 DOM 会被 overview.js 整体搬进「系统信息」弹窗，所以弹窗与设置页共用同一份状态。
  async function refreshCdpRow() {
    const stateEl = document.getElementById('infoCdpState');
    const toggle = document.getElementById('cdpToggle');
    if (!stateEl || !toggle) return;
    if (!toggle.dataset.cdpBound) {
      toggle.dataset.cdpBound = '1';
      toggle.addEventListener('change', onCdpToggleChange);
    }
    if (!window.api?.settings?.cdpState) {
      stateEl.textContent = '不可用（适配层未加载）';
      toggle.disabled = true;
      return;
    }
    let resp = null;
    try { resp = await window.api.settings.cdpState(); } catch (e) { resp = null; }
    if (!resp || !resp.success) {
      stateEl.textContent = '读取失败';
      toggle.disabled = true;
      return;
    }
    toggle.checked = !!resp.wantOnNextStart;
    toggle.disabled = false;
    const port = resp.port || 9222;
    stateEl.textContent = resp.activeNow
      ? (resp.requiresRestart ? `本进程已开 :${port} · 下次将关闭 · 需重启` : `已开启 :${port}`)
      : (resp.wantOnNextStart ? `未生效 · 下次启动开 :${port} · 需重启` : '已关闭');
  }

  async function onCdpToggleChange() {
    const toggle = document.getElementById('cdpToggle');
    if (!toggle) return;
    const want = !!toggle.checked;
    if (!window.api?.settings?.cdpSet) {
      window.app?.toast?.('error', 'CDP 开关不可用（适配层未加载）');
      await refreshCdpRow().catch(() => { window.app?.log?.('warn', '刷新 CDP 行失败'); });
      return;
    }
    let resp = null;
    try { resp = await window.api.settings.cdpSet(want); } catch (e) { resp = null; }
    if (!resp || !resp.success) {
      window.app?.toast?.('error', (resp && resp.message) || 'CDP 开关设置失败');
      // 写失败必须回滚界面：留一个和后端不一致的开关，比不显示更糟
      await refreshCdpRow().catch(() => { window.app?.log?.('warn', '刷新 CDP 行失败'); });
      return;
    }
    window.app?.toast?.(resp.activeNow === want ? 'success' : 'warning',
      resp.message || '已记录，重启 Trim 后生效');
    await refreshCdpRow().catch(() => { window.app?.log?.('warn', '刷新 CDP 行失败'); });
  }

  // 关闭流程（v2.7.0）：编排已全部移交主进程 —— 点击 X → 窗口立即隐藏，断开连接/清理临时文件/保存日志
  // 等收尾在后台静默进行后自动退出。渲染层不再展示「感谢使用」Toast，也不发送 shutdown:complete：
  // 该通道与 shutdown:begin 已于 2026-09-29（J3）整链摘除（begin 是空函数，complete 会让任意应用窗强制
  // app.exit(0)，而退出早已由 RunEvent::Exit → on_app_exit 承担，留着只是多一个退出面）。

  // 初始化
  async function init() {
    setupButtonMotion();
    // 恢复侧边栏折叠状态
    applySidebarState(getSidebarCollapsed());

    // 浏览器预览模式（preload 未注入 window.api）挂一条常驻横幅：各页的「演示数据」提示
    // 只在用户操作时才出现，进页第一眼没有任何东西说明「这些数字不是真的」。
    // showPreviewModeBanner 自带按 id 的幂等守卫，重复调用只有一条。
    if (!window.api) showPreviewModeBanner();

    // 空状态 CTA：委托转发到目标按钮（如「立即扫描」→ btnScan / btnScanStartup）
    document.addEventListener('click', (e) => {
      const btn = e.target && e.target.closest ? e.target.closest('[data-empty-cta]') : null;
      if (!btn) return;
      const target = document.getElementById(btn.dataset.emptyCta);
      if (target) target.click();
    });

    // 侧边栏折叠/展开按钮
    document.getElementById('sidebarToggle')?.addEventListener('click', toggleSidebar);

    // 导航：父级条目点击标题主体仅切换页面（不展开子菜单）；
    // 展开/收起子菜单只响应箭头热区（.nav-parent-toggle）
    document.querySelectorAll('.nav-item').forEach(el => {
      el.addEventListener('click', () => {
        const toggle = el.dataset.navToggle;
        if (toggle) {
          // 侧边栏整体折叠时，先展开侧边栏
          if (document.getElementById('sidebar')?.classList.contains('collapsed')) {
            applySidebarState(false);
            setSidebarCollapsed(false);
            return;
          }
          // 点击标题主体仅切换页面
          switchPage(el.dataset.page);
          return;
        }
        switchPage(el.dataset.page);
      });
      const arrow = el.querySelector('.nav-parent-toggle');
      if (arrow) {
        arrow.addEventListener('click', (e) => {
          e.stopPropagation();
          if (el.dataset.navToggle) toggleNavSub(el.dataset.navToggle);
        });
        // P3-1（可达性）：role=button 的箭头要能用键盘激活（Enter/Space 同鼠标点击）
        arrow.addEventListener('keydown', (e) => {
          if (e.key !== 'Enter' && e.key !== ' ') return;
          e.preventDefault();
          e.stopPropagation();
          if (el.dataset.navToggle) toggleNavSub(el.dataset.navToggle);
        });
      }
    });
    document.querySelectorAll('.nav-subitem').forEach(el => {
      // 剩余子项仅测速分组（磁盘清理/优化中心/右键管理的分类已收拢为页内分段栏）
      el.addEventListener('click', () => {
        switchPage(el.dataset.page);
      });
    });
    // 恢复各父级子菜单的展开/折叠状态（默认折叠；用户手动切换后持久保留）
    document.querySelectorAll('[data-nav-submenu]').forEach(sub => {
      const key = sub.dataset.navSubmenu;
      const saved = getNavSubExpanded(key);
      applyNavSubState(key, saved === null ? getNavSubDefaultExpanded(key) : saved);
    });

    // 侧边栏滚轮联动：鼠标悬停在导航区（含展开的子菜单）时，
    // 优先滚动侧边栏本身，直到侧边栏滚动到底/顶（全部功能显示完整），
    // 剩余增量再转发到主内容区，避免滚动被展开项"困住"。
    const navSection = document.querySelector('.nav-scroll');
    const mainContent = document.getElementById('mainContent');
    if (navSection && mainContent) {
      navSection.addEventListener('wheel', (e) => {
        let delta = e.deltaY;
        if (e.deltaMode === 1) delta *= 16;        // 行 → 像素
        else if (e.deltaMode === 2) delta *= mainContent.clientHeight; // 页 → 像素
        const maxNavScroll = navSection.scrollHeight - navSection.clientHeight;
        if (maxNavScroll <= 0) {
          // 侧边栏无可滚动空间：增量直接给主内容
          mainContent.scrollTop += delta;
          e.preventDefault();
          return;
        }
        // 先滚动侧边栏，边界外的剩余增量交给主内容
        const newTop = navSection.scrollTop + delta;
        if (newTop < 0) {
          mainContent.scrollTop += newTop; // 侧边栏到顶后，向上部分滚主内容
          navSection.scrollTop = 0;
        } else if (newTop > maxNavScroll) {
          const leftover = newTop - maxNavScroll;
          mainContent.scrollTop += leftover; // 侧边栏到底后，向下部分滚主内容
          navSection.scrollTop = maxNavScroll;
        } else {
          navSection.scrollTop = newTop;
        }
        e.preventDefault();
      }, { passive: false });
    }

    // 模态默认关闭（usage-modal 由各自创建逻辑处理 backdrop 点击关闭）

    // 点击空白区域关闭最顶层 Toast
    document.addEventListener('click', dismissTopToastOnClick);

    // 窗口尺寸变化修复（最大化/还原/手动缩放）：只强制一次布局回流，不给标题栏/主布局追加 transform 合成层；
    // 后者在 Electron 最大化后可能留下过期的 hit-test 缓存，导致鼠标事件落不到按钮。
    let resizeTimer = null;
    function forceHitTestRefresh() {
      void document.documentElement.offsetWidth;
      void document.body.offsetHeight;
      requestAnimationFrame(() => {
        void document.querySelector('.layout')?.offsetWidth;
        refreshCollapseHeights();
      });
    }
    function refreshCollapseHeights() {
      document.querySelectorAll(
        '.category-group:not(.collapsed) > .category-group-content, ' +
        '.sub-group:not(.collapsed) > .sub-group-content, ' +
        '.ctx-cat-group:not(.collapsed) > .ctx-cat-content, ' +
        '.nav-submenu.expanded'
      ).forEach(el => {
        el.style.maxHeight = el.scrollHeight + 'px';
      });
    }
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        forceHitTestRefresh();
      }, 120);
    });
    // F3-L03：订阅返回值收账（窗口级回收时经 window.app.teardownSubscriptions 统一退订）
    trackSubscription(window.api?.window?.onResized?.((bounds) => {
      // Win11 27H2：最大化期间由渲染层自绘不透明底色，避免 DWM 材质层黑帧；
      // 强制一次回流促使合成器立即提交新帧，消除最大化/还原后的残帧。
      const isMax = !!(bounds && bounds.maximized);
      if (document.body.classList.contains('win-maximized') !== isMax) {
        document.body.classList.toggle('win-maximized', isMax);
        void document.body.offsetHeight;
      }
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(forceHitTestRefresh, 0);
    }));

    // 日志页面
    document.getElementById('btnRefreshLog')?.addEventListener('click', () => window.logger?.load?.());
    // F3-M05：export 是 async，处理器必须 await —— 旧写法丢弃 Promise，导出链抛出的
    // 异常静默落全局网；exportLog 内部已自兜失败提示，这里再兜一手防漏网。
    document.getElementById('btnExportLog')?.addEventListener('click', async () => {
      try { await window.logger?.export?.(); } catch (e) { console.warn('[Trim] 导出日志失败:', e); }
    });
    document.getElementById('btnClearLog')?.addEventListener('click', () => window.logger?.clear?.());
    document.getElementById('btnUsageGuide')?.addEventListener('click', showUsageGuide);
    // 批次：外部链接（GitHub / AtomGit）—— 走受控 IPC，主进程只放行 https
    // 审查 v2-L8：`openExternal` 返回 Promise，原 `try { ... } catch (_) {}` 只抓同步异常，reject 会静默落到全局
    // unhandledrejection（只记日志不弹 toast），用户点了没反应；改成 await + 显式失败反馈，通道缺席也要说清。
    [['btnGitHub', 'https://github.com/xiaoxu1642/trim-tauri/issues'],
     ['btnAtomGit', 'https://atomgit.com/xiaoxiaoxu1642/trim-tauri/issues']].forEach(([id, url]) => {
      document.getElementById(id)?.addEventListener('click', async () => {
        if (typeof window.api?.app?.openExternal !== 'function') {
          window.app?.toast?.('warning', '当前环境不支持打开外部链接');
          return;
        }
        try {
          await window.api.app.openExternal(url);
        } catch (e) {
          window.app?.toast?.('error', '打开链接失败：' + (e && e.message ? e.message : e));
        }
      });
    });
    // 使用说明弹窗的关闭/Esc/遮罩/焦点归还统一由 window.modal.create 的控制器处理。

    // 加载应用信息
    loadAppInfo();

    // 初始化各模块
    // v3.7.0 议题五：只初始化首屏已加载的模块；其余改到 ensurePageScripts 加载后按需 init。
    // 审查 K3：这几个也走 initModuleByName —— 它们同样在 MODULES_NEEDING_INIT 里，原先各走一条路径
    // （这里一次 + 首次进页 ensurePageScripts 再一次）等于绑两份。
    // v3 C 的 P0 修正：这里**不能有 cleanup**。initModuleByName 会先把模块名写进 _initedModules 再调
    // init，而脚本此刻还没注入 —— 记账成功、init 空转，随后脚本加载完也因台账已占用而永不重跑，
    // 表现为清理页按钮全部没绑事件、IPC 订阅缺失；cleanup 的 init 唯一入口是加载完成后那次。
    initModuleByName('overview');
    initModuleByName('deviceinfo');
    // F3-L02：fontmanager 的入口是下面的 fontmanager.restore()，本清单已不再收录它。

    // 磁盘清理分段视图：分段栏点击切换（液态滑块由 liquid-glass.js 统一监听跟随）
    document.getElementById('cleanupTabs')?.addEventListener('click', async (e) => {
      const tab = e.target.closest('.filter-tab');
      if (!tab || tab.classList.contains('active')) return;
      const view = tab.dataset.cleanupView;
      // 查找器子视图：统一入口补脚本并 init（P1 2026-11-17 收口，见 ensureCleanupFinder）
      if (view && view !== 'cleanup') {
        try { await ensureCleanupFinder(); } catch (e) { window.app?.toast?.('error', '清理视图脚本加载失败，请重试'); }
      }
      setCleanupView(view);
    });

    // 设置 - 切换动效：全局液态玻璃强度（完整 / 标准 / 关闭；磨砂档已退役——2026-10-09
    // 用户裁定，太不明显）。下拉显示**用户偏好档**（getUserMode）：环境降级
    // （电池/系统关透明）只改实际生效的玻璃，不该把下拉带成"磨砂"。
    const liquidSelect = document.getElementById('liquidMotionSelect');
    if (liquidSelect) {
      liquidSelect.value = window.liquidBar?.getUserMode?.() || 'full';
      liquidSelect.addEventListener('change', () => {
        window.liquidBar?.setMode?.(liquidSelect.value);
      });
    }

    // 字体管理：启动时恢复已保存的字体 / 字重 / 字号设置（默认 MiSans · 400 · 16px）
    window.fontmanager?.restore?.();

    // 暴露给其它模块（须在页面模块启动逻辑之前，保证其可调用 app 能力）
    // teardownSubscriptions：F3-L03 的退订出口，窗口级回收复用时由调用方按需调用。
    window.app = { toast, confirm, confirmDanger, confirmWarning, showPreviewModeBanner, log, switchPage, loadAppInfo, requestElevation, registerToast, unregisterToast, teardownSubscriptions, getState: () => appState };

    // 初始加载：恢复上次活跃页（窗口状态记忆），无记录则默认系统概览
    const lastPage = (() => { try { return localStorage.getItem(ACTIVE_PAGE_KEY); } catch (e) { return null; } })();
    // 磁盘清理四合一：旧子页地址（cleanup-dups 等）对应 page 已不存在，先归一化到主页
    const targetPage = lastPage && CLEANUP_VIEWS.indexOf(lastPage) > -1 ? 'cleanup' : lastPage;
    if (targetPage && targetPage !== 'overview' && document.getElementById('page-' + targetPage)) {
      // 审查 7-4：统一用归一化后的变量；switchPage 内部自会处理四合一旧地址。
      // v3.7.0：switchPage 已改 async（要先补齐本页脚本），此处必须 await——
      // 否则恢复的页面是 optimizer 时，下面的 overview.start() 会先跑起来。
      try { await switchPage(targetPage); } catch (e) { window.app?.log?.('warn', '恢复页面切换失败，已留在当前页'); }
    } else if (document.getElementById('page-overview')?.classList.contains('active')) {
      window.overview?.start?.();
    }

    // 初始化日志
    setTimeout(() => log('info', '应用启动'), 500);

    // v2.7.0：关闭编排移交主进程，渲染层不再监听 app:shutdown（见文件上方关闭流程说明）

    // B5：提权重启后未检测到新实例时，主进程会保持当前实例运行并通知到这里
    if (window.api?.elevate?.onNotice) {
      // F3-L03：订阅返回值收账（同上）
      trackSubscription(window.api.elevate.onNotice(data => {
        toast('warning', (data && data.message) || '未检测到新实例启动，已保持当前运行状态');
      }));
    }

    // v5 P1 电源计划编辑接回：订阅必须在首屏脚本层——syspanel.js 进 Windows 设置页才注入，
    // 等它订阅时主进程发的 intent（首帧后仅一次）早已发完，接不回来（V13）。
    // 收到后转交 syspanel；未加载则切页触发注入，其 init 时从 appState 自取。
    if (window.api?.syspanel?.onEditIntent) {
      // F3-L03：订阅返回值收账（同上）
      trackSubscription(window.api.syspanel.onEditIntent((intent) => {
        if (!intent || !intent.schemeGuid) return;
        appState.pendingPowerEditIntent = intent;
        if (window.syspanel?.onEditIntent) window.syspanel.onEditIntent(intent);
        else switchPage('windows-settings');
      }));
    }

    // 内存占用优化：窗口隐藏后主动回收渲染进程堆内存
    // （memory:trim 事件已退役：Rust 侧无发射点；仅当外部 js-flags 暴露 gc() 时此兜底才真正生效）
    const trimRendererMemory = () => { try { window.gc && window.gc(); } catch (e) {} };
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') trimRendererMemory();
    });

    // v2.8.0：窗口焦点状态——失焦时 body 挂 win-inactive（视觉纱降低存在感）
    if (window.api?.window?.onFocusState) {
      // F3-L03：订阅返回值收账（同上）
      trackSubscription(window.api.window.onFocusState((state) => {
        document.body.classList.toggle('win-inactive', !(state && state.focused));
      }));
    }

    // v2.8.0：第三方窗口美化工具兼容性提示（主进程启动后一次性检测的结果，无工具时不可见）
    if (window.api?.diag?.dwmConflict) {
      window.api.diag.dwmConflict().then((r) => {
        if (!r || !r.detected) return;
        const row = document.getElementById('diagDwmRow');
        const text = document.getElementById('diagDwmText');
        if (row) row.style.display = '';
        if (text) text.textContent = '检测到第三方窗口美化工具，旧版本可能导致窗口预览异常，建议更新到最新版本';
      }).catch(() => {});
    }

    // v3.7.0 议题五：首帧之后空闲预取非关键脚本（视觉增强 / 自动更新 UI / 路径绑定）
    scheduleIdleLoads();

    // v2.7.1：真实初始化完成——启动页（splash.js）监听此事件收尾进度并进入主界面，
    // 替代纯假进度等待；预览模式无监听方，派发无副作用
    try { window.dispatchEvent(new CustomEvent('trim:boot-ready')); } catch (e) {}
  }

  // 等待 DOM
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
