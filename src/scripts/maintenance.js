// maintenance.js - 系统维护修复组（P2-16）
// 数据源 maintenance:tasks（维护任务侧表），页面按 `hiddenFromMaintenance` 过滤后呈现
// （被收拢进永劫专项面板的网络类任务不在本页出现；取数命令：读
// src-tauri/data/maintenance-tasks.json 与 optimizer-nara-panel.json 的 hiddenFromMaintenance）。
// 任务卡片 + 每项独立确认 + 实时输出面板。
// 批量操作：复选框勾选 + 「执行选中」/「全部执行」+ 进度与成功/失败反馈 + 取消。
// 数据源为主进程 maintenance:tasks（PowerShell 脚本模块），渲染层不硬编码任务逻辑。
(function () {
  'use strict';

  let tasks = [];               // [{ id, title, desc, category, admin }]
  let categories = [];          // ['系统修复','搜索与界面','网络连接']
  let activeCat = '全部';
  let running = null;           // 正在执行的 taskId（同一时刻仅一个）
  // C3：永劫专项面板侧表（hiddenFromMaintenance 过滤用）
  let NARA_PANEL_MAINT = null;
  const status = new Map();     // taskId -> 'idle'|'running'|'ok'|'warn'|'error'
  const selected = new Set();   // 批量勾选的 taskId（跨分类保留）
  let batch = null;             // 批量状态 { total, done, ok, fail, cancelRequested, outputStarted } | null
  // 审查 2026-09-27 M8：批量执行中触发提权时，应用将重启、内存勾选集丢失。
  // 剩余批次在提权确认瞬间写入 localStorage，重启进页时恢复预勾选并提示续跑。
  const MAINT_PENDING_BATCH_KEY = 'trim-maint-pending-batch';
  let batchRemainingIds = null;
  let outputBound = false;

  function escapeHtml(s) { return window.ds.esc(s); }

  const STATUS_LABEL = {
    idle: '执行', running: '执行中…', ok: '已完成', warn: '部分完成', error: '失败'
  };

  // 拟物图标：底盘统一，图形按任务语义区分；未知 id 仍走通用盾牌，避免新增任务开天窗。
  const TASK_ICON_BASE = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="#3468D6" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#fff" stop-opacity=".9"/><stop offset="1" stop-color="#DCE7F5"/></linearGradient></defs><circle cx="12" cy="12" r="10" fill="url(#g)" stroke="#8EA3BC"/>BODY</svg>';
  const TASK_ICON_BODY = {
    sfc: '<path d="M12 4.8l5.6 2.4v4.3c0 3.7-2.3 6.6-5.6 8.1-3.3-1.5-5.6-4.4-5.6-8.1V7.2L12 4.8z" fill="#E7EFFF"/><path d="M9.2 12.2l2 2 4-4.3"/>',
    dism: '<rect x="5" y="5" width="5" height="5" rx="1.2" fill="#E7EFFF"/><rect x="14" y="5" width="5" height="5" rx="1.2" fill="#E7EFFF"/><rect x="5" y="14" width="5" height="5" rx="1.2" fill="#E7EFFF"/><path d="M13.5 16.5l2.2 2.2 4-4.6"/>',
    wu: '<path d="M18.6 12a6.6 6.6 0 1 1-2-4.7" stroke="#8EA3BC"/><path d="M19 5v5h-5"/><circle cx="12" cy="12" r="2.4" fill="#3468D6" stroke="none"/>',
    store: '<path d="M5.5 10l1.4-4h10.2l1.4 4" fill="#F2EFFF"/><path d="M6 10h12v8H6z" fill="#fff"/><path d="M9 18v-5h6v5"/>',
    audio: '<rect x="6" y="9" width="4" height="6" rx="1" fill="#E7EFFF"/><path d="M10 12l3-3v6l-3-3z" fill="#3468D6" stroke="none"/><path d="M15.5 9.5a3.5 3.5 0 0 1 0 5M17.8 7.5a6.2 6.2 0 0 1 0 9"/>',
    perfcounters: '<path d="M5 17h14" stroke="#8EA3BC"/><rect x="6" y="11" width="2.5" height="6" rx="1" fill="#3468D6" stroke="none"/><rect x="10.8" y="8" width="2.5" height="9" rx="1" fill="#3468D6" stroke="none"/><rect x="15.6" y="5.5" width="2.5" height="11.5" rx="1" fill="#3468D6" stroke="none"/>',
    search: '<circle cx="10.5" cy="10.5" r="4.4" fill="#fff" stroke="#2F78B7"/><path d="M16 16l5 5" stroke="#2F78B7"/><path d="M8.4 10.5h4.2M10.5 8.4v4.2"/>',
    dns: '<path d="M5 9.5h14M5 14.5h14M8.5 6c-2 3.4-2 8.6 0 12M15.5 6c2 3.4 2 8.6 0 12" stroke="#8EA3BC" stroke-width="1.2"/><path d="M7.5 12h9"/>',
    netstack: '<rect x="5" y="6" width="14" height="4" rx="1.5" fill="#E7EFFF"/><rect x="5" y="14" width="14" height="4" rx="1.5" fill="#E7EFFF"/><path d="M9 8h.01M15 8h.01M9 16h.01M15 16h.01M12 10.5v3"/>',
    net_response: '<path d="M4 15h5l2-6 3 8 2.5-5H20"/><path d="M17 6l2 2-2 2"/>',
    tf_net_tcp: '<path d="M5.5 12h3l2-5 3 10 2-5h3"/><circle cx="12" cy="12" r="9" stroke="#A9B8C9" stroke-width=".8"/>',
    tf_net_tcpip: '<path d="M7 8h10M7 12h10M7 16h6" stroke="#8EA3BC"/><path d="M14.5 16.5l1.8 1.8 3.4-4"/>',
    tf_net_lanman: '<rect x="5" y="7" width="14" height="3.5" rx="1.4" fill="#E7EFFF"/><rect x="5" y="13.5" width="9" height="3.5" rx="1.4" fill="#E7EFFF"/><circle cx="18" cy="15.2" r="2" fill="#3468D6" stroke="none"/>',
    tf_net_weakhost: '<path d="M4 12h16M7 8h10M7 16h10" stroke="#8EA3BC" stroke-width="1.3"/><path d="M15 9l3 3-3 3M9 9L6 12l3 3"/>',
    net_qos_scheduler: '<path d="M6 15a6 6 0 0 1 12 0" stroke="#8E8FB8"/><path d="M12 15l3.5-4"/><circle cx="12" cy="15" r="1.5" fill="#3468D6" stroke="none"/><path d="M5 18h14"/>',
    net_disable_netbios: '<path d="M7 8h10v4H7zM7 14h10v4H7z" fill="#F6F8FC" stroke="#8EA3BC"/><path d="M5 19L19 5" stroke="#D05A5A"/>',
    net_disable_lmhosts: '<path d="M8.5 11h7M8.5 14.5h7M8.5 18h4.5" stroke="#8EA3BC"/><path d="M5 19L19 5" stroke="#D05A5A"/>'
  };

  function taskIcon(id) {
    const body = TASK_ICON_BODY[id];
    if (body) return TASK_ICON_BASE.replace('BODY', body);
    return '<svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>';
  }

  // ==================== 维护项详解弹窗内容（v3.2.0） ====================
  // 每项三段：是什么 / 什么情况下会用到它 / 用了之后应该达到的效果。
  // 以任务 id 为键（数据源见 vendor/upstream-js/src/scripts-powershell/maintenance-scripts.js）；新增任务时此处需同步补文案，
  // 未收录的 id 弹窗自动回落为 desc 单段展示，不会开天窗。
  const MAINT_INFO = {
    sfc: {
      what: '运行 Windows 系统文件检查器（sfc /scannow），扫描全部受保护的系统文件，并用本地组件存储中的正确版本替换被篡改或损坏的文件。',
      when: '系统出现蓝屏、资源管理器崩溃、系统功能报错、DLL 缺失等疑似系统文件损坏的情况。',
      effect: '受损的系统文件被恢复为微软原始版本，系统稳定性提升。耗时数分钟，结束后会给出「未发现违和 / 已修复 / 无法修复」的明确结论。'
    },
    dism: {
      what: '运行 DISM /RestoreHealth，检查并修复 Windows 组件存储（WinSxS）——它是「系统文件修复 (SFC)」的零件库。',
      when: 'SFC 报告「无法修复」或修复后问题依旧时，先用 DISM 把零件库修好，再跑一遍 SFC 效果最佳。',
      effect: '组件存储恢复一致，SFC 的修复能力随之恢复。耗时更长（可能 10 分钟以上），期间可能联网下载健康修复源。'
    },
    wu: {
      what: '停止更新相关服务（wuauserv / BITS / CryptSvc），清理 SoftwareDistribution\\DataStore 更新缓存后重启服务，相当于给 Windows 更新「恢复出厂设置」（不涉及 catroot2）。',
      when: '更新长期卡在某个百分比、报错 0x8007xxxx、补丁反复下载失败。',
      effect: '更新缓存与任务队列清空，下次检查更新将重新拉取；已安装的更新不会被卸载，数据不受影响。'
    },
    store: {
      what: '运行系统自带的 wsreset.exe，清空 Microsoft Store 应用缓存并自动重启商店。',
      when: '商店打不开、页面一直转圈、应用下载或更新反复报错。',
      effect: '商店缓存清空（登录状态保留），多数「商店打不开 / 下载失败」问题得到修复；完成后商店会自动打开，可手动关闭。'
    },
    audio: {
      what: '重启 Windows Audio 与 AudioEndpointBuilder 两个音频核心服务。',
      when: '突然没声音、耳机/音箱识别异常、任务栏声音图标打叉。',
      effect: '音频服务栈重新初始化，多数「无声」问题即时恢复；音量大小等个人设置不受影响。'
    },
    perfcounters: {
      what: '运行 lodctr /R 重建 64 位计数器，存在时一并重建 32 位（SysWOW64），再执行 winmgmt /resyncperf 同步 WMI 计数器。',
      when: '任务管理器性能页数值空白、性能监视器报「无法收集计数器数据」。',
      effect: '性能计数器恢复可用，任务管理器/性能监视器重新正常显示 CPU、磁盘、网络等实时数据；完成后会用 typeperf 采样验证，数据仍异常时建议重启后复查。'
    },
    search: {
      what: '停止 Windows Search 服务，清空旧索引数据库后重启服务，索引将在后台自动重建。',
      when: '开始菜单/文件搜索无结果、搜出早已删除的旧文件、索引长期卡在「正在编制索引」。',
      effect: '搜索索引从零重建（耗时取决于文件数量），搜索结果恢复准确与实时。'
    },
    dns: {
      what: '执行 ipconfig /flushdns，清空本机 DNS 解析缓存。',
      when: '网站换了服务器但你仍打不开、总是访问到旧页面、解析到了错误地址。',
      effect: '本地解析缓存立即清空，下次访问会重新向 DNS 服务器查询并拿到最新地址，秒级完成、零风险。'
    },
    netstack: {
      what: '重置 Winsock 目录与 TCP/IP 协议栈参数并刷新 DNS，把网络底层配置恢复到系统默认状态。',
      when: '网络异常的「大招」：能连 Wi-Fi 却上不了网、代理/加速器残留劫持、各类疑难断网。',
      effect: '被软件篡改的 LSP 与协议参数归零，网络栈恢复干净状态；需重启电脑完全生效，并重新输入 Wi-Fi 密码连接。'
    },
    net_response: {
      what: '关闭 Windows 多媒体播放场景的网络节流（NetworkThrottlingIndex 拉满），并把连接响应重传收紧（TcpMaxConnectResponseRetransmissions=2）。',
      when: '后台看视频/听音乐时网速被系统压低、游戏延迟因节流策略升高。',
      effect: '系统不再在播放场景主动限制网络吞吐，网络反馈更快；普通浏览感知有限，游戏、直播、下载场景更明显。'
    },
    tf_net_tcp: {
      what: '通过 netsh 与注册表批量调整 TCP 全局参数：关闭自动调优/ECN/RSC/时间戳/启发式，启用 RSS、DCA、CTCP 拥塞算法，邻居缓存 4096，关闭网络节流。',
      when: '追求极限低延迟的游戏、竞技或下载场景，愿意用少量兼容性换取网络性能。',
      effect: 'TCP 连接的延迟与吞吐参数得到优化；个别老旧网络设备或 VPN 可能不兼容，出现异常可通过还原点回退。'
    },
    tf_net_tcpip: {
      what: '写入 Tcpip 服务注册表参数：窗口缩放与时间戳（Tcp1323Opts=1）、快速重传灵敏度（TcpMaxDupAcks=2）、启用 SACK（SackOpts=1）。',
      when: '高并发连接场景（大量下载任务、本地服务）出现连接建立偏慢、丢包恢复慢。',
      effect: '丢包恢复与连接建立更灵敏；家用日常感知不大，所有改动均为可逆的注册表参数。'
    },
    tf_net_lanman: {
      what: '调整 SMB 服务器（LanmanServer 文件共享服务）参数：服务器平衡档（Size=3）、关闭 Lanman 广播公告（LmAnnounce=0）。',
      when: '局域网共享或 NAS 传输场景想减少老式广播流量、统一服务器资源档位。',
      effect: '共享服务以平衡档运行、不再向网络广播主机存在；依赖 Lanman 广播的老式网络发现会受影响。'
    },
    tf_net_weakhost: {
      what: '对所有网卡（含隐藏网卡）启用 WeakHost 发送/接收模型，替代默认的强主机模型。',
      when: '多网卡（以太网 + Wi-Fi + 虚拟网卡）环境下出现路由异常、部分网段不通。',
      effect: '多网卡间的路由收发更灵活，跨网段访问更顺；网络隔离安全性轻微降低，单网卡环境收益有限。'
    },
    net_qos_scheduler: {
      what: '将组策略 NonBestEffortLimit 设为 0，取消 Windows 默认预留的 QoS 保留带宽（PSched 策略）；同时关闭 TCP 任务卸载（DisableTaskOffload=1）。',
      when: '大流量下载、直播推流时感觉带宽总被系统「吃掉」一截，或网卡卸载功能存在缺陷导致连接异常。',
      effect: '应用可用的带宽上限不再被系统预留削减，卸载相关异常可规避；CPU 占用略增，企业、校园、VPN 或域策略环境可能被上层配置覆盖。'
    },
    net_disable_netbios: {
      what: '把所有网卡接口的 NetBIOS over TCP/IP 关闭（NetbiosOptions=2）。',
      when: '内网没有老式共享需求、确认没有老设备依赖 NetBIOS，想消除它的广播与安全暴露面。',
      effect: '名称解析改走纯 DNS，内网广播与 NetBIOS 攻击面减少；LAN 游戏、老式 NAS/共享可能依赖它，关闭前请确认。'
    },
    net_disable_lmhosts: {
      what: '关闭 LMHOSTS 文件名称查找（EnableLMHOSTS=0）。',
      when: '没有使用 LMHOSTS 静态解析文件的老式需求，想清理历史遗留的名称解析链路。',
      effect: '名称解析链路更干净、更少干扰；依赖 LMHOSTS 文件的老系统共享会受影响。'
    }
  };

  // 维护项详解弹窗：统一弹窗工厂（modal.js）生成三段式内容，
  // 底部「AI大模型解释」走 maintenance scope 的联网解释，「开始本项修复」复用既有确认+执行链路。
  function openMaintDetail(task) {
    if (!window.modal || typeof window.modal.create !== 'function') {
      window.app?.toast?.('warning', '弹窗组件未就绪，请稍后重试');
      return;
    }
    const info = MAINT_INFO[task.id] || null;
    const section = (title, text) => `
      <div class="maint-detail-block">
        <div class="maint-detail-title">${escapeHtml(title)}</div>
        <div class="maint-detail-text">${escapeHtml(text)}</div>
      </div>`;
    const bodyHtml = `
      <div class="maint-detail-head">
        <span class="maint-detail-cat">${escapeHtml(task.category || '系统维护')}</span>
        ${task.admin ? '<span class="maint-admin-tag" data-tip="需要管理员权限">管理员</span>' : ''}
      </div>
      ${info ? section('是什么', info.what) + section('什么情况下会用到它', info.when) + section('用了之后应该达到的效果', info.effect)
             : section('是什么', task.desc || '暂无说明')}
      <div class="maint-detail-ai" data-role="aiBox"></div>`;
    const footerHtml = `
      <button class="btn btn-secondary" data-role="aiBtn" type="button">AI大模型解释</button>
      <span class="model-picker-spacer"></span>
      <button class="btn btn-primary" data-role="runBtn" type="button">开始本项修复</button>`;
    const ctrl = window.modal.create({
      id: 'maintDetailModal-' + task.id,
      title: task.title,
      bodyHtml,
      footerHtml,
      bodyClass: 'maint-detail-body'
    });
    const aiBox = ctrl.body.querySelector('[data-role="aiBox"]');
    const aiBtn = ctrl.footer.querySelector('[data-role="aiBtn"]');
    aiBtn.addEventListener('click', async () => {
      if (!window.api?.aidesc) {
        aiBox.innerHTML = '<div class="intro-ai-fail">当前环境不支持联网 AI 解释</div>';
        return;
      }
      aiBtn.disabled = true;
      aiBtn.textContent = '解释生成中…';
      aiBox.innerHTML = '<div class="intro-ai-skeleton"><span></span><span></span></div>';
      try {
        // scope=maintenance：主进程按系统维护专属提示词生成，缓存按任务标题隔离
        const resp = await window.api.aidesc.get(task.title, task.category || '系统维护', false, 'maintenance');
        if (resp && resp.success && resp.data && resp.data.desc) {
          // 正文用既有件 `.intro-ai-content`（main.css 有规则：字号/行高/次级色 + 起底高度）；
          // 原先写的 `.intro-ai-text` 在样式表里 0 条规则，AI 正文只能吃父级继承样式，
          // 与简介面板（intro.js 同族正文）观感不一致。
          aiBox.innerHTML = `
            <div class="intro-ai-content">${escapeHtml(resp.data.desc)}</div>
            <div class="intro-ai-meta">来源：${escapeHtml(resp.data.source || 'AI 大模型')}${resp.data.cached ? ' · 缓存' : ''}</div>`;
        } else if (resp && (resp.state === 'disabled' || resp.message === 'disabled')) {
          const disabledText = resp.message === 'disabled'
            ? '所选大模型尚未启用，请到「设置 → 软件功能设置项 → 大模型管理」启用后重试。'
            : escapeHtml(resp.message || '所选大模型尚未配置，请到「设置 → 软件功能设置项 → 大模型管理」配置后重试。');
          aiBox.innerHTML = `<div class="intro-ai-fail">${disabledText}</div>`;
        } else {
          aiBox.innerHTML = `<div class="intro-ai-fail">${escapeHtml((resp && resp.message) || '暂时无法获取解释，请稍后重试')}</div>`;
        }
      } catch (e) {
        aiBox.innerHTML = `<div class="intro-ai-fail">获取失败：${escapeHtml(e.message)}</div>`;
      } finally {
        aiBtn.disabled = false;
        aiBtn.textContent = 'AI大模型解释';
      }
    });
    ctrl.footer.querySelector('[data-role="runBtn"]').addEventListener('click', () => {
      ctrl.close();
      runTask(task.id);
    });
  }

  function visibleTasks() {
    if (activeCat === '全部') return tasks;
    return tasks.filter(t => t.category === activeCat);
  }

  function countFor(cat) {
    if (cat === '全部') return tasks.length;
    return tasks.filter(t => t.category === cat).length;
  }

  // ==================== 分类计数标签 ====================
  function renderTabs() {
    const el = document.getElementById('maintTabs');
    if (!el) return;
    const cats = ['全部', ...categories];
    el.innerHTML = cats.map(c => {
      const active = c === activeCat ? ' active' : '';
      return `<button class="filter-tab${active}" data-cat="${escapeHtml(c)}">${escapeHtml(c)}<span class="maint-tab-count">${countFor(c)}</span></button>`;
    }).join('');
    el.querySelectorAll('.filter-tab').forEach(btn => {
      btn.addEventListener('click', () => {
        activeCat = btn.dataset.cat;
        slideOnNextRender = true; // 换分类 = 换一整批卡片，重播一次
        renderTabs();
        renderList();
        updateBatchbar();
      });
    });
  }

  // ==================== 任务卡片列表 ====================
  // 逐项滑入只在「首次进入 / 切换分类」时播放；执行中、勾选、进度回填都会重渲染，
  // 那些路径必须保持静止，否则每点一次就整页重播一遍。
  let slideOnNextRender = true;
  function renderList() {
    const el = document.getElementById('maintList');
    if (!el) return;
    const list = visibleTasks();
    // 2026-10-22 用户裁定：撤下「网络类维护任务已收拢到永劫专项面板」迁移横幅。
    // 迁移已跨多个版本，新老用户都不需要这条指引（与优化中心 2026-09-27 撤「网络栈优化已移至
    // 系统维护」横幅同一判断）；被收拢的网络类维护任务仍由 hiddenFromMaintenance 过滤，功能面不变。
    if (!list.length) {
      el.innerHTML = (window.emptyState
        ? window.emptyState({ icon: 'search', title: '暂无维护任务', desc: '加载任务清单中，请稍后重试' })
        : '<div class="xtable-empty">暂无任务</div>');
      return;
    }
    const busy = !!running || !!batch;
    el.innerHTML = list.map(t => {
      const st = status.get(t.id) || 'idle';
      const isRunning = running === t.id;
      const isSelected = selected.has(t.id);
      const badge = st !== 'idle' ? `<span class="maint-status maint-status-${st}">${STATUS_LABEL[st] || st}</span>` : '';
      const adminTag = t.admin ? '<span class="maint-admin-tag" data-tip="需要管理员权限">管理员</span>' : '';
      return `
        <div class="maint-card${isSelected ? ' selected' : ''}${isRunning ? ' running' : ''}" data-id="${escapeHtml(t.id)}" tabindex="0" role="button" aria-label="查看「${escapeHtml(t.title)}」详情">
          <label class="maint-check" data-tip="勾选后可批量执行">
            <input type="checkbox" data-check="${escapeHtml(t.id)}" ${isSelected ? 'checked' : ''} ${busy ? 'disabled' : ''} aria-label="选择 ${escapeHtml(t.title)}" />
          </label>
          <div class="maint-card-icon" aria-hidden="true">
            ${taskIcon(t.id)}
          </div>
          <div class="maint-card-body">
            <div class="maint-card-title">${escapeHtml(t.title)}${adminTag}${badge}</div>
            <div class="maint-card-desc">${escapeHtml(t.desc)}</div>
          </div>
          <div class="maint-card-actions">
            <button class="btn btn-primary btn-small maint-run-btn" data-run="${escapeHtml(t.id)}" ${busy ? 'disabled' : ''}>
              ${isRunning ? '执行中…' : (st === 'ok' || st === 'warn' || st === 'error' ? '再次执行' : '执行')}
            </button>
          </div>
        </div>`;
    }).join('');
    el.querySelectorAll('[data-run]').forEach(btn => {
      btn.addEventListener('click', () => runTask(btn.dataset.run));
    });
    el.querySelectorAll('[data-check]').forEach(cb => {
      cb.addEventListener('change', () => {
        if (cb.checked) selected.add(cb.dataset.check);
        else selected.delete(cb.dataset.check);
        const card = cb.closest('.maint-card');
        if (card) card.classList.toggle('selected', cb.checked);
        updateBatchbar();
      });
    });
    // v3.2.0：点击卡片主体（非按钮/复选框）→ 弹出本项详解弹窗（是什么/何时用/预期效果 + AI 解释 + 开始修复）
    el.querySelectorAll('.maint-card').forEach(card => {
      card.addEventListener('click', (e) => {
        if (e.target.closest('button, input, label')) return;
        const task = tasks.find(t => t.id === card.dataset.id);
        if (task) openMaintDetail(task);
      });
      card.addEventListener('keydown', (e) => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        if (e.target.closest('button, input, label')) return;
        e.preventDefault();
        const task = tasks.find(t => t.id === card.dataset.id);
        if (task) openMaintDetail(task);
      });
    });
    if (slideOnNextRender) {
      window.ds?.slideInList?.(el, '.maint-card', { force: true });
      slideOnNextRender = false;
    }
  }

  // C3 迁移横幅已按 2026-10-22 用户裁定撤下，其按钮绑定器一并删除（`data-nara-goto` 不再产出）。

  // ==================== 批量操作栏 ====================
  function updateBatchbar() {
    const selAll = document.getElementById('maintSelAll');
    const count = document.getElementById('maintSelCount');
    const btnSel = document.getElementById('btnMaintRunSelected');
    const btnAll = document.getElementById('btnMaintRunAll');
    const btnCancel = document.getElementById('btnMaintCancelBatch');
    const progress = document.getElementById('maintBatchProgress');
    if (!selAll || !count || !btnSel || !btnAll || !btnCancel || !progress) return;

    const visible = visibleTasks();
    const selVisible = visible.filter(t => selected.has(t.id)).length;
    const busy = !!batch || !!running;

    // 全选框：全选 / 部分选（indeterminate）/ 未选
    selAll.checked = visible.length > 0 && selVisible === visible.length;
    selAll.indeterminate = selVisible > 0 && selVisible < visible.length;
    selAll.disabled = busy;

    count.textContent = `已选 ${selected.size} 项`;
    btnSel.disabled = busy || selVisible === 0;
    btnSel.textContent = batch ? '批量执行中…' : `执行选中（${selVisible}）`;
    btnAll.disabled = busy || visible.length === 0;
    btnCancel.style.display = batch ? '' : 'none';
    btnCancel.disabled = !batch || batch.cancelRequested;
    btnCancel.textContent = batch && batch.cancelRequested ? '取消中…' : '取消批量';

    if (batch) {
      progress.style.display = 'flex';
      const pct = Math.round((batch.done / batch.total) * 100);
      document.getElementById('maintBatchProgressFill').style.width = pct + '%';
      document.getElementById('maintBatchProgressText').textContent =
        `${batch.done}/${batch.total} · 成功 ${batch.ok} · 失败 ${batch.fail}${batch.cancelRequested ? ' · 取消中' : ''}`;
    } else {
      progress.style.display = 'none';
    }
  }

  // ==================== 输出面板 ====================
  function showOutput(title) {
    const panel = document.getElementById('maintOutput');
    const body = document.getElementById('maintOutputBody');
    const head = document.getElementById('maintOutputTitle');
    if (head) head.textContent = title;
    // F4a2-M32：批量执行保留开始横幅与前序输出；单次操作仍清空。
    // 不能拿 batch.done > 0 判定：首个任务确认前的 showOutput 也会被当成「批量开始」，
    // 把开始横幅和 [1/N] 行清掉。由 runBatch 在首帧落笔后置 outputStarted。
    const append = !!(batch && batch.outputStarted);
    if (body && !append) body.textContent = '';
    if (panel) panel.style.display = 'block';
  }

  function appendOutput(line) {
    const body = document.getElementById('maintOutputBody');
    if (!body) return;
    body.textContent += (body.textContent ? '\n' : '') + line;
    body.scrollTop = body.scrollHeight;
  }

  function hideOutput() {
    const panel = document.getElementById('maintOutput');
    if (panel && !batch) panel.style.display = 'none';
  }

  // ==================== 执行单个任务（独立确认） ====================
  async function runOne(task) {
    status.set(task.id, 'running');
    renderList();
    try {
      const resp = await window.api.maintenance.run(task.id);
      // 复核 N1（提权半闭环，2026-09-16）：admin 任务未提权时服务端回传 needAdmin，
      // 此前只输出一条错误文本、无提权入口；现在弹出提权确认（对齐 runtimes 范式）
      if (resp && resp.needAdmin) {
        const elevated = await window.app?.requestElevation?.('该维护任务需要管理员权限才能执行系统级操作。');
        // F4a2-L02：提权不是失败——未提权才落失败态；已同意时清掉红灯（应用即将重启）。
        status.set(task.id, elevated ? 'idle' : 'error');
        if (elevated && batchRemainingIds && batchRemainingIds.length) {
          // 审查 2026-09-27 M8：同意提权 → 应用即将重启，先把剩余批次（含本项，
          // 本项未执行成功）写入 localStorage，重启进页时恢复预勾选
          try { localStorage.setItem(MAINT_PENDING_BATCH_KEY, JSON.stringify(batchRemainingIds)); } catch (e) { /* 存储不可用则降级为手动重选 */ }
        }
        appendOutput(elevated
          ? '已获得管理员权限，应用将以管理员身份重启，剩余任务已保存，重启后将自动恢复勾选'
          : '未提权，任务已取消（需要管理员权限）');
        return elevated ? 'elevating' : 'error';
      }
      const result = resp?.data?.result || (resp?.success ? 'ok' : 'error');
      status.set(task.id, resp?.success ? (result === 'ok' ? 'ok' : result === 'warn' ? 'warn' : 'error') : 'error');
      if (!resp?.success) appendOutput('错误：' + (resp?.message || '执行失败'));
      return status.get(task.id);
    } catch (e) {
      status.set(task.id, 'error');
      appendOutput('异常：' + e.message);
      return 'error';
    } finally {
      renderList();
    }
  }

  // ==================== 「确认 → 执行」唯一出口（v4-K03） ====================
  // 单任务的确认与执行收在**这一个函数**里：四个入口（列表行「执行」按钮、
  // 详解弹窗「开始本项修复」、「执行选中」、「全部执行」）一律经它 ——
  // 出口级确认由函数保证，而不是靠每个调用点自己记得加。
  //
  // v4-K03 修复的形态：批量链此前只弹一次**普通** confirm（文案仅「其中 N 项需要
  // 管理员权限」）就直接循环 runOne，netstack/dns 这类带红档文案与独占承诺的
  // admin 项被整批放过。现在循环内逐项走 task.admin 红档，取消即停止后续。
  // 返回：cancelled（用户取消）/ aborted（确认件不可用，fail-closed）/
  // 其余 = runOne 的状态串（ok / warn / error / elevating）。
  async function confirmAndRunOne(task) {
    if (task.admin) {
      if (!window.app?.confirmDanger) {
        window.app?.toast?.('error', '高危确认对话框不可用，已中止');
        return 'aborted';
      }
      const ok = await window.app.confirmDanger(
        `⚠️ 执行「${task.title}」（需要管理员权限）`,
        `${task.desc}\n\n该操作会立即修改系统设置，期间请勿关闭应用。`,
        '仍然执行',
        '取消',
        '部分修改需重启才完全生效，请确认已了解后果。'
      );
      if (!ok) return 'cancelled';
    } else {
      const ok = await window.app?.confirm?.(
        `执行「${task.title}」`,
        `${task.desc}\n\n该操作将立即开始，期间请勿关闭应用。`,
        '确认执行',
        '取消'
      );
      if (!ok) return 'cancelled';
    }
    showOutput(`${task.title} · 执行输出`);
    return await runOne(task);
  }

  async function runTask(taskId) {
    if (running || batch) { window.app?.toast?.('warning', '已有维护任务在执行，请稍候'); return; }
    const task = tasks.find(t => t.id === taskId);
    if (!task) return;
    if (!window.api?.maintenance) { window.app?.toast?.('warning', '浏览器预览模式不支持执行维护任务'); return; }

    // 独立确认：说明该任务会做什么、是否可逆、是否需重启。
    // 审查 v2-M11：同一条任务从「网络自检」页走是红色确认（`netcheck.js` 对 netstack/dns
    // 走 confirmDanger），从本页走却只是普通 confirm ⇒ **确认等级按出口不一致**，用户从哪
    // 个点进去决定了他被提醒的强度。判据统一取数据层的 `admin` 位（会改系统、需提权＝红档）。
    // C-07（F4a2-L44）口径订正：统一的是**判据**（数据层 admin 位），不是两侧的**档位** ——
    // `dns` 在网检页仍是红档（那里写死了 confirmDanger），属对端待收口；本页按 admin 位判。
    // 红色确认件缺失时按"拒绝执行"收口（fail-closed）：宁可不跑，不能降级成普通确认。
    // v5 P2：占位必须发生在确认**之前**。旧写法 `running = taskId` 在 await 之后，而按钮
    // 禁用读的是 `busy = !!running || !!batch` ⇒ 确认弹窗期间同页所有「执行」按钮仍可点，
    // 两条任务能一起进后端（与后端 S-4 的 TOCTOU 叠加后真的会并发跑两条 sfc/DISM）。
    if (running || batch) {
      window.app?.toast?.('warning', '已有维护任务在执行中，请等待完成');
      return;
    }
    running = taskId;
    updateBatchbar();

    try {
      // v4-K03：确认与执行收进 confirmAndRunOne（四个出口共用同一函数；本出口
      // 不再自己弹确认，也就不会与批量链的确认等级再次分叉）。
      const st = await confirmAndRunOne(task);
      if (st === 'cancelled' || st === 'aborted') return;
      if (st === 'elevating') {
        // F4a2-L02：提权分支既不是失败也不是「完成」——单独一档，明确说应用将重启。
        window.app?.toast?.('info', `${task.title} 已请求管理员权限，应用将重启`);
        return;
      }
      window.app?.toast?.(st === 'ok' ? 'success' : (st === 'warn' ? 'warning' : 'error'),
        `${task.title} ${STATUS_LABEL[st] || '完成'}`);
    } catch (e) {
      // F4a2-L09：单任务链此前只有 finally——确认件 reject 时用户只看到「点了没反应」。
      const msg = (e && e.message) || String(e);
      appendOutput(`—— 执行中断：${msg} ——`);
      window.app?.toast?.('error', `执行中断：${msg}`);
    } finally {
      running = null;
      renderList();
      updateBatchbar();
    }
  }

  // ==================== 批量执行（顺序逐项 + 可取消） ====================
  async function runBatch(mode) {
    if (running || batch) { window.app?.toast?.('warning', '已有维护任务在执行，请稍候'); return; }
    if (!window.api?.maintenance) { window.app?.toast?.('warning', '浏览器预览模式不支持执行维护任务'); return; }
    const list = mode === 'all' ? visibleTasks() : visibleTasks().filter(t => selected.has(t.id));
    if (!list.length) {
      window.app?.toast?.('warning', mode === 'all' ? '当前分类下暂无任务' : '请先勾选要执行的项目');
      return;
    }

    const adminCount = list.filter(t => t.admin).length;
    const ok = await window.app?.confirm?.(
      `批量执行 ${list.length} 项维护任务`,
      `将按顺序逐项执行${mode === 'all' ? '当前分类下的全部项目' : '已勾选的项目'}，执行期间可随时点「取消批量」停止后续项目（正在执行的一项会完成后停止）。\n` +
      `${adminCount ? `\n其中 ${adminCount} 项需要管理员权限。` : ''}\n开始后请勿关闭应用。`,
      '开始批量执行',
      '取消'
    );
    if (!ok) return;

    batch = { total: list.length, done: 0, ok: 0, fail: 0, paused: 0, cancelRequested: false, outputStarted: false };
    showOutput(`批量执行 ${list.length} 项 · 输出`);
    batch.outputStarted = true;
    appendOutput(`===== 批量执行开始：共 ${list.length} 项 =====`);
    updateBatchbar();
    renderList();

    // F4a2-M03（v7.2 C07）：整段批量体必须有 catch/finally。
    // 旧实现全程无 catch：`confirmAndRunOne` 的确认件 reject、或循环里任何一次抛错，
    // 都会让 `batch` 永不为 null ⇒ `busy` 禁掉全部复选框与「执行」按钮、进度条停走、
    // `hideOutput()`（因 `!batch`）永不收面板 —— 维护页被永久卡在「批量执行中」。
    // elevating 分支原先也直接 return 而不清 batch，同样残留。
    // 状态机的进出必须成对：所有出口（正常结束 / 提前 return / 抛错）都归 finally 收口。
    try {
      for (const [idx, task] of list.entries()) {
        if (batch.cancelRequested) {
          appendOutput(`—— 已取消：跳过「${task.title}」及后续项目 ——`);
          break;
        }
        // 审查 2026-09-27 M8：记录「当前 + 剩余」，提权确认瞬间据此持久化
        batchRemainingIds = list.slice(idx).map(t => t.id);
        running = task.id;
        appendOutput(`—— [${batch.done + 1}/${batch.total}] ${task.title} ——`);
        updateBatchbar();

        // v4-K03：逐项确认经 confirmAndRunOne —— admin 项在此弹**红色**确认（带
        // 该项自己的 dangerHint），用户取消即停止后续。此前批量链只弹一次普通
        // confirm 就循环 runOne，netstack/dns 的红档与独占承诺被整批放过。
        const st = await confirmAndRunOne(task);
        if (st === 'cancelled' || st === 'aborted') {
          appendOutput(st === 'cancelled'
            ? `—— 已在确认框取消「${task.title}」，跳过本项及后续项目 ——`
            : '—— 高危确认对话框不可用，批量已停止 ——');
          batch.cancelRequested = true;
          running = null;
          updateBatchbar();
          break;
        }
        if (st === 'elevating') {
          // 提权已获同意，应用即将以管理员身份重启——剩余批次已持久化，中止循环
          appendOutput('—— 应用即将以管理员身份重启，批量已暂停，重启后将自动恢复勾选 ——');
          batch.paused++;
          batch.done++;
          running = null;
          updateBatchbar();
          return;
        }
        if (st === 'ok' || st === 'warn') batch.ok++; else batch.fail++;
        batch.done++;
        running = null;
        updateBatchbar();
      }

      const cancelled = batch.cancelRequested;
      const summary = `成功 ${batch.ok} 项 · 失败 ${batch.fail} 项 · 已暂停 ${batch.paused} 项${cancelled ? ' · 已取消剩余' : ''}`;
      appendOutput(`===== 批量执行结束：${summary} =====`);
      window.app?.toast?.(
        cancelled ? 'warning' : (batch.fail ? 'warning' : 'success'),
        cancelled ? `批量执行已暂停（${summary}）` : (batch.fail ? `批量执行完成：${summary}` : `批量执行全部完成：${summary}`),
        1000
      );
    } catch (e) {
      // 抛出也必须留痕（面板通常已经显示，这里补一行让「为什么停了」可查）
      const msg = (e && e.message) || String(e);
      appendOutput(`—— 批量执行异常中止：${msg} ——`);
      window.app?.toast?.('error', `批量执行异常中止：${msg}`);
    } finally {
      batchRemainingIds = null;
      batch = null;
      running = null;
      updateBatchbar();
      renderList();
    }
  }

  function cancelBatch() {
    if (!batch || batch.cancelRequested) return;
    batch.cancelRequested = true;
    appendOutput('—— 收到取消请求：当前任务完成后停止 ——');
    window.app?.toast?.('info', '将在当前任务完成后停止批量执行');
    updateBatchbar();
  }

  function toggleSelectAll(checked) {
    visibleTasks().forEach(t => {
      if (checked) selected.add(t.id); else selected.delete(t.id);
    });
    renderList();
    updateBatchbar();
  }

  // 实时输出：仅接收当前运行任务的行
  function onOutput(data) {
    if (!data || data.taskId !== running) return;
    appendOutput(data.line);
  }

  async function loadTasks() {
    if (!window.api?.maintenance) { renderList(); return; }
    try {
      const resp = await window.api.maintenance.tasks();
      if (resp && resp.success && Array.isArray(resp.data)) {
        let data = resp.data;
        // C3：hiddenFromMaintenance 过滤 — 被收拢的网络类任务只在永劫专项面板出现。
        // F4a2-L01/M01：只保留「有隐藏项就过滤」这一条腿——此前的过滤集只写不读，
        // 空表分支还赋值了全仓未声明的标识符（严格模式下直接整页加载失败）。
        if (NARA_PANEL_MAINT) {
          const hiddenIds = new Set(NARA_PANEL_MAINT.hiddenFromMaintenance || []);
          if (hiddenIds.size) data = data.filter(t => !hiddenIds.has(t.id));
        }
        tasks = data;
        categories = Array.isArray(resp.categories) ? resp.categories : [];
        slideOnNextRender = true; // 任务清单首次到位，播一次
        renderTabs();
        renderList();
        updateBatchbar();
        restorePendingBatch();
      } else {
        // v4 P2-E（F4a-M08）：失败不得静默停在「加载中」—— 用户要能区分
        // 「当前分类没有任务」与「列表根本没加载出来」。
        window.app?.toast?.('error', `维护任务列表加载失败：${(resp && resp.message) || '返回结构异常'}，可重新进入本页重试`);
      }
    } catch (e) {
      window.app?.toast?.('error', `维护任务列表加载失败：${(e && e.message) || e}，可重新进入本页重试`);
    }
  }

  // 审查 2026-09-27 M8：重启后恢复上次因提权中断的批量勾选，恢复后立即清键
  function restorePendingBatch() {
    let pending = null;
    try { pending = JSON.parse(localStorage.getItem(MAINT_PENDING_BATCH_KEY) || 'null'); } catch (e) { /* 损坏即放弃 */ }
    if (!Array.isArray(pending) || !pending.length) return;
    try { localStorage.removeItem(MAINT_PENDING_BATCH_KEY); } catch (e) { /* 同上 */ }
    const valid = pending.filter(id => tasks.some(t => t.id === id));
    if (!valid.length) return;
    valid.forEach(id => selected.add(id));
    renderList();
    updateBatchbar();
    window.app?.toast?.('info', `检测到上次因提权重启中断的维护批量（${valid.length} 项），已恢复勾选，可点「执行所选」继续`, 6000);
  }

  async function init() {
    if (!outputBound) {
      outputBound = true;
      document.getElementById('btnMaintOutputClose')?.addEventListener('click', hideOutput);
      document.getElementById('maintSelAll')?.addEventListener('change', (e) => toggleSelectAll(e.target.checked));
      document.getElementById('btnMaintRunSelected')?.addEventListener('click', () => runBatch('selected'));
      document.getElementById('btnMaintRunAll')?.addEventListener('click', () => runBatch('all'));
      document.getElementById('btnMaintCancelBatch')?.addEventListener('click', cancelBatch);
      if (window.api?.maintenance?.onOutput) {
        window.app?.trackSubscription?.(window.api.maintenance.onOutput(onOutput));
      }
    }
    // C3：先拉永劫专项面板侧表（fire-and-forget 但要在 loadTasks 回来之前）
    // 让 hiddenFromMaintenance 过滤在第一次渲染时就生效——不做二次重渲染
    try {
      const np = await (window.api?.optimizer?.naraPanel?.() || Promise.resolve(null));
      if (np && np.success && np.data) NARA_PANEL_MAINT = np.data;
    } catch (e) { /* 侧表拉取失败静默降级 */ }
    renderTabs();
    renderList();
    updateBatchbar();
    loadTasks();
  }

  window.maintenance = { init };
})();
