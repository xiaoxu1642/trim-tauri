// optimizer.js - 优化电脑模块
// 渲染由 optimizer:list 拉取的选项目录为分组胶囊卡片；
// 卡片宽度按窗口自适应：非最大化一行 3 条，最大化一行 6 条；
// 点击卡片弹出详情弹窗（优缺点 + 详细操作 + 执行/还原/AI），背景模糊遮罩；
// 点击空白/遮罩、ESC 键即可关闭弹窗。
// 执行仍通过 main 进程后台静默执行，实时进度以主界面右上角 Toast 展示。
(function () {
  'use strict';

  const RISK_TEXT = { low: '低风险', medium: '中风险', high: '高风险' };

  // P3-1（审查 2026-10-07）：async 事件处理器一旦 reject 就是浮动 Promise —— 用户侧表现为
  // 「点了没反应」，只有一条渲染层未处理拒绝进日志。统一收口：捕获后落 toast + 日志，绝不静默。
  // 与 init 里的 guardBatch（v2-M22）同一口径。
  // C-08（F4b-L06）：`guardAsync` 的唯一实现收到 `ds.js`（本文件与 finder.js 曾各写一份
  // 逐字相同的实现，改一处漂一处，且没人看得见第三份）；此处只取用，调用点不变
  // （取数命令：rg -n 'guardAsync\(' src/scripts/optimizer.js）。
  const guardAsync = ds.guardAsync;

  // A1/A3：新回执字段缺席时 readRunOutcome 返回 null，调用方一律走旧判据。
  // 这里只做「机器原因码 → toast 类型」映射，不新增应用状态机；中文文案仍在各调用点。
  // F4b-01：键集与 apply.rs 的 run_receipt 字面码对拍补齐（原缺 12 个：
  // run_in_flight / write_in_flight / unknown_option / direction_conflict / restore_unavailable /
  // assemble_rejected / no_executable_steps / backup_required / state_write_failed /
  // restore_staged / restore_failed —— 缺码时 readRunOutcome 兜底成 success，
  // 「还原失败」会被弹成绿色成功）。
  const REASON_TOAST = {
    success: 'success', ok: 'success', applied: 'success', restored: 'success',
    restore: 'success', restore_staged: 'success', restored_pending_verify: 'success',
    already_satisfied: 'info', alreadySatisfied: 'info', no_change: 'info', unchanged: 'info', skipped: 'info',
    noChange: 'info', skipped_existing: 'info', skippedExisting: 'info', no_executable_steps: 'info',
    no_restore_path: 'warning', noRestorePath: 'warning', run_in_flight: 'warning', write_in_flight: 'warning',
    direction_conflict: 'warning', confirm_required: 'warning', backup_required: 'warning',
    restore_unavailable: 'warning', partial: 'warning', partial_write: 'warning', partialWrite: 'warning',
    verify_partial: 'warning', verifyPartial: 'warning', verify_unknown: 'warning', verifyUnknown: 'warning',
    admin_required: 'warning', adminRequired: 'warning', need_admin: 'warning', needAdmin: 'warning',
    unsupported_step: 'error', unsupportedStep: 'error', failed: 'error', failure: 'error',
    partial_write_failed: 'error', partialWriteFailed: 'error', unknown_option: 'error',
    assemble_rejected: 'error', state_write_failed: 'error', restore_failed: 'error'
  };

  function readRunOutcome(resp) {
    if (!resp || typeof resp !== 'object') return null;
    if (!Object.prototype.hasOwnProperty.call(resp, 'reasonCode') &&
        !Object.prototype.hasOwnProperty.call(resp, 'changedCount') &&
        !Object.prototype.hasOwnProperty.call(resp, 'netChanged')) return null;
    const reasonCode = typeof resp.reasonCode === 'string' && resp.reasonCode ? resp.reasonCode : '';
    const hasReasonCode = Object.prototype.hasOwnProperty.call(resp, 'reasonCode');
    const changedRaw = resp.changedCount;
    const netRaw = resp.netChanged;
    const hasChanged = changedRaw !== undefined && changedRaw !== null;
    const hasNet = netRaw !== undefined && netRaw !== null;
    const changedIsZero = !hasChanged || Number(changedRaw) === 0;
    const netIsZero = !hasNet || Number(netRaw) === 0;
    if (!reasonCode && changedIsZero && netIsZero) return null;
    const changedNum = hasChanged ? Number(changedRaw) : null;
    const netNum = hasNet ? Number(netRaw) : null;
    const changedCount = changedNum !== null && Number.isFinite(changedNum) && changedNum >= 0 ? changedNum : null;
    const netChanged = netNum !== null && Number.isFinite(netNum) ? netNum : null;
    let toastType = hasReasonCode && Object.prototype.hasOwnProperty.call(REASON_TOAST, reasonCode) ? REASON_TOAST[reasonCode] : '';
    if (!toastType) {
      if (netChanged !== null && netChanged < 0) toastType = 'success';
      else if (changedCount !== null && netChanged !== null && changedCount > 0 && netChanged < changedCount) toastType = 'warning';
    }
    if (!toastType) toastType = 'success';
    return { reasonCode, changedCount, netChanged, toastType };
  }

  function chooseToastType(outcome, fallback) {
    return outcome && outcome.toastType ? outcome.toastType : fallback;
  }

  function summarizeRunOutcomes(outcomes, fallbackType, total, okCount, failCount, failedNames, prefix) {
    const hasNew = outcomes && outcomes.length > 0;
    let message = `${prefix}：成功 ${okCount} 项，失败 ${failCount} 项` +
      (failCount ? `（${failedNames.slice(0, 5).join('、')}${failedNames.length > 5 ? ' 等' : ''}）` : '');
    if (!hasNew) return { type: fallbackType, message, reasonCode: '' };
    let changed = 0;
    let net = 0;
    const codes = [];
    for (const outcome of outcomes) {
      if (!outcome) continue;
      if (typeof outcome.changedCount === 'number') changed += outcome.changedCount;
      if (typeof outcome.netChanged === 'number') net += outcome.netChanged;
      if (outcome.reasonCode && !codes.includes(outcome.reasonCode)) codes.push(outcome.reasonCode);
    }
    const types = codes.map(code => REASON_TOAST[code]).filter(Boolean);
    let toastType = fallbackType;
    if (types.includes('error')) toastType = 'error';
    else if (types.includes('warning')) toastType = 'warning';
    else if (types.includes('info') && okCount !== total) toastType = 'info';
    else if (changed > 0 && net === 0) toastType = 'warning';
    else toastType = net !== 0 || okCount === total ? 'success' : fallbackType;
    message += `；净变更 ${net} 项`;
    if (changed > 0) message += `，共变更 ${changed} 项`;
    return { type: toastType, message, reasonCode: codes.join(',') };
  }

  // P1-11：中文文案保持原样，机器通道只追加 eventKey / reasonCode，不带路径或账号。
  function logOptimizerEvent(level, eventKey, message, reasonCode) {
    const suffix = reasonCode ? `eventKey=${eventKey} reasonCode=${reasonCode}` : `eventKey=${eventKey}`;
    window.app?.log?.(level, `${message} [${suffix}]`);
  }

  // P2-15：纯函数，只按当前进度状态与事件推导新状态；无变化返回原对象，调用方据此免写 DOM。
  // 完成态或 optionId 不匹配时返回原对象，迟到 progress 不点亮已结束的 Toast。
  function map_progress(state, event) {
    if (!state || state.done === true || !event) return state;
    const eventId = event.optionId;
    if (eventId !== undefined && eventId !== null && eventId !== state.optionId) return state;
    const raw = event.percent;
    if (raw === undefined || raw === null || raw === '') return state;
    const value = Number(raw);
    if (!Number.isFinite(value)) return state;
    const percent = Math.max(0, Math.min(100, value));
    if (state.percent === percent) return state;
    return { optionId: state.optionId, percent, done: false };
  }
  let progressState = { optionId: null, percent: -1, done: false };

  // ==================== E7：分类两层结构（default / custom）====================
  //
  // 借 Winaero `NavigationPane` 的 `pageNavPaneDefaultItems` 与
  // `pageNavPaneCustomItems` 两层：主序列与逐项覆写分开，别混成一张表。
  //
  // 数据源 = `src-tauri/data/optimizer-groups.json`（E7 侧表），经
  // `optimizer:list-groups` 通道下发。**为什么搬**：分类顺序与重映射规则是**产品口径**，
  // 埋在渲染层里就没法被门禁对拍、也没法在不改前端口径的情况下单独调整。
  //
  // ⚠️ 侧表**刻意不含任何颜色字段** —— GROUP_COLORS（13 条 linear-gradient）与
  // GROUP_ACCENT（13 个 hex）在 M20 已删除，分类列统一吃 `--c` / `--cf` 的 token 兜底。
  // 借这次搬家把它们请回来就是离表色复活，`check-css-tokens` 会红。
  //
  // 兜底语义（**不许削弱**）：侧表缺席/损坏时用下面的 BUILTIN 常量，
  // 它与侧表内容一致 —— 门禁 check-optimizer-groups-sidecar 对拍两侧，
  // 改了一边忘了另一边即红。
  // 2026-10-11：「隐私防护」从默认分类撤下——21 条隐私项整组移入隐私自护面板
  // （入口卡+hiddenFromOptimizer）；groupMap 的旧组映射保留：侧表加载失败的降级
  // 路径仍把旧组「安全与隐私」归并到「隐私防护」，由未登记分类兜底追加到栏尾显示。
  // 同日：「内存优化/显卡优化/系统精简」三组合并进「系统调校」（19 项）。
  // 注意：注释必须放在 GROUP_FALLBACK 字面量外（门禁的字面量解析器不剥注释）。
  const GROUP_FALLBACK = {
    default: ['性能调优', '音频优化', '外设调优', '桌面体验', '任务调度', '系统服务', '系统调校', '浏览器优化'],
    groupMap: {
      '启动与响应': '系统调校',
      '游戏与多媒体': '性能调优',
      '安全与隐私': '隐私防护',
      '键鼠与外设': '外设调优',
      '显卡优化': '系统调校',
      '系统精简': '系统调校'
    },
    itemOverride: {
      svc_mem_gb: '系统调校',
      tf_svc_bulk: '系统服务', tf_drv_disable: '系统服务'
    }
  };
  let GROUP_ORDER = GROUP_FALLBACK.default.slice();
  let GROUP_MAP = GROUP_FALLBACK.groupMap;
  let ITEM_GROUP_OVERRIDE = GROUP_FALLBACK.itemOverride;
  let GROUPS_FROM_SIDECAR = false;

  /** 用侧表覆盖内置常量。侧表缺席/形状不对时保留内置（并保持 GROUPS_FROM_SIDECAR=false，
   *  便于门禁/日志区分「走的侧表」还是「走的兜底」）。 */
  function applyGroupSidecar(raw) {
    if (!raw || typeof raw !== 'object') return false;
    const def = raw.default;
    const cus = raw.custom;
    if (!Array.isArray(def) || !def.length) return false;
    if (!cus || typeof cus.groupMap !== 'object' || typeof cus.itemOverride !== 'object') return false;
    GROUP_ORDER = def.slice();
    GROUP_MAP = cus.groupMap;
    ITEM_GROUP_OVERRIDE = cus.itemOverride;
    GROUPS_FROM_SIDECAR = true;
    return true;
  }

  function displayGroup(o) {
    if (ITEM_GROUP_OVERRIDE[o.id]) return ITEM_GROUP_OVERRIDE[o.id];
    return GROUP_MAP[o.group] || o.group;
  }

  const GROUP_ICONS = {
    '系统调校': '<path d="M13 3c-4.97 0-9 4.03-9 9H1l3.89 3.89.07.14L8.9 12H6c0-3.87 3.13-7 7-7s7 3.13 7 7-3.13 7-7 7c-1.93 0-3.68-.79-4.94-2.06l-1.42 1.42A8.954 8.954 0 0 0 13 21c4.97 0 9-4.03 9-9s-4.03-9-9-9zm1 5v5l4.28 2.54.72-1.21-3.5-2.08V8H12z"/>',
    '性能调优': '<path d="M12 2L4 7v10l8 5 8-5V7l-8-5zm0 3.9l5.5 3.44v6.32L12 18.1l-5.5-3.44V8.34L12 5.9zM11 9h2v4h-2V9zm0 5.5h2v2h-2v-2z"/>',
    '内存优化': '<path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/>',
    '隐私防护': '<path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/>',
    '显卡优化': '<path d="M21 3H3c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h5v2h8v-2h5c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zm0 14H3V5h18v12zM7 12h2v2H7v-2zm4 0h2v2h-2v-2zm4 0h2v2h-2v-2z"/>',
    '外设调优': '<path d="M12 2C8.13 2 5 5.13 5 9v1h14V9c0-3.87-3.13-7-7-7zM5 12v2c0 3.87 3.13 7 7 7s7-3.13 7-7v-2H5zm6 6v-3h2v3h-2z"/>',
    '音频优化': '<path d="M3 9v6h4l5 5V4L7 9H3zm13.5 3c0-1.77-1.02-3.29-2.5-4.03v8.05c1.48-.73 2.5-2.25 2.5-4.02zM14 3.23v2.06c2.89.86 5 3.54 5 6.71s-2.11 5.85-5 6.71v2.06c4.01-.91 7-4.49 7-8.77s-2.99-7.86-7-8.77z"/>',
    '桌面体验': '<path d="M4 4h16c1.1 0 2 .9 2 2v10c0 1.1-.9 2-2 2h-7v2h3c.55 0 1 .45 1 1s-.45 1-1 1H8c-.55 0-1-.45-1-1s.45-1 1-1h3v-2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2zm0 12h16V6H4v10z"/>',
    '任务调度': '<path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10 10-4.5 10-10S17.5 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67V7z"/>',
    '系统服务': '<path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm4 10.5h-3v3h-2v-3H8v-2h3v-3h2v3h3v2z"/>',
    '系统精简': '<path d="M19 3H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zm0 16H5V5h14v14zM8 9h8V7H8v2zm0 4h8v-2H8v2zm0 4h6v-2H8v2z"/>',
    '浏览器优化': '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/>'
  };
  // 审查 M20：原先这里有 GROUP_COLORS（13 条 linear-gradient）与 GROUP_ACCENT（13 个 hex），
  // 前者全仓零引用（死表），后者的色值 13 个里 13 个在 main.css 找不到对应 token ——
  // 直撞 AGENTS §2「禁彩色渐变」「只用 main.css 既有 token」。
  // 分类列现在统一吃 `--c` 的 CSS 兜底（var(--accent)）与 .opt-detail-icon 的 token 底色，
  // 分类靠标题与图标区分，不靠彩虹。

  const GEAR_ICON = '<path d="M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z"/>';

  // 2026-10-21 拍板（F4b-U01）：六档合并为 4/8/16/32 + 重置默认——AGENTS §2「档位数量以用户
  // 能分辨的效果为准」，12 与 8、24 与 16 的效果差分辨不出。后端合法档位仍含历史写入值
  // 6/12/20/24，读数一律过 normalizeSvcTier 保守下调（Rust MEMORY_KB 同步收档属跨面）。
  const MEMORY_OPTIONS = [
    { gb: 4, label: '4 GB' }, { gb: 8, label: '8 GB' },
    { gb: 16, label: '16 GB' }, { gb: 32, label: '32 GB' },
    { gb: 'default', label: '重置为默认' }
  ];
  // 保留档位序表（升序）：映射的唯一真源，改 MEMORY_OPTIONS 必须同步这里。
  const SVC_TIER_FLOORS = MEMORY_OPTIONS.filter(m => typeof m.gb === 'number').map(m => m.gb);

  // 注册表读数 → 保留档位：落在两档之间时**向下**取（6→4、12→8、20/24→16），越界按端点档，
  // 'default' 原样透传（Rust 按字符串认这一档）。不许返回原值——原值不在下拉里会让 select
  // 落到「无选中项」，按钮态与灰态一起判错。
  function normalizeSvcTier(v) {
    if (v === 'default') return 'default';
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) return null;
    let best = SVC_TIER_FLOORS[0];
    for (const t of SVC_TIER_FLOORS) { if (t <= n) best = t; else break; }
    return String(best);
  }

  // SVCHost 内存阈值各档位的优/缺点描述（随下拉联动刷新）
  const MEM_PROS_CONS = {
    4: {
      pros: '4GB 小内存机器推荐提高阈值，显著减少 svchost 进程数量，降低内存碎片与上下文切换开销。',
      cons: '阈值过高可能导致单个 svchost 承载服务过多，单点故障影响面扩大。'
    },
    8: {
      pros: '8GB 内存档位的常用折中值，减少服务进程数的同时保持服务隔离性。',
      cons: '对 8GB 以上机器改善有限；服务过多时仍可能出现单进程负载偏高。'
    },
    16: {
      pros: '16GB 内存机器的折中档：减少 svchost 进程数，降低调度与内存管理开销。',
      cons: '阈值偏大时服务隔离性下降，个别服务异常可能牵连同组服务；大内存下拆分本身的开销占比已不高，收益相对有限。'
    },
    32: {
      pros: '32GB 及以上内存最大化合并 svchost 进程，降低内存管理与上下文切换开销。',
      cons: '服务合并程度最高，单点故障影响面最大，不推荐对稳定性要求极高的生产环境使用。'
    },
    default: {
      pros: '恢复 Windows 默认拆分阈值，保持微软推荐的服务隔离级别与稳定性。',
      cons: 'svchost 进程数较多，小内存机器上内存碎片与调度开销相对明显。'
    }
  };

  // ==================== dynamic 项的「控件 + 参数」分派表（审查 v2-M10）====================
  // 根因：后端 is_dynamic 分支只认两个 id，而**两者要求的参数不同** ——
  //   svc_mem_gb 取 p.gb（缺失时按 8GB 兜底，仍是成功）、perf_wu_pause 取 p.days
  //   （缺失直接 return「缺少暂停天数参数」，见 optimizer.rs 的 is_dynamic 段）。
  // 前端此前对 `dynamic` 一刀切：一律画 MEMORY_OPTIONS 的 GB 下拉、一律只发 {gb}，
  // 于是「Windows 更新：暂停到日期」在界面上可见可点、后端永远收不到 days ⇒ 该项 100% 执行失败，
  // 弹窗文案还写着「SVCHost 拆分阈值」。这类错**不报错、不崩溃**，只表现为「这个优化项永远失败」。
  // 约束（新增 dynamic 项时逐条对齐）：
  //   1. 必须在本表登记，key 用数据层 id；
  //   2. `paramKey` 与 Rust 读的结构体字段名**逐字相同**（嵌套结构体没有 camelCase 自动转换，AGENTS §5.4）；
  //   3. 上限值要与 Rust 常量一致（WU_PAUSE_MAX_DAYS）。
  // 三份集合（数据层 dynamic 项 ⇄ 本表 ⇄ Rust 分支）由 tools/check-optimizer-dynamic.mjs 静态对拍钉住。
  const WU_PAUSE_MAX_DAYS = 35; // 与 optimizer.rs 的 WU_PAUSE_MAX_DAYS 对齐，改一处必须同步

  const DYNAMIC_CONTROLS = {
    svc_mem_gb: {
      paramKey: 'gb',
      tip: '选择内存大小或重置',
      defaultValue: '8',
      options: MEMORY_OPTIONS.map((m) => ({ value: String(m.gb), label: m.label })),
      // 'default' 必须原样透传：Rust 按字符串认这一档。旧实现是 `Number(sel.value) || 8`，
      // 把 'default' 变成 NaN→8 —— 「重置为默认」实际写入 8GB 阈值（同源缺陷，顺手随本表修掉）。
      parse: (v) => (v === 'default' ? 'default' : (Number(v) || 8)),
      stepLabel: (v) => 'SVCHost 拆分阈值 ' + (v === 'default' ? '重置为默认值' : v + ' GB'),
      stepNote: () => 'reg add HKLM\\SYSTEM\\ControlSet001\\Control /v SvcHostSplitThresholdInKB /t REG_DWORD /d … /f',
      prosCons: (v) => MEM_PROS_CONS[v] || MEM_PROS_CONS[8]
    },
    perf_wu_pause: {
      paramKey: 'days',
      tip: '选择暂停天数（1~35 天，走官方暂停键，到期自动恢复）',
      defaultValue: '7',
      options: Array.from({ length: WU_PAUSE_MAX_DAYS }, (_, i) => ({
        value: String(i + 1), label: '暂停 ' + (i + 1) + ' 天'
      })),
      // 钳到 1~35：后端也会 clamp（wu_pause_steps），前端先钳是为了「界面显示的档位＝真正写入的档位」
      parse: (v) => Math.min(WU_PAUSE_MAX_DAYS, Math.max(1, Math.trunc(Number(v)) || 1)),
      stepLabel: (v) => 'Windows 更新暂停 ' + v + ' 天',
      stepNote: () => 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate 的 Pause*Updates 起止时间（UTC FILETIME，到期系统自动恢复）',
      prosCons: null // 该项优缺点取数据层 desc/pros/cons，不随天数变化
    }
  };

  // 纯函数（供 tools/check-optimizer-dynamic.mjs 与人工核对使用）：
  // 原始下拉文本 → 后端参数对象。未登记的 id 返回 null，**调用方必须显式处理**，
  // 不许静默退回 {}（那正是 v2-M10 的失法形态：参数没给、后端报错、界面看不出来）。
  function dynamicParams(optId, rawValue) {
    const c = Object.prototype.hasOwnProperty.call(DYNAMIC_CONTROLS, optId) ? DYNAMIC_CONTROLS[optId] : null;
    if (!c) return null;
    const raw = (rawValue === undefined || rawValue === null || rawValue === '') ? c.defaultValue : rawValue;
    return { [c.paramKey]: c.parse(raw) };
  }

  // ==================== 迁出项（2026-10-15 用户裁定）====================
  // 「Windows 更新」三态（彻底禁用 / 恢复 / 暂停到日期）原在优化中心以一张虚拟合集卡
  // 聚合展示，现整体迁到「Windows设置」页（syspanel.js 展开成三张小卡）。本页列表不再
  // 展示这三项——它们仍在数据层与 OPTIONS 里，检测 / 备份 / 还原全部照旧；执行入口走
  // 下面的 executeOption（与详情弹窗「立即执行」完全同一条链），syspanel 只是另一个入口。
  const MOVED_TO_WIN_SETTINGS = new Set(['perf_windows_update_off', 'perf_wu_enable', 'perf_wu_pause']);

  /** 列表视图：迁出项不再展示。勾选 / 全选 / 批量执行都读这份清单，保证「界面所见 = 可执行」 */
  function displayList(options) {
    return options.filter(o => !MOVED_TO_WIN_SETTINGS.has(o.id));
  }
  /** 行 id → 条目（行只可能来自列表与面板，均为真实项） */
  function findEntry(id) { return OPTIONS.find(o => o.id === id) || null; }
  /** 需要用户先做选择的条目：dynamic（后端要参数，由选择窗统一收） */
  function needsUserChoice(entry) { return !!entry.dynamic; }

  // 「暂停到 xx 年 xx 月 xx 日」→ 后端协议要的 days。上限只在 WU_PAUSE_MAX_DAYS 一处持有
  // （与 Rust 同值，由 check-optimizer-dynamic A4 对拍钉住），这里不另写第二份数字。
  function pauseDaysFrom(dateStr) {
    if (!dateStr) return null;
    const t = new Date(dateStr + 'T00:00:00').getTime();
    if (!isFinite(t)) return null;
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const days = Math.round((t - today.getTime()) / 86400000);
    return days >= 1 ? Math.min(WU_PAUSE_MAX_DAYS, days) : null;
  }
  function dateInputValue(offsetDays) {
    const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + offsetDays);
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
  }

  // 单个条目当前选中的执行参数；返回 null = 还没选完（确认按钮据此保持禁用）。
  // 只有 dynamic 项会走到这里（需要用户表态档位）。
  function draftParamsFor(entryId, state) {
    const s = state.get(entryId);
    if (!s || !s.runId) return null;
    const ctl = DYNAMIC_CONTROLS[entryId];
    if (!ctl) return null;
    if (s.value === undefined || s.value === null || s.value === '') return null;
    return { runId: entryId, params: dynamicParams(entryId, s.value), label: String(s.value) };
  }

  function choiceGroupHtml(entry) {
    // 档位一律取自 DYNAMIC_CONTROLS，不在此另写一份选项
    const ctl = DYNAMIC_CONTROLS[entry.id];
    const rows = (ctl ? ctl.options : []).map(o => `
        <label class="model-picker-item" data-choice-row>
          <input type="radio" name="optChoice_${window.ds.escAttr(entry.id)}" value="${window.ds.escAttr(o.value)}" />
          <span class="model-picker-radio"></span>
          <span class="model-picker-copy"><span class="model-picker-name">${escapeHtml(o.label)}</span></span>
        </label>`).join('');
    return `
      <div class="opt-choice-group" data-choice-for="${window.ds.escAttr(entry.id)}">
        <div class="opt-choice-title">${escapeHtml(entry.title)}</div>
        <div class="opt-choice-desc"${ctl ? '' : ' data-tip="该项需要指定参数后才能执行"'}>${escapeHtml(ctl ? ctl.tip : '')}</div>
        <div class="model-picker-list">${rows}</div>
      </div>`;
  }

  // 自绘选择窗：批量执行勾到 dynamic 项时收取档位。
  // 返回 Promise<Map<runId, params>>；用户取消 / Esc / 点遮罩一律 resolve null，
  // 调用方必须中止整批 —— 退回到 defaultValue 就是「替用户做选择」（2026-09-30 用户裁定）。
  function promptUserChoices(entries) {
    return new Promise((resolve) => {
      const state = new Map();      // entryId -> { runId, value }
      let settled = false;
      const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
      const ctrl = window.modal.create({
        id: 'optChoiceModal-' + Date.now(),
        title: entries.length > 1 ? '请先选择做法' : entries[0].title,
        iconSvg: `<span class="opt-detail-icon"><svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor">${GEAR_ICON}</svg></span>`,
        bodyHtml: `<div class="opt-choice-body">${entries.map(choiceGroupHtml).join('')}</div>`,
        footerHtml: `
          <span class="opt-choice-hint" data-role="hint"></span>
          <span class="model-picker-spacer"></span>
          <button class="btn btn-secondary" data-role="cancelBtn" type="button">取消</button>
          <button class="btn btn-primary" data-role="okBtn" type="button" disabled>确认选择</button>`,
        bodyClass: 'opt-choice-modal-body',
        onClose: () => finish(null)
      });
      const okBtn = ctrl.footer.querySelector('[data-role="okBtn"]');
      const hintEl = ctrl.footer.querySelector('[data-role="hint"]');

      function sync() {
        const resolved = new Map();
        let missing = null;
        for (const e of entries) {
          const p = draftParamsFor(e.id, state);
          if (!p) { missing = e; break; }
          resolved.set(p.runId, p.params);
        }
        okBtn.disabled = !!missing;
        hintEl.textContent = missing
          ? `还差「${missing.title || missing.id}」的做法没选。`
          : `将执行：${entries.map(e => { const p = draftParamsFor(e.id, state); const real = OPTIONS.find(o => o.id === p.runId); return real ? real.title : p.runId; }).join('、')}`;
        return resolved;
      }

      ctrl.body.addEventListener('change', (e) => {
        const group = e.target.closest('[data-choice-for]');
        if (!group) return;
        const entryId = group.dataset.choiceFor;
        const radio = e.target.closest('input[type="radio"]');
        if (radio) {
          // dynamic 项的 radio.value 是「取哪个档位」（runId 就是它自己）
          const cur = state.get(entryId) || {};
          state.set(entryId, Object.assign({}, cur, { runId: entryId, value: radio.value }));
          group.querySelectorAll('[data-choice-row]').forEach(l =>
            l.classList.toggle('active', l.querySelector('input').checked));
        }
        sync();
      });
      okBtn.addEventListener('click', () => {
        const resolved = sync();
        if (!resolved || okBtn.disabled) return;
        settled = true;              // 选定：让 onClose 不再把结果覆盖成 null
        ctrl.close();
        finish(resolved);
      });
      ctrl.footer.querySelector('[data-role="cancelBtn"]').addEventListener('click', () => ctrl.close());
    });
  }

  /**
   * 单项执行出口（2026-10-15）：Windows设置页的「Windows 更新」三卡经 window.optimizer
   * 调用；确认链与详情弹窗「立即执行」完全同一条（高危红色确认 → 系统还原点 →
   * runOptionActive 备份/记账/读回校验），不另起一套。rawValue 仅 dynamic 项使用
   * （如暂停天数），按 DYNAMIC_CONTROLS 归一 —— 调用方不许自己拼参数对象。
   * 返回 true = 执行链走完且回执成功；false = 被取消 / 被拦 / 失败（提示均已发过）。
   */
  async function executeOption(runId, rawValue) {
    if (!window.api?.optimizer) {
      window.app?.toast('warning', '当前为预览模式，无法执行优化');
      return false;
    }
    const real = OPTIONS.find(o => o.id === runId);
    if (!real) {
      window.app?.toast('error', `该项（${runId}）不在优化目录里，已中止`);
      window.app?.log?.('error', `优化单项执行失败：目录里找不到 ${runId}`);
      return false;
    }
    if (!(await confirmHazard(real))) return false;
    if (!(await ensureRestorePoint())) return false;
    const params = real.dynamic ? dynamicParams(runId, rawValue) : {};
    try {
      return !!(await runOptionActive(params, real));
    } catch (e) {
      window.app?.toast('error', '优化执行失败: ' + (e.message || e));
      return false;
    }
  }

  // ==================== 进度型 Toast ====================
  // v3.7.0 议题一（单例语义修复）：此前的实现有两个相互叠加的缺陷——
  //   ① finishProgressToast 先把模块级 progressToast 置空，已完成的那条就此脱离
  //      单例管理变成孤儿，后续 disposeProgressToast 因 `if (!progressToast) return` 空转；
  //   ② 移除计时器挂在模块级 progressTimer 上，下一条完成时 clearTimeout 会顺手
  //      取消掉上一条的计时 → 批量 N 项时前 N-1 条永久驻留（与截图一堆积形态吻合）。
  // 现在：完成只打 finished 标记不摘引用，计时器归属 Toast 自身（t.removeTimer），
  // 由下一条 createProgressToast 认领槽位时统一清理上一条。
  let progressToast = null;
  const PROGRESS_TOAST_DWELL_MS = 2000; // 单条完成后停留 2s（2026-09-23 用户裁定口径）
  let lastRunOutcome = null;
  // 批量执行时的序号后缀（「3/12」）。此前循环里先建一条带序号的 Toast，runOptionActive
  // 内又建一条并立刻销毁前者——每项白建白毁一个节点；现在只建一条，序号走这个后缀传入。
  let progressToastSuffix = '';

  function iconFor(type) {
    if (type === 'success') return '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/>';
    if (type === 'error') return '<path d="M12 2C6.47 2 2 6.47 2 12s4.47 10 10 10 10-4.48 10-10S17.53 2 12 2zm5 13.59L15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59 15.59 7 17 8.41 13.41 12 17 15.59z"/>';
    return GEAR_ICON;
  }

  function createProgressToast(title) {
    const container = document.getElementById('toastContainer');
    if (!container) return null;
    disposeProgressToast(true);
    const el = document.createElement('div');
    el.className = 'toast info toast-progress';
    el.innerHTML = `
      <div class="toast-icon">${iconFor('pending')}</div>
      <div class="toast-message">
        <div class="toast-title">优化电脑${progressToastSuffix ? '（' + progressToastSuffix + '）' : ''}</div>
        <div class="toast-tune">正在执行「${escapeHtml(title)}」…</div>
        <div class="toast-progress"><div class="toast-progress-bar"><div class="toast-progress-fill"></div></div></div>
      </div>`;
    container.appendChild(el);
    const entry = {
      el,
      // P3-1 改名：避开 DOM .title（data-tip 门禁禁止 title 赋值），这里是自建对象的数据属性
      label: title,
      finished: false,
      removeTimer: null,
      // F3-L15：进度 Toast 常驻到执行结束，普通提示的 FIFO 不得把它挤掉。
      pinned: true,
      // 让「点击空白关最顶层 Toast」也够得到进度 Toast（此前它游离在 activeToasts 之外）
      remove: () => disposeProgressToast(true)
    };
    progressToast = entry;
    window.app?.registerToast?.(entry);
    return progressToast;
  }

  function setProgressToastProgress(pct) {
    if (!progressToast || progressState.done) return;
    const raw = typeof pct === 'number' ? pct : pct && pct.percent;
    const next = map_progress(progressState, { optionId: progressState.optionId, percent: raw });
    if (next === progressState) return;
    progressState = next;
    const fill = progressToast.el.querySelector('.toast-progress-fill');
    const tune = progressToast.el.querySelector('.toast-tune');
    if (fill) fill.style.width = progressState.percent + '%';
    if (tune) tune.textContent = `执行中 ${progressState.percent}%（${progressToast.label}）`;
  }

  function finishProgressToast(ok, message) {
    if (!progressToast) return;
    const t = progressToast;
    // 不再提前摘引用：保留 finished 标记，由下一条 createProgressToast 或计时器回收
    t.finished = true;
    progressState = { optionId: progressState.optionId, percent: progressState.percent, done: true };
    // F3-L15：完成即 unpin，退出常驻；随后按停留时长自行回收。
    t.pinned = false;
    const icon = t.el.querySelector('.toast-icon');
    const tune = t.el.querySelector('.toast-tune');
    if (icon) icon.innerHTML = ok ? iconFor('success') : iconFor('error');
    if (tune) tune.textContent = ok ? '设置已生效 — ' + t.label : (message || '执行失败');
    const fill = t.el.querySelector('.toast-progress-fill');
    if (fill) { fill.style.width = '100%'; fill.classList.add(ok ? 'done' : 'failed'); }
    t.el.classList.remove('info');
    t.el.classList.add(ok ? 'success' : 'error');
    clearTimeout(t.removeTimer);
    // 计时器归属自身：不再存在"下一条取消上一条计时"的连带取消
    t.removeTimer = setTimeout(() => disposeProgressToast(false), PROGRESS_TOAST_DWELL_MS);
  }

  function disposeProgressToast(instant) {
    if (!progressToast) return;
    const t = progressToast;
    progressToast = null;
    t.pinned = false;
    clearTimeout(t.removeTimer);
    window.app?.unregisterToast?.(t);
    if (t.el && t.el.parentNode) {
      t.el.classList.add('removing');
      // v3.5.1 动效审查 H4：出场动画 220ms，200ms 移除会把尾巴硬切，留 260ms 余量
      setTimeout(() => t.el && t.el.parentNode && t.el.remove(), instant ? 0 : 260);
    }
  }

  // ==================== 高危项红色警告（合规强化） ====================
  // 以下项会显著削弱系统安全防护，执行前必须弹红色警示确认。
  // 审查 v2-K3：这份手写清单的定位是「比数据层 risk=high 更严的例外集」，通用判据见
  // needsHazardConfirm()。原有的 tf_microcode_del / spectre_off 在 134 项数据里不存在
  // （死条目，只会让这份清单看起来「已核对」），已删；集合差由 check-channel-map 门禁 F
  // 的三条对拍（Rust ⇄ JS ⇄ 数据层 risk=high）钉住，双向差集非空即红。
  const HAZARD_OPTION_IDS = new Set([
    'disable_uac',           // 禁用 UAC
    'tf_defender',           // 关闭 Defender 与 SmartScreen
    'perf_vbs_off',          // 关闭 VBS / 内存完整性
    'perf_windows_update_off' // v3.7.0 P1：彻底禁用 Windows 更新（安全补丁不再送达）
  ]);

  // ==================== R0-c 服务启动类型修复入口 ====================
  // v0.5.0 的 `svc_*_manual` 四项在执行链里只做了 `sc stop`（startType 字段从未被读取），
  // 于是「服务被停、启动类型仍是 Automatic」，而数据层 label/desc 都写着
  // 「不立即停止」「当前运行不受影响」。R0-a 已修好执行链（只改启动类型、不停服）。
  //
  // 但**存量受害者**（在 v0.5.0 期间点过这四项的用户）机器上服务仍处于被 stop 状态，
  // 而检测侧判「未生效」⇒ 这四项**不会**进灰态 ⇒ 用户点开详情看到的是
  // 「立即执行」而不是「立即恢复」，没有任何入口告诉他「你机器上的服务被停了」。
  //
  // 所以这里给一个**显式**修复入口：只对这四项显示，点击走已有的 `restoreOption`
  // （预置 restore 步骤 = startType 'automatic'，R0-a 已让它真正生效）。
  //
  // 为什么是显式按钮而不是自动修：自动改系统状态而不问用户，就是本仓 §3 红线里
  // 「绝不静默改机器」。按钮只在用户点开这一项的详情时出现，不主动弹。
  const START_TYPE_REPAIR_IDS = new Set([
    'svc_w32time_manual',
    'svc_fdrespum_manual'
  ]);

  /** 该项是否需要「修复服务启动类型」入口（仅这四项，且必须能还原） */
  function needsStartTypeRepair(opt) {
    if (!START_TYPE_REPAIR_IDS.has(opt.id)) return false;
    // 必须有可用的 restore 步骤，否则按钮会指向一个空操作
    return Array.isArray(opt.restore) && opt.restore.length > 0;
  }

  // 判据集合必须与 Rust 侧 needs_high_risk_confirm 完全一致：手写清单 **或** 数据层自认 high。
  // 三个调用点（confirmHazard / 回执标记 / 批量预览）都得走它——只改确认不改「是否发回执」，
  // 等于后端开始要回执而前端不给，那 7 项会被静默锁死。
  function needsHazardConfirm(opt) {
    return HAZARD_OPTION_IDS.has(opt.id) || opt.risk === 'high';
  }

  // 执行前高危确认：返回 true 继续 / false 取消
  async function confirmHazard(opt) {
    if (!needsHazardConfirm(opt)) return true;
    // R2（RAINZ 对标）：侧表给出了「具体降哪一面」就逐条点名。泛泛的「会降低安全防护」
    // 很容易被点过去；「关闭 UAC」或者「关闭 VBS 与内存完整性」这种具名后果，用户才能真的判断。
    // 文案来源是后端侧表（optimizer-security.json 的 why），不在前端另写一份。
    const sd = opt.securityDegrade;
    const detail = sd && sd.why ? `\n\n本项具体降低的是：\n· ${sd.why}` : '';
    // 红色二次确认：警示文案走 dangerHint 结构化字段，由弹窗模板渲染
    return window.app.confirmDanger(
      '⚠️ 高危安全操作确认',
      `「${opt.title}」会显著降低系统安全防护：\n\n· ${opt.desc || ''}${detail}`,
      '仍然执行',
      '取消',
      '此操作可能使系统更容易受到恶意软件或攻击的侵害，请确认已了解风险。'
    );
  }

  // ==================== 工具 ====================
  function escapeHtml(s) { return window.ds.esc(s); }
  // ⚠️ 属性位转义**刻意不建本地包装**，直接调 window.ds.escAttr（AGENTS §2：
  // 「新代码禁止再定义本地 escapeHtml/escapeAttr」；check-escape-delegation 的
  // 总数棘轮也只许递减）。
  //
  // 这里曾经**既没有包装也没有调用方定义** —— 逐项勾选弹窗在拼 data-pick 属性时
  // 调了 escapeAttr(...)，IIFE + 'use strict' 下那是 ReferenceError，且异常发生在
  // `bodyHtml` 构造阶段（早于 modal.create），于是「点立即执行」表现为
  // **详情弹窗已关、勾选框没出现、什么提示都没有**。
  // 证据：%APPDATA%\com.xiaoxu.trim\logs\app-2026-10-04.log 里两条
  // 「渲染层未处理的 Promise 拒绝：escapeAttr is not defined」。
  // 回归网见 optimizer/contract_tests.rs 的「渲染层转义函数必须都能解析到定义」。

  /**
   * 这一项有没有「逐项选择」界面。
   *
   * ⚠️ 必须**单一判据**：入口条显隐（详情弹窗）与「点立即执行时要不要弹勾选框」
   * （runBtn）以前各写一遍 `o.subitems && …items.length`。两处一旦漂移，症状是
   * 「界面上根本没有逐项选择入口，但点执行会弹一个空勾选框」或反过来 ——
   * 前者用户以为功能没有，后者以为界面坏了。合成一个函数后无漂移可言。
   */
  function hasSubitemPick(o) {
    return !!(o && o.subitems && Array.isArray(o.subitems.items) && o.subitems.items.length);
  }

  /**
   * 逐项选择独立弹窗（2026-10-03 用户裁定形态：点「立即执行」后弹出，不内嵌在详情里）。
   *
   * 为什么从详情弹窗搬出来：内嵌版那个区块在详情弹窗**下方**，要滚动才看得到，
   * 用户反馈「点击执行出现弹窗可选择每一项的页面也没有出现」—— 它确实存在，
   * 只是长得像不存在。而且内嵌时详情弹窗必须一直开着，于是和高危确认框
   * 叠在 DOM 里互相抢 z 序与焦点，表现为「确认框一闪而过」（见 runBtn 处注释）。
   *
   * 返回 Promise<{targets,extras} | null>：null = 用户取消（调用方据此中止执行）。
   *
   * `pre` 是从详情弹窗里读出的初值快照（打开这个弹窗时详情已关，但勾选状态
   * 要延续用户在详情里已经调过的那份，而不是每次重置回全选）。
   */
  function confirmSubitemPick(opt, pre) {
    const items = opt.subitems.items || [];
    const extras = Array.isArray(opt.subitems.extras) ? opt.subitems.extras : [];
    const label = opt.subitems.label || '逐项选择';
    const un = Number(opt.subitems.unexplained) || 0;
    const hint = (opt.subitems.hint || '') + (un > 0 ? `（另有 ${un} 个目标未单独列出说明，全选时仍会执行。）` : '');

    // 顶部摘要条：让用户先看到「这一步到底要动多少东西」，再看清单。
    const targets = new Set(pre.targets);
    const pickedExtras = new Set(pre.extras);

    // 自绘勾选框的三个必备属性（AGENTS §2）：`role=checkbox` 让辅助技术读得出这是勾选框、
    // `tabindex="0"` 让它可聚焦、`aria-checked` 让状态可读。三者缺一，键盘用户
    // 就既看不到也摸不到这个控件 —— 而本清单动辄 70 项，鼠标逐个点是主要交互方式。
    const rowHtml = (it) => `
      <label class="pick-row">
        <span class="checkbox pick-box${targets.has(it.value) ? ' checked' : ''}" role="checkbox" tabindex="0"
              aria-label="选择 ${window.ds.escAttr(it.value)}"
              aria-checked="${targets.has(it.value) ? 'true' : 'false'}"
              data-pick="${window.ds.escAttr(it.value)}"></span>
        <span class="pick-name">${escapeHtml(it.value)}</span>
        <span class="pick-note">${escapeHtml(it.note)}</span>
      </label>`;
    const extraHtml = extras.map(ex => `
      <label class="pick-row pick-row-extra">
        <span class="checkbox pick-extra-box${pickedExtras.has(ex.id) ? ' checked' : ''}" role="checkbox" tabindex="0"
              aria-label="选择 ${window.ds.escAttr(ex.label)}"
              aria-checked="${pickedExtras.has(ex.id) ? 'true' : 'false'}"
              data-pick-extra="${window.ds.escAttr(ex.id)}"></span>
        <span class="pick-name">${escapeHtml(ex.label)}</span>
        <span class="pick-note">${escapeHtml(ex.note)}</span>
      </label>`).join('');

    const bodyHtml = `
      <div class="pick-summary">
        <span class="pick-summary-num" data-pick-count></span>
        <span class="pick-summary-hint">${escapeHtml(hint)}</span>
      </div>
      <div class="pick-toolbar">
        <button class="btn btn-secondary btn-small" type="button" data-pick-all>全选</button>
        <button class="btn btn-secondary btn-small" type="button" data-pick-none>全不选</button>
        <button class="btn btn-secondary btn-small" type="button" data-pick-invert>反选</button>
      </div>
      <div class="pick-list">${items.map(rowHtml).join('')}</div>
      ${extras.length ? `<div class="pick-extras"><div class="pick-extras-title">附带操作（默认不执行）</div>${extraHtml}</div>` : ''}`;

    return new Promise(resolve => {
      let settled = false;
      const finish = v => { if (!settled) { settled = true; resolve(v); } };
      const all = items.map(it => it.value);
      const ctrl = window.modal.create({
        id: 'subitemPick-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6),
        title: label,
        bodyHtml,
        bodyClass: 'pick-body',
        footerHtml: `
          <span class="model-picker-spacer"></span>
          <button class="btn btn-secondary" data-pick-cancel type="button">取消</button>
          <button class="btn btn-primary" data-pick-ok type="button">按此勾选执行</button>`,
        initialFocus: '[data-pick-ok]',
        onClose() { finish(null); }
      });

      const $ = (s) => ctrl.modal.querySelector(s);
      const counter = $('[data-pick-count]');
      // 分母用后端下发的**清单实数**（`subitems.total`），不是可勾选行数：
      // 未登记解释的目标不在列表里，但全选路径照样会执行到它们 ——
      // 分母写成可勾选行数会让界面上的总数小于真实受影响目标数。
      const totalCount = Number(opt.subitems.total) || all.length;
      const syncCount = () => {
        const tail = extras.length
          ? `，附带操作 ${pickedExtras.size} / ${extras.length} 项`
          : '';
        counter.textContent = `将执行 ${targets.size} / ${totalCount} 项${tail}`;
        // 全不选时禁用确认按钮：让「至少选一项」在按钮态上就说清楚，
        // 而不是点了才 toast 一句又什么都不发生。
        $('[data-pick-ok]').disabled = targets.size === 0;
      };
      // 勾选态回写三处（class / aria-checked / 集合）——只改 class 的话屏幕阅读器
      // 读到的永远是「未勾选」，用户会以为自己没点上而反复点。
      const setTarget = (box, v, on) => {
        if (on) targets.add(v); else targets.delete(v);
        box.classList.toggle('checked', on);
        box.setAttribute('aria-checked', on ? 'true' : 'false');
      };
      const setExtra = (box, id, on) => {
        if (on) pickedExtras.add(id); else pickedExtras.delete(id);
        box.classList.toggle('checked', on);
        box.setAttribute('aria-checked', on ? 'true' : 'false');
      };
      const paint = () => {
        ctrl.modal.querySelectorAll('.pick-box').forEach(b => setTarget(b, b.dataset.pick, targets.has(b.dataset.pick)));
        ctrl.modal.querySelectorAll('.pick-extra-box').forEach(b => setExtra(b, b.dataset.pickExtra, pickedExtras.has(b.dataset.pickExtra)));
        syncCount();
      };

      $('[data-pick-all]').addEventListener('click', () => { targets.clear(); all.forEach(v => targets.add(v)); paint(); });
      $('[data-pick-none]').addEventListener('click', () => { targets.clear(); paint(); });
      // 反选是全选/全不选都缺的那块：清单动辄几十项，手工逐个取消某一项最磨人。
      $('[data-pick-invert]').addEventListener('click', () => {
        all.forEach(v => { if (targets.has(v)) targets.delete(v); else targets.add(v); });
        paint();
      });

      // 清单与附带开关共用一套「点击 + Enter/Space」的处理器（委托到两个容器）。
      //
      // 为什么必须分两处而不合并成一个容器：附带开关在 `extras.length === 0` 时
      // **整个区块不渲染**，绑到不存在的节点上会在构造期抛 TypeError ——
      // 那正是「点立即执行毫无反应」的同款形态（见 escapeAttr 那条注释）。
      //
      // keydown 分支：Enter / Space 与 click 走同一条 toggle 路径，Space 额外
      // preventDefault 防页面滚动（AGENTS §2 自绘控件键盘路径）。
      const onPick = (e) => {
        const box = e.target.closest('.pick-box, .pick-extra-box');
        if (!box) return;
        if (e.type === 'keydown') {
          if (e.key !== 'Enter' && e.key !== ' ') return;
          e.preventDefault();
        }
        if (box.dataset.pickExtra !== undefined) {
          const id = box.dataset.pickExtra;
          setExtra(box, id, !pickedExtras.has(id));
        } else {
          const v = box.dataset.pick;
          setTarget(box, v, !targets.has(v));
        }
        syncCount();
      };
      $('.pick-list').addEventListener('click', onPick);
      $('.pick-list').addEventListener('keydown', onPick);
      const extrasBox = $('.pick-extras');
      if (extrasBox) {
        extrasBox.addEventListener('click', onPick);
        extrasBox.addEventListener('keydown', onPick);
      }

      $('[data-pick-ok]').addEventListener('click', () => {
        if (targets.size === 0) {
          window.app?.toast('warning', '一个目标都没勾选，请至少勾选一项后再执行');
          return;
        }
        finish({ targets: Array.from(targets), extras: Array.from(pickedExtras) });
        ctrl.close();
      });
      $('[data-pick-cancel]').addEventListener('click', () => ctrl.close());

      syncCount();
    });
  }

  // 阶段三：风险徽章统一 design-system（ds-badge sm：低=ok 中=warn 高=bad）
  function riskBadge(risk) {
    const type = risk === 'high' ? 'bad' : risk === 'medium' ? 'warn' : 'ok';
    const label = RISK_TEXT[risk] || risk;
    return window.ds
      ? window.ds.badgeHtml(type, label, { small: true })
      : `<span class="category-risk ${['low', 'medium', 'high'].includes(risk) ? risk : 'low'}">${label}</span>`;
  }

  function stepNote(s) {
    if (s.cmd) return s.cmd;
    if (s.service) return '停止服务 ' + s.service + (s.disable ? ' 并设为禁用' : '');
    if (s.reg) return '导入注册表项（多键值原样写入）';
    if (s.pwsh) {
      // 执行引擎如实报：数据层标 pwsh 的步骤 apply 31 个（含 restore 40 个），哪几条走主进程原生
      // 解释器由 execMode 逐条实算（optimizer:list 按 pssteps::compile 下发），不在注释里写死条数。
      // 一律写「执行 PowerShell 内联脚本」是在谎报引擎，会让人以为应用依赖 PowerShell。
      if (s.execMode === 'inbox-ps') return '改系统设置（经系统自带的 Windows PowerShell，无需安装任何组件）';
      if (s.execMode === 'native') return '改系统设置（主进程原生执行）';
      if (s.execMode === 'unsupported') return '该步骤本机暂不支持（原生解释器与白名单都不认）';
      return '改系统设置（主进程执行）';
    }
    return '';
  }

  // v2.6.0（P2-7）：预期效果分级徽章（明显=accent / 一般=ok / 微小=neutral / 未验证=warn）
  const EFFECT_BADGE = { '明显': 'accent', '一般': 'ok', '微小': 'neutral', '未验证': 'warn' };
  function effectBadge(effect) {
    const type = EFFECT_BADGE[effect] || 'warn';
    return window.ds && window.ds.badgeHtml
      ? window.ds.badgeHtml(type, '效果·' + effect, { small: true })
      : `<span class="ds-badge ${type} sm">效果·${escapeHtml(effect || '未验证')}</span>`;
  }

  // P2-05（D-01）「改了谁」摘要行：消费后端注入的 regTargets —— 它是 overview.rs::reg_targets
  // 从数据层 .reg 文本现算的 hive 级派生值（值计数 + 子键清单），前端不再自行解析
  // （AGENTS §5.16：同一判定不写两份）。动态项（svc_mem_gb / perf_wu_pause）的数据层
  // 没有 reg 步 ⇒ 派生为空、不显示本行；它们的目标说明由 DYNAMIC_CONTROLS 的手写
  // stepNote 承担——那两处**不是**该收掉的分叉（D-01 规格里「顺带收掉三处手写」这条
  // 经落地现算证伪：动态项 regTargets 为空，收掉手写就只剩空白，故保留并在本注释留痕）。
  const REG_HIVE_LABEL = { HKLM: '本机', HKCU: '当前用户', HKCR: '系统类', HKU: '所有用户', HKCC: '硬件配置' };
  function regTargetsHtml(o) {
    const rt = Array.isArray(o.regTargets) ? o.regTargets : [];
    if (!rt.length) return '';
    const parts = rt.map((g) => `${REG_HIVE_LABEL[g.hive] || g.hive}（${g.hive}）${Number(g.count) || 0} 个值`);
    const detail = rt
      .map((g) => (g.keys || []).map((k) => `${g.hive}\\${k}`).join('\n'))
      .join('\n');
    return `<div class="opt-reg-targets" data-tip="${window.ds.escAttr(detail)}">改动位置：${escapeHtml(parts.join(' · '))}</div>`;
  }

  function renderSteps(steps) {
    if (!steps || !steps.length) return '<div class="opt-detail-steps-empty">无</div>';
    return '<ol class="opt-detail-steps">' + steps.map((s, i) => {
      const note = stepNote(s);
      return `<li><span class="opt-detail-step-label">${escapeHtml(s.label || ('第 ' + (i + 1) + ' 步'))}</span>` +
        (note ? `<code class="opt-detail-step-note">${escapeHtml(note)}</code>` : '') + '</li>';
    }).join('') + '</ol>';
  }

  // ==================== 列表渲染：胶囊卡片（一行 3 / 6 列） ====================
  // 优化中心分类过滤（'全部' 显示全部分组）
  let activeCategory = '全部';
  // F4b-M02：目录「不可用」视图态。renderFallback 之后 OPTIONS 恒为空，此时任何
  // renderGroups 都会把失败/降级文案改写成「该分类下暂无优化项」——setCategory 据此让路。
  let catalogUnavailable = false;
  const OPT_CATEGORY_KEY = 'trim-optcat-active';
  // 审查 2026-09-27 L11：「游戏安全诊断」无任何数据项映射（12 个最终展示组外），常驻
  // 空分类已删除；如日后新增该分组任务，在此补回即可
  // 2026-10-11：「隐私防护」chip 撤下（整组进隐私自护面板，与 GROUP_FALLBACK.default 同步）；
  // 同日内存优化/显卡优化/系统精简并入系统调校，chip 从 12 → 8 个
  // F4b-M07：分类 chip 清单**必须由 GROUP_ORDER 派生**，不再手抄第二份分组字面量——
  // 此前的硬编码副本让「改侧表新增组 = 看板出现但没有 chip、删/改名组 = chip 常驻空
  // 分类」，恰好抵消侧表搬家的目的。init 里 applyGroupSidecar 在 renderCatNav 之前
  // 执行，派生是安全的；GROUP_ORDER 随侧表动态覆盖，故这里只能是函数而非常量。
  function optCategories() { return ['全部', ...GROUP_ORDER]; }

  function getSavedCategory() {
    try {
      const v = localStorage.getItem(OPT_CATEGORY_KEY);
      // 旧版本「系统清理」→「系统精简」→ 三者已并入「系统调校」（2026-10-11），
      // 「网络优化」已移至系统维护-网络连接。localStorage 里的旧选中项直接迁到新分类。
      if (v === '系统清理' || v === '系统精简' || v === '内存优化' || v === '显卡优化') return '系统调校';
      if (v === '网络优化') return '全部';
      return optCategories().indexOf(v) > -1 ? v : '全部';
    } catch (e) { return '全部'; }
  }

  function setCategory(cat) {
    activeCategory = optCategories().indexOf(cat) > -1 ? cat : '全部';
    try { localStorage.setItem(OPT_CATEGORY_KEY, activeCategory); } catch (e) { window.app?.log?.('warn', '保存优化中心分类偏好失败: ' + ((e && e.message) || e)); }
    // 高亮页内「电脑优化中心」分类分段栏（原侧边栏分类子菜单）
    document.querySelectorAll('#optimizerCatNav .filter-tab').forEach(el => {
      const on = el.dataset.optcat === activeCategory;
      el.classList.toggle('active', on);
      el.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    // F4b-M02：目录失败/降级态下只换 chip 高亮，**不接管** #optimizerGroups。
    // 否则 renderGroups([]) 会把「优化中心加载失败…请重启应用重试；若持续失败请到
    // 「日志」页排查」整块换成「该分类下暂无优化项 / 尝试切换左侧其它分类」——
    // 失败证据消失，还给出反向指引（让人去换分类）。
    if (catalogUnavailable) return;
    renderGroups(OPTIONS);
  }

  // 渲染分类分段栏（按 optCategories() 生成——GROUP_ORDER 派生，含侧边栏旧版未展示的分类）
  function renderCatNav() {
    const nav = document.getElementById('optimizerCatNav');
    if (!nav) return;
    nav.innerHTML = optCategories().map(cat =>
      `<button class="filter-tab${cat === activeCategory ? ' active' : ''}" data-optcat="${escapeHtml(cat)}" role="tab" aria-selected="${cat === activeCategory}">${escapeHtml(cat)}</button>`
    ).join('');
    nav.querySelectorAll('[data-optcat]').forEach(btn => {
      btn.addEventListener('click', () => setCategory(btn.dataset.optcat));
    });
  }

  // ==================== C3/C4：永劫无间专项（入口卡 + 可勾选执行面板） ====================
  // 由侧表 NARA_PANEL（optimizer-nara-panel.json，已签名）驱动：
  //   · 入口卡 renderNaraCol 拼进 opt-kanban 最顶部，整卡可点（按钮只是视觉焦点）
  //   · 面板 openNaraPanel 渲染全部分区条目（含被主列表隐藏的成员），默认全部勾选，
  //     优化项复用 runSelected 全套预检/高危/还原点链，网络维护任务走 maintenance.run
  // 布局约束（2026-10-11 真机实测）：头部只放短标题，长信息放 body，不许三者挤一行。
  const NARA_ROW_LABEL = {
    nara_bcd_timer: '计时器与平台时钟',
    nara_bcd_vsm: 'VSM / Hyper-V 虚拟化',
    nara_bcd_boot: '启动菜单与开机画面',
    nara_bcd_lowmem: '低内存预留策略',
    nara_bcd_irq: '中断与 PCI 访问策略',
  };
  const naraBadge = (type, text, title) =>
    window.ds ? window.ds.badgeHtml(type, text, title ? { small: true, title } : { small: true })
              : `<span class="category-risk low">${escapeHtml(text)}</span>`;
  const naraSectionMeta = (s) => [
    s.items?.length ? s.items.length + ' 优化项' : '',
    s.tasks?.length ? s.tasks.length + ' 维护任务' : '',
  ].filter(Boolean).join(' · ');

  function renderNaraCol() {
    if (!NARA_PANEL) {
      if (!NARA_PANEL_DEGRADED) return '';
      // A1-L04：侧表读取/验签失败不再静默消失。入口卡留在原位并写明后果：
      // 隐藏集合为空 ⇒ 原本被侧表挪走的成员已回到主列表，仍可单独执行。
      return `
        <section class="opt-col opt-col--nara is-degraded" data-nara-entry-degraded aria-label="永劫无间专项暂不可用">
          <div class="opt-col-head">
            <span class="opt-col-title">
                            永劫无间专项<span class="opt-col-count">不可用</span>
            </span>
          </div>
          <div class="opt-nara-desc">专项数据暂不可用。原因：${escapeHtml(NARA_PANEL_DEGRADED)}。原专项隐藏成员已回到主列表，可照常单独执行。</div>
        </section>`;
    }
    const sections = NARA_PANEL.sections || [];
    const optCount = (NARA_PANEL.hiddenFromOptimizer || []).length;
    const taskCount = sections.reduce((n, s) => n + (s.tasks?.length || 0), 0);
    return `
      <section class="opt-col opt-col--nara" data-nara-entry role="button" tabindex="0"
               aria-label="打开永劫无间优化专项面板" data-tip="打开永劫无间优化专项面板">
        <div class="opt-col-head">
          <span class="opt-col-title">
                          永劫无间专项<span class="opt-col-count opt-nara-count">${optCount} 项</span>
          </span>
        </div>
        <div class="opt-nara-desc">${sections.length} 个分区 · ${optCount} 优化项${taskCount ? ' · ' + taskCount + ' 维护任务' : ''}</div>
        <div class="opt-col-body">
          ${sections.map(s => {
            const meta = naraSectionMeta(s);
            if (!meta) return '';
            return `<div class="opt-nara-row">
              <span class="opt-nara-row__name"><span>${escapeHtml(s.title)}</span>${s.admin ? naraBadge('accent', '需管理员') : ''}</span>
              <span class="opt-nara-row__meta">${escapeHtml(meta)}</span>
            </div>`;
          }).join('')}
        </div>
      </section>`;
  }

  // innerHTML 每次重渲染后重挂；section 上一个监听器同时兜住按钮点击（事件冒泡，只触发一次）
  function bindNaraCol() {
    document.querySelectorAll('[data-nara-entry]').forEach(card => {
      if (card.dataset.boundNara) return;
      card.dataset.boundNara = '1';
      card.addEventListener('click', () => openNaraPanel());
      card.addEventListener('keydown', (e) => {
          // C-06（F4a1-L14）：长按会连发 keydown ⇒ 面板被反复打开。
          if (e.repeat) return;
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openNaraPanel(); }
      });
    });
  }

  // 面板运行态（独立勾选集，不碰主页面 selectedIds）
  let naraPanelState = null;

  // C3/C4：打开永劫专项面板（modal.create；modal.js 不导出 open，只有 create/confirm/closeAll）
  async function openNaraPanel() {
    const create = window.modal?.create;
    if (!create) { window.app?.toast?.('error', '弹窗组件未就绪，请刷新页面重试'); return; }
    if (!NARA_PANEL) {
      if (NARA_PANEL_DEGRADED) {
        window.app?.toast?.('warning', '永劫专项数据暂不可用：' + NARA_PANEL_DEGRADED + '。隐藏成员已回到主列表。', 6000);
      }
      return;
    }
    // 完整目录（含主列表隐藏项）；缺 id 就跳过，不让一个坏 id 杀掉整块面板
    const byId = new Map(ALL_OPTIONS.map(o => [o.id, o]));
    const sections = (NARA_PANEL.sections || []).map(s => ({
      ...s,
      optItems: (s.items || []).map(id => byId.get(id)).filter(Boolean),
    }));
    // 默认全选（2026-10-11 用户拍板），已优化的不再预选（重跑无意义）。
    // BCD 5 行例外：体检结果未回来前一律不预选（非提权读不到 BCD），
    // 体检后只有 executable 的行才勾上——「已达标/未配置」不需要执行。
    const bcdIds = new Set(Object.keys(NARA_ROW_LABEL));
    const checked = new Set();
    sections.forEach(s => s.optItems.forEach(o => {
      if (optimizedIds.has(o.id) || bcdIds.has(o.id)) return;
      checked.add(o.id);
    }));
    const tasksChecked = new Set();
    (NARA_PANEL.sections || []).forEach(s => (s.tasks || []).forEach(id => tasksChecked.add(id)));
    naraPanelState = {
      sections, checked, tasksChecked, taskMap: new Map(),
      // 维护任务清单三态：'loading' 读取中；'failed' 读取失败（原因见 tasksMsg）；'ready' 已就位
      tasksState: 'loading',
      tasksMsg: '',
      // BCD 体检：null=未出结果；'failed'=读不到（原因见 bcdMsg，权限只是其中一种）；
      // Map<rowId,状态行>。失败文案不得写死成「需要管理员」——中文 Windows 上曾把
      // bcdedit 的 GBK 输出误判成解码失败，却报成权限不足。
      bcd: null,
      bcdMsg: '',
      running: false, ctrl: null,
    };
    const ctrl = create({
      id: 'naraPanelModal',
      title: '永劫无间优化专项面板',
      width: 720,
      bodyHtml: `<div class="nara-panel" id="naraPanelBody">${renderNaraPanelBody()}</div>`,
      footerHtml: `
        <button type="button" class="btn btn-secondary btn-small" data-nara-toggle-all>全选 / 全不选</button>
        <button type="button" class="btn btn-accent" data-nara-run>执行所选优化</button>
        <button type="button" class="btn btn-secondary" data-nara-close>关闭</button>`,
      footerClass: 'nara-panel-footer',
    });
    naraPanelState.ctrl = ctrl;
    bindNaraPanelEvents(ctrl);
    loadNaraTasks();     // 维护任务清单（异步，不阻塞面板）
    loadNaraBcdStates(); // BCD 三态体检（异步回填到 BCD 分区行）
  }

  function renderNaraPanelBody() {
    const st = naraPanelState;
    if (!st) return '';
    return st.sections.map(s => {
      const optRows = s.optItems.map(o => renderNaraOptRow(o)).join('');
      const taskRows = (s.tasks || []).map(id => renderNaraTaskRow(id)).join('');
      if (!optRows && !taskRows) return '';
      // BCD 分区的状态横幅槽：未出结果/需提权/危险元素告警都回填这里
      const banner = s.id === 'bcd' ? '<div class="nara-bcd-banner" data-nara-bcd-banner></div>' : '';
      return `<section class="nara-card" data-nara-section="${escapeHtml(s.id)}">
        <div class="nara-card__title">
          <span>${escapeHtml(s.title)}</span>
          ${s.admin ? naraBadge('accent', '需管理员') : ''}
        </div>
        ${banner}
        <div class="nara-card__body">${optRows}${taskRows}</div>
      </section>`;
    }).join('');
  }

  // BCD 行的可交互判据：只有体检判「可执行」时才能勾选；
  // 未体检/已达标/保护态都禁用点击
  function naraRowDisabled(o) {
    if (optimizedIds.has(o.id)) return true;
    if (NARA_ROW_LABEL[o.id]) {
      const st = naraPanelState?.bcd;
      if (!(st instanceof Map)) return true; // 未体检 / 体检失败
      const r = st.get(o.id);
      return !r || r.kind !== 'executable';
    }
    return false;
  }

  function renderNaraOptRow(o) {
    const st = naraPanelState;
    const isOpt = optimizedIds.has(o.id);
    const isBcd = !!NARA_ROW_LABEL[o.id];
    const disabled = naraRowDisabled(o);
    const on = st.checked.has(o.id);
    const side = [];
    if (isBcd) {
      const bcd = st.bcd;
      if (!(bcd instanceof Map)) {
        // 徽章不再断言「需管理员」：读不到的原因由后端 message 给，权限只是其中一种可能
        side.push(bcd === 'failed'
          ? naraBadge('warn', '体检失败', st.bcdMsg || '未取到 BCD 体检结果')
          : naraBadge('neutral', '待体检', 'BCD 体检完成后判定'));
      } else {
        const r = bcd.get(o.id);
        if (r?.protectionHit) side.push(naraBadge('accent', '保护态跳过', 'Hyper-V/WSL/模拟器在用'));
        else if (r?.kind === 'executable') side.push(naraBadge('warn', '可优化'));
        else if (r?.kind === 'unhit') side.push(naraBadge('ok', '已达标（系统默认）'));
        else if (r?.kind === 'optimized') side.push(naraBadge('ok', '已达标'));
      }
    }
    side.push(riskBadge(o.risk));
    if (isOpt) side.push(naraBadge('ok', '已优化'));
    const tip = isOpt ? '该项已生效，可在优化中心主列表点行查看还原'
      : isBcd && disabled ? '当前无需执行（体检未发现需要对齐的配置）'
        : '勾选/取消该优化项';
    return `<div class="nara-checkrow${disabled ? ' is-optimized' : ''}"
            data-nara-opt="${escapeHtml(o.id)}" data-tip="${escapeHtml(tip)}">
      <span class="checkbox${on ? ' checked' : ''}${disabled ? ' disabled' : ''}" role="checkbox" tabindex="0"
            aria-label="选择 ${window.ds.escAttr(o.title)}"
            aria-checked="${on ? 'true' : 'false'}"${disabled ? ' aria-disabled="true"' : ''}>${on ? checkSvg() : ''}</span>
      <span class="nara-checkrow__name" data-tip="点击查看该优化项详情">${escapeHtml(o.title)}</span>
      <span class="nara-checkrow__side">${side.join('')}</span>
    </div>`;
  }

  function renderNaraTaskRow(id) {
    const st = naraPanelState;
    const t = st.taskMap.get(id);
    const on = st.tasksChecked.has(id);
    // 失败不能继续装「加载中」，否则永远等不到结果；就绪但缺项也如实说明，别让空清单冒充加载
    const side = t
      ? `${t.admin ? naraBadge('accent', '需管理员') : ''}${naraBadge('neutral', '维护任务')}`
      : st.tasksState === 'failed'
        ? naraBadge('warn', '清单加载失败', st.tasksMsg || '未取到维护任务清单')
        : st.tasksState === 'ready'
          ? `<span class="nara-muted" style="padding:0">${st.taskMap.size ? '任务清单中无此项' : '任务清单为空'}</span>`
          : `<span class="nara-muted" style="padding:0">任务清单加载中…</span>`;
    return `<div class="nara-checkrow" data-nara-task="${escapeHtml(id)}">
      <span class="checkbox${on ? ' checked' : ''}" role="checkbox" tabindex="0"
            aria-label="选择 ${window.ds.escAttr(t?.title || id)}"
            aria-checked="${on ? 'true' : 'false'}"${t ? '' : ' aria-disabled="true"'}>${on ? checkSvg() : ''}</span>
      <span class="nara-checkrow__name" data-tip="点击查看该优化项详情">${escapeHtml(t?.title || id)}</span>
      <span class="nara-checkrow__side">${side}</span>
    </div>`;
  }

  // 复选勾的对勾 SVG（与主列表复选框同款形状）
  function checkSvg() {
    return '<svg viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="#fff" stroke-width="2"><path d="M2 6.5l2.5 2.5L10 3"/></svg>';
  }

  function refreshNaraPanel() {
    const body = naraPanelState?.ctrl?.body?.querySelector('#naraPanelBody');
    if (!body) return;
    body.innerHTML = renderNaraPanelBody();
    updateNaraRunCount();
  }

  function updateNaraRunCount() {
    const st = naraPanelState;
    const btn = st?.ctrl?.footer?.querySelector('[data-nara-run]');
    if (!btn) return;
    const n = st.checked.size + st.tasksChecked.size;
    btn.textContent = n ? `执行所选（${n} 项）` : '执行所选';
    btn.disabled = st.running || n === 0;
  }

  function bindNaraPanelEvents(ctrl) {
    const modalEl = ctrl.modal;
    // 行勾选（事件委托；优化项/维护任务两个集合分开记）
    modalEl.addEventListener('click', (e) => {
      // 2026-10-15 用户裁定：点名称可进详情——勾选仍走复选框/行内空白，二者互不干扰；
      // 详情复用主列表的 openModal（同一份说明/预期效果/优缺点/还原入口）。
      const nameEl = e.target.closest('.nara-checkrow__name');
      if (nameEl) {
        const row = nameEl.closest('[data-nara-opt], [data-nara-task]');
        const id = row ? (row.dataset.naraOpt || row.dataset.naraTask) : '';
        const o = id ? ALL_OPTIONS.find(x => x.id === id) : null;
        if (o) { openModal(o); return; }
      }
      const optRow = e.target.closest('[data-nara-opt]');
      const taskRow = e.target.closest('[data-nara-task]');
      const row = optRow || taskRow;
      if (row) {
        if (row.classList.contains('is-optimized') || row.hasAttribute('aria-disabled')) return;
        const set = optRow ? naraPanelState.checked : naraPanelState.tasksChecked;
        const id = optRow ? row.dataset.naraOpt : row.dataset.naraTask;
        set.has(id) ? set.delete(id) : set.add(id);
        const box = row.querySelector('.checkbox');
        const on = set.has(id);
        box.classList.toggle('checked', on);
        box.innerHTML = on ? checkSvg() : '';
        // ARIA 状态必须写在承载 role="checkbox" 的 span 上；写行 div 的话
        // 聚焦 span 时读屏永远念首次渲染的旧态。
        box.setAttribute('aria-checked', on ? 'true' : 'false');
        updateNaraRunCount();
        return;
      }
      if (e.target.closest('[data-nara-toggle-all]')) {
        // 只在可交互行间全选/全不选（已优化、BCD 未达标可执行之外的状态都跳过）
        const allOpt = naraPanelState.sections
          .flatMap(s => s.optItems)
          .filter(o => !naraRowDisabled(o));
        const allTaskIds = (NARA_PANEL.sections || []).flatMap(s => s.tasks || []);
        const allOn = allOpt.every(o => naraPanelState.checked.has(o.id))
          && allTaskIds.every(id => naraPanelState.tasksChecked.has(id));
        naraPanelState.checked = new Set(allOn ? [] : allOpt.map(o => o.id));
        naraPanelState.tasksChecked = new Set(allOn ? [] : allTaskIds);
        refreshNaraPanel();
        return;
      }
      if (e.target.closest('[data-nara-elevate]')) {
        window.app?.requestElevation?.('BCD 体检需要管理员权限，应用将以管理员身份重启。');
        return;
      }
      if (e.target.closest('[data-nara-bcd-retry]')) {
        naraPanelState.bcd = null;
        naraPanelState.bcdMsg = '';
        refreshNaraPanel();
        loadNaraBcdStates();
        return;
      }
      if (e.target.closest('[data-nara-run]')) { runNaraPanel(); return; }
      if (e.target.closest('[data-nara-close]')) { ctrl.close(); }
    });
    // 键盘可达：Enter/空格切勾选
    modalEl.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const row = e.target.closest?.('[data-nara-opt], [data-nara-task]');
      if (row) { e.preventDefault(); row.click(); }
    });
    updateNaraRunCount();
  }

  // 维护任务清单（只取面板里引用的 id）
  async function loadNaraTasks() {
    const st = naraPanelState;
    if (!st) return;
    let resp = null;
    try {
      resp = await window.api?.maintenance?.tasks?.();
    } catch (e) {
      resp = null;
    }
    // 等待期间面板可能已关闭并重开：结果只回填发起请求的那一份状态
    if (naraPanelState !== st) return;
    if (!resp?.success || !Array.isArray(resp.data)) {
      st.tasksState = 'failed';
      st.tasksMsg = (resp && resp.message) || '未取到维护任务清单';
      refreshNaraPanel();
      return;
    }
    resp.data.forEach(t => st.taskMap.set(t.id, t));
    st.tasksState = 'ready';
    st.tasksMsg = '';
    refreshNaraPanel();
  }

  // BCD 体检 → 回填每行徽章；只有 executable 行可勾选并默认预选。
  // bcdedit 读 BCD 存储需管理员（非提权实测「拒绝访问」），失败时给提权入口而不是默认勾上。
  async function loadNaraBcdStates() {
    const st = naraPanelState;
    if (!st?.ctrl) return;
    let res;
    try { res = await window.api?.optimizer?.bcdEnum?.(); } catch (e) { res = null; }
    if (!(res?.success && res.data)) {
      st.bcd = 'failed';
      st.bcdMsg = (res && res.message) || '未取到 BCD 体检结果';
      refreshNaraPanel();
      paintBcdBanner('failed');
      return;
    }
    const map = new Map();
    (res.data.rowStates || []).forEach(r => map.set(r.rowId, r));
    st.bcd = map;
    // 只有「可执行」的行预选；已达标/系统默认/保护态都不勾
    map.forEach((r, id) => {
      if (r.kind === 'executable' && !r.protectionHit && !optimizedIds.has(id)) st.checked.add(id);
    });
    refreshNaraPanel();
    paintBcdBanner('ok', res.data.undocumentedBcdValues || []);
  }

  function paintBcdBanner(kind, undocumented) {
    const slot = naraPanelState?.ctrl?.body?.querySelector('[data-nara-bcd-banner]');
    if (!slot) return;
    if (kind === 'failed') {
      slot.classList.add('is-failed');
      // 失败原因由后端带回（退出码 / 解码 / 权限都可能是原因），横幅只陈述实测到的那一条；
      // 「以管理员身份重启」仅在**确实不是**管理员时才给，已是管理员却摆提权入口是误导。
      const why = escapeHtml(naraPanelState.bcdMsg || '未取到 BCD 体检结果');
      const needAdmin = window.app?.getState?.().isAdmin === false;
      slot.innerHTML = `<span>BCD 体检未完成：${why}。检测完成前 BCD 5 行不勾选。</span>`
        + `<button type="button" class="btn btn-secondary btn-small" data-nara-bcd-retry>重新体检</button>`
        + (needAdmin
          ? `<button type="button" class="btn btn-secondary btn-small" data-nara-elevate>以管理员身份重启</button>`
          : '');
    } else if (Array.isArray(undocumented) && undocumented.length) {
      // 只报真·无文档的 custom:* 自定义项。面板不托管的其它既有元素（linearaddress57、vm…）
      // 是用户机器本来就有的启动配置，2026-10-14 裁定：照常禁写，但不再作为告警内容展示。
      slot.classList.add('is-warn');
      slot.textContent = `检测到 ${undocumented.length} 个无文档自定义项（${undocumented.join('、')}），面板不托管、不会写入这些值。`;
    } else {
      slot.remove();
    }
  }

  // 面板「执行所选」：优化项先走 runSelected（预检/高危/还原点全链路），再跑维护任务
  async function runNaraPanel() {
    const st = naraPanelState;
    if (!st || st.running || batchRunning) return;
    const order = st.sections.flatMap(s => s.optItems.map(o => o.id));
    const optEntries = order.filter(id => st.checked.has(id))
      .map(id => ALL_OPTIONS.find(o => o.id === id)).filter(Boolean);
    const taskEntries = (NARA_PANEL.sections || []).flatMap(s => s.tasks || [])
      .filter(id => st.tasksChecked.has(id))
      .map(id => st.taskMap.get(id)).filter(Boolean);
    const tasksMissing = (NARA_PANEL.sections || []).flatMap(s => s.tasks || [])
      .filter(id => st.tasksChecked.has(id) && !st.taskMap.has(id));
    if (tasksMissing.length) {
      const why = st.tasksState === 'failed'
        ? '维护任务清单加载失败，请关闭面板重开后重试'
        : st.tasksState === 'ready'
          ? '维护任务清单缺少部分条目，暂不能执行'
          : '维护任务清单还在加载，请稍后再执行';
      window.app?.toast('warning', why);
      return;
    }
    if (!optEntries.length && !taskEntries.length) {
      window.app?.toast('warning', '请先勾选要执行的项目');
      return;
    }
    st.running = true;
    updateNaraRunCount();
    try {
      if (optEntries.length) await runSelected(optEntries);
      if (taskEntries.length) await runNaraTasks(taskEntries);
    } finally {
      st.running = false;
      // 已执行成功的会进 optimizedIds，重建勾选态（已优化项自动移出选择）
      st.sections.forEach(s => s.optItems.forEach(o => {
        if (optimizedIds.has(o.id)) st.checked.delete(o.id);
      }));
      refreshNaraPanel();
      loadNaraBcdStates(); // 执行后状态可能变（尤其 BCD），重拉回填
    }
  }

  // 网络维护任务（从优化面板跨页调用）：admin 任务一次红色确认，逐项执行
  async function runNaraTasks(tasks) {
    const adminTasks = tasks.filter(t => t.admin);
    const ok = adminTasks.length
      ? await window.app.confirmDanger(
          `⚠️ 执行 ${tasks.length} 项网络维护任务（${adminTasks.length} 项需管理员）`,
          tasks.map(t => '· ' + t.title).join('\n') + '\n\n这些操作会立即重置网络栈/DNS/响应性设置，期间网络可能瞬断。',
          '仍然执行', '取消',
          '部分修改需重启或重新联网才完全生效，请确认已了解后果。')
      : await window.app.confirm(
          `执行 ${tasks.length} 项网络维护任务`,
          tasks.map(t => '· ' + t.title).join('\n') + '\n\n期间网络可能瞬断。',
          '确认执行', '取消');
    if (!ok) return;
    let okN = 0, failN = 0;
    for (const t of tasks) {
      window.app?.toast?.('info', `正在执行「${t.title}」…`);
      let resp;
      try {
        resp = await window.api.maintenance.run(t.id);
      } catch (e) {
        failN++;
        continue;
      }
      if (resp?.needAdmin) {
        const elevated = await window.app?.requestElevation?.('网络维护任务需要管理员权限才能执行系统级操作。');
        if (elevated) window.app?.toast?.('info', '应用将以管理员身份重启，重启后请重新进入专项面板执行');
        return; // 提权重启 / 拒绝都结束本批
      }
      if (resp?.success) okN++; else failN++;
    }
    window.app?.toast(failN ? 'warning' : 'success',
      `维护任务完成：成功 ${okN} 项${failN ? `，失败 ${failN} 项` : ''}`);
  }

  // ==================== 隐私自护面板（2026-10-11 WinUtil 借鉴 V3，永劫面板同款） ====================
  // 由侧表 PRIVACY_PANEL（optimizer-privacy-panel.json，已签名）驱动，机制与 NARA_PANEL 同形：
  //   · 入口卡 renderPrivacyCol 拼进 opt-kanban 顶部，整卡可点
  //   · hiddenFromOptimizer 与永劫侧表取并集，主列表不残留任何隐私项（移动不是复制）
  //   · 面板只有纯优化项（无 BCD/维护任务），执行直接复用 runSelected
  //   · statusLabels：tf_defender 生效态显示「已禁用」（后端 special_item_verdict 特判
  //     已卸载/已禁用），其余条目仍显示通用「已优化」
  const PRIVACY_SHIELD_SVG = '<path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/>';

  function renderPrivacyCol() {
    if (!PRIVACY_PANEL) {
      if (!PRIVACY_PANEL_DEGRADED) return '';
      return `
        <section class="opt-col opt-col--nara opt-col--privacy is-degraded" data-privacy-entry-degraded aria-label="隐私自护面板暂不可用">
          <div class="opt-col-head">
            <span class="opt-col-title">
                            隐私自护<span class="opt-col-count">不可用</span>
            </span>
          </div>
          <div class="opt-nara-desc">专项数据暂不可用。原因：${escapeHtml(PRIVACY_PANEL_DEGRADED)}。原专项隐藏成员已回到主列表，可照常单独执行。</div>
        </section>`;
    }
    const sections = PRIVACY_PANEL.sections || [];
    const count = (PRIVACY_PANEL.hiddenFromOptimizer || []).length;
    return `
      <section class="opt-col opt-col--nara opt-col--privacy" data-privacy-entry role="button" tabindex="0"
               aria-label="打开隐私自护面板" data-tip="打开隐私自护面板">
        <div class="opt-col-head">
          <span class="opt-col-title">
                        隐私自护<span class="opt-col-count opt-privacy-count">${count} 项</span>
          </span>
        </div>
        <div class="opt-nara-desc">${sections.length} 个分区 · ${count} 个隐私与遥测开关集中管理</div>
        <div class="opt-col-body">
          ${sections.map(s => `
            <div class="opt-nara-row">
              <span class="opt-nara-row__name"><span>${escapeHtml(s.title)}</span>${s.admin ? naraBadge('accent', '需管理员') : ''}</span>
              <span class="opt-nara-row__meta">${(s.items || []).length} 项</span>
            </div>`).join('')}
        </div>
      </section>`;
  }

  function bindPrivacyCol() {
    document.querySelectorAll('[data-privacy-entry]').forEach(card => {
      if (card.dataset.boundPrivacy) return;
      card.dataset.boundPrivacy = '1';
      card.addEventListener('click', () => openPrivacyPanel());
      card.addEventListener('keydown', (e) => {
          // C-06（F4a1-L14）：长按会连发 keydown ⇒ 面板被反复打开。
          if (e.repeat) return;
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openPrivacyPanel(); }
      });
    });
  }

  // 面板运行态（独立勾选集，不碰主页面 selectedIds）
  let privacyPanelState = null;

  function openPrivacyPanel() {
    const create = window.modal?.create;
    if (!create) { window.app?.toast?.('error', '弹窗组件未就绪，请刷新页面重试'); return; }
    if (!PRIVACY_PANEL) {
      if (PRIVACY_PANEL_DEGRADED) {
        window.app?.toast?.('warning', '隐私自护数据暂不可用：' + PRIVACY_PANEL_DEGRADED + '。隐藏成员已回到主列表。', 6000);
      }
      return;
    }
    const byId = new Map(ALL_OPTIONS.map(o => [o.id, o]));
    const sections = (PRIVACY_PANEL.sections || []).map(s => ({
      ...s,
      optItems: (s.items || []).map(id => byId.get(id)).filter(Boolean),
    }));
    // 默认全选可执行项；已优化不预选（重跑无意义，tf_defender 卸载/禁用机也不会预选）
    const checked = new Set();
    sections.forEach(s => s.optItems.forEach(o => {
      if (!optimizedIds.has(o.id)) checked.add(o.id);
    }));
    privacyPanelState = { sections, checked, running: false };
    const ctrl = create({
      id: 'privacyPanelModal',
      title: '隐私自护',
      width: 720,
      bodyHtml: `<div class="nara-panel" id="privacyPanelBody">${renderPrivacyPanelBody()}</div>`,
      footerHtml: `
        <button type="button" class="btn btn-secondary btn-small" data-privacy-toggle-all>全选 / 全不选</button>
        <button type="button" class="btn btn-accent" data-privacy-run>执行所选优化</button>
        <button type="button" class="btn btn-secondary" data-privacy-close>关闭</button>`,
      footerClass: 'nara-panel-footer privacy-panel-footer',
    });
    privacyPanelState.ctrl = ctrl;
    bindPrivacyPanelEvents(ctrl);
  }

  function privacyStatusLabel(id) {
    return PRIVACY_PANEL?.statusLabels?.[id]?.on || '已优化';
  }
  function privacyStatusTip(id) {
    return PRIVACY_PANEL?.statusLabels?.[id]?.tip || '该项已生效';
  }

  function renderPrivacyOptRow(o) {
    const st = privacyPanelState;
    const isOpt = optimizedIds.has(o.id);
    const on = st.checked.has(o.id);
    const side = [riskBadge(o.risk)];
    if (isOpt) side.push(naraBadge('ok', privacyStatusLabel(o.id), privacyStatusTip(o.id)));
    const tip = isOpt ? privacyStatusTip(o.id) : '勾选/取消该优化项';
    return `<div class="nara-checkrow${isOpt ? ' is-optimized' : ''}"
            data-privacy-opt="${escapeHtml(o.id)}" data-tip="${escapeHtml(tip)}">
      <span class="checkbox${on ? ' checked' : ''}${isOpt ? ' disabled' : ''}" role="checkbox" tabindex="0"
            aria-label="选择 ${window.ds.escAttr(o.title)}"
            aria-checked="${on ? 'true' : 'false'}"${isOpt ? ' aria-disabled="true"' : ''}>${on ? checkSvg() : ''}</span>
      <span class="nara-checkrow__name" data-tip="点击查看该优化项详情">${escapeHtml(o.title)}</span>
      <span class="nara-checkrow__side">${side.join('')}</span>
    </div>`;
  }

  function renderPrivacyPanelBody() {
    const st = privacyPanelState;
    if (!st) return '';
    return st.sections.map(s => {
      const rows = s.optItems.map(o => renderPrivacyOptRow(o)).join('');
      if (!rows) return '';
      return `<section class="nara-card" data-privacy-section="${escapeHtml(s.id)}">
        <div class="nara-card__title">
          <span>${escapeHtml(s.title)}</span>
          ${s.admin ? naraBadge('accent', '需管理员') : ''}
        </div>
        <div class="nara-card__body">${rows}</div>
      </section>`;
    }).join('');
  }

  function refreshPrivacyPanel() {
    const body = privacyPanelState?.ctrl?.body?.querySelector('#privacyPanelBody');
    if (body) body.innerHTML = renderPrivacyPanelBody();
    updatePrivacyRunCount();
  }

  function updatePrivacyRunCount() {
    const st = privacyPanelState;
    const btn = st?.ctrl?.footer?.querySelector('[data-privacy-run]');
    if (!btn) return;
    const n = st.checked.size;
    btn.textContent = n ? `执行所选（${n} 项）` : '执行所选';
    btn.disabled = st.running || n === 0;
  }

  function bindPrivacyPanelEvents(ctrl) {
    const modalEl = ctrl.modal;
    modalEl.addEventListener('click', (e) => {
      // 2026-10-15 用户裁定：点名称进详情（勾选仍走复选框/行内空白；复用主列表 openModal）
      const nameEl = e.target.closest('.nara-checkrow__name');
      if (nameEl) {
        const row = nameEl.closest('[data-privacy-opt]');
        const id = row ? row.dataset.privacyOpt : '';
        const o = id ? ALL_OPTIONS.find(x => x.id === id) : null;
        if (o) { openModal(o); return; }
      }
      const row = e.target.closest('[data-privacy-opt]');
      if (row) {
        if (row.classList.contains('is-optimized') || row.hasAttribute('aria-disabled')) return;
        const id = row.dataset.privacyOpt;
        const set = privacyPanelState.checked;
        set.has(id) ? set.delete(id) : set.add(id);
        const on = set.has(id);
        const box = row.querySelector('.checkbox');
        box.classList.toggle('checked', on);
        box.innerHTML = on ? checkSvg() : '';
        box.setAttribute('aria-checked', on ? 'true' : 'false');
        updatePrivacyRunCount();
        return;
      }
      if (e.target.closest('[data-privacy-toggle-all]')) {
        // 只在可交互行间全选/全不选（已优化行跳过）
        const allOpt = privacyPanelState.sections
          .flatMap(s => s.optItems)
          .filter(o => !optimizedIds.has(o.id));
        const allOn = allOpt.every(o => privacyPanelState.checked.has(o.id));
        privacyPanelState.checked = new Set(allOn ? [] : allOpt.map(o => o.id));
        refreshPrivacyPanel();
        return;
      }
      if (e.target.closest('[data-privacy-run]')) { runPrivacyPanel(); return; }
      if (e.target.closest('[data-privacy-close]')) { ctrl.close(); }
    });
    modalEl.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const row = e.target.closest?.('[data-privacy-opt]');
      if (row) { e.preventDefault(); row.click(); }
    });
    updatePrivacyRunCount();
  }

  // 面板「执行所选」：全部是优化项，直接走 runSelected（预检/高危/还原点全链路）
  async function runPrivacyPanel() {
    const st = privacyPanelState;
    if (!st || st.running || batchRunning) return;
    const order = st.sections.flatMap(s => s.optItems.map(o => o.id));
    const entries = order.filter(id => st.checked.has(id))
      .map(id => ALL_OPTIONS.find(o => o.id === id)).filter(Boolean);
    if (!entries.length) {
      window.app?.toast('warning', '请先勾选要执行的项目');
      return;
    }
    st.running = true;
    updatePrivacyRunCount();
    try {
      await runSelected(entries);
    } finally {
      st.running = false;
      // 已执行成功的会进 optimizedIds，重建勾选态（已优化项自动移出选择）
      st.sections.forEach(s => s.optItems.forEach(o => {
        if (optimizedIds.has(o.id)) st.checked.delete(o.id);
      }));
      refreshPrivacyPanel();
    }
  }

  // ==================== 列表渲染：看板瀑布流（Masonry） ====================
  // 每个分类一列（白色圆角卡片），列内条目竖排：复选框 + 序号 + 名称（可换行不截断）+ 风险标签；
  // 列头 = 分类名 + 项数徽章；列底 = 「全选本类」；
  // 瀑布流：按升序顺序依次放入「最矮列」底部，列数按容器宽度自适应，1 看板占满整行，无横向滚动。
  let kanbanMasonry = null;
  let kanbanEngineWarned = false; // 引擎缺失只报第一次，见下方 attach 守卫
  function renderGroups(options) {
    const root = document.getElementById('optimizerGroups');
    if (!root) return;
    options = displayList(options);   // 迁出项（Windows 更新三态）不再展示，见 MOVED_TO_WIN_SETTINGS
    const byGroup = {};
    options.forEach(o => {
      const g = displayGroup(o);
      if (activeCategory !== '全部' && g !== activeCategory) return;
      (byGroup[g] = byGroup[g] || []).push(o);
    });
    const order = GROUP_ORDER.filter(g => byGroup[g]).concat(
      Object.keys(byGroup).filter(g => GROUP_ORDER.indexOf(g) === -1)
    );
    // 所有看板按项数从少到多升序排列（稳定排序，项数相同保持原相对顺序）
    order.sort((a, b) => byGroup[a].length - byGroup[b].length);
    // 页头汇总「共 N 项优化 · M 个分类」已按用户裁定移除：看板列本身已把分类与条目数摊开。
    // C3：永劫专项面板入口卡（存在则放在看板最顶部，跟 opt-col 并列）；
    // 2026-10-11：隐私自护入口卡同区并列第二张。
    const naraCol = renderNaraCol();
    const privacyCol = renderPrivacyCol();
    root.innerHTML = `<div class="opt-kanban">${naraCol}${privacyCol}` + order.map(group => {
      // 审查 M20：不再按分类注入离表 hex。`--c` / `--cf` 的 CSS 兜底本身就是
      // `var(--accent)` / `var(--accent-text)`（main.css 的同名 token），少注入一层
      // 反而让主题的 --accent 能正常驱动看板配色。
      const items = byGroup[group];
      // 外设调优：列头提供「更多调优项」入口 → 打开外设优化窗口（Win32PrioritySeparation 等深度调优）
      const moreBtn = group === '外设调优'
        ? `<button type="button" class="opt-col-more" data-more-group="外设调优" data-tip="打开外设优化：处理器调度 / 鼠标队列深度调优">更多调优项</button>`
        : '';
      return `
      <section class="opt-col">
        <div class="opt-col-head">
          <span class="opt-col-title">${escapeHtml(group)}<span class="opt-col-count">${items.length} 项</span></span>
          ${moreBtn}
        </div>
        <div class="opt-col-body">
          ${items.map((o, i) => renderOptRow(o, i + 1)).join('')}
        </div>
        <div class="opt-col-foot">
          <button type="button" class="opt-col-selectall" data-selectall-group="${escapeHtml(group)}" data-tip="全选本分类全部优化项">全选本类</button>
        </div>
      </section>`;
    }).join('') + `</div>`;
    if (!order.length) {
      root.innerHTML = window.emptyState
        ? window.emptyState({ icon: 'box', title: '该分类下暂无优化项', desc: '尝试切换左侧其它分类，或返回「全部」查看所有优化项目' })
        : '<div class="empty-state"><p>该分类暂无优化项目。</p></div>';
    }
    // ancel 对比审查 P1（2026-09-14）的「网络栈优化已移至系统维护」指引横幅已按用户要求移除
    // （2026-09-27）：网络栈优化迁移已跨多个版本，新用户无从知晓旧位置，横幅失去指引价值。
    // 瀑布流布局：重新渲染后立即放置；窗口 resize 由 attach 内部防抖 + FLIP 动画重排
    // 注意：布局容器是每次重渲染重建的 .opt-kanban，须用 getter 动态获取
    if (!kanbanMasonry) {
      if (window.kanbanMasonry) {
        // minCard 246 → 320（2026-10-11 用户实测）：246 时列宽约 250px，行内复选框+序号+风险徽章
        // +（原）已优化标签吃掉约 180px，长标题（英文设备名等）被挤成每行 5-8 字的竖排碎片。
        // ⚠️ 同日那条「优化项堆叠」当时被归因到 minCard，**归错了**：真因是 window.kanbanMasonry
        // 根本没就位（见 app.js PAGE_SCRIPTS.optimizer 里的 scripts/xtable.js），2026-10-14 才查实。
        // 调列宽治不了叠放，别再往这个数上找。
        kanbanMasonry = window.kanbanMasonry.attach(
          () => root.querySelector('.opt-kanban'), '.opt-col', { gap: 14, minCard: 320 }
        );
      } else if (!kanbanEngineWarned) {
        // 静默跳过 = .opt-col 全叠在原点，症状看着像 GPU 花屏（2026-10-14 就是这么绕了一大圈）
        kanbanEngineWarned = true;
        window.app?.log('error', '看板布局引擎未就位：xtable.js 未随「电脑优化中心」页注入，列会全部叠在一起');
      }
    }
    if (kanbanMasonry) kanbanMasonry.relayout(false);
    bindNaraCol(); // C3：innerHTML 重建后重新绑入口卡事件
    bindPrivacyCol(); // 2026-10-11：隐私自护入口卡同处理
    updateSelectedButtonState();
  }

  // 看板条目行：复选框（固定）+ 序号（浅灰固定宽）+ 名称（自动换行，不省略）+ 风险标签（胶囊）
  // 已优化（optimizedIds 命中）的项整行灰态 + 复选框禁用，点击行弹出详情（可否还原在弹窗里判定）。
  // 2026-10-11 用户裁定：「已优化」文字标签从主列表整条退役（只看灰态），标识只在二级
  // 弹窗/面板显示（弹窗的「您已完成优化…」提示与面板徽章）；灰态本身是防重复执行的护栏，保留。
  //
  // 2026-10-03 用户裁定：删除每行末尾的收藏星标（E10）。理由是它既无消费场景
  // （没有「只看收藏」筛选、没有收藏排序），又把每行最右侧的横向空间吃掉一格，
  // 长标题被挤成竖排单字。**不是隐藏，是整条链路下线**：渲染、事件、状态集合、
  // 后端命令、CHANNEL_MAP、门禁登记一并摘掉，避免留下永不被调用的死通道。
  function renderOptRow(o, index) {
    const id = escapeHtml(o.id);
    const isOpt = optimizedIds.has(o.id);
    // 2026-10-06（任务二）：**可否恢复只在详情弹窗判定**（弹窗消费 restorable / restoreAvailable），
    // 主列表只做灰显。行内的「立即恢复 / 无法还原」按钮已整条下线 ——
    // 一处判定、一处入口，避免两个地方对「能不能还原」各说各话（B4 的判据在弹窗里继续生效）。
    // F4b-M01：还原入口只在详情弹窗里，而这一行此前是裸 div（无 role / 无 tabindex）⇒
    // 键盘用户打不开弹窗，灰态项的「还原」完全不可达。role/tabindex 在此给，
    // Enter/Space 的激活在 bindEvents 里与 bindCheckboxKeys 同源合成 click（见该处注释）。
    return `
      <div class="opt-row${isOpt ? ' optimized' : ''}" role="button" tabindex="0" data-id="${id}" data-tip="${isOpt ? '该项优化已生效，点击查看详情与还原入口' : '点击查看「' + escapeHtml(o.title) + '」详情'}">
        <div class="checkbox${selectedIds.has(o.id) ? ' checked' : ''}${isOpt ? ' disabled' : ''}" data-check="${id}" role="checkbox" tabindex="0" aria-label="选择 ${window.ds.escAttr(o.title)}" aria-checked="${selectedIds.has(o.id) ? 'true' : 'false'}"${isOpt ? ' aria-disabled="true"' : ''} data-tip="${isOpt ? '已优化的项不可勾选，点击行查看详情' : '勾选/取消选择该优化项'}"></div>
        <span class="opt-row-index">${index}</span>
        <span class="opt-row-name">${escapeHtml(o.title)}</span>
        ${riskBadge(o.risk)}
      </div>`;
  }

  // ==================== 安全托底：已优化检测与还原 ====================
  // 启动时异步批量检测含注册表操作的项是否已生效（不阻塞首屏），命中项灰态展示；
  // 点击灰态行弹「是否还原此项优化？」确认，「是」执行 restore 后恢复正常态。
  //
  // 审查 v3（2026-09-28 用户拍板）：灰态改为**三重来源取并集**——
  //   appliedLocal   = 本机执行成功后落盘的本地数据（localStorage，跨会话保留）
  //   appliedDetected= 主进程首启扫描的持久化记账（stateOverview.detected）
  //   appliedChecked = 本轮实时检测（checkOptimized / svcMemCurrent）
  // **命中任一即灰态**。旧实现把实时检测当权威源，检测为 false 时会把另外两个来源的记录
  // 一并 delete —— 于是「明明刚优化过，但因检测漏判（组策略覆盖/读取失败/项已变形）就变回
  // 未优化态」，用户可再次勾选执行，**重复优化造成损失**。灰态是防重复执行的唯一护栏，
  // 判据只能是「宁可多灰，不可漏灰」：误灰的代价是多点一次还原，漏灰的代价是不可逆的系统改动。
  // 只有**显式还原成功**才从三个来源同时清除。
  const optimizedIds = new Set();     // 渲染用的合并视图，禁止直接 add/delete，走 syncOptimized()
  const appliedLocal = new Set();     // 来源①：本机执行落盘
  const appliedDetected = new Set();  // 来源②：主进程持久化记账
  const appliedChecked = new Set();   // 来源③：实时检测
  const UNCONFIRMED_APPLIED = new Set(); // 账本损坏时只标记「不可确认」，不清前三源

  const OPT_APPLIED_KEY = 'trim-opt-applied-ids';

  function loadAppliedLocal() {
    try {
      const raw = JSON.parse(localStorage.getItem(OPT_APPLIED_KEY) || '[]');
      if (!Array.isArray(raw)) {
        const msg = '本地已优化记录不是数组，已保留内存中的旧值';
        window.app?.log?.('warn', msg);
        window.app?.toast?.('warning', msg, 6000);
        return;
      }
      // P1-6H：成员判据取**全目录** ALL_OPTIONS，不取展示列表 OPTIONS。
      // hiddenFromOptimizer 是隐私面板与永劫专项两份侧表的并集 —— 这些项仍在目录里、
      // 只是不在优化中心这一列显示。按 OPTIONS 判成员会把它们从「已执行落盘」集合里丢掉，
      // 于是「明明优化过的项因为归属了某个面板而变回未优化」，用户可再次勾选执行；
      // 灰态是防重复执行的唯一护栏（宁可多灰，不可漏灰）。退役项离表由目录数据自己决定。
      const known = new Set(ALL_OPTIONS.map(o => o.id));
      for (const id of raw) if (typeof id === 'string' && known.has(id)) appliedLocal.add(id);
    } catch (e) {
      // P1-17：损坏时静默清空会让非可检测项失去唯一灰态来源。保留已有集合并显式提示；
      // 本次会话的实时检测与后端账本仍可用。
      const msg = '本地已优化记录读取失败，已保留当前会话的灰态；非可检测项可能需重新检测';
      window.app?.log?.('warn', msg + '：' + ((e && e.message) || e));
      window.app?.toast?.('warning', msg, 6000);
    }
  }

  function saveAppliedLocal() {
    try {
      localStorage.setItem(OPT_APPLIED_KEY, JSON.stringify([...appliedLocal]));
    } catch (e) {
      window.app?.log?.('warn', '已优化记录落盘失败（本次会话有效，重启后需重新检测）');
    }
  }

  /** 合并三源 → optimizedIds，并刷新行样式 */
  function syncOptimized() {
    optimizedIds.clear();
    for (const s of [appliedLocal, appliedDetected, appliedChecked]) for (const id of s) optimizedIds.add(id);
    applyOptimizedStyles();
    // 2026-10-15：面板开着时（state 非空）经详情执行/还原 → 徽章与计数同步刷新，
    // 并把已优化项从勾选集摘掉（勾选数不虚高）；未开面板时 state 为 null，直接跳过。
    if (naraPanelState) {
      naraPanelState.checked = new Set([...naraPanelState.checked].filter(id => !optimizedIds.has(id)));
      naraPanelState.tasksChecked = new Set([...naraPanelState.tasksChecked].filter(id => !optimizedIds.has(id)));
      refreshNaraPanel();
    }
    if (privacyPanelState) {
      privacyPanelState.checked = new Set([...privacyPanelState.checked].filter(id => !optimizedIds.has(id)));
      refreshPrivacyPanel();
    }
  }

  /** 执行成功落地：写本地数据并置灰（双保险的第一层） */
  function markAppliedLocal(id) {
    if (!id) return false;
    appliedLocal.add(id);
    saveAppliedLocal();
    syncOptimized();
    return true;
  }

  /** 显式还原成功：三个来源同时清除（唯一允许摘灰态的路径） */
  function clearAllApplied(id) {
    if (!id) return;
    appliedLocal.delete(id);
    appliedDetected.delete(id);
    appliedChecked.delete(id);
    UNCONFIRMED_APPLIED.delete(id);
    saveAppliedLocal();
    syncOptimized();
  }

  function applyOptimizedStyles() {
    document.querySelectorAll('#optimizerGroups .opt-row').forEach(row => {
      const id = row.dataset.id;
      if (!id) return;
      const isOpt = optimizedIds.has(id);
      const unconfirmed = UNCONFIRMED_APPLIED.has(id);
      row.classList.toggle('optimized', isOpt);
      const check = row.querySelector('.checkbox');
      if (check) {
        check.classList.toggle('disabled', isOpt);
        if (isOpt && unconfirmed) {
          check.setAttribute('data-tip', '不可确认');
        } else {
          check.setAttribute('data-tip', isOpt ? '已优化的项不可勾选，点击行查看详情' : '勾选/取消选择该优化项');
        }
      }
    });
  }

  // 已优化项标记：执行成功后立即置灰并**落本地数据**（用于用户刚操作完的即时反馈，
  // 且重启后仍在）。C-08（F4b-L03）口径订正：判据是「dynamic **或**有任意执行步骤即标记」——
  // 旧注释写的是「含 reg·service.disable / 含 pwsh·cmd 步骤 → 标记」，那是实现里**曾经**的
  // 窄判据；现实现更保守（任何 steps 都标记），注释按现实现写，别再让读注释的人以为
  // 只有 reg/service/pwsh 那几类步骤会被标记。
  function markOptimizedIfApplicable(opt) {
    if (!opt || !opt.id) return false;
    if (opt.dynamic) { markAppliedLocal(opt.id); return true; }
    const steps = Array.isArray(opt.steps) ? opt.steps : [];
    if (steps.length === 0) return false;
    markAppliedLocal(opt.id);
    return true;
  }

  // SVCHost 拆分阈值当前已应用的档位（'default' / 数字 gb / null=未优化）。
  // 来源：① 启动时读注册表映射 ② 本次会话执行成功后记录。
  let svcAppliedGb = null;

  function startOptimizedCheck() {
    if (!window.api?.optimizer?.checkOptimized) return; // 预览模式不检测
    // 启动静默全量体检：**不传 id**，后端按 collect_checks 的单一真源检测整个目录
    // （reg/service.startType/侧表 regWrites 全覆盖；条数与时耗一律以 check-data-parity
    // 现算为准，不在注释里手抄静态数字）、纯只读。
    // 不要再在前端手抄一份「哪些项能检」的 steps 过滤——旧过滤只认 reg 串与
    // service.disable，实测漏掉 18 个后端可检测项（startType 项、侧表覆盖项），
    // 其中 4 个在本机早已被外部途径优化（含 VBS 被系统设置关闭），界面却不打
    // 「已优化」标签，用户可重复执行。结果里没有的键 = 检不了（纯 pwsh/cmd 项），
    // 保持原态，不谎报。
    //
    // dynamic 项 svc_mem_gb 仍单独检测：它按当前内存阈值档位判定，有专用通道。
    if (window.api?.optimizer?.svcMemCurrent) {
      window.api.optimizer.svcMemCurrent().then(r => {
        if (r && r.success && r.gb != null) {
          // 读数先过保留档位映射（F4b-U01）：历史档位 6/12/20/24 保守下调，否则 select
          // 落不到任何 option、灰态与按钮态互相判错。
          const tier = normalizeSvcTier(r.gb);
          if (!tier) return;
          if (String(r.gb) !== tier) {
            window.app?.log?.('info', `SVCHost 阈值读数 ${r.gb} GB 已并档，按保守下调记为 ${tier} GB`);
          }
          svcAppliedGb = tier;
          appliedChecked.add('svc_mem_gb');
          syncOptimized();
        }
      }).catch((e) => {
        window.app?.log?.('warn', `SVCHost 档位检测失败（保留本地与记账灰态）: ${e && e.message ? e.message : e}`);
      });
    }
    window.api.optimizer.checkOptimized().then(resp => {
      if (!resp || !resp.success || !resp.results) return;
      // 审查 v3：实时检测只维护自己那一源 —— 命中加、未命中撤，
      // **不动 appliedLocal / appliedDetected**（否则检测漏判会清掉另两源 → 漏灰 → 可重复优化）。
      // 只迭代后端实际返回的键（可检测项全集），不碰检不了的项。
      // svc_mem_gb 交给上方专用通道（按当前内存阈值映射档位），跳过全量结果里的它，
      // 避免 regEnum 与专用档位两个判据并发回写同一灰态。
      for (const [id, done] of Object.entries(resp.results)) {
        if (id === 'svc_mem_gb') continue;
        if (done === true) appliedChecked.add(id);
        else appliedChecked.delete(id);
      }
      syncOptimized();
    }).catch((e) => {
      // 检测失败必须留痕。此时另外两源仍在，灰态不会因一次失败而消失。
      window.app?.log?.('warn', `优化状态全量检测失败（以本地与记账灰态为准）: ${e && e.message ? e.message : e}`);
    });
  }

  // 还原入口统一走这里：优先按执行前记录的注册表值恢复；
  // 无备份记录时回退到优化项预置的还原脚本。
  // v2.6.0（P0-1）：提升到模块级，供详情弹窗与「未完成还原」横幅一键还原共用。
  async function restoreOption(opt) {
    if (!window.api?.optimizer?.restoreReg) {
      window.app?.toast('error', '当前版本不支持按备份还原，请更新后再试');
      return false;
    }
    // P0-3：预置还原拆两段。第一段只跑非 reg 步（服务/任务/目录），不销账；
    // 值级备份回写成功后才收口。没有备份时才允许第二段写回推定的 reg 默认值。
    const hasPresetNonRegStep = Array.isArray(opt.restore) && opt.restore.some(s => !s || !s.reg);
    if (hasPresetNonRegStep) {
      const nonRegOk = await runOptionActive({ restore: true, restoreStage: 'non-reg' }, opt);
      if (!nonRegOk) {
        // 值级备份尚未动，记录保留；用户可重试，不允许此时写推定 reg 默认值。
        window.app?.toast('warning', '非注册表还原步骤未完成，已停止；备份记录保留，可重试');
        return false;
      }
    }

    let r = null;
    try {
      r = await window.api.optimizer.restoreReg(opt.id);
    } catch (e) {
      r = { success: false, message: (e && e.message) || String(e) };
    }
    if (r && r.success) {
      clearAllApplied(opt.id);
      UNCONFIRMED_APPLIED.delete(opt.id);
      renderGroups(OPTIONS);
      if (r.ledgerCleanupFailed) {
        window.app?.toast('warning', '已恢复：' + (opt.title || opt.id) + '；但备份记录清理失败，记录已保留');
      } else {
        window.app?.toast('success', '已恢复：' + (opt.title || opt.id));
      }
      return true;
    }

    // 只有「确认没有备份」才允许预置推定值兜底；安全拒绝一律停止并保留备份。
    const isMissing = !!(r && r.missing === true && (r.reason === 'absent' || r.reason === 'empty'));
    if (!isMissing) {
      const why = (r && r.message) || '未知原因';
      window.app?.log('warn', `按备份还原被拒，未执行预置兜底: ${opt.title || opt.id}: ${why}`);
      window.app?.toast('error', '还原未执行：' + why);
      return false;
    }
    // 无备份兜底：第二段只写推定 reg 默认值（非 reg 段已在上面跑过）。
    const regOk = await runOptionActive({ restore: true, restoreStage: 'reg-only' }, opt);
    if (regOk) {
      clearAllApplied(opt.id);
      renderGroups(OPTIONS);
      window.app?.log('warn', `无值级备份，已按预置推定值还原: ${opt.title || opt.id}`);
      window.app?.toast('warning', '已按预置推定值还原：' + (opt.title || opt.id) + ' 的改前值没有备份，无法还原为原值');
    }
    return regOk;
  }

  // ==================== 未完成还原提醒（v2.6.0 P0-1 崩溃自愈） ====================
  // 启动时主进程对记账条目核对真实状态：pending（执行中断遗留）或「已应用但逐键检测
  // 不符」的项判定为 stale。顶部横幅展示 N 项，一键还原逐项按原值恢复（还原失败
  // 的记录保留，下次启动继续提示——还原失败不清账）。
  async function loadStateOverview() {
    if (!window.api?.optimizer?.stateOverview) return;
    // F4b-U02（2026-10-22 用户裁定改为「允许收起」）：不再预留给等高槽——横幅只在有内容时出现，
    // 结果回来若没有内容就整条收起，接受下方看板的一次位移（原「占位等高」口径就此作废）。
    const slotStale = document.getElementById('optimizerStaleBanner');
    const slotRetired = document.getElementById('optimizerRetiredBanner');
    let overviewOk = false;
    try {
      const resp = await window.api.optimizer.stateOverview();
      if (!resp || !resp.success) throw new Error((resp && resp.message) || '无回执');
      overviewOk = true;
      const stateUncertain = resp.stateUncertain === true;
      const appliedIdsUnknown = resp.appliedIdsUnknown === true;
      if (stateUncertain || appliedIdsUnknown || resp.degraded) {
        UNCONFIRMED_APPLIED.clear();
        for (const id of appliedLocal) UNCONFIRMED_APPLIED.add(id);
        for (const id of appliedDetected) UNCONFIRMED_APPLIED.add(id);
        for (const id of appliedChecked) UNCONFIRMED_APPLIED.add(id);
        if (stateUncertain || appliedIdsUnknown) {
          window.app?.toast?.('warning', '优化状态不可确认，已保留当前灰态', 6000);
          logOptimizerEvent('warn', 'optimizer.state-ledger.uncertain', '优化状态账本不可确认', stateUncertain ? 'state_uncertain' : 'applied_ids_unknown');
        }
      } else {
        UNCONFIRMED_APPLIED.clear();
      }
      // A1-M07：状态文件损坏/读取失败时保留已有横幅，并明确提示“状态不完整”。
      if (resp.degraded) {
        window.app?.toast?.('warning', resp.degradedReason || '优化状态读取不完整，已显示可用部分');
        window.app?.log?.('warn', 'optimizer:state-overview degraded');
      }
      // v2.7.0：主进程首启扫描的持久化结果先灰化（页面未到、扫描未跑完时也有即时反馈）。
      // 审查 v3：这是第二来源，与本机执行落盘（appliedLocal）取并集，不再被实时检测清掉。
      const detected = resp.detected || {};
      let prefill = 0;
      for (const [id, d] of Object.entries(detected)) {
        // F4b-M20：持久集合的成员判据用目录全集 —— 面板外成员（hiddenFromOptimizer
        // 并集）的主进程记账被展示列表当场丢掉，「宁可多灰，不可漏灰」在 1/3 目录上失效。
        const opt = ALL_OPTIONS.find(o => o.id === id);
        if (!opt || opt.dynamic) continue;
        if (d && d.optimized === true && !appliedDetected.has(id)) { appliedDetected.add(id); prefill++; }
      }
      if (prefill || appliedLocal.size || UNCONFIRMED_APPLIED.size) syncOptimized();
      // v2-M14：`migration.restored / failed` 是空桩产物（启动从不自动还原，那两个数组
      // 永远是空的），据此弹的「已自动还原 N 项」是从未发生过的承诺，已删。
      // 现在字段给的是「本机仍留有注册表备份的退役项」，还原由用户点，走同一条已确认通道。
      const mig = resp.migration;
      if (mig && Array.isArray(mig.pending) && mig.pending.length) showRetiredBanner(mig.pending);
      if (resp.retiredLoadError) {
        window.app?.log?.('warn', resp.retiredLoadError);
        window.app?.toast?.('warning', resp.retiredLoadError, 6000);
      }
      // F4b-M20：同上 —— 侧表成员的「执行中断、状态不明」不进横幅即永不提示。
      const staleIds = (Array.isArray(resp.staleIds) ? resp.staleIds : []).filter(id =>
        id === 'tf_restore_point' || ALL_OPTIONS.some(o => o.id === id)
      );
      if (staleIds.length) {
        // 根治（2026-10-03）：条目带失败子步原因——横幅文本与悬浮提示都从这里出
        const staleItems = staleIds.map(id => {
          const it = (resp.items || []).find(x => x && x.id === id) || null;
          return {
            id,
            reasons: (it && Array.isArray(it.partialReasons)) ? it.partialReasons.filter(Boolean) : []
          };
        });
        showStaleBanner(staleItems);
      }
    } catch (e) {
      // 状态总览失败不影响正常使用；本次会话两条横幅都不会出现，释放预留的空槽。
      bannerRelease(slotStale);
      bannerRelease(slotRetired);
      window.app?.log?.('warn', '优化状态总览读取失败: ' + ((e && e.message) || e));
    }
  }

  // 审查 2026-09-27 M8：重启后恢复上次因提权中断的批量——读回预勾选并提示续跑。
  // 键只在「同意提权且有批量上下文」时写入，恢复后立即清除，不产生循环提示。
  function restorePendingBatch() {
    let pending = null;
    try { pending = JSON.parse(localStorage.getItem(OPT_PENDING_BATCH_KEY) || 'null'); } catch (e) { /* 损坏即放弃 */ }
    if (!Array.isArray(pending) || !pending.length) return;
    try { localStorage.removeItem(OPT_PENDING_BATCH_KEY); } catch (e) { /* 同上 */ }
    // 落盘的 id 必须仍在目录里、且不是已迁出本页的项（迁出项界面上没有对应行，
    // 勾上也执行不了——displayList 会把它们滤掉；不能报「已恢复 N 项」却看不见）。
    // F4b-M20：成员判据改目录全集；落在面板成员上的恢复后只报数不进主列表勾选集。
    const valid = pending.filter(id => ALL_OPTIONS.some(o => o.id === id) && !MOVED_TO_WIN_SETTINGS.has(id));
    if (!valid.length) return;
    valid.forEach(id => selectedIds.add(id));
    renderGroups(OPTIONS);
    updateSelectedButtonState();
    window.app?.toast('info', `检测到上次因提权重启中断的优化批次（${valid.length} 项），已恢复勾选，可点「执行所选优化」继续`, 6000);
  }

  // ==================== 横幅两态（F4b-U02；2026-10-22 用户改判「允许收起」）====================
  // 原口径（2026-10-21）是「收起=保留等高空槽，看板不被挤动」。用户 2026-10-22 改判为**允许收起**：
  // 横幅没内容就整条隐藏、接受下方看板的一次位移——空一块的观感比跳一下更差。
  // `bannerIdle` 保留成「收起」的语义（调用点不变），`bannerReserve` 已删除（不再预留给等高槽）。
  function bannerIdle(banner) {
    if (!banner) return;
    banner.style.display = 'none';
    banner.style.minHeight = '';
    banner.style.visibility = '';
    banner.style.pointerEvents = 'none';
  }
  function bannerActive(banner) {
    if (!banner) return;
    banner.style.display = 'flex';
    banner.style.visibility = '';
    banner.style.pointerEvents = '';
  }
  // 状态总览读不到 ⇒ 本次会话不会有横幅，直接收起。
  function bannerRelease(banner) {
    if (!banner) return;
    banner.style.display = 'none';
    banner.style.visibility = '';
    banner.style.pointerEvents = '';
    banner.style.minHeight = '';
  }

  function showStaleBanner(items) {
    const banner = document.getElementById('optimizerStaleBanner');
    const text = document.getElementById('optimizerStaleText');
    if (!banner || !text) return;
    const restorePoint = items.find(x => x.id === 'tf_restore_point');
    const ids = items.filter(x => x.id !== 'tf_restore_point').map(x => x.id);
    const rpBanner = document.getElementById('optimizerRestorePointBanner');
    const rpText = document.getElementById('optimizerRestorePointText');
    if (restorePoint && rpBanner && rpText) {
      rpText.textContent = '系统还原点创建失败，因为 VSS / volsnap / swprv 中某个服务已被关闭。Trim 不会替你启动服务；请打开系统服务管理器处理后重试。';
      bannerActive(rpBanner);
      const openBtn = document.getElementById('btnRestorePointOpenServices');
      if (openBtn) {
        openBtn.onclick = guardAsync('打开系统服务', async () => {
          try { await window.api?.quickcmds?.run?.('svc-services'); }
          catch (e) { window.app?.toast?.('error', '打开系统服务失败: ' + ((e && e.message) || e)); }
        });
      }
      const ignoreBtn = document.getElementById('btnRestorePointIgnore');
      if (ignoreBtn) {
        ignoreBtn.onclick = () => {
          bannerIdle(rpBanner);
          window.app?.log?.('info', '用户选择忽略还原点失败提示；未启动任何系统服务');
        };
      }
    } else {
      bannerIdle(rpBanner);
    }
    if (!ids.length) {
      bannerIdle(banner);
      return;
    }
    // 根治（2026-10-03）：partial 项带失败步数，悬浮提示给头部原因——
    // 此前「状态不明」无从判断该还原还是该重跑（明细只在日志里）。
    const names = items.slice(0, 3).map(x => {
      const t = getOptionTitle(x.id);
      return x.reasons.length ? `${t}（${x.reasons.length} 步失败）` : t;
    }).join('、') + (items.length > 3 ? ` 等 ${items.length} 项` : '');
    text.textContent = `检测到 ${items.length} 项优化改动未完成还原（${names}）：可能因执行中断或被系统回写导致状态不明。可退回原值，或把优化值重新写到位。`;
    const detail = items.flatMap(x => x.reasons.map(r => `${getOptionTitle(x.id)}：${r}`));
    if (detail.length) {
      text.setAttribute('data-tip', detail.slice(0, 8).join('；') + (detail.length > 8 ? `；等 ${detail.length} 条，完整明细见日志页` : ''));
    } else {
      text.removeAttribute('data-tip');
    }
    bannerActive(banner);
    const btn = document.getElementById('btnStaleRestore');
    if (btn) {
      btn.onclick = guardAsync('一键还原未完成项', async () => {
        btn.disabled = true;
        btn.textContent = '还原中…';
        let okCount = 0;
        for (const id of ids) {
          if (id === 'tf_restore_point') {
            // P1-11：创建还原点崩溃遗留的 pending 不在 ALL_OPTIONS 里，但它的备份
            // 还原通道（频率覆写值 + 销账）仍可用；不能因为目录找不到就跳过。
            try {
              const r = await window.api.optimizer.restoreReg(id);
              if (r && r.success) okCount++;
            } catch (e) { /* 单项失败继续 */ }
            continue;
          }
          const opt = ALL_OPTIONS.find(o => o.id === id); // F4b-M20：横幅还原入口对目录全集开放
          if (!opt) continue;
          try { if (await restoreOption(opt)) okCount++; } catch (e) { /* 单项失败继续 */ }
        }
        bannerIdle(banner);
        renderGroups(OPTIONS);
        window.app?.toast(okCount === ids.length ? 'success' : 'warning',
          `一键还原完成：成功 ${okCount} 项，共 ${ids.length} 项`);
      });
    }
    // 「一键应用」= 把状态不明的项重新写成优化目标值。刻意**不另起一条 apply 链**：
    // 把这批项作为显式 entries 交给 runSelected（F4b-M03），这样高危红色二次确认、还原点检查、
    // 提权中断续跑（batchRemainingIds）、批次生效粒度提示一条都不会绕过去。
    const applyBtn = document.getElementById('btnStaleApply');
    if (applyBtn) {
      const applicable = ids.filter((id) => ALL_OPTIONS.some((o) => o.id === id)); // F4b-M20
      applyBtn.disabled = applicable.length === 0;
      if (applicable.length === 0) {
        applyBtn.setAttribute('data-tip', '这些项已不在优化目录里，只能按原值还原');
      }
      applyBtn.onclick = guardAsync('一键重新应用', async () => {
        // F4b-M03：显式把 entries 交给 runSelected，不再「塞进 selectedIds 再调不带参的
        // runSelected()」。后者用 displayList(OPTIONS) 取集合，会把侧表成员
        // （hiddenFromOptimizer 侧表成员）静默剔掉：混合批次少跑而不解释，
        // 全是侧表成员时还会倒过来提示「请先勾选」；借用的选择集在 keep 为空时也不回滚，
        // 「执行所选」按钮残留常亮。与永劫/隐私面板同一写法（runSelected(entries)）。
        const entries = applicable
          .map((id) => ALL_OPTIONS.find((o) => o.id === id))
          .filter(Boolean);
        await runSelected(entries);
      });
    }
    // 根治第三出口（2026-10-03 用户拍板）：「不再提醒」= per-id 记进主进程记账的
    // prefs.staleDismissed。该项重新执行（pending/applied/partial 落账）或还原销账时
    // 忽略自动失效——若又 partial 会重新提醒，旧忽略不会吞掉新状态。
    const dismissBtn = document.getElementById('btnStaleDismiss');
    if (dismissBtn) {
      dismissBtn.onclick = async () => {
        dismissBtn.disabled = true;
        try {
          const resp = await window.api.optimizer.staleDismiss(ids);
          if (resp && resp.success) {
            window.app?.toast('info', `已忽略这 ${ids.length} 项的启动提醒；重新执行或还原后忽略会自动失效`, 5000);
            // A2-M05：只有记账真的落盘才收起横幅；写失败时保持可见，用户还能重试。
            // F4b-U02：收起=保留等高空槽，不再用 display:none 挤动下方看板。
            bannerIdle(banner);
          } else {
            window.app?.toast('error', '忽略失败：' + ((resp && resp.message) || '未知原因'));
          }
        } catch (e) {
          window.app?.toast('error', '忽略失败：' + ((e && e.message) || e));
        } finally {
          dismissBtn.disabled = false;
        }
      };
    }
  }

  // v2-M14：退役优化项的还原出口。这些 id 已不在优化目录里（所以详情弹窗、勾选项、
  // 常规还原横幅都找不到它们），但执行前记录的注册表原值还在备份文件里。
  // 刻意**不在启动时自动写回**：上游 Electron 轨那么做，而本应用的模型要求危险操作先确认。
  function showRetiredBanner(items) {
    const banner = document.getElementById('optimizerRetiredBanner');
    const text = document.getElementById('optimizerRetiredText');
    if (!banner || !text) return;
    const restorableItems = items.filter(it => Number(it.restorable ?? it.values ?? 0) > 0);
    const restorableTotal = restorableItems.reduce((n, i) => n + Number(i.restorable ?? i.values ?? 0), 0);
    const uncertainTotal = items.reduce((n, i) => n + Number(i.uncertain ?? 0), 0);
    const names = items.slice(0, 3).map(i => i.title || i.id).join('、')
      + (items.length > 3 ? ` 等 ${items.length} 项` : '');
    text.textContent = `${items.length} 项已退役优化在本机仍留有注册表备份（${names}）。`
      + (uncertainTotal > 0 ? `其中 ${uncertainTotal} 个值备份时存在性未知，不能按原值还原。` : '')
      + 'Trim 不会在启动时静默写回系统设置，需要你确认后按备份的原值逐项还原。';
    bannerActive(banner);
    const btn = document.getElementById('btnRetiredRestore');
    if (!btn) return;
    if (!restorableItems.length) {
      btn.disabled = true;
      btn.textContent = '无可还原值';
      btn.onclick = null;
      return;
    }
    btn.disabled = false;
    btn.textContent = '按原值还原';
    btn.onclick = guardAsync('退役优化项还原', async () => {
      const ok = await window.app?.confirmDanger?.(
        '按原值还原退役优化项',
        `将把 ${restorableItems.length} 项已退役优化在执行前记录的注册表原值写回系统（共 ${restorableTotal} 个可还原值${uncertainTotal > 0 ? `；另有 ${uncertainTotal} 个值存在性未知，不会写回` : ''}）。`,
        '仍然执行',
        '取消',
        '这些项已从优化目录移除，除了这里没有别的还原入口；需要管理员权限。'
      );
      if (!ok) return;
      btn.disabled = true;
      btn.textContent = '还原中…';
      let done = 0;
      const fails = [];
      for (const it of restorableItems) {
        try {
          const r = await window.api.optimizer.restoreReg(it.id);
          if (r && r.success) done++;
          else fails.push(`${it.title || it.id}：${(r && r.message) || '未知错误'}`);
        } catch (e) {
          fails.push(`${it.title || it.id}：${e && e.message ? e.message : String(e)}`);
        }
      }
      if (done) {
        window.app?.toast('success', `已按原值还原 ${done} 项退役优化的改动`);
        window.app?.log('info', `退役优化项按备份还原成功 ${done} 项`);
      }
      if (fails.length) {
        // 失败不清账：备份还在，下次进页继续提示，用户提权后可再点一次
        window.app?.log('warn', `退役优化项还原失败 ${fails.length} 项：${fails.slice(0, 3).join('；')}`);
        window.app?.toast('warning', `${fails.length} 项还原失败（多为缺管理员权限），备份记录已保留`);
      }
      if (done && !fails.length) bannerIdle(banner);
      btn.disabled = false;
      btn.textContent = '按原值还原';
    });
  }

  // ==================== 详情弹窗（v3.2.0 弹窗统一批次：迁移到 modal.js 工厂） ====================
  // 旧 opt-modal-* 自建骨架已删除；现在走 window.modal.create() 统一三段式
  // （usage-backdrop > usage-modal，含唯一 id / 焦点陷阱 / Esc 与遮罩关闭 / IPC 日志）。
  // 图1 专属视觉保留：齿轮图标 accent 着色、优缺点绿红双列、footer 左侧内存档位提示位。
  let optModal = null;     // 当前弹窗 ctrl（modal.create 返回值）
  let activeOption = null;

  function openModal(o, notice) {
    // E10：打开详情即记一次「最近使用」。
    // 失败**不打断**（不是用户主动操作，见 optimizer_touch_recent 的注释），
    // 只吞掉异常并在日志里留痕 —— 浮动 Promise 会变成 v2-M22 那一类静默失败。
    if (window.api?.optimizer?.touchRecent) {
      Promise.resolve(window.api.optimizer.touchRecent(o.id)).catch((e) => {
        window.app?.log('warn', '记录最近使用失败: ' + (e && e.message ? e.message : e));
      });
    }
    // 重复打开（如执行后刷新按钮态）先关旧实例，保证唯一 id 与事件不叠加
    if (optModal) { optModal.close(); optModal = null; }
    activeOption = o;
    // 审查 M20：原来是 `background:${hex}18;color:${hex}` —— 拼在离表 hex 后面当 alpha 用，
    // 既不过 token 也无法随主题走。改用 --accent-soft 底 + --accent 前景。
    const iconStyle = 'style="background:var(--accent-soft);color:var(--accent)"';
    const stepCount = (o.steps || []).length;
    const metaHtml =
      riskBadge(o.risk) + effectBadge(o.effect) + `<span class="opt-detail-count">${stepCount} 步操作</span>`;
    // v2.6.0（P2-7）：预期效果说明——诚实口径：经验分级，非本机实测数据
    const EFFECT_HINT = {
      '明显': '收益通常可直观感知或量化较大（如后台占用明显减少、空间大幅释放）。',
      '一般': '机制明确，特定场景下有可测收益（如隐私面收敛、响应更干脆）。',
      '微小': '收益存在但多数场景难以感知，属于锦上添花。',
      '未验证': '缺乏可靠依据或收益因机型/负载而异，无法给出负责任的结论。'
    };
    const effectHint = `预期效果（${o.effect || '未验证'}）：${EFFECT_HINT[o.effect] || EFFECT_HINT['未验证']}——此为经验分级，非本机实测数据。`;
    const bodyHtml = `
      <div class="opt-detail-notice" style="display:none"></div>
      <p class="opt-detail-desc"></p>
      <p class="opt-detail-effect"></p>
      <div class="opt-detail-grid">
        <div class="opt-detail-col pros">
          <div class="opt-detail-col-label">优点</div>
          <p class="opt-detail-col-text opt-col-pros"></p>
        </div>
        <div class="opt-detail-col cons">
          <div class="opt-detail-col-label">缺点</div>
          <p class="opt-detail-col-text opt-col-cons"></p>
        </div>
      </div>
      <div class="opt-detail-section">
        <div class="opt-detail-section-title">详细操作</div>
        <div class="opt-detail-steps-wrap"></div>
      </div>
      <div class="opt-detail-section opt-pick-section" style="display:none">
        <div class="opt-detail-section-title opt-pick-title">逐项选择</div>
        <p class="opt-pick-hint"></p>
        <button class="btn btn-secondary opt-pick-open" type="button">逐项选择要执行的目标…</button>
      </div>`;
    const footerHtml = `
      <div class="opt-detail-mem" style="display:none"></div>
      <span class="model-picker-spacer"></span>
      <button class="btn btn-opt-ai opt-btn-ai">AI 生成优缺点</button>
      <button class="btn btn-secondary opt-btn-repair" style="display:none" data-tip="把服务启动类型改回自动，并恢复被停止的服务">修复服务启动类型</button>
      <button class="btn btn-secondary opt-btn-restore">还原</button>
      <button class="btn btn-accent opt-btn-run">立即执行</button>`;

    optModal = window.modal.create({
      id: 'optDetailModal-' + o.id,
      title: o.title || o.id,
      iconSvg: `<span class="opt-detail-icon" ${iconStyle}><svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor">${GEAR_ICON}</svg></span>`,
      metaHtml,
      bodyHtml,
      footerHtml,
      bodyClass: 'opt-detail-body'
    });
    // 审查 M20：这里原先把「分类强调色」覆盖进弹窗局部的 --accent/--accent-text，
    // 等于让 13 个离表 hex 劫持一次主题变量（自定义 accent 在这层会被静默换掉）。
    // 删掉覆盖后，弹窗内的强调色回到主题真源。
    const $ = (sel) => optModal.modal.querySelector(sel);
    $('.opt-detail-desc').textContent = o.desc || '（无描述）';
    $('.opt-detail-effect').textContent = effectHint;
    $('.opt-col-pros').textContent = o.pros || '暂缺，可点击下方「AI 生成优缺点」重新生成。';
    $('.opt-col-cons').textContent = o.cons || '暂缺，可点击下方「AI 生成优缺点」重新生成。';
    $('.opt-detail-steps-wrap').innerHTML = regTargetsHtml(o) + renderSteps(o.steps);

    // 逐项选择（2026-10-03 用户裁定）：这三项此前只有「一键全选 / 一键全还原」，
    // 用户看到的是「禁用 70 个服务」这种不可拆的黑箱 —— 里面有 CryptSvc（证书与
    // BitLocker 全靠它）也有 RetailDemo（一眼可弃），让人「一把梭」等于逼他在
    // 「全选」和「放弃」之间二选一。默认**全选**（不改变既有行为），可逐项取消。
    //
    // 形态变更（同日第二轮）：勾选区已搬成**独立弹窗**（点「立即执行」后弹出）。
    // 这里退化为一个入口条 + 勾选状态的持有者。原因见 confirmSubitemPick 的注释：
    // 内嵌版藏在详情弹窗下方要滚动才看到，用户反馈「弹窗没有出现」，
    // 而且它逼着详情弹窗一直开着，好与高危确认框叠在一起互相抢焦点。
    const pickState = { targets: new Set(), extras: new Set(), all: [] };
    if (hasSubitemPick(o)) {
      // ⚠️ 这一段只负责「入口条」的装饰与预览，**主按钮的绑定在它后面**。
      // 以前这里是裸代码：`$('.opt-pick-section').style.display = ''` 一旦因为
      // 模板与选择器漂移拿到 null，异常会一路冒到 openModal 末尾，
      // 于是「立即执行」按钮**连监听器都没绑上** —— 点了毫无反应、连日志都只有
      // 一行未处理拒绝（与 escapeAttr 同款形态，同一份「静默失效」家族）。
      // 装饰性代码不许有能力杀掉主流程，所以整段兜 try/catch 并写日志。
      try {
        $('.opt-pick-section').style.display = '';
        $('.opt-pick-title').textContent = o.subitems.label || '逐项选择';
        // 「还有 N 个没有单独说明」必须如实说：清单里没登记解释的目标不列出来，
        // 不说的话用户会以为「全选」就是这 M 项。
        const un = Number(o.subitems.unexplained) || 0;
        // 默认勾选按后端下发的 defaultOff 收窄（2026-10-11 用户裁定：
        // tf_dev_disable 的 Intel ME/MEI/SMBus 默认不勾）。extras 仍默认全不选。
        const defaultOff = new Set(Array.isArray(o.subitems.defaultOff) ? o.subitems.defaultOff : []);
        o.subitems.items.forEach(it => {
          pickState.all.push(it.value);
          if (!defaultOff.has(it.value)) pickState.targets.add(it.value);
        });
        const openBtn = $('.opt-pick-open');
        const entryTotal = Number(o.subitems.total) || pickState.all.length;
        const paintEntry = () => {
          openBtn.textContent = `逐项选择要执行的目标…（已选 ${pickState.targets.size} / ${entryTotal} 项）`;
        };
        $('.opt-pick-hint').textContent = (o.subitems.hint || '')
          + (un > 0 ? `（另有 ${un} 个目标未单独列出说明，全选时仍会执行。）` : '')
          + '点击下方按钮逐项确认。';
        // 入口按钮：就地预览勾选（预览不改执行语义，只让用户先看清范围）。
        // 与「立即执行」里那一次是同一个弹窗、同一份状态，不会出现两处结论。
        openBtn.addEventListener('click', guardAsync('逐项选择', async () => {
          const r = await confirmSubitemPick(o, pickState).catch(() => null);
          if (!r) return;
          pickState.targets = new Set(r.targets);
          pickState.extras = new Set(r.extras);
          paintEntry();
        }));
        paintEntry();
      } catch (e) {
        // 入口条画不出来**不许**连带「立即执行」失效：清空 targets 让它退回
        // 「未指定子集 = 全选」的既有语义（与 v0.5.6 上线前的行为一致），
        // 逐项勾选仍会在点「立即执行」时以独立弹窗形态出现（它不依赖本区块）。
        pickState.targets.clear();
        window.app?.log?.('warn', `逐项选择入口条渲染失败（该项将按全选执行）: ${(e && e.message) || e}`);
      }
    }

    // 安全兜底：已优化项「立即执行」→「立即恢复」；无法推理还原操作时按钮置灰。
    // dynamic 项（svc_mem_gb）例外：不走恢复流，由下方档位联动决定按钮态
    // （当前档位已应用 → 置灰；选择其他档位 → 可立即执行）。
    const isOpt = optimizedIds.has(o.id);
    const runBtn = $('.opt-btn-run');
    if (isOpt && !o.dynamic) {
      const canRestore = !!o.restoreAvailable && Array.isArray(o.restore) && o.restore.length > 0;
      runBtn.textContent = '立即恢复';
      runBtn.disabled = !canRestore;
      runBtn.dataset.mode = 'restore';
      if (!notice) {
        // 任务二（2026-10-06）：主列表不再有行内还原按钮，「可否恢复」在此**唯一判定**。
        // `restorable` 由后端逐行注入（`catalog.rs::is_restorable`，值 = 本机值级备份的键数）；
        // >0 时把「按本机备份逐值还原」讲出来（restoreOption 会经 restoreReg 把真原值回写），
        // 否则这个字段在前端就是零消费方的死字段。
        const backupHint = (typeof o.restorable === 'number' && o.restorable > 0)
          ? `本机存有值级备份：按本机备份逐值还原（${o.restorable} 个值）。`
          : '';
        notice = canRestore
          ? `您已完成优化。点击「立即恢复」将删除对应的注册表修改，恢复系统默认状态。${backupHint}`
          : '您已完成优化，该项暂不提供恢复功能';
      }
    } else if (!o.dynamic) {
      runBtn.textContent = '立即执行';
      runBtn.disabled = false;
      runBtn.dataset.mode = 'run';
    }
    // 安全兜底提示条：在按钮态确定后渲染（notice 由上方分支生成）
    // R0-c：若该项属 startType 修复范围，notice 补一条 v0.5.0 存量受害者提示。
    // 不覆盖已有 notice（灰态项的还原提示更该优先），用追加。
    const repairBtn = $('.opt-btn-repair');
    if (needsStartTypeRepair(o)) {
      repairBtn.style.display = '';
      const svc = (o.steps || []).find(s => s && s.service);
      const svcName = svc ? svc.service : '';
      notice = (notice ? notice + '　' : '') +
        '若你的机器上该服务当前是「已停止」，这是 v0.5.0 的一处缺陷所致（当时只停了服务、没改启动类型）。点「修复服务启动类型」可把' +
        (svcName ? '「' + svcName + '」' : '该服务') + '启动类型改回自动并重新启动它。';
    }
    const noticeEl = $('.opt-detail-notice');
    if (notice) {
      noticeEl.textContent = notice;
      noticeEl.style.display = 'block';
    }

    // 动态 / 还原：footer 左侧档位提示位（图1 专属视觉，保留）
    // 审查 v2-M10：控件与参数一律按 opt.id 从 DYNAMIC_CONTROLS 取，不再按 `dynamic` 一刀切。
    const memWrap = $('.opt-detail-mem');
    const restoreBtn = $('.opt-btn-restore');
    const dyn = DYNAMIC_CONTROLS[o.id];
    if (o.dynamic && !dyn) {
      // 数据层说是 dynamic、本表却没登记控件 —— 这正是 v2-M10 的失法形态（后端要参数、前端不发，
      // 表现为「该项永远执行失败」而不报错）。宁可锁死按钮并写明原因，也不放一条注定失败的请求。
      memWrap.style.display = 'none';
      runBtn.disabled = true;
      runBtn.dataset.mode = 'blocked';
      runBtn.textContent = '界面未登记参数控件';
    } else if (dyn) {
      memWrap.style.display = '';
      memWrap.innerHTML = '<select class="field-input optimizer-mem-select opt-dyn-select" data-tip="' + escapeHtml(dyn.tip) + '">' +
        dyn.options.map(m => `<option value="${escapeHtml(m.value)}">${escapeHtml(m.label)}</option>`).join('') + '</select>';
      const sel = memWrap.querySelector('.opt-dyn-select');
      // 根据下拉档位实时刷新优缺点与步骤显示
      function updateVariant() {
        const v = dyn.parse(sel.value);
        const info = dyn.prosCons ? dyn.prosCons(v) : null;
        if (info) {
          $('.opt-col-pros').textContent = info.pros;
          $('.opt-col-cons').textContent = info.cons;
        }
        // 步骤区：显示当前档位/天数对应的执行说明（label 与 note 都过转义，虽然值来自本表）
        $('.opt-detail-steps-wrap').innerHTML =
          `<ol class="opt-detail-steps"><li><span class="opt-detail-step-label">${escapeHtml(dyn.stepLabel(v))}</span>` +
          `<code class="opt-detail-step-note">${escapeHtml(dyn.stepNote(v))}</code></li></ol>`;
        $('.opt-detail-count').textContent = '1 步操作';
      }
      // 档位联动按钮态：当前已应用的档位 → 置灰（无后续操作）；选择其他档位 → 启用「立即执行」。
      // 只有 svc_mem_gb 有「当前已应用档位」这个概念（读注册表反推），暂停更新天数没有，故按 id 收口。
      function syncRunBtnForGear() {
        if (o.id !== 'svc_mem_gb') return;
        runBtn.dataset.mode = 'run';
        const selGb = String(sel.value);
        if (svcAppliedGb != null && selGb === String(svcAppliedGb)) {
          runBtn.disabled = true;
          runBtn.textContent = svcAppliedGb === 'default'
            ? '当前已是默认档位'
            : `已应用 ${svcAppliedGb} GB 档位`;
        } else {
          runBtn.disabled = false;
          runBtn.textContent = '立即执行';
        }
      }
      sel.addEventListener('change', () => { updateVariant(); syncRunBtnForGear(); });
      // 初始档位：优先选中当前已应用的档位（未优化时回到本表 defaultValue，与后端默认对齐）
      sel.value = (o.id === 'svc_mem_gb' && svcAppliedGb != null) ? String(svcAppliedGb) : dyn.defaultValue;
      updateVariant();
      syncRunBtnForGear();
      // 兜底：弹窗打开后异步刷新一次注册表实际档位（防止启动检测尚未返回）
      if (o.id === 'svc_mem_gb' && window.api?.optimizer?.svcMemCurrent) {
        window.api.optimizer.svcMemCurrent().then(r => {
          if (!r || !r.success) return;
          if (activeOption !== o) return; // 弹窗已切走，丢弃
          const tier = r.gb != null ? normalizeSvcTier(r.gb) : null;
          svcAppliedGb = tier;
          if (tier) {
            appliedChecked.add(o.id);
            syncOptimized();
            sel.value = tier;
          }
          updateVariant();
          syncRunBtnForGear();
        }).catch(() => {});
      }
    } else {
      memWrap.style.display = 'none';
    }
    restoreBtn.style.display = o.restore ? '' : 'none';

    const aiBtn = $('.opt-btn-ai');
    aiBtn.disabled = false;
    aiBtn.textContent = 'AI 生成优缺点';

    // 弹窗按钮：立即执行（未优化）/ 立即恢复（已优化灰项）/ 还原 / AI
    // （v3.2.0：每次 open 重建 DOM，事件绑定随实例走；还原入口 restoreOption 为模块级共用）
    runBtn.addEventListener('click', guardAsync('优化项执行', async () => {
      if (!activeOption) return;
      const opt = activeOption;
      if (runBtn.dataset.mode === 'restore') {
        // 立即恢复：优先按备份还原
        closeOptModal();
        const ok = await restoreOption(opt);
        if (!ok) {
          // 还原未能执行：展示简介 + 提示
          openModal(opt, '还原未能执行。您已完成优化，该项暂不提供恢复功能');
        }
        return;
      }
      // ⚠️ 读取顺序：所有依赖详情弹窗 DOM 的取值必须在 closeOptModal 之前完成。
      // 与 dynamic 档位同一个坑：弹窗一关 optModal 置 null，后续 querySelector
      // 恒返回 undefined；而且更致命的是 —— 读不到就等于「没指定 = 全选」，
      // 用户只勾了 3 个却禁了 70 个，且回执照样报「完成」。
      //
      // 2026-10-03：这里新增了「先关详情弹窗、再弹确认」的顺序修正。
      // 原顺序是 confirmHazard 先弹、closeOptModal 后关 ⇒ 两个弹窗叠在 DOM 里，
      // 红色确认框被详情弹窗的遮罩压住（z 序与焦点都被抢），用户点「仍然执行」
      // 时框已经「一闪而过」。新顺序保证任何时刻只有一个弹窗。
      const dynCtl = DYNAMIC_CONTROLS[opt.id];
      let preCloseRaw = null;
      if (opt.dynamic && dynCtl) {
        const selEl = optModal?.modal?.querySelector('.opt-dyn-select');
        preCloseRaw = selEl ? selEl.value : dynCtl.defaultValue;
      }
      const prePick = hasSubitemPick(opt)
        ? {
            targets: new Set(pickState.targets),
            extras: new Set(pickState.extras),
            all: pickState.all.slice()
          }
        : null;
      // 详情弹窗立刻关闭：确认框/逐项选择框要成为唯一可见弹窗。
      // 用户若在后续确认里点「取消」，详情弹窗不会回来（下方 return 明确不再 openModal）
      // —— 这是刻意取舍：重开详情弹窗会再次触发「刚点的按钮被重建」的连锁。
      closeOptModal();

      // 逐项选择（2026-10-03 用户裁定）：点「立即执行」后弹**独立弹窗**逐项勾选，
      // 不再是详情弹窗内嵌的一个区块（内嵌版用户反馈「弹窗没出现」——
      // 它藏在详情下方，要滚动才看得到，被当成了不存在）。
      // 附带开关（extras）也一起在这里确认，默认仍全不选（默认改旧行为=静默越权）。
      const picked = prePick ? await confirmSubitemPick(opt, prePick) : null;
      if (prePick && picked === null) return; // 用户取消逐项选择，不执行

      const pickParams = picked
        ? { pickedTargets: picked.targets, pickedExtras: picked.extras }
        : {};

      const go = await confirmHazard(opt);
      if (!go) return;
      // tf_svc_bulk：单独弹窗询问是否连商店相关服务一并禁用（用户选择经 params 传递）
      const includeStore = opt.id === 'tf_svc_bulk' ? await confirmIncludeStoreServices() : false;
      // 执行前检查系统还原点（警示/风险确认；用户最终拒绝则不执行）。
      // （原「tf_restore_point 本身就是创建动作、直接放行」的特例判断已随条目摘除删除。）
      if (!(await ensureRestorePoint())) return;
      if (opt.dynamic && dynCtl) {
        const dynP = dynamicParams(opt.id, preCloseRaw);
        // B11：与 runBatch 对齐 —— await + try/catch，避免浮动 Promise 变成
        // unhandled rejection（用户侧表现为「点击后毫无反应」）
        try {
          const ok = await runOptionActive(dynP, opt);
          // F4b-M02：只有执行成功才记录已应用档位。旧实现先写后跑，
          // 失败/被拒时重开弹窗仍把该档显示成「已应用」，用户无法重试。
          if (ok && opt.id === 'svc_mem_gb') svcAppliedGb = normalizeSvcTier(dynP.gb);
        } catch (e) {
          window.app?.toast('error', '优化执行失败: ' + (e.message || e));
        }
      } else {
        try {
          await runOptionActive(
            opt.id === 'tf_svc_bulk'
              ? Object.assign({ includeStore }, pickParams)
              : pickParams,
            opt
          );
        } catch (e) {
          window.app?.toast('error', '优化执行失败: ' + (e.message || e));
        }
      }
    }));
    restoreBtn.addEventListener('click', guardAsync('恢复优化项', async () => {
      const opt = activeOption;
      closeOptModal();
      await restoreOption(opt);
    }));

    // R0-c 修复入口：把服务启动类型改回自动 + 重新启动服务。
    // 走已有的 restoreOption（预置 restore 步骤 = startType 'automatic'，R0-a 已让它真正
    // 生效且不再停服）。刻意不做「自动检测到就静默修」：静默改系统状态是本仓红线。
    repairBtn.addEventListener('click', guardAsync('修复服务启动类型', async () => {
      const opt = activeOption;
      if (!opt || !needsStartTypeRepair(opt)) return;
      const svc = (opt.steps || []).find(s => s && s.service);
      const svcName = svc ? svc.service : '该服务';
      const go = await window.app.confirmDanger(
        '修复服务启动类型',
        '将把「' + svcName + '」的启动类型改回「自动」并重新启动它。' +
        '若你确实想让它保持手动，请点「取消」并直接关闭本窗口。',
        '仍然执行', '取消',
        '只影响这一个服务的启动类型，不改其他系统设置。'
      );
      if (!go) return;
      repairBtn.disabled = true;
      const prevText = repairBtn.textContent;
      repairBtn.textContent = '修复中…';
      // 上锁之后必须整段有 finally —— restoreOption 会向下传播 reject
      // （runOptionActive 的 createProgressToast 在其 try 之外），异常若不接住，
      // 按钮会永久停在 disabled + 「修复中…」。异常继续向上抛给 guardAsync
      // （toast + 日志出口在此），这里只负责复位按钮。
      try {
        closeOptModal();
        const ok = await restoreOption(opt);
        if (!ok) {
          window.app?.toast?.('error', '修复未完成：' + svcName + ' 启动类型未能改回自动，请稍后重试或用 services.msc 手动处理');
        } else {
          window.app?.toast?.('success', '已修复：' + svcName + ' 启动类型已改回自动');
        }
      } finally {
        repairBtn.disabled = false;
        repairBtn.textContent = prevText;
      }
    }));
    aiBtn.addEventListener('click', guardAsync('AI 生成优缺点', genAdviceActive));
  }

  function closeOptModal() {
    if (optModal) { optModal.close(); optModal = null; }
    activeOption = null;
  }

  // ==================== 执行 & AI ====================
  let OPTIONS = [];
  // 未做 hiddenFromOptimizer 过滤的完整目录：永劫专项面板要渲染/执行被主列表隐藏的成员项。
  let ALL_OPTIONS = [];
  // C3：永劫无间专项面板侧表。null=未加载/加载失败，对象=完整侧表。
  let NARA_PANEL = null;
  // A1-L04：侧表失败原因（空串=未失败）。与 NARA_PANEL 分开保存：失败时成员回主列表，
  // 但入口卡必须继续显示「专项数据暂不可用」，不能把失败折成「本机没有这个功能」。
  let NARA_PANEL_DEGRADED = '';
  // 2026-10-11 WinUtil 借鉴 V3：隐私自护面板侧表（同形机制；null=不渲染入口卡/不过滤）。
  let PRIVACY_PANEL = null;
  let PRIVACY_PANEL_DEGRADED = '';

  // ==================== 生效粒度（applyScope，BoosterX §B2）====================
  // 档位序与 Rust 侧 SCOPE_RANK 同表（commands/optimizer.rs），两侧一致性由
  // tools/check-optimizer-dynamic.mjs 对拍；display-driver / logoff 刻意不存在 ——
  // 本应用没有重启显卡驱动与登出的执行原语，给一个做不到的档位等于把猜测写进建议。
  const SCOPE_RANK = { none: 0, explorer: 1, reboot: 2 };

  function scopeAdviceText(rank, count) {
    if (rank >= SCOPE_RANK.reboot) {
      return `本批有 ${count} 项需要重启电脑才完全生效，重启前部分改动可能看不出来`;
    }
    if (rank >= SCOPE_RANK.explorer) {
      return `本批有 ${count} 项建议重启资源管理器后生效（右键菜单页可一键重启），未重启前界面可能不变`;
    }
    return '';
  }

  function getOptionTitle(id) {
    // F4b-L05：与横幅成员判据同源（ALL_OPTIONS）——只查展示列表会让侧表成员的名字回落成裸 id
    if (id === 'tf_restore_point') return '创建系统还原点';
    const o = ALL_OPTIONS.find(x => x.id === id);
    return o ? o.title : id;
  }

  // 批量执行的参数来源（v2-M10 → 2026-09-30 改口径）：dynamic 项一律取自
  // promptUserChoices 弹出的选择窗。**不再退回分派表 defaultValue** —— 那等于「用户没表态，
  // 我们替他挑了暂停 7 天」，而更新策略猜错方向的代价不对称。
  // 返回 null = 这条压根没选定：调用方必须跳过并如实计入失败，不能发一条注定失败的请求。
  function batchParams(opt, paramsByRun) {
    if (paramsByRun && paramsByRun.has(opt.id)) return paramsByRun.get(opt.id);
    if (opt.dynamic) return null;
    // 批量勾选整行时，subitems 项按**默认勾选集**执行（defaultOff 不预选，
    // 2026-10-11 用户裁定：tf_dev_disable 的 Intel ME/MEI/SMBus 默认不碰），
    // extras 默认全不选。要全选/自定义须从详情弹窗逐项表态。
    if (hasSubitemPick(opt)) {
      const defaultOff = new Set(Array.isArray(opt.subitems.defaultOff) ? opt.subitems.defaultOff : []);
      const pickedTargets = (opt.subitems.items || [])
        .map(it => it.value)
        .filter(v => !defaultOff.has(v));
      return { pickedTargets, pickedExtras: [] };
    }
    return {};
  }

  // 批量前置闸：把勾到的 dynamic 项一次性收进同一张选择窗。
  // 返回 Map<runId, params>；用户取消即 null（整批中止）。无需选择的批次直接返回空表。
  async function collectBatchChoices(entries) {
    const pending = entries.filter(needsUserChoice);
    if (!pending.length) return new Map();
    return await promptUserChoices(pending);
  }

  async function runOptionActive(params, optOverride) {
    const opt = optOverride || activeOption;
    if (!opt) return false;
    if (!window.api?.optimizer) {
      window.app?.toast('warning', '当前为预览模式，无法执行优化');
      return false;
    }
    // 用户要求：所有 PowerShell 注册表操作在执行前记录当前真实值，
    // 还原时直接按记录恢复。这里统一拦截（单项/批量执行都经过本函数）。
    if (!(params && params.restore) && window.api.optimizer.backupReg) {
      try {
        const bk = await window.api.optimizer.backupReg(opt.id);
        if (!bk || !bk.success) {
          window.app?.toast('error', `无法备份「${opt.title || opt.id}」，已停止执行`);
          return false;
        }
        if (bk.count > 0) window.app?.log('info', `已记录当前注册表值（${bk.count} 项）: ${opt.title || opt.id}`);
      } catch (e) {
        window.app?.toast('error', `备份「${opt.title || opt.id}」失败，已停止执行`);
        return false;
      }
    }
    progressState = { optionId: opt.id, percent: -1, done: false };
    createProgressToast(opt.title || '…');
    try {
      const t = progressToast;
      const titleEl = t && t.el ? t.el.querySelector('.toast-title') : null;
      const optName = opt.title || opt.id;
      if (t && t.el) { t.label = optName; const tune = t.el.querySelector('.toast-tune'); if (tune) tune.textContent = '正在执行「' + optName + '」…'; }
      setProgressToastProgress(1);
      // OPT-1（2026-09-15 v7）：高危项红色确认已在上游通过，这里携带服务端镜像回执；
      // restore 还原方向不属高危写入，不带标记。
      // v2-K3：判据必须与 confirmHazard 同一个函数，否则「前端弹了确认但后端不认」或
      // 「后端要回执而前端没给」都会出现——后者会让那 7 项 data-layer high 直接锁死。
      const runParams = Object.assign({}, params || {});
      if (!runParams.restore && needsHazardConfirm(opt)) runParams.confirmedHighRisk = true;
      const resp = await window.api.optimizer.run(opt.id, runParams);
      const outcome = readRunOutcome(resp);
      lastRunOutcome = outcome;
      if (resp && resp.success) {
        const toastType = chooseToastType(outcome, 'success');
        finishProgressToast(toastType === 'success', resp.message);
        logOptimizerEvent(toastType === 'success' ? 'info' : 'warn', 'optimizer.run.completed', `优化电脑完成: ${optName}`, outcome && outcome.reasonCode);
        // v2.6.0（P0-2）：执行后回读校验不符（主进程已逐键比对）——明确告知而非静默成功。
        // 2026-09-30：日志只留后端那一条（optimizer.rs 的执行后/还原后各一），这里不再重复记，
        // 同一次失败在日志页出现两行会把真实的一条挤下去；toast 是用户侧唯一回执，保留。
        if (resp.verify === 'partial' || (outcome && outcome.toastType === 'warning')) {
          window.app?.toast('warning', `「${optName}」${resp.verify === 'partial' ? '已执行但读回校验不符，可能被组策略或安全软件覆盖' : '已执行，请确认变更结果'}`, 6000);
        }
        // 安全托底：执行成功后立即标记为已优化（灰态）+ 落本地数据
        if (params && params.restore) {
          // P0-5：只有回读 pass 才算还原完成；partial/unknown 保留灰态与后端账本。
          if (params.restoreStage !== 'non-reg' && resp.verify === 'pass') {
            clearAllApplied(opt.id);
          }
        } else {
          markOptimizedIfApplicable(opt);
        }
        // F4b-L08：四条入口（详情弹窗的执行/恢复/修复按钮、批量与面板链）都在调用
        // 本函数前 closeOptModal() 把 activeOption 置空——「弹窗还开着则重开刷新按钮
        // 态」分支实际不可达，留着会误导维护者以为存在弹窗刷新路径。此处只剩列表
        // 灰态可刷；将来若真有「弹窗开着走完执行链」的新入口，须单独决定按钮态刷新。
        applyOptimizedStyles();
        return true;
      }
      // 复核 N3（提权半闭环，2026-09-16）：服务端 OPT-1 门禁返回 needAdmin 时，
      // 此前只报「优化失败」死路；现在弹提权确认，管理员重启后重试即可
      if (resp && resp.needAdmin) {
        finishProgressToast(false, '需要管理员权限');
        logOptimizerEvent('warn', 'optimizer.run.rejected', `优化电脑被拒: ${optName}: 需要管理员权限`, (outcome && outcome.reasonCode) || 'admin_required');
        // 审查 2026-09-27 M8：同意提权 → 应用即将重启，先把批量剩余写进 localStorage，
        // 重启进页时恢复预勾选（见 restorePendingBatch）；单项执行 batchRemainingIds
        // 为 null，不写键、行为不变
        const elevated = await window.app?.requestElevation?.('优化电脑部分选项需要管理员权限才能修改系统注册表与服务。');
        if (elevated) {
          if (batchRemainingIds && batchRemainingIds.length) {
            try { localStorage.setItem(OPT_PENDING_BATCH_KEY, JSON.stringify(batchRemainingIds)); } catch (e) { /* 存储不可用时降级为提示重试 */ }
          }
          window.app?.toast('info', '已获得管理员权限，请重新执行本优化项');
        }
        return false;
      }
      // 审查 2026-09-27 H1 兜底：Rust 侧还原方向已豁免回执闸门，正向链也总带标记；
      // 若仍收到 needConfirm（契约被破坏的信号），如实呈现而不是并进泛化的「优化失败」
      if (resp && resp.needConfirm) {
        finishProgressToast(false, resp.message || '缺少高危确认回执');
        logOptimizerEvent('warn', 'optimizer.run.rejected', `优化电脑被拒: ${optName}: 缺少高危确认回执`, (outcome && outcome.reasonCode) || 'need_confirm');
        return false;
      }
      // P0-5：还原方向的 partial/unknown 是「部分恢复 / 待复核」，不是绿色成功，也不清账。
      if (params && params.restore && (resp.verify === 'partial' || resp.verify === 'unknown')) {
        const msg = resp.message || (resp.verify === 'partial'
          ? '还原已执行但未完全生效，请重试'
          : '还原已执行，但无法验证是否生效，记录已保留');
        finishProgressToast(false, msg);
        window.app?.toast('warning', msg, 6000);
        logOptimizerEvent('warn', 'optimizer.restore.incomplete', `优化电脑还原未完成（${resp.verify}）: ${optName}: ${msg}`, (outcome && outcome.reasonCode) || resp.verify);
        return false;
      }
      // 审查 2026-09-27 M4：后端随回执下发逐步失败原因（failedSteps），toast 展示前
      // 3 条、完整清单进日志，不再只有一句「部分步骤可能失败」
      const failedSteps = (resp && Array.isArray(resp.failedSteps)) ? resp.failedSteps : [];
      const detail = failedSteps.length
        ? `${resp.message || '部分步骤失败'}（${failedSteps.slice(0, 3).join('；')}${failedSteps.length > 3 ? ' 等' : ''}）`
        : (resp && resp.message);
      finishProgressToast(false, detail);
      logOptimizerEvent('warn', 'optimizer.run.failed', `优化电脑失败: ${optName}: ${detail || ''}${failedSteps.length ? ' | 全部: ' + failedSteps.join('；') : ''}`, (outcome && outcome.reasonCode) || 'failed_steps');
      return false;
    } catch (e) {
      finishProgressToast(false, e.message);
      window.app?.toast('error', '优化执行异常: ' + e.message);
      return false;
    }
  }

  // 执行任意优化前检查系统还原点（返回 true 放行 / false 中止）：
  // - 5 天内已有还原点 → 静默放行，不弹任何提示（还原点本就无需重复创建）
  // - 查询失败 → 放行并记日志（查询失败 ≠ 无还原点，不误报骚扰）
  // - 未创建（或超 5 天）→ 弹警示建议创建；用户拒绝创建时追加一次红色风险确认，
  //   再拒绝则中止本次执行，避免「点否后仍无条件放行」
  async function ensureRestorePoint() {
    if (!window.api?.optimizer?.checkRestore) return true; // 预览模式直接放行
    let resp;
    try {
      resp = await window.api.optimizer.checkRestore();
    } catch (e) {
      window.app?.log?.('warn', '还原点检查异常（已放行）: ' + (e && e.message || e));
      return true;
    }
    if (!resp || !resp.success) {
      // 2026-09-30：这一条不再记日志——后端 optimizer_check_restore 对每个失败出口都已写
      // warn（RPERROR / 脚本未跑成 / 无有效输出），前端再记一遍就是同事件双行。
      // 放行策略仍在这里：查询失败 ≠ 无还原点，不能据此弹「建议创建」骚扰用户。
      return true;
    }

    const FIVE_DAYS = 5 * 24 * 60 * 60 * 1000;
    if (resp.exists && resp.created) {
      const created = new Date(resp.created);
      if (!isNaN(created) && (Date.now() - created.getTime()) <= FIVE_DAYS) {
        return true; // 5 天内已有还原点：直接放行
      }
    }
    // 未创建或已超过 5 天：弹警示窗口建议创建
    const ok = await window.app.confirm(
      '系统还原点提醒',
      // R3-M05（v7.2 C04）：本应用的「系统还原点管理」只有创建/查看出口，
      // 回退本身走 Windows 系统还原——文案不得承诺模块里没有的「一键回退」。
      '检测到 5 天内没有可用的系统还原点。\n\n优化操作存在风险，建议先创建还原点——出现异常时可回退到该还原点（通过 Windows「系统还原」）。\n\n是否立即创建？',
      '立即创建',
      '暂不创建'
    );
    if (ok) {
      let cr;
      try { cr = await window.api.optimizer.createRestore(); } catch (e) { cr = null; }
      if (cr && cr.success) {
        window.app?.toast('success', '已创建系统还原点，可放心优化');
        return true;
      }
      window.app?.toast('warning', (cr && cr.message) || '还原点创建失败，建议先手动创建再优化');
    }
    // 未创建还原点（用户拒绝或创建失败）：红色风险确认，拒绝则中止
    const go = await window.app.confirmDanger(
      '未创建还原点继续执行？',
      '未创建还原点的情况下执行优化，出现问题将无法通过系统还原回退。',
      '仍然执行',
      '取消',
      '建议先创建还原点再执行优化。'
    );
    window.app?.log?.('info', go
      ? '用户在未创建还原点的情况下经风险确认后继续执行优化'
      : '用户拒绝在未创建还原点的情况下执行优化，已中止');
    return go;
  }

  // tf_svc_bulk 专用：执行前单独弹窗询问是否连商店相关服务一并禁用（用户需求 2026-09-14）。
  // 点「禁用」= 基础清单 + 商店 5 服务（ClipSVC/InstallService/PushToInstall/wuauserv/DoSvc）；
  // 点「不禁用」= 按现有方案执行（商店/同步保持默认）。返回 includeStore 布尔。
  async function confirmIncludeStoreServices() {
    try {
      return await window.app.confirmWarning(
        '禁用商店相关服务',
        '您是否要禁用商店相关服务，此功能会影响Windows应用商店的使用更新与下载',
        '禁用',
        '不禁用',
        '选择「禁用」将额外禁用 ClipSVC、InstallService、PushToInstall、wuauserv（Windows 更新）、DoSvc（传递优化下载）'
      );
    } catch (e) {
      window.app?.log?.('warn', '商店服务询问弹窗异常（按不禁用处理）: ' + (e && e.message || e));
      return false;
    }
  }

  async function genAdviceActive() {
    if (!activeOption) return;
    if (!window.api?.optimizer?.genAdvice) {
      window.app?.toast('warning', '当前为预览模式，无法调用 AI');
      return;
    }
    const btn = optModal?.modal?.querySelector('.opt-btn-ai');
    if (!btn) return;
    btn.disabled = true;
    const prev = btn.textContent;
    btn.textContent = '生成中…';
    try {
      const resp = await window.api.optimizer.genAdvice(activeOption.id);
      if (resp && resp.success && resp.data) {
        if (resp.data.pros) { optModal.modal.querySelector('.opt-col-pros').textContent = resp.data.pros; activeOption.pros = resp.data.pros; }
        if (resp.data.cons) { optModal.modal.querySelector('.opt-col-cons').textContent = resp.data.cons; activeOption.cons = resp.data.cons; }
        window.app?.toast('success', '已通过 ' + (resp.data.source || 'AI') + ' 生成优缺点');
      } else {
        window.app?.toast('error', (resp && resp.message) || 'AI 生成失败');
      }
    } catch (e) {
      window.app?.toast('error', 'AI 生成异常: ' + e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = prev;
    }
  }

  // ==================== 部分选择执行 ====================
  let selectedIds = new Set(); // 已勾选的优化项 id（跨分组/分类保留）
  // 审查 2026-09-27 M8：批量执行中触发提权时，应用会以管理员身份重启、内存勾选集
  // 全部丢失。剩余批次在提权确认瞬间写入 localStorage，重启进页时恢复为预勾选并提示，
  // 用户点「执行所选优化」即可续跑；单项执行（无批量上下文）不写键、行为不变。
  const OPT_PENDING_BATCH_KEY = 'trim-opt-pending-batch';
  let batchRemainingIds = null;

  function toggleSelect(id) {
    if (optimizedIds.has(id)) return; // 已优化项不可勾选（点击行走还原确认流程）
    if (selectedIds.has(id)) selectedIds.delete(id);
    else selectedIds.add(id);
    const row = document.querySelector(`.opt-row[data-id="${CSS.escape(id)}"]`);
    if (row) row.classList.toggle('selected', selectedIds.has(id));
    const check = document.querySelector(`.opt-row[data-id="${CSS.escape(id)}"] .checkbox[data-check]`);
    if (check) {
      check.classList.toggle('checked', selectedIds.has(id));
      check.setAttribute('aria-checked', selectedIds.has(id) ? 'true' : 'false'); // P3-1：视觉态与 ARIA 同步
    }
    updateSelectedButtonState();
  }

  function clearSelection() {
    selectedIds.clear();
    document.querySelectorAll('#optimizerGroups .opt-row').forEach(c => c.classList.remove('selected'));
    document.querySelectorAll('#optimizerGroups .opt-row .checkbox').forEach(c => c.classList.remove('checked'));
    updateSelectedButtonState();
  }

  function updateSelectedButtonState() {
    const btn = document.getElementById('btnOptimizerSelected');
    if (!btn) return;
    const count = selectedIds.size;
    btn.disabled = count === 0;
    btn.textContent = count > 0 ? '执行所选优化（' + count + '）' : '执行所选优化';
  }

  // 执行已勾选的优化项（支持跨分类；跳过当前页面分类之外的项需重新渲染时保持一致）
  async function runSelected(entriesOverride) {
    if (batchRunning) return;
    // A2-L01：判据后立即置位并禁用按钮，再进 collectBatchChoices / filterByPreflight
    // 两个无模态 await。旧实现把它们放在置位之前，二连点会发两批。
    batchRunning = true;
    const btn = document.getElementById('btnOptimizerSelected');
    if (btn) { btn.disabled = true; btn.dataset.orig = btn.innerHTML; btn.innerHTML = '执行中…'; }
    try {
      await runSelectedLocked(entriesOverride);
    } finally {
      batchRemainingIds = null;
      progressToastSuffix = '';
      batchRunning = false;
      if (btn) { btn.disabled = false; btn.innerHTML = btn.dataset.orig; delete btn.dataset.orig; }
    }
  }

  // 锁外的实际批处理体：锁的获取/释放在 runSelected，避免把 100+ 行再缩进一层。
  async function runSelectedLocked(entriesOverride) {
    // entriesOverride：永劫专项面板用自己的勾选集调用（面板成员在主列表被隐藏，
    // 不能从 selectedIds/OPTIONS 取）；主页面按钮不传参，走原口径。
    const entries = entriesOverride
      || displayList(OPTIONS).filter(o => selectedIds.has(o.id));
    if (!entries.length) {
      // F4b-M03：两种「空」因不同、处置也不同——主页面是「没勾选」，显式传集合的调用方
      // 是「勾了但不在本列表」。对后者说「请先勾选」是反向指引，用户明明点的是横幅按钮。
      window.app?.toast('warning', entriesOverride
        ? '这些优化项已不在当前优化目录里，无法重新应用，只能按原值还原'
        : '请先勾选要执行的优化项');
      return;
    }
    // 先收选择再报清单：dynamic 项的档位要先拿到（预览与真正执行的参数同一份）。
    const paramsByRun = await collectBatchChoices(entries);
    if (!paramsByRun) return;
    const batch = entries;
    // M1（R1-1.8）：与 runBatch 同一条预检前置 —— 只治一条入口等于没治，
    // 用户从「执行所选」走仍然是第 5 项失败时前 4 项已落盘。
    const allowed = await filterByPreflight(batch);
    if (!allowed) return;
    if (!allowed.length) return; // filterByPreflight 已给出逐项原因（F4b-L02）
    // 高危项统计
    const hazardList = allowed.filter(o => needsHazardConfirm(o));
    const highCount = allowed.filter(o => o.risk === 'high').length;
    const preview = allowed.slice(0, 12).map(o => '· ' + o.title).join('\n') +
      (allowed.length > 12 ? `\n…等共 ${allowed.length} 项` : '');
    // 含高风险项时整批走红色二次确认，警示文案由 dangerHint 结构化渲染
    const hasHazard = hazardList.length > 0;
    const ok = await window.app.confirm(
      '执行所选优化',
      `将依次执行已勾选的 ${allowed.length} 项优化（其中高风险 ${highCount} 项）：\n\n${preview}\n\n是否确认执行？`,
      '确认执行',
      '取消',
      (hasHazard || highCount > 0) ? {
        danger: true,
        dangerHint: hasHazard
          ? `其中包含 ${hazardList.length} 项高危安全操作（${hazardList.map(o => o.title).join('、')}），会显著降低系统安全防护。`
          : `包含 ${highCount} 项高风险优化，可能影响系统稳定性。`
      } : {}
    );
    if (!ok) return;

    // 高危项红色二次确认（2026-10-03 用户裁定由「逐个弹」改为「合并成一次」）。
    //
    // 原实现是 `for (const opt of hazardList) await confirmHazard(opt)` ——
    // 每项弹一个独立红色框。同一批里若有 3 项高危，用户要点 3 次「仍然执行」；
    // 而且**相邻两个框之间必然出问题**：前一个 resolve 后 focusTrap.release()
    // 把焦点抢回触发按钮，下一帧新框弹出并再次走 initialFocus，弹窗在视觉上
    // 「闪一下又闪一下」（用户实测反馈：确认框一闪而过、像是被自动拒绝）。
    //
    // 合并成一次后语义更强也更省事：把所有高危项点名列在同一个框里，用户一次看清
    // 「这批里到底有哪几项在降低安全防护」，一次表态。护栏没有变松 ——
    // 批量框本身已经是红色 danger（见上方 hasHazard 分支），这里只是不再重复 N 次。
    if (hazardList.length) {
      const detail = hazardList.map(o => {
        const sd = o.securityDegrade;
        const why = (sd && sd.why) || o.desc || '';
        return `· ${o.title}${why ? `（${why.length > 120 ? why.slice(0, 120) + '…' : why}）` : ''}`;
      }).join('\n');
      const go = await window.app.confirmDanger(
        '⚠️ 高危安全操作确认',
        `本批 ${hazardList.length} 项高危优化会显著降低系统安全防护：\n\n${detail}`,
        '仍然执行',
        '取消',
        '此操作可能使系统更容易受到恶意软件或攻击的侵害，请确认已了解风险。'
      );
      if (!go) return;
    }

    if (!(await ensureRestorePoint())) return;

    let okCount = 0, failCount = 0;
    const failedNames = [];
    const batchOutcomes = [];
    // BoosterX §B2：整批只给**一次**生效建议，取成功项里最粗的档位。
    // 逐项提示会把用户推向「每改一项重启一次」；档位由后端侧表算好透在每行的 applyScope 上
    // （data/optimizer-scope.json，判定规则与档位序两侧同表，由 check-optimizer-dynamic 对拍）。
    let batchScope = 0, batchScopeCount = 0;
    // F4b-M12：上锁之后必须整段有 finally —— 循环之后还有 clearSelection / renderGroups /
    // toast 三段可抛代码，任一处抛错都会把 batchRunning 永久钉在 true，四个批量入口全部失灵。
      for (let i = 0; i < allowed.length; i++) {
        const opt = allowed[i];
        // 审查 2026-09-27 M8：记录「当前 + 剩余」，提权确认瞬间据此持久化
        batchRemainingIds = allowed.slice(i).map(o => o.id);
        // 进度 Toast 由 runOptionActive 内部创建（此前这里先建一条、内部再建一条并销毁前者）
        progressToastSuffix = `${i + 1}/${allowed.length}`;
        try {
          const p = batchParams(opt, paramsByRun);
          if (p === null) { failCount++; failedNames.push(opt.title + '（未选定参数）'); continue; }
          const succeeded = await runOptionActive(p, opt);
          batchOutcomes.push(succeeded ? readRunOutcome(lastRunOutcome) : null);
          if (succeeded) {
            okCount++;
            const rank = SCOPE_RANK[String(opt.applyScope || 'none')] || 0;
            if (rank > batchScope) { batchScope = rank; batchScopeCount = 1; }
            else if (rank === batchScope && rank > 0) batchScopeCount++;
          }
          else { failCount++; failedNames.push(opt.title); }
        } catch (e) {
          failCount++; failedNames.push(opt.title);
        }
      }
      if (!entriesOverride) clearSelection();  // 面板批次用独立勾选集，不清主页面选择
      renderGroups(OPTIONS); // 刷新已优化灰态
      const batchSummary = summarizeRunOutcomes(batchOutcomes,
        okCount === allowed.length ? 'success' : 'warning', allowed.length,
        okCount, failCount, failedNames, '执行完成');
      window.app?.toast(batchSummary.type, batchSummary.message);
      logOptimizerEvent(batchSummary.type === 'error' ? 'error' : batchSummary.type === 'success' ? 'info' : 'warn',
        'optimizer.batch.summary', batchSummary.message, batchSummary.reasonCode);
      // 整批只提示一次生效粒度，且排在「执行完成」之后 —— 用户先要知道做没做成，再要知道要不要重启
      if (batchScope > 0 && batchScopeCount > 0) {
        window.app?.toast(batchScope >= SCOPE_RANK.reboot ? 'info' : 'success', scopeAdviceText(batchScope, batchScopeCount), 9000);
        window.app?.log('info', `优化批次生效粒度：${batchScope >= SCOPE_RANK.reboot ? '需重启电脑' : '建议重启资源管理器'}（${batchScopeCount} 项）`);
      }
  }

  // ==================== M1 批次整批预检 ====================
  //
  // 判据在 Rust 侧 `preflight_reason`，与 optimizer_run 单条执行链**同一个函数**
  // （`commands/optimizer/apply.rs`）。这里只负责「问一次 + 把结果说清楚」。
  //
  // 返回语义（三态，勿改）：
  //   null        → 用户取消或通道缺席，调用方必须**中止整批**（不是「按原样执行」）
  //   []          → 全被拦，调用方提示「无可执行项」并中止
  //   [可执行项] → 允许继续
  async function filterByPreflight(batch) {
    if (!batch.length) return batch;
    const ids = batch.map(o => o.id);
    let res;
    try {
      // 批量入口都是正向执行（还原是另一条路径），restore 恒 false —— 与服务端
      // 「高危确认在还原方向豁免」的语义一致，两边不许各传各的。
      res = await window.api?.optimizer?.batchPreflight?.(ids, false);
    } catch (e) {
      // R1-1.9：通道缺席 / IPC reject 必须**说清**，不许静默无反应。
      // 这里选择中止而非放行：预检是 fail-closed 准入，放行等于退回逐条 await 的旧行为。
      window.app?.toast('error', '整批预检失败（通道不可用），已中止本批，未执行任何项', 7000);
      window.app?.log('error', `批量预检失败: ${e && e.message ? e.message : e}`);
      return null;
    }
    if (!res || res.success !== true) {
      window.app?.toast('error', '整批预检未通过（' + ((res && res.message) || '无回执') + '），已中止本批', 7000);
      return null;
    }
    const rejected = Array.isArray(res.rejected) ? res.rejected : [];
    if (!rejected.length) return batch;
    const allowed = new Set(Array.isArray(res.runnable) ? res.runnable : []);
    // 只保留后端点名 runnable 的项。后端少给一项我们就少跑一项，不自己乐观补齐 ——
    // 「预检说能跑」和「实际会跑」必须是同一个集合。
    const kept = batch.filter(o => allowed.has(o.id));
    const titleOf = id => batch.find(o => o.id === id)?.title || id;
    const detail = rejected
      .slice(0, 10)
      .map(r => '· ' + titleOf(r.id) + '：' + r.reason)
      .join('\n') + (rejected.length > 10 ? `\n…等共 ${rejected.length} 项被拦` : '');
    if (!kept.length) {
      // F4b-L02：全部被拦时直接收口。旧实现仍弹「是否只执行剩下的零项」，
      // 用户点确认后什么也不会发生——把「没有可执行项」说成一次选择是误导。
      window.app?.toast('warning', `整批预检拦下 ${rejected.length} 项：\n\n${detail}`, 9000, {
        title: '全部优化项被预检拦截'
      });
      window.app?.log('warn', `批量预检全部拦下 ${rejected.length} 项：${rejected.map(r => `${r.id}(${r.reason})`).join(', ')}`);
      return [];
    }
    const go = await window.app.confirm(
      '部分优化项无法执行',
      `整批预检拦下 ${rejected.length} 项：\n\n${detail}\n\n是否只执行剩下的 ${kept.length} 项？`,
      '只执行可执行项',
      '取消整批'
    );
    if (!go) return null;
    window.app?.log('info', `批量预检拦下 ${rejected.length} 项：${rejected.map(r => `${r.id}(${r.reason})`).join(', ')}`);
    return kept;
  }

  // ==================== 一键全选当前页并依次执行 ====================
  function getCurrentPageOptions() {
    const list = displayList(OPTIONS);   // 与界面所见同一份清单（迁出项不在内）
    // F4b-L01：已优化/灰态项不得进入「全选执行」；与逐项勾选同口径。
    const runnable = list.filter(o => !optimizedIds.has(o.id));
    if (activeCategory === '全部') return runnable;
    return runnable.filter(o => displayGroup(o) === activeCategory);
  }

  function setCardsSelected(sel) {
    // 全选执行时的临时视觉高亮（与部分选择的 .selected 勾选态区分，避免互相覆盖）
    document.querySelectorAll('#optimizerGroups .opt-row').forEach(c => {
      c.classList.toggle('batch-selected', sel);
    });
  }

  let batchRunning = false;
  async function runBatch() {
    if (batchRunning) return;
    // A2-L01：同 runSelected —— 判据后立刻上锁并禁用按钮，二连点不会进第二遍。
    batchRunning = true;
    const btn = batchEntry;
    if (btn) { btn.disabled = true; btn.dataset.orig = btn.innerHTML; btn.innerHTML = '批量执行中…'; }
    try {
      await runBatchLocked();
    } finally {
      batchRemainingIds = null;
      progressToastSuffix = '';
      batchRunning = false;
      if (btn) { btn.disabled = false; btn.innerHTML = btn.dataset.orig; delete btn.dataset.orig; }
    }
  }

  // 锁外的实际批处理体：锁的获取/释放在 runBatch。
  async function runBatchLocked() {
    const entries = getCurrentPageOptions();
    if (!entries.length) {
      window.app?.toast('warning', '当前页面没有可执行的优化项');
      return;
    }
    // 与 runSelected 同一条前置闸：dynamic 项先让用户表态，取消即整批中止
    const paramsByRun = await collectBatchChoices(entries);
    if (!paramsByRun) return;
    const batch = entries;
    // M1（R1-1.8）：整批预检**先于**任何确认弹窗与执行。原先第 5 项失败时前 4 项已落盘，
    // 现在把「哪几项会被拦、为什么」提前告知，用户一次决定。
    //
    // 预检只读、不改系统状态，所以拦下的项不会留下半成品。确认后才执行（用户可以
    // 选择「仍然执行可执行的那部分」——被拦的项会被剔出批次，不会白等）。
    const allowed = await filterByPreflight(batch);
    if (!allowed) { setCardsSelected(false); return; }
    if (!allowed.length) { setCardsSelected(false); return; } // 原因已由 filterByPreflight 给出
    // 全选高亮，提示即将执行的项
    setCardsSelected(true);
    const highCount = allowed.filter(o => o.risk === 'high').length;
    const hazardList = allowed.filter(o => needsHazardConfirm(o));
    const preview = allowed.slice(0, 12).map(o => '· ' + o.title).join('\n') +
      (allowed.length > 12 ? `\n…等共 ${allowed.length} 项` : '');
    // 含高风险项时整批走红色二次确认，警示文案由 dangerHint 结构化渲染
    const ok = await window.app.confirm(
      '批量执行优化',
      `将依次执行当前页全部 ${allowed.length} 项优化（其中高风险 ${highCount} 项）：\n\n${preview}\n\n是否确认执行？`,
      '确认执行',
      '取消',
      (hazardList.length > 0 || highCount > 0) ? {
        danger: true,
        dangerHint: hazardList.length > 0
          ? `其中包含 ${hazardList.length} 项高危安全操作（${hazardList.map(o => o.title).join('、')}），会显著降低系统安全防护。`
          : `包含 ${highCount} 项高风险优化，可能影响系统稳定性。`
      } : {}
    );
    if (!ok) { setCardsSelected(false); return; }

    // 高危项红色二次确认（与「执行所选」链同一裁定：合并成一次，不逐个弹）
    // 逐个弹的害处见 runBatch 处注释：要连点 N 次「仍然执行」，且相邻两框之间
    // focusTrap 的焦点归还会造成视觉上「框闪一下」。这里点名列出，一次表态。
    if (hazardList.length) {
      const detail = hazardList.map(o => {
        const sd = o.securityDegrade;
        const why = (sd && sd.why) || o.desc || '';
        return `· ${o.title}${why ? `（${why.length > 120 ? why.slice(0, 120) + '…' : why}）` : ''}`;
      }).join('\n');
      const go = await window.app.confirmDanger(
        '⚠️ 高危安全操作确认',
        `本页 ${hazardList.length} 项高危优化会显著降低系统安全防护：\n\n${detail}`,
        '仍然执行',
        '取消',
        '此操作可能使系统更容易受到恶意软件或攻击的侵害，请确认已了解风险。'
      );
      if (!go) { setCardsSelected(false); return; }
    }

    // 批次含「禁用 70+ 非必要服务」时：单独弹窗询问是否连商店相关服务一并禁用（一次询问作用于整批）
    let batchIncludeStore = false;
    if (allowed.some(o => o.id === 'tf_svc_bulk')) {
      batchIncludeStore = await confirmIncludeStoreServices();
    }

    // 执行前统一检查系统还原点（未创建/超 5 天弹警示；用户最终拒绝则中止）
    if (!(await ensureRestorePoint())) { setCardsSelected(false); return; }

    let okCount = 0, failCount = 0;
    const failedNames = [];
    const batchOutcomes = [];
    let batchScope = 0, batchScopeCount = 0;
    // F4b-M12：同 runSelected —— 循环之后的 setCardsSelected / clearSelection / renderGroups /
    // toast 都可能抛，锁必须在 finally 里放。
      for (let i = 0; i < allowed.length; i++) {
        const opt = allowed[i];
        // 审查 2026-09-27 M8：同 runSelected——提权中断时据此恢复剩余批次
        batchRemainingIds = allowed.slice(i).map(o => o.id);
        // 进度 Toast 由 runOptionActive 内部创建（同上，消除每项一次白建白毁）
        progressToastSuffix = `${i + 1}/${allowed.length}`;
        try {
          // F4b-L13：includeStore 只是 subitems 参数的旁路开关，不能连它的默认勾选集一起绕开——
          // 与详情弹窗、runSelected 用同一份 batchParams 组装
          const p = opt.id === 'tf_svc_bulk'
            ? Object.assign({ includeStore: !!batchIncludeStore }, batchParams(opt, paramsByRun) || {})
            : batchParams(opt, paramsByRun);
          if (p === null) { failCount++; failedNames.push(opt.title + '（未选定参数）'); continue; }
          const succeeded = await runOptionActive(p, opt);
          batchOutcomes.push(succeeded ? readRunOutcome(lastRunOutcome) : null);
          if (succeeded) {
            okCount++;
            const rank = SCOPE_RANK[String(opt.applyScope || 'none')] || 0;
            if (rank > batchScope) { batchScope = rank; batchScopeCount = 1; }
            else if (rank === batchScope && rank > 0) batchScopeCount++;
          }
          else { failCount++; failedNames.push(opt.title); }
        } catch (e) {
          failCount++; failedNames.push(opt.title);
        }
      }
      setCardsSelected(false);
      clearSelection();
      renderGroups(OPTIONS); // 刷新已优化灰态
      const batchSummary = summarizeRunOutcomes(batchOutcomes,
        okCount === allowed.length ? 'success' : 'warning', allowed.length,
        okCount, failCount, failedNames, '批量执行完成');
      window.app?.toast(batchSummary.type, batchSummary.message);
      logOptimizerEvent(batchSummary.type === 'error' ? 'error' : batchSummary.type === 'success' ? 'info' : 'warn',
        'optimizer.batch.summary', batchSummary.message, batchSummary.reasonCode);
      // 与 runSelected 同一口径：两条批量入口都只提示一次，漏一条会让「一键全选」比手勾更没有提示
      if (batchScope > 0 && batchScopeCount > 0) {
        window.app?.toast(batchScope >= SCOPE_RANK.reboot ? 'info' : 'success', scopeAdviceText(batchScope, batchScopeCount), 9000);
        window.app?.log('info', `优化批次生效粒度：${batchScope >= SCOPE_RANK.reboot ? '需重启电脑' : '建议重启资源管理器'}（${batchScopeCount} 项）`);
      }
  }

  // ==================== 初始化 ====================
  // C2（2026-09-14 重复点审查）：按系统盘介质显隐预读相关选项 ——
  //   SSD 隐藏「加快预读能力改善速度」(perf_prefetcher_fast)：SSD 上 Prefetch 收益低，不该再开预读；
  //   HDD 隐藏「关闭预读」(prefetch_off)：HDD 依赖预读，关掉反而变慢。
  //   探测失败或介质未知 → 两边都不隐藏，绝不因探测失败藏掉用户要用的选项。
  const HIDE_ON_SSD = ['perf_prefetcher_fast'];
  // 优化中心目录里当前没有「关闭预读」项（历史上曾引用的 prefetch_off 已不在 OPTIONS 中），
  // 因此 HDD 侧在优化中心无项可隐藏 —— HDD 的预读差异体现在磁盘清理的 Prefetch 条目上。
  // 将来若新增「关闭预读」项，把其 id 填进这个数组即可。
  const HIDE_ON_HDD = [];
  let diskType = null;       // { media, busType, isSsd, known, detector } | null
  function filterByDiskType(list) {
    if (!diskType || !diskType.known) return list;
    const drop = new Set(diskType.isSsd ? HIDE_ON_SSD : HIDE_ON_HDD);
    return list.filter(o => !drop.has(o.id));
  }

  function init() {
    if (window.api?.optimizer) {
      // 磁盘介质探测与目录拉取并行；探测失败不阻塞清单渲染
      const pDisk = window.api.system?.diskType
        ? window.api.system.diskType().then(r => (r && r.success ? r.data : null)).catch(() => null)
        : Promise.resolve(null);
      // E7：先取分类侧表，再取目录 —— 渲染要用分组口径决定每项归到哪个看板。
      // 三条并行取（互不依赖），侧表失败不阻塞目录渲染（走 GROUP_FALLBACK 兜底）。
      // 外加 C3：永劫专项面板侧表（独立并行拉，失败不阻塞目录）。
      Promise.all([pDisk, window.api.optimizer.list(), window.api.optimizer.listGroups(),
                   Promise.resolve(window.api.optimizer.naraPanel?.()).catch((e) => {
                     NARA_PANEL_DEGRADED = (e && e.message) || '读取失败';
                     window.app?.log?.('warn', '永劫专项侧表读取失败：' + NARA_PANEL_DEGRADED);
                     return null;
                   }),
                   Promise.resolve(window.api.optimizer.privacyPanel?.()).catch((e) => {
                     PRIVACY_PANEL_DEGRADED = (e && e.message) || '读取失败';
                     window.app?.log?.('warn', '隐私自护侧表读取失败：' + PRIVACY_PANEL_DEGRADED);
                     return null;
                   })])
        .then(([dt, res, gs, np, pp]) => {
        diskType = dt;
        // E7：分类两层结构。失败/形状不对时保留 GROUP_FALLBACK（applyGroupSidecar 内部已判）
        if (gs && gs.success) applyGroupSidecar(gs.data);
        else if (gs && gs.success === false) {
          window.app?.log?.('warn', '分类侧表不可用，已回落到默认分组：' + (gs.message || '未知原因'));
        }
        // C3：永劫专项面板侧表。失败/null 时 NARA_PANEL 保持 null，但失败原因要留在
        // 入口卡上（A1-L04）：隐藏集合为空 ⇒ 成员回主列表，这个后果必须说给用户。
        if (np && np.success && np.data) NARA_PANEL = np.data;
        else if (np && np.success === false) {
          NARA_PANEL_DEGRADED = np.message || '侧表验签未通过';
          window.app?.log?.('warn', '永劫专项侧表不可用：' + NARA_PANEL_DEGRADED);
        }
        // 2026-10-11：隐私自护面板侧表（同上）
        if (pp && pp.success && pp.data) PRIVACY_PANEL = pp.data;
        else if (pp && pp.success === false) {
          PRIVACY_PANEL_DEGRADED = pp.message || '侧表验签未通过';
          window.app?.log?.('warn', '隐私自护侧表不可用：' + PRIVACY_PANEL_DEGRADED);
        }
        // F4b-M02：入口按钮与看板点击的监听绑定**不依赖**目录数据分支——原实现把
        // bindEvents 埋进 success 分支且无 else，目录读取失败（验签失败按空目录返回、
        // IPC reject 等）时页面空白、所有按钮零监听，点了毫无反应且零报错。
        bindEvents();
        if (res && res.success && Array.isArray(res.data)) {
          const optsAll = filterByDiskType(res.data);
          ALL_OPTIONS = optsAll;
          let opts = optsAll;
          // hiddenFromOptimizer 过滤 — 面板与优化中心互斥展示；永劫/隐私两个侧表的隐藏
          // 集合取**并集**（两份侧表互不重复，任一份加载失败只是那份的成员回到主列表）。
          const hiddenIds = new Set([
            ...(NARA_PANEL?.hiddenFromOptimizer || []),
            ...(PRIVACY_PANEL?.hiddenFromOptimizer || []),
          ]);
          if (hiddenIds.size) opts = opts.filter(o => !hiddenIds.has(o.id));
          OPTIONS = opts;
          activeCategory = getSavedCategory();
          // F4b-M02：目录就绪即解除「不可用」态，否则一次失败会让后续渲染永远停在失败文案
          catalogUnavailable = false;
          // 审查 v3：本地执行记录必须在渲染之前载入，否则首屏会短暂显示「未优化」，
          // 用户在这一瞬勾选并重复执行——正是本次要防的形态。
          loadAppliedLocal();
          renderCatNav();
          setCategory(activeCategory);
          // 安全托底：异步批量检测注册表项是否已优化（不阻塞首屏，结果回来后增量灰化）
          startOptimizedCheck();
          // v2.6.0（P0-1）：启动扫描已应用记账 + 未完成还原横幅 + 退役迁移结果回报
          loadStateOverview();
          // 审查 2026-09-27 M8：恢复上次因提权重启中断的批量勾选
          restorePendingBatch();
        } else {
          // F4b-M02：目录读取失败/形状不符是三态之一，显式报错 + 失败态降级文案，
          // 不再落进「需在应用内运行」的浏览器预览归因（与 netcheck 的三态口径同款）。
          window.app?.toast?.('error', '优化目录读取失败：' + ((res && res.message) || '无回执'));
          window.app?.log?.('error', '优化目录读取失败：' + ((res && res.message) || '无回执'));
          renderFallback('优化目录未能读取');
        }
      }).catch((e) => {
        // F4b-M02：分支内任一处抛错不再伪装成「浏览器预览模式」——归因如实落日志。
        window.app?.log?.('error', '优化中心初始化异常: ' + ((e && e.message) || e));
        renderFallback('页面初始化异常');
      });
      window.app?.trackSubscription?.(window.api.optimizer.onProgress((event) => {
        const next = map_progress(progressState, event);
        if (next === progressState) return;
        progressState = next;
        setProgressToastProgress(next.percent);
      }));
    } else {
      renderFallback();
    }

    const checkAdmin = () => {
      const st = window.app?.getState?.();
      if (!st) return;
      if (st.isAdmin === false) showAdminWarning();
      else if (st.isAdmin === true && document.getElementById('btnOptimizerElevate')) {
        document.getElementById('btnOptimizerElevate').style.display = 'none';
        const b = document.getElementById('optimizerBanner'); if (b) b.style.display = 'none';
      }
    };
    setTimeout(checkAdmin, 400);
    setTimeout(checkAdmin, 1200);
    // v3.2.0：弹窗 Esc 关闭已由 modal.js 工厂统一接管，无需模块自绑 keydown
  }

  function showAdminWarning() {
    const btn = document.getElementById('btnOptimizerElevate');
    const banner = document.getElementById('optimizerBanner');
    if (btn) btn.style.display = '';
    if (banner) {
      banner.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor"><path d="M12 2L1 21h22L12 2zm1 15h-2v-2h2v2zm0-4h-2v-4h2v4z"/></svg>' +
        '<span>当前不是管理员权限：注册表(HKLM)与系统服务等选项将无法生效。建议点击右上角「提升权限」以管理员身份重启。</span>';
      banner.style.display = 'flex';
    }
  }

  function renderFallback(reason) {
    // F4b-M02：reason 非空 = 目录读取失败/初始化异常，必须与「浏览器预览模式」的
    // 降级文案区分开——把失败归因成预览模式会误导用户去怀疑运行环境而不是查日志。
    // 两者都是「目录不可用」：置位后 setCategory 不再改写这块文案（见上方同名变量注释）。
    catalogUnavailable = true;
    renderCatNav(); // 预览/降级模式下也渲染分类栏，保持布局一致
    const root = document.getElementById('optimizerGroups');
    if (!root) return;
    if (reason) {
      root.innerHTML = window.emptyState
        ? window.emptyState({ icon: 'search', title: '优化中心加载失败', desc: reason + '。请重启应用重试；若持续失败请到「日志」页排查。' })
        : `<div class="empty-state"><p>${escapeHtml(reason)}，优化中心未能加载，请重启应用重试。</p></div>`;
      return;
    }
    root.innerHTML = window.emptyState
      ? window.emptyState({ icon: 'search', title: '优化选项需在应用内运行', desc: '当前为浏览器预览模式，请在 Trim 桌面应用内打开「电脑优化中心」使用全部功能' })
      : `<div class="empty-state"><p>当前为浏览器预览模式，优化选项需在 Electron 应用内运行。</p></div>`;
  }

  function bindEvents() {
    const root = document.getElementById('optimizerGroups');
    if (!root) return;

    // P3-1（可达性）：看板行勾选框键盘激活（Space/Enter ⇒ 合成 click，走同一 toggleSelect）
    window.ds?.bindCheckboxKeys?.(root, '.checkbox[data-check]');

    // F4b-M01：看板行 role="button" 的键盘等价。同样合成一次**真实 click**，复用下面的
    // click 委托（不另写第二套激活逻辑）；Space 必须 preventDefault，否则页面跟着滚动。
    // 焦点在行内勾选框时交回 bindCheckboxKeys 处理（它已 preventDefault 并切换勾选），
    // 否则一次按键会既切换勾选又弹窗。
    root.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      if (e.target.closest('.checkbox[data-check], button')) return;
      const row = e.target.closest('.opt-row');
      if (!row) return;
      e.preventDefault();
      row.click();
    });

    // 看板行点击打开弹窗；点击勾选框仅切换选择状态；列底「全选本类」批量勾选；
    // 已优化（灰态）行点击 → 弹「是否还原此项优化？」确认
    root.addEventListener('click', guardAsync('优化看板点击', async (e) => {
      const check = e.target.closest('.checkbox[data-check]');
      if (check) {
        e.stopPropagation();
        const id = check.dataset.check;
        if (id) toggleSelect(id);
        return;
      }
      const selAll = e.target.closest('.opt-col-selectall');
      if (selAll) {
        const group = selAll.dataset.selectallGroup;
        // 用 displayList：与列表所见同一口径，迁出项不会被「全选本类」勾上
        const ids = displayList(OPTIONS).filter(o => displayGroup(o) === group && !optimizedIds.has(o.id)).map(o => o.id);
        ids.forEach(id => selectedIds.add(id));
        renderGroups(OPTIONS);
        window.app?.toast('info', `已全选「${group}」${ids.length} 项，可点击「执行所选优化」批量执行`);
        return;
      }
      // 「更多调优项」→ 打开应用内「外设优化」弹窗（随本页一起注入的 scripts/peripheral.js）
      const moreBtn = e.target.closest('.opt-col-more');
      if (moreBtn) {
        if (window.peripheral?.open) {
          window.peripheral.open();
        } else {
          window.app?.toast?.('error', '外设优化组件未加载，请稍后重试');
        }
        return;
      }
      const row = e.target.closest('.opt-row');
      if (!row) return;
      const id = row.dataset.id;
      const o = findEntry(id);
      if (!o) return;
      if (optimizedIds.has(o.id)) {
        // 安全兜底：已生效项点击 → 打开详情弹窗（按钮为「立即恢复」，见 openModal）
        openModal(o);
        return;
      }
      openModal(o);
    }));

    // v3.2.0：弹窗按钮（立即执行/恢复/还原/AI）绑定已随 openModal 实例化，init 不再预绑
    // （还原入口 restoreOption 仍为模块级，弹窗与 stale 横幅共用，见文件上方定义）

    const elevateBtn = document.getElementById('btnOptimizerElevate');
    if (elevateBtn) {
      elevateBtn.addEventListener('click', guardAsync('提权', async () => {
        const ok = await window.app.requestElevation('优化电脑部分选项需要管理员权限才能修改系统注册表与服务。');
        if (!ok) window.app.toast('info', '已取消提权，仅可执行无需提升权限的选项');
      }));
    }

    // 审查 v2-M22（v1 L13 点名的 optimizer 开窗/执行入口）：runBatch/runSelected 是 async，
    // 循环体内部虽有 try/catch，但**循环之前**的 confirmDanger / ensureRestorePoint 一旦 reject
    // 就是浮动 Promise —— 表现为「点批量执行毫无反应」，日志里也查不到。统一在此收口。
    // F4b-M03：两个「执行所选」入口统一套 guardAsync（与本文件其余 async 处理器同口径）。
    // 保留预览模式前置；确认链 reject 时 guardAsync 负责 toast + 日志，批量锁由各自 finally 放。
    const guardBatch = (label, fn) => guardAsync(label, () => {
      if (!window.api?.optimizer) { window.app?.toast('warning', '当前为预览模式，无法执行优化'); return; }
      return fn();
    });

    const selectedBtn = document.getElementById('btnOptimizerSelected');
    if (selectedBtn) {
      selectedBtn.disabled = true;
      selectedBtn.addEventListener('click', guardBatch('执行所选', runSelected));
    }
    // 分类切换时保留勾选状态（跨分类勾选允许执行所选）
    updateSelectedButtonState();
  }

  // executeOption / pauseDaysFrom / dateInputValue / WU_PAUSE_MAX_DAYS：供「Windows设置」页的
  // 「Windows 更新」三卡使用（syspanel.js 同页注入、排在本文件之后加载）。
  // 上限常量与暂停天数计算只此一份 —— syspanel 的日期弹窗不许另写第二份 35。
  window.optimizer = { init, setCategory, executeOption, pauseDaysFrom, dateInputValue, WU_PAUSE_MAX_DAYS };
})();
