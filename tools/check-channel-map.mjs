// check-channel-map.mjs —— IPC 通道映射一致性门禁（D2，Phase 1 起生效）
//
// 迁移方案 D2 的硬要求：**映射表键集合必须等于 preload.js 的通道集合**，
// 且新增通道必须同表登记，防止「Rust 有了、前端没接」或反向的静默断裂
// （R18：迁移通道总数以 node tools/check-channel-map.mjs --strict 现算为准，
// 任一漏迁表现为按钮没反应而非报错，最难发现）。
//
// 五组断言：
//   A. preload 的 invoke 通道集合 == tauri-api.js 的 CHANNEL_MAP 键集合
//   B. preload 的 send 通道集合 == SEND_MAP 键 ∪ 窗口插件桥接通道 ∪ app:first-paint 直连
//   C. 已登记且已在 Rust 注册的命令，名字必须一一对应（snake_case 且无重复映射）
//   D. lib.rs 中每个 #[tauri::command] 函数（探针除外）都必须被映射表引用
//      ——这是本门禁最有价值的一条：抓 Rust 侧写完却忘了接前端的裂缝
//   D4. 反向的第二层：映射到的命令还得**真有渲染层调用点**（审查 v2-M15）。
//       D1~D3 只保证「三张表互相对得上」，对「表里有、没人调」是瞎的 ——
//       settings:save 就是这么带着整段密钥/内网 URL 校验逻辑零调用方存活至今。
//   G. 应用自建 ACL 清单（src-tauri/permissions/）存在时：注册集必须 ⊆ capabilities
//      引用到的应用权限允许集 —— 否则 generate_handler! 会在构建期静默裁掉命令（R8-L07）。
//      该目录不存在时打 ⊘ SKIP 并声明本节未校验（不打 ✓ 冒充通过）。
//
// 迁移已满额：默认严格检查；只有显式 `--allow-pending` 才保留旧统计档，
// 避免「删掉一条 Rust 命令但 CHANNEL_MAP 还在」被当成普通统计放行。
//
// 用法：node tools/check-channel-map.mjs [--allow-pending]
//   --allow-pending：临时保留未迁移通道统计档（默认严格，不得用于必跑门禁）

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';

import { ORIGIN, REPO_ROOT } from './ps-origin.mjs';
import { walkRs, walkFiles } from './lib/fs-walk.mjs';
import { blankNonCode, splitFunctions } from './lib/src-scan.mjs';
import { checkZones } from './gen-command-manifest.mjs';

const STRICT = !process.argv.includes('--allow-pending');
const TAURI_ROOT = REPO_ROOT;

// 通道契约基线：读**仓库内**的上游快照（审查 K2）。原先这里是硬编码的本机源仓库绝对路径，
// 干净克隆上加载即抛；快照与活源仓库是否已漂，由 tools/check-origin-drift.mjs 复核。
const preload = readFileSync(join(ORIGIN, 'preload.js'), 'utf8');
const adapter = readFileSync(join(TAURI_ROOT, 'src', 'scripts', 'tauri-api.js'), 'utf8');
const libRs = readFileSync(join(TAURI_ROOT, 'src-tauri', 'src', 'lib.rs'), 'utf8');

// 窗口插件桥接的 send 通道（不经过 sendChannel，走 plugin:window|*）
const WINDOW_BRIDGED = ['window:minimize', 'window:maximize', 'window:close'];
// 直连命令的生命周期通道（send 语义，但走专用命令而非映射表）
const DIRECT = ['app:first-paint'];
/** DIRECT 对应的 Rust 命令名（D1 断言要看命令名而非通道名） */
const DIRECT_COMMANDS = ['app_first_paint'];
/** 不面向渲染层契约的排障探针（D1 要豁免，否则会误报「Rust 有了、前端没接」）。
 *  Phase 0 的 spike_ping / spike_apply_material 已连命令带注册一并删除（CDP 退役后
 *  探针无主，且其渲染层入口 raw: invokeCore 会绕过 window.api 白名单直调任意命令）。
 *  debug_data_dirs 保留：数据目录/搬迁/写入探针仍是排障必需。 */
const PROBES = ['debug_data_dirs'];

/**
 * 上游 preload.js 里声明、但**本仓库已刻意摘除**的通道（A 组断言要豁免）。
 *
 * 判据：上游基线 `vendor/upstream-js/preload.js` 是只读快照（AGENTS.md §5.12），
 * 改它等于改契约锚点；而 Tauri 轨确实不再需要这条通道时，就在这里登记「已退役」，
 * 与 `DIRECT` 同类 —— 都是「preload 有、映射表没有」的合法形态。
 * 每条必须写明退役理由与日期，否则这条豁免会变成随意删通道的后门。
 */
const RETIRED = {
  // 2026-11-16（用户裁定）：第二层「阻止开机自启」（改服务启动类型 / 删计划任务 / 清 Run 项）
  // 持久且不可还原、副作用过大，整链退役；开机自启改由独立 run 任务处理。
  'memory:stubborn-block': '2026-11-16（用户裁定）：改服务启动类型 / 删计划任务 / 清 Run 项属持久且不可还原，副作用过大；开机自启改由独立 run 任务处理，命令 + 注册 + CHANNEL_MAP + api 包装 + 前端按钮整链退役',
  // 2026-10-13（用户裁定）：图片预览从「独立子窗 + base64 dataURL」改「主窗内嵌 LiteBox +
  // asset 协议磁盘直连」，preview 子窗整链退役（根因：on_page_load(Finished) 立即 emit
  // preview:data，前端异步 listen 几乎必然晚于 emit → 事件丢失，子窗恒停「正在加载图片…」）。
  'fileclean:read-image': '2026-10-13：preview 子窗退役后 dataURL 读图通道失去唯一消费方，图片改 asset 协议（cleanup:allow-preview-assets 按需放行）',
  'preview:open-window': '2026-10-13：preview 子窗整链退役，图片预览改主窗内嵌 LiteBox',
  'preview:close-window': '2026-10-13：同上（灯箱关闭走 dialog.close()，无需关窗命令）',
  'preview:image-deleted': '2026-10-13：同上（删除同步改主窗内联完成，不再跨窗发事件）',
  'overview:checkup': '2026-10-12（用户裁定）：首页「体检结论」区块全链路退役——命令 overview_checkup + lib.rs 注册 + CHANNEL_MAP + api 包装 + 前端区块与样式同撤；引擎侧 overview_checkup() 与蓝屏码库子系统（bsod.rs / bugcheck-codes.source.mjs / gen / data json / check-bugcheck-codes 三门禁）一并拆除',
  'settings:save': 'v2-F4（2026-09-26）：零调用方 + 无 UI 面 + 写入面在 models:save，整链摘除',
  'pwsh:prepare': 'v2-M15/B11（2026-09-26）：D4 孤儿，且 Tauri 轨无内置运行时可准备，与 pwsh:status 完全重复',
  'pwsh:status': 'v2-R1（2026-10-01）：右键图标改原生 ExtractIconExW 后，PS7 候选链与 pwshruntime.rs 整条退役，本应用不再启动 pwsh.exe',
  'cleanup:update-rules': '2026-10-06（用户裁定）：规则库在线更新全链路退役，规则只随包体更新；cleanup 域 rules_update.rs 整文件删除',
  'cleanup:check-rules-version': '2026-10-06（用户裁定）：同上，检测链随更新链一并退役（版本徽标 UI 同撤）',
  'cleanup:retry-failed-delete': '2026-10-12（用户裁定）：回收站重试链整链退役——清理固定全量永久删（回收站例外移除）后唯一喂给源消失；命令 + 注册 + CHANNEL_MAP + api 包装 + 前端引导同撤',
  'uninstall:check-residue-version': '2026-10-06（用户裁定）：残留规则库在线更新全链路退役（更新源枚举与网络校验一并删除，装载侧保留）',
  'uninstall:update-residue-rules': '2026-10-06（用户裁定）：同上；防回滚水位线写侧同撤，读侧保留',
  // 2026-10-07（用户裁定）：机-wide 扫描整条退役 —— 残留副窗只展示「该应用」的服务 / 驱动 /
  // 注册表 / 文件四类残留，四条机-wide 通道连同 Rust 命令、lib.rs 注册、CHANNEL_MAP、
  // window.api 包装与门禁登记一并摘除（深扫器模块保留为内部代码，不再有界面/命令）。
  'uninstall:dead-scan': '2026-10-07（用户裁定）：失效残留全机扫描整条退役',
  'uninstall:orphan-scan': '2026-10-07（用户裁定）：卸载遗留（所有权档案）扫描整条退役',
  'uninstall:orphan-ignore': '2026-10-07（用户裁定）：卸载遗留忽略清单随该链一并退役',
  'uninstall:residue-deep-scan': '2026-10-07（用户裁定）：七个深扫器只读报告整条退役（模块保留为内部代码）',
  // D4 基线清零（2026-09-28，用户拍板「零引用功能全部清除」）：六条孤儿整链摘除
  // （命令 fn + lib.rs 注册 + CHANNEL_MAP + api 包装器一并删除；shutdown:begin/complete
  // 保留为刻意登记的扩展点，见 D4_ORPHANS）
  'app:get-theme': 'D4 清零（2026-09-28）：主题只走本地 theme.js，零调用方整链摘除',
  'window:update-overlay': 'D4 清零（2026-09-28）：自绘标题栏改由 CSS/body.win-maximized 承担，no-op 命令已无意义',
  'netspeed:ping': 'D4 清零（2026-09-28）：零调用方，netcheck 域已覆盖连通性探测，整链摘除',
  'netspeed:throughput': 'D4 清零（2026-09-28）：同上（回环吞吐测速无 UI 面）',
  'elevate:status': 'D4 清零（2026-09-28）：提权状态走事件 elevate:notice，状态查询零调用方',
  'paths:validate': 'D4 清零（2026-09-28）：纯死通道（Rust 侧亦无内部调用，v2-F19 订正过错误理由）',
  // J3（2026-09-29）D4 基线清零：两条 shutdown 通道整链摘除（命令体 + lib.rs 注册 +
  // SEND_MAP + api 包装器一并删除），理由见 D4_ORPHANS 注释。
  'shutdown:begin': 'J3 清零（2026-09-29）：空函数 no-op，零调用方；关闭编排在主进程 RunEvent::Exit',
  'shutdown:complete': 'J3 清零（2026-09-29）：渲染层零调用，且 readonly 档可 app.exit(0) 是多余退出面',
  'optimizer:set-favorite': 'E10 收藏下线（2026-10-03）：用户裁定删优化列表星标（无消费场景且挤压排版），写侧函数 + 命令 + 通道整链摘除',
  'optimizer:prefs': 'E10 偏好读侧下线（2026-10-03）：唯一消费方是收藏星标（读 favorites），星标摘除后本通道零调用方；recent 由 touch-recent 单向写入、暂不读出',
  'updater:set-mirror': '2026-10-06（用户裁定）：「更新线路」选择整链退役，顺序固化 AtomGit 国内源优先、GitHub 兜底（updater.rs FEEDS），不再暴露线路偏好；命令 + 注册 + UI 同撤',
  'updater:get-mirror': '2026-10-06（用户裁定）：同上 set-mirror，偏好读取面随下拉一并摘除',
  // 2026-10-07：外设优化由独立子窗改为**主窗应用内弹窗**（src/scripts/peripheral.js 走
  // window.modal.create），label `peripheral` 退役 —— 开窗/关窗两条通道随子窗一并摘除，
  // 保留的 peripheral:query/apply/restore-backup 三条改由主窗调用。
  'peripheral:open-window': '2026-10-07（用户裁定）：外设优化改应用内弹窗，子窗与开窗命令整链退役',
  'peripheral:close-window': '2026-10-07（用户裁定）：同上，弹窗用 ctrl.close() 关闭，不再需要子窗关窗通道',
  // 2026-10-07（用户裁定）：「右键菜单动作」副窗与「菜单形态 / 屏蔽表」两个入口全线退役 ——
  // 副窗（label actions）与六条 actions 通道、contextmenu:win11-classic / blocked-list 连同
  // Rust 命令、lib.rs 注册、CHANNEL_MAP、window.api 包装、capabilities 与门禁登记一并摘除；
  // 写侧用过的 HKCU\Software\Classes 窄口子（protect::trim_shell_key_narrow_deny）同步退役。
  'actions:open-window': '2026-10-07（用户裁定）：右键菜单动作副窗整链退役（主窗入口按钮同撤）',
  'actions:close-window': '2026-10-07（用户裁定）：同上，副窗 label actions 退役',
  'actions:list': '2026-10-07（用户裁定）：同上',
  'actions:apply': '2026-10-07（用户裁定）：同上；写侧 TRIM.* 窄口子同步退役',
  'actions:remove': '2026-10-07（用户裁定）：同上',
  'actions:run-script': '2026-10-07（用户裁定）：同上；pwsh 调用点门禁登记一并摘除',
  'contextmenu:win11-classic': '2026-10-07（用户裁定）：「菜单形态」开关整条退役（卡片 + 命令 + 原生实现同撤）',
  'contextmenu:blocked-list': '2026-10-07（用户裁定）：「已屏蔽的 Shell 扩展」卡片整条退役（命令 + 原生实现同撤）',
  // 2026-10-09（用户裁定 D3）：右键菜单「删除/备份/恢复」整链退役——命令（contextmenu_backup/
  // remove/restore）+ 原生实现（cm_backup/cm_remove/cm_restore）+ 桥接 + 前端入口 + 档位/门禁登记
  // 一并摘除；页面只保留启停（toggle）。桌面既有「右键菜单备份_*」目录不动、无程序入口。
  'contextmenu:backup': '2026-10-09（用户裁定 D3）：删除/备份/恢复整链退役（启停保留）',
  'contextmenu:remove': '2026-10-09（用户裁定 D3）：同上',
  'contextmenu:restore': '2026-10-09（用户裁定 D3）：同上',
  // 2026-11-21（表面实色化方案 v1.6，小旭拍板整链退役）：表面全部实色后材质档与磨砂
  // 成了「无效果」的设置项，设置页卡片/总开关与 pathbinding-material.js 控制器同撤；
  // 前端零调用后 D4 棘轮不允许孤儿，三条读写通道 + 广播订阅整链摘除（命令 fn + lib.rs
  // 注册 + CHANNEL_MAP + api 包装 + manifest + 本表登记）。原生 DWM 应用链
  // （apply_material_outcome / 电池降级 / 启动应用）保留，深度退役留下一版。
  'appearance:get-material': '2026-11-21（表面实色化 v1.6）：材质 UI 整链退役后零调用方，读侧随写侧一并摘除',
  'appearance:set-material': '2026-11-21（表面实色化 v1.6）：材质卡与总开关退役，写侧应用链失去唯一驱动',
  'appearance:set-material-enabled': '2026-11-21（表面实色化 v1.6）：同上，材质总开关退役',
};

/**
 * Tauri 轨**正向新增**通道（上游 Electron preload.js 快照里没有的）。
 * 上游快照是只读契约锚点（AGENTS §5.12），不回填；Tauri 时代新增能力在这里登记，
 * 每条写明来源批次与理由。与 RETIRED 对称的反向豁免：不登记会被 A 组断言当
 * 「map 独有」判红；通道摘除后此处的残留条目同样判红（防豁免清单腐化）。
 */
const TAURI_ADDED = {
  // 子窗窄出口（2026-10-22 目检批用户裁定）：上游 Electron 的模型子窗用
  // `shell.openExternal(url)` 直连，渲染层能把任意地址交给系统浏览器；这里反过来只收
  // 白名单 key，地址真源在 commands/app.rs 的 DOC_LINKS 表，故不登记 app:open-external 的复用。
  'app:open-doc': '2026-10-22（目检会话）：模型子窗「API 文档」入口——渲染层只传白名单 key，URL 由 Rust 常量表给出（readonly 档：调用方就是子窗，主窗无入口）',
  // CDP 远程调试开关（2026-10-22 用户点名）：上游 Electron 轨的调试口是主进程自己的
  // `--inspect`/webPreferences，渲染层从来没有「查询/设置远程调试」这类通道，故在此登记。
  'settings:cdp-state': '2026-10-22（目检会话）：读 CDP 远程调试三态——本进程是否真暴露端口 / 下次启动的意图 / 是否需要重启。WebView2 的 --remote-debugging-port 只能在浏览器进程创建前定下，运行中改不了，所以不能只回一个布尔（主窗档）',
  'settings:cdp-set': '2026-10-22（目检会话）：写 CDP 手动档偏好（dev 默认开、正式默认关，用户可覆盖）。只改「下次启动的意图」，回执如实带 requiresRestart；偏好落独立明文小文件而非 settings.json，因为读取点在 Builder 之前、不能等解密链（主窗档）',
  'cleanup:scan-cancel': '2026-11-02（用户裁定）：清理页「扫描大小」在扫描中变为「停止扫描」——协作式取消位，引擎在条目边界返回；回执带 cancelled:true 并保留已扫结果（主窗档）',
  'cleanup:backup-purge': '2026-11-12（用户点名）：备份还原页「清除备份」——勾选的备份项移入系统回收站（只作用于当前数据目录，老根只读）；上游 Electron 轨没有备份删除面（主窗档）',
  // F4a2-M01（P1-W3 Phase2d）：外观域真源从 localStorage 迁到后端 appearance.json 的读回/写入通道。
  // 刻意**不**复用 settings:set-pref：那条的值闸是「必须是布尔」，外观键是颜色串 / 数值 / 开关的
  // 混合形状，靠一条布尔闸要么放宽它（等于拆掉「不能借体积闸灌任意形状」）、要么塞不进。
  'appearance:get-prefs': 'F4a2-M01（2026-10-22，P1-W3）：外观域（强调色/背景图/雾化/壁纸轮换）真源迁到 appearance.json 后的类型化读回通道（主窗档）。上游 Electron 的外观只存渲染层 localStorage，没有后端读回接口',
  'appearance:set-pref': 'F4a2-M01（2026-10-22，P1-W3）：同上写入通道；与 settings:set-pref 刻意分条——后者值闸只认布尔，本条按键各自声明形状与范围，非法值当场拒且拒因点名键（主窗档）',
  'startup:open-source': '2026-10-13：B-6 增强——点「位置」同时打开软件所在文件夹与登记来源（注册表项写 regedit LastKey 后拉起；计划任务项定位 System32\Tasks 落盘文件）',  'cleanup:allow-preview-assets': '2026-10-13：图片预览改主窗内嵌 LiteBox 后的 asset 按需放行命令（把本次预览的那组图加进 asset scope，替代退役的 fileclean:read-image dataURL 通道）',  'updater:completion': 'S3（2026-10-05）：新版本实例首领取一次「更新已完成」标记（读后即删，主窗档）。上游 Electron 的 ready-to-install 提示由主进程弹，没有渲染层查询接口',
  'uninstall:modify': 'P1-D6（2026-10-01）：修改/修复入口，执行 ModifyPath（主窗档）',
  'uninstall:report-list': 'U-6（2026-09-28）：批次报告列表（上游只写报告无查看面）',
  'uninstall:report-get': 'U-6（2026-09-28）：批次报告明细读取（同上）',
  'uninstall:dir-size': 'B6（2026-09-29）：EstimatedSize 缺失时的安装目录体积兜底估算（上游无此能力）',
  'realtime:report-get': 'v2-L4P-35（2026-10-02）：网速报告列表瘦身后按需取单份明细（上游无此能力）',
  'uninstall:appx-logo': 'U-3（2026-09-28）：Appx Logo 懒加载（上游无此能力）',
  'cleanup:reg-backup-list': 'C-4（2026-09-28）：注册表备份列表（上游只写备份无还原面）',
  'cleanup:reg-backup-restore': 'C-4（2026-09-28）：注册表备份还原（reg import，主窗档）',
  'uninstall:batch-list': 'H1（2026-09-29）：卸载还原包列表（上游只有 .reg 备份，无内容级还原包）',
  'uninstall:batch-restore': 'H1（2026-09-29）：整批还原文件内容（往磁盘写，主窗档）',
  'cleanup:file-backup-list': 'C-4（2026-09-28）：永久删批次文件备份清单（2026-09-28 拍板补删前备份）',
  // B1-批（2026-11-13）：旧单条 cleanup:file-backup-restore 整链摘除（D4 零调用方棘轮），
  // 批量版整批只解析一次清单（O(批次×清单) → O(清单)），逐条隔离语义不变（F4a1-L15）。
  'cleanup:file-backup-restore-batch': 'B1-批（2026-11-13）：文件备份整批还原（主窗档；替代旧单条 restore）',
  'uninstall:reg-backup-list': 'D1/M5（2026-09-28）：卸载域注册表备份列表（此前备份只写不读）',
  'uninstall:reg-backup-restore': 'D1/M5（2026-09-28）：单个备份 reg import 还原（主窗档 + 危险确认）',
  'syspanel:power-plan-get': 'P2 §3.6（2026-10-03）：电源方案读侧（RAINZ 对标系统面板）',
  'syspanel:power-plan-apply': 'P2 §3.6（2026-10-03）：电源方案三档切换 + 400ms 回读校验（主窗档，白名单 GUID）',
  'syspanel:power-settings-dump': 'v5 P0（2026-10-15）：逐设置 dump（子组/设置/AC-DC/范围/可见性；主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-plan-duplicate': 'v5 P0（2026-10-15）：克隆电源计划（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-plan-rename': 'v5 P0（2026-10-15）：重命名电源计划 + 回读（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-plan-delete': 'v5 P0（2026-10-15）：删除电源计划 + 三道闸 + 回读（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-plan-import': 'v5 P0（2026-10-15）：导入 .powrplan 后重新枚举校验（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-plan-export': 'v5 P0（2026-10-15）：导出 .powrplan，唯一破例走 powercfg.exe（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-settings-unlock': 'v5 P0（2026-10-15）：编辑会话解锁属性并保存原始快照（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-settings-apply': 'v5 P0（2026-10-15）：批次写入 AC/DC 值 + 回读（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-settings-revert': 'v5 P0（2026-10-15）：按后端会话快照恢复属性（主窗档，编辑器 UI 在 P1 接线）',
  'syspanel:power-settings-open-regedit': 'v5 P2（2026-10-15）：在注册表中查看该设置（写 regedit LastKey 后拉起，复用 systembin::open_regedit_at；主窗档）',
  'syspanel:power-settings-compare': 'v5 P2（2026-10-15）：单设置跨方案数值对照（只读，详情区对照块；主窗档）',
  'syspanel:power-ultimate-enable': 'G-04（2026-10-16 裁定）：开启卓越性能（已存在则激活、不存在则先克隆内置模板再激活 + 回读；主窗档，电源卡工具区）',
  'syspanel:power-hide-high-performance': 'G-04（2026-10-16 裁定）：隐藏高性能（导出 .powrplan 备份 → 专用删除 → 回读；主窗档 + 高危确认）',
  'syspanel:power-restore-high-performance': 'G-04（2026-10-16 裁定）：还原高性能（按 power-ops.json 记录的备份导入，GUID 由系统重新分配；主窗档）',
  'syspanel:pagefile-state': 'P2 §3.6（2026-10-03）：虚拟内存只读展示（写侧同批落地）',
  'syspanel:pagefile-apply': 'P2 §3.6（2026-10-03）：虚拟内存写侧（AutomaticManagedPagefile + PagingFiles；主窗档 + 高危确认 + 需重启）',
  'optimizer:batch-preflight': 'M1（2026-10-03）：批量执行前整批准入预检（纯只读，上游 Electron 无此面）',
  'optimizer:list-groups': 'E7（2026-10-03）：分类两层结构下发（default 主序列 + custom 重映射；纯只读侧表）',
  'optimizer:touch-recent': 'E10（2026-10-03）：记一次最近使用（写侧，失败不打断流程）',
  'optimizer:bcd-enum': 'C3（2026-10-11）：BCD 面板全状态枚举（主窗永劫专项面板消费；跑 bcdedit /enum，三态判定）',
  'optimizer:nara-panel': 'C3（2026-10-11）：永劫无间专项面板侧表下发（主窗 optimizer 页消费；entryId 入口卡 + hiddenFromOptimizer 过滤 + hiddenFromMaintenance 过滤）',
  'optimizer:privacy-panel': 'WinUtil 借鉴 V3（2026-10-11）：隐私自护面板侧表下发（主窗 optimizer 页消费；entryId 入口卡 + hiddenFromOptimizer 整组隐藏 + statusLabels 状态文案）',
  'optimizer:stale-dismiss': '根治（2026-10-03）：「未完成还原」横幅 per-id 忽略（写记账 prefs 段；上游无启动对账横幅这一层）',
  // 2026-10-07：机-wide 扫描整条退役 —— 失效残留 / 卸载遗留 / 七个深扫器报告四条通道
  // （连同 Rust 命令、CHANNEL_MAP、window.api 包装、门禁登记）一起摘除，残留副窗只留
  // 「该应用四类残留」一条扫描通道 `uninstall:residue-scan`。登记进 RETIRED（见该表）。
  'residue:open-window': 'v0.5.0（2026-10-04）：打开残留扫描副窗（用户裁决 4：扫描全部在自绘副窗，主窗只留入口）',
  'residue:close-window': 'v0.5.0（2026-10-04）：关闭残留扫描副窗（同 preview/models 的子窗关窗轨）',
  'optimizer:restore-frequency': '任务三（2026-10-06）：还原点弹窗「恢复默认创建频率」手动回收入口（主窗档；创建流程已自动回收，此钮是回收失败时的出口，上游 Electron 无此能力）',
  'finder:ignore-folder': '任务四（2026-10-06）：空目录「忽略此文件夹」持久化忽略（写 app_data 名单；上游 Electron 只有读侧没有管理入口）',
  'finder:ignore-list': '任务四（2026-10-06）：忽略名单弹窗的读侧（路径 + 是否存在；上游无此面）',
  'finder:ignore-remove': '任务四（2026-10-06）：从忽略名单移除一条（上游无此面）',
  'cleanup:age-policy': 'G-2（2026-10-07）：全局年龄策略读侧（只收紧不放宽；上游 Electron 无此设置）',
  'cleanup:set-age-policy': 'G-2（2026-10-07）：全局年龄策略写侧（档位由后端闸死：0/14/30；主窗档）',
  'cleanup:recycle-stats': 'G-4（2026-10-07）：回收站条目数与体积现查（SHQueryRecycleBinW；上游 Electron 无此面，旧实现是直扫 $Recycle.Bin 的普通规则）',
  'cleanup:empty-recycle-bin': 'G-4（2026-10-07）：清空回收站（SHEmptyRecycleBinW，不可逆；主窗档 + 渲染层红色高危确认；取代原先把 $Recycle.Bin 当普通清理目录永久删的做法）',
  'cleanup:open-recycle-bin': 'G-4 修订（2026-10-07）：回收站行「明细」= 打开系统回收站（ShellExecuteW shell:RecycleBinFolder；主窗档。上游 Electron 无此面，旧「明细」对回收站是恒空清单）',
  'settings:get-prefs': 'P2-13（2026-10-09）：UI 偏好键批量读（上游偏好只活渲染层 localStorage，无后端真源；消费方横跨窗口见只读档登记）',
  'settings:set-pref': 'P2-13（2026-10-09）：UI 偏好键写（PREF_KEYS 白名单写 settings.json 偏好段；上游无此面）',
  'cleanup:query-locked': 'P1-D C1-1（2026-10-16）：占用查询——任意文件/目录问「谁占着它」（复用 check-locked 同一条 RM 管线；主窗内嵌卡片；上游无此能力）',
};
const CDP_COMMENT_CONTRACT = (() => {
  const cdpStateAt = adapter.indexOf("cdpState: function () { return invokeChannel('settings:cdp-state')");
  const scanCancelAt = adapter.indexOf("scanCancel: function () { return invokeChannel('cleanup:scan-cancel')");
  const beforeLines = (at) => at < 0 ? '' : adapter.slice(0, at).split('\n').slice(-3).join('\n');
  const cdpStateWindow = beforeLines(cdpStateAt);
  const scanCancelWindow = beforeLines(scanCancelAt);
  return {
    ok: cdpStateAt >= 0 && scanCancelAt >= 0 && /CDP/.test(cdpStateWindow) && !/CDP/.test(scanCancelWindow),
    detail: cdpStateAt < 0 || scanCancelAt < 0
      ? 'TAURI_ADDED 锚点失效，无法判定注释归属'
      : /CDP/.test(scanCancelWindow)
        ? 'CDP 注释仍挂在 cleanup:scan-cancel 上方（交换注释块会破坏通道归属）'
        : !/CDP/.test(cdpStateWindow)
          ? 'settings:cdp-state 上方找不到 CDP 注释块'
          : '',
  };
})();

function collect(set, re, text) {
  for (const m of text.matchAll(re)) set.add(m[1]);
  return set;
}

const preloadInvoke = collect(new Set(), /ipcRenderer\.invoke\(\s*['"]([^'"]+)['"]/g, preload);
const preloadSend = collect(new Set(), /ipcRenderer\.send\(\s*['"]([^'"]+)['"]/g, preload);

// 解析适配层两张表：形如 'channel': 'command',
function parseMap(name, text) {
  const start = text.indexOf(`var ${name} = {`);
  if (start < 0) throw new Error(`未找到 ${name}`);
  const end = text.indexOf('\n  };', start);
  const block = text.slice(start, end < 0 ? text.length : end);
  const map = new Map();
  for (const m of block.matchAll(/'([^']+)':\s*'([^']+)'/g)) map.set(m[1], m[2]);
  return map;
}
const channelMap = parseMap('CHANNEL_MAP', adapter);
const sendMap = parseMap('SEND_MAP', adapter);

// 解析 lib.rs generate_handler! 注册表
const handlerBlock = libRs.slice(libRs.indexOf('generate_handler!['), libRs.indexOf('])', libRs.indexOf('generate_handler![')));
const registered = new Set();
for (const m of handlerBlock.matchAll(/commands::\w+::(\w+)/g)) registered.add(m[1]);
const PROBES_CONTRACT = (() => {
  const invalidProbes = PROBES.filter((p) => !registered.has(p));
  return {
    ok: invalidProbes.length === 0,
    detail: invalidProbes.length ? `这些登记项已经失效（命令不在注册表）：${JSON.stringify(invalidProbes)}` : '',
  };
})();

// 解析 commands/**.rs 中声明的 #[tauri::command] 函数
// v3 D2：递归扫——命令下沉到子目录（commands/uninstall/*.rs）时，只扫一层会让 D3
// 「注册了但找不到声明」集体判红，反过来若改成静默跳过就是把注入面台账掏空。
const cmdDir = join(TAURI_ROOT, 'src-tauri', 'src', 'commands');
// rel = 相对 commands/ 的正斜杠路径（声明定位用），abs = 绝对路径（读文件用）
const cmdFiles = walkRs(cmdDir).map((abs) => ({
  abs,
  rel: relative(cmdDir, abs).replace(/\\/g, '/'),
}));
const declared = new Map(); // fn -> file
for (const { rel, abs } of cmdFiles) {
  const text = readFileSync(abs, 'utf8');
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].includes('#[tauri::command]')) continue;
    for (let j = i + 1; j < Math.min(i + 6, lines.length); j++) {
      const m = lines[j].match(/pub\s+(?:async\s+)?fn\s+(\w+)/);
      if (m) { declared.set(m[1], rel); break; }
    }
  }
}

let fail = 0;
const check = (ok, label, detail = '') => {
  console.log(`${ok ? '✓' : '✗'} ${label}${detail ? ' — ' + detail : ''}`);
  if (!ok) fail++;
};

console.log('=== IPC 通道映射一致性门禁 ===\n');
check(
  PROBES_CONTRACT.ok,
  'D0. PROBES 登记的排障探针都在 generate_handler! 里',
  PROBES_CONTRACT.detail,
);
check(
  CDP_COMMENT_CONTRACT.ok,
  'A0. CDP 注释块归位：settings:cdp-state 前 3 行有 CDP，cleanup:scan-cancel 前 3 行没有 CDP',
  CDP_COMMENT_CONTRACT.detail,
);

// ---- A. invoke 集合 ----
const retiredKeys = Object.keys(RETIRED);
const staleRetired = retiredKeys.filter(c => channelMap.has(c)); // 退役清单里又冒出来了 → 红
const onlyPreload = [...preloadInvoke].filter(c => !channelMap.has(c) && !RETIRED[c]);
const onlyMap = [...channelMap.keys()].filter(c => !preloadInvoke.has(c) && !TAURI_ADDED[c]);
const staleAdded = Object.keys(TAURI_ADDED).filter(c => !channelMap.has(c)); // 登记了但映射表没有 → 豁免失效
check(onlyPreload.length === 0 && onlyMap.length === 0 && staleRetired.length === 0 && staleAdded.length === 0,
  `A. invoke 通道集合一致（preload ${preloadInvoke.size} / CHANNEL_MAP ${channelMap.size} / 已退役 ${retiredKeys.length} / 正向新增 ${Object.keys(TAURI_ADDED).length}）`,
  staleRetired.length
    ? `已退役通道又出现在映射表里（请删条目或撤退役登记）${JSON.stringify(staleRetired)}`
    : staleAdded.length
      ? `正向新增登记已失效（映射表里没有这些通道）${JSON.stringify(staleAdded)}`
      : onlyPreload.length || onlyMap.length
        ? `preload 独有 ${JSON.stringify(onlyPreload)} / map 独有 ${JSON.stringify(onlyMap)}`
        : '');

// ---- B. send 集合 ----
const expectedSend = new Set([...sendMap.keys(), ...WINDOW_BRIDGED, ...DIRECT]);
// 退役豁免对 send 同样适用：RETIRED 的语义是「Tauri 轨不再需要这条通道」，
// 与它挂在 invoke 还是 send 方向无关（A 组早就这么处理了，B 组此前漏掉）。
const sendMissing = [...preloadSend].filter(c => !expectedSend.has(c) && !RETIRED[c]);
const sendExtra = [...expectedSend].filter(c => !preloadSend.has(c));
check(sendMissing.length === 0 && sendExtra.length === 0,
  `B. send 通道集合一致（preload ${preloadSend.size} / 映射+桥接 ${expectedSend.size}）`,
  sendMissing.length || sendExtra.length ? `缺 ${JSON.stringify(sendMissing)} / 多 ${JSON.stringify(sendExtra)}` : '');

// ---- C. 命令名规范与唯一性 ----
const values = [...channelMap.values(), ...sendMap.values()];
const badName = values.filter(v => !/^[a-z][a-z0-9_]*$/.test(v));
check(badName.length === 0, 'C1. 命令名全部 snake_case', badName.length ? JSON.stringify(badName) : '');
const dupes = values.filter((v, i) => values.indexOf(v) !== i);
check(dupes.length === 0, 'C2. 无重复映射（一个命令被两个通道指向）', dupes.length ? JSON.stringify([...new Set(dupes)]) : '');

// ---- D. Rust 命令 ↔ 映射表 双向一致 ----
const mapped = new Set([...values, ...DIRECT_COMMANDS]);
const unmappedDeclared = [...declared.keys()].filter(f => !mapped.has(f) && !PROBES.includes(f));
check(unmappedDeclared.length === 0,
  'D1. 每个 Rust 命令都被映射表引用（防「Rust 有了、前端没接」）',
  unmappedDeclared.length ? unmappedDeclared.map(f => `${f}@${declared.get(f)}`).join(', ') : '');

const notRegistered = [...mapped].filter(v => !registered.has(v));
const declaredNotRegistered = [...declared.keys()].filter(f => !registered.has(f));
check(declaredNotRegistered.length === 0,
  'D2. 声明的命令都进了 generate_handler!（防「写了没注册」）',
  declaredNotRegistered.length ? JSON.stringify(declaredNotRegistered) : '');

const registeredNoDecl = [...registered].filter(f => !declared.has(f));
check(registeredNoDecl.length === 0,
  'D3. 注册的命令都有 #[tauri::command] 声明（防注册名拼错）',
  registeredNoDecl.length ? JSON.stringify(registeredNoDecl) : '');

// ---- D4. 每条映射命令都要真有渲染层调用点（审查 v2-M15 的「加门禁断言」那半）----
// 为什么要单独一条：D1~D3 核的是「Rust 声明 ⇄ generate_handler! ⇄ CHANNEL_MAP」三张表互相对得上，
// 「表里有条目、前端没人调」在三张表里都是自洽的，于是一条孤儿写通道可以带着整段
// 密钥掩码/内网 URL 校验逻辑长期存活（settings:save），并让下一轮把「注册」读成「已覆盖」。
// 判据取「适配层里该通道的 window.api 路径是否在渲染层出现」，而不是命令名文本 ——
// 渲染层只写 `window.api.<域>.<方法>()`，命令名压根不出现在 src/ 里。
//
// 三种合法写法都要认出来，否则会把「用了」误判成「孤儿」（假红同样是债）：
//   ① 直接点调用：`window.api?.appearance?.getMaterial()`（先把 `?.` 归一成 `.`）
//   ② 局部别名：`const api = window.api?.pwsh;` 之后的 `api.getStatus()`
//   ③ 动态派发：`window.api?.modal?.[method]()` —— 静态面认不出方法名，整域按「已派发」放行，
//      但会在输出里点名，避免它变成「想绕过 D4 就加个方括号」的后门。
const D4_ORPHANS = new Map([
  // 现状基线：v2-M15 实测的零调用方通道。基线是**双向棘轮**——
  // 新增孤儿判红（不许再往表里加不接线的条目），基线里的条目一旦有了调用点也判红
  // （白名单不许留死条目，否则下一次没人记得它其实早就接上了）。摘除或接线后从这里删掉。
  // 2026-09-28 清到 2 条，2026-09-29（J3）**清零**：shutdown:begin / shutdown:complete
  // 整链摘除并登记 RETIRED。它们不是「扩展点」而是两个真实风险面：begin 是空函数，
  // complete 会 app.exit(0) 且档位是 guard_readonly（五个窗都能强制退出应用），
  // 而关闭编排早已全在主进程（RunEvent::Exit → on_app_exit），这条 IPC 入口纯属重复。
  // v5 P0→P1（2026-10-15）：编辑器 UI 接线后，9 条 syspanel 电源通道的
  // 「有计划基线孤儿」已逐条删除（本次），表继续清零。
]);

/** 递归取 src/ 下的渲染层源码（适配层自身除外：它定义包装器，不是调用点） */
const rendererSources = (dir) =>
  walkFiles(dir, (n) => /\.(?:js|html)$/.test(n) && !n.endsWith('tauri-api.js')).map((p) => {
    // `?.` 归一：渲染层大量写 `window.api?.x?.y()`，不归一会把在用通道判成孤儿
    return [relative(TAURI_ROOT, p), readFileSync(p, 'utf8').replace(/\?\./g, '.')];
  });

/** 从适配层的 `var api = {…}` 里解析「通道 → window.api 点路径」 */
function parseApiPaths(text) {
  const lines = text.split('\n');
  const start = lines.findIndex(l => l.startsWith('  var api = {'));
  if (start < 0) throw new Error('适配层里没找到 `var api = {`，D4 无从解析');
  let end = -1;
  for (let i = start + 1; i < lines.length; i++) if (/^  \};/.test(lines[i])) { end = i; break; }
  if (end < 0) throw new Error('`var api = {` 块收尾没找到（缩进变了？）');
  const stack = [];
  const map = new Map();
  for (let i = start + 1; i < end; i++) {
    const l = lines[i];
    if (/^\s*\/[/*]/.test(l)) continue;            // 注释行不参与结构判定
    const ind = l.match(/^\s*/)[0].length;
    const open = l.match(/^\s*([A-Za-z_$][\w$]*)\s*:\s*\{/);
    if (open) {
      while (stack.length && stack[stack.length - 1].ind >= ind) stack.pop();
      stack.push({ key: open[1], ind });
      continue;
    }
    const key = l.match(/^\s*([A-Za-z_$][\w$]*)\s*:/);
    if (!key) continue;
    while (stack.length && stack[stack.length - 1].ind >= ind) stack.pop();
    // 函数体可能跨行（如 overview:hardware 要先整形 options），向后找通道字面量，
    // 但绝不越过下一个方法键——否则会把邻居的通道记到本键头上。
    for (let k = i; k < Math.min(i + 14, end); k++) {
      const ch = lines[k].match(/(?:invokeChannel|sendChannel)\(\s*'([^']+)'/);
      if (ch) { map.set(ch[1], [...stack.map(s => s.key), key[1]].join('.')); break; }
      if (k !== i && /^\s*[A-Za-z_$][\w$]*\s*:\s*(?:async\s+)?function/.test(lines[k])) break;
    }
  }
  return map;
}

{
  const apiPaths = parseApiPaths(adapter);
  const allChannels = new Map([...channelMap, ...sendMap]);
  const sources = rendererSources(join(TAURI_ROOT, 'src'));
  // 局部别名表：域名 → 变量名集合
  const collectAliasDynamic = (pool) => {
    const aliasMap = new Map();
    const dynamicSet = new Set();
    for (const [, text] of pool) {
      const clean = blankNonCode(text, 'js');
      for (const m of clean.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*window\.api\.(\w+)\b/g)) {
        if (!aliasMap.has(m[2])) aliasMap.set(m[2], new Set());
        aliasMap.get(m[2]).add(m[1]);
      }
      // 注意 `?.` 归一后形态是 `window.api.modal.[method](...)` —— 点号还留在方括号前，
      // 所以这里的方括号前缀是可选的（写死 `api.x[` 会漏认，把在用的 modal 域误判成孤儿）。
      for (const m of clean.matchAll(/window\.api\.(\w+)\s*\.?\s*\[/g)) dynamicSet.add(m[1]);
    }
    return { aliasMap, dynamicSet };
  };
  const { aliasMap: aliases, dynamicSet: dynamic } = collectAliasDynamic(sources);
  // T1a-M15：used 与 usedIn 同构，共用一份实现；needle 命中处必须止于非标识符
  // 字符才算真接线 —— includes 无前缀边界，`.optimizer.list` 会命中
  // `.optimizer.listRestore`（严格前缀碰撞实测在案，sysrestore.js 曾整批假命中）。
  //
  // T1i-K01（2026-11-20）：命中点还必须在**代码区**。旧实现只抹命中点**同行前文**，
  // 于是 `const x=1; // window.api…`（C）、字符串字面量（D）、块注释（E）三种形态都能
  // 顶账 —— 现盘 177/177 全接线是运气，不是判据。现在整份文本先抹白一次（blankNonCode
  // 等长视图：注释与字符串变空格、偏移不变），在抹白视图上找 needle：注释/字符串里的
  // 路径压根找不到，行尾注释里的前文也不再是白送的「代码前缀」。
  function needledInCode(text, needle) {
    const clean = blankNonCode(text, 'js');
    for (let idx = clean.indexOf(needle); idx >= 0; idx = clean.indexOf(needle, idx + 1)) {
      const lineStart = text.lastIndexOf('\n', idx) + 1;
      const codeBefore = blankNonCode(text.slice(lineStart, idx), 'js', { keepStrings: true }).trim();
      if (!/[\w$]/.test(clean[idx + needle.length] || '') && codeBefore !== '') return true;
    }
    return false;
  }
  const usedInText = (text, path_, aliasSet, dynamicSet) => {
    const [domain, ...rest] = path_.split('.');
    const method = rest.join('.');
    const needle = `.${path_}`;
    if (needledInCode(text, needle)) return true;
    const clean = blankNonCode(text, 'js');
    if (dynamicSet.has(domain) && new RegExp(`window\\.api\\.${domain}\\s*\\.?\\s*\\[`).test(clean)) return true;
    for (const v of aliasSet ?? []) {
      if (new RegExp(`\\b${v}\\.${method}\\b`).test(clean)) return true;
    }
    return false;
  };
  const usedIn = (ch, pool) => {
    const path_ = apiPaths.get(ch);
    if (!path_) return false;
    const domain = path_.split('.')[0];
    return pool.some(([, text]) => usedInText(text, path_, aliases.get(domain), dynamic));
  };
  // D4 对照（T1i-K01）：C/D/E 三种「非代码区命中」必须判红，A/B 两种正确形态必须成立。
  // 样本走生产同一 needledInCode，不是另写一套判据。
  {
    const n = '.demoDomain.demoMethod';
    const cases = [
      ['A 代码里调用必须算接线', `const r = window.api${n}(1);`, true],
      ['B 前缀碰撞（demoMethodX）不得假命中', `const r = window.api${n}X(1);`, false],
      ['C 行尾注释不得顶账', `const x = 1; // window.api${n}(1)`, false],
      ['D 字符串字面量不得顶账', `const s = "window.api${n}";`, false],
      ['E 块注释不得顶账（同行有代码前缀）', `const a = 1; /* window.api${n}(1) */`, false],
      ['F 纯注释行不得顶账', `// window.api${n}(1)`, false],
      ['G 代码行里真调用、下一行是注释 ⇒ 仍算接线', `const r = window.api${n}(1);\n// 注释`, true],
    ];
    const bad = cases.filter(([, text, want]) => needledInCode(text, n) !== want);
    check(
      bad.length === 0,
      `对照：D4 命中点必须在代码区（${cases.length} 组：A/B/C/D/E/F/G）`,
      bad.map(([label]) => label).join('；'),
    );
  }
  // D4 对照（T1i-K03）：别名/动态派发也必须在抹白视图上匹配。
  // 注释里的 alias 声明、字符串里的动态方括号都不算调用点。
  {
    const fakePath = 'demoDomain.demoMethod';
    const fakeAliases = new Map([['demoDomain', new Set(['api'])]]);
    const fakeDynamic = new Set(['demoDomain']);
    const cases = [
      ['A 别名代码调用必须成立', 'api.demoMethod();', true],
      ['B 动态代码派发必须成立', 'window.api.demoDomain[method]();', true],
      ['C 注释里的别名调用不得顶账', '// api.demoMethod();', false],
      ['D 字符串里的动态派发不得顶账', 'const s = "window.api.demoDomain[method]()";', false],
    ];
    const bad = cases.filter(([, text, want]) =>
      usedInText(text, fakePath, fakeAliases.get('demoDomain'), fakeDynamic) !== want);
    check(
      bad.length === 0,
      `对照：D4 别名/动态命中必须在代码区（${cases.length} 组：A/B/C/D）`,
      bad.map(([label]) => label).join('；'),
    );
    // 正控走收集函数本身：只测 usedInText 会让 438/444 回退到原文匹配仍绿。
    const sample = [['demo.js', 'const api = window.api.demoDomain;'], ['demo.js', 'window.api.demoDomain[method]();'], ['note.js', '// const ghost = window.api.commentDomain;\nconst s = "window.api.stringDomain[x]";']];
    const got = collectAliasDynamic(sample);
    const okCollect = got.aliasMap.has('demoDomain') && got.aliasMap.get('demoDomain').has('api')
      && got.dynamicSet.has('demoDomain') && !got.aliasMap.has('commentDomain')
      && !got.aliasMap.has('stringDomain') && !got.dynamicSet.has('stringDomain');
    check(okCollect, '对照：D4 别名/动态收集只在代码区（K03 收集路径）', '注释/字符串登记或代码形态漏登记');
  }
  const used = (ch) => usedIn(ch, sources);
  const unmappedPath = [...allChannels.keys()].filter(c => !apiPaths.has(c));
  const orphans = [...allChannels.keys()].filter(c => apiPaths.has(c) && !used(c)).sort();  const dead = [...orphans].filter(o => !D4_ORPHANS.has(o));
  const stale = [...D4_ORPHANS.keys()].filter(o => !orphans.includes(o));
  check(
    unmappedPath.length === 0 && dead.length === 0 && stale.length === 0,
    `D4. 每条映射命令都有渲染层调用点（通道 ${allChannels.size} / 已接线 ${allChannels.size - orphans.length} / 基线内孤儿 ${orphans.length}）`,
    unmappedPath.length
      ? `这些通道在 window.api 里找不到对应方法，适配层形状变了？${JSON.stringify(unmappedPath)}`
      : dead.length
        ? `新增孤儿通道（要么接线要么整链摘除，并同步 D4 基线）${JSON.stringify(dead)}`
        : stale.length
          ? `基线里的孤儿已有调用点，请从 D4_ORPHANS 删除：${JSON.stringify(stale)}`
          : '',
  );
  if (dynamic.size) console.log(`  · D4 按「动态派发」放行的域：${[...dynamic].join(', ')}（静态面认不出方法名）`);
  if (orphans.length) {
    console.log(`  · D4 现状孤儿 ${orphans.length} 条（v2-M15 遗留，摘除或接线后要同步删基线条目）：`);
    for (const o of orphans) console.log(`      ${o} → ${apiPaths.get(o)}（命令 ${allChannels.get(o)}）：${D4_ORPHANS.get(o) ?? '未登记原因'}`);
  }

/**
 * D5 基线（2026-10-03 R1-1.2b 登记）：只读档却**只有主窗在用**的命令。
 *
 * 语义：这些命令挂 `guard_readonly`（放行全部四个窗口 label），但三个子窗没有任何一个
 * 在调它们 —— 那份放宽当前没有任何消费方在用，却把命令暴露给了全部窗口。
 *
 * **为什么是「登记基线」而不是「一条条改档」**：
 * - 改档方向会锁死功能。`modal`/`ds` 那一类公共脚本未来完全可能加上对这些命令的调用，
 *   现在锁回 MAIN 就等于提前把那条路堵死（AGENTS §3 的 M1~M3 教训）。
 * - 是否有可利用性取决于「子窗脚本有没有消费方」，静态面认不出来的那部分
 *   （如 `modal` 域的动态派发）必须靠人工判，不能靠门禁猜。
 * - 本批交付物是**棘轮**：让「新增一条白给的放宽」变红，以及「已登记的条目不再白给」
 * 也变红（豁免清单烂掉比没有更危险）。
 *
 * **棘轮方向**：本表只许**变短**。新增一条 readonly 而无子窗消费方 ⇒ 判红；
 * 表里某条后来有了子窗调用点（应当从表里删掉）⇒ 也判红。
 */
const D5_READONLY_WITHOUT_SUB_CONSUMER = new Set([
  // v0.7.0 摘掉三条：残留副窗挂上了 intro.js（点击查看里的本地简介 + 联网 AI 简介），
  // 于是 aidesc_get / intro_load / models_open_window（「去设置」开大模型管理窗）
  // 真的有了子窗调用点。本表是只许变短的棘轮 —— 有了消费方还留在表里即红。
  // P1-W3 C14 再摘一条 models_set_scope：同一次改动让残留副窗挂上 modelpicker.js，
  // 面板里的作用域切换真的由子窗调用它。
  'cleanup_check_locked',
  'cleanup_file_backup_list',
  'cleanup_item_detail',
  'cleanup_reg_backup_list',
  // 'cleanup_rules' 已按 R4-U03（2026-10-20 裁定）收回 MAIN 档 ⇒ 本表只收只读档豁免，
  // 留着会让 D5 把它当成「只读档但没有子窗消费方」来判红。
  'cleanup_scan',
  'contextmenu_icons',
  'contextmenu_scan',
  'fileclean_scan',
  'finder_delete_manifest',
  'finder_open_backup_dir',
  'finder_scan',
  'fonts_import',
  'fonts_list',
  'fonts_remove_imported',
  'fonts_save_config',
  'memory_info',
  'netcheck_collect',
  'optimizer_batch_preflight',
  'optimizer_check_optimized',
  'optimizer_check_restore',
  'optimizer_genadvice',
  'optimizer_list',
  'optimizer_list_restore',
  'optimizer_state_overview',
  'optimizer_svc_mem_current',
  // 'paths_save' 已按 R1a-M01 迁 MAIN，不再属于只读档豁免。
  'process_manager_open_window',
  'realtime_adapters',
  'realtime_loss',
  'realtime_report_clear',
  'realtime_report_delete',
  'realtime_report_get',
  'realtime_report_list',
  'realtime_report_save',
  'realtime_sample',
  'runtimes_collect',
  'startup_openlocation',
  'startup_scan',
  // uninstall_appx_logo 原先在此表内；R2b-L08 已把它收归 MAIN（只读档里不再有它），
  // 留着就是失效豁免——D5 的判据是「只读档的放宽要有子窗消费方支撑」，非只读命令不占这张表。
  // 处置口径与本表 cleanup_rules 那一条既有写法同类：摘条目，不为「已迁 MAIN」新增分支。
]);

/** T1a-M08：D5 每条豁免必须有理由（按域归并；不属于任何域的条目会判红）。 */
function d5Why(cmd) {
  const rules = [
    [/^app_/, '更新/使用说明入口只在主窗，子窗不发起外链或用量查询'],
    [/^appearance_/, '外观设置只在主窗设置页，子窗不写外观'],
    [/^bench_history_/, '磁盘测速历史只在主窗测速页展示与清理'],
    [/^cleanup_/, '清理页面及其扫描/规则查询只在主窗，子窗无清理入口'],
    [/^contextmenu_/, '右键菜单管理只在主窗'],
    [/^finder_/, '文件查找只在主窗'],
    [/^fonts_/, '字体管理只在主窗设置页'],
    [/^log_/, '日志查看/导出只在主窗'],
    [/^maintenance_/, '维护任务只在主窗维护页'],
    [/^models_/, '模型范围设置只在主窗设置页'],
    [/^optimizer_/, '优化中心只在主窗'],
    [/^overview_/, '首页概览只在主窗'],
    [/^paths_/, '路径配置只在主窗设置页'],
    [/^realtime_/, '实时监控只在主窗'],
    [/^startup_/, '启动项页只在主窗'],
    [/^system_disk_/, '磁盘信息只在主窗'],
  ];
  for (const [re, why] of rules) if (re.test(cmd)) return why;
  return {
    device_scan: '设备扫描只在主窗设备页',
    diag_dwm_conflict: 'DWM 诊断卡片只在主窗',
    fileclean_scan: '文件清理扫描只在主窗',
    memory_info: '内存信息只在主窗内存页',
    netcheck_collect: '网络体检只在主窗',
    process_manager_open_window: '主窗打开进程管理子窗的入口，子窗自身不调用',
    runtimes_collect: '运行库检测只在主窗',
    uninstall_appx_logo: 'Appx 图标只在主窗卸载列表消费',
  }[cmd] || '';
}
const d5MissingWhy = [...D5_READONLY_WITHOUT_SUB_CONSUMER].filter((c) => d5Why(c).trim().length < 8);

  // ---- D5. 只读档必须真有子窗消费方（R1-1.2b 补，独立真源） ----
  //
  // 为什么需要这一组（判红实验实测出来的缺陷，不是我预想的）：
  // D 组是「代码档位 ⇄ MUST_READONLY 清单」双向对拍，而**清单是人维护的**。
  // 实测把某readonly 命令改成 MAIN、并同步把登记从 MUST_READONLY 挪进 MUST_MAIN
  // 后，A/B/C/D/E **五组全部绿** —— 两边一起改，双向对拍永远自洽。
  // 只在 D 组里加断言治不了这个，因为改档的人会顺手改清单。
  //
  // 独立真源 = **子窗 HTML 实际加载的脚本里的调用点**。清单改不动 HTML：
  // 想把一条只有主窗消费的 readonly 命令留在 readonly 档，就必须让某个子窗真的调它，
  // 否则这里红。按 AGENTS §3「档位以谁真的需要调它为准」—— readonly 档的价值就是
  // 「三个子窗也放行」，**没有一个子窗消费方，那份放宽就是白给的攻击面**。
  //
  // 口径与 D4 同源（复用 apiPaths / aliases / dynamic 推导，不另造一套匹配）：
  //   - readonly 档命令 ⇒ 至少一个**子窗专属**脚本里有调用点；
  //   - MAIN 档命令 ⇒ 不许有子窗调用点（有的话说明档位写松了，应下放而不是锁死）。
  const SRC_DIR = join(TAURI_ROOT, 'src');
  const htmlFiles = readdirSync(SRC_DIR).filter((f) => f.endsWith('.html'));
  const MAIN_HTML = 'index.html';
  // 子窗加载的脚本基名集合（tauri-api.js 被所有窗口加载，是适配层不是业务面，排除）
  const subScriptNames = new Set(['tauri-api.js']);
  for (const h of htmlFiles) {
    if (h === MAIN_HTML) continue;
    const txt = readFileSync(join(SRC_DIR, h), 'utf8').replace(/\?\./g, '.');
    for (const m of txt.matchAll(/src="([^"]*\.js)"/g)) {
      subScriptNames.add(m[1].split('/').pop());
    }
  }
  const subSources = sources.filter(([rel]) => {
    const base = rel.split(/[\\/]/).pop();
    // *.html 只认子窗那四个；js 按脚本基名
    return rel.endsWith('.html') ? !rel.endsWith(MAIN_HTML) : subScriptNames.has(base);
  });

  // 档位由 guard-tiers 门禁管；这里从 Rust 侧现算 readonly / MAIN 两条命令集合。
  // 不读 check-guard-tiers.mjs 的清单（那就是 D 组，被本组取代的原因）。
  const CMD_DIR = join(TAURI_ROOT, 'src-tauri', 'src', 'commands');
  // 拼整个 commands 目录做档位现算（口径与 check-guard-tiers 一致，但不单向依赖它）
  const allCmdSrc = walkRs(CMD_DIR).map((p) => readFileSync(p, 'utf8')).join('\n');
  const tierOf = () => {
    const out = { MAIN: new Set(), READONLY: new Set() };
    // 档位必须取自命令的精确函数体。旧版用「下一个 #[tauri::command]」切段，
    // 命令后紧跟的 helper 带 guard 时会被算到命令头上（T1i-01）。
    const blanked = blankNonCode(allCmdSrc, 'rs');
    const funcs = splitFunctions(blanked, 'rs').filter((fn) => {
      const before = blanked.slice(0, fn.start);
      const mark = before.lastIndexOf('#[tauri::command]');
      if (mark < 0) return false;
      return !/[\s\S]#\[tauri::command\]/.test(blanked.slice(mark + 1, fn.start));
    });
    for (const fn of funcs) {
      const body = blanked.slice(fn.bodyStart, fn.end - 1);
      if (/guard::guard\(\s*&window,\s*guard::MAIN\s*\)/.test(body)) out.MAIN.add(fn.name);
      if (/guard::guard_readonly\(/.test(body)) out.READONLY.add(fn.name);
    }
    return out;
  };
  const tiers = tierOf();
  // 命令名 → 通道名反查：必须基于 allChannels（invoke ∪ send）。旧版只反查 channelMap，
  // readonly 的 send 命令（process_manager_report）因反查不到被下面 continue 跳过，白给放宽漏检（T1i-K02）。
  const chanOfFrom = (channels) => new Map([...channels].map(([ch, cmd]) => [cmd, ch]));
  const chanOf = chanOfFrom(allChannels);

  /** D5 判定核心：现盘与 send-only 合成对照共用同一实现，反查漏 sendMap 时对照能判红 */
  function d5Diff(chanOf, readonlySet, mainSet, usedInFn, baseline) {
    const noSub = [];
    const grantsNoOne = [];
    for (const cmd of [...readonlySet].sort()) {
      const ch = chanOf.get(cmd);
      if (!ch) continue; // 无渲染层通道（如纯事件源）不在本组范围
      if (!usedInFn(ch, subSources)) {
        // 主窗也在用 = 放宽白给（须登记）；主窗也不用 = 纯孤儿，归 D4 组管
        if (usedInFn(ch, sources)) grantsNoOne.push(cmd);
        noSub.push(cmd);
      }
    }
    const mainWithSub = [...mainSet].filter((cmd) => {
      const ch = chanOf.get(cmd);
      return ch && usedInFn(ch, subSources);
    });
    return {
      noSub,
      grantsNoOne,
      mainWithSub,
      // 棘轮①：新增一条「只读却无子窗消费方」即红（表只许变短）
      newGrants: grantsNoOne.filter((n) => !baseline.has(n)),
      // 棘轮②：表里的条目后来有了子窗调用点 → 豁免失效，同样红（白名单烂掉比没有更危险）
      staleGrants: [...baseline].filter((n) => !grantsNoOne.includes(n)),
    };
  }

  const d5 = d5Diff(chanOf, tiers.READONLY, tiers.MAIN, usedIn, D5_READONLY_WITHOUT_SUB_CONSUMER);
  const {
    noSub: readonlyNoSubConsumer,
    grantsNoOne: readonlyGrantsNoOne,
    mainWithSub: mainWithSubConsumer,
    newGrants,
    staleGrants,
  } = d5;

  // 消费面解析锁定（T1i-K02）：send 包装（sendChannel）必须被 parseApiPaths 认出，
  // 否则「反查纳入 send」仍会因找不到 window.api 路径而在 usedIn 里假绿。
  const sendNoPath = [...sendMap.keys()].filter((ch) => !apiPaths.has(ch));
  check(
    sendNoPath.length === 0,
    `对照：send 通道都有 window.api 包装路径（sendMap ${sendMap.size}）`,
    sendNoPath.length ? `parseApiPaths 未解析这些 send 包装，D5 会假绿：${JSON.stringify(sendNoPath)}` : '',
  );
  // 反查必须真的落在生产的 chanOf 上：若它退回只认 channelMap，真实 send 命令会反查不到
  // 而被 continue 跳过（T1i-K02）。这条钉住 line 680 的改动，合成对照另行覆盖 D5 判红。
  const sendNoReverse = [...sendMap].filter(([ch, cmd]) => chanOf.get(cmd) !== ch);
  check(
    sendNoReverse.length === 0,
    `对照：send 命令都能从生产 chanOf 反查到通道（sendMap ${sendMap.size}）`,
    sendNoReverse.length ? `chanOf 漏掉 send 命令，D5 会跳过白给放宽：${JSON.stringify(sendNoReverse)}` : '',
  );

  // send-only 合成对照（T1i-K02）：send 通道的 readonly 命令无子窗消费方必须判红。
  // 走与现盘同一条 chanOfFrom(allChannels) → d5Diff —— 若反查退回只认 channelMap，
  // fakeChanOf 取不到合成 send 命令，本对照即红（防「纳入反查」钩子被默默摘掉）。
  {
    const fakeCmd = 'synthetic_send_only_cmd';
    const fakeCh = 'synthetic:send-only';
    const fakeChanOf = chanOfFrom(new Map([...allChannels, [fakeCh, fakeCmd]]));
    // 该 send 通道有 api 包装、主窗在调，但子窗没有 → 典型「放宽白给」
    const fakeUsedIn = (ch, pool) => ch === fakeCh && pool === sources;
    const synth = d5Diff(fakeChanOf, new Set([fakeCmd]), new Set(), fakeUsedIn, new Set());
    check(
      fakeChanOf.get(fakeCmd) === fakeCh &&
      synth.grantsNoOne.includes(fakeCmd) &&
      synth.newGrants.includes(fakeCmd) &&
      synth.mainWithSub.length === 0,
      '对照：D5 send-only 只读命令无子窗消费方必须判红（反查覆盖 sendMap）',
      fakeChanOf.get(fakeCmd) !== fakeCh
        ? 'chanOf 反查漏掉合成 send 命令（allChannels 未纳入？）'
        : !synth.grantsNoOne.includes(fakeCmd)
          ? '合成 send-only 未被识别为「无子窗消费方」'
          : !synth.newGrants.includes(fakeCmd)
            ? '合成 send-only 未判为新增强（判红失败）'
            : synth.mainWithSub.length !== 0
              ? '合成样本误判出 MAIN 档子窗消费方'
              : '',
    );
  }
  check(
    newGrants.length === 0 && staleGrants.length === 0 && mainWithSubConsumer.length === 0,
    `D5. 只读档的放宽有子窗消费方支撑（只读 ${tiers.READONLY.size} / 已登记豁免 ${D5_READONLY_WITHOUT_SUB_CONSUMER.size} / 主窗 ${tiers.MAIN.size}）`,
    newGrants.length
      ? `新增「只读档却无子窗调用点」的白给放宽 ${JSON.stringify(newGrants)}—— 确需只读档（子窗真会调它）请先接线；确无消费方请改 MAIN 档`
      : staleGrants.length
        ? `豁免清单已失效（这些命令现在有子窗调用点了，请从 D5_READONLY_WITHOUT_SUB_CONSUMER 删除）${JSON.stringify(staleGrants)}`
        : mainWithSubConsumer.length
          ? `MAIN 档却有子窗调用点（档位写松了，应下放）${JSON.stringify(mainWithSubConsumer)}`
          : '',
  );
  check(
    d5MissingWhy.length === 0,
    `D5b. 豁免条目逐条有理由（${D5_READONLY_WITHOUT_SUB_CONSUMER.size} 条，理由 ≥8 字）`,
    d5MissingWhy.length ? `缺理由：${JSON.stringify(d5MissingWhy)}` : '',
  );
  if (readonlyGrantsNoOne.length) {
    console.log(`  · D5 只读档「放宽给子窗但只有主窗在用」${readonlyGrantsNoOne.length} 条（已登记豁免，理由见 d5Why）`);
  }
  if (readonlyNoSubConsumer.length > readonlyGrantsNoOne.length) {
    console.log(`  · D5 另有 ${readonlyNoSubConsumer.length - readonlyGrantsNoOne.length} 条只读命令主窗也没调用点（纯孤儿，归 D4 组管）`);
  }
}


// ---- D6. 前端 invoke 参数名 ⇄ Rust 形参名对拍（审查 K4，2026-10-03 新增） ----
// 为什么需要这一组：K3 的根因是 `fileclean:scan` 前端传 `{ type: ... }`，Rust 形参叫
// `scan_type` —— Tauri 只做顶层 camelCase→snake_case 转换（AGENTS §5.4），不匹配就静默
// 收不到。D1~D5 全查「命令名集合」，对「形参名」是瞎的：命令名对得上、参数对不上时
// 功能表现为「扫不出东西」而不是报错，最难发现（K3 就是带着这个缺陷长期存活）。
//
// 判据（双向，都要求为 0）：
//   ① 前端传了但 Rust 无：**硬断言为 0**（K3 修完后应归零）——这是最危险的方向：
//      前端传了但后端根本不收，说明参数名拼错或载荷过期，功能必然静默死。
//   ② Rust 有 / 前端无：由 PARAM_WHITELIST 登记豁免，未登记即红。
//
// 归一化口径：前端键 camelCase → snake_case（`scanType`→`scan_type`、`optionId`→`option_id`），
// 与 Rust 形参名比对。以下划线 `_` 开头的 Rust 形参（如 `_scan_type`）视为前端可省略。
const JS_METHOD_RE = /^\s*(\w+):\s*function\s*\(([^)]*)\)\s*\{[\s\S]*?invokeChannel\(\s*['"]([^'"]+)['"]\s*,\s*\{/gm;

// 前端不传、但 Rust 必须有的形参白名单（按命令名登记，只许新增不许删）
const PARAM_WHITELIST = {
  // uninstall_run 的 silent：Electron 轨 silent 卸载无 UI，Tauri 前端从不传（只走普通卸载）
  'uninstall_run': ['silent'],
};

const jsParams = new Map(); // channel -> { keys: string[] }
// 括号平衡：只取 invokeChannel('ch', { ... }) 的**这一层**对象字面量，绝不越界到
// 兄弟方法 / 外层 map 键（`fileclean:` / `scan:` 是方法声明，不是载荷键）。
// 用平衡扫描而不是 indexOf('}')：嵌套对象（如 execute 的 { groups:[...] }）里有
// 自己的花括号，直接找下一个 } 会把邻居方法的键也算进来（K4 首版实测 74 条里
// fileclean:scan 混进了 "fileclean"/"scan" 两个假键）。
//
// P3-3（审查 2026-10-07）：原实现只数 `{`/`}`，**字符串字面量与注释里的括号也被计入** ——
// 载荷里只要出现 `'…{'`、`// }` 这类内容，计数就会提前/滞后收尾（或返回 null 让该通道
// 静默丢掉参数对拍，D6 便成了瞎的）。这里跟踪「字符串 / 模板串 / 行注释 / 块注释」状态，
// 括号只认代码本体里的，并把 `\` 转义一并跳过。
function balancedBrace(text, from) {
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    // 字符串与模板串：整段跳过（含 `\` 转义），内部括号一律不算
    if (c === '"' || c === "'" || c === '`') {
      i++;
      while (i < text.length && text[i] !== c) {
        if (text[i] === '\\') i++;
        i++;
      }
      continue;
    }
    // 行注释：跳到行尾
    if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    // 块注释：跳到 `*/`
    if (c === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i++;
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return text.slice(from, i + 1);
    }
  }
  return null;
}
for (const m of adapter.matchAll(JS_METHOD_RE)) {
  const ch = m[3];
  // m[0] 以 invokeChannel('ch', { 结尾：最后那个 { 才是载荷对象字面量的起点
  // （前面的 { 是 function 体花括号）。用 lastIndexOf 而不是 indexOf，
  // 否则从函数体花括号起算会把整个函数体当载荷，混进兄弟方法的键。
  const objStart = m.index + m[0].lastIndexOf('{');
  const obj = balancedBrace(adapter, objStart);
  if (!obj) continue;
  const keys = [...obj.matchAll(/([A-Za-z_$][\w$]*)\s*:(?!\s*(?:function|=>))/g)].map((x) => x[1]);
  if (keys.length) jsParams.set(ch, keys);
}
// T1i-M01：三元载荷 `cond ? { … } : undefined` 不是以 `{` 紧跟通道名，
// 上面的方法正则整条抓不到（checkOptimized / residueWindow.openWindow 就是这种形态）。
// 逐 `invokeChannel('ch',` 找后面的第一个对象字面量，两个分支都收集；无载荷调用跳过。
for (const m of adapter.matchAll(/invokeChannel\(\s*['"]([^'"]+)['"]\s*,/g)) {
  const ch = m[1];
  const restAt = m.index + m[0].length;
  const braceAt = adapter.indexOf('{', restAt);
  if (braceAt < 0) continue;
  const obj = balancedBrace(adapter, braceAt);
  if (!obj) continue;
  const keys = [...obj.matchAll(/([A-Za-z_$][\w$]*)\s*:(?!\s*(?:function|=>))/g)].map((x) => x[1]);
  if (!keys.length) continue;
  const prev = jsParams.get(ch) ?? [];
  jsParams.set(ch, [...new Set([...prev, ...keys])]);
}

const camelToSnake = (s) => s.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase());


const d6Bad = [];       // 前端传了但 Rust 没有（硬断言 = 0）
const d6RustOnly = [];  // Rust 有但前端没传且未登记白名单
// T1a-L12：两个静默 continue（无泛型签名 / 无载荷方法）此前没有任何计数 —— 新增一条
// 无泛型的命令或箭头/async 包装方法时，D6 只是少比一条，地板 D6a 只数 jsParams 挡不住。
let d6Compared = 0;
const rustNamesByCommand = new Map();
for (const { rel, abs } of cmdFiles) {
  const text = readFileSync(abs, 'utf8');
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].includes('#[tauri::command]')) continue;
    const fnm = lines.slice(i + 1, i + 7).join(' ').match(/pub\s+(?:async\s+)?fn\s+(\w+)/);
    if (!fnm) continue;
    const cmdName = fnm[1];
    const ch = [...channelMap.entries()].find(([, v]) => v === cmdName)?.[0];
    if (!ch) continue;
    const jsKeys = jsParams.get(ch);

    if (!jsKeys) continue;
    // Rust 形参：从命令函数签名中提取。窗口参数 `window` 是 Tauri 注入的，不算前端参数。
    // 泛型参数 `<R: Runtime>` 与 `WebviewWindow<R>` 里的 < > 是**嵌套括号**，用正则
    // 非贪婪到第一个 `)` 会截断在 `WebviewWindow<R>` 处（K4 实测把 app_open_external
    // 的 `url` 形参截丢了）。这里用括号平衡扫描，< 与 ( 都计深度。
    // 注意：i 是**行号**，不能直接当字符偏移用（text.slice(i,…) 会从文件开头第 i 个
    // 字符起切，把任意一行拦腰截断 —— K4 实测抓 app.rs 时 fnBody 从字符 60 起切，
    // 找到的是别的函数）。改用行拼接保证从 #[tauri::command] 那行开始。
    const fnBody = lines.slice(i, i + 30).join('\n');
    // T1a-L12：`fn name<…>` 只认泛型签名 —— 无泛型命令（`fn name(`）整条静默跳过。
    const fnAt = fnBody.search(/fn\s+\w+\s*[<(]/);
    if (fnAt < 0) continue;
    const openParen = fnBody.indexOf('(', fnAt);
    if (openParen < 0) continue;
    let depth = 0;
    let closeParen = -1;
    for (let p = openParen; p < fnBody.length; p++) {
      const c = fnBody[p];
      if (c === '(' || c === '<') depth++;
      else if (c === ')' || c === '>') {
        depth--;
        if (c === ')' && depth === 0) { closeParen = p; break; }
      }
    }
    if (closeParen < 0) continue;
    const paramsPart = fnBody.slice(openParen + 1, closeParen);
    // 剔除 `//` 注释行：注释与形参混在同一逗号分块时（如 residue.rs 的
    // `// ...默认备份...\n    backup: Option<bool>` 整块开头是 `/`），
    // `^([a-z_][a-z0-9_]*)\s*:` 匹配不到形参名 —— K4 实测把 `backup` 静默丢了。
    const sigClean = paramsPart
      .split('\n')
      .filter((l) => !l.trim().startsWith('//'))
      .join('\n');
    // 顶层逗号切分：< > 深度为 0 的逗号才是参数分隔（`WebviewWindow<R>` 里的逗号不计）
    depth = 0;
    const params = [];
    let cur = '';
    for (const ch2 of sigClean) {
      if (ch2 === '<') depth++;
      else if (ch2 === '>') depth--;
      if (ch2 === ',' && depth === 0) { params.push(cur.trim()); cur = ''; }
      else cur += ch2;
    }
    if (cur.trim()) params.push(cur.trim());
    const rustNames = [];
    for (const p of params) {
      const nm = p.match(/^([a-z_][a-z0-9_]*)\s*:/);
      if (!nm) continue;
      // `window`（WebviewWindow）与 `app`（AppHandle）都是 Tauri 框架注入参数，
      // 不是前端传参；preview_open_window 的 `app: AppHandle<R>` 若计入会误报。
      if (nm[1] === 'window' || nm[1] === 'app') continue;
      rustNames.push(nm[1]);
    }
    d6Compared++;
    rustNamesByCommand.set(cmdName, rustNames);
    // 前端有 / Rust 无
    for (const k of jsKeys) {
      const sn = camelToSnake(k);
      if (!rustNames.includes(sn) && !rustNames.includes('_' + sn)) {
        d6Bad.push(`${cmdName}@${rel}: 前端传 \`${k}\`，Rust 无 \`${sn}\``);
      }
    }
    // Rust 有 / 前端无（未登记白名单即红）
    // 注意：jsKeys 是 camelCase（optionId），rustNames 是 snake_case（option_id），
    // 直接 includes 会误报 30+ 条（K4 实测把 option_id 当成「前端未传」）。
    const snakeJsKeys = jsKeys.map(camelToSnake);
    const wl = PARAM_WHITELIST[cmdName] || [];
    for (const rn of rustNames) {
      if (!snakeJsKeys.includes(rn) && !wl.includes(rn)) {
        d6RustOnly.push(`${cmdName}@${rel}: Rust 有 \`${rn}\`，前端未传且未登记白名单`);
      }
    }
  }
}

// T1a-L02：扫描面地板——JS_METHOD_RE 失效时 jsParams=0，旧断言会「✓ D6 0 条」。
check(
  jsParams.size >= 40,
  `D6a. 带参通道扫描面地板（${jsParams.size} ≥ 40）`,
  jsParams.size >= 40 ? '' : '带参通道解析塌缩——JS_METHOD_RE 或前端写法已漂移',
);
// T1a-L12：逐命令比对条数地板（现算 93）。jsParams 地板挡不住「个别命令掉队」——
// 少一条只让分子小 1，只有逐命令计数能暴露签名解析失明。
check(
  d6Compared >= 90,
  `D6b. 逐命令参数对拍条数地板（${d6Compared} ≥ 90；T1a-L12）`,
  d6Compared >= 90 ? '' : `只比对了 ${d6Compared} 条命令 ⇒ 签名解析（fn 泛型/形参）或通道映射失明`,
);
check(
  d6Bad.length === 0 && d6RustOnly.length === 0,
  `D6. 前端 invoke 参数名与 Rust 形参对拍（camel→snake 归一，带参通道 ${jsParams.size}）`,
  d6Bad.length
    ? d6Bad.join('；')
    : d6RustOnly.length
      ? d6RustOnly.join('；')
      : '',
);
const paramWlBad = [];
for (const [cmdName, names] of Object.entries(PARAM_WHITELIST)) {
  const rustNamesForCmd = rustNamesByCommand.get(cmdName);
  const ch = [...channelMap.entries()].find(([, cmd]) => cmd === cmdName)?.[0];
  const snakeJsKeysForCmd = (jsParams.get(ch) || []).map(camelToSnake);
  for (const rn of names) {
    if (!rustNamesForCmd?.includes(rn)) paramWlBad.push(`PARAM_WHITELIST ${cmdName}.${rn} 不在 Rust 签名里（登记已失效）`);
    if (snakeJsKeysForCmd.includes(rn)) paramWlBad.push(`PARAM_WHITELIST ${cmdName}.${rn} 已在前端载荷里传递（豁免应删掉）`);
  }
}
check(
  paramWlBad.length === 0,
  'D6c. PARAM_WHITELIST 反向棘轮：登记形参真在 Rust 签名且真不在前端载荷',
  paramWlBad.join('；'),
);


// ---- G. 应用自建 ACL 清单：注册集 ⊆ ACL 允许集（R8-L07，2026-11-01）----
//
// 为什么需要这一组：`generate_handler!` 在**应用自建权限清单**存在时会按 capabilities
// 静默裁剪命令（tauri-macros 2.7.1 `command/handler.rs` 展开前跑 `filter_unused_commands`，
// 判据是 `tauri_utils::acl::read_allowed_commands()` 的 `has_app_acl`——为真时只保留
// capabilities 引用到的权限里 `commands.allow` 列出的命令，特征仅是构建期一条 println）。
// 被裁掉的命令**编译通过、运行期 not found**，`cargo check` 的 warning 计数里看不到，
// 而 D1~D6 数的全是源码文本 ⇒ 那种形态下全部照样绿。所以单独一条把「注册面 ⊆ 权限面」钉死。
//
// 口径（不是通用 ACL 解析器，只覆盖 Tauri 权限文件的既有形态）：
//   permissions/**/*.{toml,json} → 权限 / 权限集 / default 定义
//   capabilities/**/*.json       → 引用面（没被 capabilities 引用的应用权限不产生放行）
//   ACL 允许集 = 被引用到的应用权限（set / default 递归展开）里 commands.allow 的并集。
// 解析不了的形态**判红**（fail-closed）：静默跳过等于把这条闸门重新变成瞎的。
const PERM_DIR = join(TAURI_ROOT, 'src-tauri', 'permissions');
if (!existsSync(PERM_DIR)) {
  console.log(
    '⊘ G. 应用自建 ACL 清单检查未校验（src-tauri/permissions/ 不存在 ⇒ has_app_acl=false，SKIP：不是通过）',
  );
} else {
  /** 取 `[` … `]` 之间的单层字符串数组（权限文件里的数组只装字符串） */
  const quotedArrayAfter = (text, at) => {
    const open = text.indexOf('[', at);
    const close = open < 0 ? -1 : text.indexOf(']', open);
    if (close < 0) return null;
    return [...text.slice(open + 1, close).matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
  };
  /** TOML 权限文件 → [{ id, allow, members }]；只认 `[[permission]]` / `[[set]]` / `[default]` */
  const parseTomlPermissionFile = (text) => {
    const parts = text.split(/^[ \t]*\[\[?(permission|set|default)\]\]?[ \t]*$/m);
    const out = [];
    for (let i = 1; i < parts.length; i += 2) {
      const kind = parts[i];
      const body = parts[i + 1] ?? '';
      const idm = body.match(/^[ \t]*identifier[ \t]*=[ \t]*"([^"]+)"/m);
      const id = idm ? idm[1] : kind === 'default' ? 'default' : null;
      const am = body.match(/^[ \t]*commands(?:[ \t]*\.[ \t]*allow)?[ \t]*=/m);
      const pm = body.match(/^[ \t]*permissions[ \t]*=/m);
      out.push({
        id,
        allow: am ? quotedArrayAfter(body, am.index) ?? [] : [],
        members: pm ? quotedArrayAfter(body, pm.index) ?? [] : [],
      });
    }
    return out;
  };
  /** JSON 权限文件（PermissionFile 形状）→ 同上 */
  const parseJsonPermissionFile = (obj) => {
    const out = [];
    for (const p of Array.isArray(obj) ? obj : [obj]) {
      if (!p || typeof p !== 'object') continue;
      if (p.default) out.push({ id: 'default', allow: [], members: p.default.permissions ?? [] });
      for (const s of p.set ?? []) out.push({ id: s.identifier, allow: [], members: s.permissions ?? [] });
      for (const q of p.permission ?? []) {
        out.push({ id: q.identifier, allow: q.commands?.allow ?? [], members: [] });
      }
    }
    return out;
  };

  const aclBad = [];
  const aclDefs = new Map(); // identifier → { allow, members }
  const permFiles = walkFiles(PERM_DIR);
  for (const f of permFiles) {
    const rel = relative(TAURI_ROOT, f);
    let defs;
    try {
      if (f.endsWith('.toml')) defs = parseTomlPermissionFile(readFileSync(f, 'utf8'));
      else if (f.endsWith('.json')) defs = parseJsonPermissionFile(JSON.parse(readFileSync(f, 'utf8')));
      else {
        aclBad.push(`${rel}：不认识的权限文件扩展名（G 组解析器未覆盖，先扩展再放行）`);
        continue;
      }
    } catch (e) {
      aclBad.push(`${rel}：解析失败 ${e.message}`);
      continue;
    }
    if (!defs.length) {
      aclBad.push(`${rel}：没解析出任何权限/权限集定义（文件形态变了，G 组解析器要同步）`);
      continue;
    }
    for (const d of defs) {
      if (!d.id) {
        aclBad.push(`${rel}：有权限/权限集块缺 identifier`);
        continue;
      }
      aclDefs.set(d.id, { allow: d.allow, members: d.members });
    }
  }

  // capabilities 的引用面：带 `:` 前缀的是插件权限（core: / dialog: …），不产生应用命令放行
  const aclRefs = new Set();
  const capFiles = walkFiles(join(TAURI_ROOT, 'src-tauri', 'capabilities'), (n) => n.endsWith('.json'));
  for (const f of capFiles) {
    let cap;
    try {
      cap = JSON.parse(readFileSync(f, 'utf8'));
    } catch (e) {
      aclBad.push(`${relative(TAURI_ROOT, f)}：解析失败 ${e.message}`);
      continue;
    }
    for (const p of cap.permissions ?? []) {
      const id = typeof p === 'string' ? p : p?.identifier;
      if (typeof id === 'string' && !id.includes(':')) aclRefs.add(id);
    }
  }

  const aclAllowed = new Set();
  const expandAcl = (id, depth) => {
    if (depth > 8) {
      aclBad.push(`权限集展开超过 8 层（疑似自引用）：${id}`);
      return;
    }
    const d = aclDefs.get(id);
    if (!d) {
      aclBad.push(`capabilities 引用了不存在的应用权限/权限集 ${id}`);
      return;
    }
    for (const c of d.allow) aclAllowed.add(c);
    for (const m of d.members) expandAcl(m, depth + 1);
  };
  for (const id of aclRefs) expandAcl(id, 0);

  const aclRemoved = [...registered].filter((c) => !aclAllowed.has(c)).sort();
  check(
    aclBad.length === 0 && aclAllowed.size > 0 && aclRemoved.length === 0,
    `G. 注册命令 ⊆ 应用 ACL 允许集（注册 ${registered.size} / 允许 ${aclAllowed.size} / 引用 ${aclRefs.size}）`,
    aclBad.length
      ? aclBad.join('；')
      : aclAllowed.size === 0
        ? 'ACL 允许集为空：capabilities 没引用任何应用权限，generate_handler! 会把全部命令裁掉'
        : `这些注册命令不在任何被引用的应用权限里，构建期会被静默裁掉（运行期 not found）${JSON.stringify(aclRemoved)}`,
  );
  console.log(`  · G 组覆盖：权限文件 ${permFiles.length} 个 / capability 文件 ${capFiles.length} 个`);
}

// ---- F. 高危优化清单双源对拍（审查 L6） ----
// 后端 `HAZARD_IDS` 是「必须拿到 confirmedHighRisk 才放行」的闸门集合，前端
// `HAZARD_OPTION_IDS` 是「弹红色警示」的集合。两边各写一份、无机器校验时，漂移方向是
// **后端闸门失效**（前端不再弹警示、后端也不再要求确认），所以这里取交集差集判红。
const idsIn = (text, marker) => {
  const at = text.indexOf(marker);
  if (at < 0) return null;
  // 从 marker **末尾**起找收尾括号：Rust 的 `const HAZARD_IDS: &[&str] = &[` 中，
  // 类型标注 `&[&str]` 自带一个 `]`，从 marker 起点找会停在那儿、解析出空集合（本条 F
  // 第一次跑就是这么抓到自己的 bug 的）。
  const from = at + marker.length;
  const end = text.indexOf(']', from);
  if (end < 0) return null;
  return new Set([...text.slice(from, end).matchAll(/['"]([a-z0-9_]+)['"]/g)].map((m) => m[1]));
};
// 注意 marker 必须**吃到数组起始括号**：`const HAZARD_IDS: &[&str] = &[` 里的 `&[&str]`
// 也含 `]`，marker 截短会让下面的 indexOf(']') 在类型标注处就收尾、解析出空集合。
// v3 D4：optimizer.rs 拆成 commands/optimizer/ 目录，高危清单落在 catalog.rs。
// 读整个目录而不是点名某个文件——坐标再搬家也不用回来改这里，同时保留
// 「一个都找不到就判红」的 fail-closed 方向（idsIn 返回 null 即红）。
const readDirRs = (dir) =>
  readdirSync(dir)
    .filter((f) => f.endsWith('.rs'))
    .map((f) => readFileSync(join(dir, f), 'utf8'))
    .join('\n');
const rustOptSrc = readDirRs(join(cmdDir, 'optimizer'));
const jsOptSrc = readFileSync(join(TAURI_ROOT, 'src', 'scripts', 'optimizer.js'), 'utf8');
const rustHazard = idsIn(rustOptSrc, 'const HAZARD_IDS: &[&str] = &[');
const jsHazard = idsIn(jsOptSrc, 'const HAZARD_OPTION_IDS = new Set([');
if (!rustHazard || !jsHazard) {
  check(false, 'F. 高危清单双源对拍', '没找到 HAZARD_IDS / HAZARD_OPTION_IDS，清单被改名或删掉？');
} else {
  const onlyRust = [...rustHazard].filter((i) => !jsHazard.has(i));
  const onlyJs = [...jsHazard].filter((i) => !rustHazard.has(i));
  check(
    rustHazard.size > 0 && onlyRust.length === 0 && onlyJs.length === 0,
    `F. 高危清单双源一致（Rust ${rustHazard.size} / JS ${jsHazard.size}）`,
    onlyRust.length || onlyJs.length ? `Rust 独有 ${JSON.stringify(onlyRust)} / JS 独有 ${JSON.stringify(onlyJs)}` : '',
  );

  // ---- F2. 第三条腿：手写清单 ⇄ 数据层 risk=high（审查 v2-K3）----
  // F 只比两份手写清单，抓不到「数据层自认 high、两份清单都没登记」的漂移——v2-K3 漏的
  // 正是那 7 项（tf_appx 移除 25 个内置 UWP、tf_onedrive 彻底卸载 OneDrive，均
  // restoreAvailable:false 不可逆）。现在判据是「清单 ∪ risk==high」，于是清单侧要钉三件事：
  //   ① 清单里每个 id 都真在数据层存在（死条目会让这份清单看起来「已核对」，反向掩盖漂移）；
  //   ② 两侧的判据函数都没被退回成「只认清单」（文本锚点钉住，改回去即红）；
  //   ③ 数据层 high 的数量没有塌方（把 risk 批量降级成 medium 是绕开这条闸门的捷径）。
  // T1i-L04：数据层 high 条目现算（取数命令：node tools/check-channel-map.mjs）；2026-11-19 用户裁定 tf_svc_bulk / tf_drv_disable 降 medium（9→7）、nara_bcd_boot / nara_bcd_lowmem 降 medium（7→5）；BCD 必需集只剩 vsm。
  const HIGH_FLOOR = 5;
  const REQUIRED_HIGH = ['nara_bcd_vsm'];
  const optPath = join(TAURI_ROOT, 'src-tauri', 'data', 'optimizer-runtime.json');
  let optIds = null;
  let highIds = null;
  try {
    const arr = JSON.parse(readFileSync(optPath, 'utf8'));
    if (Array.isArray(arr)) {
      optIds = new Set(arr.map((o) => o && o.id));
      highIds = new Set(arr.filter((o) => o && o.risk === 'high').map((o) => o.id));
    }
  } catch { /* 读不到即下面判红 */ }
  if (!optIds || !highIds) {
    check(false, 'F2. 高危判据 ⇄ 数据层对拍', `读不到或不是数组：${optPath}`);
  } else {
    const dead = [...rustHazard].filter((i) => !optIds.has(i));
    // 判据②（Rust 侧）：union 公式必须仍在**执行链的判定路径上**被调用。
    // M1（2026-10-03）之后调用点从 `optimizer_run` 内联搬进了 `preflight_reason`
    // （批量预检与单条执行同源），所以锚点不再只认 `&opt, &option_id` 那一种写法——
    // 但**必须**同时钉住两件事，否则这条断言会被「把 union 判据删掉」骗过：
    //   ① `preflight_reason` 函数体里真的有 union 调用，且带 restore 方向豁免；
    //   ② `optimizer_run` 走的是 `preflight_reason`，没有自己另判一份。
    const pfAt = rustOptSrc.indexOf('fn preflight_reason');
    const preflightFn = pfAt >= 0 ? rustOptSrc.slice(pfAt, pfAt + 2000) : '';
    const preflightCallsUnion =
      preflightFn !== '' &&
      /needs_high_risk_confirm\(\s*&?opt\s*,\s*&?option_id\s*\)/.test(preflightFn) &&
      /if\s*!restore\s*&&\s*needs_high_risk_confirm\(/.test(preflightFn);
    const runDelegates = /match\s+preflight_reason\(&opt,\s*&option_id,\s*p\.restore\)/.test(rustOptSrc);
    const rustUnion = rustOptSrc.includes('fn needs_high_risk_confirm') && preflightCallsUnion && runDelegates;
    const jsUnion = jsOptSrc.includes('function needsHazardConfirm(opt)')
      && jsOptSrc.includes('needsHazardConfirm(opt)) runParams.confirmedHighRisk');
    const missingRequiredHigh = REQUIRED_HIGH.filter((id) => !highIds.has(id));
    check(
      dead.length === 0 && rustUnion && jsUnion && highIds.size >= HIGH_FLOOR && missingRequiredHigh.length === 0,
      `F2. 高危判据三条对拍（清单 ${rustHazard.size} ∪ 数据层 high ${highIds.size}）`,
      !rustUnion || !jsUnion
        ? '判据被退回「只认手写清单」：缺 union 公式锚点（Rust：preflight_reason 内须调 needs_high_risk_confirm 且带 restore 方向豁免，optimizer_run 须委托它；JS：needsHazardConfirm）'
        : dead.length
          ? `清单里有数据层不存在的死条目 ${JSON.stringify(dead)}`
          : highIds.size < HIGH_FLOOR
            ? `数据层 risk=high 只剩 ${highIds.size} 项（下限 ${HIGH_FLOOR}）——是否有人批量降级绕过闸门`
            : missingRequiredHigh.length
              ? `必需高危项被降档/删除：${missingRequiredHigh.join(', ')}`
            : ''
    );
  }
}

// ---- M. 命令清单 ⇄ 生成物对拍（P4 命令清单化） ----
// CHANNEL_MAP 的条目区是 tools/command-manifest.json 的生成物（lib.rs generate_handler! 与
// 两张 MUST 表同出该清单）；A~G 组管的是各表与其真源快照的对拍，本组管「清单 ⇄ 生成物」
// 逐字对拍（同 gen-command-manifest --check 口径，一并对拍另外两处生成区）。
// 清单漏改、漏跑生成器、手改生成区，都会在这里红。
{
  const mres = checkZones();
  check(
    mres.ok,
    'M. 命令清单 ⇄ 生成物一致（command-manifest ⇄ 三处生成区：lib.rs / tauri-api.js / check-guard-tiers 两张 MUST 表）',
    mres.ok ? '' : mres.problems.join('；'),
  );
}

// ---- 迁移进度报告 ----
const migrated = [...mapped].filter(v => registered.has(v));
const total = channelMap.size + sendMap.size;
console.log(`\n迁移进度：Rust 已注册命令 ${registered.size} 条；` +
  `invoke 通道 ${channelMap.size} 中已迁 ${[...channelMap.values()].filter(v => registered.has(v)).length}，` +
  `send 通道 ${sendMap.size} 中已迁 ${[...sendMap.values()].filter(v => registered.has(v)).length}`);
console.log(`未迁移 invoke 通道（前 20）：${[...channelMap.entries()].filter(([, v]) => !registered.has(v)).slice(0, 20).map(([k]) => k).join(', ')}`);

if (STRICT) {
  const pending = [...channelMap.values(), ...sendMap.values()].filter(v => !registered.has(v));
  check(pending.length === 0 && notRegistered.length === 0, `E. 默认 strict：全部 ${total} 条通道均已迁移`, pending.length ? `仍缺 ${pending.length} 条` : '');
} else {
  console.log('⊘ --allow-pending：未迁移通道只统计不判失败（本节未校验，不是通过）');
}

console.log(`\n${fail === 0 ? '门禁通过' : `${fail} 项未通过`}`);
process.exit(fail === 0 ? 0 : 1);
