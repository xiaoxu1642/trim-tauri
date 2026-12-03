'use strict';
// tools/review-units.mjs —— 审查单元台账唯一真源（多 agent 派单的分工表）
//
// 为什么这张表必须在**跟踪文件**里：v4 战役的单元清单只存在于本机资料区的文档表里，于是
// 「卡片由表生成、表腐烂则卡片跟着烂」（实测：11 处静态数字错、3 张卡片照抄已作废红线、
// 一份分报告派单时基线文件根本不存在），而且新增目录会**静默退出审查台账**——与
// check-guard-tiers 那条「搬进子目录的命令自动退出档位台账」是同一类假绿。
// 本表把「谁审哪些文件」变成可机检的代码，判据实现只有一份（AGENTS §5.16 N6）：
// 文档只写角色与判据，不复制清单；规模一律由 tools/check-review-units.mjs 现算。
//
// 规模口径由本仓唯一实现定义：**UTF-8 非空行**（等价 pwsh7 的 `Get-Content | Where Trim -ne ''`；
// PS 5.1 按 cp936 解码会吞换行、少算行数，v4 实测撞过，不许再用它出规模）。
//
// 认领语义（**先到先得**，按本表数组顺序）：
//   - `files` 显式点名（相对仓库根，正斜杠）；
//   - `dirs` 目录认领：{dir, ext?, depth?, onlyPrefix?, notPrefix?}，只认领此前无人认领的文件；
//   - 所以「其余」类单元必须排在同目录的点名单元之后——新增文件自动落进「其余」单元，
//     不会没人审，但单元超上限会被 U2 判红，逼人来重切（这是刻意的棘轮方向）。
//   - `generated` 从「需精读规模」里剔除，只进抽验清单（生成物逐行读没有意义）。

/** 单单元精读行数上限（2026-10-09 用户拍板：8000；6000 会逼着把红线层拆散，弃）。 */
export const CAP_LINES = 8000;

/** U5 地板：单元数塌到这个数以下 = 表烂了，不是仓库变小了。 */
export const FLOOR = { longitudinal: 20, cross: 10, antiPattern: 6 };

/**
 * 认领根：U4「每个文件必须被恰好一个纵向单元认领」的并集来源。
 * depth:1 = 只看该目录直属文件（commands 顶层与其三个子域分属不同单元）。
 */
export const AUDIT_ROOTS = [
  { dir: 'src-tauri/src', ext: ['.rs'], depth: 1 },
  { dir: 'src-tauri/src/engine', ext: ['.rs'], depth: 1 },
  { dir: 'src-tauri/src/engine/native', ext: ['.rs'], depth: 1 },
  { dir: 'src-tauri/src/commands', ext: ['.rs'], depth: 1 },
  // P2（2026-11-17）：state.rs 按域拆成 state/ 子目录（panel/diagnostics/file_tools/infra），
  // 无专属根则五个文件落在所有认领根之外（U1b/U3 判红）。
  { dir: 'src-tauri/src/commands/state', ext: ['.rs'] },
  { dir: 'src-tauri/src/commands/uninstall', ext: ['.rs'], depth: 1 },
  { dir: 'src-tauri/src/commands/optimizer', ext: ['.rs'] },
  { dir: 'src-tauri/src/commands/cleanup', ext: ['.rs'] },
  { dir: 'src-tauri/src/pwsh', ext: ['.rs'] },
  { dir: 'src-tauri/src/security', ext: ['.rs'] },
  { dir: 'src-tauri/src/diag', ext: ['.rs'] },
  { dir: 'src/scripts', ext: ['.js'], depth: 1 },
  { dir: 'src/vendor', ext: ['.js'], depth: 1 },
  { dir: 'src/styles', ext: ['.css'], depth: 1 },
  { dir: 'src', ext: ['.html'], depth: 1 },
  { dir: 'native-scanner/src', ext: ['.rs'] },
  { dir: 'native-scanner/tests', ext: ['.rs'] },
  { dir: 'tools', ext: ['.mjs'], depth: 1 },
  { dir: 'tools/lib', ext: ['.mjs'], depth: 1 },
  { dir: 'tools/fixtures', depth: 2 },
  { file: 'tools/rule-schema.json' },
  { dir: 'src-tauri/data', ext: ['.json'], depth: 1 },
  { dir: 'src-tauri/capabilities', ext: ['.json'], depth: 1 },
  { dir: 'src-tauri/tests' },
  { file: 'src-tauri/tauri.conf.json' },
  // 2026-11-11 方案 v2.1 扩根：此前这些跟踪文件在认领根之外，U4 永远看不见它们
  //（全仓 407 件跟踪 vs 根内 342 件的差额里，有活消费方的代码/数据面）。
  { file: 'src-tauri/build.rs' },
  { file: 'src-tauri/examples/scan.rs' },
  { file: 'src-tauri/Cargo.toml' },
  { file: 'src-tauri/Cargo.lock' },
  { file: 'native-scanner/Cargo.toml' },
  { file: 'native-scanner/Cargo.lock' },
  { dir: 'src-tauri/ps', ext: ['.ps1'] },
  { file: 'tools/reg-ownership.json' },
  { file: 'latest-atomgit.json' },
];

const E = 'src-tauri/src/engine';
const N = `${E}/native`;
const C = 'src-tauri/src/commands';
const U = `${C}/uninstall`;
const S = 'src/scripts';

/** 纵向单元：认领具体文件，一个文件只归一个单元（顺序即优先级）。 */
export const UNITS = [
  // ── Rust 侧 ──
  {
    id: 'R8', owner: 'sub', name: '入口与命令注册',
    files: ['src-tauri/src/lib.rs', 'src-tauri/src/main.rs'],
    contract: 'generate_handler! 注册面 / 建窗握手 / with_browser_args',
    boundary: '只审注册面与建窗握手；命令体内逻辑归各域单元',
    gates: ['check-guard-tiers', 'check-channel-map'],
  },
  {
    id: 'R6a', owner: 'main', name: 'engine 红线核心（主 agent 自审）',
    files: [`${E}/guard.rs`, `${E}/protect.rs`, `${E}/paths.rs`, `${E}/snapshot.rs`,
      `${E}/systembin.rs`, `${E}/rules_signature.rs`, `${E}/rule_schema.rs`,
      `${E}/mod.rs`],
    contract: 'guard 档位 / protect 受保护路径 / 数据目录 / 快照槽 / 规则验签',
    boundary: '产出《红线口径基线》，定性优先于任何域单元；条目单列、不并入 subagent 已审统计',
    // 2026-10-25 B1：protect.rs 接入 P0-4 父链闸后本单元 8075 行越 U2 的 8000 上限。
    // 按本门禁自述口径「优先按页面/执行链，其次按目录」把 PS 双通道编译器 pssteps.rs
    // （整包 2210 行）切给紧随其后点名的 R6c —— 上限不放宽，其余红线件留在本单元。
    gates: ['check-guard-tiers', 'check-ps-callsites', 'check-rule-schema-sync'],
  },
  {
    id: 'R6d', owner: 'sub', name: 'engine 注册表备份执行链',
    files: [`${E}/reg_backup.rs`],
    contract: '注册表备份读写 / 导入还原 / 失败坐标与形状契约',
    boundary: '红线口径一律引用 R6a 基线、不自解释；触发备份的命令体归各自域单元',
    gates: ['check-delete-callsites', 'check-registry-delete-guard'],
  },
  {
    // 必须排在 R6b 之前：R6b 用 engine 顶层目录兜底认领，兜底只吃此前无人认领的文件。
    id: 'R6c', owner: 'sub', name: 'engine 步骤编译（pssteps 双通道）',
    files: [`${E}/pssteps.rs`],
    contract: 'PS 步骤编译器 / 收件箱脚本与原生步骤两条通道的产出形状',
    boundary: '红线口径一律引用 R6a 基线、不自解释；PS 执行咽喉 run_inbox_script 归 R7，本单元只审步骤组装',
    gates: ['check-ps-callsites', 'check-ps-extraction'],
  },
  {
    id: 'R6b', owner: 'sub', name: 'engine 其余（外设/图标/系统信息）',
    dirs: [{ dir: E, ext: ['.rs'], depth: 1 }],
    contract: 'restore_pack / optimization_state / shellicon / winhttp / pnp / sysrestore 等',
    boundary: '红线口径一律引用 R6a 基线、不自解释；engine::native 归 R5a/R5b',
    gates: ['check-guard-tiers', 'check-data-parity'],
  },
  {
    id: 'R5a', owner: 'sub', name: 'native 清理（删除出口与执行链）',
    files: [`${N}/cleanup.rs`],
    contract: '删除出口 / shellex 与 winx 启停',
    boundary: 'engine 顶层口径归 R6a；删除闸数按基线核，不核存在性；启动项执行层归 R5d',
    gates: ['check-delete-callsites', 'check-native-hygiene'],
  },
  {
    // A6-M01 保真写回后 contextmenu.rs 非空行增长，R5a 原两文件包超过 U2
    // 行数上限（node tools/check-review-units.mjs 现算）。沿用 R5c/R5d/R5e
    // 同一处置：按执行链把右键启停单独切出，上限不放宽。必须排在 R5a
    // 之后、R5b 目录兜底之前。
    id: 'R5f', owner: 'sub', name: 'native 右键管理（shellex 与 winx 启停）',
    files: [`${N}/contextmenu.rs`],
    contract: 'shellex 与 winx 启停 / shellnew Classes 保真写回',
    boundary: 'engine 顶层口径归 R6a；删除闸数按基线核，不核存在性；启动项执行层归 R5d',
    gates: ['check-native-hygiene', 'check-delete-callsites'],
  },
  {
    // 2026-10-27 B1（v7.2 全仓重审 P0）：R5a 接入启动项任务臂准入
    // （`task_container_verdict` / `require_scan_origin` / `task_scan_tree_check` 三道闸
    // + 端到端验收用例）后整包越 U2 上限（取数：`node tools/check-review-units.mjs`
    // 的 U2 输出）。按本门禁自述口径
    // 「优先按执行链」把**启动项执行层**单独切成一个单元，上限不放宽 ——
    // 与 2026-10-25 把注册表读写切给 R5c 同一处置。
    //
    // 必须排在 R5b 之前：R5b 用 engine/native 目录兜底认领，兜底只吃此前无人认领的文件
    // （同 R5c / R6c 先例）。startup.rs 若被 R5b 兜底吃掉，本单元就成死条目。
    id: 'R5d', owner: 'sub', name: 'native 启动项执行层（扫描/启停/删除与台账）',
    files: [`${N}/startup.rs`],
    contract: '启动项扫描 / 启停 / 删除三臂与「Trim 禁用台账」；计划任务两臂的容器准入与来源校验（R5a-M01）',
    boundary: '红线口径一律引用 R6a 基线；注册表原语与禁删面真源归 R5c；本单元只审启动项链路的判定与执行',
    gates: ['check-delete-callsites', 'check-native-hygiene', 'check-registry-delete-guard'],
  },
  {
    // 必须排在 R5b 之前：R5b 用 engine/native 目录兜底认领，兜底只吃此前无人认领的文件
    // （同 R6c 先例）。registry.rs 是高扇入底层（三态读器 / 枚举 / 写侧原语都在里面），
    // 2026-10-25 P1-6G 给它加缓冲增长与 incomplete 档后，R5b 整包 8046 行越 U2 的 8000
    // 上限；按本门禁自述口径「优先按执行链」把注册表读写单独切成一个单元，上限不放宽。
    id: 'R5c', owner: 'sub', name: 'native 注册表读写（三态读器与枚举原语）',
    files: [`${N}/registry.rs`],
    contract: 'read_reg_value_state 三态 / 值名枚举的增长缓冲与 incomplete / reg_restore_write·delete 的幂等口径',
    boundary: '红线口径一律引用 R6a 基线；「读不出来」不得折成「不存在」是本单元唯一真源，业务侧不许再抄一套',
    gates: ['check-native-hygiene', 'check-delete-callsites'],
  },
  {
    // 2026-11-01 P1（R5b-M01/M02 任务 XML 与系统根 + M03 句柄收口）后 R5b 整包越过
    // U2 的 8000 上限。沿用 R5c / R5d 同一处置：按执行链把「外部进程与外设」切出，
    // 上限不放宽。必须排在 R5b 之前 —— R5b 是 engine/native 的目录兜底认领位。
    id: 'R5e', owner: 'sub', name: 'native 外部进程与外设（计划任务备份 / 服务启停）',
    files: [`${N}/process.rs`, `${N}/peripheral.rs`, `${N}/services.rs`],
    contract: '顽固软件计划任务 XML 备份与回建 / 外设优化读写 / 服务启停原语',
    boundary: '外部进程与句柄卫生与 A5 交叉；启动项执行层归 R5d，注册表原语归 R5c',
    gates: ['check-native-hygiene', 'check-system-bin', 'check-delete-callsites'],
  },
  {
    id: 'R5b', owner: 'sub', name: 'native 其余（扫描/诊断/系统面板）',
    dirs: [{ dir: N, ext: ['.rs'] }],
    contract: 'runtimes_net / diagnostics / syspanel / maintenance / paths_scan 等（bsod 与体检已于 2026-10-12 退役；注册表读写已于 2026-10-25 切给 R5c；进程与外设已于 2026-11-01 切给 R5e）',
    boundary: '外部进程与句柄卫生与 A5 交叉，本单元只审域内逻辑',
    gates: ['check-native-hygiene', 'check-system-bin'],
  },
  {
    id: 'R1a', owner: 'sub', name: 'commands 顶层·设置与更新链',
    files: [`${C}/settings.rs`, `${C}/updater.rs`, `${C}/elevate.rs`, `${C}/appearance.rs`,
      `${C}/state/mod.rs`, `${C}/state/panel.rs`, `${C}/state/diagnostics.rs`, `${C}/state/file_tools.rs`, `${C}/state/infra.rs`, `${C}/log.rs`, `${C}/misc.rs`, `${C}/system.rs`, `${C}/syspanel.rs`,
      `${C}/app.rs`, `${C}/paths.rs`, `${C}/benchhistory.rs`, `${C}/residue.rs`, `${C}/overview.rs`,
      `${C}/maintenance.rs`, `${C}/device.rs`, `${C}/mod.rs`], // preview.rs 随预览子窗退役删除（2026-10-13）
    contract: 'settings 读写 / updater 验签 / 提权入口 / 状态真源',
    boundary: '提权与高危确认字段是本单元红线；扫描与查询类命令归 R1b',
    gates: ['check-guard-tiers', 'check-confirm-danger', 'check-updater-pubkey'],
  },
  {
    id: 'R2a', owner: 'sub', name: 'uninstall 残留链（扫描→更新）',
    files: [`${U}/residue.rs`, `${U}/residue_update.rs`,
      `${U}/backup_report.rs`, `${U}/vendor_registry.rs`, `${U}/dead.rs`, `${U}/authenticode.rs`,
      `${U}/helpers.rs`, `${U}/mod.rs`,
      // P2：跨契约面回归网移入 R2c（整目录认领被新增代码顶破 U2 上限后重切）。
      // P2-02：gameclean.rs 是「游戏残留」扫描（消费 uninstall 平台索引），
      // 显式点名优先于 R1b 的 commands 目录兜底（否则 R1b 超 8000 行单元上限）
      `${C}/gameclean.rs`],
    contract: '残留两链 / 规则库消费侧 / 游戏残留扫描',
    boundary: '孤儿扫描族与列表执行归 R2b；窄窗口集档位以 check-guard-tiers 现算为准',
    gates: ['check-residue-rule-contract', 'check-data-parity'],
  },
  {
    id: 'R1d', owner: 'sub', name: 'commands 顶层·扫描与度量链',
    // 2026-10-14 从 R1b 切出：R1b 的目录兜底把新增命令文件全接住，本轮 fileclean 落了
    // 真机对拍用例后整包 8172 行撞 U2 上限 8000。切法按执行链（两条都是「重 IO 采集 +
    // 结果分槽」），不按目录对半切——对半切会让 finder/fileclean 两条删除链各剩一半上下文。
    // **必须排在 R1b 之前**：认领 precedence 是「先点名的显式 files 赢过后出现的目录兜底」
    // （R1a/R2a 同理），排后面会被判 U3「点名成了装饰」。
    files: [`${C}/finder.rs`, `${C}/fileclean.rs`, `${C}/diskbench.rs`, `${C}/netcheck.rs`,
      `${C}/realtime.rs`, `${C}/memory.rs`, `${C}/aidesc.rs`],
    contract: '磁盘分析器逐层 du / 文件清理扫描与执行 / 磁盘测速 / 网络检测 / 实时与内存度量 / AI 描述生成',
    boundary: '清理规则引擎与 PLANFILE 行协议归 R4/N1a；native 执行层归 R5a/R5b；本单元只审命令体与分槽',
    gates: ['check-guard-tiers', 'check-channel-map', 'check-scan-rule-diff', 'check-delete-exits'],
  },
  {
    id: 'R1b', owner: 'sub', name: 'commands 顶层·系统与运行环境链（新增命令文件自动落入）',
    dirs: [{ dir: C, ext: ['.rs'], depth: 1 }],
    files: [`${C}/contextmenu.rs`, `${C}/startup.rs`, `${C}/fonts.rs`, `${C}/quickcmds.rs`,
      `${C}/runtimes.rs`, `${C}/models.rs`, `${C}/peripheral.rs`, `${C}/processmanager.rs`],
    contract: '右键菜单 / 启动项与 RunOnce 批准位 / 字体 / 快捷命令 / 运行时与网络重置 / GPU 模型 / 外设 / 进程面板',
    boundary: '不含三个子目录域；native 执行层归 R5a/R5b；扫描与度量链归 R1d',
    gates: ['check-guard-tiers', 'check-channel-map', 'check-ps-callsites'],
  },
  {
    id: 'R2b', owner: 'sub', name: 'uninstall 孤儿与执行（列表/运行/七类孤儿）',
    // P2：整目录认领被新增代码顶破 U2 上限，按门禁自述口径「优先按页面/执行链」重切 ——
    // 跨契约面的回归网 `residue_trace_tests.rs`（无法归属单一契约面）单独成 R2c 单元，
    // 本单元改为显式文件列表（`residue_trace_tests.rs` 归 R2c）。
    files: [
      `${U}/appx.rs`, `${U}/capability_orphan.rs`, `${U}/com_orphan.rs`,
      `${U}/drivers_orphan.rs`,
      `${U}/ifeo_orphan.rs`, `${U}/list_run.rs`, `${U}/minifilter_orphan.rs`,
      `${U}/ownership.rs`, `${U}/run_keys.rs`, `${U}/services_orphan.rs`,
    ],
    contract: 'uninstall_run 等待链 / services_orphan / game_platform_orphan / run_keys / com_orphan 等',
    boundary: '等待链「不强杀卸载器、超时如实上报」是红线（AGENTS §5.24）',
    gates: ['check-delete-exits', 'check-guard-tiers'],
  },
  {
    id: 'R2c', owner: 'sub', name: 'uninstall 跨契约回归网（残留/追踪）',
    files: [`${U}/residue_trace_tests.rs`],
    contract: 'list_run 第三方模块口径 / residue 前缀反查 / 本机学习库判定 / C3 阈值表 / M2 静默知识',
    boundary: '跨契约面回归网，无法归属单一域文件；实现搬走即反映成编译错误',
    gates: ['check-delete-exits'],
  },
  {
    // P2：R2b 仍超 U2 上限，按「按页面/执行链」把两个**平台孤儿扫描族**单列 ——
    // 它们与列表执行链是两回事：一个扫「某个平台装了哪些游戏」，一个跑卸载动作。
    id: 'R2d', owner: 'sub', name: 'uninstall 平台孤儿扫描族（Steam/Epic/Wine 等）',
    files: [`${U}/game_platform_orphan.rs`],
    contract: '平台索引构建（Steam/Epic/Wine/腾讯 等） / 孤儿游戏目录扫描 / 平台目录闸',
    boundary: '列表执行链与等待链归 R2b；本单元只审平台索引与孤儿目录扫描',
    gates: ['check-delete-exits', 'check-guard-tiers'],
  },
  {
    // v7.2-C04 重切：optimizer 整目录 8148 行被新增的方向分流/契约测试顶破 U2 上限
    //（8000），按本门禁自述的口径「优先按页面/执行链」拆成执行链与目录面板两单元。
    id: 'R3', owner: 'sub', name: 'commands/optimizer 执行链（组装/回读/值级还原）',
    files: [
      'src-tauri/src/commands/optimizer/apply.rs',
      'src-tauri/src/commands/optimizer/backup_restore.rs',
      'src-tauri/src/commands/optimizer/subitems.rs',
      'src-tauri/src/commands/optimizer/restore_point.rs',
    ],
    contract: 'assemble_steps 方向分流 / preflight 三态 / verify_applied 与值级还原回写回读',
    boundary: '灰态三源并集与写入坐标侧表是本单元专属红线；restore 方向分流必须在组装链最前（R3-K01）',
    gates: ['check-optimizer-write-contract', 'check-optimizer-dynamic'],
  },
  {
    id: 'R3b', owner: 'sub', name: 'commands/optimizer 目录与面板（枚举/聚合/契约测试）',
    files: [
      'src-tauri/src/commands/optimizer/overview.rs',
      'src-tauri/src/commands/optimizer/catalog.rs',
      'src-tauri/src/commands/optimizer/advice.rs',
      'src-tauri/src/commands/optimizer/bcd.rs',
      'src-tauri/src/commands/optimizer/contract_tests.rs',
      'src-tauri/src/commands/optimizer/mod.rs',
    ],
    contract: '目录装载与验签 / 面板聚合 / 批量预检出口 / 跨面契约回归网',
    boundary: '批量预检 rejected[].reason 与单条执行同源（preflight_reason 单点，R3-K01 后含 NoRestorePath）',
    gates: ['check-optimizer-write-contract'],
  },
  {
    id: 'R4', owner: 'sub', name: 'commands/cleanup·规则与备份',
    files: ['backup.rs', 'contract_tests.rs', 'mod.rs', 'policy.rs', 'preview_assets.rs', 'recycle_bin.rs', 'rules.rs', 'state.rs']
      .map(f => `${C}/cleanup/${f}`),
    contract: 'rules / backup / state / recycle_bin / preview_assets 与其契约回归网',
    boundary: '「常规清理固定永久删」是唯一受控例外，核五道约束别核存在性',
    gates: ['check-data-parity', 'check-scan-rule-diff'],
  },
  {
    id: 'R4b', owner: 'sub', name: 'commands/cleanup·扫描执行链',
    files: [`${C}/cleanup/scan_execute.rs`],
    contract: 'scan_execute / 快照槽接线 / 行协议累积器 / 占用检测与结束进程',
    boundary: '扫描执行链单独成单元：P1 后本文件与 R4 其余源码合计越过 8000 行上限',
    gates: ['check-scan-rule-diff'],
  },
  {
    id: 'R7', owner: 'sub', name: 'PS 执行层与安全基元',
    files: ['src-tauri/src/safestorage.rs'],
    dirs: [{ dir: 'src-tauri/src/pwsh' }, { dir: 'src-tauri/src/security' }, { dir: 'src-tauri/src/diag' }],
    contract: 'run_inbox_script 唯一咽喉 / atomic_write_json / update_json 三态 / SECRET_MASK',
    boundary: 'PS 单一入口与原子写是本单元红线；调用点合规性归各调用方单元',
    gates: ['check-ps-callsites', 'check-ps-extraction', 'check-fail-closed'],
  },

  // ── 前端 ──
  {
    id: 'F2', owner: 'sub', name: '契约层 tauri-api.js',
    files: [`${S}/tauri-api.js`],
    contract: 'CHANNEL_MAP 通道→命令唯一真源 / preload 白名单',
    boundary: '只审映射表与转发；通道后端实现归 Rust 各单元',
    gates: ['check-channel-map'],
  },
  {
    id: 'F1b', owner: 'sub', name: '设计系统脚本与子窗样式',
    files: [`${S}/ds.js`, 'src/styles/ds.css'],
    contract: 'ds.esc / ds.escAttr / ds.fmtBytes / bindCheckboxKeys',
    boundary: '转义与字节格式化唯一真源，禁本地实现',
    gates: ['check-escape-delegation', 'check-a11y'],
  },
  {
    // P0 子窗 CSS 按需（2026-10-12）拆出的主窗专属页面样式。必须排在 F1a 之前：
    // 目录认领只吃「此前无人认领」的文件，先点名才能把它从 F1a 的 styles 目录里摘走。
    id: 'F1c', owner: 'sub', name: '主窗页面样式（子窗不加载）',
    files: ['src/styles/main-pages.css'],
    contract: '只允许出现四个子窗语料都不引用的选择器 / 不得定义 :root token',
    boundary: '与 main.css 同特异度且共享 token 的规则必须留在 main.css（层叠顺序防线，见 check-subwindow-css）',
    gates: ['check-subwindow-css', 'check-contrast', 'check-css-tokens'],
  },
  {
    id: 'F1a', owner: 'sub', name: '设计系统 token（main.css，分段审）',
    // litebox.css 是 vendored 第三方灯箱样式（除登记适配外与上游一致），不进 token 精读单元
    dirs: [{ dir: 'src/styles', ext: ['.css'], notPrefix: ['main-pages', 'litebox'] }],
    segmented: true,
    segmentBy: '锚点子串分段（token 基础段 / 组件段 / 动效与材质段），禁写行号（AGENTS §5.19）',
    contract: 'token 唯一真源 / 圆角档位 / --lg-glass-floor / --ease-standard',
    boundary: '单文件超上限，按段派读；禁离表色与装饰性氛围光',
    gates: ['check-css-tokens', 'check-contrast'],
  },
  {
    id: 'F3', owner: 'sub', name: '引导与窗口',
    files: [`${S}/app.js`, `${S}/splash.js`, `${S}/theme-boot.js`, `${S}/theme.js`,
      `${S}/window-material.js`, `${S}/intro.js`, `${S}/logger.js`, `${S}/modal.js`, `${S}/sub-toast.js`],
    dirs: [{ dir: 'src', ext: ['.html'], depth: 1 }],
    contract: 'init() 幂等台账 / 黑闪握手 / CSP meta / 开屏走场',
    boundary: '「窗口刻意设计」清单见《本项目审查方案》第四部分白名单，不许当缺陷报',
    gates: ['check-csp-consistency', 'check-html-contract', 'check-idle-scripts'],
  },
  {
    id: 'F5', owner: 'sub', name: '视觉特效',
    files: [`${S}/liquid-glass.js`, `${S}/spotlight.js`, `${S}/tilt.js`, `${S}/mouse-trail.js`, `${S}/xtable.js`],
    contract: '加载序依赖 / prefers-reduced-motion 实时求值 / 玻璃面 floor',
    boundary: 'spotlight 必须在 liquid-glass 之后（既成契约）',
    gates: ['check-contrast', 'check-css-tokens'],
  },
  {
    // 2026-10-16 拆成两半：C1-1（占用查询页）落地后合并形态 8089 非空行已越 U2 的
    // 8000 上限（触发点是 cleanup.js 的 C1-1 接线 +135 行）。按「清理/卸载 vs 系统页
    // 杂项」两条链切，保留原「清理与卸载链」名字给前半，归属关系不挪文件。
    id: 'F4a1', owner: 'sub', name: '清理与卸载链脚本',
    files: [`${S}/cleanup.js`, `${S}/memoryclean.js`, `${S}/uninstall.js`, `${S}/residue-window.js`,
      // LiteBox 灯箱（vendored，MIT）：图片预览的唯一 UI 承载件，随 cleanup 链消费
      'src/vendor/litebox.js', 'src/styles/litebox.css'],
    contract: '清理/内存/卸载链各页面渲染 ⇄ 命令回执消费口径；vendored 灯箱的受控适配以文件头注登记为准',
    boundary: '状态真源分裂（localStorage 镜像 vs 后端真源）是本单元红线',
    gates: ['check-channel-map', 'check-a11y'],
  },
  {
    id: 'F4a2', owner: 'sub', name: '维护·启动与系统页链脚本',
    files: [`${S}/peripheral.js`, `${S}/quickcmds.js`, `${S}/quickcmds-data.js`,
      `${S}/maintenance.js`, `${S}/startup.js`, `${S}/contextmenu.js`, `${S}/pathbinding.js`],
    contract: '维护/启动项/右键菜单/路径绑定等系统页渲染 ⇄ 命令回执消费口径',
    boundary: '状态真源分裂（localStorage 镜像 vs 后端真源）是本单元红线',
    gates: ['check-channel-map', 'check-a11y'],
  },
  {
    id: 'F4b', owner: 'sub', name: '优化与查询链脚本',
    files: [`${S}/optimizer.js`, `${S}/finder.js`, `${S}/overview.js`,
      `${S}/diskbench.js`, `${S}/netspeed.js`, `${S}/netspeed-detector.js`,
      `${S}/netcheck.js`, `${S}/realtime.js`, `${S}/processes.js`],
    contract: '优化项执行 / 磁盘查找 / 测速 / 实时视图',
    boundary: '灰态与回执三态的消费侧形状按 R3/R4 契约写',
    gates: ['check-channel-map', 'check-treemap-layout'],
  },
  {
    // P2：F4b 被新增代码顶破 U2 上限，按「按页面/执行链」把**独立窗口脚本**
    // 单列 —— 模型选择器、模型详情窗与进程管理面板各自成窗，与优化/查询执行链无耦合。
    id: 'F4d', owner: 'sub', name: '模型选择器与进程面板窗口脚本',
    files: [`${S}/modelpicker.js`, `${S}/models-window.js`, `${S}/process-manager-window.js`],
    contract: '模型选择器弹窗 / 进程管理面板窗口的渲染与事件',
    boundary: '只审这些独立窗口脚本；主优化页与查询链归 F4b',
    gates: ['check-channel-map', 'check-subwindow-init'],
  },
  {
    id: 'F4c', owner: 'sub', name: '系统面板与更新脚本（新增前端脚本自动落入）',
    dirs: [{ dir: S, ext: ['.js'], depth: 1 }],
    // v7.2 P1 · F4c-L15：`icon-fallback.js` 从本表摘掉 —— 它被标 generated 却没有任何生成器
    // （现算 tools/ 里除本台账外无人点名它），内容是人写的同源兜底取法与订正说明。
    // 「generated」的语义是**逐行读没有意义**，把手写模块放进来等于静默把它移出精读台账。
    generated: [`${S}/cleanup-fallback.generated.js`],
    contract: 'syspanel / sysrestore / runtimes / fontmanager / deviceinfo / updater-ui 等（preview-window 已退役）',
    boundary: '本单元是前端脚本的兜底认领位，U4 会点名靠兜底进来的文件',
    gates: ['check-channel-map', 'check-subwindow-init'],
  },

  // ── 外围 ──
  {
    // N1 于 2026-10-14 拆成两半：合并形态 8109 非空行已越 U2 的 8000 上限
    //（触发点是 v3 P1-A 给 cleanup_scan.rs 加的出口短路注释与 #[ignore] 探针）。
    // 按「两条执行链」切而不是按目录平均切：v1 那份方案曾把 scan.rs 的 rayon 并行证据
    // 挂到 cleanup_scan.rs 的「跨规则并发」结论上（v2 §P-5 判为跨链路误植），
    // 拆成两条链各一个单元，正是为了让下一轮没法再串台。
    // N1a 必须排在 N1b 之前：目录认领只吃此前无人认领的文件。
    id: 'N1a', owner: 'sub', name: '原生扫描器·清理规则引擎',
    files: ['native-scanner/src/cleanup_scan.rs'],
    contract: 'cleanup_scan.rs / @@ITEM@@ 与 @@PLANFILE@@ 行协议 / recycle / 与 PS 逐字节对拍的命中集',
    boundary: '规则间串行执行（scan_body），改并行要先过 check-scan-rule-diff；path 依赖、非 workspace 成员',
    gates: ['check-scan-rule-diff'],
  },
  {
    // 2026-11-01 P1（N1b-M01..M04 句柄/路径/批次/回收站口径）后 N1b 整包越过 U2 的 8000
    // 上限。按执行链把 perf.rs 的系统度量四子命令切出，上限不放宽；必须排在 N1b 之前
    // —— N1b 是 native-scanner/src 的目录兜底认领位。
    id: 'N1c', owner: 'sub', name: '原生扫描器·系统度量四子命令',
    files: ['native-scanner/src/perf.rs'],
    contract: 'ov-metrics / net-sample / mem-clean / diskbench 四个子命令与 FFI 句柄卫生',
    boundary: '由 src-tauri 直调，与清理链路无关；目录体积扫描归 N1b',
    gates: ['check-scan-rule-diff'],
  },
  {
    id: 'N1b', owner: 'sub', name: '原生扫描器·目录体积扫描与其余',
    dirs: [{ dir: 'native-scanner/src', notPrefix: 'cleanup_scan' }, { dir: 'native-scanner/tests' }],
    contract: 'scan.rs（dir_size/walk/bigfiles/duplicates/empty + rayon 线程池）/ perf.rs 四子命令 / util.rs 的 FFI 集中处',
    boundary: 'perf.rs 的 ov-metrics、net-sample、mem-clean 由 src-tauri 直调，与清理链路无关；测试唯一自动入口仍是 check-scan-rule-diff',
    gates: ['check-scan-rule-diff'],
  },
  {
    // 2026-11-01 P0-G0 重切：G0.3 把档位门禁改成精确函数体后 T1a 精读行数达 8097 越 U2
    // 的 8000 上限。沿用 2026-10-28（P2-a 切出 T1h）的同一处置：按执行链点名成独立单元，
    // 上限不放宽 —— channel-map 与 guard-tiers 吃的是同一张「命令 → 通道/档位」台账。
    id: 'T1i', owner: 'sub', name: '门禁·通道映射与档位面',
    files: ['tools/check-channel-map.mjs', 'tools/check-guard-tiers.mjs'],
    contract: '命令 ↔ 前端通道映射 / 三档 guard 档位与 MAIN·READONLY 清单对拍',
    boundary: '被审对象是 IPC 命令面本身；其它门禁的假绿判定归 T1a',
    gates: ['check-channel-map', 'check-guard-tiers'],
  },
  {
    id: 'T1a', owner: 'sub', name: '门禁·安全与执行面',
    files: ['tools/check-delete-callsites.mjs', 'tools/check-delete-exits.mjs',
      'tools/check-ps-callsites.mjs', 'tools/check-ps-extraction.mjs',
      'tools/check-ps-substitution.mjs', 'tools/check-system-bin.mjs',
      'tools/check-fail-closed.mjs', 'tools/check-layering.mjs',
      'tools/check-confirm-danger.mjs', 'tools/check-csp-consistency.mjs',
      'tools/check-escape-delegation.mjs', 'tools/check-native-hygiene.mjs',
      'tools/check-positive-controls.mjs', 'tools/check-gate-roster.mjs',
      'tools/check-optimizer-write-contract.mjs',
      'tools/check-review-units.mjs'],
    contract: '档位 / 通道 / 删除出口 / PS 调用点 / 门禁自身假绿 / 派单台账',
    boundary: '审的是门禁**自身**会不会假绿，不是拿它审别的模块',
    gates: ['check-gate-roster', 'check-positive-controls'],
  },
  {
    // 2026-10-28 P2-a 重切（小旭拍板）：subwindow-init / idle-scripts 是**渲染初始化与
    // 按需加载**的门禁，与「安全与执行面」不同执行链；挪出后 T1a 精读行数回到 U2
    // 余量内（挪出前 7990/8000，重条目 M12/M14/M17/M20-M28 无处落笔）。
    // 消费方：F3 的 gates 已含 idle-scripts、F4c 已含 subwindow-init，归属与执行链一致。
    id: 'T1h', owner: 'sub', name: '门禁·渲染初始化与按需面',
    files: ['tools/check-subwindow-init.mjs', 'tools/check-idle-scripts.mjs'],
    contract: '子窗 on_page_load 初始化台账 / IDLE_SCRIPTS 按需注入与完成序',
    boundary: '被审对象是渲染初始化链路；假绿判定纪律与 T1a 同律（正向对照 + 地板）',
    gates: ['check-idle-scripts', 'check-subwindow-init'],
  },
  {
    id: 'T1c', owner: 'sub', name: '生成器与发布工具',
    dirs: [{ dir: 'tools', ext: ['.mjs'], depth: 1, notPrefix: 'check-' }, { dir: 'tools/lib', ext: ['.mjs'], depth: 1 },
      { dir: 'src-tauri/ps', ext: ['.ps1'] }],
    // optimizer_build.ps1 是 sync-ps-from-js 的生成物（PROVENANCE 头注登记，ps-mapping 点名），
    // 编译期 include_str! 内嵌；改它必须改上游 JS 后重跑生成器。
    generated: ['src-tauri/ps/optimizer_build.ps1'],
    contract: 'sync-ps-from-js / sign-* / gen-* / publish-atomgit / rule-schema / ps-mapping / PS 生成物出处',
    boundary: '生成物禁手改；改源→重生成→重签的链是本单元红线',
    gates: ['check-ps-extraction', 'check-data-parity'],
  },
  {
    // 顺序约束（同 N1 先例）：显式点名必须排在兜底 dirs 之前——目录认领只吃此前
    // 无人认领的文件，T1d 若排在 T1b 之后，点名会成装饰（U3 判红实测过）。
    id: 'T1d', owner: 'sub', name: '门禁·样式与前端面',
    files: ['tools/check-contrast.mjs', 'tools/check-css-tokens.mjs', 'tools/check-css-hygiene.mjs',
      'tools/check-a11y.mjs', 'tools/check-subwindow-css.mjs', 'tools/check-material-parity.mjs',
      'tools/check-html-contract.mjs', 'tools/check-first-paint.mjs',
      'tools/check-treemap-layout.mjs', 'tools/check-assets-used.mjs',
      'tools/check-asset-size.mjs'],
    contract: '样式 token / 对比度 / CSS 卫生 / 可达性 / 首屏预算 / HTML 与资产契约',
    boundary: '审的是「界面面」的自动判据；真机观感不属本单元（目检走 §1.5 纪律）',
    gates: ['check-css-tokens', 'check-css-hygiene', 'check-contrast', 'check-first-paint'],
  },
  {
    // 2026-11-10 P3：新增门禁与注释口径扩充后，T1b 的兜底形态越 U2 上限（现算见 U2 输出）。
    // 沿用 T1d/T1e/T1f 的同一处置：按主题点名成独立单元，上限不放宽。
    // 拆出的是「注释 / 坐标 / 文档承诺」这一族——它们共享同一判据面（文本口径），
    // 与数据对拍、规则域契约不是同一件事。必须排在 T1b 之前（T1b 是兜底认领位）。
    id: 'T1k', owner: 'sub', name: '门禁·注释坐标与文档承诺',
    files: ['tools/check-comment-rot.mjs', 'tools/check-comment-coords.mjs',
      'tools/check-tools-doc-paths.mjs',
      'tools/check-readme-claims.mjs', 'tools/check-readme-negative-claims.mjs',
      'tools/check-doc-refs.mjs'],
    contract: '注释数字与坐标不腐烂 / 文档引用可解析 / readme 承诺与现算对拍 / 工具不把 docs 当数据源',
    boundary: '审的是「文本口径」的自动判据；数据与签名面归 T1b/D1',
    gates: ['check-comment-rot', 'check-doc-refs', 'check-readme-claims'],
  },
  {
    // 2026-10-25 B0/B1：四道「施工前置判红门禁」新增后，T1b 的兜底形态达 8096 行越 U2
    // 的 8000 上限。沿用 2026-10-16（P2-B 切出 T1d）的同一处置：按主题点名成独立单元，
    // 上限不放宽。必须排在 T1b 之前 —— T1b 是 check-*.mjs 的目录兜底认领位。
    id: 'T1e', owner: 'sub', name: '门禁·B0 施工前置判红（degraded/删除根/ignore 隔离/await 出口）',
    files: ['tools/check-degraded-consumption.mjs', 'tools/check-delete-root-guard.mjs',
      'tools/check-ignored-isolation.mjs', 'tools/check-async-exits.mjs'],
    contract: '修复批次 B1/B2/B3 的判红前置：每条必须内置合成对照、过渡豁免表双向咬合、对象地板防「0 对象假绿」',
    boundary: '审的是「后续修复能不能被判红」，不是拿它审业务模块；豁免条目清零后本单元收缩',
    gates: ['check-delete-root-guard', 'check-ignored-isolation', 'check-async-exits', 'check-degraded-consumption'],
  },
  {
    // 2026-10-26 P2-C：优化域双源门禁新增断言后，T1b 的兜底形态越 U2 上限（现算见
    // `node tools/check-review-units.mjs` 的 U2 输出）。沿用 T1d/T1e 的同一处置：
    // 按主题点名成独立单元，上限不放宽。
    id: 'T1f', owner: 'sub', name: '门禁·优化域数据契约（简介/子项/分组/写入/安全/动态）',
    files: ['tools/check-item-intro.mjs', 'tools/check-optimizer-subitem-contract.mjs',
      'tools/check-optimizer-groups-sidecar.mjs', 'tools/check-optimizer-schema-sync.mjs',
      'tools/check-bcd-row-ids.mjs',
      'tools/check-optimizer-security.mjs', 'tools/check-optimizer-dynamic.mjs'],
    contract: '优化域侧表 ⇄ 运行目录 / 简介库 / 写入契约 / 安全面 / 动态判据的双源对拍',
    boundary: '审的是侧表与目录/词表的一致性，不重复审运行时行为；真机执行面归 R3b/R5*',
    gates: ['check-item-intro', 'check-optimizer-subitem-contract', 'check-optimizer-groups-sidecar'],
  },
  {
    // 2026-10-26 P2-C 审计盲区：tools/fixtures/** 与 tools/rule-schema.json 此前不在
    // 任何认领根内（A6/D1 的「从未被认领」），现在显式收进本单元。夹具是机器重算的
    // 基线/契约快照，`generated` 逐件登记出处（U5c 会查生成器点名）；rule-schema 是
    // 手写契约表，必须进精读面。
    id: 'T1g', owner: 'sub', name: '契约表与门禁夹具（生成物只查出处）',
    // 2026-11-01：本单元 `generated` 摘掉 cleanup-contract.json（手写规格进精读面），同时把
    // check-rule-schema-sync 从 T1b 兜底位点名进来 —— T1b 在 HEAD 已经贴着 U2 上限（现算
    // `node tools/check-review-units.mjs`），任何新增都会越线；上限不放宽，按主题点名
    // （T1d/T1e/T1f 同一处置）。
    files: ['tools/rule-schema.json', 'tools/check-rule-schema-sync.mjs'],
    dirs: [{ dir: 'tools/fixtures', depth: 2 }],
    // 2026-11-01（T1g-L03）：`cleanup-contract.json` 从本表移出 —— 全仓没有任何脚本写该路径，
    // 它是**手写的规格夹具**（A15/ifDeleted 等历次均是手改）。标 `generated` 等于给它发了一张
    // 免检通行证，既躲开精读面也躲开新鲜度面。移出后归 `dirs` 的精读面。
    generated: ['tools/fixtures/artifact-size-baseline.json',
      'tools/fixtures/cleanup-overlaps.json',
      'tools/fixtures/comment-number-baseline.json', 'tools/fixtures/delete-callsites-baseline.json',
      'tools/fixtures/finder-delete-modes.json', 'tools/fixtures/protect-parity.json',
      'tools/fixtures/residue-contract.json', 'tools/fixtures/rule-coverage-baseline.json',
      'tools/fixtures/rules-canonical/cases.json'],
    contract: 'rule-schema 字段表 ⇄ 两侧消费者；夹具/基线由对应 --write 或 gen-* 重出',
    boundary: '夹具内容不逐行精读（机器重算口径），审的是「出处可追」与 rule-schema 的消费面',
    gates: ['check-rule-schema-sync', 'check-fixture-freshness'],
  },
  {
    // 2026-11-09 P0：回执三态门禁承接了前端失败消费的四条 P0 断言，T1b 兜底
    // 再次越过 U2 上限。按执行链点名成独立单元，上限不放宽。
    id: 'T1j', owner: 'sub', name: '门禁·回执三态与前端失败消费',
    files: ['tools/check-receipt-tri-state.mjs'],
    contract: 'IPC 回执 success/status 逐项判读 / 失败项保留 / 成功提示只由成功回执触发',
    boundary: '审的是渲染层对后端回执的消费形态；后端命令体本身归 R 系单元',
    gates: ['check-receipt-tri-state'],
  },
  {
    // 2026-10-16 拆分（P2-B）：新增 check-headless-cli 后兜底形态达 8005 行越 8000 上限，
    // 按主题把「样式与前端面」9 件点名进 T1d；本单元保留为新增门禁的兜底认领位。
    id: 'T1b', owner: 'sub', name: '门禁·数据产物与其余（新增门禁自动落入）',
    dirs: [{ dir: 'tools', ext: ['.mjs'], depth: 1, onlyPrefix: 'check-' }],
    contract: '数据对拍 / 版本同步 / readme 承诺 / 注释腐烂 / 规则与优化域契约',
    boundary: '未点名进 T1a/T1d 的 check-*.mjs 一律落本单元（兜底认领位）',
    gates: ['check-data-parity', 'check-version-sync', 'check-comment-rot'],
  },
  {
    id: 'D1', owner: 'sub', name: '数据与配置',
    files: ['src-tauri/tauri.conf.json', 'src-tauri/Cargo.toml', 'native-scanner/Cargo.toml',
      'tools/reg-ownership.json', 'src-tauri/Cargo.lock', 'native-scanner/Cargo.lock',
      'latest-atomgit.json'],
    dirs: [{ dir: 'src-tauri/data', ext: ['.json'], depth: 1 },
      { dir: 'src-tauri/capabilities', ext: ['.json'], depth: 1 }],
    generated: ['src-tauri/data/cleanup-rules.json',
      'src-tauri/data/uninstall-residue-rules.json', 'src-tauri/data/optimizer-runtime.json',
      'src-tauri/data/optimizer-runtime.json.sig.json',
      // Cargo.lock 由 cargo 生成、check-version-sync 点名（U5c 出处可追）；
      // latest-atomgit.json 由 publish-atomgit 生成。逐行精读无意义，审的是对拍链。
      'src-tauri/Cargo.lock', 'native-scanner/Cargo.lock', 'latest-atomgit.json'],
    contract: '规则库 ⇄ 签名 sidecar / capabilities 能力面 / bundle 清单 / 依赖面（Cargo.toml ⇄ 依赖清单 ⇄ Cargo.lock，X0-11）/ reg-ownership 所有权的表 / AtomGit 更新清单',
    boundary: '生成物只进抽验清单（逐行读没意义），审的是签名链与源一致；依赖新增未登记归 X0-11 判',
    gates: ['check-data-parity', 'check-cleanup-rule-contract', 'check-version-sync'],
  },
  {
    id: 'X1', owner: 'sub', name: '测试底座',
    dirs: [{ dir: 'src-tauri/tests' }],
    files: ['src-tauri/src/testutil.rs', 'src-tauri/build.rs', 'src-tauri/examples/scan.rs'],
    contract: 'common/mod.rs helper 单一真源 / ipc_smoke 回归网 / module_smoke / src 侧沙箱自删守卫（testutil::Sandbox，与 native-scanner util::sandbox、tests/common TempRoot 同一口径）/ build.rs 测试清单链接参数 / examples/scan.rs 示例',
    boundary: '主仓 tests/ + src/testutil.rs（整文件 #![cfg(test)]）+ build.rs + examples/scan.rs；域内 contract_tests.rs 归各域单元',
    gates: ['check-gate-roster', 'check-test-sandbox'],
  },
];

/**
 * 模块表（= vault《本项目审查方案》§0.3.1 模块表的唯一真源）。
 *
 * 为什么模块表必须落在**跟踪文件**里：`check-gate-roster --module` 要按模块挑门禁，
 * 模块 ⇄ 单元的对应关系一旦只活在文档里，就是「模块门禁挑哪些」的第二本账。
 * 单元 ID 在这里只是**引用**（成员关系），不复制单元内容；U5d 会核对每个单元
 * 恰好属于一个模块，漏归/双归即红。
 *
 * 顺序即 `--list-modules` 的输出顺序，也是模块名排序依据。
 */
export const MODULES = [
  { id: 'M-01', name: '前端·设计系统与窗体', units: ['F1a', 'F1b', 'F1c', 'F2', 'F3', 'F5'] },
  { id: 'M-02', name: '前端·功能页面链', units: ['F4a1', 'F4a2', 'F4b', 'F4c', 'F4d'] },
  { id: 'M-03', name: 'engine·核心与执行基元', units: ['R6a', 'R6b', 'R6c', 'R6d', 'R7', 'R8'] },
  { id: 'M-04', name: 'engine·native', units: ['R5a', 'R5b', 'R5c', 'R5d', 'R5e', 'R5f'] },
  { id: 'M-05', name: 'commands·顶层', units: ['R1a', 'R1b', 'R1d'] },
  { id: 'M-06', name: 'uninstall', units: ['R2a', 'R2b', 'R2c', 'R2d'] },
  { id: 'M-07', name: 'optimizer', units: ['R3', 'R3b'] },
  { id: 'M-08', name: 'cleanup', units: ['R4', 'R4b'] },
  { id: 'M-09', name: 'native-scanner', units: ['N1a', 'N1b', 'N1c'] },
  { id: 'M-10', name: '门禁·安全与契约面', units: ['T1a', 'T1e', 'T1i', 'T1j', 'T1k'] },
  { id: 'M-11', name: '门禁·数据与前端面', units: ['T1b', 'T1c', 'T1d', 'T1f', 'T1g', 'T1h'] },
  { id: 'M-12', name: '数据与测试底座', units: ['D1', 'X1'] },
];

/**
 * 主 agent 横切项（X0）：不属于任何目录，纵向单元审不了的东西。
 * X0-7…X0-10 是 v4 修复阶段四条真机回归的直接编码——它们当时在单元表里根本没有工位。
 */
export const CROSS_UNITS = [
  { id: 'X0-1', name: '跨层契约四处对账', how: 'generate_handler! ⇄ CHANNEL_MAP ⇄ 调用点 ⇄ capabilities；给「查了 N 条、命中 M 条、缺 K 条」' },
  { id: 'X0-2', name: '双源一致性', how: '同一张表的 JSON ⇄ 前端字面量 ⇄ 生成物；每对答「有没有门禁、能不能抓这种漂移」' },
  { id: 'X0-3', name: '全局数字漂移', how: 'readme 承诺与文档内数字 ⇄ 现算值；只贴命令与结果，不抄结论' },
  { id: 'X0-4', name: '跨窗与跨进程握手', how: '建窗、事件投递、提权握手、旧实例让位（两端在不同单元）' },
  { id: 'X0-5', name: '发版与产物面', how: '版本同步 / 产物新鲜度（cargo check 的 Finished 不算新鲜）/ 清单与资产双向对拍' },
  { id: 'X0-6', name: '跨单元观察池', how: '逐条回读原始坐标，按被观察者所属单元决定复审或结案' },
  { id: 'X0-7', name: '分槽与索引的键基数', how: '每张「按 X 分槽」的表逐条答「这一层的键唯一标识了什么」；合并前后维度必须等价（v4 真机：快照槽丢域维）' },
  { id: 'X0-8', name: '集合与基线的键稳定性', how: '键会不会被自己的写路径改动（重命名、加后缀、路径迁移、id 重算）（v4 真机：叶名重命名致计数清不掉）' },
  { id: 'X0-9', name: '形状与读器对拍', how: '每个 JSON 读写点 ⇄ 盘上真实形状（对象/裸数组/sidecar）；合法但形状不符 ≠ 损坏（v4 真机：数组文件被判 Corrupt）' },
  { id: 'X0-10', name: '并发写者图', how: '每个被读-改-写的文件列全部写点、是否共享同一把锁；原语内部的锁不保护域内自建台账' },
  { id: 'X0-11', name: '依赖面 ⇄ 依赖清单', how: '两 crate 的 Cargo.toml 依赖/feature ⇄ vault 依赖清单登记 ⇄ Cargo.lock 钉住版本；新增未登记、feature 偷开、path/git 依赖未说明 = 红' },
];

/**
 * 横向反模式单元：一条反模式 = 一个单元，全仓扫同族实例。
 * 授权边界（铁律 E 的第二类豁免）：只报「某坐标命中本判据」，不给域内修法、不评价该单元其他质量。
 * 动机：v4 的 111 条中危要手工收成 28 组，根因是缺陷按反模式分布而单元按目录切。
 */
export const ANTI_UNITS = [
  { id: 'A1', name: '三态不分（失败 / 确无结果 / 未配置）', how: '每个回执字段能否区分这三种，且渲染层消费口径能区分' },
  { id: 'A2', name: '未 catch 的 Promise 与软锁', how: '每个 await 的 reject 有无出口；「上锁之后、try 之前有 await」= 一次 reject 锁死整页' },
  { id: 'A3', name: '键盘与读屏可达性', how: '勾选框三属性 / 焦点环 / aria-live 宿主 / reduced-motion 归零覆盖面' },
  { id: 'A4', name: '注释与文档的清单型、数字型声称', how: '每条「N 个 / N 条 / N 步」有没有现算入口；无入口即腐烂候选' },
  { id: 'A5', name: '外部进程与句柄卫生', how: '裸子进程调用无超时 / 句柄未检 is_ok / 定长 UTF-16 整体解码 / .reg 按文本读' },
  { id: 'A6', name: '判定的字节 ≠ 执行的字节', how: '同一条链上「校验用的副本」与「真正用的原件」是否同源' },
];

/** 主 agent 四面（编排角色，不是路径认领单元；判据文本给文档与派单卡片引用）。 */
export const MAIN_FACES = [
  { id: 'M1', name: 'R6 红线真源自审', when: '第一批开工前' },
  { id: 'M2', name: 'X0 横切项（含 X0-7…X0-10）', when: '收齐分报告之后，最后跑' },
  { id: 'M3', name: '修法判据复核', when: '写修复方案时；被改判据的全量样本必须先现算' },
  { id: 'M4', name: '变更自审（X-REG）', when: '每批提交前，按 AGENTS §7 前置审查闸与变更自审三问' },
];
