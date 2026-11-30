#!/usr/bin/env node
// check-gate-roster.mjs —— 门禁运行集合台账（v2-L4P-01，2026-10-02）
// 抓什么：磁盘 check-*.mjs 集合 ⇄ 脚本内 MUST_RUN 注册表 ⇄ OPTIONAL/RETIRED 注册表 三方漂移。
// 背景：L4 审查报告把可跑条数被写错且无法回算（RPT-04）；本门禁让
// 「磁盘上有哪些门禁、哪些必跑、哪些刻意可选/退役」永远可机器对拍，报告里不得再手写这类总数。
//
// 2026-10-07 分层整理：AGENTS.md 不再逐条列门禁清单（常驻手册只留入口），必跑清单的唯一真源
// 收进本文件的 MUST_RUN。新增门禁先加进这里再进验收；`--run` 即验收用的门禁总入口。
//
// 用法：node tools/check-gate-roster.mjs          # 只做三方对拍
//       node tools/check-gate-roster.mjs --run    # 对拍后按 MUST_RUN 顺序跑完全部必跑门禁
//       node tools/check-gate-roster.mjs --run --module M-07   # 只跑「改 optimizer 会踩到」的门禁
//       node tools/check-gate-roster.mjs --run --changed       # 按 git 改动面自动挑模块
//       node tools/check-gate-roster.mjs --list-modules        # 打印 12 模块与各自的模块门禁
//       node tools/check-gate-roster.mjs --emit-reads          # 重算门禁读取面基线（改过门禁源码后跑）
//       node tools/check-gate-roster.mjs --run --skip-ledger=<台账.md>
//                                               # 全量 --run 收尾对拍 SKIP/0 对象台账（P1-2，2026-11-14）
import { readdirSync, readFileSync, existsSync, writeFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join, dirname, relative, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { blankNonCode } from './lib/src-scan.mjs';
import { buildModuleGates } from './lib/module-gates.mjs';
import { MODULES } from './review-units.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const TOOLS = join(ROOT, 'tools');
const AGENTS = join(ROOT, 'AGENTS.md');
const RUN = process.argv.includes('--run');

// 必跑门禁唯一真源。顺序即 `--run` 的执行顺序；新增门禁必须登记在这里（不再写进 AGENTS.md）。
const MUST_RUN = [
  'check-channel-map',
  'check-guard-tiers',
  'check-layering',
  'check-delete-exits',
  'check-delete-callsites',
  'check-fail-closed',
  'check-system-bin',
  'check-residue-rule-contract',
  'check-cleanup-rule-contract',
  'check-scan-rule-diff',
  // P3（2026-11-17 架构优化）：扫描器公共行为的主仓契约（重复分组/空文件时效闸/年龄
  // 护栏/回收站原语 fail-closed）落在 src-tauri/tests/scanner_contract.rs（trim_finder
  // 公共 API 直调）。native-scanner 非 workspace 成员，主仓 cargo test 跑不到它的自带
  // tests/——不挂门禁就是「用例写完没人跑」（check-scan-rule-diff 头注释的前车之鉴）。
  'check-scanner-contract',
  'check-ps-callsites',
  'check-ps-extraction',
  'check-html-contract',
  'check-csp-consistency',
  'check-a11y',
  'check-native-hygiene',
  'check-handle-lifecycle',
  'check-comment-coords',
  'check-css-tokens',
  'check-css-hygiene',
  'check-assets-used',
  'check-asset-size',
  'check-artifact-size',
  'check-first-paint',
  'check-contrast',
  'check-subwindow-css',
  'check-idle-scripts',
  'check-escape-delegation',
  // P1-W3 Phase2c（2026-10-22）：单元代理片段落成真门禁。
  // check-appearance-prefs 钉「bgOpacity→雾化 换算结构签名 ⇄ 保护层偏好键的 PREF_KEYS 白名单 + 老键只作镜像」。
  // check-pending-batch-limit 随「登记重启后删除」注册入口退役（2026-11-02 用户裁定）。
  'check-appearance-prefs',
  'check-subwindow-init',
  'check-confirm-danger',
  'check-silent-catch',
  'check-material-parity',
  'check-treemap-layout',
  'check-item-intro',
  'check-desktop-entry',
  'check-data-parity',
  'check-rule-schema-sync',
  'check-optimizer-dynamic',
  'check-optimizer-security',
  'check-optimizer-subitem-contract',
  'check-optimizer-groups-sidecar',
  'check-optimizer-schema-sync',
  'check-bcd-row-ids',
  'check-optimizer-write-contract',
  'check-power-write-surface',
  'check-cleanup-postactions',
  // 2026-10-23：磁盘清理页体积汇总的单一去重口径（dedupSize）兜点 —— 跨条目重叠只在这
  // 一处扣减，界面对「再写一句 reduce/+= 直接累加」无症状（真机曾虚高 1.6 倍），只能机检拦。
  'check-cleanup-aggregates',
  'check-desc-vs-writes',
  'check-elapsed-facts',
  'check-version-sync',
  'check-updater-pubkey',
  'check-release-artifacts',
  'check-readme-claims',
  'check-readme-negative-claims',
  'check-doc-refs',
  'check-tools-doc-paths',
  'check-comment-rot',
  'check-positive-controls',
  'check-review-units',
  'check-tests-helper-parity',
  // T1c-M02 / T1c-M05（v7.2 C09）：「改后必须重签」与「夹具不许手改」的 Node 侧判红路径
  'check-data-signatures',
  'check-fixture-freshness',
  'check-gate-roster',
  // B0（2026-10-24 全仓重审）先落判红门禁再动代码：这四条各自钉一条本轮 🔴/🟡 的机制，
  // 过渡豁免表都写在门禁文件内、随 B1/B3 修复逐条回收（不留长期豁免）。
  'check-delete-root-guard',      // 递归删除/裁剪的**根**必须过 reparse 判定（R7-K01🔴 + 族 F-1）
  'check-ignored-isolation',      // #[ignore] 真机探针必须先定隔离数据根（X1-K01🔴）
  'check-async-exits',            // 置 busy 后 try 前的 await / 裸 async handler 无 reject 出口（F4a1-M12、F4c-M01、A2 族）
  'check-degraded-consumption',   // 后端已分态的 degraded 前端不得折回单态（F4a2-K02🔴 + A1 族）
  // D 轮（2026-10-25 操作日志复盘）：测试沙箱建在用户 %TEMP%，而 `tempFiles` 清理条目的
  // 扫描根就是 %TEMP% —— 失败即留残的写法会把测试垃圾喂给被测对象自己扫。
  'check-test-sandbox',           // 沙箱必须走自删守卫；未守卫建点按文件计数只减不增
  // P1-04（2026-10-26 复审 v2）：finder 扫描回执的「丢根 / 根截断」必须被前端读成提示。
  // 字段名读错不会报错，只会让提示少一条 —— 只能机检拦。
  'check-finder-scan-notes',
  // B1（2026-10-27 全仓重审 P0）：注册表**递归删树**出口的容器准入与名字形态闸。
  // 三条各有独立判据：禁删面（删树点必须位于 `protect::reg_target_block_reason` 之后）、
  // 空子键形态闸（`RegDeleteTreeW` 的空路径口径 = 删整棵子树）、名字形态闸
  // （`PCWSTR` 以第一个 NUL 为串尾 ⇒ 判定字节 ≠ 执行字节）。
  'check-registry-delete-guard',
  // P1-a（2026-10-27 全仓重审 P1 · F4b 回执三态）：后端大量拒收出口是
  // `Ok({ success: false, message })` ⇒ Promise 照常 resolve，`if (resp.success)` 之后的
  // else 缺失就等于「失败无声」。本门禁钉住五条形态（丢包失败沿用旧值 / 批量锁无 finally /
  // 时长参数未绑定 / 三处写侧不读回执 / 清空密钥零确认），每条自带正向对照。
  'check-receipt-tri-state',
  // P1-a（2026-10-27 全仓重审 P1 · D1-M08）：活跃优化目录的用户可见文案不得指向已退役项，
  // 也不得夹带内部 id / 轮次术语 / 评审日期（那段字会出现在高危确认框正文里）。
  'check-user-copy-policy',
];

// 少数门禁需要非默认参数；登记在这里，`--run` 会照实传。
const GATE_ARGS = {
  'check-channel-map': ['--strict'],
  // T1a-M21：doc-refs 的 U8 节在必跑链路里曾永远 SKIP（库根刻意不写默认值，AGENTS §2）。
  // 环境变量存在时透传给子门禁（不写死库根）；没给则维持 SKIP，由 selfReported 单列点名。
  ...(process.env.TRIM_VAULT_ROOT
    ? { 'check-doc-refs': ['--vault-root', process.env.TRIM_VAULT_ROOT] }
    : {}),
};

if (process.argv.includes('--run')) {
  console.log('本节未校验：check-review-units 的 U6/U7 依赖当前轮 coverage / 报告显式参数，本门禁不默认指向 docs 资料区');
}

// T1b-L09：副作用档。`--run --tier=readonly` 跳过会 spawn 外部进程/写盘的门禁；
// 不带 --tier 时维持原行为（全跑，供发版/收尾验收）。
// P2-A/A-2：登记必须对得上源码，否则「副作用档跳过哪些」这件事本身就是假绿。
// `check-data-parity` 曾被登记为「spawn PowerShell」，实测该文件里既没有 spawnSync 也没有
// execFileSync —— 它是纯内存比对。留在本表意味着只读跑法会**无故跳过一条真守卫**，
// 而台账读起来像它很危险。2026-10-25 移除，并由下面的锚点断言双向咬合。
const SIDE_EFFECT = new Map([
  ['check-ps-extraction', 'spawn 真实 pwsh（--run 档）'],
  ['check-scan-rule-diff', 'spawn cargo test'],
  ['check-scanner-contract', 'spawn cargo test（链接 trim_tauri_lib）'],
  ['check-positive-controls', 'spawn 全部 REGISTRY 门禁'],
  ['check-headless-cli', 'spawn cargo build + 真实扫描（OPTIONAL）'],
]);
// T1d-M01：这些门禁过去各自用朴素块注释正则。名单是替换面的唯一台账，
// 同时钉住共享 blankNonCode 的引入，防止下一次改门禁时又长回私有解析器。
const COMMENT_STRIP_GATES = [
  'check-assets-used.mjs',
  'check-css-tokens.mjs',
  'check-a11y.mjs',
  'check-power-write-surface.mjs',
  'check-contrast.mjs',
  'check-css-hygiene.mjs',
  'check-html-contract.mjs',
  'check-positive-controls.mjs',
  'check-confirm-danger.mjs',
  'check-first-paint.mjs',
  'check-subwindow-css.mjs',
  'check-tests-helper-parity.mjs',
];
const TIER_ARG = (process.argv.find((a) => a.startsWith('--tier=')) || '').split('=')[1] || '';
if (TIER_ARG && TIER_ARG !== 'readonly') {
  console.error(`✗ 未知 --tier=${TIER_ARG}（只支持 readonly）`);
  process.exit(1);
}
const READONLY_TIER = TIER_ARG === 'readonly';

// ── 按模块跑（2026-11-12 用户裁定「A + 只做门禁」）──────────────────────────────
//
// 动机：改一个模块跑全部必跑门禁是纯等待。但**不能**按单元表 `gates` 字段挑 ——
// 对拍命令 `node tools/check-gate-roster.mjs --list-modules`：那字段登记的条数远少于
// 实测读取面（optimizer 与数据底座两模块差距尤其大），照它跑等于把守卫关掉（假绿）。
//
// 所以门禁 ⇄ 模块的映射**来自行为**：`--emit-reads` 在隔离进程里把每条门禁真跑一遍，
// 记录它 stat/read 过的仓内文件，再按 lib/claims.mjs 的认领结果折算成模块集合，
// 落盘为 tools/fixtures/gate-reads-baseline.json。
//
// 三条硬约束（缺一条就会静默漏跑）：
//   ① 读取面 >= READ_GLOBAL_MIN 个模块，或读取面为空（读的是认领根之外：build-release /
//      docs / 桌面链接 / createRequire 生成物）=> 一律算**全局门禁**，任何模块都跑；
//   ② 门禁源码指纹（srcHash）对不上 => 该条映射作废，直接判红要求重算，不许拿旧账跑；
//   ③ 每个模块至少命中一条门禁，且模块门禁集合必须包含全部全局门禁（地板防「挑空」）。
const READ_GLOBAL_MIN = 6;
const READS_BASELINE = join(TOOLS, 'fixtures', 'gate-reads-baseline.json');
const MODULE_ARG = (process.argv.find((a) => a.startsWith('--module=')) || '').split('=')[1] || '';
const JOBS_ARG = (process.argv.find((a) => a.startsWith('--jobs=')) || '').split('=')[1] || '';
const JOBS = Math.max(1, Number(JOBS_ARG) || 8);
// P1-2（2026-11-14 未闭环方案）：SKIP/0 对象台账路径。给了路径就在全量 --run 收尾处对拍。
// 显式传参模式，与 check-review-units 的 --coverage/--doc 同口径：本门禁不默认指向 docs 资料区。
const SKIP_LEDGER = (process.argv.find((a) => a.startsWith('--skip-ledger=')) || '').slice('--skip-ledger='.length);

// 刻意不在必跑清单的门禁注册表。新增可选/退役门禁必须在这里登记（带理由），
// 否则磁盘多出一个 check 文件而两处注册表都没有 → 红。
const OPTIONAL = [
  // 上游基线腐烂检查：依赖 vendor/ 只读快照，日常迭代不动 vendor 时跑它只会常绿
  { name: 'check-origin-drift', reason: '可选：仅 vendor/ 或上游同步动作后必跑' },
  // 产物新鲜度：改完代码还没到发版时刻是流程的正常中间态，进必跑等于天天红。
  // 只在①发版前人工触发 ②审查复核线上产物这两个时刻跑；无产物时脚本自己 SKIP（不判红）。
  { name: 'check-release-freshness', reason: '可选：发版前 / 审查复核产物时人工触发（日常迭代产物本就该旧）' },
  // P2-B 无头扫描 CLI 冒烟：构建依赖 cargo（重）、执行扫真实系统（机器状态相关），
  // 不适合日常必跑；发版前 / examples/scan.rs 或 scan_execute.rs 改动时人工触发。
  { name: 'check-headless-cli', reason: '可选：发版前 / 无头 CLI 链路改动时跑（依赖 cargo 构建与真实系统扫描）' },
];
const RETIRED = [
  // D-2 裁定退役：PS 替换管线随外部 PS7 通道整条删除（见 AGENTS.md §4.1 与 §5.12）。
  { name: 'check-ps-substitution', reason: '已退役（v2-D2）：外部 PS7 通道删除后无对象' },
];

let failed = 0;
const fail = (msg) => { console.error(`✗ ${msg}`); failed++; };
const ok = (msg) => console.log(`✓ ${msg}`);

// T1a-M11：递归收集（readdirSync 原不递归，tools/lib 与子目录形态的点名不在判定面）；fixtures 不算门禁本体。
const walkMjs = (dir, out) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'fixtures' || e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walkMjs(p, out);
    else if (e.name.endsWith('.mjs')) out.push(relative(TOOLS, p).split(sep).join('/'));
  }
  return out;
};
const diskAll = walkMjs(TOOLS, []);
const diskCheck = diskAll.filter((f) => /^check-.*\.mjs$/.test(f)).map((f) => f.replace(/\.mjs$/, ''));
const optionalNames = OPTIONAL.map((o) => o.name);
const retiredNames = RETIRED.map((o) => o.name);
// T1a-L08：`^check-` 是**相对路径**前缀，只认 tools/ 顶层 —— 放进 tools/lib/ 的门禁
// 既不进三方对拍、也不会被 --run 跑到（静默退出台账）。注册表按文件名登记、不认子目录，
// 所以这里的判据是「子目录里不许有门禁」而不是「子目录门禁也要入册」：出现即红，
// 让它搬到顶层后再登记（放宽登记形态需要另一次拍板，不在本门禁里顺手改）。
const subdirChecks = diskAll.filter((f) => f.includes('/') && /(?:^|\/)check-.*\.mjs$/.test(f));
for (const f of subdirChecks) {
  fail(`tools/${f} 位于子目录：MUST_RUN/OPTIONAL/RETIRED 只按 tools/ 顶层文件名登记，子目录门禁不会入册也不会被 --run 跑到 —— 搬到 tools/ 顶层再登记`);
}
for (const key of SIDE_EFFECT.keys()) {
  if (!MUST_RUN.includes(key) && !optionalNames.includes(key)) fail(`SIDE_EFFECT 登记的 ${key} 不在 MUST_RUN / OPTIONAL 里`);
}
// P2-A/A-2：副作用登记必须有**代码**锚点。判据跑在剥注释后的源码上 —— 首版没剥注释时，
// `check-data-parity` 只在注释里写过一句「cargo test --lib protect::」就被认成有副作用，
// 于是这条断言对本表最想抓的那条误登记恒绿（断言自己假绿，正是 A-2 要消灭的东西）。
const SIDE_EFFECT_PRIMITIVES = /spawnSync\s*\(|execFileSync\s*\(|execSync\s*\(|child_process/;
for (const key of SIDE_EFFECT.keys()) {
  const p = join(TOOLS, `${key}.mjs`);
  if (!existsSync(p)) { fail(`SIDE_EFFECT 登记的 ${key} 文件不在盘上，无法证明它真有副作用`); continue; }
  const src = blankNonCode(readFileSync(p, 'utf8'), 'js');
  if (!SIDE_EFFECT_PRIMITIVES.test(src)) {
    fail(`SIDE_EFFECT 登记的 ${key} 源码（剥注释后）找不到 spawnSync/execFileSync/execSync/child_process ⇒ 登记与事实不符，应从本表移除`);
  }
}

// 2f. T1d-M01：注释剥离必须走共享状态机，且 app.js 的抹白跨度要可判红。
const naiveBlockCommentSrc = String.raw`\/\*[\s\S]*?\*\/`;
for (const file of COMMENT_STRIP_GATES) {
  const p = join(TOOLS, file);
  if (!existsSync(p)) { fail(`T1d-M01 登记的门禁 ${file} 不在盘上`); continue; }
  const src = readFileSync(p, 'utf8');
  const code = blankNonCode(src, 'js', { keepStrings: true });
  if (!/import\s*\{[^}]*\bblankNonCode\b[^}]*\}\s*from\s*['"]\.\/lib\/src-scan\.mjs['"]/.test(code)) {
    fail(`${file} 未从 tools/lib/src-scan.mjs 引入 blankNonCode（T1d-M01 私有注释解析器会复发）`);
  }
  if (code.includes(naiveBlockCommentSrc)) {
    fail(`${file} 仍含朴素块注释正则 /\\*[\\s\\S]*?\\*/（T1d-M01 禁止第二套解析器）`);
  }
}
{
  const appJs = join(ROOT, 'src', 'scripts', 'app.js');
  if (!existsSync(appJs)) {
    fail('T1d-M01 跨度自检缺少 src/scripts/app.js');
  } else {
    const raw = readFileSync(appJs, 'utf8');
    const spans = [];
    blankNonCode(raw, 'js', { onBlockComment: (span) => spans.push(span) });
    const bad = spans.filter((s) => s.length > 200 || s.length > raw.length * 0.05);
    if (bad.length) {
      fail(`app.js 块注释抹白跨度异常 ${JSON.stringify(bad)}（>200 字符或 >5%：疑似把行注释里的 /* 当成块开头）`);
    } else {
      ok(`app.js 注释跨度自检：${spans.length} 段，最长 ${spans.reduce((n, s) => Math.max(n, s.length), 0)} 字符`);
    }
  }
}

// ── 1. 注册表内部一致性 ──
const dup = MUST_RUN.filter((n, i) => MUST_RUN.indexOf(n) !== i);
for (const n of dup) fail(`MUST_RUN 重复登记 ${n}`);
for (const { name } of [...OPTIONAL, ...RETIRED]) {
  if (MUST_RUN.includes(name)) fail(`${name} 同时出现在 MUST_RUN 与 OPTIONAL/RETIRED 注册表（双重身份 = 口径含糊）`);
}
for (const key of Object.keys(GATE_ARGS)) {
  if (!MUST_RUN.includes(key)) fail(`GATE_ARGS 登记的 ${key} 不在 MUST_RUN 里`);
}

// ── 2. 注册表 ⇄ 磁盘 ──
// 2a. 注册表条目必须在磁盘上存在（注册表腐烂成第二本假账）。
for (const name of MUST_RUN) {
  if (!diskAll.includes(`${name}.mjs`)) fail(`MUST_RUN 登记的 tools/${name}.mjs 磁盘上不存在`);
}
// 2b. 磁盘 check 文件必须三方有其一：MUST_RUN / OPTIONAL / RETIRED。
for (const f of diskCheck) {
  if (MUST_RUN.includes(f) || optionalNames.includes(f) || retiredNames.includes(f)) continue;
  fail(`磁盘存在 tools/${f}.mjs，但既不在 MUST_RUN、也不在 OPTIONAL/RETIRED 注册表（新门禁必须先进注册表）`);
}
// 2c. OPTIONAL/RETIRED 条目必须真实存在且带书面理由。
for (const { name, reason } of [...OPTIONAL, ...RETIRED]) {
  if (!reason || reason.trim().length < 8) fail(`注册表条目 ${name} 缺少理由（OPTIONAL/RETIRED 必须带书面 scope）`);
  if (!existsSync(join(TOOLS, `${name}.mjs`))) fail(`注册表登记的 tools/${name}.mjs 磁盘上不存在`);
}

// 2d. RETIRED 条目必须仍以「退役形态」活着（T1a-L08）：旧实现只打印名单，不执行、不核文案 ——
// 谁把 check-ps-substitution 改回真跑或判红，台账仍显示「已退役」。现在真跑一次，要求
// exit 0 且输出带 RETIRED/SKIP 自报；判红或输出无标记都说明「已退役」这句话不成立。
for (const { name } of RETIRED) {
  const p = join(TOOLS, `${name}.mjs`);
  if (!existsSync(p)) continue; // 2c 已判红
  const r = spawnSync(process.execPath, [p], { cwd: ROOT, encoding: 'utf8', timeout: 5 * 60 * 1000 });
  if (r.status !== 0) {
    fail(`RETIRED 条目 ${name} 实跑 exit ${r.status ?? 'null'}${r.error ? `（${r.error.code}）` : ''} —— 退役门禁必须自报 RETIRED/SKIP 且 exit 0；判红说明「已退役」不成立`);
  } else if (!/RETIRED|SKIP/.test(`${r.stdout || ''}\n${r.stderr || ''}`)) {
    fail(`RETIRED 条目 ${name} 输出里没有 RETIRED/SKIP 自报标记 —— 退役状态无法从输出确认（不是通过）`);
  } else {
    console.log(`✓ RETIRED ${name} 实跑自报退役（exit 0）`);
  }
}

// 2e. §1.7：OPTIONAL/RETIRED 禁止被必做门禁 import（T1a-L08）。
// import 是静态耦合：必跑门禁引了可选门禁，可选那条就随必跑一起执行（副作用档与
// 「可选=人工触发」的语义全失效）。判据按 import/from/re-export 的字符串形态匹配。
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
for (const name of MUST_RUN) {
  const p = join(TOOLS, `${name}.mjs`);
  if (!existsSync(p)) continue; // 2a 已判红
  const src = readFileSync(p, 'utf8');
  for (const o of [...optionalNames, ...retiredNames]) {
    if (new RegExp(`(?:from|import)\\s*\\(?\\s*['"][^'"]*${escRe(o)}\\.mjs['"]`).test(src)) {
      fail(`必跑门禁 ${name} import 了 ${o}（OPTIONAL/RETIRED）—— §1.7 禁止：可选门禁不得被必做门禁静态耦合`);
    }
  }
}

// ── 3. AGENTS.md 只做轻量引用校验（必跑清单已不在这里，不再解析 §4 全表）──
// AGENTS.md 自 2026-10-24 起入库；万一缺席时显式 SKIP，不崩也不打 ✓ 冒充通过。
const agentsPresent = existsSync(AGENTS);
if (!agentsPresent) {
  console.log('⚠ AGENTS.md 缺席（未随仓库分发）：AGENTS 引用校验**未执行**');
} else {
  const agentsText = readFileSync(AGENTS, 'utf8');
  const refs = [...agentsText.matchAll(/tools\/([A-Za-z0-9_-]+\.mjs)/g)].map((m) => m[1]);
  for (const ref of new Set(refs)) {
    if (!diskAll.includes(ref)) fail(`AGENTS.md 引用的 tools/${ref} 磁盘上不存在`);
  }
  // 源码注释按 §4.1 引用假绿防线；丢了会让引用指空。
  if (!agentsText.includes('### 4.1')) fail('AGENTS.md 缺少 §4.1 标题（源码注释按 §4.1 引用假绿防线）');
}

// ── 4. 台账输出（报告引用数字只能从这里抄）──
if (failed > 0) {
  console.error(`check-gate-roster: ${failed} 处不一致`);
  process.exit(1);
}
ok(`门禁运行集合台账对拍一致：磁盘 check ${diskCheck.length} 条 = MUST_RUN ${MUST_RUN.length} + OPTIONAL ${optionalNames.length} + RETIRED ${retiredNames.length}`);
// T1a-M06（v7.2 C09）：成员名单必须进输出——「51+3+1」三个数答不了「哪条是 RETIRED、
// 它为什么不算验证」，而 AGENTS §4 明写「必跑/可选/退役一律以本命令现算为准」。
for (const { name, reason } of OPTIONAL) console.log(`  OPTIONAL: ${name} — ${reason}`);
for (const { name, reason } of RETIRED) console.log(`  RETIRED: ${name} — ${reason}`);
for (const [name, why] of SIDE_EFFECT) console.log(`  SIDE_EFFECT: ${name} — ${why}`);

const srcHashOf = (name) => {
  // 指纹只覆盖门禁本体：lib/ 的共享实现被多条目引用，改它会让几乎所有条目同时失效，
  // 那样「源码改了要重算」就退化成「天天重算」。共享实现的读取面变化由 --emit-reads
  // 在真跑时自然反映出来，下一次有人重算时就会更新（见文件头的重算纪律）。
  const p = join(TOOLS, `${name}.mjs`);
  if (!existsSync(p)) return null;
  return createHash('sha256').update(readFileSync(p)).digest('hex').slice(0, 16);
};

/**
 * 读取面基线的自校验指纹（覆盖 modules / srcHash / reads）。
 * 为什么需要：手改基线（把某条门禁的读取面改小、或删掉一条）不会让任何断言变红，
 * 只会让 --module 悄悄少跑门禁 —— 静默漏跑正是本机制最危险的失效形态。
 * 判据只认「内容指纹」，不认文件 mtime：重算后指纹自动更新，不需要人维护。
 */
function hashReadsBody(body) {
  const canon = JSON.stringify({ modules: body.modules, srcHash: body.srcHash, reads: body.reads });
  return createHash('sha256').update(canon).digest('hex').slice(0, 16);
}

// ── 4a. --emit-reads：重算「每条门禁读哪些模块」基线 ─────────────────────────────
//
// 为什么必须真跑：静态 grep 会漏 —— 实测 check-desktop-entry 走 lstat/readlink 读桌面
// 链接、check-desc-vs-writes 经 createRequire 读 PS 生成物，源码里都看不出路径形态。
// 真跑一遍、记录每次 stat/read，再用认领表折算模块，结论才来自行为。
// 代价：一轮 ≈ 全量串行时长（现算 `node tools/check-gate-roster.mjs --run --jobs=1`）。
// 改门禁源码后跑一次即可。
if (process.argv.includes('--emit-reads')) {
  const { collectAuditFiles, claimUnits } = await import('./lib/claims.mjs');
  const { AUDIT_ROOTS, UNITS } = await import('./review-units.mjs');
  const { files: auditFiles } = collectAuditFiles(ROOT, AUDIT_ROOTS);
  const { ownerOf } = claimUnits({ root: ROOT, units: UNITS, auditFiles });
  const unitToMod = new Map();
  for (const m of MODULES) for (const u of m.units) unitToMod.set(u, m.id);
  const ROOTRE = ROOT.replace(/\\/g, '/') + '/';
  const reads = {};
  const srcHash = {};
  // --experimental-loader 只收 URL / 相对说明符：Windows 绝对路径（C:\…）会被当成
  // 不支持的 scheme 直接 ERR_UNSUPPORTED_ESM_URL_SCHEME。
  const HARNESS = pathToFileURL(join(TOOLS, 'lib', 'gate-reads-hooks.mjs')).href;
  console.log(`--emit-reads：在隔离进程里真跑 ${MUST_RUN.length} 条门禁，记录读取面…`);
  for (const name of MUST_RUN) {
    const res = spawnSync(
      process.execPath,
      ['--experimental-loader', HARNESS, join(TOOLS, `${name}.mjs`), ...(GATE_ARGS[name] || [])],
      {
        cwd: ROOT, encoding: 'utf8', maxBuffer: 128 * 1024 * 1024, timeout: 5 * 60 * 1000,
        // 重算期间基线必然「过期」：让 check-positive-controls 把新鲜度一节显式 SKIP，
        // 否则「重算需要它绿、它绿需要基线新」会互相锁死。
        env: { ...process.env, TRIM_EMIT_READS: '1' },
      },
    );
    const mods = new Set();
    // 追踪行走 stderr（见 lib/gate-reads-shim.mjs 注释）：stdout 留给门禁自己的判定输出。
    for (const line of `${res.stderr || ''}`.split(/\r?\n/)) {
      if (!line.startsWith('@@TRIM_READ@@ ')) continue;
      const abs = line.slice('@@TRIM_READ@@ '.length).trim();
      if (!abs.startsWith(ROOTRE)) continue;
      const m = unitToMod.get(ownerOf.get(abs.slice(ROOTRE.length)));
      if (m) mods.add(m);
    }
    reads[name] = [...mods].sort();
    srcHash[name] = srcHashOf(name);
    if (res.status !== 0) {
      console.error(`✗ ${name} 在 --emit-reads 里 exit ${res.status ?? 'null'}：读取面可能不全，先把它修绿再重算`);
      process.exit(1);
    }
  }
  const body = {
    _说明:
      '门禁实测读取面基线（按 12 模块）。由 `node tools/check-gate-roster.mjs --emit-reads` 生成：' +
      '每条门禁在隔离进程里真跑一遍，记录它 stat/read 过的仓内文件，再按 review-units 的认领结果折算成模块集合。' +
      'srcHash 是生成时的门禁源码指纹：门禁源码一改，对应条目即失效，必须重跑 --emit-reads（防止「映射写死、门禁改了读取面却没人知道」）。',
    modules: MODULES.map((m) => m.id),
    srcHash,
    reads,
  };
  // 自校验：reads 与 srcHash 的指纹一起封进 bodyHash。手改基线（把某条门禁的读取面
  // 改小、或直接删掉一条）会让集合悄悄少跑门禁 —— 那正是本机制要防的静默漏跑。
  body.bodyHash = hashReadsBody(body);
  writeFileSync(READS_BASELINE, JSON.stringify(body, null, 2) + '\n', 'utf8');
  const globals = Object.values(reads).filter((v) => v.length === 0 || v.length >= READ_GLOBAL_MIN).length;
  console.log(`✓ 已重算 ${relative(ROOT, READS_BASELINE)}：${MUST_RUN.length} 条（全局 ${globals} / 模块专属 ${MUST_RUN.length - globals}）`);
  process.exit(0);
}

if (!RUN && !process.argv.includes('--list-modules')) {
  console.log(`check-gate-roster: 全部通过（可加 --run 跑完 ${MUST_RUN.length} 条必跑门禁）`);
  process.exit(0);
}

// ── 4b. 模块门禁挑选（--module / --changed / --list-modules）─────────────────────
//
// 判定口径全部来自「实测读取面」：gate-reads-baseline.json 的 reads[gate] 是这条门禁
// 真跑时读过的仓内文件折算出的模块集合。宁可多跑不可漏跑 —— 读取面为空或 >= 阈值
// 一律算全局。
function loadReadsBaseline() {
  if (!existsSync(READS_BASELINE)) return null;
  try {
    return JSON.parse(readFileSync(READS_BASELINE, 'utf8'));
  } catch {
    return null;
  }
}
const gateSet = (baseline) => buildModuleGates({
  mustRun: MUST_RUN,
  modules: MODULES,
  reads: baseline.reads,
  srcHash: baseline.srcHash,
  hashOf: srcHashOf,
  globalMin: READ_GLOBAL_MIN,
});

/** 改动面 → 涉及模块（按认领表判定；认领不到的文件算「全模块」）。 */
async function changedModules() {
  const { collectAuditFiles, claimUnits } = await import('./lib/claims.mjs');
  const { AUDIT_ROOTS, UNITS } = await import('./review-units.mjs');
  const { files } = collectAuditFiles(ROOT, AUDIT_ROOTS);
  const { ownerOf } = claimUnits({ root: ROOT, units: UNITS, auditFiles: files });
  const unitToMod = new Map();
  for (const m of MODULES) for (const u of m.units) unitToMod.set(u, m.id);
  const r = spawnSync('git', ['status', '--porcelain=v1', '--untracked-files=all'], {
    cwd: ROOT, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
  });
  if (r.status !== 0) {
    console.error('✗ --changed 需要 git 工作区（git status 失败）；改用 --module=<M-NN>');
    process.exit(1);
  }
  const touched = [];
  const unknown = [];
  for (const line of (r.stdout || '').split(/\r?\n/)) {
    if (!line.trim()) continue;
    let p = line.slice(3).trim();
    if (p.includes(' -> ')) p = p.split(' -> ').pop().trim();
    p = p.replace(/^"|"$/g, '').replace(/\\/g, '/');
    const owner = ownerOf.get(p);
    const m = owner ? unitToMod.get(owner) : null;
    if (m) touched.push(m);
    else unknown.push(p);
  }
  return { mods: [...new Set(touched)], unknown };
}

const READS = loadReadsBaseline();
const GATE_SET = READS ? gateSet(READS) : null;
if (MODULE_ARG || process.argv.includes('--list-modules') || process.argv.includes('--changed')) {
  if (!GATE_SET) {
    console.error(`✗ 缺少 ${relative(ROOT, READS_BASELINE)}：按模块跑必须先有实测读取面基线（node tools/check-gate-roster.mjs --emit-reads）`);
    process.exit(1);
  }
  if (GATE_SET.stale.length) {
    console.error(`✗ 读取面基线已过期 ${GATE_SET.stale.length} 条：${GATE_SET.stale.slice(0, 6).join('、')}`);
    console.error('  门禁源码改过 ⇒ 它读哪些文件可能也变了。先跑 node tools/check-gate-roster.mjs --emit-reads 重算，再按模块跑。');
    process.exit(1);
  }
  if (READS.bodyHash !== hashReadsBody(READS)) {
    console.error('✗ 读取面基线内容指纹不符：文件被手改过（或半截写入）。');
    console.error('  手改基线 = 悄悄少跑门禁。跑 node tools/check-gate-roster.mjs --emit-reads 重算。');
    process.exit(1);
  }
}
if (process.argv.includes('--list-modules')) {
  for (const m of MODULES) {
    const list = GATE_SET.byModule.get(m.id);
    console.log(`${m.id} ${m.name}（${list.length} 条：${list.length - GATE_SET.global.length} 模块专属 + ${GATE_SET.global.length} 全局）`);
    console.log(`  ${list.join(',')}`);
  }
  console.log(`\n全局门禁 ${GATE_SET.global.length} 条（任何模块都跑）：${GATE_SET.global.join(',')}`);
  process.exit(0);
}

let selected = MUST_RUN;
let selectionLabel = `全量 ${MUST_RUN.length} 条`;
if (process.argv.includes('--changed')) {
  const { mods, unknown } = await changedModules();
  if (unknown.length) {
    console.log(`⚠ 改动面里有 ${unknown.length} 个文件不在认领根内，按「可能影响任意模块」处理：`);
    for (const p of unknown.slice(0, 10)) console.log(`    ${p}`);
  }
  const useMods = unknown.length || mods.length === 0 ? MODULES.map((m) => m.id) : mods;
  selected = [...new Set(useMods.flatMap((m) => GATE_SET.byModule.get(m) ?? []))];
  selectionLabel = `--changed → ${useMods.join('+')}（${selected.length} 条）`;
} else if (MODULE_ARG) {
  const ids = MODULE_ARG.split(',').map((s) => s.trim()).filter(Boolean);
  const bad = ids.filter((id) => !GATE_SET.byModule.has(id));
  if (bad.length) {
    console.error(`✗ 未知模块 ${bad.join(',')}（可用：${MODULES.map((m) => m.id).join(' ')}）`);
    process.exit(1);
  }
  selected = [...new Set(ids.flatMap((m) => GATE_SET.byModule.get(m)))];
  selectionLabel = `--module ${ids.join('+')}（${selected.length} 条）`;
}
// 顺序仍按 MUST_RUN（台账顺序 = 既有验收顺序，输出可对拍）
selected = MUST_RUN.filter((n) => selected.includes(n));

// ── 5. --run：跑选中的门禁（默认并行；--jobs=1 退回串行）──
let runFailed = 0;
let runSkipped = 0;
const selfReported = [];
const runOne = (name) => {
  if (READONLY_TIER && SIDE_EFFECT.has(name)) {
    return Promise.resolve({ name, skipped: true });
  }
  const args = [join(TOOLS, `${name}.mjs`), ...(GATE_ARGS[name] || [])];
  // T1a-L09：spawn 无 timeout ⇒ 任一子门禁挂住（等子进程/网络）会让整个 --run 无限挂起。
  // 5 分钟是单条门禁的宽限上界（最慢的 check-tests-helper-parity 也在分钟级）；超时按失败记。
  //
  // 2026-11-12：从 spawnSync 改为异步 spawn —— spawnSync 会阻塞事件循环，多个 worker
  // 写在同一线程里等于串行（对拍命令：`node tools/check-gate-roster.mjs --run --jobs=1`
  // 与 `--jobs=8` 耗时几乎相同即说明并行是假的）。spawn + 累积 stdout/stderr 才能真并发；
  // 单条 5 分钟超时仍按失败记。
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd: ROOT });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, 5 * 60 * 1000);
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ name, res: { status: null, stdout, stderr, error: e } });
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({
        name,
        res: { status: timedOut ? null : code, signal, stdout, stderr, error: timedOut ? { code: 'ETIMEDOUT' } : undefined },
      });
    });
  });
};
const judge = ({ name, res }) => {
  if (res.status === 0) {
    // T1-M06（v4-K07）：exit 0 ≠ 无失败断言 —— 子门禁可能自报 ✗（短路 bug / 未修完的断言），
    // 也可能自报 SKIP/未校验/0 对象。计数后单列，让「全绿」不再盖住子门禁自己的失败输出。
    // skip 的判据收紧到独立词形态（`skipped_reparse`/「跳过块」这类代码术语不算，否则满是误报）。
    const out = `${res.stdout || ''}\n${res.stderr || ''}`;
    const count = (re) => (out.match(re) || []).length;
    // T1a-L09：零值词表会把**目标型零**算成「零对象、不是通过」——例如
    // 「外部 PowerShell 7 通道计数为零（R1 归零目标）」 是断言目标达成，不是扫描面空转。
    // 带「归零目标 / 零命中即通过 / 零暴露」上下文的行不计入。
    const ZERO_OK_CONTEXT = /归零目标|零命中即通过|零暴露/;
    const countZero = (text) =>
      text
        .split('\n')
        .filter((l) => !ZERO_OK_CONTEXT.test(l))
        .reduce((n, l) => n + (l.match(/(?:^|[^\w])0\s*(?:个|条|处)(?![\w])/g) || []).length, 0);
    const marks = {
      x: count(/✗/g),
      // T1a-M06（v7.2 C09）：词表补「未验证 / RETIRED（ / 不算验证」——check-ps-extraction
      // 的「✓ 文本层门禁通过（行为层未验证）」此前被当成纯 ✓ 漏计，自报 SKIP 统计失真。
      // RETIRED 带（ 全角括号锚定：只认「RETIRED（未执行任何断言）」这类自报形态，
      // 不把本门禁自己打印的注册表成员名单（`RETIRED: 名字`）误计进去。
      skip: count(/(?:^|[^\w])SKIP(?![A-Za-z0-9_])|未校验|未验证|RETIRED（|不算验证/g),
      zero: countZero(out),
    };
    if (marks.x > 0) { runFailed++; console.error(`✗ run ${name}（exit 0，但输出含 ${marks.x} 处自报 ✗）`); }
    else ok(`run ${name}`);
    if (marks.x + marks.skip + marks.zero > 0) selfReported.push({ name, ...marks });
  } else {
    runFailed++;
    console.error(`✗ run ${name}（exit ${res.status ?? 'null'}${res.error ? `，${res.error.code}` : ''}${res.signal ? `，signal ${res.signal}` : ''}）`);
    if (res.stdout) process.stderr.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    if (res.error) process.stderr.write(`${res.error}\n`);
  }
};
// 并行执行：门禁之间没有共享写（写盘都只在 --write/--emit-* 显式开关下发生，
// 且这些开关不在 --run 的传参里），并发与串行的判定结果一致（对拍命令
// `node tools/check-gate-roster.mjs --run --jobs=1` 与 `--run --jobs=8` 各跑一遍）。
// 顺序上仍**按 MUST_RUN 逐条判读**：并发只影响启动时机，不影响判定与输出次序。
if (JOBS === 1) {
  for (const name of selected) judge(await runOne(name));
} else {
  const results = new Map();
  let next = 0;
  const worker = async () => {
    while (next < selected.length) {
      const i = next++;
      results.set(i, await runOne(selected[i]));
    }
  };
  await Promise.all(Array.from({ length: Math.min(JOBS, selected.length) }, worker));
  for (let i = 0; i < selected.length; i++) {
    const r = results.get(i);
    if (r.skipped) {
      console.log(`– SKIP ${r.name}（--tier=readonly 跳过副作用：${SIDE_EFFECT.get(r.name)}）`);
      runSkipped++;
      continue;
    }
    judge(r);
  }
}
for (const name of selected) {
  if (!(READONLY_TIER && SIDE_EFFECT.has(name))) continue;
  if (JOBS === 1) {
    console.log(`– SKIP ${name}（--tier=readonly 跳过副作用：${SIDE_EFFECT.get(name)}）`);
    runSkipped++;
  }
}
if (runFailed > 0) {
  console.error(`check-gate-roster --run: ${runFailed}/${selected.length} 条门禁失败（${selectionLabel}）`);
  process.exit(1);
}
if (selfReported.length > 0) {
  console.log(
    `\n〔子门禁自报标记〕以下 ${selfReported.length} 条 exit 0，但输出含失败（✗）/SKIP·未校验/0 对象标记——` +
      '「exit 0」只等于没有非 0 退出码，不等于没有失败断言：',
  );
  for (const s of selfReported) {
    console.log(`  · ${s.name}: ✗${s.x} / SKIP·未校验${s.skip} / 0 对象${s.zero}`);
  }
}
// P1-2（2026-11-14 未闭环方案）：SKIP/0 对象台账对拍 —— 台账不许静默腐烂。本轮自报集合与
// 台账登记集合**双向必等**：台账多一行 = 该门禁修好没删行（台账过期）；少一行 = 新自报没登记
// （漏登）；台账解析不到门禁名 = 被清空/格式破坏。三种都判红，且「全部通过」终态行不再打印。
// 只对全量 --run 有意义：--module/--changed/--tier=readonly 轮的自报集合是子集，显式 SKIP 声明。
if (process.argv.includes('--skip-ledger') && !SKIP_LEDGER) {
  console.error('✗ --skip-ledger 需要显式路径（--skip-ledger=<台账.md>）');
  process.exit(1);
}
let ledgerFailed = 0;
if (SKIP_LEDGER) {
  if (MODULE_ARG || process.argv.includes('--changed') || READONLY_TIER) {
    console.log('– SKIP 台账对拍（--module/--changed/--tier=readonly 轮自报集合是子集，对拍只对全量 --run 有意义）');
  } else if (!existsSync(SKIP_LEDGER)) {
    ledgerFailed = 1;
    console.error(`✗ 台账对拍：给了 --skip-ledger 但文件不在 ${SKIP_LEDGER} —— 对拍对象缺失判红，不算 SKIP`);
  } else {
    const ledgerSet = new Set(
      readFileSync(SKIP_LEDGER, 'utf8')
        .split(/\r?\n/)
        .filter((l) => /^\s*\|/.test(l))
        .map((l) => (/^\s*\|\s*`(check-[\w-]+)`\s*\|/.exec(l) || [])[1])
        .filter(Boolean),
    );
    const runSet = new Set(selfReported.map((s) => s.name));
    if (ledgerSet.size === 0) {
      ledgerFailed = 1;
      console.error('✗ 台账对拍：台账表格行里解析不到任何 `check-*` 门禁名 —— 台账被清空或格式破坏');
    } else {
      const stale = [...ledgerSet].filter((n) => !runSet.has(n));
      const missing = [...runSet].filter((n) => !ledgerSet.has(n));
      if (stale.length || missing.length) {
        ledgerFailed = 1;
        for (const n of stale) console.error(`✗ 台账对拍：${n} 本轮未自报 SKIP/0 对象 —— 台账过期（该门禁修好后须删行）`);
        for (const n of missing) console.error(`✗ 台账对拍：${n} 本轮自报 SKIP/0 对象但台账缺行 —— 漏登`);
      } else {
        console.log(`✓ 台账对拍一致：${ledgerSet.size} 条（台账 ⇄ 本轮自报双向相等）`);
      }
    }
  }
}
if (ledgerFailed > 0) {
  console.error(`check-gate-roster --run: 台账对拍未通过（${selectionLabel}）`);
  process.exit(1);
}
// T1a-M10：终态行并入 selfReported（原只在上文单列，只看最后一行会把「没测」读成「全绿」）。
// 2026-11-12：终态行必须写清**这次跑了哪些**（--module / --changed 下「全部通过」只覆盖被选中的子集，
// 不能让人误读成全量都过了）。
console.log(`check-gate-roster --run: ${selected.length} 条门禁全部通过（${selectionLabel}${selected.length < MUST_RUN.length ? `；未跑的 ${MUST_RUN.length - selected.length} 条本次**未校验**` : ''}）${runSkipped ? `（SKIP ${runSkipped} 条副作用门禁，未校验）` : ''}${selfReported.length ? `（另有 ${selfReported.length} 个子门禁自报未校验/0 对象，逐条见上行单列——这些不是通过）` : ''}`);
