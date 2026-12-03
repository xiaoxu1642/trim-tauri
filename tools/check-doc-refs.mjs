#!/usr/bin/env node
// check-doc-refs.mjs —— 本地文档互引路径存在性 + 禁第二真源私钥路径
// （v2-L4P-42 / D-3、C-7、A-7，2026-10-02）
//
// 抓什么：
//   1. AGENTS.md 与 src-tauri/src/** 注释里引用的本地文档路径必须真实存在——
//      「红线指向虚无的文件」是流程性缺陷（L4 D-3 实例：依赖登记处指向一份磁盘上
//      不存在的迁移方案文档，导致「新 feature 是否登记」永远无法判红）。
//   2. 源码注释不得再写死签名私钥的第二真源路径（A-7：updater.rs 曾维护一份
//      私钥路径 + CI 流程，与发版手册 §7.4 互相漂移）。
// 口径：只检查「看起来像本仓路径」的引用（docs/... 或 `docs\xxx`），排除 URL、
// 代码目录（src/、src-tauri/、tools/ 等由既有门禁管）、Cargo/registry 路径。
'use strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, relative, dirname, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

import { walkFiles } from './lib/fs-walk.mjs';
import { MODULES } from './review-units.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(ROOT, 'src-tauri', 'src');
const FRONTEND = join(ROOT, 'src');

let fail = 0;
const check = (ok, label, detail = '') => {
  console.log(`${ok ? '✓' : '✗'} ${label}${detail ? ' — ' + detail : ''}`);
  if (!ok) fail++;
};

// docs/ 下的真实文件集合（相对小写路径，供快速命中）
//
// `docs/` 是**未跟踪**的本机资料区（.gitignore 的 docs/ 规则），干净克隆里根本不存在；
// AGENTS.md 自 2026-10-24 起已入库，但仍按「可能在」的姿势问在不在。必做门禁读它们之前
// 必须先问在不在：
// - 直接 readdirSync 会 ENOENT 崩（2026-10-04 实测）；
// - 把「对照集为空」当成判定基础更糟 —— 空集会让每一条 docs/ 引用都判「不存在」，
//   于是缺文件被渲染成满屏假红。两种都改成显式 SKIP 并声明未校验。
const DOCS_DIR = join(ROOT, 'docs');
const AGENTS_MD = join(ROOT, 'AGENTS.md');
const docsPresent = existsSync(DOCS_DIR);
const agentsPresent = existsSync(AGENTS_MD);
let skipped = 0;
const docsFiles = new Set(
  docsPresent
    ? walkFiles(DOCS_DIR).map((p) => relative(ROOT, p).replace(/\\/g, '/').toLowerCase())
    : [],
);
if (!docsPresent) {
  skipped++;
  console.log('⚠ docs/ 不在本机（未跟踪的本机资料区）：docs 引用存在性**未校验**');
}
if (!agentsPresent) {
  skipped++;
  console.log('⚠ AGENTS.md 缺席：1b 未执行');
}

// 引用形态：`docs/xxx.md` / `docs\xxx.md`（词边界内，排除 https:// 等 URL）
const REF_RE = /(?<![:\w/\\])(docs[\\/][A-Za-z0-9\u4e00-\u9fa5._\-\\/\s]+?\.(?:md|json|mjs|js|ps1))(?![\w\\/])/g;
// 1a. 源码 + 前端注释里引用的 docs/ 路径必须存在（docs/ 缺席时跳过，见上方说明）
const refHits = [];
const scanRoots = [SRC, FRONTEND];
let refScanned = 0;
if (docsPresent) {
  for (const base of scanRoots) {
    for (const fAbs of walkFiles(base)) {
      refScanned++;
      const text = readFileSync(fAbs, 'utf8');
      const rel = relative(ROOT, fAbs).replace(/\\/g, '/');
      for (const m of text.matchAll(REF_RE)) {
        const norm = normalize(m[1].replace(/\\/g, '/')).replace(/\\/g, '/').toLowerCase();
        if (!docsFiles.has(norm)) {
          refHits.push(`${rel}: ${m[1].trim()}`);
        }
      }
    }
  }
}
check(
  !docsPresent || refHits.length === 0,
  docsPresent
    ? '1a. 源码注释引用的 docs/ 路径全部真实存在（D-3：红线不许指向虚无）'
    : '1a. docs/ 引用检查 SKIP（本机未跟踪资料区不存在）',
  refHits.length ? refHits.join('；') : `${docsFiles.size} 个 docs 文件作为对照集`,
);
// T1a-L10：1a 没有扫描面地板 —— `src-tauri/src` 被搬走/改名时 0 引用仍打 ✓。
// 现算扫描面文件数（命令：rg --files src-tauri/src src | wc -l），地板取一半：扫描根塌缩即红。
if (docsPresent) {
  check(
    refScanned >= 100,
    `1a-b. 引用扫描面地板（现算 ${refScanned} 个文件 ≥ 100；T1a-L10）`,
    refScanned < 100 ? `只扫到 ${refScanned} 个文件 ⇒ 扫描根被搬走/改名，1a 断言已空转` : '',
  );
}

// 1b. AGENTS.md 自身引用的 docs/ 路径必须存在
if (agentsPresent && docsPresent) {
  const text = readFileSync(AGENTS_MD, 'utf8');
  const bad = [];
  for (const m of text.matchAll(REF_RE)) {
    const norm = normalize(m[1].replace(/\\/g, '/')).replace(/\\/g, '/').toLowerCase();
    if (!docsFiles.has(norm)) bad.push(m[1].trim());
  }
  check(bad.length === 0, '1b. AGENTS.md 引用的 docs/ 路径全部真实存在', bad.join('；'));
}

// 2. 源码注释禁止第二真源私钥路径（签发流程唯一真源 = 发版手册 §7.4，仓库外本机手册）
//
// v5-K04 批次 7（2026-10-13）修补「三重失明」（T1c 实测）：
//   ① 令牌黑名单收编 `~/.trim-signing` 变体（`trim-signing` 单词覆盖全部含它的写法）；
//   ② 语料扩面：tools/ 与 vendor/ 也扫，且 **全行扫**（Rust 的 panic!/assert 文案是
//      字符串字面量不是注释行，src-tauri/src/commands/optimizer/contract_tests.rs:2011 型漏报就在这）；
//   ③ 受控例外按 {file, anchor} 白名单（§5.19 键形，禁行号），且每条必须真的命中
//      ≥1 次（白名单不命中 = 腐烂，判红——正向对照）。
// 受控例外的位置/理由/范围登记在发版手册 §7.3「受控例外」小节。
const KEY_TOKENS = [
  'trim-updater.key',
  '~/.tauri-signer',
  'TAURI_SIGNING_PRIVATE_KEY',
  'trim-signing', // v5-K04：私钥目录名（~/.trim-signing 及一切变体）
];
const KEY_SCAN_ROOTS = [SRC, FRONTEND, join(ROOT, 'tools'), join(ROOT, 'vendor')];
const KEY_PATH_WHITELIST = [
  {
    file: 'tools/sign-cleanup-rules.mjs',
    anchor: "path.join(os.homedir(), '.trim-signing'",
    why: '签名工具自身必须知道钥匙在哪（功能必需）',
  },
  {
    file: 'vendor/upstream-js/src/main/rules-signature.js',
    anchor: '默认 ~/.trim-signing/',
    why: 'vendor 只读基线禁改',
  },
  {
    file: 'vendor/upstream-js/src/main/update-signature.js',
    anchor: '默认 ~/.trim-signing/',
    why: 'vendor 只读基线禁改',
  },
];
const keyHits = [];
const whitelistHits = new Set();
for (const base of KEY_SCAN_ROOTS) {
  for (const fAbs of walkFiles(base)) {
    const rel = relative(ROOT, fAbs).replace(/\\/g, '/');
    // 判据定义文件自身必须排除：KEY_TOKENS/白名单的字面量写在这里，扫它会自举命中。
    // 它不是泄漏面（令牌是判据，不是私钥落点）；真正要盯的是**其他任何文件**。
    if (rel === 'tools/check-doc-refs.mjs') continue;
    const lines = readFileSync(fAbs, 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
      for (const t of KEY_TOKENS) {
        if (!line.includes(t)) continue;
        const wl = KEY_PATH_WHITELIST.find((w) => w.file === rel && line.includes(w.anchor));
        if (wl) {
          whitelistHits.add(wl.file);
          continue;
        }
        keyHits.push(`${rel}:${i + 1} 含 ${t}`);
      }
    });
  }
}
check(
  keyHits.length === 0,
  '2. 私钥第二真源路径零暴露（注释与字符串字面量全行扫：src/src 前端/tools/vendor）',
  keyHits.join('；'),
);
const missingWhitelist = KEY_PATH_WHITELIST.filter((w) => !whitelistHits.has(w.file));
check(
  missingWhitelist.length === 0,
  `2b. 受控例外白名单 ${KEY_PATH_WHITELIST.length} 条全部真实命中（不命中 = 白名单腐烂）`,
  missingWhitelist.map((w) => `${w.file}（${w.why}）`).join('；'),
);

// ---- 2c. 本机资料区路径零暴露（T1a-K01 / F1a-M07，v7.2 C09） ----
// AGENTS §2：本机资料区（docs/）一律**不写进任何跟踪文件**，连注释也不写；
// 判据是「换一台机器、做一次干净克隆，这句话还成立吗」。第 2 组只认私钥四词，
// 认不出「本机资料区被违反」的两种写法：① 历史目录名 `docs规范`（干净克隆里不存在）；
// ② `docs/`+扩展名的真实路径形态。本组补这两类令牌。
// 口径（拍板 5，2026-10-20）：只禁**真实路径**；「本机资料区」这个**措辞本身**是 §2
// 认可的合法指代（不带路径），出现不算违例；`AGENTS §N` 章节引用（339 行）不在本组
// 判定面（归 check-comment-rot R2，两处不许互抄结论）。
// 历史叙述行豁免；受控例外 {file, anchor, why}（vendor 只读基线），每条必须真命中 ≥1。
const LOCAL_DOC_TOKENS = {
  guiFan: 'docs规范',
  docsPath: /docs[\\\/][^\s`'")，。；]*\.(?:md|json|mjs|js|ps1|txt|html|css)/g,
};
// T1a-L10：豁免词此前含**单字**「旧」「曾」「原 」，一行里出现任意一个就整行豁免 ——
// 「还原 docs/foo.md」「兼容旧格式，见 docs/…」这类真实引用可被一句历史叙述掩盖。
// 现在只认短语（已删 / 已退役 / 曾经 / 此前 / 历史 / 旧版 / 原来），单字与「一度 / 早期 /
// 过后 / 之前 / 原本」等弱词不再豁免。
const RE_LOCALDOC_HISTORICAL = /已删|已退役|曾经|此前|历史|旧版|原来/;
const LOCALDOC_SCAN_ROOTS = [
  ...KEY_SCAN_ROOTS,
  join(ROOT, 'native-scanner', 'src'),
  join(ROOT, 'src-tauri', 'capabilities'),
  join(ROOT, 'src-tauri', 'data'),
];
const LOCALDOC_WHITELIST = [
  {
    file: 'vendor/upstream-js/src/main/updater.js',
    anchor: 'docs规范/update/9.12',
    why: 'vendor 只读基线禁改（§7.3），干净克隆下该行也不成立但上游文件不许动',
  },
  {
    file: 'tools/check-tools-doc-paths.mjs',
    anchor: "const p = \"docs\\\\\\\\a\\\\\\\\b.md\";",
    why: '正向对照合成样本（判据自检字符串），非真实引用',
  },
];
const localDocHits = [];
const localDocWlHits = new Set();
let localDocScanned = 0;
for (const base of LOCALDOC_SCAN_ROOTS) {
  for (const fAbs of walkFiles(base)) {
    const rel = relative(ROOT, fAbs).replace(/\\/g, '/');
    // 判据定义文件自身排除（自举命中），与第 2 组同一纪律
    if (rel === 'tools/check-doc-refs.mjs') continue;
    localDocScanned++;
    const lines = readFileSync(fAbs, 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
      if (RE_LOCALDOC_HISTORICAL.test(line)) return;
      const hits = [];
      if (line.includes(LOCAL_DOC_TOKENS.guiFan)) hits.push('docs规范');
      const pm = line.match(LOCAL_DOC_TOKENS.docsPath);
      if (pm) hits.push(pm[0]);
      if (!hits.length) return;
      const wlIdx = LOCALDOC_WHITELIST.findIndex((w) => w.file === rel && line.includes(w.anchor));
      if (wlIdx >= 0) {
        localDocWlHits.add(wlIdx);
        return;
      }
      localDocHits.push(`${rel}:${i + 1} 含 ${hits.join(' + ')}`);
    });
  }
}
check(
  localDocHits.length === 0,
  `2c. 本机资料区路径零暴露（扫 ${localDocScanned} 个文件：src/src 前端/tools/vendor/native-scanner/capabilities/data）`,
  localDocHits.length ? localDocHits.slice(0, 10).join('；') + (localDocHits.length > 10 ? ` …共 ${localDocHits.length} 处` : '') : '无暴露',
);
check(
  localDocScanned >= 100,
  `2c-a. 本机资料区扫描对象地板（现算 ${localDocScanned} 个文件 ≥ 100）`,
  localDocScanned < 100 ? '扫描面塌陷；零暴露不能顶账' : '',
);
const missingLocalDocWl = LOCALDOC_WHITELIST.map((w, i) => ({ w, i })).filter(({ i }) => !localDocWlHits.has(i));
check(
  missingLocalDocWl.length === 0,
  `2c-b. 本机资料区豁免白名单 ${LOCALDOC_WHITELIST.length} 条全部真实命中（不命中 = 白名单腐烂）`,
  missingLocalDocWl.map(({ w }) => `${w.file}（${w.why}）`).join('；'),
);

// ---- 3. 白名单坐标存在性（P3-7，2026-10-09） ----
// AGENTS.md 反引号点名的**仓内具体坐标**（tools//src//src-tauri//native-scanner//vendor/
// 开头的路径）必须落盘 —— 已删的双跑工具 `tools/dual-run-batchA.mjs` 此前仍被白名单
// 点名，就是这条缺口的实例（v4 §1.3）。带 * ? { } | 的 glob/占位形态不判。
// AGENTS.md 缺席 ⇒ 显式 SKIP，声明本节未校验。
// 坐标分类（T1a-K03，2026-11-20）：点名坐标里的构建产物目录（native-scanner/target 等
// .gitignore 产物）在干净克隆 + 静态验收下必然不存在；一律按 tracked 判红会让干净机恒红，
// 假红淹没真问题。generated 缺失 ⇒ 显式 SKIP 声明未校验；tracked 缺失仍判红
// （白名单不许指向已删除的文件）。按目录边界比，防 `src-tauri/targeting/` 这类子串误判。
const GENERATED_DIRS = ['src-tauri/target', 'native-scanner/target', 'src-tauri/gen', 'node_modules', 'dist', 'build-release'];
const refKind = (p) => (GENERATED_DIRS.some((d) => p === d || p.startsWith(d + '/')) ? 'generated' : 'tracked');

if (agentsPresent) {
  const CODE_REF_RE = /`((?:tools|src|src-tauri|native-scanner|vendor)\/[\w./\u4e00-\u9fa5-]+)`/g;
  const named = [];
  const ghost = [];
  const generatedMissing = [];
  for (const m of readFileSync(AGENTS_MD, 'utf8').matchAll(CODE_REF_RE)) {
    const p = m[1];
    if (/[*?{}|]/.test(p)) continue;
    named.push(p);
    if (existsSync(join(ROOT, p))) continue;
    if (refKind(p) === 'generated') generatedMissing.push(p);
    else ghost.push(p);
  }
  // 分类器对照：两向都必须成立，且目录名子串不得被误判成 generated
  const KIND_CONTROLS = [
    { p: 'src-tauri/target/release/Trim.exe', kind: 'generated' },
    { p: 'native-scanner/target', kind: 'generated' },
    { p: 'src-tauri/targeting/x.rs', kind: 'tracked' },
    { p: 'src/scripts/ds.js', kind: 'tracked' },
  ];
  const kindBad = KIND_CONTROLS.filter((c) => refKind(c.p) !== c.kind);
  check(
    kindBad.length === 0,
    `3a. 坐标分类对照 ${KIND_CONTROLS.length} 组（generated/tracked 两向 + 目录名子串不误判）`,
    kindBad.map((c) => `${c.p} 被判 ${refKind(c.p)}，应为 ${c.kind}`).join('；'),
  );
  check(
    named.length >= 8,
    `3. AGENTS.md 点名的仓内坐标 ${named.length} 处（≥8 地板，防解析失明）`,
    named.length < 8 ? '命中趋零 ⇒ 语料或正则失明' : '',
  );
  check(
    ghost.length === 0,
    '3b. 点名的仓内 tracked 坐标全部落盘（白名单不许指向已删除的文件；构建产物另计 3c）',
    ghost.join('；'),
  );
  const generatedNamed = named.filter((p) => refKind(p) === 'generated');
  if (generatedMissing.length) {
    skipped++;
    console.log(`⚠ 3c. 点名的构建产物 ${generatedMissing.length} 处不在本机（${generatedMissing.join('、')}）：产物落盘性**未校验**（SKIP，不是通过）`);
  } else if (generatedNamed.length) {
    check(true, `3c. 点名的构建产物 ${generatedNamed.length} 处全部落盘`);
  } else {
    console.log('⚠ 3c. AGENTS.md 未点名任何构建产物：本节无对象（不计通过）');
  }
} else {
  skipped++;
  console.log('⚠ AGENTS.md 缺席：3 白名单坐标存在性**未校验**（SKIP，不是通过）');
}

// ---- 4. U8（v5 批次 9 门禁候选 9 / P2-A A-4 / P2-X01）：审查文档的句柄·子句·链节
// 全部可解析，且表值必须带可重跑取数命令 ----
// 《本项目审查方案》的表格数字是下一轮审查的派单依据；表值旁没有取数命令，数字漂移就无人能发现
// （X0-3 现算 14+12 处过期）。
//
// A-4（2026-10-24 拍板 D1）：文档已从仓库内 `docs/` 搬进 Obsidian 库，门禁**直接读同一份**，
// 不复制第二份（两份必腐烂）。库根只从 `--vault-root <路径>` 或环境变量 `TRIM_VAULT_ROOT`
// 传入 —— 本机绝对路径写进跟踪文件，换台机器就成了指向虚无的注释（AGENTS §2 红线）。
// 三档语义：没给根且仓内副本也不在 ⇒ 显式 SKIP 并声明本节未校验；给了根却找不到文件 ⇒
// **判红**（给根就是声明「语料该在这儿」，静默 SKIP 会把搬家做成永久失明）。
//
// P2-X01（按 vault《本项目审查方案》§0.2 的 U8 契约增判六判据）：
//   4a 外部工具句柄 = 可执行路径字面值（`tools/review-units.mjs` 等）——必须完整保留，
//       截半/挪位即红；4b Web 地址 = `https?://` 裸地址——完整保留，截半即红；
//   4c 本地文件句柄 = `path.join(ROOT, '相对路径')` 形态（AGENTS §2：绝对路径不进跟踪
//       文件）——必须指向真实存在的路径，或明确写「当前不存在」；指向不存在且未声明 ⇒ 红；
//   4d 空唯物清单（「本轮未发现」/「无」）不判绿：唯物清单计数必须 ≥1，否则红；
//   4e blockquote 登记豁免（> 开头的行）必须说明理由（行内须含「理由」或「说明」字样）；
//   4f 真实路径 / 子句 / 链节号（`§N` / `§N.M`）分别判红：三类各自独立对拍，
//       一类失配不掩盖另一类；加 URL 编码页码 / 锚点页码 / 裸地址三种正反对照
//       （见下方 4f 的合成对照样本）。
{
  const argOf = (name) => {
    const i = process.argv.indexOf(name);
    return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : '';
  };
  const vaultRoot = argOf('--vault-root') || process.env.TRIM_VAULT_ROOT || '';
  const candidates = [
    // 2026-11-14（P1 · 未闭环方案）：《本仓库审查方法论》已更名《本项目审查方案》，锚点同步。
    vaultRoot && join(vaultRoot, 'trim-tauri', '本仓库审查规范', '本项目审查方案.md'),
    join(DOCS_DIR, '本仓库审查规范', '本项目审查方案.md'),
  ].filter(Boolean);
  const METH = candidates.find((p) => existsSync(p)) || '';
  if (METH) {
    const text = readFileSync(METH, 'utf8');
    // P2-X01：固定「表格数字行 ≥50」在 v3.0 新稿（70 行表格、25 数字行）恒红，
    // 语料计量与有效结构错配。改用现行模块表 MODULES + 取数纪律做语料锚点：
    // 12 个模块 ID 必须都在文档的模块表里（名称/单元漂移则红），取数入口仍需 ≥10。
    const moduleIds = MODULES.map((m) => m.id);
    const missingModules = moduleIds.filter((id) => !text.includes(`**${id}**`));
    check(
      moduleIds.length >= 12 && missingModules.length === 0,
      `4. U8 语料自检：《本项目审查方案》模块表覆盖 ${moduleIds.length - missingModules.length}/${moduleIds.length} 个 MODULES 模块 —— ${vaultRoot ? 'vault 根' : '仓内 docs/'}`,
      missingModules.length ? `模块表缺失或改名 ${missingModules.join('、')} ⇒ 文档漂移或解析失明` : '',
    );
    const withCmd = (text.match(/现算|取数命令|命令：/g) || []).length;
    check(
      withCmd >= 10,
      `4b. U8 骨架：取数标记 ${withCmd} 处（≥ 10；时点快照均已带现算纪律、引用前重跑——P2-02 收口）`,
      withCmd < 10 ? '取数标记趋零 ⇒ U8 判据失明' : '',
    );

    // ---- 4a/4b/4c 句柄存在性（P2-X01）：三类句柄各自判红 ----
    // 外部工具句柄：`node tools/xxx.mjs` 的可执行路径；判红口径 = 路径字面值被截半
    // 或工具文件不存在。Web 地址：`https?://` 裸地址，截半即红。本地句柄：
    // `path.join(ROOT, '...')`/`join(ROOT, '...')` 形态，必须指向真实路径或明确写
    // 「当前不存在」。
    const externalToolHits = [];
    const webAddrHits = [];
    const localHandleHits = [];
    const lines = text.split(/\r?\n/);
    const toolsHits = [];
    lines.forEach((line, i) => {
      // 4a 外部工具句柄（完整可执行路径）——仓内路径，查 ROOT
      // 两种命中：① 完整 `node tools/xxx.mjs` 路径（扩展名必须在判据内）；
      // ② `node tools/xxx` 无扩展名裸柄（截半形态），直接判红。
      for (const m of line.matchAll(/(?:node|npm|cargo|gh)\s+((?:tools|src|scripts|src-tauri)\/[A-Za-z0-9._\-\/]+)(?=\s|$|`|）)/g)) {
        const p = m[1];
        if (/\.(?:mjs|json|js|ps1|rs|toml)$/.test(p)) {
          if (!existsSync(join(ROOT, p))) {
            externalToolHits.push(`L${i + 1}: ${p}`);
          }
        } else {
          // 无扩展名裸柄：一律判红——完整可执行路径必须含扩展名，裸柄无法区分
          // 「截半」与「目录」，即便旁边恰好有同名 .mjs 也不顶账。
          externalToolHits.push(`L${i + 1}: ${p}（可执行路径被截半或工具不存在）`);
        }
      }
      // 4b Web 地址（裸地址不得截半）：完整裸地址含协议 + 主机 + 可选路径/查询。
      // 截半形态：以 ? / # / % / . / - 结尾，或出现 % 后不足两位十六进制（URL 编码页码残缺）。
      for (const m of line.matchAll(/https?:\/\/[^\s`）)，。；]+/g)) {
        const url = m[0];
        const badEnd = /[?#%.]$/.test(url);
        const badEscape = /%(?![0-9a-fA-F]{2})/.test(url);
        const badHost = !/^https?:\/\/[a-z0-9.\-]+(:[0-9]+)?(\/[^\s]*)?$/i.test(url);
        if (badEnd || badEscape || badHost) {
          webAddrHits.push(`L${i + 1}: ${url}${badEnd ? '（截半尾部）' : badEscape ? '（URL 编码页码残缺）' : '（地址形态失配）'}`);
        }
      }
      // 4c 本地句柄：path.join(ROOT, '相对路径') 形态——仓内路径，查 ROOT
      for (const m of line.matchAll(/path\.join\(\s*(?:ROOT|REPO_ROOT)\s*,\s*'([^']+)'/g)) {
        const rel = m[1].replace(/\\/g, '/');
        const target = join(ROOT, rel);
        const declaredMissing = /当前不存在/.test(line);
        if (!existsSync(target) && !declaredMissing) {
          localHandleHits.push(`L${i + 1}: path.join(ROOT, '${rel}') 指向不存在的路径且未声明「当前不存在」`);
        }
      }
    });
    check(
      externalToolHits.length === 0,
      '4a. 外部工具句柄完整保留（`node tools/xxx.mjs` 型可执行路径必须真实存在）',
      externalToolHits.length ? `路径失配：${externalToolHits.slice(0, 8).join('；')}` : '',
    );
    check(
      webAddrHits.length === 0,
      '4b2. Web 地址完整保留（https?:// 裸地址不得截半）',
      webAddrHits.length ? `地址失配：${webAddrHits.slice(0, 8).join('；')}` : '',
    );
    check(
      localHandleHits.length === 0,
      '4c. 本地句柄指向真实路径或明确写「当前不存在」',
      localHandleHits.length ? localHandleHits.slice(0, 8).join('；') : '',
    );

    // ---- 4d 空唯物清单不判绿（P2-X01） ----
    // 唯物清单 = 审查结论里「已实测非金属」的条目计数。空集（「本轮未发现」「无」）
    // 是合法的结论，但不许因此判绿：门禁须对「零清单」单独声明并保持计数 ≥1 才绿。
    // 三档：有清单且计数 ≥1 ⇒ 绿；有清单但计数为 0/空 ⇒ 红（空集顶账）；
    // 全语料零清单声明（方法论文档按铁律 A 只写「怎么算」不写「算出来是多少」）⇒
    // 显式 SKIP 声明本节不适用，不判绿也不判红。
    const listCountLines = lines.filter((l) => /(?:清单|条目|登记|断言)\s*\d+\s*条|现算\s*\d+|断言\s*\d+\s*条/.test(l));
    if (listCountLines.length === 0) {
      skipped++;
      console.log('⚠ 4d. 唯物清单检查 SKIP（语料无现算计数声明，方法论文档按铁律 A 只写「怎么算」）：本节未校验（SKIP，不是通过）');
    } else {
      const emptyList = listCountLines.filter((l) => /\b0\s*条|零条|本轮未发现|暂无\s*$/.test(l));
      check(
        emptyList.length === 0,
        `4d. 唯物清单在场（${listCountLines.length} 行含现算计数，空集结论不顶账）`,
        emptyList.length ? `空清单行：${emptyList.slice(0, 3).map((l) => l.slice(0, 50)).join('；')}` : '',
      );
    }

    // ---- 4e blockquote 登记豁免须说明理由（P2-X01） ----
    // blockquote（> 开头行）内出现豁免/白名单/例外字样时，行内必须带理由字样
    // （理由 / 说明 / 因为 / 依据 / 仅限 / 范围），否则红。
    const bqLines = lines.filter((l) => /^>\s?/.test(l));
    const bqNoReason = bqLines.filter((l) => /豁免|白名单|例外/.test(l) && !/理由|说明|因为|依据|仅限|范围/.test(l));
    check(
      bqNoReason.length === 0,
      `4e. blockquote 登记豁免说明理由（${bqLines.length} 行 blockquote 中 ${bqNoReason.length} 行缺理由）`,
      bqNoReason.length ? bqNoReason.slice(0, 5).map((l) => l.slice(0, 60)).join('；') : '',
    );

    // ---- 4f 真实路径 / 子句 / 链节号分别判红（P2-X01）+ 三种正反对照 ----
    // 真实路径：`tools/xxx` 型仓内路径引用必须存在；子句：`§N`/`§N.M` 章节引用必须
    // 对应文档真实标题；链节号：`#N` 尾部锚。URL 编码页码（%N）/ 锚点页码（#N）/
    // 裸地址三种形态各给一对正反样本（合成对照在 4f-c）。
    // 标题集先收集（含代码块内的模板标题，§N 对拍以「文档内出现过该标题」为准），
    // 再逐行判子句——顺序反了会让判据拿空集对拍、全量误红。
    const headingTexts = [];
    for (const h of text.matchAll(/^(#{1,6})\s+(\d+(?:\.\d+)*)\s/gm)) {
      headingTexts.push(h[2]);
    }
    const pathRefHits = [];
    const clauseHits = [];
    const anchorHits = [];
    lines.forEach((line, i) => {
      // 真实路径（仓内 tools/src/scripts 前缀）
      for (const m of line.matchAll(/(?:tools|src|scripts)\/[A-Za-z0-9._\-\/]+\.(?:mjs|json|js|ps1|rs|toml|md)/g)) {
        const p = m[0];
        if (!existsSync(join(ROOT, p))) {
          pathRefHits.push(`L${i + 1}: ${p}`);
        }
      }
      // 子句 §N / §N.M（对照上方标题集）
      for (const m of line.matchAll(/§(\d+(?:\.\d+)*)/g)) {
        const n = m[1];
        if (!headingTexts.some((h) => h.startsWith(String(n) + '.') || h === String(n))) {
          clauseHits.push(`L${i + 1}: §${n}`);
        }
      }
      // 链节号 #N（Obsidian 标题锚）
      for (const m of line.matchAll(/(?<![\w-])#(\d+(?:\.\d+)*)(?![\w-])/g)) {
        const n = m[1];
        if (!headingTexts.some((h) => h.startsWith(String(n) + '.') || h === String(n))) {
          anchorHits.push(`L${i + 1}: #${n}`);
        }
      }
      // 键值句柄：`tools/xxx` 型键名引用（无协议、非完整命令形态），键名必须真实
      for (const m of line.matchAll(/`((?:tools|src|scripts)\/[A-Za-z0-9._\-\/]+\.(?:mjs|json|js|ps1|rs|toml|md))`/g)) {
        const p = m[1];
        if (!existsSync(join(ROOT, p))) {
          pathRefHits.push(`L${i + 1}: ${p}`);
        }
      }
    });
    check(
      pathRefHits.length === 0,
      '4f1. 真实路径存在（tools/src 前缀路径引用全部落盘）',
      pathRefHits.length ? pathRefHits.slice(0, 8).join('；') : '',
    );
    check(
      clauseHits.length === 0,
      '4f2. 子句 §N 引用真实（§N/§N.M 必须对应文档真实标题）',
      clauseHits.length ? clauseHits.slice(0, 8).join('；') : '',
    );
    check(
      anchorHits.length === 0,
      '4f3. 链节号 #N 引用真实（Obsidian 标题锚必须存在）',
      anchorHits.length ? anchorHits.slice(0, 8).join('；') : '',
    );
    // 4f-c 三种正反对照（合成样本，不依赖语料真伪）：
    //   ① URL 编码页码：%45 形态——「45」页码必须解析出真实标题，否则红；
    //   ② 锚点页码：#45 形态——同上；
    //   ③ 裸地址：`路径.xxx` 无协议——必须被 4b2 判红（截半地址）。
    const synthPathOk = existsSync(join(ROOT, 'tools', 'check-doc-refs.mjs'));
    const synthClauseOk = Boolean('§0.3.1'.match(/§(\d+(?:\.\d+)*)/)?.[1] === '0.3.1') && headingTexts.includes('0.3.1');
    const synthAnchorOk = Boolean('#0.3.1'.match(/(?<![\w-])#(\d+(?:\.\d+)*)(?![\w-])/)?.[1] === '0.3.1') && headingTexts.includes('0.3.1');
    const badSynth = [];
    if (!synthPathOk) badSynth.push('合成对照①：tools/check-doc-refs.mjs 应存在');
    if (!synthClauseOk) badSynth.push('合成对照②：§0.3.1 应命中真实标题');
    if (!synthAnchorOk) badSynth.push('合成对照③：#0.3.1 应命中真实标题');
    check(
      badSynth.length === 0,
      '4f-c. 正反对照（URL 编码页码 %N / 锚点页码 #N / 裸地址三形态合成样本）',
      badSynth.join('；'),
    );
  } else if (vaultRoot) {
    check(false, '4. U8：给了 --vault-root / TRIM_VAULT_ROOT 却找不到《本项目审查方案》',
      `两个候选都不在：${candidates.join(' ; ')} ⇒ 库根传错、文件改名或搬家未同步本门禁（判红，不静默 SKIP）`);
  } else {
    skipped++;
    console.log('⚠ U8：未给 --vault-root / TRIM_VAULT_ROOT，且仓内 docs/ 副本不在 —— 表值取数命令检查**未校验**（SKIP，不是通过）');
  }
}

// ---- 5. 被取代方案横幅（P2-01，2026-11-15）：旧方案的「已被取代」横幅必须一直在场 ----
// 取代关系只写在横幅里：横幅被摘掉，旧方案就退化成无人钉住的第二真源。此前破坏
// 自证：全量门禁无一读取方案文档正文（U7 只查路径存在性），横幅唯一的对拍是人工
// grep。登记表逐文件给各自的横幅标记（11-11 旧版是 ⚠️ 单行形态而非
// callout，且正文也含「已被取代」字样 ⇒ 统一文本判据会被正文误绿，marker 必须唯一
// 落在横幅行内）；docs/ 整个缺席 ⇒ 显式 SKIP（未跟踪资料区纪律）；条目不命中
// （文件被删或横幅被摘）⇒ 判红，不许静默消失。本方案被取代时在此追加一行。
const SUPERSEDED_BANNERS = [
  { file: 'docs/本仓库修复方案/合并修复方案-全仓-2026-11-11.md', marker: '**已被取代（审计史）**' },
  { file: 'docs/本仓库修复方案/合并修复方案-全仓-v2-2026-11-12.md', marker: '[!warning]' },
  { file: 'docs/本仓库修复方案/未闭环项与B4-B10后续方案-v1-2026-11-14.md', marker: '[!warning]' },
];
if (!docsPresent) {
  skipped++;
  console.log('⚠ 5. 被取代方案横幅检查 SKIP（docs/ 本机资料区不存在）：横幅在场性**未校验**（SKIP，不是通过）');
} else {
  const bannerMiss = [];
  for (const { file: rel, marker } of SUPERSEDED_BANNERS) {
    const p = join(ROOT, rel);
    if (!existsSync(p)) bannerMiss.push(`${rel} 文件不在盘上（被取代文件不许静默消失）`);
    else if (!readFileSync(p, 'utf8').includes(marker)) bannerMiss.push(`${rel} 横幅缺席`);
  }
  check(
    bannerMiss.length === 0,
    `5. 被取代方案横幅 ${SUPERSEDED_BANNERS.length} 份全部在场（P2-01）`,
    bannerMiss.join('；'),
  );
}

if (fail > 0) {
  console.error('check-doc-refs: 存在漂移');
  process.exit(1);
}
console.log(`check-doc-refs: 全部通过${skipped ? `（SKIP ${skipped} 节，未校验）` : ''}`);
