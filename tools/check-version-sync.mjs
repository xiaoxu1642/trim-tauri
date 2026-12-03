#!/usr/bin/env node
// check-version-sync.mjs — 版本号同步门禁（J1，2026-09-29）；同步面以本文件实际比对的
// 四处为准（conf / Cargo.toml / Cargo.lock / readme），不在标题里写死数字
//
// 为什么要有这条：发版纪律一直要求版本号同步，但那是人工纪律——发版时我手工 grep
// 几处确认，改漏一处不会有任何东西报警。竞品分析里正好有一个现成的事故形态：
// 杰瑞调机助手 asar 内 package.json 是 3.1.75、exe 文件版本是 3.1.54，于是「检查更新按
// 3.1.75 比对、卸载列表显示 3.1.54」，产物与安装器不再一一对应。
//
// 第四处是 Cargo.lock 里 `name = "trim-tauri"` 那一段：它通常由 cargo 自动同步，
// 但自动的前提是有人真跑过一次 cargo 命令。发版链上「只改 conf 忘了 readme」
// 与「lock 停留在旧版本」是两类不同的漏法，都要钉住。
//
// 用法：node tools/check-version-sync.mjs
'use strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blankNonCode } from './lib/src-scan.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

let fail = 0;
const check = (ok, label, detail = '') => {
  console.log(`${ok ? '✓' : '✗'} ${label}${detail ? ' — ' + detail : ''}`);
  if (!ok) fail++;
};

console.log('=== 版本号一致性门禁 ===\n');

// 1) tauri.conf.json
let confVer = '';
try {
  confVer = String(JSON.parse(read('src-tauri/tauri.conf.json')).version ?? '');
} catch (e) {
  check(false, '1. tauri.conf.json 可读且含 version', e.message);
}

// 2) Cargo.toml 的 [package] 段（不能全局找 version，依赖段里也有一堆）
const cargo = read('src-tauri/Cargo.toml');
const pkgSection = cargo.split(/^\[.*\]$/m)[0] + (cargo.match(/^\[package\]$/m) ? cargo.split(/^\[package\]$/m)[1].split(/^\[.*\]$/m)[0] : '');
const cargoVer = (pkgSection.match(/^version\s*=\s*"([^"]+)"/m) || [])[1] ?? '';

// 3) Cargo.lock 里本包那一段。lock 可能是 CRLF（cargo 在 Windows 上写 CRLF），
//    分隔符按实际行尾取，否则 split 不切、文件头第一个块（含 cargo 元数据的
//    version = "2.0.1"）会抢答——门禁读出 lock=2.0.1 的假红。
const lock = read('src-tauri/Cargo.lock').replace(/\r\n/g, '\n');
const lockBlk = lock.split(/\n\[\[package\]\]\n/).find((b) => /^name = "trim-tauri"$/m.test(b)) ?? '';
const lockVer = (lockBlk.match(/^version = "([^"]+)"/m) || [])[1] ?? '';

// 4) readme 顶部引用块
const readme = read('readme.md');
const readmeVer = (readme.match(/版本 \*\*([0-9][0-9.]*)\*\*/) || [])[1] ?? '';

const found = { conf: confVer, cargo: cargoVer, lock: lockVer, readme: readmeVer };
console.log(`读到的值：conf=${confVer || '?'} Cargo.toml=${cargoVer || '?'} Cargo.lock=${lockVer || '?'} readme=${readmeVer || '?'}`);

check(!!confVer, '1. tauri.conf.json 有 version', confVer ? confVer : '字段缺失');
check(!!cargoVer, '2. Cargo.toml [package] 有 version（只认 [package] 段，依赖段的 version 不算）', cargoVer || '未找到');
check(!!lockVer, '3. Cargo.lock 有 name="trim-tauri" 包段及其 version', lockVer || '未找到该包段（lock 未同步？）');
check(!!readmeVer, '4. readme.md 顶部有「版本 **x.y.z**」', readmeVer || '未找到');

const values = Object.entries(found).filter(([, v]) => v);
const distinct = [...new Set(values.map(([, v]) => v))];
check(distinct.length === 1, '5. 四处版本号完全一致',
  distinct.length === 1 ? `全部为 ${distinct[0]}` : `分叉：${values.map(([k, v]) => `${k}=${v}`).join(' / ')}`);

const semver = /^\d+\.\d+\.\d+$/;
check(semver.test(confVer), '6. 版本号是 x.y.z 三段（updater 与 NSIS 产物名都按这个形状拼）', confVer);

// 7) 审查 L-1（2026-10-03）：conf 的 updater endpoints ⇄ updater.rs FEEDS 字面对拍。
// 运行时以代码为准（每个 builder 都 .endpoints(vec![endpoint]) 覆盖 conf），conf 那份
// 是「读配置的人看到的线路清单」——漂了不产生漏洞，但会让人得出错误结论（K5 的
// 教训：清单侧与产物侧各改各的，没有任何东西会红）。字面双向包含：URL 改任何
// 一段（协议/基址/清单名）都会红，不解析 Rust 元组表、不做 URL 归一化。
const updaterSrc = read('src-tauri/src/commands/updater.rs');
let endpoints = [];
try {
  endpoints = JSON.parse(read('src-tauri/tauri.conf.json')).plugins?.updater?.endpoints ?? [];
} catch { /* conf 解析失败时 endpoints 保持空，走下方判红 */ }
const feedUrls = [];
{
  // FEEDS 元组里的 (基址, 清单名) 对：清单名按 *.json 识别，拼成完整 URL
  const re = /"(https:\/\/[^"]+)",\s*\n\s*"([^"]*\.json)"/g;
  let m;
  while ((m = re.exec(updaterSrc))) feedUrls.push(m[1] + m[2]);
}
const missingInSrc = endpoints.filter((u) => !feedUrls.includes(u));
const missingInConf = feedUrls.filter((u) => !endpoints.includes(u));
check(
  endpoints.length > 0 && missingInSrc.length === 0 && missingInConf.length === 0,
  '7. conf updater endpoints ⇄ updater.rs FEEDS 一致（L-1：死配置也要自洽）',
  endpoints.length === 0 ? 'conf endpoints 为空或 conf 不可读'
    : feedUrls.length === 0 ? 'FEEDS 里没解析出任何 线路基址+清单.json 对（线路表形态变了？）'
      : [missingInSrc.length ? `conf 有而 FEEDS 无：${missingInSrc.join('、')}` : '',
        missingInConf.length ? `FEEDS 有而 conf 无：${missingInConf.join('、')}` : '']
        .filter(Boolean).join('；') || `双方 ${endpoints.length} 条一致`,
);

// 8) 审查 M-18（2026-10-03 L4）：仓根 **latest-atomgit.json 的 version 必须 == conf version**。
//
// 为什么单开一组而不是并进第 5 组：第 5 组比的是「人手工维护的四处」（conf/Cargo/
// lock/readme），而这份清单是**发版脚本的产物**（`tools/publish-atomgit.mjs`）。
// 两者漏法不同 —— 人会忘改其中一处，脚本会「只跑一条线路那次」。
// M-18 的真实形态就是后者：v0.5.7 发版只重新生成了当班线路的清单，仓根
// latest.json 停在 0.5.6，而**没有任何门禁读它**（updater 运行时从网络拉，
// tools 零门禁读取）⇒ 漂了两个月没人发现。
//
// 为什么只钉 latest-atomgit.json、不钉 latest.json：前者是 AtomGit api raw 线路的
// **真源**（FEEDS[0] 指的就是它，必须随 commit 走）；后者对应 GitHub 侧
// `releases/latest/download/latest.json`，那是 **Release 资产**、由
// publish 脚本上传，仓根副本零消费方，已在同批 `git rm`（见下方 GONE 清单）。
// 钉一个零消费的死文件等于给假绿加固 —— 那正是 M-18 的病因。
//（2026-10-05：Gitee 线换成 AtomGit，本组从 latest-gitee.json 平移到新清单名。）
const atomgitManifestPath = 'latest-atomgit.json';
let atomgitVer = '';
let atomgitManifest = null;
let atomgitRawErr = '';
try {
  atomgitManifest = JSON.parse(read(atomgitManifestPath));
  atomgitVer = String(atomgitManifest.version ?? '');
} catch (e) {
  atomgitRawErr = e.message;
}
check(
  !!atomgitVer && atomgitVer === confVer,
  `8. 仓根 ${atomgitManifestPath} 的 version == conf version（AtomGit raw 真源，M-18）`,
  atomgitRawErr ? `读取/解析失败：${atomgitRawErr}`
    : !atomgitVer ? '清单缺 version 字段'
      : atomgitVer === confVer ? `双方均为 ${atomgitVer}`
        : `分叉：清单=${atomgitVer} / conf=${confVer} —— 发版时漏跑 tools/publish-atomgit.mjs？`,
);

// 8a) T1b-K06/M07（v7.2 C09）：version 之外的零覆盖字段进判定面。M-18 的病灶
// 恰好落在只钉 version 看不见的四个字段上（url 指旧产物 / signature 形状错 /
// pub_date 漂移）。判据照 freshness 的形状在此自带一份实现——不许 import
// OPTIONAL 门禁本体（§5.12）。pub_date 的时效性无静态真源，不在此判（记录在案）。
{
  const problems = [];
  if (atomgitManifest) {
    const platUrl = String(atomgitManifest?.platforms?.['windows-x86_64']?.url ?? '');
    const sig = String(atomgitManifest?.signature ?? '');
    const platSig = String(atomgitManifest?.platforms?.['windows-x86_64']?.signature ?? '');
    if (!platUrl) problems.push('缺 platforms[windows-x86_64].url（客户端下载地址字段整体缺席）');
    else if (!platUrl.includes(confVer)) problems.push(`url 不含当前版本 ${confVer} ⇒ 指向旧版产物（M-18 同形态）`);
    if (!sig) problems.push('缺 signature 字段');
    else {
      // 形状判据与 check-release-freshness 3b 同口径（一层 base64 的四行 minisign 文本）
      const inner = Buffer.from(sig, 'base64').toString('utf8').split(/\r?\n/).filter((l) => l.length);
      const shapeOk = inner.length === 4
        && inner[0].startsWith('untrusted comment: ')
        && inner[2].startsWith('trusted comment: ')
        && Buffer.from(inner[1], 'base64').length === 74
        && Buffer.from(inner[3], 'base64').length === 64;
      if (!shapeOk) problems.push(`signature 不是「一层 base64 的四行 minisign 文本」（解出 ${inner.length} 行）`);
      else if (!new RegExp(`version:${confVer.replace(/\./g, '\\.')}`).test(inner[2])) {
        problems.push(`signature trusted comment 缺 version:${confVer}（requireSignedVersion 会判 MissingSignedVersion）`);
      }
      if (platSig && platSig !== sig) problems.push('顶层 signature 与 platforms.windows-x86_64.signature 不一致');
    }
    if (typeof atomgitManifest?.pub_date !== 'string' || !atomgitManifest.pub_date) {
      problems.push('缺 pub_date（updater 判「是否算新版本」的字段整体缺席）');
    }
  }
  check(
    problems.length === 0,
    `8a. ${atomgitManifestPath} 的 url/signature/pub_date 与当前版本对齐（不止钉 version）`,
    problems.join('；') || 'url 含当前版本 / signature 形状与版本正确 / pub_date 在场',
  );
}

// 8b) 仓根**不该再存在**的清单文件（双向：文件回来了就红，防「删了又被人拷回来」）。
// 这不是洁癖：M-18 里那份 latest.json「看起来像官方清单、内容是上一版+旧签名」，
// 一旦有人把仓根副本当资产上传（GitHub 资产名恰好也叫 latest.json），
// 客户端会被钉死在旧版并验签失败。GitHub 侧资产由 publish 脚本从
// build-release/latest.json 上传，与仓根无关。
// latest-gitee.json 在 2026-10-05 随「Gitee 线换 AtomGit」退役 —— 留着它会让人
// 以为国内线路仍是 Gitee raw，且它的 url 指旧下载源，属于同类误导。
const GONE_MANIFESTS = ['latest.json', 'latest-gitee.json'];
const resurrected = GONE_MANIFESTS.filter((f) => fs.existsSync(path.join(ROOT, f)));
check(
  resurrected.length === 0,
  '8b. 退役/零消费清单已从仓根移除（M-18：latest.json 会被误当 Release 资产上传）',
  resurrected.length
    ? `这些文件已裁定删除却又出现了：${resurrected.join('、')}（GitHub 侧资产请用 build-release/latest.json）`
    : `已移除：${GONE_MANIFESTS.join('、')}`,
);

// 9) D1-M07（P2-a，D-4 拍板升门禁 G-7）：conf `identifier` ⇄ `engine/paths.rs`
//    `pub const IDENTIFIER` 字面对拍。
//
// 为什么必须是机检：Tauri 运行期 `$APPDATA`（assetProtocol scope）由 conf 的
// identifier 推出，而应用数据根由 `paths.rs` 的 `appdata_dir().join(IDENTIFIER)` 拼
// —— 两者一旦分叉，背景图/字体走新根、配置与备份走旧根，表现为「用户数据像被
// 清空」，且升级链认的是老根。此前两处只靠 paths.rs 里一句注释承诺「与
// tauri.conf.json identifier 一致」，全仓没有任何门禁读 conf 的 identifier 字段。
{
  let confId = '';
  let confIdErr = '';
  try {
    confId = String(JSON.parse(read('src-tauri/tauri.conf.json')).identifier ?? '');
  } catch (e) {
    confIdErr = e.message;
  }
  const pathsSrc = read('src-tauri/src/engine/paths.rs');
  const pathsCode = blankNonCode(pathsSrc, 'rs', { keepStrings: true });
  const rsId = (pathsCode.match(/pub\s+const\s+IDENTIFIER\s*:\s*&str\s*=\s*"([^"]*)"/) || [])[1] ?? '';
  check(
    !!confId && !!rsId && confId === rsId,
    '9. conf identifier ⇄ engine/paths.rs IDENTIFIER 字面一致（D1-M07 双真源对拍）',
    confIdErr ? `conf 读取失败：${confIdErr}`
      : !confId ? 'conf 缺 identifier 字段'
        : !rsId ? 'paths.rs 里没解析到 pub const IDENTIFIER 字面量（声明形态变了？）'
          : confId === rsId ? `双方均为 ${confId}`
            : `分叉：conf=${confId} / IDENTIFIER=${rsId} ⇒ 用户数据面与升级链分裂`,
  );
}

console.log('');
if (fail > 0) {
  console.error('门禁失败：有断言未通过');
  process.exit(1);
}
console.log('版本号一致性门禁全部通过');
