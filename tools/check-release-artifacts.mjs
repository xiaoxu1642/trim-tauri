#!/usr/bin/env node
// check-release-artifacts.mjs —— 发布产物签名三方对拍（D1-L03）
//
// 病根：`tauri.conf.json` 没有 `createUpdaterArtifacts`，`.sig` 由发版手册手工签。
// 漏签时用户端 `requireSignedVersion: true` 会拒绝更新——症状是「新版本发了，
// 所有用户永远收不到更新」，而当前没有任何门禁检查 `build-release/` 里
// setup.exe ⇄ .sig ⇄ latest*.json.signature 是否成对。
//
// 判据（只在产物存在时判；缺产物显式 SKIP，不冒充通过）：
//   ① 当前版本的 Trim_<ver>_x64-setup.exe 与同名 .sig 成对；
//   ② 两份清单（latest.json / latest-atomgit.json）的 version = conf version；
//   ③ 两份清单的 signature 与 .sig 内容和 platforms.signature 三方一致；
//   ④ 两份清单的 sha256 与 setup 实际 sha256 一致。
//   ⑤ .sig 不能是零字节/纯空白（等同漏签）；两份清单必须带 platforms["windows-x86_64"]。
//
// 用法：node tools/check-release-artifacts.mjs

import { existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { gate } from './lib/gate.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'build-release');
const CONF = join(ROOT, 'src-tauri', 'tauri.conf.json');
const g = gate(import.meta.url);

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

/** 纯判据：真仓与合成样本共用同一实现。 */
export function judgeReleaseArtifacts({ exeSha, sigText, version, manifests }) {
  const problems = [];
  // 空 .sig 不能当成「没有对比基准」放行：零字节签名与漏签同效，
  // requireSignedVersion=true 的客户端会直接拒更，必须在这里判红。
  const hasSig = typeof sigText === 'string' && sigText.trim() !== '';
  if (!hasSig) problems.push('.sig 内容为空（零字节或纯空白）——等同于漏签');
  for (const [name, m] of Object.entries(manifests)) {
    if (!m || typeof m !== 'object' || Array.isArray(m)) {
      problems.push(`${name}: 不是 JSON 对象`);
      continue;
    }
    if (m.version !== version) problems.push(`${name}: version=${JSON.stringify(m.version)} ≠ conf ${version}`);
    if (typeof m.signature !== 'string' || !m.signature) {
      problems.push(`${name}: 缺 signature`);
    } else if (hasSig && m.signature !== sigText) {
      const trimmed = m.signature.trim();
      if (trimmed === sigText.trim()) {
        problems.push(`${name}: 签名含空白漂移（清单 signature 与 .sig 的原文不一致）`);
      } else {
        problems.push(`${name}: signature 与 .sig 内容不一致`);
      }
    }
    if (typeof m.sha256 !== 'string' || !m.sha256) {
      problems.push(`${name}: 缺 sha256`);
    } else if (exeSha && m.sha256 !== exeSha) {
      problems.push(`${name}: sha256 与 setup 实际哈希不一致`);
    }
    const p = m.platforms?.['windows-x86_64'];
    if (!p) {
      // 平台位缺席时客户端按 platforms 取签名会失败；「没写」不等于「一致」
      problems.push(`${name}: 缺 platforms["windows-x86_64"]`);
    } else {
      if (p.signature !== m.signature) problems.push(`${name}: platforms.signature 与顶层不一致`);
      if (p.sha256 !== m.sha256) problems.push(`${name}: platforms.sha256 与顶层不一致`);
    }
  }
  return problems;
}

/** T1b-M03：同版同线路的两份 AtomGit 清单字段对拍（普通门禁单列时间差）。
 * 仓根 latest-atomgit.json 与产物区 build-release/latest-atomgit.json 由发布事务分两次
 * 生成，pub_date 允许不同秒级偏差；版本、平台、两级 URL、哈希、签名必须一致。
 * 任一份缺席时由调用方决定 SKIP 或判红，本判据不做缺席处置。 */
export function judgeAtomGitPair(a, b) {
  const problems = [];
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') {
    problems.push('AtomGit 清单对：至少一侧不是 JSON 对象');
    return problems;
  }
  if (a.version !== b.version) problems.push(`AtomGit 清单 version 不一致：仓根=${a.version} / 产物区=${b.version}`);
  for (const key of ['signature', 'sha256']) {
    if (a[key] !== b[key]) problems.push(`AtomGit 清单 ${key} 不一致（仓根=${String(a[key]).slice(0, 16)}… / 产物区=${String(b[key]).slice(0, 16)}…）`);
  }
  const pa = a.platforms?.['windows-x86_64'];
  const pb = b.platforms?.['windows-x86_64'];
  if (!pa || !pb) {
    problems.push('AtomGit 清单至少一侧缺 platforms["windows-x86_64"]');
  } else {
    if (pa.url !== pb.url) problems.push(`AtomGit 清单 platforms.url 不一致：仓根=${pa.url} / 产物区=${pb.url}`);
    if (pa.urlSignature !== pb.urlSignature) problems.push('AtomGit 清单 platforms.urlSignature 不一致');
    if (pa.sha256 !== pb.sha256) problems.push('AtomGit 清单 platforms.sha256 不一致');
    if (pa.signature !== pb.signature) problems.push('AtomGit 清单 platforms.signature 不一致');
  }
  // pub_date 差异单列报告（生成事务两时点），不判红：同版同线路发布允许秒级时差。
  if (a.pub_date !== b.pub_date) {
    return { problems, pubDateDrift: `pub_date 漂移（仓根=${a.pub_date} / 产物区=${b.pub_date}，发布事务两次生成所致）` };
  }
  return { problems, pubDateDrift: null };
}

// ---- 判定器自检：正确样本放行；空签名 / 缺平台位 / 签名字节不符 / 哈希不符 / 版本漂移各自判红 ----
{
  const exeSha = 'a'.repeat(64);
  const sig = 'SIG';
  const good = {
    exeSha,
    sigText: sig,
    version: '1.2.3',
    manifests: {
      'latest.json': { version: '1.2.3', signature: sig, sha256: exeSha, platforms: { 'windows-x86_64': { signature: sig, sha256: exeSha } } },
      'latest-atomgit.json': { version: '1.2.3', signature: sig, sha256: exeSha, platforms: { 'windows-x86_64': { signature: sig, sha256: exeSha } } },
    },
  };
  const cases = [
    ['正确样本放行', good, 0],
    ['空 .sig 判红', { ...good, sigText: '' }, 1],
    ['缺 platforms 判红', { ...good, manifests: { 'latest.json': { ...good.manifests['latest.json'], platforms: undefined } } }, 1],
    ['签名字节空白漂移', {
      ...good,
      manifests: {
        'latest.json': {
          ...good.manifests['latest.json'],
          signature: `${sig} `,
          platforms: { 'windows-x86_64': { signature: `${sig} `, sha256: exeSha } },
        },
      },
    }, 1],
    ['签名字节不符', { ...good, manifests: { 'latest.json': { ...good.manifests['latest.json'], signature: 'OTHER', platforms: { 'windows-x86_64': { signature: 'OTHER', sha256: exeSha } } } } }, 1],
    ['sha256 不符', { ...good, exeSha: 'b'.repeat(64) }, 2],
    ['版本漂移', { ...good, version: '9.9.9' }, 2],
  ];
  let bad = 0;
  for (const [label, input, want] of cases) {
    const got = judgeReleaseArtifacts(input).length;
    if (got !== want) {
      bad++;
      g.fail(`正向对照「${label}」：期望 ${want} 处问题，实测 ${got} 处`);
    }
  }
  if (bad === 0) g.ok(`正向对照自检：${cases.length} 组样本结论正确`);
  // T1b-M03 正向对照：同版同线路字段全同放行；哈希/签名/URL/平台位任一漂移判红；
  // pub_date 差异只单列不判红（发布事务两次生成的合法时差）。
  const goodPair = {
    version: '1.2.3', signature: 'SIG', sha256: 'a'.repeat(64), pub_date: '2026-12-03T00:00:00Z',
    platforms: { 'windows-x86_64': { url: 'https://x/Trim_1.2.3_x64-setup.exe', urlSignature: 'U', sha256: 'a'.repeat(64), signature: 'SIG' } },
  };
  const pairCases = [
    ['同版同线路字段全同放行', { a: goodPair, b: goodPair }, 0, null],
    ['version 漂移判红', { a: goodPair, b: { ...goodPair, version: '1.2.4' } }, 1, null],
    ['顶层 signature 漂移判红', { a: goodPair, b: { ...goodPair, signature: 'OTHER' } }, 1, null],
    ['顶层 sha256 漂移判红', { a: goodPair, b: { ...goodPair, sha256: 'b'.repeat(64) } }, 1, null],
    ['platforms.url 漂移判红', {
      a: goodPair,
      b: { ...goodPair, platforms: { 'windows-x86_64': { ...goodPair.platforms['windows-x86_64'], url: 'https://y/Trim_1.2.3_x64-setup.exe' } } },
    }, 1, null],
    ['platforms.urlSignature 漂移判红', {
      a: goodPair,
      b: { ...goodPair, platforms: { 'windows-x86_64': { ...goodPair.platforms['windows-x86_64'], urlSignature: 'U2' } } },
    }, 1, null],
    ['platforms.sha256 漂移判红', {
      a: goodPair,
      b: { ...goodPair, platforms: { 'windows-x86_64': { ...goodPair.platforms['windows-x86_64'], sha256: 'c'.repeat(64) } } },
    }, 1, null],
    ['platforms.signature 漂移判红', {
      a: goodPair,
      b: { ...goodPair, platforms: { 'windows-x86_64': { ...goodPair.platforms['windows-x86_64'], signature: 'S2' } } },
    }, 1, null],
    ['一侧缺 platforms 判红', { a: goodPair, b: { ...goodPair, platforms: {} } }, 1, null],
    ['pub_date 差异只单列不判红', {
      a: goodPair,
      b: { ...goodPair, pub_date: '2026-12-03T00:00:07Z' },
    }, 0, 'pub_date 漂移（仓根=2026-12-03T00:00:00Z / 产物区=2026-12-03T00:00:07Z，发布事务两次生成所致）'],
  ];
  let pairBad = 0;
  for (const [label, input, want, wantDrift] of pairCases) {
    const { problems, pubDateDrift } = judgeAtomGitPair(input.a, input.b);
    if (problems.length !== want || (pubDateDrift !== null) !== (wantDrift !== null)) {
      pairBad++;
      g.fail(`T1b-M03 正向对照「${label}」：期望 ${want} 处问题 + 单列=${wantDrift ? '有' : '无'}，实测 ${problems.length} 处 + 单列=${pubDateDrift ? '有' : '无'}`);
    }
  }
  if (pairBad === 0) g.ok(`T1b-M03 正向对照：${pairCases.length} 组 AtomGit 清单对样本结论正确（含 pub_date 单列放行）`);
}

if (!existsSync(OUT)) {
  console.log('⊘ SKIP build-release/ 不存在（尚未构建/已清理）——发布产物签名本节**未校验**');
  g.finish();
  process.exit(0);
}

if (!existsSync(CONF)) {
  g.fail('src-tauri/tauri.conf.json 不存在，无法确定版本');
  g.finish();
  process.exit(1);
}

const version = JSON.parse(readFileSync(CONF, 'utf8')).version;
const setupName = `Trim_${version}_x64-setup.exe`;
const setup = join(OUT, setupName);
const sigPath = `${setup}.sig`;
const MANIFEST_NAMES = ['latest.json', 'latest-atomgit.json'];
const manifestPaths = MANIFEST_NAMES.map((name) => join(OUT, name));

// T1b-M07：当前版本签名资产集合，四项齐套判定。
// setup / sig / 两份清单：任一当前版本资产出现时四项必须齐；四项全缺时整节 SKIP。
// 仓根 latest-atomgit.json 也是发布资产，它的在场会触发产物区四项齐套要求。
const ROOT_LATEST_ATOMGIT = join(ROOT, 'latest-atomgit.json');
const currentAssets = [
  ['setup.exe', setup],
  ['setup.exe.sig', sigPath],
  ...MANIFEST_NAMES.map((name) => [name, join(OUT, name)]),
];
const present = currentAssets.filter(([, p]) => existsSync(p)).map(([label]) => label);
const rootAtomGitPresent = existsSync(ROOT_LATEST_ATOMGIT);
if (present.length === 0 && !rootAtomGitPresent) {
  console.log('⊘ SKIP 当前版本签名资产四项均不在场（setup / sig / latest.json / latest-atomgit.json）——本节**未校验**');
  g.finish();
  process.exit(0);
}
if (present.length < currentAssets.length) {
  const missing = currentAssets.filter(([, p]) => !existsSync(p)).map(([label]) => label);
  g.fail(`T1b-M07 当前版本签名资产不齐：在场 ${present.length}/4（${present.join('、') || '无'}），缺 ${missing.join('、')}——四项须同版齐套，不能只发其中几件`);
}
if (!rootAtomGitPresent) {
  g.fail('T1b-M07 仓根 latest-atomgit.json 不在——产物区已有当前版本签名资产，仓根发布副本缺席');
}
if (present.length && rootAtomGitPresent) {
  g.ok(`T1b-M07 当前版本签名资产齐套：setup / sig / 两份清单 4/4 在场 + 仓根 AtomGit 清单在场（version=${version}）`);
}

const manifests = {};
for (const name of MANIFEST_NAMES) {
  const p = join(OUT, name);
  if (!existsSync(p)) {
    g.fail(`${name} 不存在——setup 已产出但清单未生成（先跑 publish-atomgit.mjs --offline 或全流程）`);
    continue;
  }
  try {
    manifests[name] = JSON.parse(readFileSync(p, 'utf8'));
  } catch (e) {
    g.fail(`${name} 不是合法 JSON：${e.message}`);
  }
}

// T1b-M03：仓根 latest-atomgit.json 与产物区同一份做同版同线路字段对拍。
// 两份允许 pub_date 秒级时差；版本、平台、两级 URL、哈希、签名必须一致。
if (!rootAtomGitPresent) {
  g.fail('仓根 latest-atomgit.json 不在——产物区清单已在场，仓根发布副本缺席（发布事务未走完或被删）');
} else {
  let rootAtomGit = null;
  try {
    rootAtomGit = JSON.parse(readFileSync(ROOT_LATEST_ATOMGIT, 'utf8'));
  } catch (e) {
    g.fail(`仓根 latest-atomgit.json 不是合法 JSON：${e.message}`);
  }
  if (rootAtomGit) {
    const { problems, pubDateDrift } = judgeAtomGitPair(rootAtomGit, manifests['latest-atomgit.json']);
    for (const p of problems) g.fail(`T1b-M03 AtomGit 同版对拍：${p}`);
    if (pubDateDrift) console.log(`  · ${pubDateDrift}（普通门禁单列时间差，不判红）`);
    if (problems.length === 0) {
      g.ok(`T1b-M03 AtomGit 同版对拍：仓根 ⇄ 产物区 version=${rootAtomGit.version}、平台 URL/哈希/签名一致${pubDateDrift ? '，pub_date 单列' : ''}`);
    }
  }
}

if (!existsSync(sigPath)) {
  g.fail(`${setupName}.sig 不存在——漏签的更新包会让所有客户端永远收不到更新`);
} else {
  const sigText = readFileSync(sigPath, 'utf8');
  const exeSha = sha256(readFileSync(setup));
  const problems = judgeReleaseArtifacts({ exeSha, sigText, version, manifests });
  for (const p of problems) g.fail(p);
  if (problems.length === 0) {
    g.ok(`${setupName} ⇄ .sig ⇄ 两份清单三方一致（version=${version}，sha256=${exeSha.slice(0, 12)}…）`);
  }
}

g.finish('check-release-artifacts: 全部通过');
