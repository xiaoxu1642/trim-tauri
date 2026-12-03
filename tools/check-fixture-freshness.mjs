#!/usr/bin/env node
// check-fixture-freshness.mjs —— 测试夹具新鲜度门禁（T1c-M05，v7.2 C09）
//
// 抓什么：tools/fixtures/ 与 src-tauri/data/ 里的生成型产物被**手改**（或源用例改后
// 忘了重跑生成器）。此前夹具与生成器之间没有任何对拍：手改一条 ok:false → ok:true，
// Rust 与 Node 两侧「独立实现、同口径」的隐含前提同时静默变绿——夹具是两侧共享的
// 口径真源，它烂了两边的断言一起烂，且无任何信号。
//
// 判据：生成器导出的构造函数（唯一实现）在内存里重算，与盘上产物**逐字节**比。
// 覆盖 TARGETS 列出的全部产物：residue-contract（gen-residue-fixture）/ winerror-codes（gen-winerror-codes，
// 产出在 src-tauri/data/）/ finder-delete-modes（gen-finder-delete-modes）/
// rules-canonical（tools/fixtures/rules-canonical/gen.mjs，签名规范化跨语言共享夹具）。
// protect-parity 夹具不在本门禁：它的内存重算由 check-data-parity P4 负责
// （psVectors 需真实 PS，T1c-M07 后 MUST_RUN 档位不含，重生成走显式路径）。
//
// 正向对照（§4.1）：比对器方向（isFresh）用正反合成样本钉住；「真夹具新鲜」这半腿
// 由主断言本身承担——破坏自证 = 手改任一夹具必须红（见 C09 交接文档 §4）。
//
// 用法：node tools/check-fixture-freshness.mjs
'use strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { gate } from './lib/gate.mjs';
import { fixtureText } from './gen-residue-fixture.mjs';
import { projectWinerrorDoc } from './gen-winerror-codes.mjs';
import { buildDoc } from './gen-finder-delete-modes.mjs';
import { buildDoc as buildRulesCanonicalDoc } from './fixtures/rules-canonical/gen.mjs';
import { serializeOptimizerRuntime } from './gen-optimizer-runtime.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const g = gate(import.meta.url);

const TARGETS = [
  { out: 'tools/fixtures/residue-contract.json', build: fixtureText },
  { out: 'src-tauri/data/winerror-codes.json', build: projectWinerrorDoc },
  { out: 'src-tauri/data/optimizer-runtime.json', build: serializeOptimizerRuntime },
  { out: 'tools/fixtures/finder-delete-modes.json', build: buildDoc },
  { out: 'tools/fixtures/rules-canonical/cases.json', build: buildRulesCanonicalDoc },
];
if (TARGETS.length < 5) {
  g.fail(`夹具目标只有 ${TARGETS.length} 项（< 5）⇒ 判定对象塌陷`);
  g.finish();
}

/** 比对器（唯一实现）：主断言与正向对照共用，不许各写一份。 */
function isFresh(have, want) {
  return have === want;
}

// ---------- 正向对照：比对器方向必须钉住（反相 = 全绿假象） ----------
{
  const problems = [];
  if (!isFresh('x', 'x')) problems.push('比对器对相同字节判「不新鲜」（方向反了）');
  if (isFresh('x', 'y')) problems.push('比对器对不一致字节判「新鲜」（方向反了）');
  if (problems.length) {
    g.fail(`正向对照失败：夹具比对器不可信\n  ${problems.join('\n  ')}`);
    g.finish();
    process.exit(1);
  }
  g.ok('正向对照：比对器正反样本各命中（相同放行 / 不一致判红）');
}

// ---------- T1b-M02：生成器对已知输入的受控改变必须可见 ----------
// 旧正控只证 isFresh 自反/反相——「生成结果随输入变化」与「误读旧输出」两种状态
// 没有被机器看见。本段对每个 build：① 同输入两跑必须逐字节一致（生成确定，旧快照
// 对拍可信）；② 对再生成的输出做一字节合成篡改，比对链必须判红（手改一字节即被
// 识别，即「误读旧输出」不会混过）。输入与篡改都在内存合成样本上进行，不改真实工作树。
{
  const probeProblems = [];
  const probes = TARGETS.map((t) => ({ label: t.out, build: t.build }));
  let deterministic = 0;
  let tamperCaught = 0;
  for (const p of probes) {
    const baseline = p.build();
    const rerun = p.build();
    // ① 确定性：同输入两跑逐字节一致
    if (!isFresh(baseline, rerun)) {
      probeProblems.push(`${p.label}：同输入两跑输出不一致（生成不确定或基线不可复现）`);
    } else {
      deterministic++;
    }
    // ② 一字节篡改敏感性：改输出一字节后比对链必须判红（与主断言同一 isFresh）
    const tampered = baseline.slice(0, -2) + 'x' + baseline.slice(-1);
    if (!isFresh(tampered, baseline)) {
      tamperCaught++;
    } else {
      probeProblems.push(`${p.label}：输出被改一字节后仍判「新鲜」⇒ 比对链对单字节手改失明`);
    }
  }
  if (probeProblems.length) {
    g.fail(`T1b-M02 生成器正控失败（确定性 ${deterministic}/${probes.length}、一字节篡改命中 ${tamperCaught}/${probes.length}）：\n  ${probeProblems.join('\n  ')}`);
  } else {
    g.ok(`T1b-M02 生成器正控：${probes.length} 件同输入两跑逐字节一致（生成确定）+ 一字节篡改全部判红（${tamperCaught}/${probes.length}）`);
  }
}

// ---------- 真仓：逐件产物 ⇄ 生成器导出逐字节比 ----------
const stale = [];
for (const { out, build } of TARGETS) {
  const want = build();
  const abs = join(ROOT, out);
  if (!existsSync(abs)) {
    stale.push(`${out} 不存在 ⇒ 本节未校验，按失败处理`);
    continue;
  }
  const have = readFileSync(abs, 'utf8');
  if (!isFresh(have, want)) stale.push(`${out} 与生成器输出不一致（手改或改源未重跑；重跑对应 gen-*.mjs）`);
  else g.ok(`${out} 与生成器输出逐字节一致`);
}
if (stale.length) g.fail(`夹具新鲜度缺口：\n  ${stale.join('\n  ')}`);

g.finish('夹具新鲜度门禁全部通过');
