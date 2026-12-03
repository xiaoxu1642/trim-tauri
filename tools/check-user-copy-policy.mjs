'use strict';
// tools/check-user-copy-policy.mjs —— 活跃优化目录的用户可见文案不得指向已退役项、不得夹带内部术语
//
// 出处：2026-10-27 全仓重审 P1（D1-M08）。
// 病根：活跃目录里有一条项（关闭游戏 DVR 录制）的描述写着「全屏优化(FSO)相关键已统一由
// 「全屏优化(FSO)行为」负责……与 tf_fso 取值相反……第六大点-A（2026-09-14）已移交」。
// 这段字有两个问题：
//   一、指向的是**已退役项**（tf_fso 已从目录移除）⇒ 用户照着文案去找，找不到那一项；
//   二、内部 id（tf_fso）、内部轮次术语（第六大点-A）、评审日期（2026-09-14）进了**用户可见
//      文案**，而且这段文案会出现在**危险操作确认框**里（optimizer.js 的高危确认正文拼 opt.desc）。
//
// 判据面（只管活跃目录 = optimizer-runtime.json 的用户可见字段）：
//   退役 id 出现在文案里      ⇒ 红（指向已下线的项，用户找不到）
//   退役标题出现在文案里      ⇒ 红（同上）
//   轮次术语 / 评审日期括注   ⇒ 红（内部评审语言不是用户语言）
// 退役登记的权威源 = src-tauri/data/retired-optimizations.json。
//
// ⚠ 判定只作用在**活跃目录**上：item-intro.json 故意保留已退役项的介绍（那是「已下线项说明」
//   用的），把它纳入判据面会误伤 —— 现算该文件的退役 id 命中数是十六处，属预期。
//
// 用法：node tools/check-user-copy-policy.mjs

import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gate } from './lib/gate.mjs';

// 仓根由本文件位置推出，不用 `process.cwd()`：换目录单跑会假红（T1b-L01）。
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const g = gate(import.meta.url);

const RUNTIME = join(ROOT, 'src-tauri', 'data', 'optimizer-runtime.json');
const RETIRED = join(ROOT, 'src-tauri', 'data', 'retired-optimizations.json');
// T1b-M05：用户可见面 = 五个标量文案字段 + steps/restore 内 label/cmd 等字符串。
// 布尔/分类字段（risk / restoreAvailable / restoreInferred / dynamic / group / id）只登记，
// 不套文案规则 —— 它们是展示分类或行为开关，不是给人读的正文。
const USER_FIELDS = ['title', 'desc', 'effect', 'pros', 'cons'];
const STEP_FIELDS = ['steps', 'restore'];
const AUDIT_ONLY_FIELDS = ['id', 'group', 'risk', 'restoreAvailable', 'restoreInferred', 'dynamic'];

// 轮次术语：中文「第N大点」与带评审日期的括注（半角/全角都算）
const RE_ROUND = /第[一二三四五六七八九十]+大点|[（(]\s*\d{4}-\d{2}-\d{2}\s*[)）]/;

const textOf = (v) => {
  if (typeof v === 'string') return v;
  if (Array.isArray(v)) return v.filter(x => typeof x === 'string').join('\n');
  return '';
};

/**
 * 判据本体：给定「用户可见文本」与「退役 id / 标题集合」，返回违规清单。
 * 抽成独立函数是为了让合成对照与真仓扫描共用同一判据（否则对照样例验不到真判据）。
 */
const violations = (text, ids, titles) => {
  const out = [];
  for (const id of ids) if (id && text.includes(id)) out.push(`退役 id「${id}」`);
  for (const t of titles) if (t && text.includes(t)) out.push(`退役标题「${t}」`);
  if (RE_ROUND.test(text)) out.push('内部轮次术语或评审日期');
  return out;
};

if (!g.skipUnlessPresent(RUNTIME, 'src-tauri/data（活跃优化目录）')) g.finish();

if (!existsSync(RETIRED)) {
  g.fail('退役登记 src-tauri/data/retired-optimizations.json 不存在 ⇒ 无法判「指向已退役项」');
  g.finish();
}

const runtime = JSON.parse(readFileSync(RUNTIME, 'utf8'));
const retiredItems = (JSON.parse(readFileSync(RETIRED, 'utf8')).items) || [];
const ids = retiredItems.map(x => x.id).filter(Boolean);
const titles = retiredItems.map(x => x.title).filter(Boolean);

if (!Array.isArray(runtime) || runtime.length === 0) {
  g.fail('活跃优化目录解析失败（不是非空数组）⇒ 判据对象失效');
  g.finish();
}

// 递归收集用户可见文本：steps/restore 内的 label/cmd 字符串也算正文（它们出现在
// 危险操作确认框和执行日志里）；布尔与分类字段只登记为审计面，不参与文案判据。
const collectTexts = (item) => {
  const out = [];
  for (const f of USER_FIELDS) {
    const t = textOf(item[f]);
    if (t) out.push({ field: f, text: t });
  }
  for (const f of STEP_FIELDS) {
    const arr = Array.isArray(item[f]) ? item[f] : [];
    for (const [i, step] of arr.entries()) {
      if (!step || typeof step !== 'object') continue;
      for (const [key, value] of Object.entries(step)) {
        if (typeof value !== 'string' || !value) continue;
        out.push({ field: `${f}[${i}].${key}`, text: value });
      }
    }
  }
  return out;
};

/** 审计面覆盖对拍：实际字段名 ⊆ 登记集合（未知字段进列表 = 可能产生新的用户可见面）。 */
const registeredFields = new Set([...USER_FIELDS, ...STEP_FIELDS, ...AUDIT_ONLY_FIELDS]);
const unregisteredFields = new Set();
for (const item of runtime) {
  for (const k of Object.keys(item)) if (!registeredFields.has(k)) unregisteredFields.add(k);
}
if (unregisteredFields.size) {
  g.fail(`活跃目录出现未登记字段（可能是新的用户可见面，须先判定是否入文案判据）：${[...unregisteredFields].join('、')}`);
} else {
  g.ok(`T1b-M05 字段登记对拍：${registeredFields.size} 个登记字段覆盖 ${runtime.length} 项实际字段（文案 ${USER_FIELDS.length} / 容器 ${STEP_FIELDS.length} / 审计 ${AUDIT_ONLY_FIELDS.length}）`);
}

// 合成对照：判据必须能把「合规文案」与「违规文案」分开，否则下面这些绿是空绿
{
  const good = '关闭后台录制，减少后台录制带来的性能占用。全屏优化(FSO)相关键不在本项职责内。';
  const bad = '全屏优化(FSO)相关键已统一由「全屏优化(FSO)行为」负责，与 tf_fso 取值相反，第六大点-A（2026-09-14）已移交。';
  const okJudge = violations(good, ids, titles).length === 0;
  const badJudge = violations(bad, ids, titles).length >= 3;
  if (!okJudge || !badJudge) {
    g.fail('正向对照失败：用户文案判据失真（必须能把「合规」与「指向退役项 + 夹带轮次术语」分开）');
  } else {
    g.ok('正向对照通过：合规文案放行，指向退役项 / 夹带轮次术语必被拦');
  }
  // T1b-M05：steps 命令文本中的退役 id / 轮次术语必须同样入判据面。
  const stepBad = [{ steps: [{ label: '禁用', cmd: 'reg add tf_fso 第六大点-A' }] }];
  const stepCaught = collectTexts(stepBad[0]).some(({ text }) => violations(text, ids, titles).length > 0);
  if (!stepCaught) g.fail('T1b-M05 正向对照失败：steps 命令文本中的退役 id / 轮次术语未被扫到');
  else g.ok('T1b-M05 正向对照通过：steps 命令文本里的退役 id / 轮次术语判红');
}

let bad = 0;
let scannedTexts = 0;
for (const item of runtime) {
  for (const { field, text } of collectTexts(item)) {
    scannedTexts++;
    const vs = violations(text, ids, titles);
    if (vs.length > 0) {
      g.fail(`活跃目录「${item.id}」的 ${field} 命中用户禁语：${vs.join('、')}`);
      bad++;
    }
  }
}

if (bad === 0) {
  g.ok(`活跃优化目录的用户可见文案干净（${runtime.length} 项 / ${scannedTexts} 处文本：标量字段 + steps/restore 命令文本）`);
}

g.finish('check-user-copy-policy: 全部通过');
