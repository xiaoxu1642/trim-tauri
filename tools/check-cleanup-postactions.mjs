#!/usr/bin/env node
// check-cleanup-postactions.mjs —— P2-06/D-02：清理项「后置动作」侧表机械重算核对。
//
// 为什么要有它：cleanup-postactions.json 的档位不是逐条真跑得来，而是按目标路径
// 机械判定；若判定规则与侧表脱节（手改表、规则改了表没刷），前端会漏提示或多提示
// 重启资源管理器。本门禁用同一条规则独立重算全量清理项，与侧表逐 id 比对。
//
// 判据（与侧表 _rule 一致）：目标路径（fileKeys[].path / pathPs 展开的提示）落在
// `%LOCALAPPDATA%\Microsoft\Windows\Explorer`、含 `IconCache.db`、或 INetCache 类
// ⇒ explorer；其余 ⇒ none。
'use strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gate } from './lib/gate.mjs';
import { allItems } from './lib/rule-shape.mjs';

const g = gate(import.meta.url);
// T1b-M06：`_rule` 是人读说明，不当全文逐字契约。把代码分支关键词与侧表 _rule
// 归一到同一 token 集（Explorer / IconCache.db / INetCache）后双向对拍：
// 任一侧缺 token 或多出未知 token 都判红。代码分支是判据本体，_rule 是它的说明。
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const rulesPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'src-tauri', 'data', 'cleanup-rules.json'), 'utf8'));
const postPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'src-tauri', 'data', 'cleanup-postactions.json'), 'utf8'));
const table = postPkg.postActions || {};

const TOKEN_RULES = [
  { name: 'Explorer', code: /%localappdata%\s*\\+\s*microsoft\s*\\+\s*windows\s*\\+\s*explorer/i, prose: /windows\\explorer|资源管理器/i },
  { name: 'IconCache.db', code: /iconcache\.db/i, prose: /iconcache\.db/i },
  { name: 'INetCache', code: /\\inetcache/i, prose: /inetcache/i },
];
{
  const ruleText = typeof postPkg._rule === 'string' ? postPkg._rule : '';
  const codeText = `
    if (blob.includes('%localappdata%\\\\microsoft\\\\windows\\\\explorer')) return 'explorer';
    if (blob.includes('iconcache.db')) return 'explorer';
    if (blob.includes('\\\\inetcache')) return 'explorer';
  `;
  const expectedTokens = TOKEN_RULES.map((t) => t.name).sort();
  const proseTokens = TOKEN_RULES.filter((t) => t.prose.test(ruleText)).map((t) => t.name).sort();
  const codeTokens = TOKEN_RULES.filter((t) => t.code.test(codeText)).map((t) => t.name).sort();
  const tokenProblems = [];
  if (JSON.stringify(proseTokens) !== JSON.stringify(expectedTokens)) {
    tokenProblems.push(`_rule 说明 token 缺：${expectedTokens.filter((t) => !proseTokens.includes(t)).join('、') || '无'} / 多：${proseTokens.filter((t) => !expectedTokens.includes(t)).join('、') || '无'}`);
  }
  if (JSON.stringify(codeTokens) !== JSON.stringify(expectedTokens)) {
    tokenProblems.push(`代码分支 token 缺：${expectedTokens.filter((t) => !codeTokens.includes(t)).join('、') || '无'} / 多：${codeTokens.filter((t) => !expectedTokens.includes(t)).join('、') || '无'}`);
  }
  if (tokenProblems.length) {
    for (const p of tokenProblems) g.fail(`T1b-M06 _rule ⇄ 代码分支 token 对拍失败：${p}`);
  } else {
    g.ok(`T1b-M06 _rule ⇄ 代码分支 token 双向咬合（${expectedTokens.length} 组：${expectedTokens.join('、')}）`);
  }
}

// 收集全部清理项（顶层 items 与 subGroups.items 两层都算，口径见 tools/lib/rule-shape.mjs）
const items = allItems(rulesPkg);
if (items.length < 100) {
  g.fail(`清理规则库只解析出 ${items.length} 项（< 100）⇒ 判定对象塌陷，不能据此判侧表一致`);
  g.finish();
}

/** 机械判定：从一条规则的目标位置推导后置动作。 */
function derivePostAction(it) {
  const hay = [];
  for (const fk of it.fileKeys ?? []) hay.push(fk.path || '');
  if (it.pathPs) hay.push(String(it.pathPs).toLowerCase());
  const blob = hay.join('\n').replace(/\//g, '\\').toLowerCase();
  if (blob.includes('%localappdata%\\microsoft\\windows\\explorer')) return 'explorer';
  if (blob.includes('iconcache.db')) return 'explorer';
  if (blob.includes('\\inetcache')) return 'explorer';
  return 'none';
}

let problems = 0;
const explorerFound = [];
for (const it of items) {
  const want = derivePostAction(it);
  const got = table[it.id] ?? 'none';
  if (want === 'explorer') explorerFound.push(it.id);
  if (want !== got) {
    problems++;
    g.fail(`${it.id}：机械判定=${want} 侧表=${got}（表与路径推导脱节 —— 刷 cleanup-postactions.json）`);
  }
}

// 反向护栏：侧表不许登记「机械规则推不出来」的项（防手工塞私货/规则被放宽却不报警）
const knownIds = new Set(items.map((it) => it.id));
for (const [id, action] of Object.entries(table)) {
  if (!knownIds.has(id)) {
    problems++;
    g.fail(`${id}：规则库已无此项，侧表仍登记 ${action}（退役规则必须同步摘除，none 方向同样适用）`);
    continue;
  }
  if (action === 'explorer' && !explorerFound.includes(id)) {
    problems++;
    g.fail(`${id}：侧表标 explorer，但目标路径推不出该结论（机械规则不认，来源是什么？）`);
  }
}

if (problems === 0) {
  g.ok(`后置动作侧表与路径机械重算一致（${items.length} 项，explorer: ${explorerFound.join(' / ') || '无'}）`);
}
g.finish('check-cleanup-postactions: 全部通过');
