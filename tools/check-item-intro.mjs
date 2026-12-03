// check-item-intro.mjs —— 本地简介库（item-intro.json）的语义门禁（RAINZ 对标 §3.4）
//
// 为什么需要：`item-intro.json` 里 `scopes.optimizer.byId` 从「string 简介」升级为
// 「{desc, tips?}」之后，本仓第一次有了一份**前端与门禁都要吃**的多形态数据。
// 光靠 `check-data-parity` 那种"产物 ⇄ 源"字节对拍守不住 —— item-intro.json 是手写真源，
// 没有可比的产物。这里钉的是**语义**：
//   ① 每个 byId 值要么是 string（旧格式，兼容窗口，不许再新增）要么是 {desc, tips?} 对象；
//   ② tips 要么整段没有、要么三档齐全（"日常 / 游戏 / 办公" 缺一档 = 半空壳，前端会显示不全）；
//   ③ 与 catalog / retired 集合对拍：目录里有 → intro 里必须有；intro 里有 → 要么在目录、
//      要么在 `retired-optimizations.json`（AGENTS §5.12 允许退役 id 的简介保留）；
//   ④ tips 覆盖率棘轮：只许增不许减（防下一次"清理过期项"顺手把 tips 也清了）；
//   ⑤ 其他 scope（startup/contextmenu/memoryclean/residue）保持"键 → string"，别乱改形状；
//   ⑥ 判据正向自检：伪造一份违规数据，validate 必须报错。
//   ⑦ scope 对拍（v0.7.0，2026-10-05）：以**真实调用点现算**出的简介面板消费档为准，
//      对拍 `intro.js getLocal` 分支 ⇄ `modelpicker.js SCOPE_META` ⇄ `AI_SCOPES` ⇄
//      `item-intro.json scopes` 四个方向。
//      为什么单独钉这一组：这几处的兜底都是**静默**的 —— `getLocal` 里没列出的档会落到
//      `getContextmenu`，`SCOPE_META[scope] ? … : 'contextmenu'` 同理，`aidesc_get` 里
//      未知 scope 也直接按右键管理处理。新增一档忘了任何一处，表现不是报错而是
//      「拿右键管理的简介去解释一个服务键」，肉眼与普通自测都看不出来（本轮加这组时
//      就当场抓到过一处同类漏档）。
//      为什么不按 AI_SCOPES 要求每档都写 getLocal：maintenance 档是 maintenance.js
//      直连 aidesc.get 的，不走简介面板 —— 按表要求会变成误红。
//
// 用法：node tools/check-item-intro.mjs
// 退出码：0 = 全绿；1 = 任一断言未通过
'use strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const INTRO = path.join(ROOT, 'src-tauri', 'data', 'item-intro.json');
const CATALOG = path.join(ROOT, 'src-tauri', 'data', 'optimizer-runtime.json');
const RETIRED = path.join(ROOT, 'src-tauri', 'data', 'retired-optimizations.json');

// tips 覆盖率棘轮基线：**只增不减**。
// 数字与 check 断言 ④ 配套 —— 未来给某个退役项补 tips 时同步把这里抬起来；
// 减项（目录里删了某项、intro 也清了）不允许把基线降回去，那正是本门禁要拦的。
// 39 = §3.4 首批；43 = + D 批 1 的 4 项；47 = + D 批 2 的 4 项；51 = + D 批 4 的 4 项；
// 55 = + D 批 3 的 4 项（svc_w32time_manual 等，走 startType 分支）；
// 59 = + D 批 收尾 4 项（wu_au_options_notify / wu_no_auto_reboot / sys_transparency_off /
// devmgr_show_hidden_default）。方案 §3.5 D 批 1-4 里"键路径有把握 + 不与既有语义重叠"
// 的项已全部落地；TcpAckFrequency / DisableAIFeatures / 蓝牙策略键 / UserPreferencesMask
// 明确不做的理由写在 OPTIONS 里（红线依据-竞品反例 §9.3 纪律 ①）。
// 2026-11-02 T1f-M05：按现值抬升基线。旧基线远低于实际 tips 数，
// 大量 tips 可被「顺手清理」而门禁仍 ✓ —— 棘轮必须贴着现值。
const TIPS_BASELINE = 78;

let fail = 0;
function check(ok, name, detail) {
  console.log(`${ok ? '✓' : '✗'} ${name}${detail ? ' —— ' + detail : ''}`);
  if (!ok) fail++;
}

console.log('=== 本地简介库语义门禁（RAINZ 对标 §3.4）===\n');

function readJson(abs) {
  return JSON.parse(fs.readFileSync(abs, 'utf8'));
}

const intro = readJson(INTRO);
const catalog = readJson(CATALOG);
const retired = readJson(RETIRED);

const opt = intro?.scopes?.optimizer;
const byId = opt?.byId;
if (!byId || typeof byId !== 'object') {
  check(false, '① 结构：scopes.optimizer.byId 必须是对象', '读到：' + JSON.stringify(byId)?.slice(0, 60));
  console.log('\n✗ 简介库结构变了，后续断言无法执行');
  process.exit(1);
}

// ⓪ 数据文件自身的版本字段（T1f-L07）：`rule-schema.json` 没有与它对应的键，也没有
// 任何消费方读它（`intro.js` 只按 scope 取简介），所以这里按现值钉住 —— 删掉或静默
// 改版都会红；真升版时改这里也等于强制有人看一眼「为什么升」。
// v4（2026-11-12）：新增 uninstallapp 档（软件卸载页「应用详情」二级页）。
// 这行是「按现值钉住」的棘轮：改数据版本必须同步改这里，防止版本号被静默改写。
const ITEM_INTRO_VERSION = 4;
check(intro.version === ITEM_INTRO_VERSION,
  `⓪ item-intro.version = ${ITEM_INTRO_VERSION}（无 schema 对应键，按现值钉住）`,
  `实际 ${JSON.stringify(intro.version)}`);

// ①② 的唯一实现（真仓与 ⑥ 合成样本共用 —— T1f-L01：自检不许再复刻一份判据）。
function validateEntries(map) {
  const legacyStrings = [];
  const objNoDesc = [];
  const tipsPartial = [];
  for (const [id, v] of Object.entries(map)) {
    if (typeof v === 'string') {
      // T1f-L02：迁移已完成（150/150 对象、legacyStrings=0），兼容窗口关闭；
      // 新增 string 会绕过 tips 判据，直接判红（旧注释声称由「④' 迁移检查」兜底，
      // 但 ④' 从未存在）。要重开窗口必须显式登记而不是默认放行。
      legacyStrings.push(id);
      continue;
    }
    if (!v || typeof v !== 'object' || typeof v.desc !== 'string' || v.desc.length < 6) {
      objNoDesc.push(id);
      continue;
    }
    if (v.tips !== undefined) {
      const t = v.tips;
      if (!t || typeof t !== 'object' || typeof t.normal !== 'string' || typeof t.game !== 'string' || typeof t.office !== 'string') {
        tipsPartial.push(id);
      } else if (t.normal.length < 6 || t.game.length < 6 || t.office.length < 6) {
        tipsPartial.push(id + '(短)');
      }
    }
  }
  return { legacyStrings, objNoDesc, tipsPartial };
}
// ③ 的唯一实现：catalog/retired 集合对拍（缺失 = 目录项没简介；孤儿 = intro 有而两边都没有）。
function coverageProblems(catIds, retIds, ids) {
  return {
    missing: [...catIds].filter((id) => !ids.includes(id)),
    orphans: ids.filter((id) => !catIds.has(id) && !retIds.has(id)),
  };
}
// ④ 的唯一实现：tips 计数 + 棘轮缺口（真仓与 ⑥ 合成样本共用）。
// T1f-L01：旧 ⑥ 只给 ①② 做了样本，③④ 的判据被改坏也不会有任何对照；
// 把计数与「比基线少多少」抽出来，⑥ 才能对 ④ 造一个真的下降样本。
function tipsCountOf(map) {
  return Object.values(map).filter((v) => v && typeof v === 'object' && v.tips).length;
}
function ratchetDeficit(count, baseline) {
  return count < baseline ? baseline - count : 0;
}

const { legacyStrings, objNoDesc, tipsPartial } = validateEntries(byId);
check(objNoDesc.length === 0,
  `① 每条 object 值都有非空 desc（当前 object=${Object.values(byId).filter((v) => v && typeof v === 'object').length}）`,
  objNoDesc.length ? `缺 desc：${objNoDesc.slice(0, 5).join(',')}` : '');
check(tipsPartial.length === 0,
  '② tips 三档齐全（有 tips 就必须 normal/game/office 都在，且各 ≥ 6 字）',
  tipsPartial.length ? `半空壳：${tipsPartial.slice(0, 5).join(',')}` : '');
// T1f-L02：迁移窗口已关闭 —— 新增 legacy string 必须红（前端 normalizeIntro 能容忍它，
// 所以这不是用户面故障，而是契约漂移；旧实现只打印一行「提示」，等于永远放行）。
check(legacyStrings.length === 0,
  '① 不许新增 legacy string（迁移已完成，byId 必须全是 {desc, tips?}）',
  legacyStrings.length ? `仍有 string 形状：${legacyStrings.slice(0, 5).join(',')}` : '');

// ③ 集合对拍
const catIds = new Set(catalog.map((c) => c.id));
const retIds = new Set((retired.items || []).map((r) => r.id));
const { missing, orphans } = coverageProblems(catIds, retIds, Object.keys(byId));
check(missing.length === 0,
  `③ catalog ⇄ intro 双向覆盖：目录 ${catIds.size} 项都能在 intro 里查到`,
  missing.length ? `缺失：${missing.slice(0, 5).join(',')}` : '');
// 孤儿：既不在 catalog、又不在 retired —— 一定是"手改 intro 加了个不存在的 id"或"目录删项忘了清"
check(orphans.length === 0,
  `③ intro 里每一项都在 catalog 或 retired 中（当前 intro=${Object.keys(byId).length} / retired 允许=${[...Object.keys(byId)].filter((id) => retIds.has(id)).length}）`,
  orphans.length ? `孤儿：${orphans.slice(0, 5).join(',')}` : '');

// ④ tips 覆盖率棘轮
const tipsCount = tipsCountOf(byId);
const tipsDeficit = ratchetDeficit(tipsCount, TIPS_BASELINE);
check(tipsDeficit === 0,
  `④ tips 覆盖率棘轮（当前 ${tipsCount} / 基线 ${TIPS_BASELINE}，只增不减）`,
  tipsDeficit ? `比基线少 ${tipsDeficit} —— 补回来，或按书面理由手动上调 TIPS_BASELINE（本门禁没有降基线开关）` : '');

// ⑤ 其他 scope 保持"键 → string"，别乱改形状（这几块本轮 §3.4 不动）
for (const scope of ['startup', 'contextmenu', 'memoryclean', 'residue']) {
  const cfg = intro?.scopes?.[scope] || {};
  const maps = Object.entries(cfg).filter(([k, v]) => v && typeof v === 'object' && !Array.isArray(v) && !['label', 'match', 'default'].includes(k));
  const badShape = [];
  for (const [, sub] of maps) {
    for (const [k, v] of Object.entries(sub)) {
      if (typeof v !== 'string') badShape.push(`${scope}.${k}`);
    }
  }
  check(badShape.length === 0,
    `⑤ ${scope} scope 仍是「键 → string」形状（本轮 §3.4 只升级 optimizer）`,
    badShape.length ? `漂了 ${badShape.length} 条：${badShape.slice(0, 3).join(',')}` : '');
}

// ⑥ 判据正向自检：伪造一份违规数据，**调用真实判据**（①②③④ 与真仓共用同一函数对象）。
// T1f-L01：旧自检把 ①② 的判据复刻了一遍、③④ 没有任何样本，注释却写「复刻 ①②③④」——
// 真实判据被改坏时自检照样绿，给出的是「判据活着」的假保证。
{
  const fake = {
    'A_no_desc': { notDesc: 'x' },
    'B_tips_partial': { desc: '有 desc', tips: { normal: '正常场景', game: '游戏场景' } }, // 缺 office
    'C_ok_plain': { desc: '完整 desc 但没有 tips' },
    'D_ok_tips': { desc: '完整 desc + tips 三档', tips: { normal: '日常使用场景', game: '游戏运行场景', office: '办公使用场景' } },
    'E_legacy': '旧 string 形状',
  };
  const v = validateEntries(fake);
  const c1 = v.objNoDesc.length === 1 && v.tipsPartial.length === 1 && v.legacyStrings.length === 1;
  // ③ 对照：catalog {x,y} / retired {r} / intro [x,z,r] ⇒ 缺 y、孤儿 z
  const cov = coverageProblems(new Set(['x', 'y']), new Set(['r']), ['x', 'z', 'r']);
  const c3 = cov.missing.length === 1 && cov.missing[0] === 'y' && cov.orphans.length === 1 && cov.orphans[0] === 'z';
  // ④ 对照：合成样本的 tips 数远低于基线 ⇒ 缺口必须等于差值；基线降到其下 ⇒ 不许报缺口
  const fakeTips = tipsCountOf(fake);
  const fakeGap = ratchetDeficit(fakeTips, TIPS_BASELINE);
  const c4 = fakeGap === TIPS_BASELINE - fakeTips && ratchetDeficit(fakeTips, fakeTips - 1) === 0;
  check(c1 && c3 && c4,
    `⑥ 判据正向自检（①②：伪造 5 条抓到 ${v.objNoDesc.length + v.tipsPartial.length + v.legacyStrings.length} 条；③：缺 ${cov.missing.length}/孤儿 ${cov.orphans.length}；④：合成基线缺口 ${fakeGap}）`,
    c1 && c3 && c4 ? ''
      : !c1 ? '①②（validateEntries）行为漂移'
        : !c3 ? '③（coverageProblems）行为漂移'
          : '④（tipsCountOf / ratchetDeficit）行为漂移');
}

// ---- ⑦ scope 三表对拍（v0.7.0）----
{
  const SETTINGS = path.join(ROOT, 'src-tauri', 'src', 'commands', 'settings.rs');
  const INTRO_JS = path.join(ROOT, 'src', 'scripts', 'intro.js');
  const PICKER = path.join(ROOT, 'src', 'scripts', 'modelpicker.js');
  const scopeSet = (text, re) => {
    const m = text.match(re);
    if (!m) return null;
    return [...m[1].matchAll(/"([a-z]+)"/g)].map((x) => x[1]);
  };
  const aiScopes = scopeSet(fs.readFileSync(SETTINGS, 'utf8'), /AI_SCOPES: &\[&str\] = &\[([^\]]*)\]/);
  check(Array.isArray(aiScopes) && aiScopes.length > 0,
    `⑦0 settings.rs 里解析到 AI_SCOPES（${aiScopes ? aiScopes.length : '解析失败'} 档）`,
    aiScopes ? '' : '正则没抓到常量体 —— 改写法必须同步本门禁，否则下面四组全是空跑');
  if (aiScopes && aiScopes.length) {
    const introJs = fs.readFileSync(INTRO_JS, 'utf8');
    const pickerJs = fs.readFileSync(PICKER, 'utf8');
    // 消费方集合从**真实调用点**现算，不照抄 AI_SCOPES：maintenance 档是 maintenance.js
    // 直连 aidesc.get 的，根本不经过简介面板 —— 按 AI_SCOPES 要求它写 getLocal 分支就是误红。
    const scriptDir = path.join(ROOT, 'src', 'scripts');
    const callers = new Set();
    for (const f of fs.readdirSync(scriptDir).filter((x) => x.endsWith('.js'))) {
      const t = fs.readFileSync(path.join(scriptDir, f), 'utf8');
      for (const m of t.matchAll(/mountIntroPanel\(\{[\s\S]{0,220}?scope:\s*'([a-z]+)'/g)) callers.add(m[1]);
    }
    const called = [...callers].sort();
    check(called.length > 0, `⑦1 现算出简介面板的消费档（${called.join(',')}）`,
      called.length ? '' : '一个都没抓到 = 调用点写法变了，本组会空跑');
    const noBranch = called.filter((s) => s !== 'contextmenu'
      && !new RegExp(`scope === '${s}'`).test(introJs));
    check(noBranch.length === 0,
      `⑦a intro.js getLocal 为每个消费档都写了显式分支（${called.length} 档全查）`,
      noBranch.length ? `这些档会静默拿右键管理的简介：${noBranch.join(',')}` : '');
    const noMeta = called.filter((s) => !new RegExp(`\\n?\\s*${s}: \\{ label:`).test(pickerJs));
    check(noMeta.length === 0,
      `⑦b modelpicker.js SCOPE_META 覆盖每个消费档（${called.length} 档全查）`,
      noMeta.length ? `模型选择器会按「右键管理」显示标题：${noMeta.join(',')}` : '');
    // 反向：intro.json 里不该有 AI_SCOPES 之外的孤儿 scope（没人会请求它）
    const dataScopes = Object.keys(intro?.scopes || {});
    const orphan = dataScopes.filter((s) => !aiScopes.includes(s));
    check(orphan.length === 0,
      `⑦c item-intro.json 的 scopes 全部在 AI_SCOPES 内（数据侧 ${dataScopes.length} 档）`,
      orphan.length ? `孤儿 scope（前端拿不到、也没人会请求）：${orphan.join(',')}` : '');
    // 消费档也必须在 AI_SCOPES 里（前端在请求一档后端不认的 scope = 静默按 contextmenu 处理）
    const unknownCall = called.filter((s) => !aiScopes.includes(s));
    check(unknownCall.length === 0,
      `⑦e 每个消费档都在 AI_SCOPES 内（否则 aidesc_get 会静默按右键管理档出 prompt）`,
      unknownCall.length ? `${unknownCall.join(',')} 不在表里` : '');
    // 正向对照：判定确实在做事 —— 伪造一个"新增档没写分支"的场景必须被抓到
    const fakeJs = introJs.replace(/if \(scope === 'residue'\) return getResidue\(item\);/, '');
    const fakeMiss = called.filter((s) => s !== 'contextmenu' && !new RegExp(`scope === '${s}'`).test(fakeJs));
    check(fakeMiss.includes('residue'),
      '⑦d 正向对照：抹掉 residue 分支后判据必须抓到它',
      fakeMiss.length ? `抓到 ${fakeMiss.join(',')}` : '判据疑似坏成恒绿（伪造的缺失没被识别）');
  }
}

// ---- ⑧ 四张子表 ⇄ 后端词表（D1-L04，2026-10-26）----
// 简介静默降级为通用文案的根因是「子表键集没人对拍」：
//   byGroup ⇄ runtime 原始分组；memoryclean.byId ⇄ REGIONS；
//   contextmenu.byCategory ⇄ CATEGORY_ORDER；residue.byClass ⇄ 后端 class/origin 词表。
// 后两张允许显式兜底登记（刻意走通用文案 / 真源不在本仓），但登记本身进断言。
function setDiff(a, b) {
  return [...a].filter((x) => !b.has(x));
}
function classKeyProblems(vocab, keys, fallback) {
  const uncovered = [...vocab].filter((x) => !keys.has(x) && !fallback.has(x));
  const ghost = [...keys].filter((x) => !vocab.has(x));
  return { uncovered, ghost };
}
{
  const groups = new Set((Array.isArray(catalog) ? catalog : []).map((x) => x.group));
  const byGroup = new Set(Object.keys(intro.scopes.optimizer.byGroup || {}));
  const groupMissing = setDiff(groups, byGroup);
  const groupExtra = setDiff(byGroup, groups);
  check(
    groups.size >= 10 && byGroup.size >= 10 && groupMissing.length === 0 && groupExtra.length === 0,
    `⑧a byGroup ⇄ runtime 原始分组（${byGroup.size} / ${groups.size}）`,
    `目录缺简介 ${groupMissing.join('、') || '无'}；简介多出 ${groupExtra.join('、') || '无'}`,
  );
  // T1f-02 多组漂移一次报全：伪造两组缺失，必须同时出现在明细里（不得只报首条）
  {
    const fakeGroups = new Set([...groups, '__fake_group_a__', '__fake_group_b__']);
    const fakeMissing = setDiff(fakeGroups, byGroup);
    const reportedBoth = fakeMissing.includes('__fake_group_a__') && fakeMissing.includes('__fake_group_b__');
    check(reportedBoth,
      '⑧a 对照：多组漂移必须一次报全（伪造两组缺失，不得只报首条）',
      reportedBoth ? `抓到 ${fakeMissing.length} 组` : '判据疑似只报首条');
  }
  // T1f-02 注释声称与实际数据形状一致性：注释称 byGroup 是「键 → 简介字符串」对象，
  // 若实际数据漂成别的形状（数组/null/非字符串值），此处必须判红。
  {
    const bg = intro.scopes.optimizer.byGroup || {};
    const badShape = Object.entries(bg).filter(([, v]) => typeof v !== 'string' || v.trim() === '');
    check(badShape.length === 0,
      `⑧a 形状对拍：byGroup 每个值是简介字符串（${Object.keys(bg).length} 组）`,
      badShape.length ? `非字符串/空值 ${badShape.length} 组：${badShape.slice(0, 3).map(([k]) => k).join('、')}` : '');
  }

  const mcJs = fs.readFileSync(path.join(ROOT, 'src', 'scripts', 'memoryclean.js'), 'utf8');
  const rm = mcJs.match(/const REGIONS = \[([\s\S]*?)\n  \];/);
  const regions = new Set(rm ? [...rm[1].matchAll(/\bid:\s*'([^']+)'/g)].map((x) => x[1]) : []);
  const byIdMc = new Set(Object.keys(intro.scopes.memoryclean.byId || {}));
  check(
    regions.size >= 5 && setDiff(regions, byIdMc).length === 0 && setDiff(byIdMc, regions).length === 0,
    `⑧b memoryclean.byId ⇄ REGIONS（${byIdMc.size} / ${regions.size}）`,
    `REGIONS 缺简介 ${setDiff(regions, byIdMc).join('、') || '无'}；简介多出 ${setDiff(byIdMc, regions).join('、') || '无'}`,
  );
  const memoryclean = intro?.scopes?.memoryclean;
  const standbyIntro = memoryclean?.byId?.standby;
  const standbyRegion = mcJs.match(/\{ id: 'standby',[\s\S]*?desc: '([^']+)' \},/)?.[1] || '';
  const hasText = (text, needle) => typeof text === 'string' && text.includes(needle);
  const memorySemantics = (text) => typeof text === 'string' && text.length > 0
    && !hasText(text, '释放量最大') && !hasText(text, '释放量大')
    && hasText(text, '本就计入可用内存') && hasText(text, '可用量几乎不变') && hasText(text, '冷读变慢');
  check(
    !memorySemantics(standbyIntro + '释放量最大'),
    '⑧b1 正向对照：伪造 standby 文案出现「释放量最大」必须被判红',
  );
  check(
    hasText(standbyRegion, '本来就算作可用内存') && hasText(standbyRegion, '可用量几乎不变') && hasText(standbyRegion, '冷读变慢'),
    `⑧b2 REGIONS.standby 仍声明正确口径（${standbyRegion.length} 字）`,
    '',
  );
  check(
    memorySemantics(standbyIntro),
    `⑧b3 standby 简介与 REGIONS 同口径（${typeof standbyIntro === 'string' ? standbyIntro.length : 0} 字）`,
    '',
  );

  const ctxJs = fs.readFileSync(path.join(ROOT, 'src', 'scripts', 'contextmenu.js'), 'utf8');
  const co = ctxJs.match(/const CATEGORY_ORDER = \[([\s\S]*?)\];/);
  const order = new Set(co ? [...co[1].matchAll(/'([^']+)'/g)].map((x) => x[1]) : []);
  const byCat = new Set(Object.keys(intro.scopes.contextmenu.byCategory || {}));
  // 刻意走通用文案的 3 类（D1-L04 现算）：新建菜单 / 打开方式 / Win+X
  const CATEGORY_FALLBACK = new Set(['新建菜单', '打开方式', 'Win+X']);
  const catMissing = setDiff(order, byCat);
  const catUncovered = catMissing.filter((x) => !CATEGORY_FALLBACK.has(x));
  check(
    order.size >= 10 && catUncovered.length === 0 && setDiff(byCat, order).length === 0,
    `⑧c contextmenu.byCategory ⇄ CATEGORY_ORDER（${byCat.size} / ${order.size}，兜底登记 ${CATEGORY_FALLBACK.size}）`,
    `未覆盖且未登记 ${catUncovered.join('、') || '无'}；简介多出 ${setDiff(byCat, order).join('、') || '无'}`,
  );

  const rustDir = path.join(ROOT, 'src-tauri', 'src', 'commands', 'uninstall');
  const vocab = new Set();
  for (const f of fs.readdirSync(rustDir).filter((x) => x.endsWith('.rs'))) {
    const t = fs.readFileSync(path.join(rustDir, f), 'utf8');
    for (const m of t.matchAll(/"class"\s*:\s*"([a-z][a-z0-9_]+)"/g)) vocab.add(m[1]);
    for (const m of t.matchAll(/\bclass\s*:\s*"([a-z][a-z0-9_]+)"/g)) vocab.add(m[1]);
    for (const m of t.matchAll(/ServiceClass::\w+\s*=>\s*"([a-z][a-z0-9_]+)"/g)) vocab.add(m[1]);
    for (const m of t.matchAll(/\(\s*"([a-z][a-z0-9_]+)"\s*,\s*"(?:high|medium|low)"/g)) vocab.add(m[1]);
    for (const m of t.matchAll(/"class"\s*:\s*if[^{]*\{\s*"([a-z][a-z0-9_]+)"\s*\}\s*else\s*\{\s*"([a-z][a-z0-9_]+)"\s*\}/g)) {
      vocab.add(m[1]);
      vocab.add(m[2]);
    }
    for (const m of t.matchAll(/residue_snapshot_put\([^,]+,\s*"([a-z][a-z0-9_]+)"/g)) vocab.add(m[1]);
  }
  // 刻意走通用兜底的类（D1-L04 现算 + 2026-10-26 复算）；写得出来才算「已知缺口」
  const CLASS_FALLBACK = new Set([
    'com_inproc_missing', 'com_local_missing', 'appreg_exe_missing', 'fileext_progid_missing',
    'run_no_target', 'run_target_missing', 'run_unparseable',
    'dead_driver_landing', 'dead_service_landing', 'protected_in_use', 'no_evidence',
  ]);
  const byClassKeys = new Set(Object.keys(intro.scopes.residue.byClass || {}));
  const { uncovered, ghost } = classKeyProblems(vocab, byClassKeys, CLASS_FALLBACK);
  // 正向对照：新增一个后端类而既不补简介也不登记兜底 ⇒ 必须判红
  check(
    classKeyProblems(new Set([...vocab, '__new_backend_class__']), byClassKeys, CLASS_FALLBACK).uncovered.includes('__new_backend_class__'),
    '⑧d 对照：新后端类没补简介/没登记兜底必须判红',
  );
  check(
    vocab.size >= 12 && uncovered.length === 0 && ghost.length === 0,
    `⑧e residue.byClass ⇄ 后端 class/origin 词表（${byClassKeys.size} / 词表 ${vocab.size}，兜底登记 ${CLASS_FALLBACK.size}）`,
    `后端类未覆盖且未登记 ${uncovered.join('、') || '无'}；简介键后端不认 ${ghost.join('、') || '无'}`,
  );
}

console.log(`\n简介库：optimizer byId ${Object.keys(byId).length} 条 / 有 tips ${tipsCount} 条 / 覆盖率 ${(tipsCount / Object.keys(byId).length * 100).toFixed(1)}%`);
console.log(fail === 0 ? '\n门禁通过' : `\n门禁失败：${fail} 组断言未通过`);
console.log('对照: 伪造条目 / 缺件 / 孤儿 / 基线缺口均被真实判据判红');
process.exit(fail === 0 ? 0 : 1);
