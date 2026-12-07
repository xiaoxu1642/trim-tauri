'use strict';
// tools/lib/strip-cfg-test.mjs —— `#[cfg(test)]` 测试模块剥离的单一真源
//
// 两个门禁（check-native-hygiene 的 N7/N10/N15、check-system-bin 的 system_tool/卸载器判据）
// 都要在「生产段」上扫描，口径是只剔除 `#[cfg(test)] mod X { … }` 块、遇到
// `#[cfg(test)] mod X;` 立即停，而不是按首个 `#[cfg(test)]` 整段截断（后者会把
// `#[cfg(test)] const` 之后的生产代码整段脱网）。
// 两处原有实现的漂移已参数化：
//   wholeFileGuard：整文件 `#![cfg(test)]` 直接判空（check-native-hygiene 需要；check-system-bin 不需要）。
//   modVis：测试模块可见性前缀源码（check-native-hygiene 用 TEST_MOD_VIS 支持
//           pub(super)/pub(crate)/pub(in path)；check-system-bin 用硬编码 `(?:pub\s+)?`）。

/**
 * 剥离 `#[cfg(test)]` 测试模块，返回等行数生产段。
 * @param {string} src
 * @param {{ wholeFileGuard?: boolean, modVis?: string }} [opts]
 */
export function stripCfgTest(src, { wholeFileGuard = false, modVis = '(?:pub\\s+)?' } = {}) {
  if (wholeFileGuard && /^\s*#!\[cfg\(test\)\]/m.test(src)) return '';
  const lines = src.split('\n');
  const out = [];
  let skipping = false;
  let depth = 0;
  const blockRe = new RegExp(`^\\s*${modVis}mod\\s+[A-Za-z_][A-Za-z0-9_]*\\s*\\{`);
  const externRe = new RegExp(`^\\s*${modVis}mod\\s+[A-Za-z_][A-Za-z0-9_]*\\s*;`);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!skipping && /^\s*#\[cfg\(test\)\]\s*$/.test(line)) {
      let j = i + 1;
      while (j < lines.length && lines[j].trim() === '') j++;
      if (j < lines.length && blockRe.test(lines[j])) {
        skipping = true;
        depth = 0;
        out.push('');
        continue;
      }
      if (j < lines.length && externRe.test(lines[j])) {
        // 外部测试模块（`#[cfg(test)] mod contract_tests;`）：其后没有生产代码。
        break;
      }
    }
    if (skipping) {
      for (const ch of line) {
        if (ch === '{') depth++;
        else if (ch === '}') {
          depth--;
          if (depth === 0) {
            skipping = false;
            break;
          }
        }
      }
      out.push('');
      continue;
    }
    out.push(line);
  }
  return out.join('\n');
}
