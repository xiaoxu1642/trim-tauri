// finder.js - 磁盘清理 · Rust 原生查找器（重复/空/磁盘分析）
// 三个子页共用一套「布尔进度 + @@PROGRESS:n@@ 上报管线」：
// 扫描走进程内原生引擎（trim-finder lib 直调，不再 spawn finder.exe），
// 进度以 finder:progress 事件推送，完成时一次性返回结果数组。
// 样式完全复用 .card / .table-card / .opt-* / .summary-card 主题语义。
// 2026-09-28：空文件/空目录结果分页渲染（每页 1000 条）——数万条一次挂 DOM 会卡死渲染层。
// AppData 瘦身子页已移除（并入后续统一磁盘分析，见竞品借鉴落地方案 P1）。
(function () {
  'use strict';

  let inited = false;
  let subscribed = false;

  // 空文件/空目录页每页渲染条数。再大单次 innerHTML 拼接 + DOM 解析就会秒级卡顿。
  const EMPTY_PAGE_SIZE = 1000;

  // M03：批量删除的分批大小，与后端 commands/finder.rs 的 FINDER_DELETE_MAX 上限同值——
  // 后端对超限批次静默截断，前端必须按同一上限分批调用，确认文案承诺的总量才兑现得到。
  // 改任一侧都必须同步对拍（同一判定不写两套实现，跨语言只共享口径）。
  const FINDER_DELETE_BATCH = 500;

  // 每个页签独立状态
  const st = {
    // v2-L4P-18（F-3）：pageDup 重复文件页当前页码（按组累加行预算分页，见 renderDups）
    dups:    { results: [], selected: new Set(), scanning: false, deleting: false, pageDup: 1 },
    // pageF/pageD：空文件/空目录各自独立的当前页码（两段列表分开翻页）
    empty:   { results: [], selected: new Set(), scanning: false, deleting: false, pageF: 1, pageD: 1 },
    // C-5 磁盘分析器：selected/results 仅复用通用按钮态；真实数据在 an.cache/trail
    an:      { results: [], selected: new Set(), scanning: false, deleting: false }
  };

  // 页签 -> 元素 id / 参数来源 / scanType 映射
  // 2026-09-28 六轮拍板：重复文件隐藏目录输入（内置默认）；空文件/磁盘分析改盘符点选
  const CFG = {
    dups: {
      scanType: 'duplicates', kind: 'file',
      scanBtn: 'dupBtnScan', selectBtn: 'dupBtnSelect', deleteBtn: 'dupBtnDelete',
      minSizeSel: 'dupMinSize',
      progress: { section: 'dupProgressSection', label: 'dupProgressLabel', value: 'dupProgressValue', fill: 'dupProgressFill' },
      table: 'dupTable', groupCount: 'dupGroupCount', size: 'dupSize'
    },
    empty: {
      scanType: 'empty', kind: 'both',
      scanBtn: 'emptyBtnScan', selectBtn: 'emptyBtnSelect', deleteBtn: 'emptyBtnDelete',
      drivesEl: 'emptyDrives',
      progress: { section: 'emptyProgressSection', label: 'emptyProgressLabel', value: 'emptyProgressValue', fill: 'emptyProgressFill' },
      table: 'emptyTable', fileCount: 'emptyCount', dirCount: 'emptyDirCount'
    },
    // C-5：无 scanBtn（分析走 startAnalyzeRoots 自有流程）/无勾选删除（行内删除）
    an: {
      scanType: 'analyze',
      drivesEl: 'anDrives',
      progress: { section: 'anProgressSection', label: 'anProgressLabel', value: 'anProgressValue', fill: 'anProgressFill' },
      table: 'anTable'
    }
  };

  // 盘符点选状态：scanType -> Set(选中盘符，如 "C:")。默认全选固定盘（diskList 返回值）。
  const driveSel = { empty: new Set(), an: new Set() };

  // 拉取固定盘并渲染胶囊点选器（默认全选；失败时保留「预置 C:」保底并显式报错，
  // 不让「点开始扫描没反应」——七轮真机反馈排查防御）。
  async function initDrivePicker(key) {
    const cfg = CFG[key];
    const box = document.getElementById(cfg.drivesEl);
    if (!box) return;
    // 保底：枚举前先预置 C:（默认全盘的最低形态）；枚举成功后刷新为全选
    driveSel[key].add('C:');
    box.innerHTML = '<span class="finder-pager-info">盘符枚举中…</span>';
    try {
      const resp = await window.api.system.diskList();
      if (!resp.success) throw new Error(resp.message || '盘符枚举失败');
      const drives = resp.data || [];
      if (!drives.length) {
        renderDriveChips(key, box, ['C:'], '未发现固定磁盘（按 C: 处理）');
        return;
      }
      drives.forEach((d) => driveSel[key].add(d));
      renderDriveChips(key, box, drives);
    } catch (e) {
      renderDriveChips(key, box, ['C:'], `盘符枚举失败（按 C: 处理）：${String(e.message || e)}`);
    }
  }

  // P2-33（F4b-M02-01）：说明条与胶囊由本函数一次写入。
  // 旧实现先写报错行再整盒渲染 chips，失败证据被当场覆盖成「正常态只有一个 C:」。
  function renderDriveChips(key, box, drives, note) {
    const noteHtml = note ? `<span class="finder-pager-info">${esc(note)}</span>` : '';
    box.innerHTML = noteHtml + drives.map((d) => `
      <span class="drive-chip ${driveSel[key].has(d) ? 'active' : ''}" data-drive="${esc(d)}" data-drive-for="${key}" role="checkbox" tabindex="0" aria-checked="${driveSel[key].has(d)}">${esc(d)}</span>
    `).join('');
  }

  function onDriveClick(e) {
    const chip = e.target.closest('[data-drive]');
    if (!chip) return;
    // M-11（2026-10-03 L3）：role=checkbox 的 span 需要键盘可达。
    // Enter / Space 与 click 走同一路径；Space 在 keydown 时 preventDefault 防页面滚动。
    if (e.type === 'keydown') {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      e.preventDefault();
    }
    const key = chip.dataset.driveFor;
    const d = chip.dataset.drive;
    if (!driveSel[key]) return;
    if (driveSel[key].has(d)) driveSel[key].delete(d); else driveSel[key].add(d);
    chip.classList.toggle('active', driveSel[key].has(d));
    chip.setAttribute('aria-checked', driveSel[key].has(d) ? 'true' : 'false');
  }

  // P3-5（F4a-M01）：本地实现并轨真源 ds.fmtBytes（AGENTS §2 红线）
  function formatSize(bytes) { return window.ds.fmtBytes(bytes); }

  function esc(s) { return window.ds.esc(s); }

  // L05：扫描/全选/删除三个入口的 async handler 收口——handler 一旦 reject 就是浮动
  // Promise（用户侧「点了没反应」）；且 runScan/onDelete 的按钮文案写在
  // querySelector('span') 上，DOM 形状漂移时 finally 里抛错会把按钮永久焊死在
  // disabled。与 optimizer.js 的 guardAsync 同口径：捕获后落 toast + 日志，绝不静默。
  // C-08（F4b-L06）：唯一实现收到 `ds.js`（此前本文件与 optimizer.js 各有一份逐字相同的
  // 实现）；此处只取用，调用点不变。
  const guardAsync = ds.guardAsync;

  // Unix 秒 → YYYY-MM-DD（创建日期列，2026-09-28 用户要求；0/缺失显示 —）
  function fmtDate(ts) {
    const n = Number(ts);
    if (!n) return '—';
    const d = new Date(n * 1000);
    const p = (x) => String(x).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  }

  function middleEllipsis(s, max) {
    s = String(s || '');
    if (s.length <= max) return s;
    const keep = Math.floor((max - 1) / 2);
    return s.slice(0, keep) + '…' + s.slice(s.length - keep);
  }

  // 扫描根：empty/analyze 用盘符点选（选中盘 → "X:\"），dups 交后端内置默认目录
  function readPaths(key) {
    if (!CFG[key].drivesEl) return [];
    return [...driveSel[key]].map((d) => d + '\\');
  }

  function setProgress(cfg, percent, label) {
    const section = document.getElementById(cfg.progress.section);
    const fill = document.getElementById(cfg.progress.fill);
    const value = document.getElementById(cfg.progress.value);
    const lab = document.getElementById(cfg.progress.label);
    if (section) section.style.display = 'block';
    if (fill) fill.style.width = percent + '%';
    if (value) value.textContent = Math.round(percent) + '%';
    if (lab && label) lab.textContent = label;
  }

  function hideProgress(cfg) {
    const section = document.getElementById(cfg.progress.section);
    if (section) section.style.display = 'none';
  }

  // ==================== 自我安慰式进度（用户拍板 2026-09-28） ====================
  // 真百分比未知的扫描（空文件全树遍历）此前全程停在 2% 直到完成，观感是「卡死」。
  // 口径：启动后从 4% 缓慢爬升、渐近封顶 99%（越接近 99 步长越小），扫描完成才跳
  // 100% 收尾；真 progress 事件（dups 有）与心跳粗估值（E-1）只在**大于**
  // 当前伪值时抬升（bumpProgress 同时改 ticker 内部值，防下一拍伪值把进度拉回去）。
  const fakeTickers = {}; // scanType -> { id, v }

  function startFakeProgress(cfg) {
    stopFakeProgress(cfg);
    const s = { id: null, v: 4 };
    fakeTickers[cfg.scanType] = s;
    s.id = setInterval(() => {
      s.v = Math.min(99, s.v + Math.max(0.4, (99 - s.v) * 0.02));
      setProgress(cfg, s.v);
    }, 400);
  }

  function stopFakeProgress(cfg) {
    const s = fakeTickers[cfg.scanType];
    if (s) { clearInterval(s.id); delete fakeTickers[cfg.scanType]; }
  }

  function bumpProgress(cfg, target, label) {
    const s = fakeTickers[cfg.scanType];
    const cur = s ? s.v : 0;
    if (target > cur) {
      if (s) s.v = target;
      setProgress(cfg, target, label);
    }
  }

  // 主进程流式进度（@@PROGRESS:n@@ 管线终点）+ P0 心跳（@@SCANNED:n@@）
  function onProgress(p) {
    if (!p || !p.scanType) return;
    for (const key of Object.keys(CFG)) {
      if (CFG[key].scanType === p.scanType && st[key].scanning) {
        if (typeof p.scanned === 'number') {
          // E-1（2026-09-28 拍板）：心跳换算粗估百分比——总数未知，按全盘 ~60 万
          // 文件的饱和指数曲线折算（n=60万→约60%，封顶 95%），只升不降；真 progress
          // 事件仍优先（dups 的心跳与真进度同源时真值更准）。
          const rough = Math.min(95, 95 * (1 - Math.exp(-p.scanned / 600000)));
          const lab = document.getElementById(CFG[key].progress.label);
          const sec = document.getElementById(CFG[key].progress.section);
          if (sec) sec.style.display = 'block';
          const label = `扫描中... 约 ${Math.round(rough)}% · 已枚举 ${p.scanned.toLocaleString()} 个文件`;
          const s = fakeTickers[CFG[key].scanType];
          if (rough > (s ? s.v : 0)) bumpProgress(CFG[key], rough, label);
          else if (lab) lab.textContent = label; // 未超过伪值时只刷新文案，进度条不动
        } else if (typeof p.progress === 'number') {
          // 真 progress：大于当前伪值才覆盖（伪进度条口径见 startFakeProgress）
          bumpProgress(CFG[key], p.progress, `扫描中... ${Math.round(p.progress)}%`);
        }
      }
    }
  }

  function checkboxHtml(id, checked) {
    // P3-1（可达性）：三属性同现（键盘 Space 激活由 ds.bindCheckboxKeys 合成 click，
    // 选中态同步在 onTableClick 里随 class 一起写 aria-checked）
    return `<span class="checkbox ${checked ? 'checked' : ''}" data-fcheck="${id}" role="checkbox" tabindex="0" aria-checked="${checked ? 'true' : 'false'}" aria-label="选择 ${window.ds.escAttr(id)}"></span>`;
  }

  function nameOf(path) {
    const s = String(path || '');
    const parts = s.split(/[\\/]/);
    return parts[parts.length - 1] || s;
  }

  // ==================== 重复文件 ====================
  // match 字段由扫描器输出：name=同名同大小（文件名优先命中）/ content=内容指纹相同。
  // 2026-09-28 七轮拍板：similar（文档内容相似）组已移除——不同名文件塞一组的明细不成立。
  const DUP_MATCH_LABEL = { content: '内容相同组', name: '同名文件组', artifact: '下载副本' };

  // v2-L4P-18（F-3）：重复文件与空侧同病同治——全组全行一次性拼 HTML 在十万级结果下
  // 会把渲染层卡死（空目录侧早已因同一病根做了分页，属修复未跟齐）。分页口径：
  // 按组累加行数、攒满一页行预算即切页（组边界不拆，页大小 = 预算 + 当前组溢出量）；
  // 另设单组渲染上限，超大组只渲染前 N 行并显式注明——勾选/删除仍作用于全部结果。
  const DUP_ROW_BUDGET = EMPTY_PAGE_SIZE;
  const DUP_GROUP_RENDER_CAP = 500;

  function renderDups() {
    const el = document.getElementById(CFG.dups.table);
    const cfg = CFG.dups;
    const s = st.dups;
    const dupItems = s.results.filter(r => r.type === 'duplicate');
    if (!dupItems.length) {
      el.innerHTML = '<div class="finder-empty">未发现重复、相似或同名文件，或尚未扫描</div>';
      return;
    }
    const groups = [];
    const gmap = new Map();
    for (const it of dupItems) {
      if (!gmap.has(it.group)) {
        const g = { id: it.group, size: it.size, match: it.match || 'content', sim: it.sim, rows: [] };
        gmap.set(it.group, g);
        groups.push(g);
      }
      gmap.get(it.group).rows.push(it);
    }
    // 以行预算切页：walk groups，攒满预算即开新页（组边界不拆）
    const pages = [];
    let curPage = [], curRows = 0;
    for (const g of groups) {
      curPage.push(g);
      curRows += g.rows.length;
      if (curRows >= DUP_ROW_BUDGET) { pages.push(curPage); curPage = []; curRows = 0; }
    }
    if (curPage.length) pages.push(curPage);
    const pagesCount = Math.max(1, pages.length);
    s.pageDup = Math.min(Math.max(1, s.pageDup), pagesCount);
    const showGroups = pages[s.pageDup - 1] || [];

    let html = '';
    let renderedRows = 0;
    for (const g of showGroups) {
      const cands = g.rows.filter(r => r.role !== 'kept');
      const kept = g.rows.find(r => r.role === 'kept');
      const candSum = cands.reduce((a, r) => a + (r.size || 0), 0);
      let head = `${DUP_MATCH_LABEL[g.match] || '重复组'} · ${g.rows.length} 份`;
      if (g.match === 'content' || g.match === 'artifact') head += ` · 每份 ${formatSize(g.size)}`;
      html += `<div class="finder-group-header">
        <span>${head}</span>
        <span class="finder-group-sum">保留 1 · 可释放 ${formatSize(candSum)}</span>
      </div>`;
      const rows = g.rows.length > DUP_GROUP_RENDER_CAP ? g.rows.slice(0, DUP_GROUP_RENDER_CAP) : g.rows;
      html += '<table class="finder-table"><thead><tr><th style="width:34px"></th><th>名称 / 路径</th><th class="finder-col-size" style="width:110px">大小</th><th class="finder-col-size" style="width:90px">角色</th></tr></thead><tbody>';
      for (const r of rows) {
        renderedRows++;
        const keepRole = r.role === 'kept';
        const checked = s.selected.has(r.path);
        html += `<tr class="${checked ? 'finder-row-selected' : ''}">
          <td>${keepRole ? '' : checkboxHtml('dup_' + esc(r.path), checked)}</td>
          <td><div class="finder-cell"><span class="finder-name-text">${esc(nameOf(r.path))}</span><span class="finder-name-text" style="opacity:.55">·</span><span class="finder-path-text" data-tip="${esc(r.path)}">${esc(middleEllipsis(r.path, 70))}</span></div></td>
          <td class="finder-col-size">${formatSize(r.size)}</td>
          <td class="finder-col-size"><span class="finder-role ${keepRole ? 'finder-role-kept' : 'finder-role-candidate'}">${keepRole ? '保留' : '可删'}</span></td>
        </tr>`;
      }
      if (rows.length < g.rows.length) {
        html += `<tr><td colspan="4" class="finder-empty">该组共 ${g.rows.length} 份，本页仅渲染前 ${rows.length} 份（勾选整组删除仍作用于全部）</td></tr>`;
      }
      html += '</tbody></table>';
    }
    if (pagesCount > 1) html += pagerHtml('dups', s.pageDup, pagesCount, `每页按约 ${DUP_ROW_BUDGET} 行切分（组不拆，可能超出）`);
    el.innerHTML = html;
    refreshDupSummary();
    updateAllButtons();
  }

  function refreshDupSummary() {
    const cfg = CFG.dups;
    const s = st.dups;
    const dupItems = s.results.filter(r => r.type === 'duplicate');
    document.getElementById(cfg.groupCount).textContent = new Set(dupItems.filter(r => r.role !== 'kept').map(r => r.group)).size;
    const total = dupItems.reduce((a, r) => a + (r.role === 'kept' ? 0 : r.size), 0);
    document.getElementById(cfg.size).textContent = formatSize(total);
  }

  // ==================== 空文件 / 空目录 ====================
  // 2026-09-28：分页渲染。扫描可返回数万条（10 万级也曾出现），一次挂全部 DOM 会
  // 把渲染层卡死；每页只渲染 EMPTY_PAGE_SIZE 条，勾选集合仍作用于全部结果。
  // 2026-09-28 二轮：左右双栏容器（.empty-grid），左空文件右空目录，各自独立翻页。
  function pagerHtml(target, cur, pages, unitText) {
    // F4b-L09：分页单位由调用方给——重复组按行预算切且组不拆，每页行数可超预算，
    // 与空文件页的「每页 N 项」不是同一个口径
    const perPageText = unitText || `每页约 ${EMPTY_PAGE_SIZE} 项`;
    return `<div class="finder-pager">
      <button type="button" class="btn btn-secondary btn-small" data-pg="${target}:prev" ${cur <= 1 ? 'disabled' : ''}>上一页</button>
      <span class="finder-pager-info">第 ${cur} / ${pages} 页 · ${perPageText}</span>
      <button type="button" class="btn btn-secondary btn-small" data-pg="${target}:next" ${cur >= pages ? 'disabled' : ''}>下一页</button>
    </div>`;
  }

  function renderEmpty() {
    const cfg = CFG.empty;
    const s = st.empty;
    const files = s.results.filter(r => r.type === 'emptyfile');
    const dirs = s.results.filter(r => r.type === 'emptyfolder');
    // 汇总卡与双栏容器头的计数同步
    document.getElementById(cfg.fileCount).textContent = files.length;
    document.getElementById(cfg.dirCount).textContent = dirs.length;
    document.getElementById('emptyPaneCountFiles').textContent = files.length;
    document.getElementById('emptyPaneCountDirs').textContent = dirs.length;
    const boxF = document.getElementById('emptyFilesBox');
    const boxD = document.getElementById('emptyDirsBox');
    if (!s.results.length) {
      boxF.innerHTML = '<div class="finder-empty">未发现空文件，或尚未扫描</div>';
      boxD.innerHTML = '<div class="finder-empty">未发现空目录，或尚未扫描</div>';
      return;
    }
    // 页码越界校正（删除/重扫后集合变小）
    const pagesF = Math.max(1, Math.ceil(files.length / EMPTY_PAGE_SIZE));
    const pagesD = Math.max(1, Math.ceil(dirs.length / EMPTY_PAGE_SIZE));
    s.pageF = Math.min(Math.max(1, s.pageF), pagesF);
    s.pageD = Math.min(Math.max(1, s.pageD), pagesD);

    if (files.length) {
      let hf = '<table class="finder-table finder-table-fixed"><thead><tr><th style="width:34px"></th><th>名称 / 路径</th><th class="finder-col-size" style="width:110px">创建日期</th></tr></thead><tbody>';
      for (const r of files.slice((s.pageF - 1) * EMPTY_PAGE_SIZE, s.pageF * EMPTY_PAGE_SIZE)) {
        const checked = s.selected.has(r.path);
        hf += `<tr class="${checked ? 'finder-row-selected' : ''}"><td>${checkboxHtml('ef_' + esc(r.path), checked)}</td><td><div class="finder-cell"><span class="finder-name-text">${esc(nameOf(r.path))}</span><span class="finder-name-text" style="opacity:.55">·</span><span class="finder-path-text" data-tip="${esc(r.path)}">${esc(middleEllipsis(r.path, 70))}</span></div></td><td class="finder-col-size">${fmtDate(r.created)}</td></tr>`;
      }
      hf += '</tbody></table>';
      if (pagesF > 1) hf += pagerHtml('files', s.pageF, pagesF);
      boxF.innerHTML = hf;
    } else {
      boxF.innerHTML = '<div class="finder-empty">未发现空文件</div>';
    }

    if (dirs.length) {
      let hd = '<table class="finder-table finder-table-fixed"><thead><tr><th style="width:34px"></th><th>路径</th><th class="finder-col-size" style="width:110px">创建日期</th><th class="finder-col-size" style="width:80px">连带</th><th class="finder-col-size" style="width:70px">操作</th></tr></thead><tbody>';
      for (const r of dirs.slice((s.pageD - 1) * EMPTY_PAGE_SIZE, s.pageD * EMPTY_PAGE_SIZE)) {
        const nested = Number(r.nested) || 0;
        const checked = s.selected.has(r.path);
        const nestedCell = nested > 0
          ? `<span class="finder-name-text" data-tip="删除该目录会整树移入回收站，连带其下 ${nested} 个空子目录与树内的 0 字节文件（可在回收站还原）">${nested} 个</span>`
          : '<span class="finder-name-text" style="opacity:.55">—</span>';
        hd += `<tr class="${checked ? 'finder-row-selected' : ''}"><td>${checkboxHtml('ed_' + esc(r.path), checked)}</td><td><div class="finder-cell"><span class="finder-name-text">${esc(nameOf(r.path))}</span><span class="finder-name-text" style="opacity:.55">·</span><span class="finder-path-text" data-tip="${esc(r.path)}">${esc(middleEllipsis(r.path, 64))}</span></div></td><td class="finder-col-size">${fmtDate(r.created)}</td><td class="finder-col-size">${nestedCell}</td><td class="finder-col-size"><span data-empty-ignore="${esc(r.path)}">${ds.ui.buttonHtml({ variant: 'secondary', size: 'small', text: '忽略', tip: '加入忽略名单，重扫不再显示（可在「忽略名单」里移出）' })}</span></td></tr>`;
      }
      hd += '</tbody></table>';
      if (pagesD > 1) hd += pagerHtml('dirs', s.pageD, pagesD);
      boxD.innerHTML = hd;
    } else {
      boxD.innerHTML = '<div class="finder-empty">未发现空目录</div>';
    }
    updateAllButtons();
  }

  // ==================== 空目录忽略名单（2026-10-06 任务四）====================
  // 读侧在扫描器内部（empty-ignore.txt）；这里只有三个动作：行内「忽略」、名单弹窗
  // （查看/移出）。忽略后立即从当前结果集摘除，不必重扫（重扫也会因名单而跳过）。

  async function emptyIgnore(path) {
    if (!window.api?.finder?.ignoreFolder) return;
    try {
      const resp = await window.api.finder.ignoreFolder(path);
      if (resp && resp.success) {
        ds.ui.message({ type: 'success', text: resp.already ? '该文件夹已在忽略名单里' : '已加入忽略名单，重扫不再显示' });
        const s = st.empty;
        s.results = s.results.filter(r => r.path !== path);
        s.selected.delete(path);
        renderEmpty();
      } else {
        ds.ui.message({ type: 'warning', text: (resp && resp.message) || '加入忽略名单失败' });
      }
    } catch (e) {
      ds.ui.message({ type: 'error', text: '加入忽略名单失败: ' + (e && e.message ? e.message : e) });
    }
  }

  let ignoreModal = null;

  async function openIgnoreList() {
    if (!window.api?.finder?.ignoreList) return;
    if (!window.modal?.create) {
      // P2-4（2026-10-16）：静默失声统一给提示——展示件不改变执行结果，但「点了没反应」不可接受
      ds.ui.message({ type: 'error', text: '弹窗组件未就绪，请稍后重试' });
      return;
    }
    if (ignoreModal) { ignoreModal.close(); ignoreModal = null; }
    const ctrl = window.modal.create({
      id: 'finderIgnoreBackdrop',
      title: '空目录忽略名单',
      bodyHtml: '<div id="finderIgnoreBody" class="finder-empty">加载中…</div>',
      footerHtml: '<span class="model-picker-spacer"></span><span id="btnFinderIgnoreClose">' + ds.ui.buttonHtml({ variant: 'primary', text: '完成' }) + '</span>',
      onClose() { ignoreModal = null; }
    });
    ignoreModal = ctrl;
    ctrl.footer.querySelector('#btnFinderIgnoreClose').addEventListener('click', () => ctrl.close());
    // 弹窗内事件：移出名单条目（弹窗随开随建，委托挂在本弹窗的 backdrop 上）
    ctrl.backdrop.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-ignore-remove]');
      if (!rm) return;
      try {
        const resp = await window.api.finder.ignoreRemove(rm.dataset.ignoreRemove);
        if (resp && resp.success) {
          ds.ui.message({ type: 'success', text: '已移出名单，重扫该目录会重新出现' });
          await refreshIgnoreList();
        } else {
          ds.ui.message({ type: 'warning', text: (resp && resp.message) || '移出失败' });
        }
      } catch (err) {
        ds.ui.message({ type: 'error', text: '移出失败: ' + (err && err.message ? err.message : err) });
      }
    });
    await refreshIgnoreList();
  }

  async function refreshIgnoreList() {
    if (!ignoreModal) return;
    const box = ignoreModal.backdrop.querySelector('#finderIgnoreBody');
    if (!box) return;
    try {
      const resp = await window.api.finder.ignoreList();
      if (!resp || !resp.success) {
        box.innerHTML = `<div class="finder-empty">${esc((resp && resp.message) || '读取失败')}</div>`;
        return;
      }
      const rows = resp.data || [];
      if (!rows.length) {
        box.innerHTML = '<div class="finder-empty">名单为空。在空目录行的「忽略」链接上点击即可加入。</div>';
        return;
      }
      box.className = '';
      box.innerHTML = '<table class="finder-table finder-table-fixed"><thead><tr><th>路径</th><th class="finder-col-size" style="width:90px">状态</th><th class="finder-col-size" style="width:70px">操作</th></tr></thead><tbody>' +
        rows.map(r => `<tr><td><span class="finder-path-text" data-tip="${esc(r.path)}">${esc(middleEllipsis(r.path, 80))}</span></td><td class="finder-col-size">${ds.badgeHtml(r.exists ? 'success' : 'warning', r.exists ? '存在' : '已消失')}</td><td class="finder-col-size"><span data-ignore-remove="${esc(r.path)}">${ds.ui.buttonHtml({ variant: 'danger', size: 'small', text: '移出' })}</span></td></tr>`).join('') +
        '</tbody></table>';
    } catch (e) {
      box.innerHTML = `<div class="finder-empty">读取失败: ${esc(e.message)}</div>`;
    }
  }

  const RENDER_FN = { dups: renderDups, empty: renderEmpty, an: renderAn };

  // ==================== 磁盘分析器（C-5，2026-09-28 拍板） ====================
  // 逐层按需下钻：trail 为导航栈（节点 = {key,label,paths}），每层结果缓存在 cache
  // （key = paths.join('|')），返回/重入命中缓存不重扫。summary/ext 条目不进快照槽
  // （后端过滤），kind=dir 目录条目走 finder:delete 回收站链（含快照校验与已删除清单）。
  const an = {
    trail: [],        // [{key, label, paths:[...]}]
    cache: new Map(), // key -> {summary, dirs, exts}
    scanning: false
  };

  function anCurrent() { return an.trail[an.trail.length - 1] || null; }

  function anLayerKey(paths) { return paths.join('|'); }

  function anScanBtn(disabled) {
    const sb = document.getElementById('anBtnScan');
    if (sb) { sb.disabled = disabled; if (sb.querySelector('span')) sb.querySelector('span').textContent = disabled ? '分析中...' : '开始分析'; }
  }

  async function anFetch(paths, label) {
    // F4b-02：在途闸门提到入栈前 —— 旧顺序先 push+renderAnBreadcrumb 再 anScan 内部
    // 才查 an.scanning，首层在途时点第二层会让面包屑变成第二层而正文仍是第一层。
    if (an.scanning) return;
    const key = anLayerKey(paths);
    if (an.trail.length === 0 || anCurrent().key !== key) {
      an.trail.push({ key, label, paths });
      if (an.trail.length > 12) an.trail.shift(); // 面包屑深度上限防无限增长
    }
    renderAnBreadcrumb();
    if (an.cache.has(key)) { renderAn(); return; }
    await anScan(paths, key);
  }

  async function anScan(paths, key) {
    const cfg = CFG.an;
    if (an.scanning) return;
    an.scanning = true;
    st.an.scanning = true;
    anScanBtn(true);
    setProgress(cfg, 4, '分析中...');
    startFakeProgress(cfg);
    try {
      const resp = await window.api.finder.scan('analyze', { paths });
      if (!resp.success) throw new Error(resp.message || '分析失败');
      const items = resp.data || [];
      an.cache.set(key, {
        summary: items.find(r => r.kind === 'summary') || null,
        dirs: items.filter(r => r.kind === 'dir'),
        exts: items.filter(r => r.kind === 'ext'),
        times: items.filter(r => r.kind === 'time'),
        oldfiles: items.filter(r => r.kind === 'oldfile')
      });
      stopFakeProgress(cfg);
      setProgress(cfg, 100, '分析完成');
      // N1b-01：深层目录未计入体积必须对用户可见，不能只写「分析完成」。
      const anNotes = finderScanNotes(resp);
      if (anNotes.length) window.app?.toast?.('warning', anNotes.join('；'));
      renderAn();
    } catch (e) {
      hideProgress(cfg);
      window.app?.toast?.('error', '分析失败: ' + e.message);
      // 失败回退：弹出本层节点，避免面包屑指向不存在的层
      if (an.trail.length && anCurrent().key === key) an.trail.pop();
      renderAnBreadcrumb();
    } finally {
      stopFakeProgress(cfg);
      an.scanning = false;
      st.an.scanning = false;
      anScanBtn(false);
      setTimeout(() => hideProgress(cfg), 600);
    }
  }

  function startAnalyzeRoots() {
    const paths = readPaths('an');
    if (!paths.length) {
      window.app?.toast?.('warning', '请至少选择一个要分析的磁盘');
      return;
    }
    anFetch(paths, paths.length > 1 ? `${paths.length} 个磁盘` : paths[0]);
  }

  function anDrill(path) {
    if (an.scanning || !path) return;
    anFetch([path], nameOf(path));
  }

  async function anUp() {
    if (an.scanning || an.trail.length <= 1) return;
    an.trail.pop();
    renderAnBreadcrumb();
    const cur = anCurrent();
    if (cur && !an.cache.has(cur.key)) await anScan(cur.paths, cur.key);
    else renderAn();
  }

  async function anGoto(idx) {
    if (an.scanning || idx < 0 || idx >= an.trail.length) return;
    an.trail = an.trail.slice(0, idx + 1);
    renderAnBreadcrumb();
    const cur = anCurrent();
    if (cur && !an.cache.has(cur.key)) await anScan(cur.paths, cur.key);
    else renderAn();
  }

  function anAppData() {
    if (an.scanning) return;
    // %LOCALAPPDATA% 由后端 finder_scan 的 expand_env_path 展开
    an.trail = [];
    anFetch(['%LOCALAPPDATA%'], 'AppData · Local');
  }

  // F4b-L08：本层缓存里的总量与类型/时间构成都是「删除前」那次扫描的结果。
  // 删完不从分母里扣，顶部总量与每行占比就继续吃旧分母；exts/times 已无法局部修正，
  // 直接作废让它们不再显示（重新进层会重扫）。
  function anInvalidateAfterDelete(layer, freed) {
    if (!layer) return;
    const sm = layer.summary;
    if (sm && Number(sm.size) > 0) sm.size = Math.max(0, Number(sm.size) - (Number(freed) || 0));
    layer.exts = [];
    layer.times = [];
    // F4b-M01：父层面包屑缓存里的该子目录大小/占比也是删除前的值；
    // 作废父层缓存，返回上级时重扫，而不是继续显示旧行。
    if (an.trail.length > 1) {
      for (const node of an.trail.slice(0, -1)) an.cache.delete(node.key);
    }
  }

  async function anDelete(path) {
    if (an.scanning) return;
    const cur = anCurrent();
    const layer = cur ? an.cache.get(cur.key) : null;
    const row = layer && layer.dirs.find(r => r.path === path);
    const total = row ? row.size : 0;
    const ok = await window.app?.confirmDanger?.(
      '确认删除',
      `将把「${nameOf(path)}」整树移入回收站，共约 ${formatSize(total)}。`,
        '仍然执行',
      '取消',
      '移入回收站（可在回收站还原）；删除会记入「已删除清单」。受保护的系统路径会被拒绝。'
    );
    if (!ok) return;
    try {
      const resp = await window.api.finder.delete([{ path, kind: 'dir' }]);
      if (!resp || (!resp.success && !resp.data)) throw new Error((resp && resp.message) || '删除失败');
      const removed = new Set((resp.data.details || []).filter(d => d.status === 'ok').map(d => d.path));
      if (removed.has(path)) {
        if (layer) layer.dirs = layer.dirs.filter(r => r.path !== path);
        anInvalidateAfterDelete(layer, total);
        renderAn();
        window.app?.toast?.('success', '已移入回收站（清空回收站后释放空间）');
      } else {
        // M04：非 ok 不再一律报「可能被占用」——受保护拒绝/文件名异常/预检跳过
        // 按回执计数分档，与批量出口共用同一份 reportDeleteOutcome；
        // 计数全零的异常回执才落通用文案兜底。
        const tiered = reportDeleteOutcome(resp.data);
        if (!tiered) window.app?.toast?.('warning', '删除失败（可能被占用）');
      }
    } catch (e) {
      window.app?.toast?.('error', '删除失败: ' + e.message);
    }
  }

  // 老旧大文件（file 粒度）删除：与 anDelete（dir 整树）同链路——finder:delete 的
  // 三重校验（快照命中 + 受保护 + 预检）+ 回收站 + 删除清单记账；kind 传 'file'。
  async function anDeleteFile(path) {
    if (an.scanning) return;
    const cur = anCurrent();
    const layer = cur ? an.cache.get(cur.key) : null;
    const row = layer && (layer.oldfiles || []).find(r => r.path === path);
    const total = row ? row.size : 0;
    const ok = await window.app?.confirmDanger?.(
      '确认删除',
      `将把「${nameOf(path)}」移入回收站，约 ${formatSize(total)}。`,
        '仍然执行',
      '取消',
      '移入回收站（可在回收站还原）；删除会记入「已删除清单」。受保护的系统路径会被拒绝。'
    );
    if (!ok) return;
    try {
      const resp = await window.api.finder.delete([{ path, kind: 'file' }]);
      if (!resp || (!resp.success && !resp.data)) throw new Error((resp && resp.message) || '删除失败');
      const removed = new Set((resp.data.details || []).filter(d => d.status === 'ok').map(d => d.path));
      if (removed.has(path)) {
        if (layer) layer.oldfiles = layer.oldfiles.filter(r => r.path !== path);
        anInvalidateAfterDelete(layer, total);
        renderAn();
        window.app?.toast?.('success', '已移入回收站（清空回收站后释放空间）');
      } else {
        // M04：同 anDelete——分档原因由 reportDeleteOutcome 统一判定
        const tiered = reportDeleteOutcome(resp.data);
        if (!tiered) window.app?.toast?.('warning', '删除失败（可能被占用）');
      }
    } catch (e) {
      window.app?.toast?.('error', '删除失败: ' + e.message);
    }
  }

  const AN_EXT_COLORS = ['var(--accent)', 'var(--success)', 'var(--warning)', 'var(--info)', 'var(--danger)'];

  // 本层类型构成：按「类型家族」聚合的 bar（family 由 Rust 一处判定——scan.rs 的
  // ext_family，前端只做 sum-by-family 的展示变换，不建第二张映射表）+ Top 扩展名细目。
  // 聚合基于后端已截断的 Top16 ext（与前版 top5-ext 条形图同一「看大头」口径，非全量精确）。
  function renderAnExt(layer) {
    const box = document.getElementById('anExtSection');
    if (!box) return;
    const exts = (layer && layer.exts) || [];
    if (!exts.length) { box.style.display = 'none'; return; }
    const total = exts.reduce((a, r) => a + r.size, 0) || 1;
    const famMap = new Map();
    for (const r of exts) {
      const f = r.family || '其他';
      famMap.set(f, (famMap.get(f) || 0) + r.size);
    }
    const fams = [...famMap.entries()].sort((a, b) => b[1] - a[1]);
    const famSegs = fams.map(([, sz], i) => {
      const pct = Math.round(sz * 100 / total);
      return `<div style="width:${pct}%;background:${AN_EXT_COLORS[i] || 'var(--fg-tertiary)'}"></div>`;
    }).join('');
    const famLegend = fams.map(([f, sz], i) => {
      const pct = Math.round(sz * 100 / total);
      const color = AN_EXT_COLORS[i] || 'var(--fg-tertiary)';
      return `<span><span style="display:inline-block;width:8px;height:8px;border-radius:var(--radius-badge);background:${color};margin-right:4px"></span>${esc(f)} ${pct}% · ${formatSize(sz)}</span>`;
    }).join('');
    const topExt = exts.slice(0, 5).map(r => `${esc(r.ext)} ${formatSize(r.size)}`).join(' · ');
    box.style.display = 'flex';
    box.innerHTML = `<div style="flex:1;min-width:0">
      <div style="font-size:12px;opacity:.65;margin-bottom:6px">本层类型构成（按类型家族聚合）</div>
      <div style="display:flex;height:12px;border-radius:var(--radius-small);overflow:hidden">${famSegs}</div>
      <div style="display:flex;gap:14px;margin-top:6px;font-size:12px;flex-wrap:wrap;opacity:.85">${famLegend}</div>
      <div style="font-size:11px;opacity:.55;margin-top:4px">Top 扩展名：${topExt}</div>
    </div>`;
  }

  // ── M6 时间维度 ────────────────────────────────────────────────────
  // 6 桶由后端固定顺序发全（含 0 桶），前端按下标取标签即可，缺行会当场露出来。
  const AN_TIME_ORDER = ['七天内', '三十天内', '九十天以内', '一年内', '更早', '时间未知'];

  function renderAnTime(layer) {
    const box = document.getElementById('anTimeSection');
    if (!box) return;
    const rows = (layer && layer.times) || [];
    const total = rows.reduce((a, r) => a + Number(r.size || 0), 0);
    if (!rows.length || total <= 0) { box.style.display = 'none'; box.innerHTML = ''; return; }
    // 守恒自查：后端承诺「各桶相加 = 本层总量」，对不上就是聚合口径破了，
    // 这里不静默吞掉——直接把差值说出来，否则 UI 会拿着错数画出一条看着很合理的条
    const sm = layer.summary;
    if (sm && Number(sm.size) > 0 && Math.abs(total - Number(sm.size)) > Math.max(1, Number(sm.size) * 0.001)) {
      box.style.display = 'flex';
      box.innerHTML = `<div style="font-size:12px;opacity:.8">时间构成数据不一致（各桶合计 ${esc(formatSize(total))}，本层总量 ${esc(formatSize(Number(sm.size)))}），已隐藏该视图。</div>`;
      return;
    }
    const segs = rows.map((r, i) => {
      const pct = Math.round(Number(r.size) * 100 / total);
      return pct > 0 ? `<div style="width:${pct}%;background:${AN_EXT_COLORS[i] || 'var(--fg-tertiary)'}"></div>` : '';
    }).join('');
    const legend = rows.map((r, i) => {
      const sz = Number(r.size || 0);
      if (sz <= 0) return '';
      const pct = Math.round(sz * 100 / total);
      const label = r.label || AN_TIME_ORDER[i] || '未知';
      return `<span><span style="display:inline-block;width:8px;height:8px;border-radius:var(--radius-badge);background:${AN_EXT_COLORS[i] || 'var(--fg-tertiary)'};margin-right:4px"></span>${esc(label)} ${pct}% · ${esc(formatSize(sz))}</span>`;
    }).join('');
    box.style.display = 'flex';
    box.innerHTML = `<div style="flex:1;min-width:0">
      <div style="font-size:12px;opacity:.65;margin-bottom:6px">本层时间构成（按文件最后修改时间；回答"这些空间是什么时候留下的"）</div>
      <div style="display:flex;height:12px;border-radius:var(--radius-small);overflow:hidden">${segs}</div>
      <div style="display:flex;gap:14px;margin-top:6px;font-size:12px;flex-wrap:wrap;opacity:.85">${legend}</div>
    </div>`;
  }

  // ── M6 Treemap ─────────────────────────────────────────────────────
  // squarified 布局（Bruls/Hijma/van Wijk）：沿**短边**开一条，贪心地往里塞下一项，
  // 一旦最坏长宽比变差就换条。写成纯函数是为了能拿脚本核算面积、边界与重叠 ——
  // 本项目不用 CDP，窗口渲染验不了，但这些数学性质可以静默验。
  function anTreemapLayout(items, width, height) {
    const out = [];
    const vals = (items || []).filter((r) => Number(r.size) > 0);
    if (!vals.length || !(width > 0) || !(height > 0)) return out;
    const totalArea = width * height;
    const sum = vals.reduce((a, r) => a + Number(r.size), 0) || 1;
    let nodes = vals.map((r) => ({ item: r, area: (Number(r.size) / sum) * totalArea }));
    let x = 0, y = 0, w = width, h = height;
    let row = [];
    const worstRatio = (list, side) => {
      if (!list.length || side <= 0) return Infinity;
      const s = list.reduce((a, n) => a + n.area, 0);
      let min = Infinity, max = 0;
      for (const n of list) { if (n.area < min) min = n.area; if (n.area > max) max = n.area; }
      return Math.max((side * side * max) / (s * s), (s * s) / (side * side * min));
    };
    // 开一条：w >= h 时条是**竖的**（宽 = 厚度，格子沿 y 叠），否则横的（高 = 厚度，沿 x 排）。
    // 写反这两个轴向，面积仍然对但格子会越界并互相压住 —— 所以它们和被单列进校验脚本。
    const flushRow = () => {
      const s = row.reduce((a, n) => a + n.area, 0);
      const side = Math.min(w, h);
      if (s <= 0 || side <= 0) { row = []; return; }
      const thick = s / side;
      let cursor = 0;
      if (w >= h) {
        for (const n of row) {
          const len = n.area / thick;
          out.push({ item: n.item, x, y: y + cursor, w: thick, h: len });
          cursor += len;
        }
        x += thick; w -= thick;
      } else {
        for (const n of row) {
          const len = n.area / thick;
          out.push({ item: n.item, x: x + cursor, y, w: len, h: thick });
          cursor += len;
        }
        y += thick; h -= thick;
      }
      row = [];
    };
    while (nodes.length) {
      const side = Math.min(w, h);
      if (side <= 0) break;
      const next = nodes[0];
      const candidate = row.concat([next]);
      // 条为空时必须收下一个（否则超大项会让循环永不推进）
      if (!row.length || worstRatio(candidate, side) <= worstRatio(row, side)) {
        row = candidate; nodes = nodes.slice(1);
      } else {
        flushRow();
      }
    }
    if (row.length) flushRow();
    return out;
  }

  function renderAnTreemap(layer) {
    // L10：treemap 的三处隐式依赖收口成命名常量——逻辑坐标 100×46、文字显隐阈值
    // 与 main-pages.css 的 .an-tm-box 高度互为依赖：改 CSS 高度会静默改变「格子放
    // 不放下文字」。CSS 侧的回指注释与 check-treemap-layout 的三处联动断言属
    // 白名单外文件，跨面待主 agent；JS 侧先收成常量并在此留痕。
    const AN_TM_LOGIC_W = 100;   // 逻辑宽（百分比坐标系）
    const AN_TM_LOGIC_H = 46;    // 逻辑高（px 语义，对应 .an-tm-box 的 CSS 高度）
    const AN_TM_NAME_MIN_W = 11; // 放得下名字的最小格宽
    const AN_TM_NAME_MIN_H = 8;  // 放得下名字的最小格高
    const AN_TM_SUB_MIN_H = 15;  // 放得下大小副行的最小格高
    const box = document.getElementById('anTreemapSection');
    if (!box) return;
    const dirs = (layer && layer.dirs) || [];
    if (dirs.length < 2) { box.style.display = 'none'; box.innerHTML = ''; return; } // 单项画了没信息量
    const shown = dirs.slice(0, 24); // 上限：再多格子小到无法点，也只是噪声
    const cells = anTreemapLayout(shown, AN_TM_LOGIC_W, AN_TM_LOGIC_H);
    // 「占本层」的分母必须是本层总量（summary 优先，退回所有子目录之和）——
    // 用铺开的 24 格面积当分母会把占比虚高 N/24 倍，读屏/悬浮都在播报错数字。
    const layerTotal = (layer.summary && layer.summary.size > 0)
      ? layer.summary.size
      : (dirs.reduce((a, r) => a + (Number(r.size) || 0), 0) || 1);
    let html = `<div style="flex:1;min-width:0">
      <div style="font-size:12px;opacity:.65;margin-bottom:6px">本层 Treemap（最大 ${shown.length} 个子目录，格子面积 = 占比，点击下钻）</div>
      <div class="an-tm-box">`;
    cells.forEach((c) => {
      const name = nameOf(c.item.path);
      const pct = (Number(c.item.size) || 0) / layerTotal * 100;
      const sizeText = formatSize(Number(c.item.size));
      // 只有放得下才写字：小格子标名会溢出成一片糊，不如留白 + data-tip（阈值见上方常量）
      const label = (c.w > AN_TM_NAME_MIN_W && c.h > AN_TM_NAME_MIN_H) ? `<div class="an-tm-cell-name">${esc(name)}</div>` : '';
      const sub = (c.w > AN_TM_NAME_MIN_W && c.h > AN_TM_SUB_MIN_H) ? `<div class="an-tm-cell-size">${esc(sizeText)}</div>` : '';
      // 格子用 role=button + tabindex：div 挂 click 等于键盘用户到不了这一层，
      // 而下钻是这页的主交互（2026-09-29 目检反馈：只有下方列表能点）
      html += `<div class="an-tm-cell" role="button" tabindex="0" data-an-drill="${esc(c.item.path)}"
        aria-label="下钻到 ${esc(name)}，${esc(sizeText)}，占本层 ${pct.toFixed(1)}%"
        data-tip="${esc(c.item.path)} · ${esc(sizeText)} · ${pct.toFixed(1)}%"
        style="left:${c.x}%;top:${(c.y / AN_TM_LOGIC_H * 100)}%;width:${c.w}%;height:${(c.h / AN_TM_LOGIC_H * 100)}%">
        ${label}${sub}</div>`;
    });
    html += '</div>';
    if (dirs.length > shown.length) {
      html += `<div style="font-size:12px;opacity:.6;margin-top:6px">Treemap 只铺最大的 ${shown.length} 个（本层共 ${dirs.length} 个非空子目录），其余见下方列表</div>`;
    }
    html += '</div>';
    box.style.display = 'flex';
    box.innerHTML = html;
  }

  // ── 老旧大文件（2026-10-06 任务四）────────────────────────────────────
  // 超过 180 天未修改的文件里按大小取前 20（后端算好，每层一份）。类型过滤只暴露
  // 「安装包 / 压缩包」两类（D3 的落点；family 同样来自后端一处判定，前端不建第二张表）。
  // 删除走 finder:delete 的 file 粒度链（回收站 + 保护判定 + 清单记账）。
  let anOldFilter = 'all';

  function renderAnOld(layer) {
    const box = document.getElementById('anOldSection');
    if (!box) return;
    const rows = (layer && layer.oldfiles) || [];
    if (!rows.length) { box.style.display = 'none'; box.innerHTML = ''; return; }
    const filtered = anOldFilter === 'all' ? rows : rows.filter(r => r.family === anOldFilter);
    const btn = (val, label) => `<button type="button" class="btn btn-small ${anOldFilter === val ? 'btn-accent' : 'btn-secondary'}" data-an-oldfilter="${esc(val)}">${esc(label)}</button>`;
    let html = `<div style="flex:1;min-width:0">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap">
        <span style="font-size:12px;opacity:.65">老旧大文件（超过 180 天未修改 · 按大小取前 20）</span>
        <span style="flex:1"></span>
        ${btn('all', '全部')}${btn('安装包', '安装包')}${btn('压缩包', '压缩包')}
      </div>`;
    if (!filtered.length) {
      html += `<div class="finder-empty">当前过滤下没有条目</div></div>`;
      box.style.display = 'flex';
      box.innerHTML = html;
      return;
    }
    html += `<table class="finder-table finder-table-fixed"><thead><tr><th>文件</th><th class="finder-col-size" style="width:110px">大小</th><th class="finder-col-size" style="width:150px">最后修改</th><th class="finder-col-size" style="width:130px">操作</th></tr></thead><tbody>`;
    for (const r of filtered) {
      const when = r.mtimeMs ? new Date(Number(r.mtimeMs)).toLocaleDateString() : '-';
      html += `<tr>
        <td><div class="finder-cell"><span class="finder-name-text">${esc(nameOf(r.path))}</span><span class="finder-path-text" style="color:var(--fg-tertiary)" data-tip="${esc(r.path)}">${esc(middleEllipsis(r.path, 58))}</span></div></td>
        <td class="finder-col-size">${formatSize(r.size)}</td>
        <td class="finder-col-size">${esc(when)}</td>
        <td class="finder-col-size"><span class="finder-reveal" role="button" tabindex="0" data-reveal="${esc(r.path)}" data-tip="在资源管理器中定位" style="cursor:pointer">定位</span> · <span role="button" tabindex="0" data-an-del-file="${esc(r.path)}" data-tip="移入回收站" style="cursor:pointer;color:var(--danger-text)">删除</span></td>
      </tr>`;
    }
    html += '</tbody></table></div>';
    box.style.display = 'flex';
    box.innerHTML = html;
  }

  function renderAnBreadcrumb() {
    const box = document.getElementById('anBreadcrumb');
    if (!box) return;
    if (!an.trail.length) { box.style.display = 'none'; return; }
    box.style.display = 'flex';
    const parts = an.trail.map((n, i) => {
      const cur = i === an.trail.length - 1;
      return `<span class="finder-name-text ${cur ? '' : 'finder-reveal'}" ${cur ? 'style="font-weight:500"' : `role="button" tabindex="0" style="color:var(--accent);cursor:pointer" data-an-goto="${i}"`} data-tip="${esc(n.paths.join(' | '))}">${esc(n.label)}</span>`;
    }).join('<span style="opacity:.5;margin:0 4px">▸</span>');
    const upBtn = an.trail.length > 1 ? '<button type="button" class="btn btn-secondary btn-small" data-an-up style="margin-left:auto">← 返回上级</button>' : '';
    box.innerHTML = parts + upBtn;
  }

  function renderAn() {
    const el = document.getElementById(CFG.an.table);
    const cur = anCurrent();
    const layer = cur ? an.cache.get(cur.key) : null;
    renderAnBreadcrumb();
    const sumEl = document.getElementById('anTotalSize');
    const cntEl = document.getElementById('anCounts');
    const elapEl = document.getElementById('anElapsed');
    const extBox = document.getElementById('anExtSection');
    const timeBox = document.getElementById('anTimeSection');
    const tmBox = document.getElementById('anTreemapSection');
    if (!layer) {
      el.innerHTML = '<div class="finder-empty">尚未分析。请选择磁盘后点击「开始分析」，或点击「AppData 直达」</div>';
      if (sumEl) sumEl.textContent = '—';
      if (cntEl) cntEl.textContent = '—';
      if (elapEl) elapEl.textContent = '—';
      if (extBox) extBox.style.display = 'none';
      if (timeBox) timeBox.style.display = 'none';
      if (tmBox) tmBox.style.display = 'none';
      const oldBox = document.getElementById('anOldSection');
      if (oldBox) oldBox.style.display = 'none';
      return;
    }
    const sm = layer.summary;
    if (sumEl) sumEl.textContent = sm ? formatSize(sm.size) : '—';
    if (cntEl) cntEl.textContent = sm ? `${Number(sm.dirCount).toLocaleString()} / ${Number(sm.fileCount).toLocaleString()}` : '—';
    if (elapEl) elapEl.textContent = sm ? `${(Number(sm.elapsedMs) / 1000).toFixed(1)} s` : '—';
    renderAnExt(layer);
    renderAnTime(layer);
    renderAnTreemap(layer);
    // 老旧大文件独立于子目录表：即使本层无子目录（或全被截断）也要展示
    renderAnOld(layer);
    if (!layer.dirs.length) {
      el.innerHTML = '<div class="finder-empty">该层没有非空子目录</div>';
      return;
    }
    const total = (sm && sm.size > 0) ? sm.size : (layer.dirs.reduce((a, r) => a + r.size, 0) || 1);
    let html = '<table class="finder-table finder-table-fixed"><thead><tr><th>目录（点击名称下钻）</th><th class="finder-col-size" style="width:110px">大小</th><th style="width:130px">占比</th><th class="finder-col-size" style="width:130px">操作</th></tr></thead><tbody>';
    for (const r of layer.dirs) {
      const pct = Math.min(100, Math.round(r.size * 100 / total));
      html += `<tr>
        <td><div class="finder-cell"><span class="finder-name-text" role="button" tabindex="0" data-an-drill="${esc(r.path)}" data-tip="点击下钻到 ${esc(r.path)}" style="color:var(--accent);cursor:pointer">${esc(nameOf(r.path))} ▸</span><span class="finder-path-text" style="color:var(--fg-tertiary)" data-tip="${esc(r.path)}">${esc(middleEllipsis(r.path, 58))}</span></div></td>
        <td class="finder-col-size">${formatSize(r.size)}</td>
        <td><div style="height:6px;border-radius:var(--radius-badge);background:var(--accent-light)"><div style="height:6px;border-radius:var(--radius-badge);background:var(--accent);width:${pct}%"></div></div></td>
        <td class="finder-col-size"><span class="finder-reveal" role="button" tabindex="0" data-reveal="${esc(r.path)}" data-tip="在资源管理器中定位" style="cursor:pointer">定位</span> · <span role="button" tabindex="0" data-an-del="${esc(r.path)}" data-tip="整树移入回收站" style="cursor:pointer;color:var(--danger-text)">删除</span></td>
      </tr>`;
    }
    if (sm && sm.childrenTruncated === 'true') {
      html += `<tr><td colspan="4"><span class="finder-name-text" style="opacity:.6">子目录过多，仅显示最大的 200 个</span></td></tr>`;
    }
    if (sm && sm.depthTruncated === 'true') {
      html += `<tr><td colspan="4"><span class="finder-name-text" style="opacity:.6">深层目录未计入体积（已达扫描深度上限）</span></td></tr>`;
    }
    html += '</tbody></table>';
    el.innerHTML = html;
  }

  // FD-3/FD-5（2026-09-15）：默认勾选与渲染解耦——原 render* 每次 selected.clear() 后重播种，
  // 覆盖「全选」「行内勾选」的用户选择（FD-5：空页全选后 nested=0 目录被重播种取消勾选），
  // 且 duplicates 对 similar/name 组（内容可能不同）也默认全勾（FD-3：一键删互相不同的文件）。
  // 改为扫描完成时按默认规则播种一次，render 只按 selected 现状渲染，不再重置。
  function seedSelection(key) {
    const s = st[key];
    s.selected.clear();
    if (key === 'dups') {
      // 仅「内容相同」组默认勾选可删项（content 与 artifact —— artifact 已由内容指纹
      // 证明同内容，与 content 同构）；similar/name 组内容可能不同，默认不勾，交用户确认
      s.results.forEach(r => {
        if (r.type === 'duplicate' && r.role !== 'kept' && (r.match === 'content' || r.match === 'artifact')) s.selected.add(r.path);
      });
    } else if (key === 'empty') {
      // 空文件全勾；空目录仅默认勾选「连带空子目录」的父目录（nested>0），普通空目录交用户勾选
      s.results.forEach(r => {
        if (r.type === 'emptyfile') s.selected.add(r.path);
        else if (r.type === 'emptyfolder' && (Number(r.nested) || 0) > 0) s.selected.add(r.path);
      });
    }
  }

  // 收集每个页签当前选中的删除项 {path, kind}
  function selectedItems(key) {
    const cfg = CFG[key];
    const s = st[key];
    const kind = cfg.kind === 'dir' ? 'dir' : 'file';
    return s.results.filter(r => s.selected.has(r.path)).map(r => {
      const k = r.type === 'emptyfolder' ? 'dir' : kind;
      return { path: r.path, kind: k };
    });
  }

  function updateAllButtons() {
    for (const key of Object.keys(CFG)) {
      const db = document.getElementById(CFG[key].deleteBtn);
      const sb = document.getElementById(CFG[key].selectBtn);
      if (db) db.disabled = st[key].selected.size === 0 || st[key].scanning || st[key].deleting;
      if (sb) sb.disabled = st[key].results.length === 0 || st[key].scanning;
    }
  }

  async function runScan(key) {
    const cfg = CFG[key];
    const s = st[key];
    if (s.scanning) return;
    s.scanning = true;
    s.results = [];
    s.selected.clear();
    if (key === 'empty') { s.pageF = 1; s.pageD = 1; }
    if (key === 'dups') { s.pageDup = 1; }
    const scanBtn = document.getElementById(cfg.scanBtn);
    if (scanBtn) {
      scanBtn.disabled = true;
      const span = scanBtn.querySelector('span');
      if (span) span.textContent = '扫描中...';
    }
    updateAllButtons();
    // 盘符点选页：一个盘都没选就直接拦下（空结果会被当成「盘很干净」误导）
    if (cfg.drivesEl && readPaths(key).length === 0) {
      window.app?.toast?.('warning', '请至少选择一个要扫描的磁盘');
      s.scanning = false; // A2-M03：早退必须复位，否则下一次扫描被 `if (s.scanning) return` 静默吞掉
      if (scanBtn) {
        scanBtn.disabled = false;
        const span = scanBtn.querySelector('span');
        if (span) span.textContent = '开始扫描';
      }
      updateAllButtons();
      return;
    }
    try {
      // 自我安慰式进度：爬升封顶 99%，扫描完成才跳 100%（startFakeProgress 口径）
      setProgress(cfg, 4, '扫描中...');
      startFakeProgress(cfg);
      const opts = { paths: readPaths(key) };
      if (cfg.minSizeSel) opts.minSize = Number(document.getElementById(cfg.minSizeSel).value) || 0;
      const resp = await window.api.finder.scan(cfg.scanType, opts);
      if (!resp.success) throw new Error(resp.message || '扫描失败');
      s.results = resp.data || [];
      seedSelection(key);
      stopFakeProgress(cfg); // 先停伪进度再写 100%，防 ticker 在渲染期间把 100 覆盖回 99.x
      setProgress(cfg, 100, '扫描完成');
      render(key);
      // 审查 M8/B2：空结果不等于「没有重复」。原生侧读不到的目录会计进 errors、
      // 条目到上限会置 truncated，两者都必须显式说出来，否则用户会把「没权限看」
      // 当成「这个目录真干净」，进而相信清理结果是完整的。
      // P1-04：丢根与根截断同样必须说出来 —— 只扫了一部分却报「扫描完成」，
      // 等于谎报这次扫描是完整的。
      const notes = finderScanNotes(resp);
      window.app?.toast?.(
        notes.length ? 'warning' : 'success',
        `扫描完成，找到 ${s.results.length} 项` + (notes.length ? `（${notes.join('；')}）` : '')
      );
    } catch (e) {
      hideProgress(cfg);
      window.app?.toast?.('error', '扫描失败: ' + e.message);
    } finally {
      stopFakeProgress(cfg);
      s.scanning = false;
      // L05：span 判空——形状漂移时不许把按钮永久焊死在 disabled
      if (scanBtn) {
        scanBtn.disabled = false;
        const sp = scanBtn.querySelector('span');
        if (sp) sp.textContent = '开始扫描';
      }
      updateAllButtons();
      setTimeout(() => hideProgress(cfg), 600);
    }
  }

  // 扫描回执 → 给用户看的提示条目（纯函数，无副作用，便于门禁直接跑这份实现）。
  // 只陈述事实，不解释实现：条目截断、读不到的目录、无效目录、根数超限。
  function finderScanNotes(resp) {
    const notes = [];
    if (!resp) return notes;
    if (resp.truncated) notes.push('条目已达扫描上限，结果被截断');
    const errCount = Number(resp.errors) || 0;
    if (errCount > 0) notes.push(`${errCount} 处无法读取`);
    const droppedCount = Number(resp.droppedRoots) || 0;
    if (droppedCount > 0) notes.push(`${droppedCount} 个扫描目录无效，未扫描`);
    if (resp.rootsTruncated) notes.push('扫描目录数量超上限，部分目录未扫描');
    // N1b-01：summary.depthTruncated = 深层目录未计入体积（总量因此偏小）
    const sm = resp.data && resp.data.find ? (resp.data.find(r => r.kind === 'summary') || null) : null;
    if (sm && sm.depthTruncated === 'true') notes.push('深层目录未计入体积（已达扫描深度上限）');
    return notes;
  }

  function render(key) { RENDER_FN[key](); }

  // A3-M01：行内动作是 span，必须能 Tab 到并用 Enter/Space 触发同一 click 链。
  function onTableKeydown(e) {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const target = e.target.closest('[role="button"][tabindex="0"]');
    if (!target) return;
    e.preventDefault();
    target.click();
  }

  // 表格行内复选框点击（事件委托）+ 空页分页翻页 + 折叠栏目头 + 路径定位 + 分析器下钻/删除
  function onTableClick(e, tableId, key) {
    // C-5 分析器：目录下钻 / 行内删除（先于 reveal 判定，属性集互不相交但顺序更稳）
    const drill = e.target.closest('[data-an-drill]');
    if (drill) { anDrill(drill.dataset.anDrill); return; }
    const anDelFile = e.target.closest('[data-an-del-file]');
    if (anDelFile) { anDeleteFile(anDelFile.dataset.anDelFile); return; }
    const anDel = e.target.closest('[data-an-del]');
    if (anDel) { anDelete(anDel.dataset.anDel); return; }
    // 老旧大文件的类型过滤按钮（全部 / 安装包 / 压缩包）
    const anFilt = e.target.closest('[data-an-oldfilter]');
    if (anFilt) { anOldFilter = anFilt.dataset.anOldfilter; renderAn(); return; }
    // 空目录行内「忽略」：加入 empty-ignore 名单（重扫不再出现；可在「忽略名单」弹窗移出）
    const emptyIgnoreBtn = e.target.closest('[data-empty-ignore]');
    if (emptyIgnoreBtn) { emptyIgnore(emptyIgnoreBtn.dataset.emptyIgnore); return; }
    // 路径点击：资源管理器定位（explorer /select，复用 startup:openlocation 通道）
    const reveal = e.target.closest('[data-reveal]');
    if (reveal) {
      if (e.target.closest('[data-fcheck]')) return; // 点在复选框上不触发定位
      window.api.startup.openLocation(reveal.dataset.reveal).catch((err) => {
        window.app?.toast?.('error', '定位失败: ' + (err && err.message ? err.message : err));
      });
      return;
    }
    // 折叠栏目头（空文件/空目录手风琴，2026-09-28 五轮拍板；E-2：折叠态持久化）
    const toggle = e.target.closest('[data-empty-toggle]');
    if (toggle) {
      const pane = toggle.closest('.empty-pane');
      if (pane) {
        pane.classList.toggle('collapsed');
        const collapsed = pane.classList.contains('collapsed');
        toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        const saved = emptyCollapseState();
        if (pane.querySelector('#emptyFilesBox')) saved.files = collapsed;
        else if (pane.querySelector('#emptyDirsBox')) saved.dirs = collapsed;
        try { localStorage.setItem(EMPTY_COLLAPSE_KEY, JSON.stringify(saved)); } catch (_) { /* 存不进就算了 */ }
      }
      return;
    }
    const pg = e.target.closest('[data-pg]');
    if (pg) {
      if (pg.disabled) return;
      const [target, dir] = String(pg.dataset.pg).split(':');
      const s = st[key];
      if (key === 'empty') {
        const one = dir === 'prev' ? -1 : 1;
        if (target === 'files') s.pageF += one;
        else if (target === 'dirs') s.pageD += one;
        render(key);
      } else if (key === 'dups') {
        s.pageDup += dir === 'prev' ? -1 : 1;
        render(key);
      }
      return;
    }
    const t = e.target.closest('[data-fcheck]');
    if (!t) return;
    const id = t.dataset.fcheck;
    const idx = id.indexOf('_');
    const path = id.slice(idx + 1);
    const s = st[key];
    if (s.selected.has(path)) s.selected.delete(path); else s.selected.add(path);
    // 更新该行高亮 + 复选框
    const row = t.closest('tr');
    if (row) row.classList.toggle('finder-row-selected', s.selected.has(path));
    t.classList.toggle('checked', s.selected.has(path));
    t.setAttribute('aria-checked', s.selected.has(path) ? 'true' : 'false');
    if (key === 'dups') refreshDupSummary();
    updateAllButtons();
  }

  // 全选/勾选
  function onSelect(key) {
    const cfg = CFG[key];
    const s = st[key];
    if (key === 'dups') {
      // 「勾选重复项」只勾 candidate（角色非 kept）；0 字节等非 duplicate 项不参与本页
      s.results.forEach(r => { if (r.type === 'duplicate' && r.role !== 'kept') s.selected.add(r.path); });
    } else {
      s.results.forEach(r => s.selected.add(r.path));
    }
    render(key);
  }

  // M04：删除回执的分档消费唯一实现——受保护拒绝/文件名异常/预检跳过各有各的原因，
  // 禁止再出现「非 ok 一律报可能被占用」的第二套判据（单项出口此前没吃到这套消费，
  // 同一判据两套实现、错的正是用户最常触发的分析器行内删除）。三条删除出口共用。
  function reportDeleteOutcome(data) {
    const d = data || {};
    const busyCount = Number(d.failedBusy) || 0;
    const refusedCount = Number(d.failedRefused) || 0;
    const nameCount = Number(d.failedName) || 0;
    if (busyCount > 0) window.app?.toast?.('warning', `${busyCount} 项删除失败（可能被占用）`);
    if (refusedCount > 0) window.app?.toast?.('warning', `${refusedCount} 项未删除：位于受保护路径或为链接/junction，已按安全清单拒绝`);
    if (nameCount > 0) window.app?.toast?.('warning', `${nameCount} 项未删除：文件名无法无损处理，安全判定不可靠`);
    const skippedCount = Number(d.skipped) || 0;
    const unhandledCount = Number(d.unhandled) || 0;
    if (skippedCount > 0) {
      window.app?.toast?.('warning',
        `${skippedCount} 项已跳过（空目录复检未通过或目标已变化）`
        + (unhandledCount > 0 ? `，其中 ${unhandledCount} 项文件名无法无损处理` : ''));
    }
    // F4b-L03：后端回执里的「提交了多少、被队列上限丢掉多少」原先零消费，
    // 于是「给了 N 条、只跑了 M 条」这条账永远对不上
    const droppedCount = Number(d.droppedItems) || 0;
    if (droppedCount > 0) {
      window.app?.toast?.('warning',
        `${droppedCount} 项未进入删除队列（单次提交上限 ${FINDER_DELETE_BATCH} 项），请重新发起`);
    }
    return busyCount + refusedCount + nameCount + skippedCount + unhandledCount + droppedCount;
  }

  async function onDelete(key) {
    const cfg = CFG[key];
    const s = st[key];
    if (s.selected.size === 0 || s.deleting) return;
    const items = selectedItems(key);
    const total = s.results.filter(r => s.selected.has(r.path)).reduce((a, r) => a + (r.size || 0), 0);
    // 删除类操作：规范要求红色二次确认
    const ok = await window.app?.confirmDanger?.(
      '确认删除',
      items.length > 1
        ? `将删除选中的 ${items.length} 项，共约 ${formatSize(total)}。`
        : `将删除选中的 1 项，共约 ${formatSize(total)}。`,
      '仍然执行',
      '取消',
      '默认移入回收站（可在回收站还原）；回收站不可用的位置会保留不删除并提示失败。删除项会记录在「已删除清单」中。'
    );
    if (!ok) return;
    s.deleting = true;
    const db = document.getElementById(cfg.deleteBtn);
    // L05：span 取值判空——按钮 DOM 形状漂移时不许把删除链路整个带崩
    if (db) { db.disabled = true; const sp = db.querySelector('span'); if (sp) sp.textContent = '删除中...'; }
    setProgress(cfg, 0, '开始删除...');
    try {
      // M03：后端对单次删除批次有上限且超限静默截断——全选数万级结果时单次出口只
      // 兑现头一截，而确认文案按全量报数。前端按同一上限分批循环跑完全量，
      // 各批回执计数聚合后统一汇报。
      const data = {
        details: [], recycled: 0, totalFreed: 0, success: 0,
        failedBusy: 0, failedRefused: 0, failedName: 0, skipped: 0, unhandled: 0,
        requestedTotal: 0, droppedItems: 0
      };
      for (let i = 0; i < items.length; i += FINDER_DELETE_BATCH) {
        if (i > 0) setProgress(cfg, Math.min(99, Math.round(i / items.length * 100)), `删除中... ${i}/${items.length} 项`);
        const resp = await window.api.finder.delete(items.slice(i, i + FINDER_DELETE_BATCH));
        // 审查 FD-1（2026-09-15）：success 现表示「通道执行成功」，失败明细随 data 如实回传。
        // 仅当通道级失败（无 data）才抛错，避免把「部分失败」升级为整批错报（已删项必须照常移除）。
        if (!resp || (!resp.success && !resp.data)) throw new Error((resp && resp.message) || '删除失败');
        const d = resp.data || {};
        (d.details || []).forEach(x => data.details.push(x));
        for (const k of ['recycled', 'totalFreed', 'success', 'failedBusy', 'failedRefused', 'failedName', 'skipped', 'unhandled', 'requestedTotal', 'droppedItems']) {
          data[k] += Number(d[k]) || 0;
        }
      }
      setProgress(cfg, 100, '删除完成');
      // 从结果中移除已删除项
      const removed = new Set(data.details.filter(d => d.status === 'ok').map(d => d.path));
      if (removed.size) s.results = s.results.filter(r => !removed.has(r.path));
      removed.forEach(p => s.selected.delete(p));
      render(key);
      const recycledCount = Number(data.recycled) || 0;
      const freedText = formatSize(data.totalFreed || 0);
      const okCount = Number(data.success) || 0;
      if (okCount > 0) {
        window.app?.toast?.('success', recycledCount > 0
          ? `删除完成！${recycledCount} 项已移入回收站（共 ${freedText}，清空回收站后释放）`
          : `删除完成！共 ${freedText}`);
      }
      // R4（2026-10-15）：失败按因分档——受保护/链接拒绝与文件名异常不能并进
      // 「（可能被占用）」一句里。分档消费收口到 reportDeleteOutcome 单一实现（M04）。
      reportDeleteOutcome(data);
    } catch (e) {
      hideProgress(cfg);
      window.app?.toast?.('error', '删除失败: ' + e.message);
    } finally {
      s.deleting = false;
      if (db) { db.disabled = s.selected.size === 0; const sp = db.querySelector('span'); if (sp) sp.textContent = '删除选中'; }
      updateAllButtons();
      setTimeout(() => hideProgress(cfg), 600);
    }
  }

  // 已删除清单：查看最近删除项（含是否已进回收站），支持打开清单目录
  async function showDeleteManifest() {
    if (!window.api?.finder?.deleteManifest) {
      ds.ui.message({ type: 'warning', text: '当前环境不支持查看删除清单' });
      return;
    }
    let resp;
    try {
      resp = await window.api.finder.deleteManifest();
    } catch (e) {
      ds.ui.message({ type: 'error', text: '读取删除清单失败: ' + e.message });
      return;
    }
    if (!resp || !resp.success) {
      ds.ui.message({ type: 'error', text: (resp && resp.message) || '读取删除清单失败' });
      return;
    }
    const items = Array.isArray(resp.data?.items) ? resp.data.items : [];
    const rows = items.slice(0, 50).map(it => `
      <tr>
        <td data-tip="${esc(it.path)}">${esc(middleEllipsis(it.path, 56))}</td>
        <td class="finder-col-size">${esc(formatSize(it.size))}</td>
        <td>${ds.badgeHtml(it.recycled ? 'success' : 'warning', it.recycled ? '回收站' : '永久删除')}</td>
        <td>${esc(String(it.deletedAt || '').replace('T', ' ').slice(0, 19))}</td>
      </tr>`).join('');
    const ctrl = window.modal?.create?.({
      id: 'finderManifestModal',
      title: '已删除清单',
      width: 720,
      bodyHtml: items.length
        ? `<div class="confirm-message">最近删除的 ${items.length} 项（最多显示 50 条）。已进回收站的文件可在系统回收站中还原。</div>
           <div style="max-height:340px;overflow:auto;margin-top:10px">
             <table class="finder-table"><thead><tr><th>路径</th><th class="finder-col-size" style="width:90px">大小</th><th style="width:80px">方式</th><th style="width:150px">时间</th></tr></thead><tbody>${rows}</tbody></table>
           </div>`
        : `<div class="empty-state"><p>暂无删除记录。执行文件删除后会自动记录到本应用数据目录的 fileclean-backup\\（标准版在 %APPDATA%\\com.xiaoxu.trim，便携版在程序目录的 data 下）。</p></div>`,
      footerHtml: `
        <span class="model-picker-spacer"></span>
        <span data-manifest-dir>${ds.ui.buttonHtml({ variant: 'secondary', text: '打开清单目录' })}</span>
        <span data-manifest-close>${ds.ui.buttonHtml({ variant: 'primary', text: '关闭' })}</span>`
    });
    if (!ctrl) {
      // P2-4（2026-10-16）：modal 缺席时 create?.() 返回 undefined——静默 return 会让
      // 「查看删除清单」点了没反应；统一给提示（不改方向：清单本身是展示件）
      ds.ui.message({ type: 'error', text: '弹窗组件未就绪，请稍后重试' });
      return;
    }
    ctrl.footer.querySelector('[data-manifest-dir]').addEventListener('click', async () => {
      // 审查 v2-L8：原先 `catch (e) {}` 整条吞掉 —— 通道缺席或后端失败时用户点了
      // 「打开清单目录」毫无反应，也不知该去哪找。失败必须显式反馈。
      try {
        await window.api.finder.openBackupDir();
      } catch (e) {
        ds.ui.message({ type: 'error', text: '打开清单目录失败：' + (e && e.message ? e.message : e) });
      }
    });
    ctrl.footer.querySelector('[data-manifest-close]').addEventListener('click', () => ctrl.close());
  }

  // E-2：空页手风琴折叠态持久化（localStorage；缺省=空文件展开、空目录折叠，
  // 与 index.html 静态默认一致）。pane 是静态容器，renderEmpty 不重建，init 时应用一次即可。
  const EMPTY_COLLAPSE_KEY = 'finder-empty-collapsed-v1';
  function emptyCollapseState() {
    try { return JSON.parse(localStorage.getItem(EMPTY_COLLAPSE_KEY)) || {}; } catch (_) { return {}; }
  }
  function applyEmptyCollapse() {
    const saved = emptyCollapseState();
    const pf = document.getElementById('emptyFilesBox')?.closest('.empty-pane');
    const pd = document.getElementById('emptyDirsBox')?.closest('.empty-pane');
    if (pf) pf.classList.toggle('collapsed', saved.files === true);
    if (pd) pd.classList.toggle('collapsed', saved.dirs !== false);
  }

  function bindEvents() {
    applyEmptyCollapse();
    for (const key of Object.keys(CFG)) {
      const cfg = CFG[key];
      // L05：三个入口的 async handler 统一套 guardAsync，浮动拒绝不再静默
      document.getElementById(cfg.scanBtn)?.addEventListener('click', guardAsync('扫描', () => runScan(key)));
      document.getElementById(cfg.selectBtn)?.addEventListener('click', guardAsync('全选', () => onSelect(key)));
      document.getElementById(cfg.deleteBtn)?.addEventListener('click', guardAsync('删除选中', () => onDelete(key)));
      // 表格复选框委托 + 分页翻页 + 折叠栏目头（dups 的表名为 dupTable；empty 用自己表 id）
      document.getElementById(cfg.table)?.addEventListener('click', e => onTableClick(e, cfg.table, key));
      document.getElementById(cfg.table)?.addEventListener('keydown', onTableKeydown);
      // P3-1（可达性）：表格勾选框键盘激活（Space/Enter ⇒ 合成 click 走同一 onTableClick）
      window.ds?.bindCheckboxKeys?.(document.getElementById(cfg.table), '[data-fcheck]');
      // 盘符点选器（empty/an）：委托点击 + 拉取盘符渲染（默认全选）
      if (cfg.drivesEl) {
        document.getElementById(cfg.drivesEl)?.addEventListener('click', onDriveClick);
document.getElementById(cfg.drivesEl)?.addEventListener('keydown', onDriveClick);
        initDrivePicker(key);
      }
    }
    // C-5 分析器：自有扫描/直达/面包屑导航
    document.getElementById('anBtnScan')?.addEventListener('click', startAnalyzeRoots);
    document.getElementById('anBtnAppData')?.addEventListener('click', anAppData);
    document.getElementById('anBreadcrumb')?.addEventListener('click', (e) => {
      const goto_ = e.target.closest('[data-an-goto]');
      if (goto_) { anGoto(Number(goto_.dataset.anGoto)); return; }
      if (e.target.closest('[data-an-up]')) anUp();
    });
    document.getElementById('anBreadcrumb')?.addEventListener('keydown', onTableKeydown);
    // M6 Treemap：格子挂在 #anTreemapSection，而 `data-an-drill` 的委托只绑在表格 `#anTable` 上
    // ⇒ 只加容器不加监听的话，格子看着能点（cursor:pointer）事件却没人接（2026-09-29 目检就是这个）。
    // 键盘同理：Enter/Space 要等价于点击，否则这一层交互键盘到不了。
    const anTmEl = document.getElementById('anTreemapSection');
    anTmEl?.addEventListener('click', (e) => {
      const cell = e.target.closest('[data-an-drill]');
      if (cell) anDrill(cell.dataset.anDrill);
    });
    anTmEl?.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const cell = e.target.closest('[data-an-drill]');
      if (!cell) return;
      e.preventDefault(); // 空格默认会滚页
      anDrill(cell.dataset.anDrill);
    });
    // 已删除清单入口（三个子页工具栏共用 data 属性委托）
    document.querySelectorAll('[data-finder-manifest]').forEach(btn => {
      btn.addEventListener('click', showDeleteManifest);
    });
    // 空目录「忽略名单」管理弹窗入口（任务四，2026-10-06）
    document.getElementById('emptyBtnIgnoreList')?.addEventListener('click', openIgnoreList);
    if (window.api?.finder?.onProgress && !subscribed) {
      subscribed = true;
      window.app?.trackSubscription?.(window.api.finder.onProgress(onProgress));
    }
  }

  function ensureInit() {
    if (inited) return;
    inited = true;
    bindEvents();
  }

  window.finder = { ensureInit };

  // 首帧后自动初始化（若 app.js 未触发，兜底）
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', ensureInit);
  } else {
    ensureInit();
  }
})();
