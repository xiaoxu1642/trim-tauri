// fontmanager.js - 设置 → 字体选择 应用内弹窗
// 复用「安装路径绑定」的 usage-backdrop > usage-modal 弹窗样式。
// 能力：5 款系统字体识别（缺失置灰）+ 导入 1 款外部字体；出厂默认系统字体微软雅黑
// （2026-09-28 八轮拍板改默认。内嵌 MiSans 已于 2026-10-14 整链移除：单文件 20,093,424 B、
// 占 src/assets 的 92.94% 与安装包约六成，而它那时起就只是设置页的一个可选项）；
// 字重滑块（100-1000）与字号滑块（12-24px）全局生效，
// 经 --app-font-family / --font-weight-scale / --font-size-scale 三个 CSS 变量驱动全部界面文本。
// 配置持久化到 settings.json 的 font 字段，应用重启后自动恢复。
(function () {
  'use strict';

  const SIZE_BASE = 16;   // 字号缩放基准（默认 16px → scale = 1）
  const WEIGHT_BASE = 400; // 字重缩放基准（默认 400 → scale = 1）
  const IMPORTED_STYLE_ID = 'importedFontFace';

  let modal = null;      // { backdrop, select, weightInput, sizeInput, preview, weightVal, sizeVal, tip }
  let fontList = [];
  let settings = { family: '微软雅黑', weight: 400, size: 16 };
  let appliedSettings = { ...settings };
  let importedFamily = '';

  function escapeHtml(text) { return window.ds.esc(text); }

  // ---------- 导入字体的动态 @font-face（单字体约束：同一时刻仅一条规则） ----------
  function injectImportedFace(family, url) {
    document.getElementById(IMPORTED_STYLE_ID)?.remove();
    importedFamily = '';
    if (!family || !url) return;
    const style = document.createElement('style');
    style.id = IMPORTED_STYLE_ID;
    // CSS 串里绝不裸插值：副本路径含应用数据目录（其中有用户名段），用户名里的单引号会
    // 提前终结 url('…') ⇒ 整条 @font-face 解析失败，用户「导入字体」后界面毫无变化也毫无报错。
    // JSON.stringify 只产出双引号串并转义引号/反斜杠/控制符，同时保住含引号的合法路径。
    style.textContent = '@font-face { font-family: ' + JSON.stringify(String(family))
      + '; src: url(' + JSON.stringify(String(url)) + '); font-display: swap; }';
    document.head.appendChild(style);
    importedFamily = family;
  }

  // ---------- 全局应用（三个 CSS 变量驱动 main.css 内全部 calc 字号 / 字重） ----------
  function stackFor(family) {
    const found = fontList.find(f => f.family === family && f.available);
    return found ? found.cssStack : "'微软雅黑', 'Microsoft YaHei', 'Segoe UI', sans-serif";
  }

  function applyToRoot() {
    const root = document.documentElement;
    root.style.setProperty('--app-font-family', stackFor(settings.family));
    root.style.setProperty('--font-size-scale', String(settings.size / SIZE_BASE));
    root.style.setProperty('--font-weight-scale', String(settings.weight / WEIGHT_BASE));
  }

  function weightPercent(w) {
    return `${Math.round(w / 10)}%`;
  }

  // ---------- 弹窗渲染 ----------
  function renderSelect() {
    if (!modal) return;
    const sel = modal.select;
    sel.innerHTML = fontList.map(f => {
      const label = f.imported ? `${f.family}（已导入）` : f.builtin ? `${f.family}（内嵌）` : f.family;
      const selected = f.family === settings.family ? ' selected' : '';
      const disabled = f.available ? '' : ' disabled';
      return `<option value="${escapeHtml(f.family)}"${selected}${disabled}>${escapeHtml(label)}${f.available ? '' : '（未安装）'}</option>`;
    }).join('');
  }

  function renderPreview() {
    if (!modal) return;
    const stack = stackFor(settings.family);
    modal.preview.style.fontFamily = stack;
    modal.preview.style.fontWeight = String(settings.weight);
    modal.preview.style.fontSize = `${settings.size}px`;
    modal.weightVal.textContent = `${settings.weight} · ${weightPercent(settings.weight)}`;
    modal.sizeVal.textContent = `${settings.size}px`;
    const meta = fontList.find(f => f.family === settings.family);
    modal.tip.textContent = meta
      ? `当前：${meta.family}${meta.imported ? '（已导入）' : ''} · 字重 ${settings.weight}（${weightPercent(settings.weight)}）· 字号 ${settings.size}px`
      : `当前：${settings.family}`;
    // M-9（2026-10-03 L3）：原生 title 延迟约 1s、样式不受 ds.css 控制、键盘不可达。
    // data-tip 由 ds.js 委托在 pointerover/focusin 时即时显示，键盘聚焦也看得到。
    modal.weightInput.setAttribute('data-tip', '系统字体受自身字重限制，滑块按最接近的可用字重渲染');
  }

  function refreshDeleteBtn() {
    if (!modal) return;
    const has = fontList.some(f => f.imported);
    modal.delBtn.disabled = !has;
    // M-9：同上，改用 data-tip（ds.js 委托实时读属性，动态文案照样即时显示）
    modal.delBtn.setAttribute('data-tip', has
      ? `删除已导入字体「${importedFamily}」（本地副本一并删除，不影响原始文件）`
      : '当前没有已导入的字体');
  }

  // 约束：拖动（input）只动预览区、不写根变量也不落盘（否则一次拖动 = N 次 settings.json 写）；
  // 全局生效与持久化的唯一出口是「应用」按钮。
  function bindEvents() {
    if (!modal) return;
    modal.select.addEventListener('change', () => {
      settings.family = modal.select.value;
      renderPreview();
    });
    // 拖动过程（input）仅实时预览（不写根变量，不落盘）
    modal.weightInput.addEventListener('input', () => {
      settings.weight = Math.min(1000, Math.max(100, Number(modal.weightInput.value) || WEIGHT_BASE));
      renderPreview();
    });
    modal.sizeInput.addEventListener('input', () => {
      settings.size = Math.min(24, Math.max(12, Number(modal.sizeInput.value) || SIZE_BASE));
      renderPreview();
    });
    // 「应用」按钮：把预览值真正应用到整体界面（写根变量）并保存，弹窗保持打开
    modal.applyBtn.addEventListener('click', async () => {
      settings.family = modal.select.value;
      settings.weight = Math.min(1000, Math.max(100, Number(modal.weightInput.value) || WEIGHT_BASE));
      settings.size = Math.min(24, Math.max(12, Number(modal.sizeInput.value) || SIZE_BASE));
      // P1-7（F4c-M01）：IPC reject 必须有出口；F4c-M04：失败只出失败提示，成功提示不许在其后出现
      try {
        await saveConfig();
        applyToRoot();
        ds.ui.message({ type: 'success', text: `已应用：${settings.family} · 字重 ${settings.weight} · 字号 ${settings.size}px` });
      } catch (e) {
        settings = { ...appliedSettings };
        modal.select.value = settings.family;
        modal.weightInput.value = String(settings.weight);
        modal.sizeInput.value = String(settings.size);
        applyToRoot();
        renderSelect();
        renderPreview();
        ds.ui.message({ type: 'error', text: '应用失败：字体配置未保存，重启后会恢复原设置（'
          + ((e && e.message) || e) + '）' });
      }
    });
    // 「恢复默认」：把预览区和设置都改回默认（尚未全局应用，需再点「应用」）
    modal.resetBtn.addEventListener('click', () => {
      settings = { family: '微软雅黑', weight: WEIGHT_BASE, size: SIZE_BASE };
      modal.weightInput.value = String(WEIGHT_BASE);
      modal.sizeInput.value = String(SIZE_BASE);
      renderSelect();
      renderPreview();
      ds.ui.message({ type: 'info', text: '已重置为默认：微软雅黑 · 400 字重 · 16px，点击「应用」生效' });
    });
    modal.importBtn.addEventListener('click', async () => {
      if (!window.api?.fonts?.importFont) { ds.ui.message({ type: 'warning', text: '当前环境不支持导入字体' }); return; }
      modal.importBtn.disabled = true;
      try {
        const resp = await window.api.fonts.importFont();
        if (resp && resp.success) {
          await load(true);
          // 导入后仅选中并进入预览，不自动全局应用（用户需点「应用」）
          settings.family = resp.data.family;
          renderSelect();
          renderPreview();
          refreshDeleteBtn();
          ds.ui.message({ type: 'success', text: `已导入字体「${resp.data.family}」，预览下方效果，点击「应用」生效` });
        } else if (resp && resp.canceled) {
          // 用户取消选择，不做任何处理
        } else {
          ds.ui.message({ type: 'error', text: (resp && resp.message) || '导入字体失败' });
        }
      } catch (e) {
        ds.ui.message({ type: 'error', text: `导入字体异常：${e.message}` });
      } finally {
        modal.importBtn.disabled = false;
      }
    });
    modal.delBtn.addEventListener('click', async () => {
      if (!window.api?.fonts?.removeImported) { ds.ui.message({ type: 'warning', text: '当前环境不支持删除字体' }); return; }
      if (!fontList.some(f => f.imported)) return;
      // 审查 v2-M2：原先用原生 window.confirm，绕过统一危险确认（红色样式 + 默认焦点在取消）。
      // 注意 confirmDanger 的签名是 (title, message, confirmText, cancelText, dangerHint)，
      // **不是**对象 + onOk —— 按对象写法会把对象当成 title 且回调永不执行。
      let ok;
      try {
        ok = await window.app?.confirmDanger?.(
          '删除已导入字体',
          `确定删除已导入字体「${importedFamily}」吗？本地副本将一并删除（不影响原始文件），界面将回退到默认系统字体（微软雅黑）。`,
          '仍然执行',
          '取消',
          '删除后无法从应用内恢复该字体副本。'
        );
      } catch (e) {
        ds.ui.message({ type: 'error', text: '确认操作失败：' + ((e && e.message) || e) });
        return;
      }
      if (!ok) return;
      try {
        const resp = await window.api.fonts.removeImported();
        if (resp && resp.success) {
          // 先取值再清理：injectImportedFace('','') 会把 importedFamily 归零，
          // 在它之后比较就等于「当前字体永远不是被删那个」，回退只剩兜底条件——
          // 副本与清单里另一项同名时，删完界面仍指向已删除的副本 URL。
          const removedFamily = importedFamily;
          injectImportedFace('', '');
          await load(true);
          if (settings.family === removedFamily || !fontList.some(f => f.family === settings.family)) {
            settings.family = '微软雅黑';
          }
          applyToRoot();
          renderSelect();
          renderPreview();
          refreshDeleteBtn();
          // F4c-M04：saveConfig 已改成只上抛 —— 本路径必须自己收口并保持提示先后次序：
          // 先落盘、再决定发哪条提示，不能让「已删除」的成功提示压在写盘失败之上。
          try {
            await saveConfig();
            ds.ui.message({ type: 'success', text: '已删除导入字体' });
          } catch (e) {
            ds.ui.message({ type: 'warning', text: '已删除导入字体，但回退的字体配置未保存，重启后可能仍指向该字体（'
              + ((e && e.message) || e) + '）' });
          }
        } else {
          ds.ui.message({ type: 'error', text: (resp && resp.message) || '删除导入字体失败' });
        }
      } catch (e) {
        ds.ui.message({ type: 'error', text: `删除字体异常：${e.message}` });
      }
    });
  }

  // F4c-M04：只上抛、不在这里 toast，也不吞错 —— 旧实现把 reject 吃成一句 toast 后正常 resolve，
  // 于是「应用」的 try/catch 永不触发、失败后照样发「已应用」，且成功提示压在失败提示之上。
  // 文案与后续动作由调用点决定（删除路径另有自己的失败出口）。
  async function saveConfig() {
    if (!window.api?.fonts?.saveConfig) throw new Error('本地接口未就绪');
    const next = { ...settings };
    const resp = await window.api.fonts.saveConfig(next);
    if (!resp || resp.success !== true) {
      throw new Error((resp && resp.message) || '字体配置写入失败');
    }
    appliedSettings = { ...next };
  }

  // ---------- 数据加载（open 时静默刷新；startup 时仅恢复应用） ----------
  async function load(silent) {
    try {
      const resp = await window.api.fonts.list();
      // A1-L04：success:false 既不是空列表也不是异常——旧实现直接跳过 if，
      // 界面沿用旧/空列表且无提示。这里显式失败并说明原因。
      if (!resp || resp.success === false) {
        const msg = (resp && resp.message) || '读取字体配置失败';
        window.app?.log?.('warn', `字体配置读取失败：${msg}`);
        if (!silent) {
          ds.ui.message({ type: 'error', text: msg });
          if (modal?.tip) modal.tip.textContent = msg;
        }
        return;
      }
      if (resp.data) {
        fontList = resp.data.list || [];
        settings = { ...settings, ...resp.data.settings };
        appliedSettings = { ...settings };
        const imported = resp.data.imported;
        const importedEntry = fontList.find(f => f.imported);
        if (importedEntry && importedEntry.copyUrl) {
          // Tauri 下 copyUrl 的 file:/// 跨不到（页源是 http://tauri.localhost），
          // 改用原始 copyPath 经桥接层生成 asset URL；无桥接（Electron 轨）时沿用 copyUrl。
          const url = (window.api?.pathToUrl && importedEntry.copyPath)
            ? window.api.pathToUrl(importedEntry.copyPath)
            : importedEntry.copyUrl;
          injectImportedFace(importedEntry.family, url);
        } else if (!imported) {
          injectImportedFace('', '');
        }
      }
    } catch (e) {
      if (!silent) ds.ui.message({ type: 'error', text: '读取字体配置失败' });
      return;
    }
    if (modal) {
      modal.weightInput.value = String(settings.weight);
      modal.sizeInput.value = String(settings.size);
      renderSelect();
      renderPreview();
      refreshDeleteBtn();
    }
  }

  // 应用启动时恢复已保存的字体设置（不弹窗）
  async function restore() {
    if (!window.api?.fonts?.list) return;
    try {
      await load(true);
      applyToRoot();
    } catch (e) {
      window.app?.log?.('error', `字体恢复失败，已用默认字体：${(e && e.message) || e}`);
      ds.ui.message({ type: 'error', text: '字体恢复失败，已用默认字体' });
    }
  }

  function close() {
    // v3.2.0：骨架由 modal.js 工厂创建，close 即销毁（Esc/遮罩由工厂接管）
    if (modal) { modal.ctrl.close(); modal = null; }
  }

  async function open() {
    close();
    // v3.2.0 弹窗统一批次：骨架改由 modal.js 工厂生成
    const ctrl = window.modal.create({
      id: 'fontModalBackdrop',
      title: '字体选择',
      backdropClass: 'font-modal-backdrop',
      modalClass: 'font-modal',
      bodyClass: 'fm-body',
      bodyHtml: `
          <div class="fm-field">
            <span class="fm-field-label" data-tip="选择应用界面显示字体，支持系统字体与自定义导入字体。字重滑块调节字体粗细（100-1000，可变字体支持无级连续调节），字号滑块（12-24px）在所有字体通用。调整仅实时预览于下方「字体预览」，点击右下角「应用」后才会应用到整体界面">界面字体</span>
            <div class="fm-field-main">
              <div class="fm-row">
                <select class="field-input" data-role="select" aria-label="选择界面字体"></select>
                <button class="btn btn-secondary btn-small" data-role="importBtn" type="button" data-tip="导入 1 款外部字体文件（.ttf / .otf / .woff / .woff2），将替换当前已导入字体">导入字体</button>
                <button class="btn btn-secondary btn-small" data-role="delBtn" type="button" data-tip="删除导入字体">删除导入字体</button>
              </div>
              <span class="fm-field-tip" data-role="tip">正在读取字体配置…</span>
            </div>
          </div>
          <div class="fm-field">
            <span class="fm-field-label" data-tip="基准 400 · 范围 100-1000 · 显示当前粗细百分比（400 = 40%）">字重</span>
            <div class="fm-field-main">
              <div class="fm-slider-row">
                <input type="range" data-role="weightInput" min="100" max="1000" step="10" value="400" aria-label="界面字重" />
                <span class="fm-slider-val" data-role="weightVal">400 · 40%</span>
              </div>
            </div>
          </div>
          <div class="fm-field">
            <span class="fm-field-label" data-tip="范围 12px-24px · 对所有字体全局生效（基准 16px）">字号</span>
            <div class="fm-field-main">
              <div class="fm-slider-row">
                <input type="range" data-role="sizeInput" min="12" max="24" step="1" value="16" aria-label="界面字号" />
                <span class="fm-slider-val" data-role="sizeVal">16px</span>
              </div>
            </div>
          </div>
          <div class="fm-preview" data-role="previewBox">
            <div class="fm-preview-title">字体预览</div>
            <div class="fm-preview-text" data-role="preview">永和九年，岁在癸丑，暮春之初，会于会稽山阴之兰亭。The quick brown fox jumps over the lazy dog. 0123456789</div>
          </div>`,
      footerClass: 'pw-footer',
      footerHtml: `
          <span class="pw-last-scan" data-tip="配置保存在本机的应用数据目录内"></span>
          <span class="model-picker-spacer"></span>
          <button class="btn btn-secondary" data-role="resetBtn" type="button">恢复默认</button>
          <button class="btn btn-primary" data-role="applyBtn" type="button">应用</button>`,
      onClose() { modal = null; }
    });
    modal = {
      ctrl,
      backdrop: ctrl.backdrop,
      select: ctrl.body.querySelector('[data-role="select"]'),
      weightInput: ctrl.body.querySelector('[data-role="weightInput"]'),
      sizeInput: ctrl.body.querySelector('[data-role="sizeInput"]'),
      weightVal: ctrl.body.querySelector('[data-role="weightVal"]'),
      sizeVal: ctrl.body.querySelector('[data-role="sizeVal"]'),
      preview: ctrl.body.querySelector('[data-role="preview"]'),
      tip: ctrl.body.querySelector('[data-role="tip"]'),
      importBtn: ctrl.body.querySelector('[data-role="importBtn"]'),
      delBtn: ctrl.body.querySelector('[data-role="delBtn"]'),
      resetBtn: ctrl.footer.querySelector('[data-role="resetBtn"]'),
      applyBtn: ctrl.footer.querySelector('[data-role="applyBtn"]')
    };

    bindEvents();
    await load(false);
    renderSelect();
    renderPreview();
    refreshDeleteBtn();
  }

  window.fontmanager = { open, restore };
})();
