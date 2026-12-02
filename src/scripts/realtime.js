// realtime.js - 实时网速监控模块
// 常驻监控本机网卡上行/下行流量与丢包率，Canvas 双曲线走势图
(function () {
  'use strict';

  // ===== 预留配置项 =====
  const STORAGE_KEY = 'trim-realtime';   // localStorage 键
  const POLL_INTERVAL = 1500;                // 流量采样轮询间隔(ms)，可调
  const LOSS_INTERVAL = 5000;                // 丢包检测轮询间隔(ms)，可调
  const MAX_POINTS = 60;                     // 图表保留最大数据点数（时间窗口）
  // M2（v3.6.5）M2-2：记录模式采样数组的截断上限（保留最新 N 点，丢弃最老）。
  // 原实现只 push 不裁剪：长时间挂机记录时 recordSamples 会无上限增长（每点一个
  // {t,up,down} 对象，1.5s 一点，挂机一天即数万点常驻内存），且停止记录时对整数组做
  // Math.max(...samples.map(...)) 展开，点数过多会直接抛「Maximum call stack size exceeded」。
  // 7200 点 ≈ 3 小时 @1.5s，覆盖任何真实测速/观测场景，同时把展开量压在调用栈安全区内。
  const MAX_RECORD_POINTS = 7200;
  // v2-L4P-36（F-5）：记录时长强制收口。MAX_RECORD_POINTS 只保证内存与栈安全，
  // 记录动作本身还该有时间上界（7200 点 × 1.5s ≈ 3 小时），到点自动生成报告，
  // 不允许用户忘关记录让会话无限拉长。
  const MAX_RECORDING_MS = MAX_RECORD_POINTS * 1500;
  // F4b-L07：绘图区左右内边距。绘制与悬浮映射必须共用同一组值，
  // 否则竖线/读数会按整幅宽换算，左右边缘各偏一个 padding。
  const CHART_PAD_L = 56;
  const CHART_PAD_R = 12;

  const $ = id => document.getElementById(id);

  // 复核 N3（测速，2026-09-16）：resize 监听改为具名函数。
  // 原匿名监听在 init 注册后永不解绑，页面多次切入/切出会堆叠监听器（每个闭包持有
  // canvas/state，内存泄漏 + 重复绘制）。
  function onWindowResize() { if (state.running) draw(); }
  // M2（v3.6.5）M2-1：绑定/解绑成对。resize 只在采集运行期间有意义（onWindowResize 内部
  // 也以 state.running 为门），故与 start/stop 同生命周期——离开网络测速页即解绑，
  // 不再常驻整个窗口生命周期。
  let resizeBound = false;
  function bindResize() {
    if (resizeBound) return;
    resizeBound = true;
    window.addEventListener('resize', onWindowResize);
  }
  function unbindResize() {
    if (!resizeBound) return;
    resizeBound = false;
    window.removeEventListener('resize', onWindowResize);
  }

  const state = {
    adapter: '',          // 选中网卡名（空 = 所有活动网卡聚合）
    paused: false,        // 是否暂停采集
    adapters: [],         // 本机网卡列表
    adaptersError: '',    // 网卡枚举失败原因（区分「枚举失败」与「确无网卡」）
    adaptersBusy: false,  // 网卡枚举在途闸门（见 loadAdapters 的 F4b-K03 注释）
    up: 0,                // 当前上传 B/s
    down: 0,              // 当前下载 B/s
    loss: { lossRate: 0, sent: 0, received: 0, latencyMs: 0, gateway: '' },
    history: [],          // [{ t, up, down }]
    running: false,
    sampleTimer: null,
    lossTimer: null,
    // 性能 v3 ④：两条轮询各自的在途位。realtime_sample / realtime_loss 是**两个不同**
    // 的后端请求（1500ms / 5000ms），必须分别设位——共用一个 busy 会让丢包检测在
    // 采样在途时整拍被吞掉（反之亦然），那是把两条独立的链强行串成一条。
    sampleBusy: false,
    lossBusy: false,
    mockT: 0,
    lastErrAt: 0,         // 采集失败节流时间戳
    lossErrAt: 0,         // 丢包检测失败节流时间戳（L09：静默≠正常，失败要留痕）
    elevationAsked: false, // 是否已提示过提权
    recording: false,     // 是否正在记录网速数据
    recordStart: 0,       // 本次记录开始时间戳
    recordSamples: []     // 本次记录采样 [{ t, up, down }]（上限 MAX_RECORD_POINTS，超出丢最老）
  };

  // ===== 持久化 =====
  function loadStored() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const obj = JSON.parse(raw);
        if (obj && typeof obj === 'object') {
          if (typeof obj.adapter === 'string') state.adapter = obj.adapter;
          if (typeof obj.paused === 'boolean') state.paused = obj.paused;
        }
      }
    } catch (e) { window.app?.log?.('warn', '读取网络适配器本地偏好失败，已用默认值: ' + ((e && e.message) || e)); }
  }
  function saveStored() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ adapter: state.adapter, paused: state.paused }));
    } catch (e) { window.app?.log?.('warn', '保存网络适配器本地偏好失败: ' + ((e && e.message) || e)); }
  }

  // ===== 工具 =====
  // v6-K14：速率显示走 ds.fmtRate（唯一真源）——此前本地四档实现与 netspeed 的
  // 三档、updater 的 fmtBytes+'/s' 三份口径并存，同一网速在不同页面显示位数不同。
  function formatSpeed(bps) { return window.ds.fmtRate(bps); }

  // 丢包风险等级（复用 绿/黄/红 三色规范）
  function lossRisk(rate) {
    if (!isFinite(rate) || rate <= 0) return { cls: 'low', text: '正常' };
    if (rate < 2) return { cls: 'medium', text: '轻微丢包' };
    return { cls: 'high', text: '严重丢包' };
  }

  function cssVar(name, fallback) {
    try {
      const v = getComputedStyle(document.body).getPropertyValue(name).trim();
      return v || fallback;
    } catch (e) { return fallback; }
  }

  // hex → rgba 填充色（用于曲线下方渐变，跟随强调色）
  function hexToFill(hex, alpha) {
    const m = /^#?([0-9a-f]{6})$/i.exec(String(hex || '').trim());
    if (!m) return hex;
    const n = parseInt(m[1], 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${alpha})`;
  }

  // ===== 指标卡渲染 =====
  function renderMetrics() {
    const down = $('realtimeDown');
    const up = $('realtimeUp');
    const loss = $('realtimeLoss');
    const risk = $('realtimeLossRisk');
    if (down) down.textContent = formatSpeed(state.down);
    if (up) up.textContent = formatSpeed(state.up);
    // 无默认网关（后端 lossRate=null）表示「测不了」，不是 0% 也不是 100%：
    // 显示 `--` 并收起风险徽标，与下方详情文案保持一致。
    const lr = state.loss.lossRate;
    const lossKnown = lr != null && isFinite(lr) && !!state.loss.gateway;
    if (loss) loss.textContent = lossKnown ? lr.toFixed(1) + '%' : '--';
    if (risk) {
      if (lossKnown) {
        const r = lossRisk(lr);
        risk.className = 'category-risk ' + r.cls;
        risk.textContent = r.text;
        risk.style.display = '';
      } else {
        risk.className = 'category-risk';
        risk.textContent = '';
        risk.style.display = 'none';
      }
    }
    const detail = $('realtimeLossDetail');
    if (detail) {
      const g = state.loss;
      if (g.gateway) {
        detail.textContent = `网关 ${g.gateway} · 已收 ${g.received}/${g.sent} · 延迟 ${g.latencyMs} ms`;
      } else {
        detail.textContent = '未获取到默认网关，暂无法检测丢包';
      }
    }
  }

  // ===== 网卡枚举 =====
  // F4b-K03：start() 里的网卡枚举没有在途位 —— 快速切页（进本页→离开→再进本页）
  // 会在上一次枚举还在途时再发一次 realtime.adapters，两次并发 + 两次整写。
  // adaptersBusy 在途位：进入即置、finally 复位（在途期间的重复调用直接丢弃）。
  async function loadAdapters() {
    if (state.adaptersBusy) return;
    const sel = $('realtimeAdapter');
    if (!sel) return;
    state.adaptersBusy = true;
    try {
      if (window.api?.realtime) {
        try {
          const resp = await window.api.realtime.adapters();
          if (resp && resp.success && Array.isArray(resp.adapters)) {
            state.adapters = resp.adapters;
            state.adaptersError = '';
          } else {
            state.adapters = [];
            state.adaptersError = (resp && resp.message) || '网卡枚举无有效回执';
          }
        } catch (e) {
          state.adapters = [];
          state.adaptersError = (e && e.message) || String(e);
        }
      } else {
        // 预览模式模拟网卡
        state.adapters = [
          { name: 'Realtek PCIe GbE Family Controller', connectionName: '以太网', description: 'Realtek PCIe GbE Family Controller', status: 'Up', mac: 'AA:BB:CC:DD:EE:01', linkSpeed: '1000000000' },
          { name: 'Intel(R) Wi-Fi 6 AX200', connectionName: 'WLAN', description: 'Intel(R) Wi-Fi 6 AX200', status: 'Up', mac: 'AA:BB:CC:DD:EE:02', linkSpeed: '866700000' }
        ];
        state.adaptersError = '';
      }
      // A1-01：失败不能再折成空列表静默——留日志与 toast，下拉框同时保留错误态
      if (state.adaptersError) {
        window.app?.log?.('warn', '网卡枚举失败: ' + state.adaptersError);
        window.app?.toast?.('error', '网卡枚举失败：' + state.adaptersError);
      }
      renderAdapterSelect();
    } finally {
      state.adaptersBusy = false;
    }
  }

  function renderAdapterSelect() {
    const sel = $('realtimeAdapter');
    if (!sel) return;
    const prev = sel.value || state.adapter;
    const options = ['<option value="">所有活动网卡（聚合）</option>'];
    if (state.adaptersError) {
      options.push(`<option value="__adapter_error__" disabled>网卡枚举失败，仅监控聚合流量</option>`);
    } else if (!state.adapters.length) {
      options.push('<option value="__adapter_empty__" disabled>未检测到可用网卡</option>');
    }
    state.adapters.forEach(a => {
      const label = a.connectionName ? `${a.connectionName}（${a.name}）` : a.name;
      const statusMark = a.status === 'Up' ? '' : '（未连接）';
      options.push(`<option value="${escapeAttr(a.name)}">${escapeHtml(label)}${escapeHtml(statusMark)}</option>`);
    });
    sel.innerHTML = options.join('');
    // AGENTS §2：提示一律走 data-tip，不写原生 title
    if (state.adaptersError) {
      sel.dataset.tip = '网卡枚举失败：' + state.adaptersError;
    } else {
      delete sel.dataset.tip;
    }
    // 恢复选中：保存的网卡仍存在则保留，否则回退聚合
    const names = state.adapters.map(a => a.name);
    sel.value = names.includes(prev) ? prev : '';
    state.adapter = sel.value;
  }

  function escapeHtml(s) { return window.ds.esc(s); }
  function escapeAttr(s) { return window.ds.escAttr(s); }

  // 名称归一化：忽略大小写与空白/下划线/连字符差异，提升跨机器网卡名匹配鲁棒性
  function norm(s) {
    return String(s == null ? '' : s).toLowerCase().replace(/\s+/g, '').replace(/[_\-]/g, '');
  }

  // ===== 采样 =====
  // 性能 v3 ④：在途闸门。realtime_sample 一旦慢于 POLL_INTERVAL(1500ms)，setInterval 会把
  // 未完成的调用一层层叠上去，每叠一份多一次后端采样 + 多一次 DOM 写（renderMetrics
  // 与整张 canvas 的 draw）。busy 由 try/finally 复位——catch 里的 return 与「基线窗口
  // 无差值数据」的提前 return 都会走到 finally，抛错路径不会把闸门焊死。
  async function tick() {
    if (state.paused || state.sampleBusy) return;
    state.sampleBusy = true;
    try {
      await sampleOnce();
    } catch (e) {
      // A2-L05：raw tick 的 await 失败不能再变成浮动拒绝——setInterval 不接
      // Promise，拒绝会直接进全局兜底且轮询本身没人知道。记日志、保留定时器。
      window.app?.log?.('warn', '实时采样异常（轮询继续）: ' + ((e && e.message) || e));
    } finally {
      state.sampleBusy = false;
    }
  }

  async function sampleOnce() {
    if (state.paused) return;
    let up = 0, down = 0;
    if (window.api?.realtime) {
      try {
        const resp = await window.api.realtime.sample();
        if (!resp || !resp.success) throw new Error(resp?.message || '采样失败');
        const list = resp.adapters || [];
        // 流式采样器基线窗口（约 1 秒）内无差值数据：跳过本拍，等待真实速率
        if (!list.length && !resp.t) return;
        if (state.adapter) {
          // 选中的可能为 name 或 connectionName（不同 Windows 计数器命名空间差异），双字段容错匹配
          const sel = state.adapters.find(a => norm(a.name) === norm(state.adapter));
          const accept = sel
            ? [norm(sel.name), norm(sel.connectionName)].filter(Boolean)
            : [norm(state.adapter)];
          const hit = list.find(a => accept.includes(norm(a.name)));
          if (hit) { up = hit.up || 0; down = hit.down || 0; }
          else {
            // F4b-L07：取不到该卡的计数器时不能一边显示卡名、一边展示聚合值。
            // 回落聚合的同时把下拉切回「所有活动网卡（聚合）」，选择与数字重新同源。
            up = sum(list, 'up'); down = sum(list, 'down');
            state.adapter = '';
            saveStored();
            const adapterSel = $('realtimeAdapter');
            if (adapterSel) adapterSel.value = '';
          }
        } else {
          up = sum(list, 'up'); down = sum(list, 'down');
        }
      } catch (e) {
        handleSampleError(e);
        return;
      }
    } else {
      // 预览模式模拟流量
      state.mockT += POLL_INTERVAL / 1000;
      const phase = state.mockT * 0.6;
      down = (1.4 + Math.sin(phase) * 0.8 + Math.random() * 0.5) * 1048576;
      up = (0.5 + Math.sin(phase * 1.7 + 1) * 0.25 + Math.random() * 0.3) * 1048576;
      down = Math.max(0, down); up = Math.max(0, up);
    }
    state.up = up; state.down = down;
    // A2-L05：pushPoint / renderMetrics / draw 原先在 inner try 之外，采样成功后
    // 任一渲染步骤抛错都会穿过 tick 的 finally 变成浮动拒绝。这里单独收口。
    try {
      pushPoint(up, down);
      renderMetrics();
      draw();
    } catch (e) {
      window.app?.log?.('warn', '实时采样渲染异常: ' + ((e && e.message) || e));
    }
  }

  function sum(list, key) {
    return (list || []).reduce((acc, a) => acc + (Number(a[key]) || 0), 0);
  }

  function handleSampleError(err) {
    const now = Date.now();
    // 节流：10 秒内只提示一次，避免刷屏
    if (now - state.lastErrAt > 10000) {
      state.lastErrAt = now;
      window.app?.toast('error', '实时网速采集失败：' + (err?.message || err));
      // 非管理员运行时，采集失败提示提权（仅提示一次）
      if (!state.elevationAsked && window.app?.getState?.()?.isAdmin === false) {
        state.elevationAsked = true;
        setTimeout(() => {
          window.app?.requestElevation?.('实时网速采集失败，可能需要管理员权限。');
        }, 800);
      }
    }
  }

  // ===== 丢包检测 =====
  // 性能 v3 ④：同上，但用的是**独立的** lossBusy（LOSS_INTERVAL 5000ms，与采样是两条
  // 不同请求）；共用一个 busy 会让慢的那条把另一条整拍吞掉。
  async function tickLoss() {
    if (state.paused || state.lossBusy) return;
    state.lossBusy = true;
    try {
      await lossOnce();
    } catch (e) {
      window.app?.log?.('warn', '丢包轮询异常（轮询继续）: ' + ((e && e.message) || e));
    } finally {
      state.lossBusy = false;
    }
  }

  async function lossOnce() {
    if (state.paused) return;
    if (window.api?.realtime) {
      try {
        const resp = await window.api.realtime.loss();
        if (resp && resp.success) {
          state.loss = {
            lossRate: resp.lossRate == null ? null : (Number(resp.lossRate) || 0),
            sent: Number(resp.sent) || 0,
            received: Number(resp.received) || 0,
            latencyMs: Number(resp.latencyMs) || 0,
            gateway: resp.gateway || ''
          };
        } else {
          // 后端把「读不出」当 Ok({success:false}) 返回，不进 catch ⇒ 不落地失败态就只剩上一拍的
          // 陈旧丢包率当现行（采样侧 sampleOnce 走 handleSampleError，两条判据必须同形）。
          // lossRate 置 null 让 renderMetrics 的 lossKnown 落到 `--` 并收起徽标。
          state.loss = { lossRate: null, sent: 0, received: 0, latencyMs: 0, gateway: '' };
          const now = Date.now();
          if (now - state.lossErrAt > 10000) {
            state.lossErrAt = now;
            window.app?.log?.('warn', '丢包检测失败: ' + ((resp && resp.message) || '未返回 success'));
          }
        }
      } catch (e) {
        // 丢包检测失败不阻断流量监控，但「只有注释的静默」会把持续故障伪装成正常
        // （同文件采样失败有节流 toast，这里至少补一条同口径节流的 warn 日志）
        const now = Date.now();
        if (now - state.lossErrAt > 10000) {
          state.lossErrAt = now;
          window.app?.log?.('warn', '丢包检测失败: ' + ((e && e.message) || e));
        }
      }
    }
    // 审查 2026-09-27 L3：预览模式模拟丢包的 else 分支已删——Tauri 轨 window.api
    // 恒在，该分支不可达；Math.random() 假丢包/假网关渲染违反「无模拟假数据」纪律。
    try {
      renderMetrics();
    } catch (e) {
      window.app?.log?.('warn', '丢包渲染异常: ' + ((e && e.message) || e));
    }
  }

  function pushPoint(up, down) {
    state.history.push({ t: Date.now(), up, down });
    if (state.history.length > MAX_POINTS) state.history.splice(0, state.history.length - MAX_POINTS);
    // 记录模式：同步累积原始全量采样（M2 起受 MAX_RECORD_POINTS 截断，避免长时间记录内存膨胀）
    if (state.recording) {
      state.recordSamples.push({ t: Date.now(), up, down });
      if (state.recordSamples.length > MAX_RECORD_POINTS) {
        state.recordSamples.splice(0, state.recordSamples.length - MAX_RECORD_POINTS);
      }
      // v2-L4P-36（F-5）：时长到点强制收口（自动停止并生成报告）
      if (Date.now() - state.recordStart > MAX_RECORDING_MS) {
        window.app?.toast('info', '已达最长记录时长（约 3 小时），已自动停止并生成报告');
        toggleRecord();
      }
    }
  }

  // ===== 图表 =====
  function resizeCanvas() {
    const canvas = $('realtimeChart');
    if (!canvas) return null;
    const wrap = canvas.parentElement;
    const dpr = window.devicePixelRatio || 1;
    const w = wrap.clientWidth || 300;
    const h = wrap.clientHeight || 220;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      canvas.style.width = w + 'px';
      canvas.style.height = h + 'px';
    }
    return { w, h, dpr };
  }

  function niceMax(v) {
    if (v <= 0) return 1024;
    const exp = Math.floor(Math.log10(v));
    const base = Math.pow(10, exp);
    const frac = v / base;
    const nice = frac <= 1 ? 1 : frac <= 2 ? 2 : frac <= 5 ? 5 : 10;
    return nice * base;
  }

  function draw() {
    try {
      drawInner();
    } catch (e) {
      // 绘制异常写入应用日志（节流），便于「日志」页排查图表不显示类问题
      const now = Date.now();
      if (now - (state.lastDrawErrAt || 0) > 10000) {
        state.lastDrawErrAt = now;
        window.app?.log('error', '实时走势图绘制异常: ' + (e?.message || e));
      }
    }
  }

  function drawInner() {
    const canvas = $('realtimeChart');
    if (!canvas) return;
    // F4b-L15：曲线对读屏不可见，用一个随数据更新的 aria-label 给出当前值与区间峰值
    const peak = state.history.reduce((m, p) => Math.max(m, p.down || 0, p.up || 0), 0);
    const chartLabel = `实时网速曲线：当前下载 ${formatSpeed(state.down)}，上传 ${formatSpeed(state.up)}，区间峰值 ${formatSpeed(peak)}`;
    if (canvas.getAttribute('aria-label') !== chartLabel) canvas.setAttribute('aria-label', chartLabel);
    const dim = resizeCanvas();
    if (!dim) return;
    const ctx = canvas.getContext('2d');
    const { w, h, dpr } = dim;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const gridColor = cssVar('--border-default', 'rgba(0,0,0,0.08)');
    // 回退值取浅色 token 同值（F4b-L16）：原 #888888 叠白仅 3.5:1、#16A34A 更暗一档
    const textColor = cssVar('--fg-tertiary', '#6B657F');
    const downColor = cssVar('--accent', '#6A59C9');
    const upColor = cssVar('--success', '#156B42');

    const padL = CHART_PAD_L, padR = CHART_PAD_R, padT = 10, padB = 22;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    // 空状态
    if (!state.history.length) {
      ctx.fillStyle = textColor;
      ctx.font = '12px "Segoe UI Variable", "Segoe UI", sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('等待采集数据…', w / 2, h / 2);
      return;
    }

    // Y 轴范围（自适应视图缩放）
    let maxVal = 1024;
    state.history.forEach(p => { maxVal = Math.max(maxVal, p.up, p.down); });
    maxVal = niceMax(maxVal * 1.15);

    // 网格 + Y 轴标签
    ctx.textAlign = 'right';
    ctx.font = '10px "Segoe UI Variable", "Segoe UI", sans-serif';
    const gridRows = 4;
    for (let i = 0; i <= gridRows; i++) {
      const y = padT + (plotH * i) / gridRows;
      const val = maxVal * (1 - i / gridRows);
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      ctx.fillStyle = textColor;
      ctx.fillText(formatSpeed(val), padL - 6, y + 3);
    }

    const n = state.history.length;
    const xAt = i => padL + (plotW * i) / Math.max(n - 1, 1);
    const yAt = v => padT + plotH * (1 - Math.min(v, maxVal) / maxVal);

    function drawSeries(key, color, fill) {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.8;
      ctx.lineJoin = 'round';
      ctx.beginPath();
      for (let i = 0; i < n; i++) {
        const x = xAt(i), y = yAt(state.history[i][key]);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.stroke();
      if (fill) {
        const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
        grad.addColorStop(0, fill);
        grad.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.lineTo(xAt(n - 1), padT + plotH);
        ctx.lineTo(xAt(0), padT + plotH);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();
      }
    }

    // 下载曲线（强调色）+ 上传曲线（绿）
    drawSeries('down', downColor, hexToFill(downColor, 0.18));
    drawSeries('up', upColor, null);

    // X 轴时间标签（首/中/尾）
    ctx.textAlign = 'center';
    ctx.fillStyle = textColor;
    const fmtT = ts => {
      const d = new Date(ts);
      const p = n => String(n).padStart(2, '0');
      return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    };
    const idxs = [0, Math.floor((n - 1) / 2), n - 1];
    idxs.forEach(i => {
      const x = xAt(i);
      ctx.fillText(fmtT(state.history[i].t), x, h - 6);
    });

    // 悬浮标记（若有）
    if (state.hoverIdx != null && state.history[state.hoverIdx]) {
      const x = xAt(state.hoverIdx);
      ctx.strokeStyle = textColor;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
      ctx.setLineDash([]);
    }
  }

  // ===== 悬浮 tooltip =====
  // #region hoverIndexAt
  // F4b-L07：把鼠标 x 映射到采样索引。plotW = 整幅宽 − 左/右 padding，
  // 与 drawInner 的 xAt(i) 完全同源；两端 clamp，不产生越界索引。
  function hoverIndexAt(x, chartWidth, count) {
    const plotW = chartWidth - CHART_PAD_L - CHART_PAD_R;
    if (!(count > 0) || !(plotW > 0)) return 0;
    const idx = Math.round(((x - CHART_PAD_L) / plotW) * (count - 1));
    return Math.max(0, Math.min(count - 1, idx));
  }
  // #endregion

  function onChartMove(e) {
    const canvas = $('realtimeChart');
    const tip = $('realtimeTooltip');
    if (!canvas || !tip) return;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const cw = rect.width;
    if (!state.history.length || cw <= 0) return;
    const clamped = hoverIndexAt(x, cw, state.history.length);
    state.hoverIdx = clamped;
    const p = state.history[clamped];
    const d = new Date(p.t);
    const pad = n => String(n).padStart(2, '0');
    tip.innerHTML =
      `<div class="rt-tip-time">${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}</div>` +
      `<div class="rt-tip-row"><i class="rt-dot" style="background:var(--accent)"></i>下载 ${formatSpeed(p.down)}</div>` +
      `<div class="rt-tip-row"><i class="rt-dot" style="background:var(--success)"></i>上传 ${formatSpeed(p.up)}</div>`;
    tip.style.display = 'block';
    // 定位：贴近鼠标，避免溢出右边缘
    const tipW = 150;
    let left = x + 14;
    if (left + tipW > cw) left = x - tipW - 14;
    tip.style.left = left + 'px';
    tip.style.top = '8px';
    draw();
  }
  function hideTooltip() {
    const tip = $('realtimeTooltip');
    if (tip) tip.style.display = 'none';
    state.hoverIdx = null;
    draw();
  }

  // ===== 控制 =====
  function start() {
    if (state.running) return;
    state.running = true;
    // 首次进入：加载网卡 + 立即采样
    loadAdapters();
    tick();
    tickLoss();
    state.sampleTimer = setInterval(tick, POLL_INTERVAL);
    state.lossTimer = setInterval(tickLoss, LOSS_INTERVAL);
    // M2（v3.6.5）M2-1：采集运行期间才需要 resize 重绘，随启动绑定
    bindResize();
    updatePauseBtn();
    // 页面刚切入可见时容器尺寸才就绪，下一帧先画空图占位（避免「图表空白」观感）
    requestAnimationFrame(draw);
    const name = state.adapter || '所有活动网卡';
    window.app?.log('info', `实时网速监控启动（网卡：${name}）`);
  }

  function stop() {
    if (!state.running) return;
    state.running = false;
    if (state.sampleTimer) { clearInterval(state.sampleTimer); state.sampleTimer = null; }
    if (state.lossTimer) { clearInterval(state.lossTimer); state.lossTimer = null; }
    // M2（v3.6.5）M2-1：与 start() 的 bindResize 对称解绑，避免监听器随页面切换累积
    unbindResize();
    hideTooltip();
    // 离开页面时若正在记录，自动结束并保存报告，避免数据丢失
    if (state.recording) toggleRecord();
    window.app?.log('info', '实时网速监控停止');
  }

  function togglePause() {
    state.paused = !state.paused;
    saveStored();
    updatePauseBtn();
    if (!state.paused && state.running) {
      tick();
      tickLoss();
    }
    window.app?.log('info', state.paused ? '实时网速监控已暂停' : '实时网速监控已恢复');
  }

  function updatePauseBtn() {
    const btn = $('btnRealtimePause');
    if (!btn) return;
    btn.textContent = state.paused ? '继续' : '暂停';
  }

  function clearChart() {
    state.history = [];
    state.hoverIdx = null;
    // 清空图表同时放弃进行中的记录（不落盘）
    if (state.recording) {
      state.recording = false;
      state.recordSamples = [];
      state.recordStart = 0;
      updateRecordBtn();
      window.app?.toast('info', '正在记录的数据已一并清除');
    }
    hideTooltip();
    draw();
    window.app?.toast('info', '图表历史数据已清空');
  }

  // ==================== 网速记录与报告 ====================
  function updateRecordBtn() {
    const btn = $('btnRealtimeRecord');
    if (!btn) return;
    btn.classList.toggle('recording', state.recording);
    btn.innerHTML = state.recording
      ? '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M6 6h12v12H6z"/></svg> 停止记录'
      : '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M13 2.05v2.02c3.95.5 7 3.86 7 7.93s-3.05 7.43-7 7.93v2.02c5.05-.5 9-4.76 9-9.95s-3.95-9.45-9-9.95zM12 17c-2.76 0-5-2.24-5-5s2.24-5 5-5v2c-1.66 0-3 1.34-3 3s1.34 3 3 3v2zm-1-8.95V5.05c-3.95.49-7 3.85-7 7.95s3.05 7.46 7 7.95v-2c-2.71-.48-5-2.86-5-5.95s2.29-5.47 5-5.95z"/></svg> 记录数据';
  }

  async function toggleRecord() {
    if (!state.recording) {
      // 开始记录
      state.recording = true;
      state.recordStart = Date.now();
      state.recordSamples = [];
      updateRecordBtn();
      window.app?.toast('success', '开始记录网速，再次点击「停止记录」生成报告');
      // 立即采一个点
      if (state.running) tick();
      return;
    }
    // 停止记录 → 生成并保存报告
    state.recording = false;
    updateRecordBtn();
    const samples = state.recordSamples.slice();
    state.recordSamples = [];
    if (samples.length < 2) {
      window.app?.toast('warning', '记录时间过短，未生成报告');
      return;
    }
    // v2-L4P-36（F-5）：统计改 reduce——展开运算符对超大数组会抛 RangeError，
    // 截断上限不是「永远不会超」的保证，统计口径自身要安全。
    const durationSec = Math.round((samples[samples.length - 1].t - samples[0].t) / 1000);
    const maxDown = samples.reduce((a, s) => s.down > a ? s.down : a, -Infinity);
    const maxUp = samples.reduce((a, s) => s.up > a ? s.up : a, -Infinity);
    const minDown = samples.reduce((a, s) => s.down < a ? s.down : a, Infinity);
    const minUp = samples.reduce((a, s) => s.up < a ? s.up : a, Infinity);
    const avgDown = samples.reduce((a, s) => a + s.down, 0) / samples.length;
    const avgUp = samples.reduce((a, s) => a + s.up, 0) / samples.length;
    const report = {
      createdAt: new Date(samples[0].t).toISOString(),
      adapter: state.adapter || '所有活动网卡（聚合）',
      durationSec,
      maxDown, maxUp, minDown, minUp, avgDown, avgUp,
      samples
    };
    // 保存到缓存目录（7 天自动清理）
    let savedName = '';
    let saveMsg = '';
    if (window.api?.realtime?.reportSave) {
      try {
        const resp = await window.api.realtime.reportSave(report);
        if (resp && resp.success) savedName = resp.name;
        else if (resp && resp.message) saveMsg = resp.message;
      } catch (e) { saveMsg = '保存网速报告失败：' + ((e && e.message) || e); }
    }
    if (saveMsg) window.app?.toast('warning', saveMsg);
    else window.app?.toast('success', savedName ? '网速报告已保存到缓存目录' : '网速报告生成完成');
    window.app?.log('info', `网速记录结束：持续 ${durationSec}s，下载峰值 ${formatSpeed(maxDown)}，上传峰值 ${formatSpeed(maxUp)}`);
    openReportModal(report, savedName);
  }

  // 统计卡 HTML
  function reportStatCard(label, value, accent) {
    return `<div class="rt-stat">
      <span class="rt-stat-label">${label}</span>
      <span class="rt-stat-value" style="color:${accent}">${value}</span>
    </div>`;
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Math.round(sec || 0));
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    const p = n => String(n).padStart(2, '0');
    if (h > 0) return `${h} 时 ${p(m)} 分 ${p(s)} 秒`;
    if (m > 0) return `${m} 分 ${p(s)} 秒`;
    return `${s} 秒`;
  }

  // 折线图：samples 过多时按 canvas 像素聚合
  function drawReportChart(canvas, samples) {
    if (!canvas || !samples || !samples.length) return;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 600;
    const h = canvas.clientHeight || 240;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const gridColor = cssVar('--border-default', 'rgba(0,0,0,0.08)');
    const textColor = cssVar('--fg-tertiary', '#6B657F');
    const downColor = cssVar('--accent', '#6A59C9');
    const upColor = cssVar('--success', '#156B42');

    const padL = 56, padR = 12, padT = 10, padB = 22;
    const plotW = w - padL - padR, plotH = h - padT - padB;

    let maxVal = 1024;
    samples.forEach(p => { maxVal = Math.max(maxVal, p.up, p.down); });
    maxVal = niceMax(maxVal * 1.15);

    // 网格 + Y 轴
    ctx.textAlign = 'right';
    ctx.font = '10px "Segoe UI Variable", "Segoe UI", sans-serif';
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      ctx.strokeStyle = gridColor;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      ctx.fillStyle = textColor;
      ctx.fillText(formatSpeed(maxVal * (1 - i / 4)), padL - 6, y + 3);
    }

    const n = samples.length;
    const bucket = Math.max(1, Math.ceil(n / Math.max(plotW, 60)));
    const xs = [];
    for (let i = 0; i < n; i += bucket) {
      let ud = 0, uu = 0;
      for (let j = i; j < Math.min(n, i + bucket); j++) { ud = Math.max(ud, samples[j].down); uu = Math.max(uu, samples[j].up); }
      xs.push({ i, down: ud, up: uu });
    }
    const xAt = idx => padL + (plotW * idx) / Math.max(xs.length - 1, 1);
    const yAt = v => padT + plotH * (1 - Math.min(v, maxVal) / maxVal);

    function series(key, color) {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.6;
      ctx.lineJoin = 'round';
      ctx.beginPath();
      xs.forEach((p, k) => {
        const x = xAt(k), y = yAt(p[key]);
        if (k === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();
    }
    series('down', downColor);
    series('up', upColor);

    // X 轴：起/中/尾时间
    ctx.textAlign = 'center';
    ctx.fillStyle = textColor;
    const fmtT = ts => {
      const d = new Date(ts);
      const p = n => String(n).padStart(2, '0');
      return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    };
    const first = samples[0].t, last = samples[samples.length - 1].t;
    [[0, first], [xs.length >> 1, first + (last - first) / 2], [xs.length - 1, last]].forEach(([k, ts]) => {
      ctx.fillText(fmtT(ts), xAt(k), h - 6);
    });
  }

  function reportStatBody(report) {
    const avg = (report.durationSec > 0) ? Math.round(report.samples.length / Math.max(report.durationSec, 1) * 100) / 100 : 0;
    const chartLabel = `带宽曲线：最高下载 ${formatSpeed(report.maxDown)}，最高上传 ${formatSpeed(report.maxUp)}，采样 ${report.samples.length} 个`;
    return `
      <div class="rt-report-head">
        <div class="rt-report-title">${escapeHtml(report.adapter || '所有活动网卡（聚合）')}</div>
        <div class="rt-report-meta">${escapeHtml(fmtTime(report.createdAt))} · 采样 ${report.samples.length} 个 · 平均 ${avg} 点/秒</div>
      </div>
      <div class="rt-stats-grid">
        ${reportStatCard('持续时间', fmtDuration(report.durationSec), 'var(--accent)')}
        ${reportStatCard('最高下载', formatSpeed(report.maxDown), 'var(--accent)')}
        ${reportStatCard('最高上传', formatSpeed(report.maxUp), 'var(--success)')}
        ${reportStatCard('最低下载', formatSpeed(report.minDown), 'var(--fg-secondary)')}
        ${reportStatCard('最低上传', formatSpeed(report.minUp), 'var(--fg-secondary)')}
        ${reportStatCard('平均下载', formatSpeed(report.avgDown), 'var(--fg-secondary)')}
        ${reportStatCard('平均上传', formatSpeed(report.avgUp), 'var(--fg-secondary)')}
      </div>
      <div class="rt-report-chart">
        <div class="rt-chart-legend">
          <span class="realtime-legend-item"><i class="rt-dot" style="background:var(--accent)"></i>下载</span>
          <span class="realtime-legend-item"><i class="rt-dot" style="background:var(--success)"></i>上传</span>
        </div>
        <canvas class="rt-report-canvas" role="img" aria-label="${escapeAttr(chartLabel)}"></canvas>
      </div>`;
  }

  function fmtTime(iso) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '-';
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  // v3.2.0 弹窗统一批次：报告弹窗骨架改由 modal.js 工厂生成（Esc/遮罩/× 关闭统一）
  function openReportModal(report, savedName) {
    closeReportBackdrops();
    const ctrl = window.modal.create({
      id: 'rtReportBackdrop',
      title: '网速记录报告',
      backdropClass: 'rt-report-backdrop',
      modalClass: 'rt-report-modal',
      bodyClass: 'rt-report-body',
      bodyHtml: `
          ${reportStatBody(report)}
          <p class="rt-report-note">${savedName ? '报告已保存至缓存目录 realtime-reports（保留 7 天）。' : '当前环境无法保存，仅展示本次记录。'}</p>`,
      footerHtml: `
          <span class="pw-last-scan"></span>
          <span class="model-picker-spacer"></span>
          <button class="btn btn-primary rt-close-btn" type="button">关闭</button>`,
      onClose() { reportCtrls.delete(ctrl); }
    });
    reportCtrls.add(ctrl);
    ctrl.footer.querySelector('.rt-close-btn').addEventListener('click', () => ctrl.close());
    // 渲染图表（等待布局完成）
    requestAnimationFrame(() => {
      const canvas = ctrl.backdrop.querySelector('.rt-report-canvas');
      drawReportChart(canvas, report.samples || []);
    });
  }

  async function openReportsModal() {
    let reports = [];
    // 审查 v3-M1：三态分离 —— 成功有数据 / 成功但为空 / 读取失败。
    // 旧实现 catch 里写「忽略」，失败时 reports 保持 []，弹窗于是渲染「暂无记录」，
    // 把「读取失败」伪装成「确无结果」（规范 B2 明令禁止的形态）；用户会以为自己没存过报告。
    let loadError = '';
    if (typeof window.api?.realtime?.reportList !== 'function') {
      loadError = '报告列表通道不可用（预览模式）';
    } else {
      try {
        const resp = await window.api.realtime.reportList();
        if (resp && resp.success) reports = resp.reports || [];
        else loadError = (resp && resp.message) || '报告列表读取失败';
      } catch (e) {
        loadError = (e && e.message) ? e.message : String(e);
        window.app?.log?.('warn', `网速报告列表读取失败: ${loadError}`);
      }
    }
    const emptyHtml = loadError
      ? `<div class="rt-report-loadfail" role="alert">读取报告失败：${escapeHtml(loadError)}<br><span class="rt-report-loadfail-hint">报告文件仍在本地，可稍后重试；若持续失败请查看日志。</span></div>`
      : '<div class="empty-state"><p>暂无记录。点击实时网速页右上角「记录数据」，停止后自动生成报告。</p></div>';
    closeReportBackdrops();
    const ctrl = window.modal.create({
      id: 'rtReportsBackdrop',
      title: '历史网速报告',
      backdropClass: 'rt-report-backdrop',
      modalClass: 'rt-report-modal',
      bodyClass: 'rt-report-body',
      bodyHtml: `
          ${reports.length ? reports.map(r => `
            <div class="rt-report-row" data-name="${escapeAttr(r.name)}">
              <div class="rt-report-row-main">
                <div class="rt-report-row-title">${escapeHtml(fmtTime(r.createdAt))} · ${escapeHtml(fmtDuration(r.durationSec))}</div>
                <div class="rt-report-row-meta">下载峰值 ${formatSpeed(r.maxDown)} · 上传峰值 ${formatSpeed(r.maxUp)} · ${r.sampleCount ?? (r.samples ? r.samples.length : 0)} 个采样点</div>
              </div>
              <span class="rt-row-open">${ds.ui.buttonHtml({ variant: 'secondary', size: 'small', text: '查看' })}</span>
              <span class="rt-row-del">${ds.ui.buttonHtml({ variant: 'secondary', size: 'small', text: '删除' })}</span>
            </div>`).join('') : emptyHtml}`,
      footerHtml: `
          <span class="pw-last-scan" data-tip="超 7 天自动清理">${loadError ? '读取失败' : `共 ${reports.length} 份`}</span>
          <span class="model-picker-spacer"></span>
          <span class="rt-clear-all">${ds.ui.buttonHtml({ variant: 'secondary', text: '清空全部' })}</span>
          <span class="rt-close-btn">${ds.ui.buttonHtml({ variant: 'primary', text: '关闭' })}</span>`,
      onClose() { reportCtrls.delete(ctrl); }
    });
    reportCtrls.add(ctrl);
    const backdrop = ctrl.backdrop;
    ctrl.footer.querySelector('.rt-close-btn').addEventListener('click', () => ctrl.close());
    // 查看详情 / 删除单条：body 上一条委托（wrapper + 工厂按钮点击冒泡到 wrapper）。
    // v2-L4P-35（F-4）：列表已瘦身（sampleCount），明细按需经 report-get 取全文；
    // 通道缺席（预览态/旧后端）时回退用列表内联数据（旧后端仍回 samples）。
    ctrl.body.addEventListener('click', async (e) => {
      const openBtn = e.target.closest('.rt-row-open');
      if (openBtn) {
        const row = openBtn.closest('.rt-report-row');
        if (!row) return;
        const name = row.dataset.name;
        const r = reports.find(x => x.name === name);
        if (!r) return;
        if (typeof window.api?.realtime?.reportGet === 'function' && !r.samples) {
          try {
            const resp = await window.api.realtime.reportGet(name);
            if (resp && resp.success && resp.report) {
              openReportModal(resp.report, name);
              return;
            }
            ds.ui.message({ type: 'error', text: (resp && resp.message) || '报告明细读取失败' });
            return;
          } catch (err) {
            ds.ui.message({ type: 'error', text: (err && err.message) ? err.message : String(err) });
            return;
          }
        }
        openReportModal(r, name);
        return;
      }
      const delBtn = e.target.closest('.rt-row-del');
      if (!delBtn) return;
      // 审查 v2-F9：通道缺席/reject 不得静默改 DOM —— 只有明确成功才 row.remove()。
      try {
        const row = delBtn.closest('.rt-report-row');
        if (!row) return;
        const name = row.dataset.name;
        if (typeof window.api?.realtime?.reportDelete !== 'function') {
          ds.ui.message({ type: 'error', text: '删除通道不可用，未执行删除' });
          return;
        }
        // F4b-L12：与「清空全部」保持同一档确认，避免点错即不可恢复
        const ok = await window.app?.confirm?.(
          '删除网速报告',
          `将删除报告「${name}」，删除后不可恢复。`,
          '删除',
          '取消'
        );
        if (!ok) return;
        const resp = await window.api.realtime.reportDelete(name);
        if (resp && resp.success === false) {
          window.app?.toast('error', resp.message || '删除失败，请稍后重试', 5000);
          return;
        }
        row.remove();
        const cnt = ctrl.body.querySelectorAll('.rt-report-row').length;
        const foot = ctrl.footer.querySelector('.pw-last-scan');
        if (foot) foot.textContent = cnt ? `共 ${cnt} 份` : '暂无记录';
      } catch (err) {
        window.app?.toast('error', `删除失败：${err && err.message ? err.message : err}`, 5000);
      }
    });
    // 清空全部：不可逆，补二次确认（对照 diskbench「清空历史」有 confirm 的既有标准）
    backdrop.querySelector('.rt-clear-all').addEventListener('click', async () => {
      try {
        if (typeof window.api?.realtime?.reportClear !== 'function') {
          ds.ui.message({ type: 'error', text: '清空通道不可用，未执行清空' });
          return;
        }
        const cnt0 = ctrl.body.querySelectorAll('.rt-report-row').length;
        if (!cnt0) { ds.ui.message({ type: 'info', text: '当前没有可清空的记录' }); return; }
        // F4b-L08：与 diskbench 清空历史同档，改走 confirmDanger；确认件 reject
        // 由本 catch 接住，不再变成「点了没反应」。
        const ok = await window.app?.confirmDanger?.(
          '清空网速报告',
          `将删除全部 ${cnt0} 份网速报告，删除后不可恢复（另有超 7 天自动清理的保留策略）。`,
      '仍然执行',
          '取消',
          '删除后无法从应用内恢复，请确认不再需要这些报告。'
        );
        if (!ok) return;
        const resp = await window.api.realtime.reportClear();
        if (resp && resp.success === false) {
          window.app?.toast('error', resp.message || '清空失败，请稍后重试', 5000);
          return;
        }
        ctrl.body.innerHTML = '<div class="empty-state"><p>已清空全部记录。</p></div>';
        const foot = ctrl.footer.querySelector('.pw-last-scan');
        if (foot) foot.textContent = '共 0 份';
        ds.ui.message({ type: 'success', text: '网速报告已全部清空' });
      } catch (e) {
        window.app?.toast('error', `清空失败：${e && e.message ? e.message : e}`, 5000);
      }
    });
  }

  // v3.2.0：工厂弹窗关闭即销毁 DOM。兜底清理必须走 ctrl.close() 而不是 el.remove()——
  // el.remove() 会让 modal 工厂的 document keydown Esc 监听不摘、focusTrap.release()
  // 不调（焦点不归还），每开一次历史报告/详情就留一条僵尸监听（F4b-L01）。
  const reportCtrls = new Set();

  function closeReportBackdrops() {
    reportCtrls.forEach(c => { try { c.close(); } catch (e) { /* 已关闭的实例忽略 */ } });
    reportCtrls.clear();
    // 兜底：不在登记里的陈旧 .rt-report-backdrop（理论上不应存在）直接摘 DOM
    document.querySelectorAll('.rt-report-backdrop').forEach(el => el.remove());
  }

  function init() {
    loadStored();
    const sel = $('realtimeAdapter');
    sel?.addEventListener('change', () => {
      state.adapter = sel.value;
      saveStored();
      const name = state.adapter || '所有活动网卡';
      window.app?.log('info', `切换监控网卡：${name}`);
      if (state.running) { tick(); tickLoss(); }
    });
    $('btnRealtimePause')?.addEventListener('click', togglePause);
    $('btnRealtimeClear')?.addEventListener('click', clearChart);
    $('btnRealtimeRecord')?.addEventListener('click', toggleRecord);
    $('btnRealtimeReports')?.addEventListener('click', openReportsModal);

    const canvas = $('realtimeChart');
    canvas?.addEventListener('mousemove', onChartMove);
    canvas?.addEventListener('mouseleave', hideTooltip);
    // M2（v3.6.5）M2-1：resize 监听改由 start()/stop() 成对开关（原先在 init 里绑定后
    // 永久常驻）。init 只负责首绘，页面未进入时不需响应窗口尺寸变化。

    // 初次绘制空状态
    draw();
    updatePauseBtn();
    updateRecordBtn();
  }

  // M2（v3.6.5）M2-6：统一销毁契约（模块退出语义）。
  // 与 stop() 的区别：stop 只停采集（页面切走即调用），destroy 额外解绑残留的 resize
  // 监听，供窗口/应用级回收时调用；重复调用安全（内部均为幂等判断）。
  function destroy() {
    stop();
    unbindResize();
  }

  window.realtime = { init, start, stop, destroy };
})();
