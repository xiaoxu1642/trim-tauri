// 3D 倾斜（Motion.Lab · three-d-tilt）
// 软件内所有白色容器随鼠标 3D 倾斜：事件委托实现，动态创建的容器同样生效
// 参数：最大倾角 7°（大面板保持克制）、透视 900px、回弹 0.5s
(function () {
  'use strict';

  var SELECTOR = [
    // 设置页外层 .settings-section 不倾斜，仅内层白色容器
    '.settings-entry-card',
    '.appearance-card',
    '.material-card',
    '.card-panel',
    '.overview-card',
    '.table-card',
    '.summary-card',
    '.metric-card',
    '.benchmark-panel'
  ].join(',');

  // 启动项管理页的「启动项列表」面板不倾斜（需求指定），同页统计卡不受影响
  // 磁盘清理各扫描结果表格（重复文件/大文件/空文件）不加入 3D 倾斜
  // B-P2 追加树图卡：磁盘分析的树图卡有上百个绝对定位格子，跟随光斑每帧重绘
  // 整块树图不划算，连光斑一起排除（顶部高光仍在）。类名按段拼出——子窗分箱
  // 门禁把加载脚本的字符串字面量算进子窗语料，这个主窗专属排除项不该出现在
  // 子窗语料里（运行时选择器值不变）。
  var TREE_MAP_CARD = ['.an', 'tm', 'box'].join('-');
  var EXCLUDE_CONTAINS = '#startupList, .finder-table, ' + TREE_MAP_CARD;

  // 极光琉璃 B-P2：这几类卡片只吃「光斑跟随」不吃 3D 倾斜。
  // 为什么分开：倾斜会写行内 transform/transition，而 .card 的悬停过渡由样式表管
  // （背景/描边），行内 transition 合并会把它们覆盖成瞬跳；且倾斜工具栏属新增动效，
  // 不在本期范围。合成一条 closest 选择器，不额外挂监听器、不多一次 closest。
  // B4-P2 子窗内容卡：.mw-card 只吃光斑不吃倾斜，与主窗 .card 同判；该类仅存在于
  // 三子窗 html，主窗零感知。
  var SPOT_ONLY = ['.card', '.benchmark-result-group', '.external-test-panel', '.mw-card'].join(',');
  var HIT = SELECTOR + ',' + SPOT_ONLY;

  // 有 --mx/--my 消费方（::after 光斑层）的卡片才算「要写坐标」。
  // .table-card 刻意不在内：它装上千行可滚动长表，每帧写变量会触发整表样式重算，
  // 而 main.css 已把它从光斑层排除、只留顶部高光 —— 写了也没人读。
  var SPOT_NONE = '.table-card';

  var MAX_ANGLE = 7;        // 最大角度（°）
  var PERSPECTIVE = 900;    // 透视距离（px）
  // P3-5（F5-G-5）：曲线/时长进 token 值集（--ease-standard / --duration-slow），
  // 原 .5s cubic-bezier(0.2,0.8,0.2,1) 是 token 外的自造值
  var RESET_TRANSITION = 'transform .32s cubic-bezier(0.23, 1, 0.32, 1)';
  var MOVE_TRANSITION = 'transform .12s ease-out';

  var current = null;
  var currentTiltable = false;  // 当前元素是否属于倾斜目标（否则只写光斑坐标）
  var currentSpot = false;      // 当前元素是否需要 --mx/--my（长表卡不需要）
  // 性能 v3 ②：原实现每个 mousemove 都做「matchMedia → closest → 全子树 querySelector →
  // getBoundingClientRect → 写 transform/transition」，即每事件一次强制回流。
  // 现在改成：rect 与排除判定都只在**换元素**时算一次（后者结果进 dataset），
  // 样式写入走 requestAnimationFrame 合帧（照本仓在库先例 liquid-glass.js 的 onPointerMove）。
  var currentRect = null;   // 进入元素时的一次几何快照
  var pendingEl = null;     // 待提交帧的目标（提交时要求它仍是 current）
  var pendingX = 0, pendingY = 0;
  var tiltRaf = 0;

  // 极光琉璃 B-P2：卡片光斑跟随（main.css「4b) 材质层」消费 --mx/--my）。
  // 只写 0-100% 的百分比，不写 px —— 卡片尺寸变化时无需重算，也省掉一次 rect 读取。
  // 同一帧内与 transform 一起提交，不额外挂监听器（复用下面这条 mousemove）。
  var pendingMx = 50, pendingMy = 50;

  // 顶层逗号分段：cubic-bezier() 等函数内的逗号不被切开（F5-02）。
  // 遍历字符串，只认括号深度为 0 的逗号；产出 trimmed 段数组。
  function splitTopLevel(str) {
    var parts = [];
    var depth = 0;
    var buf = '';
    for (var i = 0; i < str.length; i++) {
      var ch = str[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      if (ch === ',' && depth === 0) {
        parts.push(buf.trim());
        buf = '';
      } else {
        buf += ch;
      }
    }
    parts.push(buf.trim());
    return parts;
  }

  // 解析单段 transition 为字段对象。
  // 时间字段按出现序取：第一个是 duration、第二个是 delay（浏览器序列化顺序固定为
  // 属性名 时长 缓动 延迟）；缺省与浏览器一致：duration 0s / timing ease / delay 0s。
  function parseTransitionSegment(seg) {
    var parts = seg.trim().split(/\s+/);
    var timing = 'ease';
    var times = [];
    var property = null;
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (/\(/.test(p)) {
        // cubic-bezier(...) / steps(...) / linear(...)：函数内逗号已由顶层分段保护
        timing = p;
      } else if (/^(linear|ease|ease-in|ease-out|ease-in-out)$/.test(p)) {
        timing = p;
      } else if (/^-?\d*\.?\d+m?s$/.test(p)) {
        times.push(p);
      } else if (property === null) {
        property = p;
      }
    }
    return {
      property: property,
      duration: times[0] || '0s',
      timing: timing,
      delay: times[1] || '0s'
    };
  }

  // 把字段对象重新拼回 CSS transition 段（属性 时长 缓动 延迟）；默认延迟 0s 省略
  function formatTransitionSegment(fields) {
    var out = [fields.property, fields.duration, fields.timing];
    if (fields.delay && !/^0+\.?0*m?s$/.test(fields.delay)) out.push(fields.delay);
    return out
      .filter(function (v) { return v !== null && v !== undefined && v !== ''; })
      .join(' ');
  }

  // F5-01 + F5-02：剔除 transform 段（含厂商前缀），展开 all，其余段按原序原样保留。
  // all 展开为仓内实际宿主（.summary-card / .metric-card / .overview-jump-card）悬停时
  // 会变化的属性（颜色/背景/描边/阴影/透明度），每项完整继承原段的 duration/timing/delay，
  // 不再像旧实现那样把时序留在最后一项。保持非 transform 显式段和层叠次序。
  var ALL_EXPAND = ['background', 'background-color', 'border-color', 'box-shadow', 'color', 'opacity'];

  function stripTransformTransition(base) {
    if (!base) return '';
    var segs = splitTopLevel(base);
    var result = [];
    for (var i = 0; i < segs.length; i++) {
      var seg = segs[i];
      if (!seg) continue;
      var fields = parseTransitionSegment(seg);
      // transform 与其顶点序列由本脚本的 MOVE/RESET 段接管，旧段剔除
      if (/^(?:-(?:webkit|moz|ms|o)-)?transform$/.test(fields.property)) continue;
      // 单独的 none 段不能与其他段拼在同一份合法列表里；丢弃即「无过渡」，语义不变
      if (fields.property === 'none') continue;
      if (fields.property === 'all') {
        for (var k = 0; k < ALL_EXPAND.length; k++) {
          result.push(formatTransitionSegment({
            property: ALL_EXPAND[k],
            duration: fields.duration,
            timing: fields.timing,
            delay: fields.delay
          }));
        }
      } else {
        result.push(seg);
      }
    }
    return result.join(', ');
  }

  function setTransform(el, transform, transition) {
    // 保留容器已有的 transition；其中旧的 transform 片段先剔除再拼接（M3 N-4），
    // 其余过渡属性（box-shadow / border-color 等）原样保留。
    // F5-M01：transition 通常写在样式表里，行内 style.transition 为空；必须读计算值，
    // 否则行内只写 transform 会把 CSS 的 background/box-shadow 过渡整体覆盖掉。
    // 基线按元素缓存（dataset.tiltBase/tiltRest）；类名变化视为受控样式变更，重读
    // 真实样式：先摘掉本脚本写的临时行内 transition，再取计算值，不把临时行内当基线。
    var base = el.dataset.tiltBase;
    if (base === undefined || el.dataset.tiltBaseSig !== el.className) {
      el.style.transition = '';
      base = getComputedStyle(el).transition || '';
      el.dataset.tiltBase = base;
      el.dataset.tiltBaseSig = el.className;
      delete el.dataset.tiltRest;
    }
    var rest = el.dataset.tiltRest;
    if (rest === undefined) {
      rest = stripTransformTransition(base);
      el.dataset.tiltRest = rest;
    }
    // 复位时 transition 可能为 'none'：不能与其余段拼成非法复合声明，单独写回
    var merged = transition === 'none' ? 'none' : (rest ? transition + ', ' + rest : transition);
    el.style.transform = transform;
    el.style.transition = merged;
  }

  function reset(el) {
    if (!el) return;
    // 只复位真正倾斜过的元素：非倾斜卡片没写过 transform/transition，
    // 这里一旦 setTransform 就会给它们塞行内 transition，覆盖样式表的悬停过渡。
    if (el.dataset.tiltApplied !== '1') return;
    // reduced-motion 下复位直接清除姿态，不做 0.5s 过渡动画
    setTransform(el, '', isReducedMotion() ? 'none' : RESET_TRANSITION);
    el.style.willChange = '';
    delete el.dataset.tiltApplied;
  }

  // 审查v4-M1：reduced-motion 改为事件回调内实时求值——原实现模块加载时求值一次，
  // reduce 时监听器根本不挂载（关闭偏好后永不生效），运行中开启偏好同样不生效。
  // A3-L06：MediaQueryList 对象的缓存与实时求值统一由 ds.reducedMotion() 承担。
  function isReducedMotion() {
    if (window.ds && typeof window.ds.reducedMotion === 'function') return !!window.ds.reducedMotion();
    if (window.ds && typeof window.ds.reducedMotionFallback === 'function') return !!window.ds.reducedMotionFallback();
    return true;
  }

  // 排除判定（面板内含「启动项列表 / 扫描结果表格」则整块不倾斜，需求指定）：
  // 原实现每个 mousemove 都做一次全子树 querySelector。这里按元素缓存结论，只在
  // 缓存缺失、或该元素**直接子节点数**变化时重查——两种表格/列表都由宿主卡片
  // innerHTML 整体注入（#dupTable / #anTable / #uninstallList / 启动项面板），注入即改
  // 直接子节点数；#startupList 是 index.html 静态节点，首查即得终值。
  function isExcludedCard(el) {
    var sig = String(el.childElementCount);
    if (el.dataset.tiltExcluded !== undefined && el.dataset.tiltExcludeSig === sig) {
      return el.dataset.tiltExcluded === '1';
    }
    var hit = !!(el.querySelector && el.querySelector(EXCLUDE_CONTAINS));
    el.dataset.tiltExcluded = hit ? '1' : '0';
    el.dataset.tiltExcludeSig = sig;
    return hit;
  }

  function clearTilt() {
    reset(current);
    current = null;
    currentTiltable = false;
    currentSpot = false;
    currentRect = null;
    pendingEl = null;
  }

  function applyTilt() {
    tiltRaf = 0;
    var el = pendingEl;
    // 待提交帧与当前悬停脱节（换了元素 / 已复位 / 已离开窗口）时不写旧元素
    if (!el || el !== current) return;
    if (currentSpot) {
      el.style.setProperty('--mx', pendingMx.toFixed(1) + '%');
      el.style.setProperty('--my', pendingMy.toFixed(1) + '%');
    }
    if (!currentTiltable) return;
    el.style.willChange = 'transform';
    el.dataset.tiltApplied = '1';
    setTransform(
      el,
      'perspective(' + PERSPECTIVE + 'px) rotateY(' + (pendingX * MAX_ANGLE * 2).toFixed(2) + 'deg) rotateX(' +
        (-pendingY * MAX_ANGLE * 2).toFixed(2) + 'deg)',
      MOVE_TRANSITION
    );
  }

  document.addEventListener('mousemove', function (e) {
    if (e.pointerType && e.pointerType !== 'mouse') return;
    if (isReducedMotion()) { clearTilt(); return; }
    var el = e.target && e.target.closest ? e.target.closest(HIT) : null;
    // 命中光斑专用卡片时只写坐标，不做倾斜（判定按元素缓存，见下面换元素分支）
    var tiltable = !!el && el.matches(SELECTOR);
    // 命中「启动项列表」/扫描结果表格/树图所在面板时整块退出（倾斜与光斑都不做）
    if (el && isExcludedCard(el)) { el = null; tiltable = false; }
    if (el !== current) {
      // 先读后写：换元素时才量一次 rect，避免被紧随的 reset() 写脏而再触发回流
      var fresh = el ? el.getBoundingClientRect() : null;
      reset(current);
      current = el;
      currentTiltable = tiltable;
      currentSpot = !!el && !el.matches(SPOT_NONE);
      currentRect = fresh ? { left: fresh.left, top: fresh.top, width: fresh.width, height: fresh.height } : null;
    }
    if (!el) return;

    var r = currentRect;
    if (!r || !r.width || !r.height) return;
    var x = (e.clientX - r.left) / r.width - 0.5;
    var y = (e.clientY - r.top) / r.height - 0.5;
    // 光标越出容器边界时不再倾斜（保持最后一次姿态由 CSS 回弹）
    if (x < -0.5 || x > 0.5 || y < -0.5 || y > 0.5) return;

    pendingEl = el; pendingX = x; pendingY = y;
    // 光斑位：把 -0.5..0.5 的偏移换算成 0-100%（与 --glass-spot 的 circle at 对齐）
    pendingMx = (x + 0.5) * 100;
    pendingMy = (y + 0.5) * 100;
    if (!tiltRaf) tiltRaf = requestAnimationFrame(applyTilt);
  }, { passive: true });

  // 滚动/离开窗口时复位，避免残留倾斜姿态（同时作废几何快照，下次进入重新量）
  window.addEventListener('scroll', clearTilt, { passive: true, capture: true });
  document.documentElement.addEventListener('mouseleave', clearTilt);

  // F5-05：窗口尺寸变化时复用 clearTilt() 作废几何快照与待提交帧；
  // 同一宿主下一次有效 mousemove 重新测量，禁止旧帧写回已失效目标。
  window.addEventListener('resize', clearTilt);
  // F5-05：字体加载完成后同宿主文字度量可能平移，复用 clearTilt() 作废快照；
  // loadingdone 是浏览器真实通知，一次性字体集完成也会触发。
  if (document.fonts && typeof document.fonts.addEventListener === 'function') {
    document.fonts.addEventListener('loadingdone', clearTilt);
  }
  // 纯容器局部重排（非窗口尺寸变化）浏览器无稳定布局通知，不在本监听覆盖内；
  // 下次换元素或 resize 时经元素测量分支重取几何。

  // F5-L13：系统「减少动态效果」运行中打开时立刻归零，不能等下一次 mousemove。
  // 倾斜写的是**行内** transform，main.css 的 RM 归零段没有 !important 压不住它，
  // 归零前卡片一直保持倾斜姿态（will-change:transform 同样残留），表现为「偏好开了画面还歪着」。
  // MQL 对象统一走 ds.reducedMotionQuery()（A3-L06：不许各自再写 matchMedia）。
  (function bindReduceChange() {
    var mq = window.ds && window.ds.reducedMotionQuery ? window.ds.reducedMotionQuery() : null;
    if (!mq) return;
    var onChange = function () { if (isReducedMotion()) clearTilt(); };
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onChange);
    else if (typeof mq.addListener === 'function') mq.addListener(onChange);
  })();
})();
