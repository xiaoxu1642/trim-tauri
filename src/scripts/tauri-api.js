// tauri-api.js - Tauri 适配层（零依赖、零模块加载器）
// defer 链首位加载（theme-boot.js 是更早的同步无 IPC 主题脚本）。
// 职责：复刻 preload.js 暴露的 window.api 形状，把 Electron IPC 转成 Tauri 命令，渲染层调用点零改动。
// 双轨约定：检测到 window.__TAURI_INTERNALS__ 才接管；Electron 下直接 return。
// 协议按 @tauri-apps/api 2.x 实测：invoke(cmd, args)；回调 transformCallback(cb, once) -> id 与 unregisterCallback(id)；
// listen/unlisten/emit 走 plugin:event|*，窗口走 plugin:window|<snake>（start_resize_dragging 载荷为 'NorthEast' 等 8 向字符串）。
// 未迁 Rust 通道的 invoke 会 reject（与 Electron 缺 handler 同型），渲染层有 catch 兜底。
(function () {
  'use strict';

  var internals = window.__TAURI_INTERNALS__;
  if (!internals) return;

  document.documentElement.classList.add('tauri-runtime');
  if (document.body) document.body.classList.add('tauri-runtime');
  else document.addEventListener('DOMContentLoaded', function () {
    document.body.classList.add('tauri-runtime');
  }, { once: true });

  // 内核调用

  function currentLabel() {
    return internals.metadata && internals.metadata.currentWindow && internals.metadata.currentWindow.label;
  }

  // CHANNEL_MAP：Electron 通道（preload.js 快照为契约锚点）→ Rust snake_case 命令。
  // 键集合与 preload 的 invoke 通道集合按例外表对拍：RETIRED 允许 preload 独有，
  // TAURI_ADDED 允许映射独有；两张表失效仍判红。以 `node tools/check-channel-map.mjs`
  // 计数为准（F2-L06：不写死统计数字，防过期误导）。生成规则：':' 与 '-' 统一转 '_'，
  // 显式列出、不做运行时隐式推导，防「Rust 有了、前端没接 / 拼错」静默断裂。
  // P4：键值对由 tools/command-manifest.json 经 node tools/gen-command-manifest.mjs --write 生成，
  // 生成区（begin/end 锚之间）勿手改；新增通道先改清单再重跑生成器。
  var CHANNEL_MAP = {
    // ===== 行级语义注释（P4 命令清单化时自生成区迁出，语义一条不丢；方括号内为归属通道）=====
    // [app:get-info]
    // app 域（memory:trim 事件已退役：Rust 侧从未有发射点，见 app 段注释）
    // [updater:check]
    // updater 域（onState 是事件）
    // [device:scan]
    // updater:set-mirror / updater:get-mirror 2026-10-06 随更新线路 UI 整链退役
    // （顺序固化国内源优先，无需用户选择）。
    // device / overview
    // overview:checkup 2026-10-12 随首页「体检结论」区块全链路退役
    // [log:write]
    // log
    // [cleanup:rules]
    // cleanup
    // [cleanup:recycle-stats]
    // G-4：回收站条目数/体积查询与清空（清空不可逆；档位理由见 check-guard-tiers）
    // [runtimes:collect]
    // runtimes
    // [finder:scan]
    // finder
    // [uninstall:list]
    // uninstall：卸载域。档位以命令体的 guard 第二实参为准（tools/check-guard-tiers.mjs 对
    // MAIN / MUST_READONLY 做双向棘轮，窄窗口集另登记在 MUST_WINDOWSET，改档必须两边同步）。
    // 2026-11-01 按后端逐条订正：此前注释把 report-*/appx-logo 说成只读、把 pending-*/residue-* 说成 MAIN。
    //   MAIN = list/run/modify/dir-size/reg-backup-*/batch-*/report-*/appx-logo
    //   residue 副窗独占 = residue-scan|residue-execute（RESIDUE_WINDOWS）
    // [contextmenu:scan]
    // contextmenu（5）：backup/remove/restore 已随 D3 用户裁定整链退役（退役理由与撤除面
    // 登记在 check-channel-map 的 RETIRED 表），本页只保留启停能力。
    // [modal:open]
    // modal（2）/ diag / settings / intro
    // [settings:cdp-state]
    // v4 P2-13：UI 偏好键的后端真源（防恢复三键 / 残留备份开关 / 液态动效 / 鼠标拖尾）
    // [models:open-window]
    // models 窗口 + models 配置（合计 5）
    // [fonts:list]
    // fonts（4）
    // [appearance:get-material]
    // appearance（10）
    // [aidesc:get]
    // aidesc / diskbench
    // [realtime:adapters]
    // realtime
    // [bench-history:add]
    // bench-history（4）/ elevate（1）
    // [paths:scan]
    // paths（6）
    // [fileclean:scan]
    // fileclean（条数不写死在这里：以 node tools/check-channel-map.mjs 现算为准，退役一条就漂一次）
    // [maintenance:tasks]
    // maintenance（2）/ netcheck（2）
    // [memory:info]
    // memory（6）/ processManager 窗口（2）/ peripheral（3）
    // [residue:open-window]
    // residue 副窗：扫描全在副窗，主窗只留入口（用户裁决 4）
    // [quickcmds:run]
    // quickcmds / optimizer
    // [system:disk-type]
    // system / startup（条数不写死在这里：同 fileclean 段，以 check-channel-map 现算为准）
    // [syspanel:power-plan-get]
    // syspanel：电源计划 + 虚拟内存面板（只在主窗设置页调用）
    // ⚓ 生成区 channel-map：begin/end 之间由 tools/command-manifest.json 经
    // node tools/gen-command-manifest.mjs --write 生成 —— 生成物勿手改，新增通道先改清单再重跑生成器。
    // command-manifest:begin channel-map
    // A 批：app
    'app:get-info': 'app_get_info',
    'app:read-usage': 'app_read_usage',
    'app:open-external': 'app_open_external',
    'app:open-doc': 'app_open_doc',
    // A 批：log / diag / modal / window / shutdown / intro
    'log:write': 'log_write',
    'log:read': 'log_read',
    'log:export': 'log_export',
    'diag:dwm-conflict': 'diag_dwm_conflict',
    'modal:open': 'modal_open',
    'modal:close': 'modal_close',
    'intro:load': 'intro_load',
    // A 批：device / system / overview
    'device:scan': 'device_scan',
    'system:disk-type': 'system_disk_type',
    'system:disk-list': 'system_disk_list',
    'syspanel:power-plan-get': 'syspanel_power_plan_get',
    'syspanel:power-plan-apply': 'syspanel_power_plan_apply',
    'syspanel:power-settings-dump': 'syspanel_power_settings_dump',
    'syspanel:power-plan-duplicate': 'syspanel_power_plan_duplicate',
    'syspanel:power-plan-rename': 'syspanel_power_plan_rename',
    'syspanel:power-plan-delete': 'syspanel_power_plan_delete',
    'syspanel:power-plan-import': 'syspanel_power_plan_import',
    'syspanel:power-plan-export': 'syspanel_power_plan_export',
    'syspanel:power-settings-unlock': 'syspanel_power_settings_unlock',
    'syspanel:power-settings-apply': 'syspanel_power_settings_apply',
    'syspanel:power-settings-revert': 'syspanel_power_settings_revert',
    'syspanel:power-settings-compare': 'syspanel_power_settings_compare',
    'syspanel:power-settings-open-regedit': 'syspanel_power_settings_open_regedit',
    'syspanel:power-ultimate-enable': 'syspanel_power_ultimate_enable',
    'syspanel:power-hide-high-performance': 'syspanel_power_hide_high_performance',
    'syspanel:power-restore-high-performance': 'syspanel_power_restore_high_performance',
    'syspanel:pagefile-state': 'syspanel_pagefile_state',
    'syspanel:pagefile-apply': 'syspanel_pagefile_apply',
    'overview:metrics': 'overview_metrics',
    'overview:hardware': 'overview_hardware',
    // A 批：paths
    'paths:load': 'paths_load',
    'paths:save': 'paths_save',
    'paths:browse': 'paths_browse',
    'paths:app-icon': 'paths_app_icon',
    'paths:file-icon': 'paths_file_icon',
    // A 批：realtime
    'realtime:adapters': 'realtime_adapters',
    'realtime:sample': 'realtime_sample',
    'realtime:loss': 'realtime_loss',
    'realtime:report-save': 'realtime_report_save',
    'realtime:report-list': 'realtime_report_list',
    'realtime:report-get': 'realtime_report_get',
    'realtime:report-delete': 'realtime_report_delete',
    'realtime:report-clear': 'realtime_report_clear',
    // B 批：finder（只读扫描 + 删除，走原生引擎 sink 直调）
    'finder:scan': 'finder_scan',
    'finder:delete': 'finder_delete',
    'finder:delete-manifest': 'finder_delete_manifest',
    'finder:open-backup-dir': 'finder_open_backup_dir',
    'finder:ignore-folder': 'finder_ignore_folder',
    'finder:ignore-list': 'finder_ignore_list',
    'finder:ignore-remove': 'finder_ignore_remove',
    // 卸载域 MVP（竞品借鉴落地方案 P0，2026-09-28；全档 MAIN）
    'uninstall:list': 'uninstall_list',
    'uninstall:run': 'uninstall_run',
    'uninstall:modify': 'uninstall_modify',
    'uninstall:residue-scan': 'uninstall_residue_scan',
    'uninstall:residue-execute': 'uninstall_residue_execute',
    'uninstall:dir-size': 'uninstall_dir_size',
    'uninstall:reg-backup-list': 'uninstall_reg_backup_list',
    'uninstall:reg-backup-restore': 'uninstall_reg_backup_restore',
    'uninstall:batch-list': 'uninstall_batch_list',
    'uninstall:batch-restore': 'uninstall_batch_restore',
    'uninstall:report-list': 'uninstall_report_list',
    'uninstall:report-get': 'uninstall_report_get',
    'uninstall:appx-logo': 'uninstall_appx_logo',
    // B 批：memory（6）+ processManager 窗口（2+send）
    'memory:info': 'memory_info',
    'memory:clean': 'memory_clean',
    'memory:processes': 'memory_processes',
    'memory:kill': 'memory_kill',
    'memory:stubborn-kill': 'memory_stubborn_kill',
    'processManager:open-window': 'process_manager_open_window',
    'processManager:close-window': 'process_manager_close_window',
    'cleanup:allow-preview-assets': 'cleanup_allow_preview_assets',
    'residue:open-window': 'residue_open_window',
    'residue:close-window': 'residue_close_window',
    // B 批：runtimes / netcheck / diskbench
    'runtimes:collect': 'runtimes_collect',
    'runtimes:install': 'runtimes_install',
    'netcheck:collect': 'netcheck_collect',
    'netcheck:repair': 'netcheck_repair',
    'diskbench:run': 'diskbench_run',
    // C 批：cleanup（规则库验签 / 扫描 / 执行 / 占用检测 / 明细）
    'cleanup:rules': 'cleanup_rules',
    'cleanup:reg-backup-list': 'cleanup_reg_backup_list',
    'cleanup:reg-backup-restore': 'cleanup_reg_backup_restore',
    'cleanup:file-backup-list': 'cleanup_file_backup_list',
    'cleanup:file-backup-restore-batch': 'cleanup_file_backup_restore_batch',
    'cleanup:backup-purge': 'cleanup_backup_purge',
    'cleanup:scan': 'cleanup_scan',
    'cleanup:scan-cancel': 'cleanup_scan_cancel',
    'cleanup:execute': 'cleanup_execute',
    'cleanup:check-locked': 'cleanup_check_locked',
    'cleanup:kill-locked-processes': 'cleanup_kill_locked_processes',
    'cleanup:query-locked': 'cleanup_query_locked',
    'cleanup:item-detail': 'cleanup_item_detail',
    'cleanup:age-policy': 'cleanup_age_policy',
    'cleanup:set-age-policy': 'cleanup_set_age_policy',
    'cleanup:recycle-stats': 'cleanup_recycle_stats',
    'cleanup:empty-recycle-bin': 'cleanup_empty_recycle_bin',
    'cleanup:open-recycle-bin': 'cleanup_open_recycle_bin',
    // C 批：settings / models / aidesc / quickcmds / bench-history / fonts / paths:scan
    'settings:load': 'settings_load',
    'settings:get-prefs': 'settings_get_prefs',
    'settings:set-pref': 'settings_set_pref',
    'settings:cdp-state': 'settings_cdp_state',
    'settings:cdp-set': 'settings_cdp_set',
    'models:save': 'models_save',
    'models:set-scope': 'models_set_scope',
    'models:test': 'models_test',
    'models:open-window': 'models_open_window',
    'models:close-window': 'models_close_window',
    'aidesc:get': 'aidesc_get',
    'quickcmds:run': 'quickcmds_run',
    'bench-history:add': 'bench_history_add',
    'bench-history:list': 'bench_history_list',
    'bench-history:delete': 'bench_history_delete',
    'bench-history:clear': 'bench_history_clear',
    'fonts:list': 'fonts_list',
    'fonts:import': 'fonts_import',
    'fonts:remove-imported': 'fonts_remove_imported',
    'fonts:save-config': 'fonts_save_config',
    'paths:scan': 'paths_scan',
    // D 批（删除与高危：文件清理 / 维护 / 右键 / 启动项 / 优化 / 外设）
    'fileclean:scan': 'fileclean_scan',
    'fileclean:delete-file': 'fileclean_delete_file',
    'fileclean:execute': 'fileclean_execute',
    'maintenance:tasks': 'maintenance_tasks',
    'maintenance:run': 'maintenance_run',
    'contextmenu:scan': 'contextmenu_scan',
    'contextmenu:toggle': 'contextmenu_toggle',
    'contextmenu:icons': 'contextmenu_icons',
    'contextmenu:open-in-regedit': 'contextmenu_open_in_regedit',
    'contextmenu:restart-explorer': 'contextmenu_restart_explorer',
    'startup:scan': 'startup_scan',
    'startup:toggle': 'startup_toggle',
    'startup:delete': 'startup_delete',
    'startup:openlocation': 'startup_openlocation',
    'startup:open-source': 'startup_open_source',
    'startup:add': 'startup_add',
    'optimizer:run': 'optimizer_run',
    'optimizer:list': 'optimizer_list',
    'optimizer:check-optimized': 'optimizer_check_optimized',
    'optimizer:batch-preflight': 'optimizer_batch_preflight',
    'optimizer:state-overview': 'optimizer_state_overview',
    'optimizer:stale-dismiss': 'optimizer_stale_dismiss',
    'optimizer:list-groups': 'optimizer_list_groups',
    'optimizer:touch-recent': 'optimizer_touch_recent',
    'optimizer:svc-mem-current': 'optimizer_svc_mem_current',
    'optimizer:backup-reg': 'optimizer_backup_reg',
    'optimizer:restore-reg': 'optimizer_restore_reg',
    'optimizer:check-restore': 'optimizer_check_restore',
    'optimizer:create-restore': 'optimizer_create_restore',
    'optimizer:list-restore': 'optimizer_list_restore',
    'optimizer:restore-frequency': 'optimizer_restore_frequency',
    'optimizer:genadvice': 'optimizer_genadvice',
    'optimizer:bcd-enum': 'optimizer_bcd_enum',
    'optimizer:nara-panel': 'optimizer_nara_panel',
    'optimizer:privacy-panel': 'optimizer_privacy_panel',
    'peripheral:query': 'peripheral_query',
    'peripheral:apply': 'peripheral_apply',
    'peripheral:restore-backup': 'peripheral_restore_backup',
    // E 批：appearance（材质读写与广播 / 环境自适应 / 背景图管理 / 外观域偏好）
    'appearance:get-env': 'appearance_get_env',
    'appearance:bg-import': 'appearance_bg_import',
    'appearance:bg-delete': 'appearance_bg_delete',
    'appearance:bg-list': 'appearance_bg_list',
    'appearance:bg-open-dir': 'appearance_bg_open_dir',
    'appearance:get-prefs': 'appearance_get_prefs',
    'appearance:set-pref': 'appearance_set_pref',
    // E 批：elevate（UAC 自提权 + 新旧实例交接）
    'elevate:request': 'elevate_request',
    // E 批：updater（多线路容灾 + minisign 断代）
    'updater:check': 'updater_check',
    'updater:completion': 'updater_completion',
    'updater:download': 'updater_download',
    'updater:cancel-download': 'updater_cancel_download',
    'updater:install': 'updater_install',
    // command-manifest:end channel-map
  };

  // F2-L03：契约层自身的失败也要进用户侧日志（console 用户看不见）；写失败静默，绝不因记日志再抛错。
  function bridgeLog(level, text) {
    try {
      if (window.api && window.api.log) window.api.log.write(level, text).catch(function () {});
    } catch (e) { /* 上报失败不再抛 */ }
  }

  function invokeChannel(channel, args) {
    // F2-L02：hasOwnProperty 判登记——原型链属性（__proto__/constructor）不算合法通道
    if (!Object.prototype.hasOwnProperty.call(CHANNEL_MAP, channel)) {
      bridgeLog('warn', 'tauri-api：未登记通道 ' + channel);
      return Promise.reject(new Error('tauri-api：未登记通道 ' + channel));
    }
    return invokeCore(CHANNEL_MAP[channel], args || {});
  }

  function invokeCore(cmd, args) {
    return internals.invoke(cmd, args || {}, undefined);
  }

  var WINDOW_PLUGIN_COMMANDS = new Set([
    'minimize', 'toggle_maximize', 'close', 'start_dragging',
    'start_resize_dragging', 'is_maximized'
  ]);

  function pluginInvoke(pluginCmd) {
    if (!WINDOW_PLUGIN_COMMANDS.has(pluginCmd)) {
      bridgeLog('warn', 'tauri-api：未登记窗口插件命令 ' + pluginCmd);
      return Promise.reject(new Error('tauri-api：未登记窗口插件命令 ' + pluginCmd));
    }
    // 硬护栏：写类 caption 控制只接受这三态；is_maximized / 拖拽 / 缩放是只读或手势查询，继续放行。
    var captionWriteCommands = pluginCmd === 'minimize' || pluginCmd === 'toggle_maximize' || pluginCmd === 'close';
    if (!captionWriteCommands && pluginCmd !== 'is_maximized' && pluginCmd !== 'start_dragging' && pluginCmd !== 'start_resize_dragging') {
      bridgeLog('warn', 'tauri-api：拒绝非 caption 窗口控制命令 ' + pluginCmd);
      return Promise.reject(new Error('tauri-api：拒绝非 caption 窗口控制命令 ' + pluginCmd));
    }
    var args = { label: currentLabel() };
    // CDP 诊断护栏：把每次 caption 控制调用留痕，确认「点最小化却关窗」是点击映射错还是后端错。
    try {
      var trace = window.__captionInvokeCalls || (window.__captionInvokeCalls = []);
      trace.push({ cmd: pluginCmd, label: args.label, at: Date.now() });
      if (trace.length > 20) trace.shift();
    } catch (e) {}
    if (!args.label) {
      bridgeLog('warn', 'tauri-api：窗口控制缺少 label，拒绝调用 ' + pluginCmd);
      return Promise.reject(new Error('tauri-api：窗口控制缺少 label，拒绝调用 ' + pluginCmd));
    }
    return invokeCore('plugin:window|' + pluginCmd, args);
  }

  /**
   * SEND_MAP：fire-and-forget send 通道的显式映射（与 invoke 集合互斥；条数以 check-channel-map 现算为准）。
   * window:minimize/maximize/close 走窗口插件、app:first-paint 走直连命令，均不经过 sendChannel。
   * 禁止运行时隐式 replace——驼峰域（processManager）隐式转换会拼错 Rust snake_case 命令（Phase 0 发现）。
   */
  var SEND_MAP = {
    'processManager:report': 'process_manager_report'
  };

  /**
   * send 通道：语义是「不等回执」，但必须把回执 promise 交出去 —— resolve(true)=已投递，
   * resolve(false)=失败且已落日志。api 方法一律 `return sendChannel(...)`，不要吞掉回执。
   */
  function sendChannel(channel, args) {
    var cmd = SEND_MAP[channel];
    if (!cmd) {
      console.warn('[tauri-api] 未登记的 send 通道: ' + channel);
      bridgeLog('warn', 'tauri-api：未登记的 send 通道 ' + channel);
      return Promise.resolve(false);
    }
    // send 语义是「不等回执」但不等于出错也瞒着（审查 L13）：返回布尔 promise 供要回执的调用方 await（v2-F17）。
    return invokeCore(cmd, args || {})
      .then(function () { return true; })
      .catch(function (e) {
        console.error('[tauri-api] send 通道失败 ' + channel + ': ' + ((e && e.message) || e));
        bridgeLog('error', 'tauri-api：send 通道失败 ' + channel + ': ' + ((e && e.message) || e));
        return false;
      });
  }

  // 事件：onXxx 必须同步返回 unsubscribe（Electron removeListener 同形状）

  // 订阅后端事件：handler 收到剥掉 Tauri event 信封的 payload（对齐 preload 的 (_, data) => cb(data)），
  // 返回同步可用的退订函数。
  function onEvent(event, handler) {
    var active = true;
    // F2-M01：callbackId 必须留在 onEvent 函数作用域，executor 与退订闭包才能共享同一绑定；
    // 原先困在 Promise executor 内，正常退订闭包引用越界抛 ReferenceError 并泄漏注册回调。
    var callbackId;
    var offPromise = new Promise(function (resolve) {
      callbackId = internals.transformCallback(function (rawEvent) {
        try { handler(rawEvent && rawEvent.payload !== undefined ? rawEvent.payload : rawEvent); }
        catch (e) { console.error('[tauri-api] 事件处理器异常 ' + event, e); }
      });
      invokeCore('plugin:event|listen', {
        event: event,
        target: { kind: 'Any' },
        handler: callbackId
      }).then(function (eventId) {
        resolve(function () {
          // 2.11 的事件插件注入了本地注销表；存在则先注销（与官方 api 同序）
          try {
            if (window.__TAURI_EVENT_PLUGIN_INTERNALS__ &&
                typeof window.__TAURI_EVENT_PLUGIN_INTERNALS__.unregisterListener === 'function') {
              window.__TAURI_EVENT_PLUGIN_INTERNALS__.unregisterListener(event, eventId);
            }
          } catch (e) { bridgeLog('warn', 'tauri-api：事件本地退订异常 ' + event); }
          return invokeCore('plugin:event|unlisten', { event: event, eventId: eventId });
        });
      }).catch(function (e) {
        console.error('[tauri-api] 事件订阅失败 ' + event, e);
        // F2-L08：listen 失败时 transformCallback 已注册的 id 不会自动回收（once=false 只由 unregisterCallback 删除），不显式注销就每次泄漏一个闭包。
        if (typeof internals.unregisterCallback === 'function') internals.unregisterCallback(callbackId);
        bridgeLog('error', 'tauri-api：事件订阅失败 ' + event + ': ' + ((e && e.message) || e));
        resolve(function () {});
      });
    });
    return function unsubscribe() {
      if (!active) return;
      active = false;
      offPromise.then(function (off) {
        Promise.resolve(off()).then(function (result) {
          if (typeof internals.unregisterCallback === 'function') {
            internals.unregisterCallback(callbackId);
          }
          return result;
        }).catch(function () {
          if (typeof internals.unregisterCallback === 'function') {
            internals.unregisterCallback(callbackId);
          }
          bridgeLog('warn', 'tauri-api：事件退订失败 ' + event);
        });
      });
    };
  }

  // window.api：逐方法复刻 preload.js（含参数整形，一个都不能走样）

  var api = {
    /**
     * 绝对路径 → 页面可加载 URL。页源是 http://tauri.localhost，Chromium 拦掉跨源的 file: 子资源
     * （CSP 里留着 `file:` 也放行不了 —— 表现为「路径正确但图/字体就是不出来」），必须走 asset 协议
     * （conf 的 assetProtocol.scope 只放行了 backgrounds 与 fonts）。URL 形态按平台不同，不在前端复刻
     * 规则，直接用注入脚本提供的 convertFileSrc。
     * 这里**不是双轨**：非 Tauri 环境根本加载不到本文件（文件开头 early return），`internals` 也不可能是空。
     * 末尾的 file:/// 只在 convertFileSrc 缺失或抛错时走到，且它本身多半会被 CSP / asset scope 再拦一次
     * —— 所以那一支必须落 warn，让「图不出来」在日志里留痕，而不是静默给个坏 URL。
     */
    pathToUrl: function (filePath) {
      if (!filePath) return '';
      try {
        if (typeof internals.convertFileSrc === 'function') {
          return internals.convertFileSrc(String(filePath));
        }
        bridgeLog('warn', 'tauri-api：注入脚本未提供 convertFileSrc，路径只能退回 file:');
      } catch (e) {
        bridgeLog('warn', 'tauri-api：convertFileSrc 异常，路径只能退回 file: ' + ((e && e.message) || e));
      }
      return 'file:///' + String(filePath).replace(/\\/g, '/').replace(/^\//, '');
    },

    app: {
      getInfo: function () { return invokeChannel('app:get-info'); },
      readUsage: function () { return invokeChannel('app:read-usage'); },
      // 裸标量载荷（preload 直传 url 而非对象）：Tauri 命令必须收到具名参数，此处整形为 { url }
      openExternal: function (url) { return invokeChannel('app:open-external', { url: url }); },
      // 子窗专用窄出口：只传白名单 key，地址在 Rust 侧常量表里（open-external 按主窗判档，子窗调必被拒）
      openDoc: function (key) { return invokeChannel('app:open-doc', { key: key }); }
      // onMemoryTrim 已退役：Rust 侧从无 memory:trim 发射点，订阅恒不回调。
      // 渲染层回收改由 app.js 的 visibilitychange 兜底（外部 js-flags 暴露 gc 时生效）。
    },

    updater: {
      check: function () { return invokeChannel('updater:check'); },
      completion: function () { return invokeChannel('updater:completion'); },
      download: function () { return invokeChannel('updater:download'); },
      cancelDownload: function () { return invokeChannel('updater:cancel-download'); },
      install: function () { return invokeChannel('updater:install'); },
      onState: function (callback) { return onEvent('updater:state-changed', callback); }
    },

    device: {
      scan: function () { return invokeChannel('device:scan'); }
    },

    overview: {
      metrics: function () { return invokeChannel('overview:metrics'); },
      // F2-L01：具名键白名单，不把调用方对象原样透传（后端形参 refresh 为 Option）
      hardware: function (options) {
        if (options === void 0) options = {};
        return invokeChannel('overview:hardware', { refresh: options.refresh });
      }
    },

    window: {
      // C-05（F2-L06）：删掉 minimize / maximize / close 三个**零调用**包装方法。
      // 自绘标题栏按钮走的是本文件内的 `pluginInvoke('minimize' / 'toggle_maximize' / 'close')`
      // 直连（见 caption 按钮处理段），不经由 api.window 这层；包装层留着只会让人
      // 以为「窗口控制有两条路」，实际其中一条已经没人走。
      onFocusState: function (callback) { return bridgeFocusState(callback); },
      onResized: function (callback) { return bridgeResized(callback); },
      // 黑闪握手：与 preload 同逻辑（双 rAF + 200ms 竞速），适配层加载即自动执行一次。
      // C-05（F2-L06）：`notifyFirstPaint` 的**属性**零调用（只有本文件末尾直接调函数），
      // 属性入口删掉，函数本身留着（末尾那一调是黑闪握手的关键路径，不能动）。
    },

    log: {
      write: function (level, message) { return invokeChannel('log:write', { level: level, message: message }); },
      read: function (date) { return invokeChannel('log:read', { date: date }); },
      export: function () { return invokeChannel('log:export'); }
    },

    cleanup: {
      rules: function () { return invokeChannel('cleanup:rules'); },
      // 图片预览前按需放行 asset 协议（只放本次点开的那组图，暴露面不常开）
      allowPreviewAssets: function (scanId, scanType, paths) { return invokeChannel('cleanup:allow-preview-assets', { scanId: scanId, scanType: scanType, paths: paths }); },
      regBackupList: function () { return invokeChannel('cleanup:reg-backup-list'); },
      regBackupRestore: function (file) { return invokeChannel('cleanup:reg-backup-restore', { file: file }); },
      fileBackupList: function () { return invokeChannel('cleanup:file-backup-list'); },
      // B1-批（2026-11-13）：整批还原一次 IPC，后端只解析一次清单；indexes = [0..count)。
      // 旧单条 cleanup:file-backup-restore 整链摘除（D4 零调用方棘轮），单文件语义 = 批量接口 indexes:[i]。
      fileBackupRestoreBatch: function (file, indexes) { return invokeChannel('cleanup:file-backup-restore-batch', { file: file, indexes: indexes }); },
      // 备份清除（2026-11-12）：单个或多项，走回收站；items = [{ kind, name }]
      backupPurge: function (items) { return invokeChannel('cleanup:backup-purge', { items: items }); },
      // partial：扫描范围是勾选项的子集（后端保快照桶并合并；全量扫描传 false）
      scan: function (categories, partial) { return invokeChannel('cleanup:scan', { categories: categories, partial: partial === true }); },
      // 停止扫描：协作式取消，引擎在条目边界提前返回；回执带 cancelled:true
      scanCancel: function () { return invokeChannel('cleanup:scan-cancel'); },
      // toRecycle 只为形状兼容而保留：后端 cleanup_execute 自 v3.3.0 用户裁定起固定永久删
      // （scan_execute.rs 里 to_recycle 恒 false），入参只回一份没人读的 toRecycleIgnored。
      // 新增调用点不得传 true；要摘形参得连带改 cleanup.js 的调用点并重新确认那条裁定。
      execute: function (items, force, toRecycle, autoRebuild) {
        return invokeChannel('cleanup:execute', {
          items: items,
          force: force === true,
          toRecycle: toRecycle === true,
          autoRebuild: autoRebuild === true
        });
      },
      checkLocked: function (ids) { return invokeChannel('cleanup:check-locked', { ids: ids }); },
      killLockedProcesses: function () { return invokeChannel('cleanup:kill-locked-processes'); },
      // C1-1（2026-10-16）：占用查询——用户任意路径 ⇒ 谁占着它（主窗内嵌卡片；
      // 只读，与 check-locked 走同一条 RM 管线；结束进程仍走 killLockedProcesses）
      queryLocked: function (path) { return invokeChannel('cleanup:query-locked', { path: path }); },
      itemDetail: function (id, path) {
        if (path === void 0) path = '';
        return invokeChannel('cleanup:item-detail', { id: id, path: path });
      },
      // G-2 全局年龄策略：只收紧不放宽（档位由后端闸死，前端只是三选一）
      agePolicy: function () { return invokeChannel('cleanup:age-policy'); },
      setAgePolicy: function (days) { return invokeChannel('cleanup:set-age-policy', { days: days }); },
      // G-4：回收站条目数与体积（权威来源，扫描占位行刻意写 0）
      recycleStats: function () { return invokeChannel('cleanup:recycle-stats'); },
      // G-4：清空回收站（不可逆；渲染层必须先走 confirmDanger 再调）
      emptyRecycleBin: function () { return invokeChannel('cleanup:empty-recycle-bin'); },
      // G-4 修订（2026-10-07）：回收站行「明细」= 打开系统回收站（幂等，无危险确认）
      openRecycleBin: function () { return invokeChannel('cleanup:open-recycle-bin'); },
      onScanProgress: function (callback) { return onEvent('cleanup:scan-progress', callback); },
      // 2026-10-12：执行逐项进度（每项开工推一次：第 k/N 项 + 名称）
      onExecuteProgress: function (callback) { return onEvent('cleanup:execute-progress', callback); }
    },

    runtimes: {
      collect: function () { return invokeChannel('runtimes:collect'); },
      install: function (actionId) { return invokeChannel('runtimes:install', { actionId: actionId }); },
      onProgress: function (callback) { return onEvent('runtimes:install-progress', callback); }
    },

    // R1（2026-10-01）：`pwsh` 命名空间随 pwsh:status 通道整链摘除——右键图标改原生取图后本应用不再有 PS7 使用者，探测失去对象。

    finder: {
      // 具名键白名单（2026-11-01）：原先 Object.assign 整体透传，载荷键永远进不了 check-channel-map 的
      // D6 参数名对拍；键集合必须与 Rust 形参一一对应，多传 / 少传都由 D6 判红。
      scan: function (scanType, opts) {
        if (opts == null) opts = {};
        return invokeChannel('finder:scan', {
          scanType: scanType, paths: opts.paths, minSize: opts.minSize, minSizeMb: opts.minSizeMb
        });
      },
      delete: function (items) {
        return invokeChannel('finder:delete', { items: items });
      },
      onProgress: function (callback) { return onEvent('finder:progress', callback); },
      deleteManifest: function () { return invokeChannel('finder:delete-manifest'); },
      openBackupDir: function () { return invokeChannel('finder:open-backup-dir'); },
      ignoreFolder: function (path) { return invokeChannel('finder:ignore-folder', { path: path }); },
      ignoreList: function () { return invokeChannel('finder:ignore-list'); },
      ignoreRemove: function (path) { return invokeChannel('finder:ignore-remove', { path: path }); }
    },

    uninstall: {
      list: function (scope) { return invokeChannel('uninstall:list', { scope: scope }); },
      run: function (appId) { return invokeChannel('uninstall:run', { appId: appId }); },
      modify: function (appId, mode) { return invokeChannel('uninstall:modify', { appId: appId, mode: mode }); },
      residueScan: function (appId) { return invokeChannel('uninstall:residue-scan', { appId: appId }); },
      residueExecute: function (appId, targets, backup) { return invokeChannel('uninstall:residue-execute', { appId: appId, targets: targets, backup: !!backup }); },
      dirSize: function (path) { return invokeChannel('uninstall:dir-size', { path: path }); },
      regBackupList: function () { return invokeChannel('uninstall:reg-backup-list'); },
      regBackupRestore: function (file) { return invokeChannel('uninstall:reg-backup-restore', { file: file }); },
      batchList: function () { return invokeChannel('uninstall:batch-list'); },
      batchRestore: function (batchId) { return invokeChannel('uninstall:batch-restore', { batchId: batchId }); },
      reportList: function () { return invokeChannel('uninstall:report-list'); },
      reportGet: function (batchId) { return invokeChannel('uninstall:report-get', { batchId: batchId }); },
      appxLogo: function (logoPath) { return invokeChannel('uninstall:appx-logo', { logoPath: logoPath }); }
    },

    contextmenu: {
      scan: function (refresh) {
        if (refresh === void 0) refresh = false;
        return invokeChannel('contextmenu:scan', { refresh: refresh });
      },
      toggle: function (items) { return invokeChannel('contextmenu:toggle', { items: items }); },
      icons: function (items) { return invokeChannel('contextmenu:icons', { items: items }); },
      openInRegedit: function (regPath) { return invokeChannel('contextmenu:open-in-regedit', { regPath: regPath }); },
      restartExplorer: function () { return invokeChannel('contextmenu:restart-explorer'); },
    },

    modal: {
      // F2-M01：后端 modal_open/modal_close 的形参名是 info，Tauri 按顶层具名键取参。
      // 把 info 字段铺到顶层会让后端收到 None、全部弹窗开/关日志塌成同一个标签，必须整形成 { info }。
      open: function (info) { return invokeChannel('modal:open', { info: Object.assign({}, info) }); },
      close: function (info) { return invokeChannel('modal:close', { info: Object.assign({}, info) }); }
    },

    diag: {
      dwmConflict: function () { return invokeChannel('diag:dwm-conflict'); }
    },

    // 审查 v2-F4：`settings:save` 整链摘除（零调用方的死写入通道，AI 配置写入归 models 域）；将来开配置页走 models:save，别复活这条。
    settings: {
      load: function () { return invokeChannel('settings:load'); },
      // v4 P2-13：偏好键读写（get 返回 {success, data:{键:值|null}}；set 进白名单键）
      getPrefs: function () { return invokeChannel('settings:get-prefs'); },
      setPref: function (key, value) { return invokeChannel('settings:set-pref', { key: key, value: value }); },
      // CDP 远程调试：state 回三态（当前生效 / 下次启动意图 / 需不需要重启），set 只改意图
      cdpState: function () { return invokeChannel('settings:cdp-state'); },
      cdpSet: function (enabled) { return invokeChannel('settings:cdp-set', { enabled: enabled }); }
    },

    intro: {
      load: function () { return invokeChannel('intro:load'); }
    },

    modelsWindow: {
      open: function () { return invokeChannel('models:open-window'); },
      close: function () { return invokeChannel('models:close-window'); }
    },

    models: {
      save: function (key, config, scope) { return invokeChannel('models:save', { key: key, config: config, scope: scope }); },
      setScope: function (scope, key) { return invokeChannel('models:set-scope', { scope: scope, key: key }); },
      test: function (key, config) { return invokeChannel('models:test', { key: key, config: config }); }
    },

    fonts: {
      list: function () { return invokeChannel('fonts:list'); },
      importFont: function () { return invokeChannel('fonts:import'); },
      removeImported: function () { return invokeChannel('fonts:remove-imported'); },
      saveConfig: function (config) { return invokeChannel('fonts:save-config', { config: config }); }
    },

    appearance: {
      // 材质读写与广播（getMaterial / setMaterial / setMaterialEnabled / onMaterialChanged）
      // 已随表面实色化整链退役（方案 v1.6 §5.6 + check-channel-map RETIRED 2026-11-21）。
      getEnv: function () { return invokeChannel('appearance:get-env'); },
      onEnvState: function (callback) { return onEvent('appearance:env-state', callback); },
      importBg: function () { return invokeChannel('appearance:bg-import'); },
      deleteBg: function (file) { return invokeChannel('appearance:bg-delete', { file: file }); },
      listBg: function () { return invokeChannel('appearance:bg-list'); },
      openBgDir: function () { return invokeChannel('appearance:bg-open-dir'); },
      getPrefs: function () { return invokeChannel('appearance:get-prefs'); },
      setPref: function (key, value) { return invokeChannel('appearance:set-pref', { key: key, value: value }); }
    },

    aidesc: {
      // detail 只给 scope='residue' 用：{target,kind,class}，后端按白名单筛后再进 prompt
      get: function (name, company, force, scope, detail) {
        return invokeChannel('aidesc:get', { name: name, company: company, force: force, scope: scope, detail: detail || null });
      }
    },

    diskbench: {
      run: function (options) { return invokeChannel('diskbench:run', { options: options }); },
      onProgress: function (cb) { return onEvent('diskbench:progress', cb); }
    },

    realtime: {
      adapters: function () { return invokeChannel('realtime:adapters'); },
      sample: function () { return invokeChannel('realtime:sample'); },
      loss: function () { return invokeChannel('realtime:loss'); },
      reportSave: function (data) { return invokeChannel('realtime:report-save', { data: data }); },
      reportList: function () { return invokeChannel('realtime:report-list'); },
      reportGet: function (name) { return invokeChannel('realtime:report-get', { name: name }); },
      reportDelete: function (name) { return invokeChannel('realtime:report-delete', { name: name }); },
      reportClear: function () { return invokeChannel('realtime:report-clear'); }
    },

    benchHistory: {
      add: function (record) { return invokeChannel('bench-history:add', { record: record }); },
      list: function () { return invokeChannel('bench-history:list'); },
      delete: function (id) { return invokeChannel('bench-history:delete', { id: id }); },
      clear: function () { return invokeChannel('bench-history:clear'); }
    },

    elevate: {
      request: function (launchToken) { return launchToken == null ? invokeChannel('elevate:request') : invokeChannel('elevate:request', { launchToken: launchToken }); },
      onNotice: function (callback) { return onEvent('elevate:notice', callback); }
    },


    paths: {
      scan: function () { return invokeChannel('paths:scan'); },
      load: function () { return invokeChannel('paths:load'); },
      save: function (key, value) { return invokeChannel('paths:save', { key: key, value: value }); },
      browse: function (title, defaultPath) { return invokeChannel('paths:browse', { title: title, defaultPath: defaultPath }); },
      appIcon: function (installPath, exeCandidates) {
        return invokeChannel('paths:app-icon', { installPath: installPath, exeCandidates: exeCandidates });
      },
      fileIcon: function (filePath) { return invokeChannel('paths:file-icon', { filePath: filePath }); }
    },

    fileclean: {
      scan: function (scanType, customPath) {
        return invokeChannel('fileclean:scan', {
          scanType: scanType, customPath: customPath
        });
      },
      execute: function (files) { return invokeChannel('fileclean:execute', { files: files }); },
      deleteFile: function (filePath) { return invokeChannel('fileclean:delete-file', { filePath: filePath }); }
    },

    maintenance: {
      tasks: function () { return invokeChannel('maintenance:tasks'); },
      run: function (taskId) { return invokeChannel('maintenance:run', { taskId: taskId }); },
      onOutput: function (callback) { return onEvent('maintenance:output', callback); }
    },


    netcheck: {
      collect: function () { return invokeChannel('netcheck:collect'); },
      repair: function (actionId) { return invokeChannel('netcheck:repair', { actionId: actionId }); }
    },

    memory: {
      info: function () { return invokeChannel('memory:info'); },
      clean: function (items) { return invokeChannel('memory:clean', { items: items }); },
      stubbornKill: function () { return invokeChannel('memory:stubborn-kill'); },
      processes: function () { return invokeChannel('memory:processes'); },
      kill: function (pid) { return invokeChannel('memory:kill', { pid: pid }); }
    },

    processManager: {
      openWindow: function () { return invokeChannel('processManager:open-window'); },
      closeWindow: function () { return invokeChannel('processManager:close-window'); },
      // 回执透传（2026-11-01）：sendChannel 返回 Promise<boolean>，此前这里把它丢掉，与「要回执的调用方
      // 可以 await」的契约相反；载荷同时收窄为具名键（updatedAt 由后端 now_ms 生成，前端那份从未被读）。
      report: function (payload) {
        var input = payload || {};
        return sendChannel('processManager:report', { totalCount: input.totalCount });
      },
      onUpdate: function (callback) { return onEvent('processManager:update', callback); }
    },

    peripheralWindow: {
      query: function () { return invokeChannel('peripheral:query'); },
      apply: function (options) { return invokeChannel('peripheral:apply', { options: options }); },
      restoreBackup: function (ok) { return invokeChannel('peripheral:restore-backup', { confirmedHighRisk: ok === true }); }
    },

    residueWindow: {
      // v0.7.0：残留面板整块搬进这扇窗，卸载成功后带目标进来。appId 只是「提示后端扫哪个」，真正的取值闸在 Rust 侧
      // （开窗前一次、执行链再一次），这里空串一律不送，免得把 `?app=` 空值当成合法目标。
      openWindow: function (appId) {
        return invokeChannel('residue:open-window', appId ? { appId: appId } : undefined);
      },
      closeWindow: function () { return invokeChannel('residue:close-window'); },
      // 副窗已开着时主窗又点了「查残留」：新目标走事件进来（能力面已授 core:event:allow-listen）
      onTarget: function (callback) { return onEvent('residue:target', function (payload) { callback(payload); }); }
    },

    quickCmds: {
      // 裸标量载荷：preload 直传 id 字符串，Tauri 侧整形为 { id }
      run: function (id) { return invokeChannel('quickcmds:run', { id: id }); }
    },

    optimizer: {
      run: function (optionId, params) { return invokeChannel('optimizer:run', { optionId: optionId, params: params }); },
      list: function () { return invokeChannel('optimizer:list'); },
      genAdvice: function (optionId) { return invokeChannel('optimizer:genadvice', { optionId: optionId }); },
      checkRestore: function () { return invokeChannel('optimizer:check-restore'); },
      createRestore: function () { return invokeChannel('optimizer:create-restore'); },
      listRestore: function () { return invokeChannel('optimizer:list-restore'); },
      restoreFrequency: function () { return invokeChannel('optimizer:restore-frequency'); },
      // ids 缺省（不传）= 后端对整个优化目录做一次静默只读体检（启动时全量检测）；显式传 id 数组 = 只检指定项。两种都不改任何系统状态。
      checkOptimized: function (ids) {
        return arguments.length === 0 || ids == null
          ? invokeChannel('optimizer:check-optimized', {})
          : invokeChannel('optimizer:check-optimized', { ids: ids });
      },
      batchPreflight: function (ids, restore) { return invokeChannel('optimizer:batch-preflight', { ids: ids, restore: !!restore }); },
      svcMemCurrent: function () { return invokeChannel('optimizer:svc-mem-current'); },
      backupReg: function (optionId) { return invokeChannel('optimizer:backup-reg', { optionId: optionId }); },
      restoreReg: function (optionId) { return invokeChannel('optimizer:restore-reg', { optionId: optionId }); },
      stateOverview: function () { return invokeChannel('optimizer:state-overview'); },
      staleDismiss: function (ids) { return invokeChannel('optimizer:stale-dismiss', { ids: ids }); },
      listGroups: function () { return invokeChannel('optimizer:list-groups'); },
      touchRecent: function (optionId) { return invokeChannel('optimizer:touch-recent', { optionId: optionId }); },
      bcdEnum: function () { return invokeChannel('optimizer:bcd-enum'); },
      naraPanel: function () { return invokeChannel('optimizer:nara-panel'); },
      privacyPanel: function () { return invokeChannel('optimizer:privacy-panel'); },
      onProgress: function (callback) { return onEvent('optimizer:progress', callback); }
    },

    system: {
      // F2-L01：具名键白名单（后端 refresh 为 Option，调用方多为无参 ⇒ 只透出 refresh）
      diskType: function (opts) {
        if (opts === void 0) opts = {};
        return invokeChannel('system:disk-type', { refresh: opts.refresh });
      },
      // 固定磁盘盘符列表（finder 大文件/空文件页盘符点选器，2026-09-28 六轮拍板）
      diskList: function () { return invokeChannel('system:disk-list'); }
    },

    // syspanel（P2 §3.6）：电源计划读写 + 虚拟内存读写；主窗 Windows设置 页专用
    syspanel: {
      powerPlanGet: function () { return invokeChannel('syspanel:power-plan-get'); },
      powerPlanApply: function (guid) { return invokeChannel('syspanel:power-plan-apply', { guid: guid }); },
      powerSettingsDump: function (schemeGuid) { return invokeChannel('syspanel:power-settings-dump', { schemeGuid: schemeGuid }); },
      powerPlanDuplicate: function (sourceGuid, name) { return invokeChannel('syspanel:power-plan-duplicate', { sourceGuid: sourceGuid, name: name }); },
      powerPlanRename: function (guid, name) { return invokeChannel('syspanel:power-plan-rename', { guid: guid, name: name }); },
      powerPlanDelete: function (guid, confirmedHighRisk) { return invokeChannel('syspanel:power-plan-delete', { guid: guid, confirmedHighRisk: !!confirmedHighRisk }); },
      powerPlanImport: function () { return invokeChannel('syspanel:power-plan-import'); },
      powerPlanExport: function (guid) { return invokeChannel('syspanel:power-plan-export', { guid: guid }); },
      powerSettingsUnlock: function (schemeGuid) { return invokeChannel('syspanel:power-settings-unlock', { schemeGuid: schemeGuid }); },
      powerSettingsApply: function (schemeGuid, changes, applyActive) { return invokeChannel('syspanel:power-settings-apply', { schemeGuid: schemeGuid, changes: changes || [], applyActive: !!applyActive }); },
      powerSettingsRevert: function (schemeGuid, sessionId) { return invokeChannel('syspanel:power-settings-revert', { schemeGuid: schemeGuid, sessionId: sessionId }); },
      powerSettingsCompare: function (subgroupGuid, settingGuid) { return invokeChannel('syspanel:power-settings-compare', { subgroupGuid: subgroupGuid, settingGuid: settingGuid }); },
      powerSettingsOpenRegedit: function (subgroupGuid, settingGuid) { return invokeChannel('syspanel:power-settings-open-regedit', { subgroupGuid: subgroupGuid, settingGuid: settingGuid }); },
      powerUltimateEnable: function () { return invokeChannel('syspanel:power-ultimate-enable'); },
      powerHideHighPerformance: function (confirmedHighRisk) { return invokeChannel('syspanel:power-hide-high-performance', { confirmedHighRisk: !!confirmedHighRisk }); },
      powerRestoreHighPerformance: function () { return invokeChannel('syspanel:power-restore-high-performance'); },
      // 提权重启接回编辑态：新实例首帧后主进程发一次（lib.rs），消费者在 app.js。
      onEditIntent: function (callback) { return onEvent('syspanel:edit-intent', callback); },
      pagefileState: function () { return invokeChannel('syspanel:pagefile-state'); },
      // 高危：confirmedHighRisk 必须由**调用点**传入（v4-K05：此前桥接层硬编码 true，等于任何调用点天生「已确认」，
      // 后端那道确认闸对渲染层结构性失效）。调用点要先弹 red 档确认（syspanel.js 的 applyPagefile）再传凭据进来。
      pagefileApply: function (managed, entries, confirmedHighRisk) {
        return invokeChannel('syspanel:pagefile-apply', {
          managed: managed,
          entries: entries || [],
          confirmedHighRisk: !!confirmedHighRisk
        });
      }
    },

    startup: {
      scan: function (refresh) {
        if (refresh === void 0) refresh = false;
        return invokeChannel('startup:scan', { refresh: refresh });
      },
      toggle: function (items, enable) { return invokeChannel('startup:toggle', { items: items, enable: enable }); },
      remove: function (items) { return invokeChannel('startup:delete', { items: items }); },
      openLocation: function (targetPath) { return invokeChannel('startup:openlocation', { path: targetPath }); },
      // B-6 增强：同时打开软件位置与其登记来源（注册表键 / 计划任务落盘文件）
      // F2-L01：写死 5 个具名键再转发，真源不下放到调用方（startup.js）——后端形参 camel→snake 归一。
      openSource: function (coords) {
        if (coords === void 0) coords = {};
        return invokeChannel('startup:open-source', {
          path: coords.path,
          source: coords.source,
          regPath: coords.regPath,
          taskPath: coords.taskPath,
          taskName: coords.taskName
        });
      },
      add: function () { return invokeChannel('startup:add', {}); }
    }
  };

  // window:focus-state / window:resized：Tauri 核心窗口事件桥接（Phase 0 草案，A 批双跑对照时逐字段校准；
  // 当前载荷形状按 main.js notifyRendererResize 复刻）

  function bridgeFocusState(callback) {
    var offs = [
      onTauriWindowEvent('tauri://focus', function () { callback({ focused: true }); }),
      onTauriWindowEvent('tauri://blur', function () { callback({ focused: false }); })
    ];
    return function () { offs.forEach(function (off) { off(); }); };
  }

  var resizeSubscribers = new Set();
  var resizeFlushQueued = false;
  var pendingResizeBounds = null;

  function flushResized() {
    resizeFlushQueued = false;
    var bounds = pendingResizeBounds;
    pendingResizeBounds = null;
    if (!bounds) return;
    pluginInvoke('is_maximized').then(function (maximized) {
      var payload = { width: bounds.width, height: bounds.height, maximized: !!maximized };
      resizeSubscribers.forEach(function (callback) {
        try { callback(payload); } catch (e) {
          bridgeLog('error', 'tauri-api：窗口 resize 订阅回调失败 ' + ((e && e.message) || e));
        }
      });
      syncMaximizeVisual(!!maximized);
    }).catch(function (e) {
      bridgeLog('error', 'tauri-api：窗口最大化状态查询失败 ' + ((e && e.message) || e));
      var payload = { width: bounds.width, height: bounds.height, maximized: false };
      resizeSubscribers.forEach(function (callback) {
        try { callback(payload); } catch (e2) {
          bridgeLog('error', 'tauri-api：窗口 resize 订阅回调失败 ' + ((e2 && e2.message) || e2));
        }
      });
      syncMaximizeVisual(false);
    });
  }

  function bridgeResized(callback) {
    resizeSubscribers.add(callback);
    var off = onTauriWindowEvent('tauri://resize', function (size) {
      // Tauri 给物理像素，Electron 发的是 getContentBounds 逻辑像素
      var scale = window.devicePixelRatio || 1;
      var bounds = {
        width: Math.round((size && size.width || 0) / scale),
        height: Math.round((size && size.height || 0) / scale)
      };
      pendingResizeBounds = bounds;
      if (!resizeFlushQueued) {
        resizeFlushQueued = true;
        Promise.resolve().then(flushResized);
      }
    });
    // 退订必须同时摘除 Set 成员：只解绑 tauri://resize 时，flushResized 仍会向已退订回调派发，闭包也无法回收
    return function () {
      resizeSubscribers.delete(callback);
      off();
    };
  }

  // 与 onEvent 相同，但语义上标记为 tauri:// 核心窗口事件
  function onTauriWindowEvent(name, cb) { return onEvent(name, cb); }

  // 黑闪握手：DOMContentLoaded 后双 rAF（200ms 竞速兜底）通知 Rust show()

  // 真幂等（F3-M08）：守卫必须在模块作用域——此前 `var sent = false` 是每次调用的闭包变量 ⇒ 两次调用 = 两份 DCL 监听
  // + 两份双 rAF + 两份 200ms 竞速 + 两次 `app_first_paint` invoke；后端「只认首个通知」把症状盖住了，
  // 但白名单/审计看到的是「一次握手发了两回」。
  var firstPaintSent = false;

  function notifyFirstPaint() {
    function send() {
      if (firstPaintSent) return;
      firstPaintSent = true;
      // app:first-paint 是 onSafe 的 send 通道、不在 invoke 的 CHANNEL_MAP 内：直连 Rust snake_case 命令，
      // 不兑现会走 Rust 兜底超时。（send/invoke 条数以 node tools/check-channel-map.mjs 现算为准，不写死）
      invokeCore('app_first_paint').catch(function (e) { bridgeLog('warn', '首次绘制上报失败: ' + ((e && e.message) || e)); });
    }
    function arm() {
      requestAnimationFrame(function () { requestAnimationFrame(send); });
      setTimeout(send, 200);
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', arm, { once: true });
    } else {
      arm();
    }
  }

  // 自绘 caption 三按钮 + 拖动 + 8 向缩放命中区（D3，Phase 0 实测件）
  // 样式注入遵守 CSP：style-src 已含 'unsafe-inline'；脚本仍全部外链。
  // 尺寸仍为字面值、颜色已 token 化；整块迁移（样式并入 main.css、命中区选型：自绘命中区 vs tao 原生 resize 边框）待 Phase 2 裁定。

  var EDGE_SIZE = 6;   // 边缘命中厚度 px
  var CORNER_SIZE = 14; // 角区命中 px

  function injectCaptionStyles() {
    if (document.getElementById('tauri-caption-style')) return;
    var style = document.createElement('style');
    style.id = 'tauri-caption-style';
    style.textContent = [
      // 高度必须与 main.css .titlebar（36px）一致：46px 时代字形中心比品牌行低 5px（真机目检实锤）。
      // F2-L05：caption 必须高于 NE 缩放热区（100001），关闭按钮右上角才优先命中。
      '.tauri-caption{position:fixed;top:0;right:0;height:36px;display:flex;gap:2px;align-items:center;padding-right:8px;z-index:100002;',
      '  -webkit-user-select:none;user-select:none;}',
      '.tauri-caption-btn{width:46px;height:36px;border:0;background:transparent;cursor:default;',
      '  display:flex;align-items:center;justify-content:center;padding:0;color:var(--fg-primary);',
      '  opacity:.88;transition:opacity .12s ease,transform .12s ease;}',
      '.tauri-caption-btn svg{width:12px;height:12px;stroke:currentColor;fill:none;stroke-width:1.4;}',
      '.tauri-caption-btn:hover{background:var(--bg-card-hover);opacity:1;}',
      '.tauri-caption-btn:active{background:var(--bg-card-hover);transform:scale(.96);}',
      '.tauri-caption-btn[data-act=close]:hover{background:var(--danger);color:var(--danger-text);opacity:1;}',
      '.tauri-caption-btn[data-act=close]:active{background:var(--danger);color:var(--danger-text);}',
      '.tauri-caption-btn[data-act=maximize] .tauri-cap-restore{display:none;}',
      'body.tauri-maximized .tauri-caption-btn[data-act=maximize] .tauri-cap-max{display:none;}',
      'body.tauri-maximized .tauri-caption-btn[data-act=maximize] .tauri-cap-restore{display:block;}',
      '.tauri-resize-zone{position:fixed;z-index:99999;}',
      '.tauri-resize-zone[data-dir=n]{top:0;left:0;right:0;height:' + EDGE_SIZE + 'px;cursor:n-resize;}',
      '.tauri-resize-zone[data-dir=s]{bottom:0;left:0;right:0;height:' + EDGE_SIZE + 'px;cursor:s-resize;}',
      '.tauri-resize-zone[data-dir=w]{top:0;bottom:0;left:0;width:' + EDGE_SIZE + 'px;cursor:w-resize;}',
      '.tauri-resize-zone[data-dir=e]{top:0;bottom:0;right:0;width:' + EDGE_SIZE + 'px;cursor:e-resize;}',
      '.tauri-resize-zone[data-dir=ne]{top:0;right:0;width:' + CORNER_SIZE + 'px;height:' + CORNER_SIZE + 'px;cursor:ne-resize;z-index:100001;}',
      '.tauri-resize-zone[data-dir=nw]{top:0;left:0;width:' + CORNER_SIZE + 'px;height:' + CORNER_SIZE + 'px;cursor:nw-resize;z-index:100001;}',
      '.tauri-resize-zone[data-dir=se]{bottom:0;right:0;width:' + CORNER_SIZE + 'px;height:' + CORNER_SIZE + 'px;cursor:se-resize;z-index:100001;}',
      '.tauri-resize-zone[data-dir=sw]{bottom:0;left:0;width:' + CORNER_SIZE + 'px;height:' + CORNER_SIZE + 'px;cursor:sw-resize;z-index:100001;}',
      'body.tauri-maximized .tauri-resize-zone{display:none;}'
    ].join('');
    document.head.appendChild(style);
  }

  function capSvg(inner) {
    return '<svg viewBox="0 0 12 12" aria-hidden="true">' + inner + '</svg>';
  }

  function injectCaption() {
    if (document.querySelector('.tauri-caption')) return;
    // 审查 M4：自绘 caption 只给主窗装。三个子窗（models / processManager / residue）建窗时没关原生装饰，标题栏本来就由系统提供，
    // 这层叠加件在它们身上只是「点了会去要 close/drag/resize 权限」的空壳——正是它逼着 capabilities 给所有窗口发
    // allow-close；去掉叠加件，权限就能收回主窗一处（见 capabilities/default.json 与 subwindows.json 的拆分）。
    if (currentLabel() !== 'main') return;
    injectCaptionStyles();

    var bar = document.createElement('div');
    bar.className = 'tauri-caption';
    // 审查 v2-F8：`decorations(false)`（src-tauri/src/lib.rs 主窗 builder）已排除原生标题栏，这套自绘按钮是最小化/最大化/关闭的**唯一**入口。
    // 原先三个按钮都带 `tabindex="-1"`，纯键盘用户完全不可达（`ds.js` 的焦点陷阱选择器也排除 `[tabindex="-1"]`），且
    // `src/index.html` 的标题栏注释还留着「由 Windows 原生 `titleBarOverlay` 渲染」的过时说法。这里去掉限制，容器升级为 `role="toolbar"`。
    bar.setAttribute('role', 'toolbar');
    bar.setAttribute('aria-label', '窗口控制');
    bar.innerHTML =
      '<button type="button" class="tauri-caption-btn" data-act="minimize" aria-label="最小化">' +
        capSvg('<line x1="2" y1="6" x2="10" y2="6"/>') + '</button>' +
      '<button type="button" class="tauri-caption-btn" data-act="maximize" aria-label="最大化/还原">' +
        '<svg class="tauri-cap-max" viewBox="0 0 12 12" aria-hidden="true"><rect x="2.5" y="2.5" width="7" height="7"/></svg>' +
        '<svg class="tauri-cap-restore" viewBox="0 0 12 12" aria-hidden="true"><rect x="3.5" y="1.5" width="6" height="6"/><path d="M2 4v6h6"/></svg>' +
      '</button>' +
      '<button type="button" class="tauri-caption-btn" data-act="close" aria-label="关闭">' +
        capSvg('<line x1="2.5" y1="2.5" x2="9.5" y2="9.5"/><line x1="9.5" y1="2.5" x2="2.5" y2="9.5"/>') + '</button>';
    document.body.appendChild(bar);

    bar.addEventListener('click', function (e) {
      var btn = e.target.closest && e.target.closest('.tauri-caption-btn');
      if (!btn) return;
      var act = btn.getAttribute('data-act');
      if (act === 'minimize') pluginInvoke('minimize').catch(function (e) {
        // A2-L03：同文件 maximize/drag/resize 都留痕，只有 minimize 漏接 reject。
        if (window.app && window.app.log) window.app.log('warn', '窗口最小化失败: ' + ((e && e.message) || e));
      });
      else if (act === 'maximize') pluginInvoke('toggle_maximize').then(refreshMaximizeVisual).catch(function (e) {
        // NEW-4（L3 2026-10-01）：最大化切换失败必须留痕（与下方拖拽失败同一口径），不能无声
        if (window.app && window.app.log) window.app.log('warn', '窗口最大化切换失败: ' + ((e && e.message) || e));
      });
      else if (act === 'close') pluginInvoke('close').catch(function (e) {
        // F2-L04：与 minimize/maximize/drag/resize 同口径留痕——此前 close 是浮动 Promise，
        // reject 只被 unhandledrejection 兜成「未处理拒绝」，丢的是「哪个按钮失败」的语义。
        if (window.app && window.app.log) window.app.log('warn', '窗口关闭失败: ' + ((e && e.message) || e));
      });
    });

    ['n', 's', 'w', 'e', 'ne', 'nw', 'se', 'sw'].forEach(function (dir) {
      var zone = document.createElement('div');
      zone.className = 'tauri-resize-zone';
      zone.setAttribute('data-dir', dir);
      document.body.appendChild(zone);
      zone.addEventListener('mousedown', function (e) {
        if (e.button !== 0) return;
        e.preventDefault();
        // ResizeDirection 序列化为 PascalCase 字符串（与 @tauri-apps/api 2.11.1 一致）
        var value = ({
          n: 'North', s: 'South', w: 'West', e: 'East',
          ne: 'NorthEast', nw: 'NorthWest', se: 'SouthEast', sw: 'SouthWest'
        })[dir];
        invokeCore('plugin:window|start_resize_dragging', { label: currentLabel(), value: value }).catch(function (e) {
          // 审查 v3-L2：拖拽失败的表现是「拖不动边框」，此前完全静默（连日志都没有）。
          // 至少留痕，便于定位是窗口已销毁还是插件能力缺失。
          if (window.app && window.app.log) window.app.log('warn', '窗口缩放拖拽失败: ' + (e && e.message ? e.message : e));
        });
      });
    });

    // 标题栏拖动 + 双击最大化（#titlebar 是渲染层既有拖带；按钮区排除）
    document.addEventListener('mousedown', function (e) {
      if (e.button !== 0) return;
      if (e.target.closest && (e.target.closest('.tauri-caption') || e.target.closest('.tauri-resize-zone'))) return;
      var titlebar = e.target.closest && e.target.closest('#titlebar');
      if (!titlebar) return;
      e.preventDefault();
      pluginInvoke('start_dragging').catch(function (e) {
        // 审查 v3-L2：同上，标题栏拖动失败需留痕
        if (window.app && window.app.log) window.app.log('warn', '标题栏拖动失败: ' + (e && e.message ? e.message : e));
      });
    }, true);
    document.addEventListener('dblclick', function (e) {
      var titlebar = e.target.closest && e.target.closest('#titlebar');
      if (!titlebar) return;
      if (e.target.closest && e.target.closest('.tauri-caption')) return;
      pluginInvoke('toggle_maximize').then(refreshMaximizeVisual).catch(function (e) {
        if (window.app && window.app.log) window.app.log('warn', '窗口最大化切换失败: ' + ((e && e.message) || e));
      });
    });

    refreshMaximizeVisual();
  }

  function syncMaximizeVisual(maximized) {
    document.body.classList.toggle('tauri-maximized', maximized);
  }
  function refreshMaximizeVisual() {
    pluginInvoke('is_maximized').then(function (m) {
      syncMaximizeVisual(!!m);
    }).catch(function (e) {
      bridgeLog('error', 'tauri-api：窗口最大化状态刷新失败 ' + ((e && e.message) || e));
    });
  }

  function initCaption() {
    if (document.body) injectCaption();
    else document.addEventListener('DOMContentLoaded', injectCaption, { once: true });
  }

  // 挂载

  // F2-L07：这里只锁了 window 上 api 的顶层绑定（writable/configurable=false ⇒ 不可整体替换），
  // 成员对象不冻结、可写可删——不是 contextBridge 那种深层只读代理。渲染层从不给 window.api 赋值，
  // 故按现状措辞，别再声称「只读代理」。
  Object.defineProperty(window, 'api', {
    value: api,
    writable: false,
    configurable: false
  });

  // F4a1-L09 的前端导出面 `window.ipcLimits.pendingAddMaxItems` 随「登记重启后删除」
  // 注册入口于 2026-11-02 一并退役：本仓已无单批登记上限，故整个 defineProperty 撤除，
  // 不留空对象。

  // Phase 0 的 window.__trimSpike 探针已随 commands/spike.rs 一并删除：更要紧的是它导出的 `raw: invokeCore` ——
  // 那等于把「直调任意 Rust 命令」的入口挂在 window 上，绕过上面手工挑选的 window.api 白名单。
  // C-05（F2-L07）口径订正：删掉的是 `__trimSpike.raw` 这个**别名**；平台底层的
  // `window.__TAURI_INTERNALS__.invoke` 仍然存在（本注释不宣称「平台层被封死」）。
  // 安全边界靠的是「window.api 白名单 + capability 权限」两道，不是靠删一个别名 ——
  // 删别名只是别在门口挂一块写着「此路不通」的牌子。
  // 调试要看通道名就读 tools/check-channel-map.mjs 的输出，不要重开这个口子。

  // 渲染层诊断上报（N3，2026-09-29 借鉴杰瑞调机助手的 boot.log 做法）：JS 异常与未处理的 Promise 拒绝此前只在
  // DevTools 里、用户侧完全不可见，白屏与材质不渲染（v2-U4）因此无从诊断，而 AGENTS §4 也不允许随手起前台窗口目检。
  // 走**既有** log:write 通道（本轮补了清洗：换行、长度、level 白名单），不新开 IPC 面。
  (function installRendererDiagnostics() {
    if (window.__trimDiagInstalled) return;
    window.__trimDiagInstalled = true;
    var MAX_REPORTS = 20; // 一处循环里持续抛错不能把日志刷爆（防成环的真正护栏是条数上限，不是 try/catch）
    var sent = 0;
    function report(kind, detail) {
      if (sent >= MAX_REPORTS) return;
      sent += 1;
      try {
        // F2-L05：log.write 返回的是 Promise，同步 try/catch 抓不到它的 reject；必须挂 .catch，
        // try/catch 只兜「window.api.log 不存在」这类同步抛错。
        window.api.log.write('error', '渲染层' + kind + '：' + String(detail == null ? '' : detail).slice(0, 500))
          .catch(function () { /* 上报自身失败不再抛，防「记错误导致新错误」 */ });
      } catch (e) {
        // 上报本身失败绝不再抛
      }
    }
    // capture 阶段才能收到 img/link/script 的加载失败（它们不冒泡）
    window.addEventListener('error', function (ev) {
      var t = ev.target;
      if (t && t !== window && (t.src || t.href)) {
        report('资源加载失败', (t.tagName || 'ELEMENT') + ' ' + (t.src || t.href));
        return;
      }
      // ResizeObserver「loop completed with undelivered notifications」不是未捕获异常：它是浏览器在同帧内尺寸反复变化时
      // 自投的投递轮次上限提示（filename 恒为页面根、lineno 0、无栈），记成 ERROR 级会把真异常淹掉（2026-09-30 日志唯一那条就是它）。
      if (/^ResizeObserver loop/i.test(ev.message || '')) {
        try { console.debug('[Trim] ResizeObserver 投递轮次提示（已忽略）:', ev.message); } catch (e) {}
        return;
      }
      report('异常', (ev.message || '') + ' @' + (ev.filename || '') + ':' + (ev.lineno || 0));
    }, true);
    window.addEventListener('unhandledrejection', function (ev) {
      var r = ev.reason;
      report('未处理的 Promise 拒绝', (r && (r.message || r.stack)) || String(r));
    });
  })();

  initCaption();
  notifyFirstPaint();
})();
