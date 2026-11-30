//! memory 域（B 批）：memory:info / clean / processes / kill / stubborn-kill
//!
//! 语义对照 main.js 6094-6288（逐条复刻，踩过的坑不改）：
//! - 进程快照按**调用窗口 label 分槽**（Electron 的 `event.sender.id` 等价物）：
//!   `memory:kill` 的白名单只认本窗口最近一次 `memory:processes` 那一槽，多窗口并发不串台（M-4）；
//! - `memory:kill` 三重防线（PM-1 / N2）：自我防护（本进程 PID + **同 exe 路径**一律拒绝）
//!   → 快照命中 → 系统关键进程黑名单（前端只读态之外的最终防线）；
//! - `memory:clean` / `memory:stubborn-kill` 未提权一律
//!   `{ success:false, needAdmin:true }`（M-3），静默 no-op 会误导用户；
//! - `memory:clean` 的入参只收字符串项，**被丢掉的条数进回执**（v7.2 `R1d-M05`：
//!   静默丢输入等于偷偷缩小清理范围）；
//! - 进程列表来自原生 `Vec<NativeProcess>`（v7.2 `R1d-L01` 校正：旧注释写的
//!   `@@PROC@@` 前缀协议是 S3 之前的 PowerShell 遗物，本文件已无该解析）。
//!
//! `memory:clean` 不走 PowerShell：Electron 侧本就「原生引擎优先」，Tauri 直调
//! `trim_finder::perf::mem_clean_json`（等价 finder.exe mem-clean），**无 PS 回落路径**。
//!
//! 需要加入 lib.rs `generate_handler!` 的完整行：
//!   commands::memory::memory_info,
//!   commands::memory::memory_clean,
//!   commands::memory::memory_processes,
//!   commands::memory::memory_kill,
//!   commands::memory::memory_stubborn_kill,

use std::collections::HashMap;

use serde_json::{json, Value};
use tauri::WebviewWindow;

use crate::engine::{guard, log, native, sysinfo};

use crate::commands::state::PROCESS_SNAPSHOTS;

/// 本域快照槽的域名（v7.2 `R1d-L06`：域内四张槽表统一走 `snapshot::domain_key`）
const PROCESS_DOMAIN: &str = "process";

fn proc_slot_key(label: &str) -> String {
    crate::engine::snapshot::domain_key(label, PROCESS_DOMAIN)
}

#[derive(Clone)]
pub(crate) struct ProcInfo {
    process_name: String,
    path: String,
}

/// 系统关键进程黑名单（main.js 6186-6200 逐字搬运；比较时去掉 `.exe` 后缀、转小写）
const CRITICAL_PROCESS_NAMES: &[&str] = &[
    "system",
    "idle",
    "registry",
    "memory compression",
    "secure system",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "lsaiso",
    "svchost",
    "fontdrvhost",
    "dwm",
    "sihost",
    "ctfmon",
    "explorer",
    "audiodg",
    "wudfhost",
    "spoolsv",
    "searchindexer",
    "shellexperiencehost",
    "startmenuexperiencehost",
    "taskhostw",
    "runtimebroker",
    "sppsvc",
    "wmiprvse",
    "dllhost",
    "securityhealthservice",
    "securityhealthsystray",
    "msmpeng",
    "nissrv",
    "systemsettings",
    "applicationframehost",
    "conhost",
    "logonui",
    "userinit",
    "msiexec",
    "trustedinstaller",
    "tiworker",
    "backgroundtaskhost",
    "textinputhost",
    "useroobebroker",
];

/// `String(name || '').toLowerCase().replace(/\.exe$/, '').trim()`（顺序与 JS 一致）
fn is_critical_process_name(name: &str) -> bool {
    let lowered = name.to_lowercase();
    let stripped = lowered.strip_suffix(".exe").unwrap_or(&lowered);
    CRITICAL_PROCESS_NAMES.contains(&stripped.trim())
}

/// `Number(v)` + `Number.isInteger` 口径的整数取值（数字 / 数字字符串都认，NaN/小数拒绝）
fn js_int(v: &Value) -> Option<i64> {
    let f = match v {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !f.is_finite() || f.fract() != 0.0 {
        return None;
    }
    Some(f as i64)
}

/// `String(v || '')` 的粗糙等价（缺字段/ null → 空串，数字/布尔按 JSON 文本）
fn js_string(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

// ==================== memory:info ====================

/// memory:info — 物理内存 / 页面文件 / 系统缓存（只读）
///
/// S3：纯 Rust 原生，无 PS 回退。
#[tauri::command]
pub async fn memory_info<R: tauri::Runtime>(window: WebviewWindow<R>) -> Result<Value, String> {
    guard::guard_readonly(&window)?;
    match tauri::async_runtime::spawn_blocking(native::memory_info).await {
        Ok(Ok(data)) => Ok(json!({ "success": true, "data": data, "engine": "rust" })),
        Ok(Err(e)) => Ok(json!({ "success": false, "message": format!("原生采集失败: {e}") })),
        Err(e) => Ok(json!({ "success": false, "message": format!("采集任务异常: {e}") })),
    }
}

// ==================== memory:clean ====================

/// memory:clean — 按区域清理工作集/系统缓存/列表（需管理员；直调原生引擎，阻塞池执行，
/// 无整条命令超时；原生实现内部的等待/超时以此为准）
///
/// 返回形状与 Electron 原生分支逐字段一致：`{ success, data, engine: 'rust' }`。
/// 差异：Electron 在原生不可用时回落 PowerShell，Tauri 侧**不回落**（失败即如实返回错误）。
#[tauri::command]
pub async fn memory_clean<R: tauri::Runtime>(window: WebviewWindow<R>, items: Option<Vec<Value>>) -> Result<Value, String> {
    // 审查 v2-L17：这条**会改系统状态**（清工作集/系统缓存），唯一调用方是主窗的
    // `memoryclean.js`（见 `app.js` 的页面表），三个子窗都不加载它 ⇒ 收 MAIN 档。
    // `guard_readonly` 放行全部四个窗口 label 是历史命名造成的错位，不是它该有的档位。
    guard::guard(&window, guard::MAIN)?;
    // `Array.isArray(items) ? items.filter(i => typeof i === 'string') : []`
    // v7.2 `R1d-M05`：被丢掉的**条数**要能看见。旧写法 `filter_map` 静默丢非字符串项，
    // 于是「传了 5 个区域、实际清了 2 个」与「传了 2 个」在回执上同形——用户以为
    // 清的是自己勾的那几项。丢弃语义不变（非字符串照旧不收，不放宽命中集），只补记账。
    let raw_items = items.unwrap_or_default();
    let dropped_items = raw_items
        .iter()
        .filter(|v| v.as_str().is_none())
        .count();
    let list: Vec<String> = raw_items
        .into_iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    if list.is_empty() {
        return Ok(json!({
            "success": false,
            "droppedItems": dropped_items,
            "message": if dropped_items > 0 {
                "清理项全部无效（应传区域名字符串）"
            } else {
                "未选择要清理的内存区域"
            },
        }));
    }
    // M-3：NtSetSystemInformation 需 SeProfileSingleProcess / SeIncreaseQuota 特权，
    // 非管理员必失败 —— 统一走 elevate 握手，避免「点了没反应」
    if !sysinfo::is_admin() {
        return Ok(json!({
            "success": false,
            "needAdmin": true,
            // R1d-M05：这条出口也要带上被丢弃的条数（提权回来再点时用户仍能看到少了哪些）
            "droppedItems": dropped_items,
            "message": "内存清理需要管理员权限，请先提权"
        }));
    }
    // R1d-M05：归一阶段丢掉的条数进日志（`list` 要被闭包移动，先取长度与计数）
    let accepted = list.len();
    log::write_log(
        "info",
        &format!("内存清理入参归一：受理 {accepted} 项，形状不合丢弃 {dropped_items} 项"),
    );
    // 原生引擎优先（v3.7.1 R3）：双特权 + 5 区域逐字平移 PS 语义，含 82/84 黑名单
    let result = tauri::async_runtime::spawn_blocking(move || {
        let text = trim_finder::perf::mem_clean_json(&list);
        serde_json::from_str::<Value>(&text).map_err(|e| format!("原生清理结果解析失败: {e}"))
    })
    .await;
    Ok(match result {
        Ok(Ok(data)) => match data.get("results").and_then(|v| v.as_array()) {
            Some(results) => {
                // 部分成功语义：至少一项 ok=true 即 success=true；失败项由前端在 toast 里逐项列出
                // NTSTATUS。此前 failed==0 才 success 会把"部分区域被系统拒绝但其他区域已释放"
                // 整批判成失败，用户看到"清理失败"但内存确实降了——探测口径过严。
                let ok_count = results.iter()
                    .filter(|item| item.get("ok").and_then(|v| v.as_bool()) == Some(true))
                    .count();
                let failed = results.len() - ok_count;
                // v5 M-2：`freedMeasured=false` 表示前后两次 GlobalMemoryStatusEx 至少有一次
                // 没读到 —— 日志必须写「未测到」而不是「释放 0」，后者与"确实没释放"是两种结论。
                let freed_txt = match data.get("freedMeasured").and_then(|v| v.as_bool()) {
                    Some(true) => data
                        .get("freed")
                        .and_then(|v| v.as_f64())
                        .map(|f| format!("{f:.0} 字节"))
                        .unwrap_or_else(|| "未测到".to_string()),
                    _ => "未测到（可用内存读数失败）".to_string(),
                };
                log::write_log("info", &format!(
                    "内存清理：释放 {freed_txt}，成功 {ok_count} 项，失败 {failed} 项"
                ));
                json!({
                    "success": ok_count > 0,
                    "data": data,
                    "engine": "rust",
                    // R1d-M05：受理数与丢弃数（渲染层据此讲「N 项未参与清理」）
                    "acceptedItems": accepted,
                    "droppedItems": dropped_items,
                })
            }
            // 原生引擎的失败也用可解析 JSON 回执（`{"error":"…"}`，如区域 id 非法）：如实报出
            None => {
                let message = js_string(data.get("error"));
                let message = if message.is_empty() {
                    "原生内存清理返回格式异常".to_string()
                } else {
                    message
                };
                log::write_log("warn", &format!("原生内存清理失败: {message}"));
                json!({
                    "success": false,
                    "message": message,
                    "acceptedItems": accepted,
                    "droppedItems": dropped_items,
                })
            }
        },
        Ok(Err(message)) => {
            log::write_log("warn", &format!("原生内存清理不可用: {message}"));
            json!({
                "success": false,
                "message": "解析清理结果失败",
                "acceptedItems": accepted,
                "droppedItems": dropped_items,
            })
        }
        Err(e) => json!({
            "success": false,
            "message": format!("内存清理任务异常: {e}"),
            "acceptedItems": accepted,
            "droppedItems": dropped_items,
        }),
    })
}

// ==================== memory:processes ====================

/// 从原生进程列表取 `Id`（`Number.isInteger` 口径）并落槽
/// （v7.2 `R1d-L01`：这里原来写「取 `@@PROC@@` 前缀行」，那是 PowerShell 时代防
/// 额外输出污染的协议，S3 改原生 `Vec<NativeProcess>` 后本文件已无该解析。）
/// `Array.isArray(data) ? data : (data ? [data] : [])`（含 JS 假值口径）
/// 落槽：仅收 `Number.isInteger(Number(Id)) && Id > 0` 的项
///
/// 槽键走 `snapshot::domain_key(label, PROCESS_DOMAIN)`（v7.2 `R1d-L06`，与 finder /
/// fileclean / netcheck 同一口径）：本表按 label 存今天不顶账（一个域一张表），
/// 改它是为了让槽键构造只剩一处实现。N8 机检只吃 `snapshot::{set,get,clear}`，
/// 这张自建表不在它射程内 —— 键在位由 `u_r1d_command_contracts` 断言钉住。
fn save_snapshot(label: &str, processes: &[Value]) {
    let key = proc_slot_key(label);
    let mut slot: HashMap<i64, ProcInfo> = HashMap::new();
    for p in processes {
        let Some(id) = p.get("Id").and_then(js_int) else {
            continue;
        };
        if id <= 0 {
            continue;
        }
        let process_name = js_string(p.get("ProcessName"));
        let path = js_string(p.get("Path"));
        if process_name.trim().is_empty() || path.trim().is_empty() {
            continue;
        }
        slot.insert(
            id,
            ProcInfo {
                process_name,
                path,
            },
        );
    }
    let mut snapshots = PROCESS_SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    match snapshots.iter_mut().find(|(l, _)| l == &key) {
        Some(entry) => entry.1 = slot,
        None => snapshots.push((key, slot)),
    }
}

fn lookup_snapshot(label: &str, pid: i64) -> Option<ProcInfo> {
    let key = proc_slot_key(label);
    let snapshots = PROCESS_SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    snapshots
        .iter()
        .find(|(l, _)| l == &key)
        .and_then(|(_, slot)| slot.get(&pid))
        .cloned()
}

fn clear_snapshot(label: &str) {
    let key = proc_slot_key(label);
    let mut snapshots = PROCESS_SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    snapshots.retain(|(l, _)| l != &key);
}

/// memory:processes — 进程列表（只读），同时刷新本窗口的快照槽
///
/// S3：纯 Rust 原生，无 PS 回退。
#[tauri::command]
pub async fn memory_processes<R: tauri::Runtime>(window: WebviewWindow<R>) -> Result<Value, String> {
    let label = guard::guard_readonly(&window)?;
    match tauri::async_runtime::spawn_blocking(native::memory_processes).await {
        Ok(Ok(snapshot)) => {
            let processes: Vec<Value> = snapshot
                .processes
                .into_iter()
                .map(|p| {
                    json!({
                        "Id": p.pid as i64,
                        "ProcessName": p.name,
                        "mem": p.working_set as i64,
                        "Path": p.path,
                    })
                })
                .collect();
            if processes.is_empty() {
                clear_snapshot(&label);
                return Ok(json!({
                    "success": false,
                    "message": "未采集到可展示的进程，已清除旧快照",
                    "errors": snapshot.errors,
                    "partial": snapshot.partial,
                    "engine": "rust"
                }));
            }
            save_snapshot(&label, &processes);
            Ok(json!({
                "success": true,
                "processes": processes,
                "errors": snapshot.errors,
                "partial": snapshot.partial,
                "engine": "rust"
            }))
        }
        Ok(Err(e)) => {
            clear_snapshot(&label);
            Ok(json!({ "success": false, "message": format!("原生采集失败: {e}") }))
        }
        Err(e) => {
            clear_snapshot(&label);
            Ok(json!({ "success": false, "message": format!("采集任务异常: {e}") }))
        }
    }
}

// ==================== memory:kill ====================

/// memory:kill — 结束指定进程（阻塞池执行，无整条命令超时；原生实现内部的等待/超时以此为准）；
/// PID 必为正整数且必须命中本窗口最近一次扫描
#[tauri::command]
pub async fn memory_kill<R: tauri::Runtime>(window: WebviewWindow<R>, pid: Option<Value>) -> Result<Value, String> {
    let label = guard::guard_readonly(&window)?;
    let Some(n) = pid.as_ref().and_then(js_int).filter(|n| *n > 0) else {
        return Ok(json!({ "success": false, "message": "无效的进程 ID" }));
    };
    // 自我防护：Trim 自身进程一律拒绝（无论渲染层怎么传）
    if n == std::process::id() as i64 {
        return Ok(json!({ "success": false, "message": "不能结束 Trim 自身进程" }));
    }
    let Some(known) = lookup_snapshot(&label, n) else {
        return Ok(json!({
            "success": false,
            "message": "进程不是最近一次扫描结果，已拒绝结束"
        }));
    };
    if known.path.trim().is_empty() {
        log::write_log(
            "warn",
            &format!("结束进程被拒：快照内 PID {n} 的路径为空，无法复核目标身份"),
        );
        return Ok(json!({
            "success": false,
            "message": "快照缺少进程路径，无法复核目标身份，已拒绝结束"
        }));
    }
    // 复核 N2：渲染/GPU helper 等子进程 PID 与主进程不同，靠**同 exe 路径**一并拦住
    // 性能优化 P1：本进程 exe 路径在进程生命周期内恒定，用 OnceLock 只查一次。
    // 方案原建议 spawn_blocking —— `current_exe` 是模块路径查询不是磁盘 I/O，
    // 搬到阻塞池只会多出一次任务派发，缓存才是根因解法。
    static SELF_EXE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let self_exe = SELF_EXE
        .get_or_init(|| {
            std::env::current_exe()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default()
        })
        .as_str();
    let known_exe = known.path.to_lowercase();
    if !self_exe.is_empty() && !known_exe.is_empty() && known_exe == self_exe {
        return Ok(json!({
            "success": false,
            "message": "不能结束 Trim 自身进程（含渲染/GPU 等子进程）"
        }));
    }
    // 关键进程黑名单：系统核心进程禁止结束（前端只读态之外的最终防线）
    if is_critical_process_name(&known.process_name) {
        return Ok(json!({
            "success": false,
            "message": format!("系统关键进程 {} 已受保护，不能结束", known.process_name)
        }));
    }
    // v7.2 `R1d-L10`：期望镜像名为空即拒（fail-closed），不依赖被调方复核。
    // `native::kill_process` 的比对写成 `if !expected_name.is_empty()`（process.rs 的
    // v2-L4P-55 只覆盖「给了期望名却读不到镜像名」）⇒ 快照里 `process_name` 为空时
    // 整道复核被跳过，剩下的 PID 复用窗口只剩「自我防护 + 黑名单」两道，而黑名单
    // 同样按名字判、空名命中不了任何保护项。名字在落槽时就该有，缺了是快照形状问题。
    if known.process_name.trim().is_empty() {
        log::write_log(
            "warn",
            &format!("结束进程被拒：快照内 PID {n} 的镜像名为空，无法复核目标身份"),
        );
        return Ok(json!({
            "success": false,
            "message": "快照缺少进程名，无法复核目标身份，已拒绝结束"
        }));
    }
    // S3：纯 Rust 原生
    match tauri::async_runtime::spawn_blocking({
        let name = known.process_name.clone();
        move || native::kill_process(n as u32, &name)
    }).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Ok(json!({ "success": false, "message": format!("原生结束进程失败: {e}") })),
        Err(e) => Ok(json!({ "success": false, "message": format!("结束进程任务异常: {e}") })),
    }
}

// ==================== memory:stubborn-kill ====================

/// memory:stubborn-kill — 顽固软件专杀（需管理员；阻塞池执行，无整条命令超时；
/// 原生实现内部的等待/超时以此为准）
///
/// 审查 v2-H2：档位由 `guard_readonly`（放行全部五个应用窗口）升为 `MAIN`。
/// 它会批量 `TerminateProcess` 系统里所有匹配进程，后端不校验任何前端确认值
/// （确认只存在于渲染层），因此档位必须表达「只允许主窗」，不能依赖
/// 「子窗恰好没加载 memoryclean.js」这种巧合。
#[tauri::command]
pub async fn memory_stubborn_kill<R: tauri::Runtime>(window: WebviewWindow<R>) -> Result<Value, String> {
    guard::guard(&window, guard::MAIN)?;
    // M-3：批量结束进程属特权操作，无权限直接返回 needAdmin，由渲染层触发提权
    if !sysinfo::is_admin() {
        return Ok(json!({
            "success": false,
            "needAdmin": true,
            "message": "顽固软件专杀需要管理员权限，请先提权"
        }));
    }
    // S3：纯 Rust 原生
    match tauri::async_runtime::spawn_blocking(native::stubborn_kill).await {
        Ok(Ok(data)) => {
            // 审查 v2-M1：被路径判定跳过的进程必须留痕，不能静默表现为「成功 0 个」。
            let skipped = data.get("skipped").and_then(|v| v.as_u64()).unwrap_or(0);
            if skipped > 0 {
                let detail = data
                    .get("skippedDetail")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("；"))
                    .unwrap_or_default();
                log::write_log(
                    "warn",
                    &format!("顽固软件专杀跳过 {skipped} 个同名进程（镜像路径不在预期安装目录）：{detail}"),
                );
            }
            let failed_detail = data
                .get("failedDetail")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("；"))
                .unwrap_or_default();
            if !failed_detail.is_empty() {
                let failed = data.get("failed").and_then(|v| v.as_u64()).unwrap_or(0);
                log::write_log(
                    "warn",
                    &format!("顽固软件专杀失败 {failed} 个进程：{failed_detail}"),
                );
            }
            Ok(json!({ "success": true, "data": data, "engine": "rust" }))
        }
        Ok(Err(e)) => Ok(json!({ "success": false, "message": format!("原生专杀失败: {e}") })),
        Err(e) => Ok(json!({ "success": false, "message": format!("专杀任务异常: {e}") })),
    }
}
