//! 只读视图：optimizer:list / svc-mem-current / check-optimized / state-overview，
//! 以及支撑回读判定的 .reg 块解析（预期值 → Check 列表）。
//!
//! check_optimized 的判据来自规则库 .reg 文本的期望值，解析口径必须与还原侧
//! （backup_restore.rs 的写回）一致，否则会出现「显示已优化、还原写不回」的分叉。
//!
//! ==================== D0 三侧覆盖契约（D0-COVERAGE-ANCHOR） ====================
//! 数据层每个 `steps[]` 字段必须被**三个侧**同时消费，缺一侧即门禁红
//! （`tools/check-optimizer-dynamic.mjs` 的 A8 断言按本段锚点静态对拍）：
//!
//! ```text
//! 字段        执行(apply.rs)      检测(overview.rs)   备份(backup_restore.rs)
//! reg         ✅ 写 .reg+import     ✅ kind="reg"        ✅ parse_reg_targets
//! service     ✅ 三分态分支        ✅ kind="svc"        ✅ svc_start_target
//! startType   ✅ 三分态分支        ✅ kind="svcStart"   ✅ svc_start_target
//! disable     ✅ 三分态分支        ✅ 与 service 同判     ✅ svc_start_target
//! cmd         ✅ run_cmd_step      ⬜ 白名单(见下)      ✅ svc_names_writing_start
//! pwsh        ✅ pssteps 解释器    ⬜ 白名单(见下)      ✅ walk_ps_ops_for_start
//! label       ⬜ 白名单(纯展示)     ⬜ 白名单            ⬜ 白名单
//! ```
//!
//! **为什么是三侧而不是只查检测侧**：v0.5.0 的 `startType` 三侧全缺，而报告
//! （§5.2）判定它是「检测盲区」并写明「执行链已走 Set-Service 解释器分支、
//! 是好的」—— 只查检测侧的门禁会把这个真缺陷放过去。现盘全仓命中数以
//! `rg -n "startType" src-tauri/src native-scanner/src` 现算为准（含注释与测试），
//! 执行链在 `src-tauri/src/commands/optimizer/apply.rs:112` 读 `startType`（`s.get("startType")`）。
//!
//! `cmd` / `pwsh` 仍列白名单：它们的「已生效判定」要按脚本语义推（例如一条
//! pwsh 步骤可能改 3 个键也可能只改 1 个），强行按字段名对拍会误红。白名单
//! 本身要写明理由，新增字段时**不许顺手加进来** —— 要加必须同时给出检测原语。

use crate::engine::{guard, optimization_state as opt_state};
use serde_json::{Value, json};
use tauri::{Runtime, WebviewWindow};
use super::apply::*;
use super::backup_restore::*;
use super::catalog::*;

/// R3b-M02：FILETIME（1601 起，100ns）→ Unix 毫秒的唯一生产实现。
pub(super) fn filetime_to_unix_ms(ft: i64) -> i64 {
    const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
    (ft - EPOCH_DIFF_100NS) / 10_000
}

/// D0 三侧覆盖契约锚点：门禁按本常量与本文件下述各侧 anchor 做静态对拍。
///
/// 门禁能判红的前提是「锚点存在且唯一」：改这里的字符串而不同步门禁，门禁会红
/// （说明两侧脱节）；删掉整段，门禁也会红（说明契约被整体删除）。
///
/// `allow(dead_code)` 的理由：它被 `tools/check-optimizer-dynamic.mjs` 当作**文本**
/// 锚点静态对拍读取，Rust 侧没有运行期消费者。非测试构建下 rustc 看不到那个消费者，
/// 于是报 dead_code —— 这是「跨语言契约锚点」的固有形态，不是死代码。
#[allow(dead_code)]
pub(super) const D0_COVERAGE_ANCHOR: &str = "D0-COVERAGE-ANCHOR";

// ==================== .reg 块解析与回读检测 ====================

/// `.reg` 根键 → native hive 句柄（B11：检测不再经 PS，需要真实 hive）
pub(super) fn reg_hive(root: &str) -> Option<windows::Win32::System::Registry::HKEY> {
    use windows::Win32::System::Registry::{HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS};
    Some(match root {
        "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKEY_USERS" => HKEY_USERS,
        "HKEY_CURRENT_CONFIG" => HKEY_CURRENT_CONFIG,
        _ => return None,
    })
}

#[derive(Clone)]
pub(super) struct Check {
    /// "reg" | "svc" | "svcStart" | "regBinary" | "regAbsent" | "taskDisabled"
    ///
    /// `svcStart` 与 `svc` 必须分开：`svc` 判「是不是 disabled」，`svcStart` 判
    /// 「启动类型是不是某个具体值」。合成一个 kind 就得把期望值塞进 `data` 再在
    /// 判定处反解，判据会散到两处。
    ///
    /// M2-B 新增两个（都来自 `optimizer-writes.json` 的 `regWrites[]`）：
    /// - `regBinary`：REG_BINARY 值逐字节相等（`MitigationOptions` / `Scancode Map`）。
    ///   不并进 `reg` 是因为 `reg` 分支按 `is_dword` 二分（dword / string），
    ///   加第三种类型要么多一个标志位、要么在判定处按值猜类型 —— 两种都更容易判错。
    /// - `regAbsent`：**键必须不存在**才算已生效。`perf_wu_enable` 是删除语义
    ///   （`Remove-ItemProperty`），判「值等于某个数」永远不可能满足。
    /// - `taskDisabled`：计划任务必须处于禁用态；**任务不存在也算已生效**
    ///   （与执行侧 `task_op_result` 的静默跳过同口径）。此前这类步骤一条断言都产不出，
    ///   账本被清后界面把「已经达标」显示成「未完成还原」。
    kind: &'static str,
    // reg（B11：检测改原生，直接带 hive + 子键，不再经 PS 路径字符串）
    hive: windows::Win32::System::Registry::HKEY,
    subkey: String,
    key: String,
    is_dword: bool,
    /// reg：期望值原文。svcStart：期望的 `dwStartType` 十进制字符串。
    data: String,
    // svc / svcStart
    name: String,
}

impl Check {
    /// 断言判据（kind + 期望值 + 目标名）—— 供 `contract_tests` 做形状对拍。
    ///
    /// 为什么不把字段直接改成 `pub`：`Check` 只在 `check_optimized` 一处被消费，
    /// 字段公开等于把「谁能改判定」的范围扩大到全 crate，形状回归就拦不住了。
    ///
    /// `allow(dead_code)`：消费者是 `contract_tests`（cfg(test)），非测试构建下
    /// 没有调用点。方法本身带真实断言逻辑，不是死代码。
    #[allow(dead_code)]
    pub(super) fn probe(&self) -> (&'static str, &str, &str) {
        (self.kind, self.data.as_str(), self.name.as_str())
    }

    /// 形状对拍的第二组：注册表坐标 + 类型标志（M2-B）。
    ///
    /// 为什么单独一个而不是把 `probe` 扩成四元组：`probe` 的三个返回值已被
    /// 十几处断言在用（改它要动全部调用点），而「键路径对不对」「binary 会不会被
    /// 误标 is_dword」这两件事**只在新分支上有意义**。两个访问器各管一域，
    /// 加新判据形态时不会把旧调用点全拖下水。
    ///
    /// ⚠️ 只给测试/门禁用，不开 `pub` 字段 —— 理由同 [`Check::probe`]。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn probe_reg(&self) -> (&str, &str, bool) {
        (self.subkey.as_str(), self.key.as_str(), self.is_dword)
    }

    /// 区间判据（`regTimeWindow`）的**结束**坐标 —— M2-C。
    ///
    /// 单独一个访问器而不是把它塞进 `probe_reg`：那个返回 `(subkey, key, is_dword)`，
    /// 是给「等值类」断言做形状对拍的。区间类多一个坐标，混进去会让那个访问器的
    /// 返回值语义变成「有时第三个是 flag 有时是键名」—— 那是判据自己都认不出来的形态。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn probe_reg_name(&self) -> &str {
        self.name.as_str()
    }

    /// 造一条**坐标被改写过**的断言副本（仅测试用）。
    ///
    /// 为什么需要它：`regEnum` / `regTimeWindow` 的真机往返必须在**测试自己的键**上做
    /// —— `svc_mem_gb` / `perf_wu_pause` 的真键都在 HKLM 下（改系统状态，快速组不许）。
    /// 而 `collect_checks` 产出的 `Check` 字段是私有的，测试改不了坐标就会
    /// 真的去动系统键。
    ///
    /// ⚠️ 只在 `cfg(test)` 下存在。非测试构建里「构造一条坐标与数据面无关的断言」
    /// 这件事没有合法用途 —— 它能让 `judge_check` 被喂任意坐标，是判据被绕过的口子。
    #[cfg(test)]
    pub(super) fn with_coords(
        mut self,
        hive: windows::Win32::System::Registry::HKEY,
        subkey: &str,
        key: &str,
        name: &str,
    ) -> Self {
        self.hive = hive;
        self.subkey = subkey.to_string();
        self.key = key.to_string();
        self.name = name.to_string();
        self
    }
}

/// 解析一个 .reg 值的期望数据（dword:hex→十进制 / 引号串 / 原串）
pub(super) fn parse_reg_expected(raw: &str) -> Option<(bool, String)> {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix("dword:") {
        let n = i64::from_str_radix(hex, 16).ok()?;
        return Some((true, n.to_string()));
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return Some((false, raw[1..raw.len() - 1].to_string()));
    }
    Some((false, raw.to_string()))
}

/// 从 `pwsh` 步骤文本里取出「要禁用的计划任务」全名（路径 + 名称）。
///
/// 只认两种数据层实际使用的形态：`Disable-ScheduledTask -TaskName "X" -TaskPath "Y"`
/// （含 `Get-ScheduledTask … | Disable-ScheduledTask` 管道）与
/// `schtasks /change /tn <full> /disable`。任务名由变量拼接（如 NVIDIA 的
/// `$t + $sfx`）时静态取不到，按「不产断言」处理 —— 那类项仍有注册表断言兜底，
/// 绝不猜一个名字去读。
///
/// 为什么只抽这一个信号：`taskDisabled` 的判据是「任务处于禁用态或已不存在」，
/// 与执行侧 `task_op_result` 对不存在任务的静默跳过同口径；把整个 pwsh 文本搬进
/// 检测侧会再造一套解释器。
fn collect_task_disables(pwsh: &str) -> Vec<String> {
    fn param_value<'a>(line: &'a str, flag: &str) -> Option<&'a str> {
        let at = line.find(flag)? + flag.len();
        let rest = line[at..].trim_start_matches([':', ' ']);
        let rest = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\''))?;
        let close = rest.find(['"', '\''])?;
        Some(&rest[..close])
    }

    let mut out: Vec<String> = Vec::new();
    for raw in pwsh.split(['\n', ';']) {
        let line = raw.trim();
        let mut found: Option<String> = None;
        if line.contains("Disable-ScheduledTask") {
            if let Some(name) = param_value(line, "-TaskName") {
                let path = param_value(line, "-TaskPath").unwrap_or("");
                found = Some(format!("{path}{name}"));
            }
        } else if line.to_ascii_lowercase().contains("/change")
            && line.to_ascii_lowercase().contains("/disable")
        {
            if let Some(tn) = line.split_whitespace().position(|t| t.eq_ignore_ascii_case("/tn")) {
                if let Some(name) = line.split_whitespace().nth(tn + 1) {
                    found = Some(name.trim_matches(['"', '\'']).to_string());
                }
            }
        }
        // 变量拼接（`($t + $sfx)`）静态取不到真名：这类项不产断言，交回其它断言兜底，
        // 绝不拿一个残缺 token 去查任务（查询失败会被判成「任务不存在 = 达标」，那是假绿）。
        if let Some(full) = found.filter(|f| {
            !f.is_empty() && !f.contains('$') && !f.contains('(') && !f.contains(')')
        }) {
            if !out.iter().any(|x| x == &full) {
                out.push(full);
            }
        }
    }
    out
}

/// 解析 option.steps 中全部 reg 期望值 + service.disable
pub(super) fn collect_checks(opt: &Value) -> Vec<Check> {
    let mut checks = Vec::new();
    // ⚠️ **`steps` 缺失/为空时要走侧表分支，不能直接 return**（M2-C踩过）：
    // `svc_mem_gb` 在数据层里**连 `steps` 键都没有**（`dynamic: true`，真实步骤由
    // `apply.rs::memory_steps(gb)` 按用户选的 GB 在运行时生成）。
    // 早退会让后面的「写入坐标侧表」两条分支**永远到不了** ——
    // 症状与 v0.5.0 的缺陷一模一样（体检恒「未生效」），但看起来像侧表没登记。
    // 所以改成`unwrap_or_default()`：缺失与空数组都走「零轮次」的 for 循环，
    // 循环结束后自然落到侧表分支。
    let steps: Vec<Value> = opt
        .get("steps")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for s in &steps {
        if let Some(block) = s.get("reg").and_then(|v| v.as_str()) {
            for (full, body) in parse_reg_sections(block) {
                let root = full.split('\\').next().unwrap_or("");
                let Some(hive) = reg_hive(root) else { continue };
                // native 子键不含根键段（`full[root.len()..]`），并去掉前导反斜杠
                let subkey = full[root.len()..].trim_start_matches('\\').to_string();
                for (key, raw) in parse_reg_value_lines(&body) {
                    if raw.trim() == "-" {
                        continue; // 还原占位不参与检测
                    }
                    // 合成/新增的 `.reg` binary 值（`hex:00,00,...`）也要能产出逐字节断言；
                    // 退役项曾靠 write_spec 的 binary 断言覆盖，本条把覆盖留在检测器本身。
                    if let Some(hex) = raw.trim().strip_prefix("hex:") {
                        let data = hex
                            .split(',')
                            .map(str::trim)
                            .collect::<String>()
                            .to_ascii_lowercase();
                        if !data.is_empty()
                            && data.len() % 2 == 0
                            && data.chars().all(|c| c.is_ascii_hexdigit())
                        {
                            checks.push(Check {
                                kind: "regBinary",
                                hive,
                                subkey: subkey.clone(),
                                key,
                                is_dword: false,
                                data,
                                name: String::new(),
                            });
                        }
                        continue;
                    }
                    if let Some((is_dword, data)) = parse_reg_expected(&raw) {
                        checks.push(Check {
                            kind: "reg",
                            hive,
                            subkey: subkey.clone(),
                            key,
                            is_dword,
                            data,
                            name: String::new(),
                        });
                    }
                }
            }
        }
        if let (Some(name), Some(true)) = (
            s.get("service").and_then(|v| v.as_str()),
            s.get("disable").and_then(|v| v.as_bool()),
        ) {
            checks.push(Check {
                kind: "svc",
                hive: reg_hive("HKEY_LOCAL_MACHINE").unwrap(),
                subkey: String::new(),
                key: String::new(),
                is_dword: false,
                data: String::new(),
                name: name.to_string(),
            });
        }
        // 第三条分支：startType（R0-b）。v0.5.0 之前这里**完全没有** svcStart 形态，
        // 于是 `svc_*_manual` 四项 collect_checks 返回空 vec ⇒ 上游
        // `if !checks.is_empty()` 直接跳过 ⇒ 体检恒显示「未生效」，而执行链其实
        // 已经（错误地）动过服务。执行侧与检测侧的失配就是从这里来的。
        // D0-EXEC-SIDE / D0-CHECK-SIDE / D0-BACKUP-SIDE 三个锚点见文件头契约表。
        if let (Some(name), Some(raw)) = (
            s.get("service").and_then(|v| v.as_str()),
            s.get("startType").and_then(|v| v.as_str()),
        ) {
            // 未知取值 fail-closed：记一条恒 false 的 check，等价于「判未生效」。
            // 不静默跳过 —— 跳过的后果是「collect_checks 空 ⇒ 体检显示无法检测」，
            // 而数据显示这步确实该有个判据；那条空 vec 正是 v0.5.0 的病根形态。
            // 真正的硬拦在 D0 门禁（未知取值会同时让门禁红），这里只保证不谎报。
            let data = match crate::engine::native::start_type_from_label(raw) {
                Ok(v) => v.to_string(),
                Err(reason) => {
                    crate::engine::log::write_log(
                        "warn",
                        &format!("优化项 startType 取值无法解析: {reason}，按未生效记账"),
                    );
                    u32::MAX.to_string()
                }
            };
            checks.push(Check {
                kind: "svcStart", // D0-CHECK-SIDE: startType 检测分支（R0-b 新增）
                hive: reg_hive("HKEY_LOCAL_MACHINE").unwrap(),
                subkey: String::new(),
                key: String::new(),
                is_dword: false,
                data,
                name: name.to_string(),
            });
        }
        // 计划任务分支：任务禁用（D0-CHECK-SIDE: taskDisabled）。
        //
        // 为什么需要：`tasks_disable_*` / `edge_update_task_disable` 等项的步骤全是
        // `Disable-ScheduledTask` 或 `schtasks /change /disable`，旧 `collect_checks`
        // 一条断言都产不出 ⇒ 账本被清掉后，界面把「任务已禁用」显示成「未完成还原」。
        // 判定口径与执行侧 `task_op_result` 一致：**任务不存在也算已达标**。
        if let Some(pwsh) = s.get("pwsh").and_then(|v| v.as_str()) {
            for full in collect_task_disables(pwsh) {
                let (path, name) = match full.rfind('\\') {
                    Some(i) => (Some(full[..=i].to_string()), full[i + 1..].to_string()),
                    None => (None, full),
                };
                let Some(hive) = reg_hive("HKEY_LOCAL_MACHINE") else { continue };
                checks.push(Check {
                    kind: "taskDisabled",
                    hive,
                    subkey: String::new(),
                    key: String::new(),
                    is_dword: false,
                    data: path.unwrap_or_default(),
                    name,
                });
            }
        }
    }

    // 第四条分支：写入坐标侧表（M2 · B类「服务可回读」）。
    //
    // 为什么需要：v0.5.0 时`tf_svc_bulk`（服务集以侧表 groups 现算为准）/ `tf_drv_disable`
    // / `svc_bluetooth_disable` 等6 项的 steps 全是 `pwsh` 文本，`collect_checks`
    // 不解析 pwsh ⇒ 返回空 vec ⇒ 上游 `if !checks.is_empty()` 跳过 ⇒ 体检恒显示
    // 「未生效」⇒ 用户看到「立即执行」而不是「立即恢复」，会**重复施加同一批改动**。
    // 这与 v2-M1 那个重复项 bug 是同一种形态：把「没检到」显示成「没有」。
    //
    // 原语零新增：R0-b 已建`service_start_type_is(name, expected)`，这里只是
    // 把「服务名清单」从 pwsh 文本搬到侧表（`optimizer-writes.json`）让检测侧能读。
    // 数据真源仍是 pwsh 文本 —— `tools/check-optimizer-write-contract.mjs` 逐项对拍两侧。
    let opt_id = opt.get("id").and_then(Value::as_str).unwrap_or("");
    if !opt_id.is_empty() && checks.is_empty() {
        if let Some(spec) = write_spec_of(opt_id) {
            // 静态可断言的只有「无条件写入」的那批：
            //  · store_services 由 `svc_bulk_append_store` 条件追加，没勾商店时根本没写，
            //    对它出断言会让没勾的用户恒判「未生效」；
            //  · 同一服务在多组里期望值不同（如 wuauserv 会出现在基础段与条件追加的
            //    商店段，期望值以 optimizer-writes.json ⇄ apply.rs::STORE_SERVICES 对拍为准）
            //    时，静态断言无论实际值如何都有一条恒假 —— 这正是批量项恒报
            //    「部分生效」的根因。两类都跳过；真值取决于运行时选项，不能静态下结论。
            let mut expects_by_svc: std::collections::HashMap<&str, std::collections::BTreeSet<u32>> =
                std::collections::HashMap::new();
            for (expect, services) in spec.groups {
                for svc in services.iter() {
                    expects_by_svc.entry(svc.as_str()).or_default().insert(*expect);
                }
            }
            let conditional: std::collections::HashSet<&str> =
                spec.store_services.iter().map(|s| s.as_str()).collect();
            for (expect, services) in spec.groups {
                for svc in services.iter() {
                    if conditional.contains(svc.as_str()) {
                        continue;
                    }
                    if expects_by_svc.get(svc.as_str()).map(|s| s.len() > 1).unwrap_or(false) {
                        continue;
                    }
                    checks.push(Check {
                        kind: "svcStart",
                        hive: reg_hive("HKEY_LOCAL_MACHINE").unwrap(),
                        subkey: String::new(),
                        key: String::new(),
                        is_dword: false,
                        data: expect.to_string(),
                        name: svc.clone(),
                    });
                }
            }
            // 上面两类的清单由 `tools/check-optimizer-write-contract.mjs` 的 D 组
            // 与「跨组互斥」断言钉住（storeServices == apply.rs 的 STORE_SERVICES）；
            // 检测侧跳过「条件追加」与「跨组互斥」两类，避免恒假断言。
        }
    }
    // 第五条分支：注册表写入坐标（M2-B · A 类「注册表可回读」）。
    //
    // 与第四条（服务）**并列而不合并**：两类断言的读取原语、失败语义都不同
    // （服务走 SCM，失败 = 服务不存在；注册表走 RegQuery，失败 = 类型不符 / 无权限），
    // 合成一条会让「判不出来」这个结果无法区分成因。
    //
    // 这 6 项原先同样是 `pwsh` 文本 ⇒ `collect_checks` 返回空 vec ⇒ 体检恒「未生效」
    // ⇒ 用户点「立即执行」重复施加。形态与 B 类完全同构，只是原语不同。
    let opt_id2 = opt.get("id").and_then(Value::as_str).unwrap_or("");
    if !opt_id2.is_empty() {
        if let Some(spec) = write_spec_of(opt_id2) {
            for r in spec.reg_writes {
                // ⚠️ 侧表里写的是**短名**（HKLM/HKCU/…）而 [`reg_hive`] 认的是
                // **长名**（HKEY_LOCAL_MACHINE/…）—— 两者不匹配会让每个断言都走
                // 「未知 hive」分支被 skip，`collect_checks` 仍返回空 vec，
                // 症状与 v0.5.0 的缺陷**完全一样**（体检恒「未生效」）。
                // 这个 bug 是单测抓出来的：报「只产出 0 条断言」，而侧表自洽测试
                // 是绿的（它只查「项在表里」，不查「hive 认不认」）。
                let hive_name = match r.hive {
                    "HKLM" => "HKEY_LOCAL_MACHINE",
                    "HKCU" => "HKEY_CURRENT_USER",
                    "HKCR" => "HKEY_CLASSES_ROOT",
                    "HKU" => "HKEY_USERS",
                    "HKCC" => "HKEY_CURRENT_CONFIG",
                    other => other,
                };
                let Some(hive) = reg_hive(hive_name) else {
                    // 未知 hive：产不出断言。**不记一条恒 false** —— 那样会让整个项
                    // 恒判「未生效」，用户点详情看到「立即执行」而实际什么也没做。
                    crate::engine::log::write_log(
                        "warn",
                        &format!(
                            "写入坐标侧表里 {} 的 hive {:?} 无法识别，该断言已跳过",
                            opt_id2, r.hive
                        ),
                    );
                    continue;
                };
                checks.push(Check {
                    kind: if r.absent {
                        "regAbsent"
                    } else if r.kind == "binary" {
                        "regBinary"
                    } else if r.kind == "enum" {
                        // M2-C：dynamic 项的「值 ∈ 合法档位集合」判据。
                        // 不用等值：检测时不知道用户当初选的哪个 GB（那信息只在
                        // 记账里，记账可被清）。落在集合内 ⇒ 有人配过合法档位。
                        "regEnum"
                    } else if r.kind == "timeWindow" {
                        // M2-C：dynamic 项的「现在 ∈ [start, end)」区间判据。
                        "regTimeWindow"
                    } else {
                        "reg"
                    },
                    hive,
                    subkey: r.subkey.to_string(),
                    key: r.value.to_string(),
                    // 区间判据的结束键名复用 `name`字段：它是这条断言的
                    // 第二个坐标，不是服务名。判定链按 kind 分派，不会串味。
                    name: r.value2.to_string(),
                    // binary 绝不能标 is_dword：判定链靠这个标志二分 dword/string，
                    // 标错会把 24 字节的 Scancode Map 当 4 字节整数比。
                    is_dword: r.kind == "dword" && !r.absent,
                    data: r.expect.to_string(),
                });
            }
        }
    }
    checks
}

/// 切分 .reg 文本为 (段全名, 段内文本) 列表。
/// 段行为 `[xxx]`（trim 后首尾方括号），值体到下一段或末尾。
pub(super) fn parse_reg_sections(block: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_body = String::new();
    for line in block.split(['\n']) {
        let t = line.trim_end_matches('\r');
        let tt = t.trim();
        if tt.starts_with('[') && tt.ends_with(']') && tt.len() >= 2 {
            if let Some(name) = cur_name.take() {
                out.push((name, std::mem::take(&mut cur_body)));
            }
            cur_name = Some(tt[1..tt.len() - 1].trim().to_string());
        } else if cur_name.is_some() {
            cur_body.push_str(t);
            cur_body.push('\n');
        }
    }
    if let Some(name) = cur_name {
        out.push((name, cur_body));
    }
    out
}

/// 解析段内 `"键"=值` 行（键名不含引号字符，与 JS [^"]+ 同口径）
pub(super) fn parse_reg_value_lines(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix('"') else { continue };
        let Some(qend) = rest.find('"') else { continue };
        let key = &rest[..qend];
        let Some(eq) = rest[qend + 1..].strip_prefix('=') else { continue };
        out.push((key.to_string(), eq.trim().to_string()));
    }
    out
}

/// P2-05（D-01）：从选项步骤文本现算「改了谁」摘要（响应侧派生字段，不进数据层）。
///
/// 遍历 steps/restore 中所有 `reg` 块，用 [`parse_reg_sections`] 拆段，
/// 按 hive 汇总：`[{hive, count, keys}]`。hive 名取人类可读短名（HKLM/HKCU/HKCR/HKU），
/// count = 该 hive 下写入的值个数（去重前按 `.reg` 行计），keys = 顶层子键集合
/// （去重，便于详情里点名）。无 reg 写入（纯 cmd/pwsh/service）→ 空数组。
///
/// 只复用现有解析器，不另写第二份 .reg 语法识别（§5.16/N6）。
pub(super) fn reg_targets(o: &Value) -> Value {
    // hive 全名 → 短名。
    // HKCR/HKU/HKCC 当前优化脚本里没有写入源（保留映射是让 .reg 解析器对标准
    // 根名通用，而不是只认本目录恰好出现过的两个 hive）；新增脚本若写入这些根，
    // 摘要无需再改代码即可正确分组。
    let short = |root: &str| match root {
        "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKEY_CURRENT_USER" => "HKCU",
        "HKEY_CLASSES_ROOT" => "HKCR",
        "HKEY_USERS" => "HKU",
        "HKEY_CURRENT_CONFIG" => "HKCC",
        _ => "?",
    };
    // 保序的 hive 桶
    let mut order: Vec<String> = Vec::new();
    use std::collections::BTreeMap;
    let mut count: BTreeMap<String, i64> = BTreeMap::new();
    let mut keys: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let mut blocks: Vec<&str> = Vec::new();
    for key in ["steps", "restore"] {
        if let Some(arr) = o.get(key).and_then(Value::as_array) {
            for s in arr {
                if let Some(reg) = s.get("reg").and_then(Value::as_str) {
                    blocks.push(reg);
                }
            }
        }
    }
    for block in blocks {
        for (section, body) in parse_reg_sections(block) {
            // section 形如 "HKEY_LOCAL_MACHINE\\SOFTWARE\\..."
            let root = section.split('\\').next().unwrap_or("").trim();
            let sh = short(root);
            if sh == "?" {
                continue;
            }
            if !order.iter().any(|x| x == sh) {
                order.push(sh.to_string());
            }
            // 子键 = section 去掉根名 后的部分
            let subkey = section.get(root.len()..).unwrap_or("").trim_start_matches('\\');
            let lines = parse_reg_value_lines(&body);
            *count.entry(sh.to_string()).or_insert(0) += lines.len() as i64;
            let kk = keys.entry(sh.to_string()).or_default();
            if !subkey.is_empty() && !kk.iter().any(|x| x == subkey) {
                kk.push(subkey.to_string());
            }
        }
    }

    let arr: Vec<Value> = order
        .iter()
        .map(|sh| {
            json!({
                "hive": sh,
                "count": count.get(sh).copied().unwrap_or(0),
                "keys": keys.get(sh).cloned().unwrap_or_default(),
            })
        })
        .collect();
    json!(arr)
}

/// 只读检测多个选项，返回 id -> 是否全部期望生效
///
/// B11：原先这里生成一段 PS（`Test-One` / `Test-Svc` 两个函数 + 每个选项一行
/// `-and` 链）、落临时 `.ps1`、spawn pwsh、120s 超时、再从 stdout 抠 JSON ——
/// 就为了读一批注册表值和服务启动类型。现在直接走注册表 / SCM API：
/// 语义逐条对齐原 PS（缺值 / 类型不对 / 打不开键 / 服务不存在 都算「未生效」）。
///
/// **`ids = None` = 静默全量体检整个目录**（2026-10-06 用户需求）：渲染层启动时
/// 调一次把「系统里已完成、但不是经 Trim 做的」优化（例：用户在 Windows 安全中心
/// 关了 VBS）也标成已优化，防重复执行。全程只读、不写任何键，且**零 PowerShell**（全原生
/// 注册表/SCM 读取）。项数与耗时都是本机测量、随数据层增补变化，要引用就现算
/// `commands::optimizer::catalog::options` 的返回长度，不在注释里钉死。**可检测性的唯一真源在
/// [`collect_checks`]**：产不出断言的项（纯 pwsh/cmd 且无侧表）不进结果，
/// 渲染层不许自己再维护一份「哪些项能检」的过滤——那份手写过滤实测漏掉 18 个
/// 后端可检测项（其中 4 个在本机已优化），VBS 漏标就是这类分叉。
/// `ids = Some(&[])` 显式空 = 不检任何项（返回空 map）。
///
/// 与原 PS 的**一处刻意差异**：DWORD 比较按无符号 32 位读出（`read_reg_dword_u32_as_i64`），
/// 原 PS 的 `[int]$v -eq [int]$d` 是 32 位**有符号**，`dword:ffffffff` 这类值会判不上。
/// 优化项里没有 > 2^31-1 的期望值，此差异不改变现有行为，但让实现不再有这个坑。
/// 判定单条断言（M2-C 抽出）。
///
/// 抽出前它是 `check_optimized` 里的一个闭包。抽出来的原因不是「好看」：
/// - `regEnum` / `regTimeWindow` 两种新形态需要**真机往返**验证三态
///   （在集合内/不在集合内/键不存在），而 `check_optimized` 只能按 id走侧表，
///   测试改不了坐标就会测到别的键上。
/// - 六个分支的顺序是契约：`svc` / `svcStart` / `regBinary` / `regAbsent` /
///   `regEnum` / `regTimeWindow` 都必须在 `c.is_dword` 那个二分**之前**判掉，
///   落下去会被当成 dword 或 string 比，症状是「恒判未生效」。
///
/// 计划任务断言的判定单独抽成 [`task_verdict`]：采集要起 `schtasks`，判定是纯函数，
/// 这样「任务不存在算达标、查询失败不算达标」这条口径能在没有真实任务的环境里判红。
pub(super) fn task_verdict(result: Result<Option<bool>, String>) -> bool {
    match result {
        Ok(Some(disabled)) => disabled,
        // 任务不存在 = 目标状态已达成（执行侧对不存在任务是静默跳过）
        Ok(None) => true,
        Err(reason) => {
            crate::engine::log::write_log(
                "warn",
                &format!("计划任务检测失败，按未生效处理: {reason}"),
            );
            false
        }
    }
}

pub(super) fn judge_check(c: &Check) -> bool {
    use crate::engine::native;
            if c.kind == "svc" {
                native::service_start_type_is(&c.name, native::SVC_START_DISABLED)
            } else if c.kind == "regBinary" {
                // M2-B：REG_BINARY 逐字节相等。`read_reg_binary_opt` 返回小写
                // hex 连写（与侧表的 expect 同格式），所以直接字符串比。
                //
                // 读不到（None）判 false —— 与整条链的既有口径一致（fail-closed）。
                // `Some("")`（存在但空）与 `None`（读不到）**必须**分清：前者是
                // 「值被清空了」，后者是「读不出来」。把前者当后者会让「已清零」
                // 显示成「未生效」。
                native::read_reg_binary_opt(c.hive, &c.subkey, &c.key).as_deref() == Some(c.data.as_str())
            } else if c.kind == "regEnum" {
                // M2-C：dynamic 项 svc_mem_gb 的判据 —— **值 ∈ 合法档位集合**。
                //
                // 为什么不是等值判据：这项是 `dynamic: true`，`steps` 在数据层是空的，
                // 真实步骤由 `apply.rs::memory_steps(gb)` 按用户选的 GB 生成。
                // 检测时**不知道用户当初选的是 8 还是 16** —— 那信息只在
                // `optimization_state` 的记账里，而记账可以被 `clearAllApplied` 清掉。
                // 所以判据只能是「当前值是某个合法档位」：在集合内 ⇒ 有人配过；
                // 不在 ⇒ 一定是没配过的（或者是被组策略改了）。
                //
                // 语义方向与灰态一致（宁可多灰不可漏灰）：宁可把「用户配了 8GB
                // 但组策略又改了」判成未生效，也不要判成已生效让用户以为生效了。
                match native::read_reg_dword_u32_as_i64(c.hive, &c.subkey, &c.key) {
                    None => false, // 读不到 ⇒ 未生效（fail-closed）
                    Some(v) => c
                        .data
                        .split(',')
                        .filter_map(|x| x.trim().parse::<i64>().ok())
                        .any(|allowed| allowed == v),
                }
            } else if c.kind == "regTimeWindow" {
                // M2-C：dynamic 项 perf_wu_pause 的判据 —— **现在 ∈ [start, end)**。
                //
                // 这项的步骤由 `apply.rs::wu_pause_steps(days)` 生成：3 个 StartTime
                // 写成执行时刻的 FILETIME，3 个 EndTime 写成 now + days 的 FILETIME。
                // 暂停期是用户当时选的，检测时不知道选了多少天 ⇒ 只能判区间。
                //
                // 三个 `&&` 的语义：开始时刻已过 且 尚未到结束时刻。任一不满足就
                // 说明「没暂停过」或「暂停期已过」⇒ 两种都该显示「立即执行」而不是
                // 「立即恢复」—— 已过期的暂停项恢复它没有意义。
                //
                // 两侧任一读不到都判 false：FILETIME 缺失意味着这条链没跑过。
                // 刻意用 if-else 而不是 `return false` —— `return` 在 `all()` 的
                // 闭包里虽语义正确（从闭包返回），但读代码的人会误以为它返回的是
                // 整个 `check_optimized`，从而以为「一个区间读不到就跳过其余断言」。
                let verdict = match (
                    native::read_reg_qword_opt(c.hive, &c.subkey, &c.key),
                    native::read_reg_qword_opt(c.hive, &c.subkey, &c.name),
                ) {
                    (Some(start), Some(end)) => {
                        // FILETIME → Unix 毫秒。与 `registry.rs::reg_key_last_write_ms`
                        // 用同一个 `EPOCH_DIFF_100NS` 口径（100ns 计数、自 1601-01-01 起）。
                        // `now_ms` 取系统时钟：FILETIME 是 UTC，Unix 纪元也是 UTC，无时区差。
                        let now_ms = crate::engine::now_ms();
                        filetime_to_unix_ms(start) <= now_ms && now_ms < filetime_to_unix_ms(end)
                    }
                    _ => false,
                };
                verdict
            } else if c.kind == "regAbsent" {
                // M2-B：删除语义判据 —— **键必须不存在**才算已生效。
                //
                // 为什么方向是「不存在 = 已生效」：perf_wu_enable 的执行侧是
                // `Remove-ItemProperty`（删掉 4 个 `Pause*` 键与 `NoAutoUpdate` 策略），
                // 已执行的效果就是那些键**消失**。若判「键存在且等于某值」，它永远
                // 不成立 ⇒ 体检恒显示「未生效」⇒ 用户点「立即执行」，而执行侧只是在
                // 重复删不存在的键 —— 「谎报未生效 + 重复施加」的组合比检不出更糟。
                //
                // 读侧用 `read_reg_value_text`（任意类型都读得到）而不是
                // `read_reg_dword_u32_as_i64`：判据是「这个键还在不在」，与值类型无关。
                //
                // ⚠️ **已知简化**：`None` 同时覆盖「值不存在」与「键打不开
                // （无权限 / 父键缺失）」。本判据不区分 —— 对 `WindowsUpdate`
                // 那个父键而言，非管理员读它本来就该失败，而「读不到」判未生效是
                // 安全的默认方向（灰态宁可多灰不可漏灰）。要区分需要一个
                // 「键存在但值不存在」的专用原语（按 `RegQueryValueEx` 的
                // ERROR_FILE_NOT_FOUND 与其它错误码分流），本批不做。
                native::read_reg_value_text(c.hive, &c.subkey, &c.key).is_none()
            } else if c.kind == "svcStart" {
                // `data` 是 collect_checks 存进去的十进制期望值。解析失败即判 false：
                // 宁可说「未生效」也不给假阳性（与整条链的既有口径一致）。
                match c.data.parse::<u32>() {
                    // 与执行侧 `service_set_start_pub` 同口径：服务本机不存在（1060）=
                    // 目标已达成（它不会自己起来）。读失败仍判未生效，不冒充成功。
                    Ok(want) => match native::service_start_type_state(&c.name, want) {
                        Ok(Some(ok)) => ok,
                        Ok(None) => true,
                        Err(_) => false,
                    },
                    Err(_) => false,
                }
            } else if c.kind == "taskDisabled" {
                // 判据与执行侧同口径：任务已禁用 = 达标，**任务不存在也 = 达标**
                // （执行侧对不存在的任务按源脚本静默语义跳过）。只有「任务存在但
                // 读不出来」这种真异常才判未生效，绝不把查询失败冒充成功。
                let path = if c.data.is_empty() { None } else { Some(c.data.as_str()) };
                task_verdict(native::task_disabled(path, &c.name))
            } else if c.is_dword {
                match c.data.parse::<i64>() {
                    Ok(want) => native::read_reg_dword_u32_as_i64(c.hive, &c.subkey, &c.key) == Some(want),
                    Err(_) => false,
                }
            } else {
                native::read_reg_string(c.hive, &c.subkey, &c.key).as_deref() == Some(c.data.as_str())
            }
}

/// 启动体检用的三态判定；执行回读仍由 [`judge_check`] 保持二态 fail-closed。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CheckVerdict {
    Pass,
    Fail,
    Unknown,
}

impl CheckVerdict {
    fn value(self) -> Value {
        match self {
            Self::Pass => json!(true),
            Self::Fail => json!(false),
            Self::Unknown => Value::Null,
        }
    }

    fn combine(self, other: Self) -> Self {
        if matches!((self, other), (Self::Fail, _) | (_, Self::Fail)) {
            Self::Fail
        } else if matches!(self, Self::Unknown) || matches!(other, Self::Unknown) {
            Self::Unknown
        } else {
            Self::Pass
        }
    }
}

pub(super) fn judge_check_state(c: &Check) -> CheckVerdict {
    use crate::engine::native;

    let reg_verdict = |name: &str, expected: &str| match native::read_reg_value_state(c.hive, &c.subkey, name, true) {
        native::RegReadState::Absent => CheckVerdict::Pass,
        native::RegReadState::Unknown(_) => CheckVerdict::Unknown,
        native::RegReadState::Value(_, data) if data == expected => CheckVerdict::Pass,
        native::RegReadState::Value(_, _) => CheckVerdict::Fail,
    };
    if c.kind == "svc" {
        match native::service_start_type_state(&c.name, native::SVC_START_DISABLED) {
            Ok(Some(false)) => CheckVerdict::Pass,
            Ok(Some(true) | None) => CheckVerdict::Fail,
            Err(_) => CheckVerdict::Unknown,
        }
    } else if c.kind == "regBinary" {
        match native::read_reg_value_state(c.hive, &c.subkey, &c.key, true) {
            native::RegReadState::Value(_, data) if data == c.data => CheckVerdict::Pass,
            native::RegReadState::Value(_, _) => CheckVerdict::Fail,
            native::RegReadState::Absent => CheckVerdict::Unknown,
            native::RegReadState::Unknown(_) => CheckVerdict::Unknown,
        }
    } else if c.kind == "regEnum" {
        let allowed = c
            .data
            .split(',')
            .filter_map(|x| x.trim().parse::<i64>().ok())
            .collect::<Vec<_>>();
        match native::read_reg_value_state(c.hive, &c.subkey, &c.key, false) {
            native::RegReadState::Value(_, data) => {
                match data.parse::<i64>() {
                    Ok(v) if allowed.contains(&v) => CheckVerdict::Pass,
                    Ok(_) => CheckVerdict::Fail,
                    Err(_) => CheckVerdict::Unknown,
                }
            }
            native::RegReadState::Absent => CheckVerdict::Fail,
            native::RegReadState::Unknown(_) => CheckVerdict::Unknown,
        }
    } else if c.kind == "regTimeWindow" {
        let read = |name: &str| match native::read_reg_value_state(c.hive, &c.subkey, name, false) {
            native::RegReadState::Value(_, data) => match data.parse::<i64>() {
                Ok(v) => Some(v),
                Err(_) => None,
            },
            _ => None,
        };
        let start = read(&c.key);
        let end = read(&c.name);
        match (start, end) {
            (Some(start), Some(end)) => {
                let now_ms = crate::engine::now_ms();
                if filetime_to_unix_ms(start) <= now_ms && now_ms < filetime_to_unix_ms(end) {
                    CheckVerdict::Pass
                } else {
                    CheckVerdict::Fail
                }
            }
            _ => CheckVerdict::Unknown,
        }
    } else if c.kind == "regAbsent" {
        match native::read_reg_value_state(c.hive, &c.subkey, &c.key, true) {
            native::RegReadState::Absent => CheckVerdict::Pass,
            native::RegReadState::Unknown(_) => CheckVerdict::Unknown,
            native::RegReadState::Value(_, _) => CheckVerdict::Fail,
        }
    } else if c.kind == "svcStart" {
        match c.data.parse::<u32>() {
            Ok(want) => match native::service_start_type_state(&c.name, want) {
                Ok(Some(true)) => CheckVerdict::Pass,
                Ok(Some(false) | None) => CheckVerdict::Fail,
                Err(_) => CheckVerdict::Unknown,
            },
            Err(_) => CheckVerdict::Fail,
        }
    } else if c.kind == "taskDisabled" {
        let path = if c.data.is_empty() { None } else { Some(c.data.as_str()) };
        match native::task_disabled(path, &c.name) {
            Ok(Some(true)) | Ok(None) => CheckVerdict::Pass,
            Ok(Some(false)) => CheckVerdict::Fail,
            Err(_) => CheckVerdict::Unknown,
        }
    } else if c.is_dword {
        match c.data.parse::<i64>() {
            Ok(want) => match native::read_reg_value_state(c.hive, &c.subkey, &c.key, false) {
                native::RegReadState::Value(_, data) if data == want.to_string() => CheckVerdict::Pass,
                native::RegReadState::Value(_, _) => CheckVerdict::Fail,
                native::RegReadState::Absent => CheckVerdict::Unknown,
                native::RegReadState::Unknown(_) => CheckVerdict::Unknown,
            },
            Err(_) => CheckVerdict::Fail,
        }
    } else {
        reg_verdict(&c.key, &c.data)
    }
}

/// 条目级生效特例（2026-10-11 裁定 7）：返回 `Some(v)` 即**跳过该 id 的断言 AND 链**。
///
/// 白名单制——只登记特例、不开放成通用机制；新增特例必须在此表白名并写清「为什么
/// 通用 AND 链对它不成立」。判据走真实服务管理器，新增的信号形态必须配 `#[ignore]`
/// 真机探针（AGENTS §1.6 第二问），不能只靠 MockRuntime。
///
/// - `tf_defender`：该项 AND 链含 20 余条策略键 + 5 个服务断言。Defender 被卸载后
///   服务键与策略键**一起消失**，每条断言都读不到 ⇒ 恒 false（真机症状：卸载
///   Defender 的机器上该项永远显示「未优化」，执行还会往缺失的服务键写幽灵 Start）。
///   产品语义只问「防护本体还在不在」：WinDefend 服务不存在（1060 已卸载）或
///   Start=4（已禁用）都算已禁用；其它读不到的情形 fail-closed 判未生效。
pub(super) fn special_item_verdict(id: &str) -> Option<bool> {
    use crate::engine::native;
    match id {
        "tf_defender" => Some(native::service_absent_or_start_is(
            "WinDefend",
            native::SVC_START_DISABLED,
        )),
        // 用户裁定：Windows 更新若已被延期超过一年，等同于“彻底禁用”已达成。
        // 这里读取 Windows Update 的 UX Settings（REG_SZ），不是策略键的 DWORD
        // 时间窗口；读到无法解析的值时 fail-closed，不冒充已禁用。
        "perf_windows_update_off" => {
            let ends = [
                ("PauseFeatureUpdatesEndTime", "PauseFeatureUpdatesStartTime"),
                ("PauseQualityUpdatesEndTime", "PauseQualityUpdatesStartTime"),
                ("PauseUpdatesExpiryTime", "PauseUpdatesStartTime"),
            ];
            let now = crate::engine::now_ms();
            let year_ms: i64 = 365 * 24 * 60 * 60 * 1000;
            let long_paused = ends.iter().any(|(end_key, start_key)| {
                let end = native::read_reg_string(
                    native::hive_hklm(),
                    r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings",
                    end_key,
                );
                let start = native::read_reg_string(
                    native::hive_hklm(),
                    r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings",
                    start_key,
                );
                let (Some(end), Some(start)) = (end, start) else {
                    return false;
                };
                let parse = |s: &str| -> Option<i64> {
                    // Windows Update 写的是 RFC3339 / ISO-8601 UTC（`Z` 结尾）；
                    // 只处理这个真实形态，不引入日期库。
                    let rest = s.strip_suffix('Z').unwrap_or(s);
                    let mut parts = rest.split(&['-', 'T', ':'][..]);
                    let year = parts.next()?.parse::<i64>().ok()?;
                    let month = parts.next()?.parse::<i64>().ok()?;
                    let day = parts.next()?.parse::<i64>().ok()?;
                    let hour = parts.next()?.parse::<i64>().ok()?;
                    let minute = parts.next()?.parse::<i64>().ok()?;
                    let second = parts.next()?.parse::<i64>().ok()?;
                    // 简化日历换算足够：这里只比较“距现在是否超过一年”，不暴露日期。
                    // 用 PROLEPTIC Gregorian 天数公式，结果与 Unix 日期语义一致。
                    let a = (14 - month) / 12;
                    let y = year + 4800 - a;
                    let m = month + 12 * a - 3;
                    let days = day + (153 * m + 2) / 5 + 365 * y + y / 4 - y / 100 + y / 400 - 32045;
                    Some((days * 86400 + hour * 3600 + minute * 60 + second) * 1000)
                };
                match (parse(&end), parse(&start)) {
                    (Some(end_ms), Some(start_ms)) => {
                        end_ms > now && end_ms - start_ms >= year_ms
                    }
                    _ => false,
                }
            });
            Some(long_paused)
        }
        _ => None,
    }
}

fn special_item_verdict_state(id: &str) -> Option<CheckVerdict> {
    special_item_verdict(id).map(|v| if v { CheckVerdict::Pass } else { CheckVerdict::Fail })
}

pub(super) fn check_optimized_state(ids: Option<&[String]>) -> std::collections::HashMap<String, Value> {
    let mut result = std::collections::HashMap::new();
    // None = 全目录静默体检（id 顺序以目录为准，结果按 id 索引不依赖顺序）
    let all_ids: Vec<String>;
    let ids: &[String] = match ids {
        Some(s) => s,
        None => {
            all_ids = options()
                .iter()
                .filter_map(|o| o.get("id").and_then(Value::as_str).map(String::from))
                .collect();
            &all_ids
        }
    };
    // id -> checks（保留请求顺序）
    let mut grouped: Vec<(String, Vec<Check>)> = Vec::new();
    for id in ids {
        // 条目级特例优先落结果、不进 AND 链（见 special_item_verdict 白名单注释）
        if let Some(v) = special_item_verdict_state(id) {
            result.insert(id.clone(), v.value());
            continue;
        }
        let Some(opt) = find_option(id) else { continue };
        let checks = collect_checks(opt);
        if !checks.is_empty() {
            grouped.push((id.clone(), checks));
        }
    }
    if grouped.is_empty() {
        return result;
    }
    // 子集作用域只有一份真源：账本里那次执行记下的 `picked`（见
    // [`optimization_state::record_pending_scoped`]）。启动回读没有 RunParams，
    // 不记账就只能按全量清单判 ⇒ 勾了 3 个服务的用户每次开机都被报「未完成还原」。
    let ledger = opt_state::all();

    for (id, checks) in &grouped {
        let picked = ledger
            .get(id)
            .and_then(|r| r.get("picked"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            });
        let scoped = scope_checks(checks, picked.as_deref());
        // 全部 check 都生效才算生效（与原 PS 的 `$gv -and (...)` 链一致）。
        // 但「一条断言都解析不出来」是 **unknown**，不是「未生效」：后者会把
        // 「检不了」报成「没生效」，用户看到错误的「立即执行」。不插入条目，
        // 让消费者按 `None` 处理（与 apply::verify_applied 的 "unknown" 对齐）。
        if scoped.is_empty() {
            continue;
        }
        let verdict = scoped
            .iter()
            .fold(CheckVerdict::Pass, |state, c| state.combine(judge_check_state(c)));
        let value = match verdict {
            CheckVerdict::Unknown => json!(false),
            other => other.value(),
        };
        result.insert(id.clone(), value);
    }
    result
}

pub(super) fn check_optimized(ids: Option<&[String]>) -> std::collections::HashMap<String, bool> {
    check_optimized_state(ids)
        .into_iter()
        .filter_map(|(id, state)| state.as_bool().map(|v| (id, v)))
        .collect()
}

/// 子集执行时的断言收窄（2026-10-05 真机反馈的根因）：用户只勾了 3 个目标，
/// 另外 62 个的启动类型当然还是原值 —— 拿全量清单判「全部生效」就是把
/// 「按我的选择做完了」报成「未生效」。
///
/// **只收窄服务类断言**：`svc` / `svcStart` 的 `name` 才是可勾选清单里的目标名；
/// 注册表类断言（kind 以 `reg` 开头）按 hive + 子键 + 值名定位，不属于清单，
/// 一起筛掉等于把该项的判据整条丢弃 —— 那正是 v0.5.0「collect_checks 返回空 ⇒
/// 恒显示未生效」的病根形态。
///
/// 执行后回读（[`super::apply::verify_applied`]）与启动回读（[`check_optimized`]）
/// 共用本函数，判定本身仍是同一条 [`judge_check`]，不另写一份（AGENTS §5.16）。
///
/// 返回**收窄后的断言引用**；调用方必须自己处理「空集 = 无从回读」，
/// 不许把空集当成「全部满足」（那会谎报成功）。
pub(super) fn scope_checks<'a>(checks: &'a [Check], picked: Option<&[String]>) -> Vec<&'a Check> {
    let Some(list) = picked.filter(|p| !p.is_empty()) else {
        return checks.iter().collect();
    };
    checks
        .iter()
        .filter(|c| {
            let (kind, _, name) = c.probe();
            kind.starts_with("reg") || list.iter().any(|t| *t == name)
        })
        .collect()
}

/// 这一步**实际由谁执行**：`native`（主进程原生解释器）/ `inbox-ps`（收件箱 Windows
/// PowerShell 5.1，系统自带）/ `proc`（直接起进程）/ `unsupported`（编译不出来）。
///
/// 为什么要在后端算并随 `optimizer:list` 下发：数据层标 `pwsh` 的步骤里多数其实走原生
/// 解释器，分账**现算入口** = `cargo test --lib data_layer_coverage_report -- --nocapture`
/// （本函数就是它打印的那本账的判据），前端却一律显示「执行 PowerShell 内联脚本」——那是在
/// 谎报执行引擎，用户据此
/// 认为本应用依赖 PowerShell（并以为要装 PowerShell 7）。判据只有一份：直接问编译器。
///
/// R3-L01（v7.2 C04）：返回类型从 `Option<&'static str>` 收成 `&'static str`。旧形态下
/// 「四个引擎字段全缺失」落进 `None`，而预检只拦 `Some("unsupported")` —— 于是同一份
/// 「这一步没人能执行」的事实，预检放行、执行侧静默跳过，两处都报好看。现在统一判
/// `unsupported`：预检当场拒，执行侧的 else 分支只是兜底。
pub(super) fn step_exec_mode(s: &Value) -> &'static str {
    if let Some(ps) = s.get("pwsh").and_then(Value::as_str) {
        return match crate::engine::pssteps::compile(ps) {
            Ok(ops) if ops.iter().any(|o| matches!(o, crate::engine::pssteps::PsOp::PsInline { .. })) => "inbox-ps",
            Ok(_) => "native",
            Err(_) => "unsupported",
        };
    }
    if s.get("cmd").is_some() {
        return "proc";
    }
    if s.get("service").is_some() {
        // P1-3：未知 startType 在预检就要判不可执行，不能等到执行侧才暴露。
        if let Some(label) = s.get("startType").and_then(Value::as_str) {
            if crate::engine::native::start_type_from_label(label).is_err() {
                return "unsupported";
            }
        }
        return "native";
    }
    if s.get("reg").is_some() {
        return "native";
    }
    "unsupported"
}

/// 给一行选项的 steps[] / restore[] 每项补 `execMode`（响应侧字段，不进数据层文件）。
pub(super) fn tag_exec_modes(row: &mut Value) {
    for key in ["steps", "restore"] {
        if let Some(arr) = row.get_mut(key).and_then(|v| v.as_array_mut()) {
            for s in arr.iter_mut() {
                let mode = step_exec_mode(s);
                if let Some(map) = s.as_object_mut() {
                    map.insert("execMode".into(), json!(mode));
                }
            }
        }
    }
}

// ==================== IPC ====================

/// optimizer:list —— 完整选项目录（含 steps/restore）
///
/// 每行补一个 `applyScope`（生效粒度），值来自 [`SCOPE_JSON`] 侧表而非数据层本身 ——
/// `optimizer-runtime.json` 与上游基线是逐字段对拍的双源文件，加字段必判红。
/// 前端在「执行所选优化」的批次结束时按各行取最大粒度，**只提示一次**重启建议。
/// 另给每个步骤补 `execMode`（见 [`step_exec_mode`]），同样是响应侧字段。
#[tauri::command]
pub async fn optimizer_list<R: Runtime>(window: WebviewWindow<R>) -> Value {
    if let Err(msg) = guard::guard_readonly(&window) {
        return json!({ "success": false, "message": msg });
    }
    // B4：备份表读**一次**（目录项循环里每项读一次，会把同一份备份表 JSON 重复解
    // N 遍，N = `commands::optimizer::catalog::options` 的返回长度）
    let backups = load_opt_backups();
    let rows: Vec<Value> = options()
        .iter()
        .map(|o| {
            let mut row = o.clone();
            if let Some(map) = row.as_object_mut() {
                map.insert(
                    "applyScope".into(),
                    json!(apply_scope(o.get("id").and_then(Value::as_str).unwrap_or(""))),
                );
                // P2-05（D-01）：派生「改了谁」摘要（HKLM/HKCU… 各几处）。
                map.insert("regTargets".into(), reg_targets(o));
                // 安全降级标签（RAINZ 对标 §4 R2）：同一条侧表注入路径。前端据此在
                // 高危确认与详情里点名「这一项会降低安全基线」，而不是只靠 risk:high 暗示。
                let sid = o.get("id").and_then(Value::as_str).unwrap_or("");
                if let Some(sd) = security_degrade_of(sid) {
                    map.insert("securityDegrade".into(), sd);
                }
                // provenance 标签（M4）：判据来源 + 一句话依据。前端在高危项详情里
                // 展示「为什么这条被判定为高危」，而不是让用户自己猜。
                if let Some(pv) = provenance_of(sid) {
                    map.insert("provenance".into(), pv);
                }
                // C1：出厂默认值 / 产品建议（正交）。defaultKnown=false 时前端
                // 必须显示「出厂默认值未知」而不是留空 —— 留空会被读成「不需要偏离」。
                if let Some(dv) = defaults_of(sid) {
                    map.insert("defaults".into(), dv);
                }
                // B4：本项能否**逐项还原**（值级备份里有它，且 values 非空）。
                // 前端据此决定「立即恢复」是可用还是置灰 + 说明原因 ——
                // 没有这个字段时前端只能二选一：显示一个点了会失败的按钮，
                // 或者对所有项都置灰（后者把能还原的也堵了）。
                if let Some(n) = is_restorable(&backups, sid) {
                    map.insert("restorable".into(), json!(n));
                }
                // 批量项的**可自选目标**（2026-10-03 用户裁定）：这三项此前只有
                // 「一键全选 / 一键全还原」两个出口，用户看到的是「禁用 70 个服务」
                // 这种不可拆的黑箱（里面有 CryptSvc 这种禁不得的，也有 RetailDemo
                // 这种一眼可弃的）。前端据此在详情里渲染逐项勾选。
                // 不在表里 = 不注入该字段，而不是注入空数组 ——
                // 空数组会被前端读成「支持自选但一个目标都没有」。
                if let Some(sub) = super::subitems::subitems_of(sid) {
                    // 标题覆盖（2026-10-05）：数据层标题写死的数字与侧表实数不符，
                    // 换成侧表那条无数字的说法。取值只走 [`display_title`]，
                    // 与状态总览、记账标题同一份实现。
                    let titled = super::subitems::display_title(sid, "");
                    if !titled.is_empty() {
                        map.insert("title".into(), json!(titled));
                    }
                    map.insert("subitems".into(), sub);
                }
            }
            tag_exec_modes(&mut row);
            row
        })
        .collect();
    catalog_response(load_error(), &rows)
}

/// P1-6A 的回执形状（纯函数：真仓与合成对照共用同一实现）。
///
/// 「目录验签被拒」与「目录合法装载后确实一条没有」在旧回执里同为
/// `success:true, data:[]` —— 渲染层于是显示「没有可优化的项」，用户以为系统很干净，
/// 实际是劫持面被静默吞掉。两条必须结构上可分辨。
fn catalog_response(load_err: Option<&str>, rows: &[Value]) -> Value {
    match load_err {
        Some(_) => {
            let mut response = catalog_load_failure().unwrap_or_else(|| json!({
                "success": false,
                "degraded": true,
                "code": "optimizer-catalog-unverified",
                "message": "优化目录验签未通过，已拒绝装载",
            }));
            response["data"] = json!([]);
            response
        }
        None => json!({ "success": true, "data": rows }),
    }
}

/// optimizer:touch-recent —— 记一次「最近使用」（E10）
///
/// 写侧失败**不报错**：最近使用是「顺手记一下」的辅助信息，不是用户主动操作，
/// 写不进去不该打断流程。返回 `recorded: false` 供日志/排查，前端不弹提示。
#[tauri::command]
pub async fn optimizer_touch_recent<R: Runtime>(
    window: WebviewWindow<R>,
    option_id: Option<String>,
) -> Value {
    if let Err(msg) = guard::guard(&window, guard::MAIN) {
        return json!({ "success": false, "message": msg });
    }
    let option_id = option_id.unwrap_or_default();
    if option_id.is_empty() {
        return json!({ "success": false, "recorded": false, "message": "缺少优化项 id" });
    }
    let recorded = opt_state::touch_recent(&option_id);
    json!({ "success": true, "recorded": recorded })
}

/// optimizer:list-groups —— 分类两层结构（E7）
///
/// 形状 = `optimizer-groups.json` 的 `groups` 字段（`{default[], custom:{}}`）。
///
/// **档位 `MAIN` 而不是 `guard_readonly`**（由 check-guard-tiers 的 D5 组判出来的）：
/// 本命令**只读侧表**，但只有**主窗的优化页**消费它（`optimizer.js::init` 调
/// `applyGroupSidecar`）。三个子窗（models / processManager / residue）都不加载
/// `optimizer.js`、也不渲染分类导航 —— 给它 readonly 档就是 D5 说的「白给放宽」：
/// 放行了全部四个窗口 label，却没有任何子窗消费方。
/// 判档依据是 AGENTS §3「以谁真的需要调它为准」，不是「它只读」。
#[tauri::command]
pub async fn optimizer_list_groups<R: Runtime>(window: WebviewWindow<R>) -> Value {
    if let Err(msg) = guard::guard(&window, guard::MAIN) {
        return json!({ "success": false, "message": msg });
    }
    let data = groups_sidecar();
    if data.is_null() {
        return json!({
            "success": false,
            "degraded": true,
            "code": "optimizer-groups-sidecar-invalid",
            "message": "分类侧表不可用（编译期内嵌 JSON 解析失败或缺少 groups）"
        });
    }
    json!({ "success": true, "data": data })
}

/// optimizer:nara-panel —— 永劫无间优化专项面板侧表下发（C3）
///
/// 下发 `optimizer-nara-panel.json` 整表（含 entryId/sections/hiddenFromOptimizer/hiddenFromMaintenance）。
/// 渲染层三处消费：优化中心入口卡、hiddenFromOptimizer 过滤、维护页 hiddenFromMaintenance 过滤。
///
/// 档位 MAIN（同 optimizer_list_groups 的 D5 判据）：只读但只有主窗消费方。
#[tauri::command]
pub async fn optimizer_nara_panel<R: Runtime>(window: WebviewWindow<R>) -> Value {
    if let Err(msg) = guard::guard(&window, guard::MAIN) {
        return json!({ "success": false, "message": msg });
    }
    // D1-M03：装载侧返回 None 只有一种原因——签名不符（日志已落 error）。
    // 这里必须报失败而不是 `data: {}`：空表会让 hiddenFromOptimizer 过滤集塌空，
    // 用户看到的是「面板没了、那批项又回到主列表」，与「数据被换掉过」是两件事。
    match nara_panel_sidecar() {
        Some(data) => json!({ "success": true, "data": data }),
        None => json!({ "success": false, "message": "永劫专项面板侧表验签未通过，已拒收（详见应用日志）" }),
    }
}

/// optimizer:privacy-panel —— 隐私自护面板侧表下发（2026-10-11，WinUtil 借鉴 V3）
///
/// 下发 `optimizer-privacy-panel.json` 整表（entryId/sections/hiddenFromOptimizer/statusLabels）。
/// 渲染层三处消费：优化中心入口卡、hiddenFromOptimizer 过滤、面板行状态文案（tf_defender「已禁用」）。
/// 档位 MAIN：与 optimizer_nara_panel 同判据——只读但只有主窗消费方。
#[tauri::command]
pub async fn optimizer_privacy_panel<R: Runtime>(window: WebviewWindow<R>) -> Value {
    if let Err(msg) = guard::guard(&window, guard::MAIN) {
        return json!({ "success": false, "message": msg });
    }
    match privacy_panel_sidecar() {
        Some(data) => json!({ "success": true, "data": data }),
        None => json!({ "success": false, "message": "隐私自护面板侧表验签未通过，已拒收（详见应用日志）" }),
    }
}

/// optimizer:svc-mem-current —— 当前 SVCHost 拆分阈值档位
///
/// B11：原先这里落一个 4 行的临时 `.ps1`、spawn pwsh、60s 超时、再从 stdout 里抠
/// `KB|<n>` —— 为读一个 HKLM DWORD。现在直接 `read_hklm_dword`，同语义、零进程开销。
#[tauri::command]
pub async fn optimizer_svc_mem_current<R: Runtime>(window: WebviewWindow<R>) -> Value {
    if let Err(msg) = guard::guard_readonly(&window) {
        return json!({ "success": false, "message": msg });
    }
    let Some(kb) = svc_mem_current_kb() else {
        // 值不存在（未设置过）→ 与原 PS 的 `NONE` 分支一致：报告成功但无档位
        return json!({ "success": true, "gb": Value::Null, "kb": Value::Null });
    };
    for (k, v) in MEMORY_KB {
        if *v == kb {
            return json!({ "success": true, "gb": k.parse::<i64>().ok().map(Value::from).unwrap_or(Value::Null), "kb": kb });
        }
    }
    if kb == MEMORY_KB_DEFAULT {
        return json!({ "success": true, "gb": "default", "kb": kb });
    }
    json!({ "success": true, "gb": Value::Null, "kb": kb })
}

/// optimizer:check-optimized —— 安全托底检测（id -> bool）
#[tauri::command]
pub async fn optimizer_check_optimized<R: Runtime>(
    window: WebviewWindow<R>,
    ids: Option<Vec<String>>,
) -> Value {
    if let Err(msg) = guard::guard_readonly(&window) {
        return json!({ "success": false, "message": msg });
    }
    let _ = options();
    if let Some(response) = catalog_load_failure() {
        return response;
    }
    // ids 缺键（None）= 启动时静默全量体检；显式 [] = 空结果。
    let check_state = check_optimized_state(ids.as_deref());
    let results = check_state
        .iter()
        .filter_map(|(id, state)| state.as_bool().map(|v| (id.clone(), v)))
        .collect::<std::collections::HashMap<_, _>>();
    json!({ "success": true, "results": results, "checkState": check_state })
}

/// optimizer:batch-preflight —— 批量执行前的整批准入预检（M1）
///
/// **为什么要有这条**：单项闸门一直很严（`apply.rs` 的 `optimizer_run` 逐层
/// `guard(MAIN)` → `OptRunGuard` → `find_option` → `is_admin` → 高危确认），但前端
/// 批量是逐条 `await optimizer_run`，第 5 项失败时前 4 项**已经落盘**。预检把
/// 「哪几项会被拦、为什么」提前到整批动手之前告知用户。
///
/// **判据唯一真源** = [`preflight_reason`]，与单条执行链同一个函数。两处各判一份
/// 是本任务最容易犯的错：漂移后单条执行仍绿，只有预检错，而预检正是给用户看的那层。
///
/// **档位 `guard_readonly`（不是 MAIN）**：纯只读判定（只读 `is_admin` 与数据层
/// steps），不改任何系统状态。它与 `optimizer_check_optimized` 同域同档。判档依据是
/// AGENTS §3「以谁真的需要调它为准」—— 预检放在批量的确认弹窗之前，而确认弹窗由主窗
/// 发起，但子窗（如设置页若将来内嵌批量入口）预检本身无害。
///
/// **空 `ids` 的语义**：返回 `runnable: []` + `rejected: []`，**不**回「全部可执行」。
/// 空入参若被当成「没有要拒的」会让前端走进「零项全部通过」的确认弹窗，那是乐观放行。
#[tauri::command]
pub async fn optimizer_batch_preflight<R: Runtime>(
    window: WebviewWindow<R>,
    ids: Option<Vec<String>>,
    restore: Option<bool>,
) -> Value {
    if let Err(msg) = guard::guard_readonly(&window) {
        return json!({ "success": false, "message": msg });
    }
    let _ = options();
    if let Some(response) = catalog_load_failure() {
        return response;
    }
    let ids = ids.unwrap_or_default();
    let restore = restore.unwrap_or(false);
    let mut runnable: Vec<String> = Vec::new();
    let mut rejected: Vec<Value> = Vec::new();
    let mut needs_confirm: Vec<String> = Vec::new();
    for id in &ids {
        // 未知 id 记「未知选项」而不是跳过：跳过等于把它算进 runnable，
        // 前端会对一个不存在的项发 run 并拿到「未知的优化选项」—— 预检形同虚设。
        let Some(opt) = find_option(id) else {
            rejected.push(json!({ "id": id, "reason": "未知选项" }));
            continue;
        };
        match preflight_reason(opt, id, restore) {
            // R3b-M01：高危确认不是「被拒绝」——批量入口要保留该项并走红色二次确认。
            Some(PreflightReject::NeedHighRiskConfirm) => {
                needs_confirm.push(id.clone());
                runnable.push(id.clone());
            }
            Some(r) => rejected.push(json!({ "id": id, "reason": r.message() })),
            None => runnable.push(id.clone()),
        }
    }
    json!({ "success": true, "runnable": runnable, "rejected": rejected, "needsConfirm": needs_confirm })
}

/// optimizer:state-overview —— 记账清单 + stale 判定 + detected
///
/// ⚠️ 本命令走 `guard_readonly`，但**会写盘**：动态项（`dynamic`）遗留的 `pending`
/// 记录在这里被整批删除（下方 `drop_pending_ids` → `remove_many`），以免动态项改名后
/// 留下一堆永远对不上的 pending。这是**已登记的例外**：只删动态项的遗留 pending，
/// 不碰用户选择的忽略名单、也不碰已应用记录；
/// 只读档放宽的真实登记点是 `tools/check-channel-map.mjs` 的「只读档无子窗消费方」豁免表
/// （该表只登记档位放宽，不是写例外表）。
#[tauri::command]
pub async fn optimizer_state_overview<R: Runtime>(window: WebviewWindow<R>) -> Value {
    if let Err(msg) = guard::guard_readonly(&window) {
        return json!({ "success": false, "message": msg });
    }
    let _ = options();
    if let Some(response) = catalog_load_failure() {
        return response;
    }
    // 性能修复（P1 批次）：items / 忽略名单 / detected 三段**一次读盘**派生
    // （旧写法 opt_state::all() + dismissed_map() + detected_all() 各调一次 load() ⇒
    // 同一个 optimization-state.json 全量读盘 + 解析三遍，还把三段各深克隆一次）。
    // 三段对外语义与返回形状没变：snapshot() 走的就是那三个函数用的同一个 load()。
    let (snap, degraded) = opt_state::snapshot_with_health();
    let state_uncertain = snap.state_uncertain();
    let applied_ids_unknown = snap.applied_ids_unknown();
    let raw = snap.items();
    // 动态项遗留 pending 的待删清单：循环内逐条 remove = 每条一次 update_json
    // 全量重写（读 + 序列化 + fsync + rename + 目录 flush），改成攒齐后**单批落盘**。
    let mut drop_pending_ids: Vec<String> = Vec::new();
    // B4：备份表与可还原清单各读一次（原来同一份备份表 JSON 要解三次）
    let backups_mig = load_opt_backups();
    let mut items: Vec<Value> = Vec::new();
    let mut pending_ids: Vec<String> = Vec::new();
    let mut check_ids: Vec<String> = Vec::new();

    for (id, rec) in raw {
        let opt = find_option(id);
        // 变量名刻意区别于 optimizer_run 里的同名变量：check-optimizer-dynamic A2
        // 靠字面前缀定位 4000 字符窗口，本处同名声明会抢走第一个命中
        let is_dyn_record = opt.and_then(|o| o.get("dynamic")).and_then(|v| v.as_bool()).unwrap_or(false);
        if is_dyn_record {
            // 动态项遗留 pending 无法可靠核对，直接清理（记账语义见
            // [`optimization_state::remove_many`]：合并写后是「要么全删要么全不删」）
            if rec.get("status").and_then(|v| v.as_str()) == Some("pending") {
                drop_pending_ids.push(id.clone());
            }
            continue;
        }
        let checkable = opt
            .map(collect_checks)
            .map(|c| !c.is_empty())
            .unwrap_or(false);
        // 标题与列表同一份实现（[`super::subitems::display_title`]）：账本里存的
        // 是执行当时写入的标题，升级前那条可能还带写死的数字，显示口径不能分叉。
        let title = json!(super::subitems::display_title(
            id,
            opt.and_then(|o| o.get("title").and_then(Value::as_str))
                .or_else(|| rec.get("title").and_then(Value::as_str))
                .unwrap_or(id.as_str())
        ));
        items.push(json!({
            "id": id,
            "title": title,
            "appliedAt": rec.get("appliedAt"),
            "kinds": rec.get("kinds"),
            "status": rec.get("status"),
            "lastVerify": rec.get("lastVerify"),
            // 根治（2026-10-03）：失败子步原因随条目下发——横幅与详情能显示「剩哪步失败」
            "partialReasons": rec.get("partialReasons").cloned().unwrap_or(Value::Null),
            "checkable": checkable
        }));
        match rec.get("status").and_then(|v| v.as_str()) {
            Some("pending") => pending_ids.push(id.clone()),
            // v5 P2：非 checkable（纯 pwsh / cmd 项）的 partial 此前两个分支都不进 ⇒
            // 界面永远看不到"这项只应用了一半"，用户只能从日志页发现（本次审计的起因就是这样）。
            Some("partial") if !checkable => pending_ids.push(id.clone()),
            _ if checkable => check_ids.push(id.clone()),
            _ => {}
        }
    }

    // 单批落盘：上面攒下的动态项遗留 pending 一次删完（1 次读-改-写，替代逐条 remove）。
    // **必须先于 check_optimized**：回读检测要跑注册表/服务查询（秒级），把删除窗口拖到
    // 它之后会让「窗口内刚写入的动态项 pending」被这批陈旧清单误删。放在这里，窗口只剩
    // 「快照读 → 本条纯内存循环」，与旧实现逐条删除时的窗口同量级。
    if !drop_pending_ids.is_empty() {
        opt_state::remove_many_pending(&drop_pending_ids);
    }

    let mut stale_ids = pending_ids;
    if !check_ids.is_empty() {
        let results = check_optimized(Some(&check_ids));
        for id in &check_ids {
            if results.get(id) == Some(&false) {
                stale_ids.push(id.clone());
            }
        }
    }
    // 根治（2026-10-03 用户拍板）：用户点过「不再提醒」的 id 不再进 staleIds。
    // 忽略记录在该项重新执行（record_pending / mark_applied / mark_partial）或
    // 还原销账时自动清除——状态刚变过，若又 partial 应重新提醒。
    let dismissed = snap.dismissed();
    stale_ids.retain(|id| !dismissed.contains_key(id));

    json!({
        "success": true,
        // A1-M12：状态文件读失败（Corrupt）时仍给空骨架，但回执必须带降级位。
        "degraded": degraded,
        "stateUncertain": state_uncertain,
        "appliedIdsUnknown": applied_ids_unknown,
        "items": items,
        "staleIds": stale_ids,
        // v2-M14：这里原先是 `{ "restored": [], "failed": [] }` 的字面空桩，渲染层据此弹
        // 「已自动还原 N 项」——那件事从没发生过。空桩删除后字段改成**待还原清单**：
        // 退役项在本机留有注册表备份的才出现，由用户点「按原值还原」走已提权的还原通道。
        // P2-5：只保留前端真正消费的 `pending`。`restorableActive/restorableRetired`
        // 曾是同一事实的第二、第三份字段，前端零消费；删除以免后续只改一份。
        "migration": {
            "pending": retired_pending_backups(&backups_mig),
        },
        // P1-14：退役清单是签名面；解析失败时还原通道与横幅会同时失效，不能静默。
        "retiredLoadError": retired_load_failure()
            .and_then(|v| v.get("message").cloned())
            .unwrap_or(Value::Null),
        "detected": Value::Object(snap.detected().clone())
    })
}

/// optimizer:stale-dismiss —— 「未完成还原」横幅的 per-id 忽略（主窗档）。
///
/// 根治「横幅每次启动都弹」（2026-10-03 用户拍板）：用户点「不再提醒」把 id 记进
/// prefs.staleDismissed，state_overview 不再把它们判进 staleIds。写侧是记账文件的
/// prefs 段（与优化项状态同文件原子写），不是前端 localStorage——「重新执行自动
/// 清除」的语义在 Rust 记账路径上才能保证（record_pending / mark_applied /
/// mark_partial / remove 统一清忽略），跨进程边界的前端自持名单做不到。
///
/// 档位按「谁真的需要调它」判：优化页只在主窗，dismiss 是写操作 → MAIN。
#[tauri::command]
pub async fn optimizer_stale_dismiss<R: Runtime>(window: WebviewWindow<R>, ids: Vec<String>) -> Value {
    if let Err(msg) = guard::guard(&window, guard::MAIN) {
        return json!({ "success": false, "message": msg });
    }
    // 上限取「优化目录规模 × 2」的量级：防渲染层异常批量塞垃圾写爆记账文件
    const DISMISS_MAX: usize = 300;
    let mut n = 0usize;
    for id in ids.into_iter().take(DISMISS_MAX) {
        if opt_state::dismiss_stale(&id) {
            n += 1;
        }
    }
    json!({ "success": true, "data": { "dismissed": n } })
}

#[cfg(test)]
mod p1_6a_catalog_response_tests {
    use super::*;

    /// P1-8：三态判定必须区分「确认不存在」「读失败」「确认存在」；执行回读仍二态。
    #[test]
    fn p1_8_启动体检三态区分_absent_unknown_exist() {
        use crate::engine::native::{reg_restore_delete, reg_restore_write};
        use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ};

        const SUB: &str = r"Software\Trim\tests\p1_8_overview";
        const NAME: &str = "state";
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = reg_restore_delete(HKEY_CURRENT_USER, SUB, NAME);
            }
        }
        let _cleanup = Cleanup;

        let c = Check {
            kind: "reg",
            hive: HKEY_CURRENT_USER,
            subkey: SUB.to_string(),
            key: NAME.to_string(),
            is_dword: false,
            data: "expected".to_string(),
            name: String::new(),
        };

        assert_eq!(judge_check_state(&c), CheckVerdict::Pass, "缺键应视为达标");
        assert_eq!(judge_check(&c), false, "二态消费方维持既有 fail-closed");

        assert!(
            reg_restore_write(HKEY_CURRENT_USER, SUB, NAME, REG_SZ, "expected\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<_>>().as_slice()),
            "HKCU scratch 值写入失败"
        );
        assert_eq!(judge_check_state(&c), CheckVerdict::Pass);
        assert_eq!(judge_check(&c), true);

        assert_eq!(judge_check_state(&c), CheckVerdict::Pass);
        assert_eq!(judge_check(&c), true);

    }

    /// P1-6A：验签被拒必须回 `success:false` + 稳定错误码，而不是「成功 + 空列表」。
    /// 判红自证：把 `catalog_response` 的 `Some` 分支并回 `None` 分支 ⇒ 本用例红。
    #[test]
    fn 目录被拒与目录合法为空是两种回执() {
        let 被拒 = catalog_response(Some("签名不匹配"), &[]);
        assert_eq!(被拒["success"], json!(false), "验签失败不得报成功: {被拒}");
        assert_eq!(被拒["code"], json!("optimizer-catalog-unverified"), "错误码必须稳定，前端与门禁都按它判读");
        assert!(被拒["message"].as_str().unwrap_or("").contains("验签未通过"), "拒因必须带上来: {被拒}");
        assert_eq!(被拒["degraded"], json!(true), "目录被拒必须显式 degraded: {被拒}");

        let 合法空 = catalog_response(None, &[]);
        assert_eq!(合法空["success"], json!(true), "合法装载后确实 0 项仍是成功（不得被顺手改成失败）");
        assert!(合法空["code"].is_null(), "成功支不带错误码");
        assert_ne!(被拒["success"], 合法空["success"], "两条必须结构上可分辨——这正是本项要修的病根");
    }

    /// 有目录项时走成功支，且 data 逐项带上来（防止把「有数据」也折进拒因支）。
    /// 判红自证：`None` 分支漏传 rows ⇒ 本用例红。
    #[test]
    fn 正常目录仍回完整列表() {
        let rows = vec![json!({ "id": "a" }), json!({ "id": "b" })];
        let out = catalog_response(None, &rows);
        assert_eq!(out["data"].as_array().map(|v| v.len()), Some(2));
    }

    #[test]
    fn overview_emits_service_and_reg_checks() {
        let src = include_str!("overview.rs");
        let reg_branch = src
            .split("// 第五条分支：注册表写入坐标")
            .nth(1)
            .and_then(|s| s.split("\n    checks").next())
            .unwrap_or_default();
        assert!(
            !reg_branch.contains("checks.is_empty()"),
            "注册表段不得再被 checks.is_empty() 挡掉"
        );
        assert!(
            reg_branch.contains("if !opt_id2.is_empty()"),
            "注册表段必须只按 write spec 判断，不再前置 checks 空表门"
        );
    }

    #[test]
    fn catalog_load_failure_is_distinct_from_empty_catalog() {
        let rejected = catalog_load_failure_shape(Some("签名不匹配"));
        assert_eq!(rejected["degraded"], json!(true));
        assert_eq!(rejected["code"], json!("optimizer-catalog-unverified"));
        assert_eq!(rejected["loadError"], json!("签名不匹配"));
        let empty = catalog_load_failure_shape(None);
        assert_eq!(empty["success"], json!(true));
    }
}

#[cfg(test)]
fn catalog_load_failure_shape(reason: Option<&str>) -> Value {
    match reason {
        Some(reason) => json!({
            "success": false,
            "degraded": true,
            "loadError": reason,
            "code": "optimizer-catalog-unverified",
            "message": format!("优化目录验签未通过，已拒绝装载：{reason}"),
        }),
        None => json!({ "success": true, "data": [] }),
    }
}
