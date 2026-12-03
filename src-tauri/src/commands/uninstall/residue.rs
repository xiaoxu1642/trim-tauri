//! 残留扫描与残留执行（uninstall:residue-scan / :residue-execute）。
//!
//! 名称阈值表（NAME_MIN_*）与产出上限是本域判据；固定系统侧痕反查（U-2）只读。
//! 执行侧安全口径：只认本次会话快照里的 kind+target 组，删除一律
//! 先过 `engine::protect::is_path_protected` + 回收站优先，**不做永久删除兜底**；
//! 注册表先 export 备份再删，备份失败整项跳过。

use crate::engine::{delete_manifest, guard, log, protect, sysinfo};
use crate::engine::reg_backup::{reconcile_admin_seals, write_reg_backup_seals};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::WebviewWindow;
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use super::helpers::*;
use super::appx::*;
use super::list_run::*;
// A1 服务键窄口子：判据只在 services_orphan 那一处实现，这里只调它（§5.16/N6）
use super::services_orphan;
use super::residue_update::*;
use super::ownership::*;
use super::dead::*;
use super::backup_report::*;
// ==================== uninstall:residue-scan ====================

/// 应用名 → 归一化串（小写 + 折叠空白）。用于启发式目录匹配。
pub(super) fn norm_name(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

// ==================== C3 名称阈值与产出上限（2026-09-28 收口） ====================
//
// 这些数字此前散在八九处（5 / 4 / 2 / 20 / 16），同一个"名字够不够长、能出多少条"的问题
// 在不同代码路径上答案不同，改一处忘一处就会让候选集自相矛盾。收在这张表里，每条写清判据。
//
// **刻意不做成"一个全局阈值"**：门槛高低应该跟"猜错的代价"绑定，所以按风险分三档。
// - `NAME_MIN_SIMILAR`：目录名互含。5 是实测经验值——短于此（如「QQ」「微信」）会命中
//   大量无关目录，而目录是整棵删（回收站可还原但仍是数据），误报不可接受。
// - `NAME_MIN_SHORTCUT`：快捷方式 stem 互含。比目录宽一档，因为删一个 .lnk 只影响开始菜单
//   入口，程序本体不动。
// - `NAME_MIN_RULE_WORD`：签名规则库条件组里的短词门槛。这是**人工维护的精确词表**，
//   与自由文本猜测不同风险面；配套的「三条件组至少两组」是 U-1 拍板口径（见 `RESIDUE_MATCH_GROUPS`），
//   那是条件组数不是字符数，不许并进这两档。
pub(super) const NAME_MIN_SIMILAR: usize = 5;
pub(super) const NAME_MIN_SHORTCUT: usize = 4;
pub(super) const NAME_MIN_RULE_WORD: usize = 2;
/// 所有权链的**精确同名**门槛。2 而不是 5：那条链是 HashMap 精确查表（目录名归一后
/// 必须等于 owner 名），不是互含猜测，猜错代价与 `NAME_MIN_SIMILAR` 完全不同量级。
/// 沿用 5 的实际后果是中文产品名全军覆没 —— 「网易大神」4 字、「豆包」2 字、
/// 「永劫无间」4 字，全部被当成"名字太短"丢掉，档案里有 historical 记录却报
/// "没有已确认卸载完成的程序"（2026-09-28 真机实测暴露）。
pub(super) const NAME_MIN_EXACT: usize = 2;
/// 名称类命中上限（目录与快捷方式共用）：启发式只是提示，膨胀会把用户判断力淹掉
pub(super) const NAME_HIT_CAP: usize = 20;
/// 系统侧痕反查上限（MuiCache / 防火墙 / Tracing / JumpList 各自一条）。
/// BAM 不在其中：它的值类型是 REG_BINARY、值名是 `\Device\HarddiskVolumeN\…` 形态，
/// 按 REG_SZ 取值的反查永远取不到一条（R2a-L01，2026-11-01 重审）——该臂已删，
/// 扫描说明里明示不支持，宁可不报也不摆一个恒 0 命中的功能。
pub(super) const SIDE_TRACE_CAP: usize = 20;
/// 参与反查的程序 exe 数量上限（collect_program_objects 的产出面）
pub(super) const PROGRAM_EXE_CAP: usize = 16;
/// 应用归属的服务 / 驱动残留候选上限（回执按 bucket 分四组，超过即截断并在 notes 说明）
pub(super) const SERVICE_RESIDUE_CAP: usize = 60;
/// 单批执行目标上限（**请求规模**闸，不是候选上限）。
///
/// R2a-L02：从 `uninstall_residue_execute` 的字面量 200 提成常量，为的是让
/// 「各产源上限和 / 单批上限 / 快照容量」三个数能被一条用例现算对账
/// （`residue_trace_tests::r2a_l02_三个上限互相对得上`）。回执文案跟着常量走，
/// 不再出现第二份「200」。
pub(super) const RESIDUE_EXECUTE_MAX: usize = 200;

/// 一个服务键是否**属于这个应用**（纯函数，可单测）。两条判据任一成立即算归属：
/// 1. `ImagePath` 解析出的落点在该应用的安装目录之下（大小写不敏感、按 `\` 段前缀比较，
///    不会把 `C:\Apps\Acme` 与 `C:\Apps\Acme2` 误判成同一家）；
/// 2. 服务名与程序名 token 互含（token 由 `norm_name(display_name)` 按空白切分、过滤长度 < 2
///    的项得到）。刻意**不新造相似度算法**——沿用 `norm_name`，与目录/快捷方式启发式同一口径。
///
/// `app_tokens` 是调用方预算好的（同一轮对所有服务复用），`dir_lc` 是安装目录的小写形态。
pub(super) fn service_belongs_to_app(
    service_name: &str,
    landing: Option<&str>,
    app_tokens: &[String],
    dir_lc: &str,
) -> bool {
    if let Some(l) = landing {
        let ll = l.trim_end_matches('\\').to_ascii_lowercase();
        let d = dir_lc.trim_end_matches('\\');
        if !d.is_empty()
            && ll.len() > d.len()
            && ll.starts_with(d)
            && matches!(ll.as_bytes().get(d.len()), Some(b'\\'))
        {
            return true;
        }
    }
    let n = service_name.to_ascii_lowercase();
    if n.chars().count() < 2 {
        return false;
    }
    app_tokens.iter().any(|t| {
        let tl = t.trim().to_ascii_lowercase();
        tl.chars().count() >= 2 && (n.contains(&tl) || tl.contains(&n))
    })
}

/// 同名多候选降级（C3 的后半）：同一归一化名字在**不同父目录**下命中多个结果时，
/// 无法判定哪一条才是这个程序自己的东西，整组降 low 并默认不勾。
pub(super) fn name_is_ambiguous(hits: &[String]) -> bool {
    let mut parents: HashSet<String> = HashSet::new();
    for h in hits {
        if let Some(p) = Path::new(h).parent() {
            parents.insert(p.to_string_lossy().to_ascii_lowercase());
        }
    }
    parents.len() > 1
}

/// 启发式残留：应用名与 AppData/LocalAppData/ProgramData 一级目录名互含（双侧 ≥5 字符）。
/// 方案 §4.4：名称启发式置信度 low，默认不勾选，只作候选提示。
pub(super) unsafe fn heuristic_dir_hits(app_name: &str) -> Vec<String> {
    let norm = norm_name(app_name);
    if norm.chars().count() < NAME_MIN_SIMILAR {
        return Vec::new(); // 名字太短误报率爆炸（如「QQ」会命中一堆目录）
    }
    let mut hits = Vec::new();
    for root in ["APPDATA", "LOCALAPPDATA", "PROGRAMDATA"] {
        let Ok(base) = std::env::var(root) else { continue };
        let Ok(rd) = std::fs::read_dir(&base) else { continue };
        for ent in rd.flatten() {
            if !ent.path().is_dir() {
                continue;
            }
            let dnorm = norm_name(&ent.file_name().to_string_lossy());
            if dnorm.chars().count() < NAME_MIN_SIMILAR {
                continue;
            }
            if dnorm == norm || (dnorm.contains(&norm) || norm.contains(&dnorm)) {
                hits.push(ent.path().to_string_lossy().to_string());
            }
            if hits.len() >= NAME_HIT_CAP {
                return hits; // 上限：启发式只是提示，不该膨胀
            }
        }
    }
    hits
}

/// 开始菜单快捷方式命中（用户拍板 2026-09-28：残留面板要有可清理项）：
/// 递归扫全体/当前用户两级开始菜单，.lnk 文件名含程序名即命中。上限 20 条。
pub(super) fn start_menu_shortcut_hits(app_name: &str) -> Vec<String> {
    let norm = norm_name(app_name);
    if norm.chars().count() < 3 {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let roots: Vec<PathBuf> = [
        std::env::var_os("PROGRAMDATA").map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu")),
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu")),
    ]
    .into_iter()
    .flatten()
    .collect();
    for root in roots {
        if hits.len() >= NAME_HIT_CAP {
            break;
        }
        // 迭代下钻，深度 ≤ 5（开始菜单层级浅，防 reparse 点打穿；R2a-M03：
        // junction/云占位符的 is_symlink=false，判据必须走 0x400 属性位）
        let mut stack = vec![(root, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if std::fs::symlink_metadata(&p)
                    .map(|m| protect::is_reparse(&m))
                    .unwrap_or(true)
                {
                    continue;
                }
                if p.is_dir() {
                    if depth < 5 {
                        stack.push((p, depth + 1));
                    }
                    continue;
                }
                if p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("lnk")) != Some(true) {
                    continue;
                }
                let stem = norm_name(&p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default());
                if stem.contains(&norm) || (norm.contains(&stem) && stem.chars().count() >= NAME_MIN_SHORTCUT) {
                    hits.push(p.to_string_lossy().to_string());
                    if hits.len() >= NAME_HIT_CAP {
                        return hits;
                    }
                }
            }
        }
    }
    hits
}

// ==================== 固定系统侧痕反查（U-2） ====================
// 原则：按「系统对象里记录的程序路径」反查，不按程序名猜。已知线索 = 卸载键的
// InstallLocation / UninstallString / DisplayIcon 推出的 exe 路径与安装目录。
// 全部来源置信度 medium、默认不勾（拍板口径见 uninstall_residue_scan 的文档注释）。
//
// v4-K02（D4 止血）：系统命名空间判据复用 `protect::is_system_namespace`
// （与右键资源串白名单 K01 同一实现，禁止各写一份）——两条 folder 分支与执行侧
// `classify_residue_op` 都在用，防「厂商把 InstallLocation/UninstallString 写成
// System32 的系统组件路径」时整棵系统目录进删除清单。

/// 系统组件 exe 判据（v4-K02 共用化）：MSI 卸载走 `msiexec.exe` 不代表程序装在 System32。
/// 「反查线索集」（[`collect_program_objects`]）与「exeParent folder 分支」必须同一判据 ——
/// 此前只在反查侧挡了它，folder 侧漏掉 ⇒ `<System32>\msiexec.exe /x {GUID}` 的父目录
/// 会成「高置信、默认勾选」候选。
pub(super) fn is_system_component_exe(exe: &str) -> bool {
    exe.trim().to_ascii_lowercase().ends_with("\\msiexec.exe")
}

/// 从卸载键线索收集「程序对象」：(exe 全路径集合, 安装目录)。
/// exe 来源 = UninstallString / DisplayIcon 解析 + 安装目录一级 *.exe 直查（上限 16）。
pub(super) fn collect_program_objects(loc: &str, uninstall_string: &str, display_icon_src: &str) -> (Vec<String>, Option<String>) {
    let mut exes: Vec<String> = Vec::new();
    for src in [uninstall_string, display_icon_src] {
        if let Some((exe, _)) = split_uninstall_cmd(src) {
            let exe = exe.trim().to_string();
            // msiexec.exe 是系统组件：MSI 卸载走它不代表程序装在 System32，反查它只会误伤
            if !exe.is_empty()
                && exe.to_ascii_lowercase().ends_with(".exe")
                && !is_system_component_exe(&exe)
            {
                exes.push(exe);
            }
        }
    }
    let mut dir: Option<String> = None;
    if !loc.is_empty() && Path::new(loc).is_dir() {
        dir = Some(loc.to_string());
        if let Ok(rd) = std::fs::read_dir(loc) {
            for ent in rd.flatten().take(64) {
                let p = ent.path();
                if p.is_file()
                    && p.extension().map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(false)
                {
                    exes.push(p.to_string_lossy().to_string());
                    if exes.len() >= PROGRAM_EXE_CAP {
                        break;
                    }
                }
            }
        }
    }
    (exes, dir)
}

/// 路径前缀命中：值名以已知 exe 开头（MuiCache 值名形如 `<exe>.FriendlyAppName`），
/// 或落在安装目录整棵前缀下
pub(super) fn trace_prefix_hit(name_lc: &str, exes_lc: &[String], dir_lc: &str) -> bool {
    exes_lc.iter().any(|e| name_lc.starts_with(e.as_str()))
        || (!dir_lc.is_empty() && name_lc.starts_with(&format!("{dir_lc}\\")))
}

/// 枚举注册表键的全部值（只收 REG_SZ / REG_EXPAND_SZ，返回 (值名, 数据)）。
/// 上限 cap 防爆（MuiCache/防火墙规则可上千条；枚举到 cap 即截断返回）。
pub(super) unsafe fn reg_enum_sz_values(
    hive: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    cap: usize,
) -> Vec<(String, String)> {
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegOpenKeyExW, KEY_READ};
    if cap == 0 {
        return Vec::new();
    }
    let sk = to_wide(subkey);
    let mut hk = windows::Win32::System::Registry::HKEY::default();
    if RegOpenKeyExW(hive, windows::core::PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_err() {
        return Vec::new();
    }
    let mut out: Vec<(String, String)> = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name_buf = [0u16; 1024];
        let mut name_len = name_buf.len() as u32;
        let mut ty = 0u32; // windows 0.61 的 lptype 是 *mut u32：1=REG_SZ 2=REG_EXPAND_SZ
        let mut data_len = 0u32;
        // 先探类型与尺寸（lpData=None），只收字符串类；二进制/DWORD 值直接跳过
        let r = RegEnumValueW(
            hk, index,
            Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            None,
            Some(&mut ty),
            None,
            Some(&mut data_len),
        );
        if r.is_err() {
            break; // ERROR_NO_MORE_ITEMS 或访问异常都按枚举结束处理
        }
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        index += 1;
        if name.is_empty() {
            continue;
        }
        if ty != 1 && ty != 2 {
            continue;
        }
        // 再取数据（data_len 为字节数，含终止 NUL）
        // R2a-L02（2026-11-01 重审）：按注册表回报长度分配前必须过与 `reg_sz` / `reg_multi_sz`
        // 同一份 `MAX_REG_STR_BYTES` 上限 —— 此前本单元四处分配只有三处有闸，
        // 这里就是漏的那一处（超限一律按读不到处理，绝不按报告长度分配）。
        if data_len > MAX_REG_STR_BYTES {
            continue;
        }
        let mut buf = vec![0u8; data_len.max(2) as usize];
        let mut got = buf.len() as u32;
        let ok = RegEnumValueW(
            hk, index - 1,
            Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr()),
            Some(&mut got),
        )
        .is_ok();
        if !ok {
            continue;
        }
        // A5-L01：走统一解码出口 —— 奇数字节（半个字符）必须显式判错，
        // 旧写法 `chunks_exact(2)` 会把尾字节静默丢掉。
        match crate::engine::native::decode_reg_utf16(&buf[..got as usize]) {
            Ok(s) => out.push((name, s)),
            Err(e) => {
                crate::engine::log::write_log(
                    "warn",
                    &format!("注册表字符串解码失败（值 {name}）：{e}"),
                );
            }
        }
        if out.len() >= cap {
            break;
        }
    }
    let _ = RegCloseKey(hk);
    out
}

/// 枚举注册表键的全部子键名（上限 cap）
pub(super) unsafe fn reg_enum_subkeys(
    hive: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    cap: usize,
) -> Vec<String> {
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, KEY_READ};
    if cap == 0 {
        return Vec::new();
    }
    let sk = to_wide(subkey);
    let mut hk = windows::Win32::System::Registry::HKEY::default();
    if RegOpenKeyExW(hive, windows::core::PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let r = RegEnumKeyExW(
            hk, index,
            Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            None, None, None, None,
        );
        if r.is_err() {
            break;
        }
        index += 1;
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if !name.is_empty() {
            out.push(name);
        }
        if out.len() >= cap {
            break;
        }
    }
    let _ = RegCloseKey(hk);
    out
}

/// MuiCache 残留值反查。目标格式 `HKCU\<键路径>::<值名>`（执行侧按 rsplit_once("::") 拆）。
pub(super) unsafe fn muicache_hits(exes_lc: &[String], dir_lc: &str, cap: usize) -> Vec<String> {
    const SUBKEY: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
    let mut out = Vec::new();
    for (name, _) in reg_enum_sz_values(HKEY_CURRENT_USER, SUBKEY, 4096) {
        if trace_prefix_hit(&name.to_ascii_lowercase(), exes_lc, dir_lc) {
            out.push(format!("HKCU\\{SUBKEY}::{name}"));
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

/// 防火墙规则反查：规则值数据形如 `...|App=C:\path\app.exe|...`，数据里含已知 exe/安装目录即命中。
pub(super) unsafe fn firewall_hits(exes_lc: &[String], dir_lc: &str, cap: usize) -> Vec<String> {
    const SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let mut out = Vec::new();
    for (name, data) in reg_enum_sz_values(HKEY_LOCAL_MACHINE, SUBKEY, 4096) {
        let dl = data.to_ascii_lowercase();
        let hit = exes_lc.iter().any(|e| dl.contains(e.as_str()))
            || (!dir_lc.is_empty() && dl.contains(&format!("{dir_lc}\\")));
        if hit {
            out.push(format!("HKLM\\{SUBKEY}::{name}"));
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

/// Tracing 诊断跟踪项反查：`HKLM\SOFTWARE\Microsoft\Tracing\<exe 文件名>` 子键
/// （常见形如 `App.EXE`），按已知 exe 的文件名 stem 反查。
pub(super) unsafe fn tracing_hits(exes_lc: &[String], cap: usize) -> Vec<String> {
    const ROOT: &str = r"SOFTWARE\Microsoft\Tracing";
    let mut stems: Vec<String> = exes_lc
        .iter()
        .filter_map(|e| {
            Path::new(e)
                .file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
        })
        .collect();
    stems.sort();
    stems.dedup();
    if stems.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in reg_enum_subkeys(HKEY_LOCAL_MACHINE, ROOT, 512) {
        let nl = name.to_ascii_lowercase();
        let stem = Path::new(&nl)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| nl.clone());
        if stems.contains(&nl) || stems.contains(&stem) {
            out.push(format!("HKLM\\{ROOT}\\{name}"));
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

/// JumpList 自动目标根（`%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations`）。
///
/// R2a-L04：取根与扫描**拆开**成两个函数，是为了让 4MB 护栏能被真实磁盘样本证伪 ——
/// 根的解析原先埋在 `jumplist_hits` 里读死 env，用例除了源码形状外无从判红。
pub(super) fn jumplist_root() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")?;
    Some(PathBuf::from(base).join(r"Microsoft\Windows\Recent\AutomaticDestinations"))
}

/// JumpList 自动目标反查（对象级）：`.destinations-ms` 文件是 OLE 复合文档，
/// AppID 为不可逆哈希，无法按应用名映射——改为字节级包含判定：文件原始字节里
/// 出现安装目录 / exe 路径的 UTF-16LE 编码即命中（同前缀目录树的程序会共享命中，
/// 因此保持 medium + 默认不勾）。
pub(super) fn jumplist_hits(exes_lc: &[String], dir_lc: &str, cap: usize, root: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut needles: Vec<Vec<u8>> = Vec::new();
    let push_needle = |s: &str, needles: &mut Vec<Vec<u8>>| {
        if s.is_empty() {
            return;
        }
        needles.push(s.encode_utf16().flat_map(u16::to_le_bytes).collect());
    };
    push_needle(dir_lc, &mut needles);
    for e in exes_lc {
        push_needle(e, &mut needles);
    }
    if needles.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // 正常目标文件 <1MB；超 4MB 视为异常，不读也不入候选（R2a-L04）
    const MAX_DEST_BYTES: u64 = 4 * 1024 * 1024;
    for ent in rd.flatten() {
        let p = ent.path();
        let is_dest = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase().ends_with("destinations-ms"))
            .unwrap_or(false);
        if !is_dest {
            continue;
        }
        // R2a-L04：4MB 护栏必须在**读之前**生效。旧写法先 `fs::read` 整个文件再判
        // `bytes.len() > 4MB`，「防把巨型文件读进内存」这句自述当场不成立
        // （AutomaticDestinations 里躺一个几十 MB 的文件就足以把整轮扫描的内存顶上去）。
        // 改成先按目录项元数据判长度与类型：`DirEntry::metadata` 不跟随重解析点，
        // 判不到元数据就当不可读跳过；`is_file` 同时挡住"目录名叫 x.destinations-ms"。
        let Ok(md) = ent.metadata() else { continue };
        if !md.is_file() || md.len() == 0 || md.len() > MAX_DEST_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&p) else { continue };
        if needles.iter().any(|n| {
            bytes
                .windows(n.len())
                .any(|w| w == n.as_slice())
        }) {
            out.push(p.to_string_lossy().to_string());
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}


/// 给没有 `bucket` 的候选补分桶（v0.7.0 四类口径，唯一实现）。
///
/// R2a-L10：这条函数存在的意义是「已经有 bucket 的绝不覆盖」。它必须只在**服务/驱动候选
/// 已经入列之后**调用一次 —— 旧写法把它放在服务块之前，于是 `continue` 那一支在生产里
/// 恒不命中（当时唯一自带 bucket 的候选来自 APPX 早退分支，那条根本走不到这里），
/// 而注释写的是「靠已存在即跳过避免被这里覆盖」= 把一个尚未发生的顺序事实说成已经生效的护栏。
/// 前端按这个字段分四组渲染，所以取值只许是 `service` / `driver` / `registry` / `file`。
pub(super) fn fill_missing_buckets(findings: &mut [Value]) {
    for f in findings.iter_mut() {
        if f.get("bucket").is_some() {
            continue;
        }
        let bucket = match f.get("kind").and_then(Value::as_str) {
            Some("reg_key") | Some("reg_value") => "registry",
            _ => "file",
        };
        if let Some(obj) = f.as_object_mut() {
            obj.insert("bucket".into(), json!(bucket));
        }
    }
}

/// 规则库装载失败 → 置 degraded 并留下可见 note（R2a-L01，测试可直接喂 `None`）。
pub(super) fn residue_rules_degraded(loaded: Option<&Value>, notes: &mut Vec<String>) -> bool {
    if loaded.is_some() {
        return false;
    }
    notes.push("残留规则库未装载（数据目录与内置副本都不可用），本轮没有签名规则命中，不能把空结果当成「没有残留」".to_string());
    true
}

/// 卸载键打不开 → 本组清单不完整，不能与「真干净」同形（R2a-L07）。
pub(super) fn note_uninstall_key_open_failure(opened: bool, full_target: &str, notes: &mut Vec<String>) -> bool {
    if opened {
        return false;
    }
    notes.push(format!(
        "卸载键 {full_target} 打不开（权限不足或键已被删除），DisplayName / InstallLocation / UninstallString 都读不到，本组只覆盖其余来源，清单不完整"
    ));
    true
}

/// 残留扫描回执的 data 段（唯一装配点，L01/L07 的可判红断言直接喂它）。
pub(super) fn residue_scan_data(
    app_name: &str,
    findings: Vec<Value>,
    notes: Vec<String>,
    degraded: bool,
    incomplete: bool,
) -> Value {
    json!({
        "appName": app_name,
        "findings": findings,
        "notes": notes,
        "degraded": degraded,
        "incomplete": incomplete,
    })
}

/// 卸载域·残留扫描（方案 M3 MVP + U-2 固定系统侧痕）。
///
/// **v0.7.0 起只产出该应用的四类残留**：服务残留 / 驱动残留 / 注册表残留 / 文件·文件夹残留。
/// 每条候选带一个 `bucket` 字段（`service` / `driver` / `registry` / `file`），前端据此分四组渲染。
/// 服务与驱动两类由 `service_belongs_to_app` 判归属（落点在安装目录之下，或服务名与程序名 token 互含），
/// 且只报「落点已失踪」的键；服务表读不到（readable=false）时本两类不产候选。
///
/// 来源与置信度：卸载键仍在=high（reg_key）；InstallLocation 仍在=high（folder）；
/// 名称启发式=low（folder，默认不勾）；开始菜单快捷方式=medium（默认勾）；
/// 固定系统侧痕（U-2）=medium 全默认不勾（拍板口径 2026-09-28：侧痕删除无原厂依据，
/// 只作候选交用户逐项决定）；应用归属的服务/驱动残留=medium（落点失踪）。
/// 侧痕反查面**不含 BAM**：其值类型是 REG_BINARY、值名是设备路径形态，按字符串值的
/// 反查恒取不到（R2a-L01，2026-11-01 重审）——这里明示不支持，不摆一个永不命中的臂。
#[tauri::command]
pub async fn uninstall_residue_scan<R: tauri::Runtime>(
    window: WebviewWindow<R>,
    app_id: String,
) -> Value {
    // v0.7.0 面板整体搬进 residue 副窗 ⇒ 档位从 MAIN 改为窄窗口集（见 guard::RESIDUE_WINDOWS）
    if let Err(msg) = guard::guard(&window, guard::RESIDUE_WINDOWS) {
        return json!({ "success": false, "message": msg });
    }
    let Some((hive_str, key_path)) = app_id.split_once('|') else {
        return json!({ "success": false, "message": "app_id 格式错误" });
    };
    // U-4（拍板 2026-09-28）：Appx 也参与残留扫描（Packages 应用数据遗留数据），先用包全名闸
    if hive_str.eq_ignore_ascii_case("APPX") {
        if !valid_appx_fullname(key_path) {
            return json!({ "success": false, "message": "app_id 不是合法的包全名" });
        }
    } else if !valid_uninstall_key_path(key_path) {
        return json!({ "success": false, "message": "app_id 不是合法的卸载键路径" });
    }
    let hive_str = hive_str.to_string();
    let key_path = key_path.to_string();
    // P1-6D：阻塞池任务的 JoinError（内部 panic / 被取消）不是「这个程序没有残留」。
    let scan = tauri::async_runtime::spawn_blocking(move || unsafe {
        use windows::Win32::System::Registry::{RegOpenKeyExW, RegCloseKey, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
        let mut notes: Vec<String> = Vec::new();
        // U-4（拍板 2026-09-28）：Appx 残留口径=Remove-AppxPackage 后
        // %LOCALAPPDATA%\Packages\<PFN> 的应用数据遗留应用数据。此前「不参与残留扫描」，
        // 小旭拍板并入：目录存在才入候选，进回收站（可还原），先过 is_path_protected。
        if hive_str.eq_ignore_ascii_case("APPX") {
            let Some(pfn) = package_family_name(&key_path) else {
                return (Vec::new(), "Windows 应用".to_string(), Vec::new(), false, false);
            };
            let base = std::env::var("LOCALAPPDATA").unwrap_or_default();
            if base.is_empty() {
                return (Vec::new(), "Windows 应用".to_string(), Vec::new(), false, false);
            }
            let dir = PathBuf::from(&base).join("Packages").join(&pfn);
            let mut findings: Vec<Value> = Vec::new();
            if dir.is_dir() && !protect::is_path_protected(&dir.to_string_lossy()) {
                findings.push(json!({
                    "kind": "folder", "target": dir.to_string_lossy(),
                    "reason": "Windows 应用已移除，其 %LOCALAPPDATA%\\Packages\\<包名> 应用数据成为应用数据遗留（进回收站，可还原）",
                    "confidence": "high", "risk": "low", "defaultChecked": true,
                    "bucket": "file",
                    "contribs": contribs(&[
                        ("appxRemoved", format!("包 {pfn} 已从当前用户移除（清单里查不到）")),
                        ("pkgDataDir", format!("遗留位置由包名唯一确定：{}", dir.to_string_lossy())),
                    ]),
                }));
            }
            return (findings, pfn, Vec::new(), false, false);
        }
        let (hive, full_target) = if hive_str.eq_ignore_ascii_case("HKCU") {
            (HKEY_CURRENT_USER, format!("HKCU\\{key_path}"))
        } else if hive_str.eq_ignore_ascii_case("HKLM") {
            (HKEY_LOCAL_MACHINE, format!("HKLM\\{key_path}"))
        } else {
            return (Vec::new(), String::new(), Vec::new(), false, false);
        };
        let sk = to_wide(&key_path);
        let mut hk = windows::Win32::System::Registry::HKEY::default();
        let key_opened = RegOpenKeyExW(hive, windows::core::PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_ok();
        // R2a-L07：卸载键打不开不再回 `success:true + 空 findings`。键可能刚被卸载器删掉，
        // 也可能只是权限读不到；两者都必须让面板知道「本组清单不完整」，不能与真干净同形。
        let incomplete = note_uninstall_key_open_failure(key_opened, &full_target, &mut notes);
        let (display_name, publisher, install_location, display_icon_src, uninstall_string) = if key_opened {
            let v = (
                reg_sz(hk, "DisplayName").unwrap_or_default(),
                reg_sz(hk, "Publisher").unwrap_or_default(),
                reg_sz(hk, "InstallLocation").unwrap_or_default(),
                reg_sz(hk, "DisplayIcon").unwrap_or_default(),
                reg_sz(hk, "UninstallString").unwrap_or_default(),
            );
            let _ = RegCloseKey(hk);
            v
        } else {
            (String::new(), String::new(), String::new(), String::new(), String::new())
        };

        let mut findings: Vec<Value> = Vec::new();
        // 高置信：卸载键仍在（原厂卸载未完成/已取消的直接证据）。
        // R5c-v8-L04：读不出来（权限/IO）按「仍在」报，不得把 Unknown 当 Missing 丢掉证据。
        if !matches!(
            crate::engine::native::reg_key_exists_state(hive, &key_path),
            crate::engine::native::KeyState::Missing
        ) {
            let why = contribs(&[
                ("uninstallKeyAlive", format!("本次卸载后复查：{full_target} 仍能打开")),
            ]);
            findings.push(json!({
                "kind": "reg_key", "target": full_target,
                "reason": "卸载注册表项仍存在（原厂卸载可能未完成或已取消）",
                "confidence": "high", "risk": "medium", "defaultChecked": true,
                "contribs": why,
            }));
        }
        // 高置信：安装目录仍在
        let loc = install_location.trim().trim_end_matches('\\').to_string();
        if !loc.is_empty()
            && Path::new(&loc).is_dir()
            && !protect::is_path_protected(&loc)
            // v4-K02 止血：厂商写 InstallLocation=%SystemRoot%\System32 这类系统目录时，
            // protect 的 exact 语义拦不住子孙 —— 用系统命名空间判据整棵拒（ProgramFiles 不拒）
            && !protect::is_system_namespace(&loc)
        {
            let why = contribs(&[("installLocationAlive", format!("厂商写的安装目录仍在磁盘上：{loc}"))]);
            findings.push(json!({
                "kind": "folder", "target": loc,
                "reason": "InstallLocation 指向的安装目录仍存在",
                "confidence": "high", "risk": "medium", "defaultChecked": true,
                "contribs": why,
            }));
        }
        // 低置信：名称启发式（默认不勾，交用户判断）
        for p in heuristic_dir_hits(&display_name) {
            if protect::is_path_protected(&p) {
                continue;
            }
            let why = contribs(&[(
                "nameHeuristic",
                format!("目录名与「{display_name}」互含且长度达阈值（阈值 {NAME_MIN_SIMILAR} 字）"),
            )]);
            findings.push(json!({
                "kind": "folder", "target": p,
                "reason": format!("目录名与「{display_name}」高度相似（启发式，请人工确认后再删）"),
                "confidence": "low", "risk": "high", "defaultChecked": false,
                "contribs": why,
            }));
        }
        // 高置信补充：卸载器/图标指向的目录仍存在（InstallLocation 缺失时的主线索）
        for (from_value, src) in [("UninstallString", &uninstall_string), ("DisplayIcon", &display_icon_src)] {
            if src.trim().is_empty() {
                continue;
            }
            if let Some((exe, _)) = split_uninstall_cmd(src) {
                // v4-K02 止血：系统组件 exe（msiexec 等）不代表程序住在那——与反查侧
                // （collect_program_objects）用同一判据，此前这里漏了
                if is_system_component_exe(&exe) {
                    continue;
                }
                if let Some(parent) = Path::new(&exe).parent() {
                    let pd = parent.to_path_buf();
                    if pd.as_os_str().is_empty()
                        || !pd.is_dir()
                        || protect::is_path_protected(&pd.to_string_lossy())
                        // v4-K02 止血：exe 落点（或其祖先）在系统命名空间时不得据此产候选
                        || protect::is_system_namespace(&pd.to_string_lossy())
                        || findings.iter().any(|f| {
                            f["kind"] == "folder"
                                && f["target"].as_str().map(|s| s.eq_ignore_ascii_case(&pd.to_string_lossy())).unwrap_or(false)
                        })
                    {
                        continue;
                    }
                    let why = contribs(&[(
                        "exeParent",
                        format!("{from_value} 指向的 exe 落在这家目录里：{}", pd.to_string_lossy()),
                    )]);
                    findings.push(json!({
                        "kind": "folder", "target": pd.to_string_lossy(),
                        "reason": "卸载器/图标指向的程序目录仍存在",
                        "confidence": "high", "risk": "medium", "defaultChecked": true,
                        "contribs": why,
                    }));
                }
            }
        }
        // 中置信：开始菜单快捷方式（文件名含程序名；删 .lnk 无害，默认勾选）
        // C3 同名多候选降级：同名快捷方式出现在多个父目录时无法判定哪条属于本程序，
        // 整组降 low 且不默认勾选（目录类启发式本来就是 low，不受这条影响）
        let shortcuts = start_menu_shortcut_hits(&display_name);
        let shortcut_ambiguous = name_is_ambiguous(&shortcuts);
        // C4：歧义降级要能把「到底是哪几个父目录各有同名快捷方式」指出来，否则用户只看到
        // 一句"出现在多个目录"，仍然不知道该信哪条。
        let shortcut_parents = {
            let mut v: Vec<String> = shortcuts
                .iter()
                .filter_map(|s| Path::new(s).parent().map(|p| p.to_string_lossy().to_string()))
                .collect();
            v.sort();
            v.dedup();
            v
        };
        for lnk in shortcuts {
            let mut items: Vec<(&str, String)> = vec![(
                "shortcutNameMatch",
                format!("快捷方式文件名与「{display_name}」同名（阈值 {NAME_MIN_SHORTCUT} 字）"),
            )];
            if shortcut_ambiguous {
                items.push((
                    "ambiguousParents",
                    format!("同名快捷方式分布在多个父目录，无法指认哪条属于本程序：{}", shortcut_parents.join("；")),
                ));
            }
            findings.push(json!({
                "kind": "shortcut", "target": lnk,
                "reason": format!("开始菜单快捷方式与「{display_name}」同名{}",
                    if shortcut_ambiguous { "（同名快捷方式出现在多个目录，请人工确认后再删）" } else { "" }),
                "confidence": if shortcut_ambiguous { "low" } else { "medium" },
                "risk": "low",
                "defaultChecked": !shortcut_ambiguous,
                "contribs": contribs(&items),
            }));
        }
        // 中置信（默认不勾）：固定系统侧痕反查（U-2）。按系统对象里记录的程序路径反查，
        // 不按程序名猜——已知线索只有卸载键推出的 exe 路径与安装目录。
        let (prog_exes, prog_dir) = collect_program_objects(&loc, &uninstall_string, &display_icon_src);
        let dir_lc = prog_dir
            .as_ref()
            .map(|d| d.trim_end_matches('\\').to_ascii_lowercase())
            .unwrap_or_default();
        let exes_lc: Vec<String> = prog_exes
            .iter()
            .map(|e| e.trim_end_matches('\\').to_ascii_lowercase())
            .collect();
        if !exes_lc.is_empty() || !dir_lc.is_empty() {
            // C4：侧痕反查的线索来源（安装目录 / exe 路径）比"命中了某个系统登记"更有用——
            // 用户要判断的是这条线索是不是这个程序留下的。
            let mut trace_src: Vec<(&str, String)> = Vec::new();
            if !dir_lc.is_empty() {
                trace_src.push(("traceByInstallDir", format!("按安装目录反查系统登记：{dir_lc}")));
            }
            if !exes_lc.is_empty() {
                trace_src.push((
                    "traceByExe",
                    format!("按 {} 条已知 exe 路径反查（取自卸载器/图标）", exes_lc.len()),
                ));
            }
            // 外层闭包整体处于 unsafe 块内，直接调用即可（内层再包 unsafe 会告警冗余）
            for target in muicache_hits(&exes_lc, &dir_lc, SIDE_TRACE_CAP) {
                let mut items = trace_src.clone();
                items.push(("muicacheHit", "MuiCache 里缓存了这个程序路径的友好名称".to_string()));
                findings.push(json!({
                    "kind": "reg_value", "target": target,
                    "reason": "MuiCache 残留值（系统缓存了此程序路径的友好名称）",
                    "confidence": "medium", "risk": "low", "defaultChecked": false,
                    "contribs": contribs(&items),
                }));
            }
            for target in firewall_hits(&exes_lc, &dir_lc, SIDE_TRACE_CAP) {
                let mut items = trace_src.clone();
                items.push(("firewallHit", "防火墙规则里记着这个程序路径，规则已随程序失效".to_string()));
                findings.push(json!({
                    "kind": "reg_value", "target": target,
                    "reason": "防火墙规则引用此程序路径（程序已卸载，规则已失效）",
                    "confidence": "medium", "risk": "low", "defaultChecked": false,
                    "contribs": contribs(&items),
                }));
            }
            for target in tracing_hits(&exes_lc, SIDE_TRACE_CAP) {
                let mut items = trace_src.clone();
                items.push(("tracingHit", "诊断跟踪子键以此程序的 exe 文件名命名".to_string()));
                findings.push(json!({
                    "kind": "reg_key", "target": target,
                    "reason": "Tracing 诊断跟踪项以此程序的 exe 命名",
                    "confidence": "medium", "risk": "low", "defaultChecked": false,
                    "contribs": contribs(&items),
                }));
            }
            // R2a-L04：根由 `jumplist_root()` 现取（取不到 env 就当这一臂不采集），
            // 扫描侧与用例走同一个函数体，护栏才可能被真实磁盘样本证伪。
            if let Some(jl_root) = jumplist_root() {
                for target in jumplist_hits(&exes_lc, &dir_lc, SIDE_TRACE_CAP, &jl_root) {
                    let mut items = trace_src.clone();
                    items.push(("jumplistHit", "JumpList 自动目标缓存里留着这个程序的 exe 条目".to_string()));
                    findings.push(json!({
                        "kind": "file", "target": target,
                        "reason": "JumpList 自动目标缓存引用此程序路径",
                        "confidence": "medium", "risk": "low", "defaultChecked": false,
                        "contribs": contribs(&items),
                    }));
                }
            }
        }
        // 高置信：签名残留规则库命中（U-1）——已知程序知识库，双条件命中 +
        // 目标存在性判定后才出现；reg_key 删除走执行侧同款「先备份后删」
        // R2a-L01：规则库装载失败必须是「库停用」这一可见事实，不是「没有命中」。
        let rules = load_residue_rules();
        let degraded = residue_rules_degraded(rules.as_ref(), &mut notes);
        if let Some(rules) = rules {
            let (rule_hits, vetoed) = residue_rules_hits(&rules, &display_name, &publisher, &key_path, false);
            findings.extend(rule_hits);
            // 硬否决在命令边界留痕：真机跑到这一行就说明签名规则库里躺着一处系统容器
            // （误签、私钥泄露或规则生成漏检），属异常而非常态，必须能在日志里查到。
            for line in vetoed {
                log::write_log("warn", &line);
            }
        }
        // 第二层：本机学习库（HiBit §H3）。同一套命中判定 + 同一个语义校验器，差别只在
        // 证据等级（不签名 ⇒ medium + 不自动勾选）。**签名库命中的同一目标不再出第二次**——
        // 重复行会把用户推向「勾两次才删得掉」的错觉，而面板里没有去重就等于两条独立证据。
        if let Some(learned_doc) = learned::load() {
            let (hits, vetoed) =
                residue_rules_hits(&learned_doc, &display_name, &publisher, &key_path, true);
            for line in vetoed {
                log::write_log("warn", &line);
            }
            for h in hits {
                let k = h["kind"].as_str().unwrap_or("").to_lowercase();
                let t = h["target"].as_str().unwrap_or("").to_lowercase();
                let dup = findings.iter().any(|f| {
                    f["kind"].as_str().unwrap_or("").to_lowercase() == k
                        && f["target"].as_str().unwrap_or("").to_lowercase() == t
                });
                if !dup {
                    findings.push(h);
                }
            }
        }
        // ---- 每条候选落一个 bucket（v0.7.0 四类口径）：见 `fill_missing_buckets`。
        // R2a-L10：回填**必须排在服务/驱动块之后**（原来排在前面，护栏恒不命中），
        // 所以下面先产服务/驱动候选（自带 bucket），最后统一补桶。
        // ---- v0.7.0：应用归属的服务 / 驱动残留（复用 services_orphan 的服务表）----
        // 只报「落点已失踪」那一类：服务键还在、ImagePath 指向的二进制已不存在，且归属判据成立。
        // 落点仍存在的服务是「还在用」，一律不报。服务表读不到（readable=false）时不产候选、
        // 只留 note —— 拿空表去判「已卸载」等于把全部服务算成残留。
        let (svc_entries, svc_readable, _svc_integrity, svc_enum_notes) = services_orphan::collect_service_entries(2048);
        // R2b-L01：服务表枚举触顶的残缺注记必须随表一起可见——截断过的服务表会让下面
        // 「没有任何服务引用」那类判据偏宽（drivers_orphan 同一条 note 里已点名这个方向）。
        notes.extend(svc_enum_notes);
        if !svc_readable {
            notes.push("服务表读不到（HKLM\\SYSTEM\\CurrentControlSet\\Services 打不开），服务与驱动两类残留本组未采集".to_string());
        } else {
            let app_tokens: Vec<String> = norm_name(&display_name)
                .split_whitespace()
                .filter(|t| t.chars().count() >= 2)
                .map(|t| t.to_string())
                .collect();
            let svc_dir_lc = loc.trim_end_matches('\\').to_ascii_lowercase();
            let mut svc_count = 0usize;
            let mut svc_capped = false;
            for e in &svc_entries {
                let Some(landing) = e.landing.as_deref() else { continue };
                if Path::new(landing).exists() {
                    continue; // 落点还在 = 还在用，不是残留
                }
                if !service_belongs_to_app(&e.name, e.landing.as_deref(), &app_tokens, &svc_dir_lc) {
                    continue;
                }
                if svc_count >= SERVICE_RESIDUE_CAP {
                    svc_capped = true;
                    break;
                }
                // Type 1|2|4 = 内核/自动加载/文件系统驱动 → 驱动桶；其余（含 Type 读不到）→ 服务桶
                let is_driver = matches!(e.svc_type, Some(1) | Some(2) | Some(4));
                let bucket = if is_driver { "driver" } else { "service" };
                let state = services_orphan::scm_state(&e.name);
                findings.push(json!({
                    "kind": "reg_key",
                    "target": format!("HKLM\\{}\\{}", services_orphan::SERVICES_ROOT, e.name),
                    "class": if is_driver { "dead_driver_landing" } else { "dead_service_landing" },
                    "reason": "服务/驱动键还在，但 ImagePath 指向的二进制已不存在",
                    "confidence": "medium", "risk": "medium", "defaultChecked": false,
                    "bucket": bucket,
                    "contribs": contribs(&[
                        ("serviceKeyAlive", format!("{}\\{} 仍可打开", services_orphan::SERVICES_ROOT, e.name)),
                        ("imagePathMissing", format!("ImagePath 指向的落点已不存在：{landing}")),
                        ("belongsToApp", "服务名或落点与本应用的名称/安装目录相符".to_string()),
                    ]),
                    "details": json!({
                        "serviceName": e.name,
                        "imagePath": e.image_raw,
                        "landing": landing,
                        "landingExists": false,
                        "type": services_orphan::type_label(e.svc_type),
                        "start": services_orphan::start_label(e.start),
                        "state": services_orphan::state_label(state),
                    }),
                }));
                svc_count += 1;
            }
            if svc_capped {
                notes.push(format!("服务/驱动残留候选已达上限 {SERVICE_RESIDUE_CAP} 条，其余省略"));
            }
        }
        // R2a-L10：补桶放在**全部产源之后**（含上面的服务/驱动块），否则「已有 bucket 不覆盖」
        // 这一支在生产里恒不命中，护栏只剩注释。
        fill_missing_buckets(&mut findings);
        (findings, display_name, notes, degraded, incomplete)
    });
    let findings = match scan.await {
        Ok(v) => v,
        Err(e) => {
            // P1-6D（与 execute 侧同口径）：任务异常必须如实失败。旧写法 `.unwrap_or(空)`
            // 回的是 `success:true` + 空清单，用户与调用方都把「扫描崩了」读成「这软件干净」，
            // 而这份空集合随后就是本次会话的可执行快照 —— 静默假绿比报错更难发现。
            crate::engine::log::write_log("error", &format!("残留扫描后台任务异常: {e}"));
            return json!({
                "success": false,
                "code": "residue-scan-failed",
                "message": format!("残留扫描未完成（后台任务异常：{e}），本次没有可执行候选"),
            });
        }
    };

    // 快照落槽：执行只认这份集合（四类都进同一个 "app" 桶）
    let (finding_list, app_name, mut notes, degraded, incomplete) = findings;
    let scanned = finding_list.len();
    let label = window.label().to_string();
    // R2a-L02：渲染层必须拿到**快照真正接受的那一份**，不是扫描产出的全量。
    // 旧写法回全量、槽里只留 `merged.truncate(SNAPSHOT_CAP)` 截完的前若干条（截掉的正是
    // 这一次刚扫出来的尾部）⇒「面板看得见、快照里没有」，用户按面板全选点删除，
    // 整批被快照闸判成「不在本次扫描快照中」。容量溢出从此是**可见事实**而不静默。
    let accepted = residue_snapshot_put_for(&label, &app_id, "app", finding_list);
    if accepted.len() < scanned {
        notes.push(format!(
            "本会话执行快照容量上限 {SNAPSHOT_CAP} 已用满，本次 {} 条候选未进入可执行集合（重新扫描可换入，或先处理已列出的候选）",
            scanned - accepted.len()
        ));
    }
    json!({ "success": true, "data": residue_scan_data(&app_name, accepted, notes, degraded, incomplete) })
}

// ==================== uninstall:residue-execute ====================

/// 残留执行结果明细行
pub(super) fn detail(kind: &str, target: &str, status: &str, message: &str) -> Value {
    json!({ "kind": kind, "target": target, "status": status, "message": message })
}

/// 删键失败的回执文案（R2a-L02）：必须带出 Win32 原因，不能只说「失败」。
///
/// `5/拒绝访问` 在未提权删 HKLM 时是主形态；旧 `reg_key_remove` 返回 bool，
/// 用户只能看到一句「注册表删除失败」，无法判断是权限、子键未清还是键已不存在。
pub(super) fn reg_delete_failure_text(code: u32) -> String {
    format!("注册表删除失败：{}", crate::engine::native::remove_cause_label(code))
}

/// finder 删除结果行（`@@ITEM@@{"type":"delresult",…}`）的解析结果。
pub(super) enum DelRowParse {
    /// 协议内的正常行（进度/目录项等），不是删除结果
    Ignore,
    /// 空体 / JSON 解析失败 / delresult 缺 path —— 必须计畸形
    Malformed,
    Row(Value),
}

/// 删除结果行 → 回执行（R2a-L06）。
///
/// - `kind` 必须保留 `shortcut`：旧 `_ => "file"` 会把快捷方式删除记成普通文件，
///   面板/报告无法区分「删链接本身」与「删目标文件」。
/// - `path` 原样透传（扫描器已改用 `display_path` 保留原生分隔符）；本层不得再把
///   `\` 归一成 `/`，否则回执与磁盘真实形态不一致。
pub(super) fn parse_delresult_row(line: &str) -> DelRowParse {
    let Some(body) = line.strip_prefix("@@ITEM@@") else { return DelRowParse::Ignore };
    // 空体行是 @@ITEM@@{ 之后的续行被拆行时的产物，与 JSON 解析失败同口径
    if body.trim().is_empty() {
        return DelRowParse::Malformed;
    }
    let Ok(v) = trim_finder::cleanup_scan::parse_json(body) else {
        return DelRowParse::Malformed;
    };
    if v.get("type").and_then(|t| t.as_str()) != Some("delresult") {
        return DelRowParse::Ignore;
    }
    let jnum = |j: Option<&trim_finder::cleanup_scan::Json>| -> u64 {
        match j {
            Some(trim_finder::cleanup_scan::Json::Num(n)) => *n as u64,
            _ => 0,
        }
    };
    let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("");
    if path.is_empty() {
        // delresult 行却没有 path：回执里会挂一条空路径的 detail，
        // 形状上无法与真实删除结果区分 —— 计畸形，不进 details
        return DelRowParse::Malformed;
    }
    DelRowParse::Row(json!({
        "kind": match v.get("kind").and_then(|k| k.as_str()) {
            Some("dir") => "dir",
            Some("shortcut") => "shortcut",
            _ => "file",
        },
        "path": path,
        "status": v.get("status").and_then(|s| s.as_str()).unwrap_or(""),
        "freed": jnum(v.get("freed")),
        // R2a-L03（2026-11-01 重审）：`mode` / `message` 是 finder 删除链
        // 区分「占用失败」与「安全拒绝」的唯一载体，此前在这里被丢弃，
        // 回执于是把 reparse-ancestor / rejected / unrecoverable-name
        // 一律说成「可能被占用」——用户按提示关程序重试必然无效。
        "mode": v.get("mode").and_then(|m| m.as_str()).unwrap_or(""),
        "message": v.get("message").and_then(|m| m.as_str()).unwrap_or(""),
    }))
}

/// 备份文件的展示名（R2a-L12：明细与报告里要能指认「这条删除对应哪一份 .reg」）。
///
/// 只取 file_name、不带目录 —— 报告明细是给用户的凭据，把数据根绝对路径写进去没有额外
/// 价值，而还原入口本来就按文件名找实体（`paths::resolve_backup_file`）。
///
/// 只认 `.reg` 形状：回执里点名的那个文件名必须**是一份 .reg 备份**。
/// 路径不是 .reg 时没有可指认的备份，交出它的文件名等于在凭据里冒充一份备份 ⇒ 报空。
pub(super) fn reg_backup_file_name(p: &Path) -> String {
    if !p.extension().map(|e| e.eq_ignore_ascii_case("reg")).unwrap_or(false) {
        return String::new();
    }
    p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
}

/// 快照闸的存在性判定（**唯一实现**）：`kind` 全等 + `target` 大小写不敏感。
///
/// R2a-L02：抽成函数不是为了少写三行，而是「面板清单 ⊆ 快照」这条断言必须用**执行侧
/// 同一个判据**来核（§5.16/N6）—— 测试里另写一份 `contains`/大小写比较，等于给同一条闸
/// 两个答案，快照匹配口径一改（比如改成逐字节相等）测试还继续绿。
pub(super) fn snapshot_has(snap: &[Value], kind: &str, target: &str) -> bool {
    snap.iter().any(|f| {
        f["kind"].as_str() == Some(kind)
            && f["target"].as_str().map(|s| s.eq_ignore_ascii_case(target)).unwrap_or(false)
    })
}

/// 快照 app_id 与本次执行请求的一致性闸（R2a-L04）。
///
/// 空串只保留给「不绑定 app_id」的既有测试/兼容入口；生产扫描一律写真实 app_id，
/// 因此 A 的快照投给 B 时必然不等。大小写按注册表路径口径不敏感（与 `snapshot_has` 同向）。
pub(super) fn snapshot_app_matches(snapshot_app_id: &str, current: &str) -> Result<(), String> {
    if snapshot_app_id.is_empty() || snapshot_app_id.eq_ignore_ascii_case(current) {
        return Ok(());
    }
    Err("执行快照属于另一个应用（可能已在同一窗口重新扫描），请重新扫描后再试".to_string())
}

/// 取快照里**那一条**条目（口径与 `snapshot_has` 完全一致：`kind` 全等 + `target` 大小写不敏感）。
///
/// B2-5：执行链需要读条目里的 `details.raw` / `details.decodedTarget`（扫描那一刻的原值串
/// 与解析目标），而「哪条算命中」必须与 `snapshot_has` 同一份判据 —— 否则会出现
/// 「快照闸说有、取条目却取到别的/取不到」，两处口径又一次分叉。
pub(super) fn snapshot_finding<'a>(snap: &'a [Value], kind: &str, target: &str) -> Option<&'a Value> {
    snap.iter().find(|f| {
        f["kind"].as_str() == Some(kind)
            && f["target"].as_str().map(|s| s.eq_ignore_ascii_case(target)).unwrap_or(false)
    })
}

/// 执行目标去重（纯函数，可测）。返回 `(去重后的目标, 被合并掉的条数)`。
///
/// R2a-L05：快照闸按 `(kind,target)` **存在性**判，重复项每条都过得到 ⇒ 同一目标被提交
/// 两次时，第一行删成功、第二行落到 `reg_key` 分支时键已经没了，回执记一行「注册表删除
/// 失败」，`failCount` 虚高、用户看到「删了一半」。大小写不敏感与 `snapshot_has` 同口径
/// （快照匹配本来就是大小写不敏感的，去重比它更严会留下"两个不同写法都提交"的空档）。
pub(super) fn dedupe_targets(wanted: Vec<(String, String)>) -> (Vec<(String, String)>, usize) {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let total = wanted.len();
    let kept: Vec<(String, String)> = wanted
        .into_iter()
        .filter(|(k, t)| seen.insert((k.to_lowercase(), t.to_lowercase())))
        .collect();
    let dropped = total - kept.len();
    (kept, dropped)
}

/// 执行侧现读的归属身份（displayName / publisher / 卸载键末段）。
///
/// R2a-M02：**必须在批次里任何变更发生之前调用**。扫描侧把「卸载注册表项仍存在」标成
/// `confidence:"high"` + `defaultChecked:true`，于是最常见那一批的第一个变更就是
/// `reg_key_remove` 把这个键删掉；旧写法在批次**结束后**才现读身份 ⇒ 键已经没了 ⇒
/// `display_name` 恒空 ⇒ 「用户真的删掉了落点」这条主路径永远产不出学习记录
/// （HiBit §H3 的第二层在生产主路径上等价未接线），而且整条链一行日志都不留。
///
/// 身份一律后端现读、不从渲染层回传（与 `uninstall_run` 同一条纪律：app_id 只当寻址键）。
/// `None` = 拿不到可学的身份（APPX / 合成 MACHINE id / 键已不在 / 没有 DisplayName）。
pub(super) fn residue_identity(app_id: &str) -> Option<(String, String, String)> {
    let (hive_str, key_path) = app_id.split_once('|')?;
    let (hive, rest) = parse_reg_target(&format!("{hive_str}\\{key_path}"))?;
    let read_sz = |name: &str| -> String {
        crate::engine::native::read_reg_value_text(hive, rest.as_str(), name)
            .map(|(_, v)| v)
            .unwrap_or_default()
    };
    let display_name = read_sz("DisplayName");
    if display_name.trim().is_empty() {
        return None; // 没有程序名就当双条件组的另一半也凑不齐，校验器会整包拒
    }
    Some((display_name, read_sz("Publisher"), key_path.to_string()))
}

/// 执行明细 → 学习库可学落点（纯函数，可测）。
///
/// 只学 status=="ok" 的行 —— 失败行学进去会让下一轮把「这台机器上删不掉的路径」当成
/// 已知残留反复推荐。kind 口径对齐：原生删除侧的目录行写作 `dir`，学习库 schema 要 `folder`。
pub(super) fn learnable_entries(details: &[Value]) -> Vec<(&'static str, String)> {
    let mut entries: Vec<(&'static str, String)> = Vec::new();
    for d in details {
        if d["status"].as_str() != Some("ok") {
            continue;
        }
        let raw_kind = d["kind"].as_str().unwrap_or("");
        let mapped = match raw_kind {
            "dir" | "folder" => "folder",
            "file" => "file",
            "reg_key" => "reg_key",
            _ => continue, // 学习库只收扫描器产出的三类落点；shortcut/reg_value 是签名库独有的 kind（Q8 2026-10-06 放行），学习库允许集维持不变
        };
        let Some(t) = d["target"].as_str() else { continue };
        entries.push((mapped, t.to_string()));
    }
    entries
}

/// HiBit §H3 的回写侧：把这一轮用户**实际删掉**的落点沉淀进本机学习库。
///
/// 归属身份由调用方在变更之前现读好递进来（`residue_identity`，R2a-M02）；本函数不碰注册表，
/// 因此「学不学」与「本批删了哪个键」就此解耦。
/// 学不到（合成 MACHINE id、APPX 包、键已不存在、没有一条落点过得了归属判定）就整条不写，
/// 而不是写一份"大概是这样"的记录 —— 学习库是下一轮的删除建议来源。
pub(super) fn learn_from_deletions(
    app_id: &str,
    details: &[Value],
    identity: Option<(String, String, String)>,
) -> usize {
    // R2a-M02：0 条必须**分因**留痕。「没学到」与「学到 0 条」在过去是同一种沉默，
    // 日志里分不清是身份读不到、本轮没删成、还是落点全不过归属判定，运维与下一轮审查无从判断。
    let Some((display_name, publisher, key_path)) = identity else {
        log::write_log(
            "info",
            &format!("本机学习库本轮未回写（原因=无卸载键归属身份：APPX/合成 id/键已不在）: {app_id}"),
        );
        return 0;
    };
    let entries = learnable_entries(details);
    if entries.is_empty() {
        log::write_log(
            "info",
            &format!("本机学习库本轮未回写（原因=本轮没有一条 status=ok 的可学落点）: {app_id}"),
        );
        return 0;
    }
    let added = match learned::merge_and_save(&display_name, &publisher, &key_path, &entries, crate::engine::now_ms()) {
        Ok(added) => added,
        Err(e) => {
            // 学习是附加价值：锁争用、读异常或写失败只降级成「这次没学到」，
            // 绝不能把已经成功的清理判成失败；原因在此留痕（内部日志有部分留因，
            // 但锁争用/写失败的错误由本点统一留因，避免沉默）。
            log::write_log("warn", &format!("学习库回写失败（本轮清理结果不受影响）: {e}"));
            0
        }
    };
    if added == 0 {
        log::write_log(
            "info",
            &format!(
                "本机学习库本轮未回写（原因={} 条已删落点全部不过归属/形状判定或权威入口拒绝）: {app_id}",
                entries.len()
            ),
        );
    }
    added
}

/// 残留执行的**单一变更入口**（D3）：变更阶段拿到的就是已判定完的目标。
pub(super) enum ResidueOp {
    RegKey {
        target: String,
        hive: windows::Win32::System::Registry::HKEY,
        rest: String,
    },
    RegValue {
        target: String,
        key_part: String,
        hive: windows::Win32::System::Registry::HKEY,
        rest: String,
        value_name: String,
    },
    Path { kind: String, target: OsString },
}

/// 单个目标的只读判定结果。`Abort` = 整批拒绝（受保护路径的既有语义，不降级成单项跳过）。
pub(super) enum OpVerdict {
    Ready(ResidueOp),
    Skip(String),
    Abort(String),
}

/// 残留执行链上**所有只读闸门的唯一落点**（D3）。
///
/// 为什么要收：`uninstall_residue_execute` 原本三段各写各的判定（reg_key 查 hive 解析 +
/// A1 硬否决 + 存在性；reg_value 查 `::` 形状；文件目录查保护路径 + 存在性 + C1 重解析），
/// 「谁查了哪几道闸」只能靠通读三段来确认 —— 这正是漏闸的形态。收进一个函数后，
/// 判定顺序 = 这一个函数的行序，变更代码里不再有 if 保护判断。
///
/// 方案 §5·D3 原文还有个 `mode="plan"`（干跑不落变更）。这里刻意**不做**成参数：
/// 现在没有任何调用方会传 plan，加了就是死分支；"判定与变更分离"这个目的已经由本函数达成，
/// UI 真需要预览时再显式加 mode，届时这条函数就是它的实现。
///
/// B2-5：判据本身仍然全在这个函数里，但 `reg_value` 的「启动项」窄口子需要**扫描那一刻**
/// 的原值串与解析目标（都在执行快照条目里），所以入口带一个 `snap_finding` 参数。
/// 传 `None` = 没有快照（单测 / 无快照调用方）：那条窄口子会 fail-closed —— 这是刻意的，
/// 拿不到原串就无法证明值没被改过，凭「形状合格」放行正是这次要堵的口子。
pub(super) fn classify_residue_op_in(kind: &str, target: &str, snap_finding: Option<&Value>) -> OpVerdict {
    let skip = |m: &str| OpVerdict::Skip(m.to_string());
    match kind {
        "reg_key" => {
            let Some((hive, rest)) = parse_reg_target(target) else {
                return skip("注册表目标无法解析（只支持 HKCU/HKLM）");
            };
            // A1 执行侧硬闸（与扫描侧同一判定）：快照闸只证明「来自上次扫描」，
            // 证明不了「这个目标不该删」—— 危险候选本来就是扫描器按规则产出的。
            if let Some(reason) = protect::reg_target_block_reason(target) {
                // 唯一的例外：服务键窄口子（方案 §5）。三条同时成立才放行 ——
                // 形状合格、**此刻**现读八道排除式判据全过、且已提权（HKLM 写不进去的
                // 话删了也是假成功）。判据本体在 `services_orphan::service_key_delete_block_reason`；
                // 执行侧现读是唯一判据，实现只此一份（§5.16/N6 收窄为「只许有一份实现」——
                // 装载侧与 UI 不再判可删性，`deleteCapable` 已随 2026-10-15 方案 B 摘除）。
                let narrow = services_orphan::looks_like_service_key(target)
                    && sysinfo::is_admin()
                    && unsafe { services_orphan::service_key_delete_block_reason(target) }.is_none();
                if !narrow {
                    log::write_log("warn", &format!("uninstall_residue_execute 拒绝注册表目标: {reason}"));
                    // 状态只用既有的 skip：报告明细按 ok/fail/skip 三态渲染中文标签，
                    // 新增 status 会在前端漏出英文字面量（见 src/scripts/uninstall.js 的状态映射处）
                    return OpVerdict::Skip(format!("已拒绝删除：{reason}"));
                }
                // 放行必须留痕：这条是本仓唯一一处「A1 让路」，事后要能在日志里数出来
                log::write_log("warn", &format!("A1 服务键窄口子放行（八道判据现读全过 + 已提权）: {target}"));
            }
            // R5c-v8-L04：只有确认不存在才跳过；读不出来不得当成「已不存在」放行/跳过。
            match crate::engine::native::reg_key_exists_state(hive, &rest) {
                crate::engine::native::KeyState::Missing => return skip("注册表项已不存在"),
                crate::engine::native::KeyState::Unknown(code) => {
                    return skip(&format!("注册表项存在性读不出来（win32={code}），已拒绝删除"))
                }
                crate::engine::native::KeyState::Exists => {}
            }
            OpVerdict::Ready(ResidueOp::RegKey { target: target.to_string(), hive, rest })
        }
        // 注册表值：删单值前先整父键备份（U-2 侧痕面 MuiCache/防火墙规则）。
        // 值已不存在的幂等语义留给 `reg_restore_delete`（对齐 B11），这里不重复判存在性。
        "reg_value" => {
            let Some((key_part, value_name)) = target.rsplit_once("::") else {
                return skip("注册表值目标格式错误（缺 :: 值名分隔）");
            };
            if value_name.trim().is_empty() {
                return skip("注册表值名为空");
            }
            let Some((hive, rest)) = parse_reg_target(key_part) else {
                return skip("注册表目标无法解析（只支持 HKCU/HKLM）");
            };
            // R-2（2026-10-07）：`reg_value` 的 A1 判据（本分支此前**一道都没有**）。
            //
            // 为什么现在必须有：既有两类 reg_value 候选（MuiCache / 防火墙规则）
            // 取自**代码内固定反查**，它们的合法性来自「是谁生成的」；而启动项候选来自
            // **扫描器**（run_keys::run_findings），一旦进了快照就会被删，且 Run 六条根
            // 全在 `REG_MICROSOFT_ROOTS`（A1 整棵默认拒绝）之下。三态语义：
            //   · NotGoverned —— 不在管辖内（既有三类），按原口径继续；
            //   · Denied      —— Microsoft 树内且不是那六条根，或 Run 根下形态不合格；
            //   · Allowed     —— 六条根下的具名单值，还要过**现读复检**才放行。
            // 形状判据只此一处（`run_keys::reg_value_gate`），执行侧与扫描侧共用同一个函数，
            // §5.16/N6 禁的就是两处各写一份「看起来等价」的判据。
            match super::run_keys::reg_value_gate(target) {
                super::run_keys::RegValueGate::NotGoverned => {
                    // 第三方键不等于可删：父键本身若是禁删容器（或是其祖先），补一道复核。
                    // 注意不能按子树判：MuiCache / 防火墙规则的值目标本来就在
                    // HKCU\SOFTWARE\CLASSES / HKLM\SYSTEM 之下，那是固定反查的合法落点。
                    if let Some(reason) = protect::reg_value_parent_block_reason(key_part) {
                        log::write_log(
                            "warn",
                            &format!("uninstall_residue_execute 拒绝注册表值父键: {reason}"),
                        );
                        return skip(&format!("已拒绝删除：{reason}"));
                    }
                }
                super::run_keys::RegValueGate::Denied(reason) => {
                    log::write_log("warn", &format!("uninstall_residue_execute 拒绝注册表值目标: {reason}"));
                    // 状态只用既有的 skip（渲染层按 ok/fail/skip 三态出中文标签）
                    return skip(&format!("已拒绝删除：{reason}"));
                }
                super::run_keys::RegValueGate::Allowed => {
                    // B2-5：复检不再复用解析器。两条腿都只读、都不需要判断形态：
                    // ① 原始值串与**扫描那一刻**逐字相同（原串只存在于执行快照里）；
                    // ② 拿扫描时算好的目标当场看一眼磁盘（照既有结论复核，不重新解析）。
                    let snap_raw = snap_finding.and_then(super::run_keys::snapshot_run_raw);
                    let snap_target = snap_finding.and_then(super::run_keys::snapshot_run_target);
                    let (Some(snap_raw), Some(snap_target)) = (snap_raw, snap_target) else {
                        // 快照里没有原串/目标 ⇒ 无法证明这条值与扫描时是同一条：fail-closed。
                        // 能走到这里说明候选不是扫描面产出的（或快照格式变了），不许凭「形状合格」删。
                        log::write_log("warn", &format!("启动项快照缺原值串或解析目标，跳过 {target}"));
                        return skip("启动项快照缺原值串或解析目标，无法复核，未删除");
                    };
                    if let Err(reason) = unsafe {
                        super::run_keys::recheck_run_value(key_part, value_name, snap_raw)
                    } {
                        log::write_log("warn", &format!("启动项现读复检未通过，跳过 {target}: {reason}"));
                        return skip(&format!("启动项现读复检未通过：{reason}"));
                    }
                    // 目标「又回来了」（用户重装回同一路径）⇒ 这条已不是残留。
                    // 用的是**扫描时**解析出的目标，因此解析器再出缺陷也只会影响扫描可见性。
                    if unsafe { super::run_keys::run_target_present(snap_target) } {
                        log::write_log("warn", &format!("启动项目标此刻已存在，跳过 {target}: {snap_target}"));
                        return skip(&format!("目标此刻已存在 —— 这条启动项已不是残留：{snap_target}"));
                    }
                    // 放行必须留痕：这是本仓第二处「A1 让路」，事后要能在日志里数出来
                    // （第一处是服务键窄口子，见上面 reg_key 分支的同类登记）。
                    log::write_log("warn", &format!("R-2 启动项删值窄口子放行（形状合格 + 原串未变 + 目标仍失踪）: {target}"));
                }
            }
            OpVerdict::Ready(ResidueOp::RegValue {
                target: target.to_string(),
                key_part: key_part.to_string(),
                hive,
                rest,
                value_name: value_name.to_string(),
            })
        }
        "folder" | "file" | "shortcut" => {
            let shown = target.to_string();
            if protect::is_path_protected(&shown) {
                log::write_log("warn", &format!("uninstall_residue_execute 拒绝: 受保护路径 {shown}"));
                return OpVerdict::Abort(format!("包含受保护的系统路径，已拒绝：{shown}"));
            }
            // v4-K02 止血（D4）的执行侧纵深：`%WINDIR%` 在 protect 里是 exact 语义，
            // System32 这类系统命名空间会被判「不受保护」——扫描侧已拦，这里是漏网兜底。
            // 与受保护路径不同，这里用 **Skip 不 Abort**：系统目标是扫描面的漏网而非恶意
            // 请求，不该因此拒绝整批（其余合法项照常执行）。
            if protect::is_system_namespace(&shown) {
                log::write_log("warn", &format!("uninstall_residue_execute 跳过系统目录目标: {shown}"));
                return OpVerdict::Skip(format!("目标位于系统目录（Windows/System32 等），已拒绝：{shown}"));
            }
            if std::fs::symlink_metadata(target).is_err() {
                // 原本这里是被静默滤掉（报告里连一行都没有），现按 skip 记因：
                // 「没删」与「不需要删」必须在批次报告里可区分
                return OpVerdict::Skip("目标已不存在（未执行删除）".to_string());
            }
            // C1（方案 §5·C1）：目录送删前过「自身→盘符根」逐层重解析点校验。上级被换成
            // junction 时回收站会顺着链接把链接目标整棵搬走。
            // file / shortcut 不查：单文件删除只删链接本身，不递归。
            //
            // B2-7 起**不再与维护任务同口径**：维护链的 search/wu 两支已改走
            // `protect::validate_mutation_target`（四道组合闸），本处仍是 `dir_delete_blocked`
            // 这套 reparse 逐层判定。两处判据面不同，别互相引用当依据（要统一是后面的事）。
            //
            // J12（2026-10-16）：**自身是断链**的重解析点改判可删——目标已不存在，删链接
            // 本体不波及任何真实内容（回收站原语实测可处理断链 junction）；但上级链仍是
            // 重解析点 ⇒ 照旧拒（借目录树删别处的形态没变）。判据本体在
            // `trim_finder::scan::broken_reparse_link`（与 finder 删除链同一份，§5.16/N6）。
            if kind == "folder" {
                let p = Path::new(target);
                if trim_finder::scan::broken_reparse_link(p) {
                    if let Some(reason) = crate::engine::native::ancestor_reparse_blocked(p) {
                        log::write_log("warn", &format!("uninstall_residue_execute 跳过目录 {shown}: {reason}"));
                        return OpVerdict::Skip(format!("已拒绝删除：{reason}"));
                    }
                } else if let Some(reason) = crate::engine::native::dir_delete_blocked(p) {
                    log::write_log("warn", &format!("uninstall_residue_execute 跳过目录 {shown}: {reason}"));
                    return OpVerdict::Skip(format!("已拒绝删除：{reason}"));
                }
            }
            OpVerdict::Ready(ResidueOp::Path { kind: kind.to_string(), target: OsString::from(target) })
        }
        other => OpVerdict::Skip(format!("未知残留类型 {other}，未执行")),
    }
}

/// 卸载域·残留执行（方案 M4）。
/// 硬约束：目标必须命中本会话快照（防伪造请求）；文件/目录回收站优先且
/// `is_path_protected` 前置、失败不永久删除兜底；注册表先 export 备份再删，
/// 备份失败该项拒绝；`reg_key` 删树前必须过 `protect::reg_target_block_reason`（A1，
/// 与扫描侧同判定）；`folder` 送删前必须过上级链重解析校验（C1）。
/// 批次报告落 uninstall-reports/<batch>.json。
#[tauri::command]
pub async fn uninstall_residue_execute<R: tauri::Runtime>(
    window: WebviewWindow<R>,
    app_id: String,
    targets: Vec<Value>,
    // HiBit §H1：删前是否先把内容打进还原包。**默认关**（2026-09-29 用户裁定不做默认备份），
    // 由残留面板上的开关逐项决定；勾了却建包失败则整批不删（见下面 closure 开头）。
    backup: Option<bool>,
) -> Value {
    // v0.7.0 唯一调用方是 residue 副窗的「删除选中残留」；档位从 MAIN 换成窄窗口集，
    // 既不让副窗判越权（§3 M1~M3），也不外放到 APP_WINDOWS 全集（删残留是写侧能力）。
    if let Err(msg) = guard::guard(&window, guard::RESIDUE_WINDOWS) {
        return json!({ "success": false, "message": msg });
    }
    if targets.is_empty() || targets.len() > RESIDUE_EXECUTE_MAX {
        return json!({
            "success": false,
            "message": format!("targets 为空或超过 {RESIDUE_EXECUTE_MAX} 项上限")
        });
    }
    // R2a-L07：app_id 形状复验必须与扫描入口**同一对闸**（`valid_uninstall_key_path` /
    // `valid_appx_fullname`，§5.16/N6 不许在第二处写「看起来等价」的校验）。
    // 快照闸证明得了「这些目标来自本会话扫描」，证明不了「这个 app_id 是什么形状」——
    // 而 app_id 在这里不是纯寻址键：它拼进批次报告的 appId 字段，还决定 `learn_from_deletions`
    // 写进学习库的 `uninstallKey` 匹配组（下轮的推荐依据）。同一条域内纪律「app_id 只当寻址键、
    // 形状必须复验」在同一个命令的两个阶段不该有两种答案。
    // 位置刻意排在 targets 规模闸之后：那条是既有早退（回归网按它的文案判绿），挪序会白撞红。
    let Some((hive_str, key_path)) = app_id.split_once('|') else {
        return json!({ "success": false, "message": "app_id 格式错误" });
    };
    if hive_str.eq_ignore_ascii_case("APPX") {
        if !valid_appx_fullname(key_path) {
            return json!({ "success": false, "message": "app_id 不是合法的包全名" });
        }
    } else if !valid_uninstall_key_path(key_path) {
        return json!({ "success": false, "message": "app_id 不是合法的卸载键路径" });
    }
    let label = window.label().to_string();
    // 快照校验：kind+target 逐一命中（方案 M4 验收「任意单项不得绕过快照」）
    let (snap, snapshot_app_id): (Vec<Value>, String) = {
        let store = residue_snapshots().lock().unwrap_or_else(|e| e.into_inner());
        store
            .get(&label)
            .map(|(a, _, f)| (f.clone(), a.clone()))
            .unwrap_or_default()
    };
    // R2a-L04：快照必须属于当前 app_id。A 的扫描结果不能被投给 B 执行——
    // 仅按 label 取会让「同一窗口先扫 A 再扫 B」的旧快照成为 B 的可执行集合。
    if let Err(msg) = snapshot_app_matches(&snapshot_app_id, &app_id) {
        return json!({ "success": false, "message": msg });
    }
    let submitted: Vec<(String, String)> = targets
        .iter()
        .map(|t| {
            (
                t.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                t.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            )
        })
        .collect();
    if submitted.iter().any(|(k, t)| k.is_empty() || t.is_empty()) {
        return json!({ "success": false, "message": "targets 存在缺失 kind/target 的项" });
    }
    // R2a-L05：重复提交同一目标先合并（判据与理由见 `dedupe_targets`）
    let (wanted, dropped_dup) = dedupe_targets(submitted);
    if dropped_dup > 0 {
        log::write_log("info", &format!("uninstall_residue_execute 合并 {dropped_dup} 条重复目标（同一目标只变更一次）"));
    }
    let stale: Vec<&(String, String)> = wanted.iter().filter(|(k, t)| !snapshot_has(&snap, k, t)).collect();
    if !stale.is_empty() {
        return json!({ "success": false, "message": format!("{} 项不在本次扫描快照中（目标已过期或请求被篡改），请重新扫描后再试", stale.len()) });
    }

    log::flush_sync(); // 危险操作前刷盘
    // 批次号在这里就定：还原包目录、批次报告、回执必须共用同一个 id，事后补生成会对不上
    let batch_id = delete_manifest::new_batch_id();
    let batch_for_pack = batch_id.clone();
    let want_backup = backup.unwrap_or(false);
    // 闭包内只读这份身份用，命令体后面还要用 app_id 落报告与回执 —— 给闭包一份自己的名字，
    // 别把外层 app_id move 进去。
    let app_id_for_batch = app_id.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        // R2a-M02：归属身份**必须在任何变更之前现读**（顺序由 `r2a_m02_*` 用例的源码序断言钉）。
        // 默认勾选的卸载键就在下面第一个变更里被整树删掉，批次结束后再读恒空 ⇒ 最常见
        // 那一批永远学不到。这份身份随 (details, pack) 一起返回，交给 learn_from_deletions。
        let identity = residue_identity(&app_id_for_batch);
        // 勾了备份却建包失败 ⇒ 整批不删。静默降级成「只删不备」是把用户的决定改成她没选的那件事
        let mut pack = match want_backup {
            true => match crate::engine::restore_pack::Pack::begin(&batch_for_pack) {
                Ok(p) => Some(p),
                Err(e) => return Err(format!("创建还原包失败，未执行任何删除: {e}")),
            },
            false => None,
        };
        let mut details: Vec<Value> = Vec::new();
        // R2a-M06-1（P3-08）：本批是否写过注册表备份。保留上限裁剪与管理员摘要对账
        // 只取决于「这批写没写过」，与单个目标无关，统一挪到两条分支都跑完之后做一次。
        let mut reg_backup_written = false;
        // D3：只读闸门先一次跑完（判定顺序集中在 classify_residue_op），下面的变更代码里
        // 不再出现任何保护判断 —— 「谁查了哪几道闸」从"通读三段"变成"看一个函数的行序"。
        let mut ops: Vec<ResidueOp> = Vec::new();
        for (kind, target) in &wanted {
            // B2-5：把同一 `(kind,target)` 的快照条目一起交给判据 —— 启动项窄口子要读
            // **扫描那一刻**的原值串与解析目标；「哪条算命中」与快照闸共用 `snapshot_finding`。
            let finding = snapshot_finding(&snap, kind, target);
            match classify_residue_op_in(kind, target, finding) {
                OpVerdict::Ready(op) => ops.push(op),
                OpVerdict::Skip(msg) => details.push(detail(kind, target, "skip", &msg)),
                OpVerdict::Abort(msg) => return Err(msg),
            }
        }
        // 注册表项：先备份后删（与 cleanup 同一 export 通道，fail-closed）
        for op in &ops {
            let ResidueOp::RegKey { target, hive, rest } = op else { continue };
            let (kind, target, hive, rest) = ("reg_key", target.as_str(), *hive, rest.as_str());
            let backup_dir = uninstall_reg_backup_dir();
            let _ = std::fs::create_dir_all(&backup_dir);
            // R2a-L06：文件名由 `new_reg_backup_file` 这一个出口生成（撞名顺次让路，
            // 不再各处自拼 `{毫秒}_{末段}.reg` 互相覆盖）
            let file = new_reg_backup_file(&backup_dir, crate::engine::now_ms(), rest.rsplit('\\').next().unwrap_or("key"));
            // B2-3：导出前自检。名字过不了还原白名单（末段带空格/中文而净化失效时就是这种）
            // 就**既不导出也不删**——删除一旦发生，这份 .reg 是唯一还原依据，孤儿备份等于没备
            let file_str = match backup_export_path(&file) {
                Ok(s) => s,
                Err(msg) => {
                    details.push(detail(kind, target, "fail", &msg));
                    continue;
                }
            };
            let export_path = format!("{}\\{rest}", target.split('\\').next().unwrap_or(""));
            // v2-L4P-29（B-7）：备份类子进程统一走带超时入口，reg.exe 被拖住不再永久挂死
            // v6-K01（P0-2）：解析失败并进 backup_ok=false（备份不完整绝不删，fail-closed 不变）
            let backup_ok = crate::engine::systembin::system_tool("reg.exe")
                .map_err(std::io::Error::other)
                .and_then(|exe| {
                    crate::engine::systembin::quiet_cmd_timeout(
                        exe,
                        &["export", &export_path, &file_str, "/y"],
                        crate::engine::systembin::REG_EXPORT_TIMEOUT,
                    )
                })
                .map(|o| o.status.success() && file.exists())
                .unwrap_or(false);
            if !backup_ok {
                details.push(detail(kind, target, "fail", "注册表备份失败，未执行删除（fail-closed）"));
                continue;
            }
            // D2：备份写成后落封条（此后列表/还原才对得上这份文件）
            // P0-01：提权窗口补 HKLM 管理员摘要（非提权写失败仅日志）
            // P1-02：两份锚共用一次哈希快照（两次重读可能分叉）
            write_reg_backup_seals("uninstall", &file, target);
            // N3 的裁剪与 P0-01 的对账移至本批收尾统一执行（R2a-M06-1）：
            // 原先每个目标各跑一次 = N×(全备份目录重读 + HKLM 值名枚举)。
            reg_backup_written = true;
            // R2a-L03（2026-11-01 重审）：副本入包失败与 reg_value 分支同一口径 ——
            // 不再静默丢弃，也不再另记一行 skip；写进本条回执的附加说明
            // （.reg 原件仍在，原还原入口不受影响）。
            let pack_note = pack
                .as_mut()
                .and_then(|p| p.include_reg_backup(&file).err())
                .map(|e| format!("；副本未进还原包：{e}（.reg 原件仍在，可用原还原入口）"))
                .unwrap_or_default();
            match crate::engine::native::reg_key_remove_checked(hive, rest, true) {
                Ok(()) => {
                    // R2a-L12：回执必须把「备份记的是**删除之前那次 export** 的内容」这件事摊开。
                    // export 与删除之间键内容若被改动，还原是「合并加回」而不是回滚
                    // （`uninstall_reg_backup_restore` 自述），而且不会报错。这里不假装能查出内容
                    // 漂移（`RegDeleteTreeW` 的 Ok 已含「整树删除成功」语义，删后复查 `reg_key_exists`
                    // 不会给出第二个答案），改的是**可核对性**：把这份备份的文件名写进明细与报告，
                    // 用户/事后审查能把「删的这条」与「留的哪份 .reg」逐条对上。
                    let backup_file = reg_backup_file_name(&file);
                    let mut d = detail(
                        kind,
                        target,
                        "ok",
                        &format!("已删除（删除前已导出备份 {backup_file}，还原按该备份内容合并加回）{pack_note}"),
                    );
                    d["backupFile"] = json!(backup_file);
                    details.push(d);
                }
                Err(code) => details.push(detail(
                    kind,
                    target,
                    "fail",
                    &format!("{}{pack_note}", reg_delete_failure_text(code)),
                )),
            }
        }

        // 注册表值：先备份整个父键再删单值（U-2 侧痕面：MuiCache/防火墙规则）。
        // 目标格式 `HKCU\<键路径>::<值名>`；删值复用 reg_restore_delete
        // （值已不存在 = 幂等成功，对齐 B11 语义）。
        for op in &ops {
            let ResidueOp::RegValue { target, key_part, hive, rest, value_name } = op else { continue };
            let (kind, target, hive, rest, value_name) =
                ("reg_value", target.as_str(), *hive, rest.as_str(), value_name.as_str());
            let backup_dir = uninstall_reg_backup_dir();
            let _ = std::fs::create_dir_all(&backup_dir);
            let leaf = rest.rsplit('\\').next().unwrap_or("key");
            // R2a-L06：与 reg_key 分支同一个出口生文件名。这一支的末段是**父键**叶子，
            // 同一批多条 MuiCache / 防火墙值天然同末段，是撞名覆盖的主形态。
            let file = new_reg_backup_file(&backup_dir, crate::engine::now_ms(), leaf);
            // B2-3：与 reg_key 分支同一道导出前自检（两处都不许各自造名字或各自放行）
            let file_str = match backup_export_path(&file) {
                Ok(s) => s,
                Err(msg) => {
                    details.push(detail(kind, target, "fail", &msg));
                    continue;
                }
            };
            // v2-L4P-29（B-7）：备份类子进程统一走带超时入口
            // v6-K01（P0-2）：解析失败并进 backup_ok=false（同上 fail-closed）
            let backup_ok = crate::engine::systembin::system_tool("reg.exe")
                .map_err(std::io::Error::other)
                .and_then(|exe| {
                    crate::engine::systembin::quiet_cmd_timeout(
                        exe,
                        &["export", key_part, &file_str, "/y"],
                        crate::engine::systembin::REG_EXPORT_TIMEOUT,
                    )
                })
                .map(|o| o.status.success() && file.exists())
                .unwrap_or(false);
            if !backup_ok {
                details.push(detail(kind, target, "fail", "注册表备份失败，未执行删除（fail-closed）"));
                continue;
            }
            // D2：封条记的是**被备份的父键**（删单值前整父键导出，还原粒度也是父键）
            // P0-01：同 reg_key 分支补管理员摘要；P1-02：两份锚共用一次哈希快照
            write_reg_backup_seals("uninstall", &file, key_part);
            // 与 reg_key 分支同一目录，裁剪与对账同样并入本批收尾（R2a-M06-1）。
            reg_backup_written = true;
            // R2a-L03（2026-11-01 重审）：副本入包失败原先单独记一行 skip、随后同一目标
            // 再记 ok —— skipCount 虚高且报告自相矛盾。改成 ok/fail 行的附加说明，
            // `skip` 只保留「未尝试删除」的语义。
            let pack_note = pack
                .as_mut()
                .and_then(|p| p.include_reg_backup(&file).err())
                .map(|e| format!("；副本未进还原包：{e}（.reg 原件仍在，可用原还原入口）"))
                .unwrap_or_default();
            if crate::engine::native::reg_restore_delete(hive, rest, value_name) {
                // R2a-L12：同 reg_key 分支，把对应的备份文件名写进明细（还原是「合并加回」）
                let backup_file = reg_backup_file_name(&file);
                let mut d = detail(
                    kind,
                    target,
                    "ok",
                    &format!("已删除（删除前已导出父键备份 {backup_file}，还原按该备份内容合并加回）{pack_note}"),
                );
                d["backupFile"] = json!(backup_file);
                details.push(d);
            } else {
                details.push(detail(kind, target, "fail", &format!("注册表值删除失败{pack_note}")));
            }
        }

        // N3 + P0-01（R2a-M06-1）：整批收尾各跑一次。prune 只裁新根，封条随主文件同删；
        // 对账读根 = 候选读根（新根 + 老根兜底），读根出错整轮放弃（零删除）。
        // 两条分支写的是同一个目录，故合并为一次；本批没写过备份则完全跳过。
        // 终态与逐目标执行相同（prune 留最新 N 份、对账删孤儿摘要），中途崩溃只是
        // 把清账推迟到下一批——两者本身幂等，不产生错误终态。
        if reg_backup_written {
            crate::engine::paths::prune_backups(
                &uninstall_reg_backup_dir(),
                crate::engine::paths::BACKUP_KEEP,
            );
            let dirs = crate::engine::paths::backup_read_dirs(UNINSTALL_REG_BACKUP_SUB);
            let roots = crate::engine::reg_backup::seal_read_roots(&dirs);
            reconcile_admin_seals("uninstall", &roots);
        }

        // 文件/目录/快捷方式：回收站批量（trim_finder 三端同源删除，含 protect 注入）
        let paths: Vec<(String, OsString)> = ops
            .iter()
            .filter_map(|o| match o {
                ResidueOp::Path { kind, target } => Some((kind.clone(), target.clone())),
                _ => None,
            })
            .collect();
        // 勾了备份：先整组预检 + 逐个入包，**入包失败的那一项不删**（与注册表「备份失败不删」同口径）。
        // R6b-01：预检失败时整组目标都不入删除列表（父子重叠/同目的地无法确认完整性），
        // 每项留 skip 原因；顺序仍关键——先打包后删除，反过来就是「文件已进回收站、包里没这条」。
        let paths: Vec<(String, OsString)> = match pack.as_mut() {
            None => paths,
            Some(p) => {
                let path_refs: Vec<&Path> = paths.iter().map(|(_, t)| Path::new(t)).collect();
                if let Err(e) = p.precheck_group(&path_refs) {
                    for (k, t) in &paths {
                        details.push(detail(k, &t.to_string_lossy(), "skip", &format!("备份目标重叠/冲突，整组未删除: {e}")));
                    }
                    Vec::new()
                } else {
                    let mut keep: Vec<(String, OsString)> = Vec::new();
                    for (k, t) in paths {
                        match p.add_target(Path::new(&t)) {
                            Ok(_) => keep.push((k, t)),
                            Err(e) => {
                                let s = t.to_string_lossy().to_string();
                                details.push(detail(&k, &s, "skip", &format!("还原包写入失败，未删除: {e}")));
                            }
                        }
                    }
                    keep
                }
            }
        };
        if !paths.is_empty() {
            if let Some((_, target)) = paths
                .iter()
                .find(|(_, t)| protect::is_path_protected(&t.to_string_lossy()))
            {
                // 兜底重复检查：分类阶段已 Abort 过，这里再挡一次是为了让"整批拒绝"
                // 不依赖 classify 的实现细节（受保护路径出现即整批不动，语义不变）
                log::write_log("warn", &format!("uninstall_residue_execute 拒绝: 受保护路径 {}", target.to_string_lossy()));
                return Err(format!("包含受保护的系统路径，已拒绝：{}", target.to_string_lossy()));
            }
            let protect_json = protect::protected_roots_json();
            // 删除结果行解析 Sink：只收 @@ITEM@@ 行里的 delresult（对齐 finder 的 FinderSink 口径）
            //
            // 审查 L-23（2026-10-03 L4）：解析失败原本是**静默 return**，且 `warn` 是
            // 显式空实现 —— 也就是说删除结果行凭空消失时**一点痕迹都不留**，用户看到的
            // 回执里那一条就是「没删也没记录」。与 L-21（@@LOCKED@@）、L-22（@@RECYCLE@@）、
            // apply.rs（M-1）同基线「畸形行必须计数或告警」。这里改成：解析失败即计数，
            // 扫描结束后统一 warn 一次（warn 是热路径，逐行打日志会淹掉日志）。
            struct RowSink {
                rows: Mutex<Vec<Value>>,
                malformed: Mutex<usize>,
            }
            impl RowSink {
                fn count_malformed(&self) {
                    *self.malformed.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                }
                fn malformed(&self) -> usize {
                    *self.malformed.lock().unwrap_or_else(|e| e.into_inner())
                }
            }
            impl trim_finder::scan::Sink for RowSink {
                fn item(&self, _p: &Path, line: &str) {
                    match parse_delresult_row(line) {
                        DelRowParse::Ignore => {}
                        DelRowParse::Malformed => self.count_malformed(),
                        DelRowParse::Row(row) => {
                            self.rows.lock().unwrap_or_else(|e| e.into_inner()).push(row)
                        }
                    }
                }
                fn progress(&self, _n: u64) {}
                fn scanned(&self, _n: u64) {}
                fn warn(&self, m: &str) {
                    // 扫描器自己发的告警不能吞：它是「部分失败」的唯一线索
                    log::write_log("warn", &format!("残留删除扫描器告警: {m}"));
                }
                fn truncated(&self) {}
            }
            let sink = RowSink {
                rows: Mutex::new(Vec::new()),
                malformed: Mutex::new(0),
            };
            let _ = trim_finder::scan::delete(&paths, Some(protect_json.as_str()), &sink);
            if sink.malformed() > 0 {
                log::write_log(
                    "warn",
                    &format!(
                        "残留删除回执含 {} 条畸形 @@ITEM@@ delresult 行，已跳过（扫描器协议异常）",
                        sink.malformed()
                    ),
                );
            }
            // P2-D4：只读占用自检只花在真正失败的文件行上，且最多查 3 个——模块枚举是
            // 全进程开销，为拼提示文案不值得在整批全败时查几十次；目录行不查（目录不是
            // 可加载模块，占用的也是里面的文件，逐个查反而把消息拉长）。
            // R2a-L03（2026-11-01 重审）：占用自检只对 `trash-failed` 有意义；安全拒绝类
            // 失败（rejected / reparse-ancestor / unrecoverable-name）照扫描器原话回执，
            // 占用进程查得再准也解释不了它们，反而会把「重试无效」说成「重试有用」。
            let mut probe_budget = 3usize;
            for row in sink.rows.into_inner().unwrap_or_default() {
                let ok = row["status"] == "ok";
                let mode = row["mode"].as_str().unwrap_or("");
                let scanner_msg = row["message"].as_str().unwrap_or("");
                let row_path = row["path"].as_str().unwrap_or("");
                let is_unc = row_path.starts_with("\\\\");
                let message = if ok {
                    // R2a-M02：SHFileOperation 在无回收站/超配额/网络卷会永久删除且仍 rc=0，
                    // 本层不能承诺「已移入回收站」；只报「已从原位置移除」。
                    if is_unc {
                        "已从原位置移除（网络位置不保证可还原）".to_string()
                    } else {
                        "已从原位置移除（是否可还原取决于卷/回收站配额）".to_string()
                    }
                } else {
                    match mode {
                        "trash-failed" => match row["kind"].as_str() {
                            Some("file") if probe_budget > 0 => {
                                probe_budget -= 1;
                                row["path"]
                                    .as_str()
                                    .map(|p| occupancy_note(Path::new(p)))
                                    .unwrap_or_else(|| "删除失败".to_string())
                            }
                            _ => row["path"]
                                .as_str()
                                .map(|_| "删除失败（可能被占用）".to_string())
                                .unwrap_or_else(|| "删除失败".to_string()),
                        },
                        _ if !scanner_msg.is_empty() => scanner_msg.to_string(),
                        _ => "删除失败".to_string(),
                    }
                };
                let mut d = detail(
                    row["kind"].as_str().unwrap_or("file"),
                    row["path"].as_str().unwrap_or(""),
                    if ok { "ok" } else { "fail" },
                    &message,
                );
                if !mode.is_empty() {
                    d["mode"] = json!(mode);
                }
                d["disposal"] = json!(if !ok { "failed" } else if is_unc { "permanent" } else { "recycled-or-permanent" });
                details.push(d);
            }
        }
        // 收尾：包要落 manifest 才算成。内容已删而包没写成 ⇒ 回执必须带 error，
        // 不能让用户以为「备份好了」
        let pack_out = match pack {
            Some(p) => match p.finish() {
                Ok(v) => Some(v),
                Err(e) => {
                    log::write_log("error", &format!("还原包收尾失败（文件已删，内容不可还原）: {e}"));
                    Some(json!({ "error": e }))
                }
            },
            None => None,
        };
        Ok((details, pack_out, identity))
    })
    .await;

    match report {
        Ok(Ok((details, pack_out, identity))) => {
            let ok_count = details.iter().filter(|d| d["status"] == "ok").count();
            let fail_count = details.iter().filter(|d| d["status"] == "fail").count();
            // 批次报告（方案 M4）：动作级明细落盘，失败如实呈现。
            // R2a-L03：报告根取自 backup_report 那**一个**入口，与 report-list / report-get
            // 同函数 —— 本根此前在仓内有第二处直拼，改一处会让另一处读到空目录。
            let reports_dir = uninstall_reports_dir();
            let report_path = reports_dir.join(format!("{batch_id}.json"));
            let _ = std::fs::create_dir_all(&reports_dir);
            // R2a-L08（2026-11-01 重审）：落盘失败不能静默——报告是本链唯一的事后凭据，
            // 写失败还回 `reportPath` 就是在指一份不存在的文件，失败明细随之丢失。
            // 失败原因进回执 `reportError` 与 error 日志（展示侧归前端单元）。
            let report_error = match crate::security::atomic_write_json(
                &report_path,
                &json!({
                    "batchId": batch_id, "appId": app_id,
                    "time": delete_manifest::iso_now(),
                    "details": details,
                    // 报告里留一笔：还原包被保留策略裁掉后，报告仍能说明「当时备过什么」
                    "restorePack": pack_out,
                }),
            ) {
                Ok(()) => Value::Null,
                Err(e) => {
                    log::write_log("error", &format!("残留批次报告落盘失败（{batch_id}）: {e}"));
                    json!(e)
                }
            };
            // R2a-L03：写完即裁。这个根此前**只写不裁**（同域两处 `.reg` 备份都调了
            // `paths::prune_backups`，报告根是唯一漏的那个），批次一多就无界涨；
            // 而列表侧最多只显示 REPORT_KEEP 份 ⇒「看不到」与「还留着」两套答案。
            // 保留份数与列表可见份数同源；出口走回收站、只裁新根（prune_backups_ext 既有口径）。
            crate::engine::paths::prune_backups_ext(&reports_dir, REPORT_KEEP, &["json"]);
            log::write_log("info", &format!("uninstall_residue_execute {app_id}: 成功 {ok_count} 失败 {fail_count}（报告 {batch_id}）"));
            // HiBit §H3 回写：学到几条就记几条，0 条不写文件也不报错（学习是附加价值）。
            // 放在报告落盘之后：报告是「删了什么」的凭据，不能被学习链的不确定性挡住。
            // R2a-M02：身份用的是**变更前**现读的那一份（`residue_identity`），0 条现在
            // 在函数内分因写 info —— 「没学到」不再与「学到 0 条」共用同一种沉默。
            let learned_added = learn_from_deletions(&app_id, &details, identity);
            if learned_added > 0 {
                log::write_log("info", &format!("本机学习库新增 {learned_added} 条落点（下轮同程序残留直接命中）"));
            }
            json!({ "success": true, "data": {
                "details": details, "okCount": ok_count, "failCount": fail_count,
                "reportPath": report_path.to_string_lossy(),
                "reportError": report_error,
                "restorePack": pack_out,
                "learnedAdded": learned_added,
            } })
        }
        Ok(Err(e)) => json!({ "success": false, "message": e }),
        Err(e) => json!({ "success": false, "message": format!("残留清理异常: {e}") }),
    }
}

#[cfg(test)]
mod p2_residue_tests {
    use super::*;
    use serde_json::json;

    /// R2a-L01：规则库装载失败必须留下 notes + degraded，不得伪装成「没有命中」。
    #[test]
    fn r2a_rules_disabled_is_visible() {
        let mut notes = Vec::new();
        assert!(residue_rules_degraded(None, &mut notes), "None 必须置 degraded");
        assert!(
            notes.iter().any(|n| n.contains("残留规则库未装载")),
            "必须留下可见 note: {notes:?}"
        );
        let data = residue_scan_data("Acme", Vec::new(), notes, true, false);
        assert_eq!(data["degraded"], json!(true), "回执必须带 degraded:true");
        assert!(data["notes"][0].as_str().unwrap_or("").contains("残留规则库未装载"));
        let mut loaded_notes = Vec::new();
        let loaded = json!({ "rulesVersion": 1.0 });
        assert!(!residue_rules_degraded(Some(&loaded), &mut loaded_notes));
        assert!(loaded_notes.is_empty(), "装载成功不得误报 degraded");
    }

    /// R2a-L02：删键失败回执必须带 Win32 原因；5 与 1018 不得折成同一句。
    #[test]
    fn r2a_reg_delete_reports_cause() {
        let denied = reg_delete_failure_text(5);
        assert!(denied.contains("拒绝访问"), "5 必须点名拒绝访问: {denied}");
        assert!(denied.contains("父键不允许删除子键"), "5 必须说明父键约束: {denied}");
        assert_ne!(denied, reg_delete_failure_text(1018), "5 与 1018 必须可区分");
    }

    /// R2a-Y01：reg_value 的 NotGoverned 分支只拦「父键本身是禁删容器」，
    /// 不得按子树误杀固定反查（MuiCache / 防火墙规则）。
    #[test]
    fn r2a_reg_value_not_governed_rechecks_parent_deny_list() {
        let exact_container = r"HKLM\SYSTEM::Probe";
        match classify_residue_op_in("reg_value", exact_container, None) {
            OpVerdict::Skip(reason) => {
                assert!(reason.contains("已拒绝删除"), "必须按 Skip 回执说明拒绝原因: {reason}");
                assert!(reason.contains("系统级注册表容器"), "必须点名父键是禁删容器: {reason}");
            }
            OpVerdict::Ready(_) => panic!("父键就是 HKLM\\SYSTEM 的 reg_value 不得进入 Ready"),
            OpVerdict::Abort(reason) => panic!("该目标应单项 Skip，不应整批 Abort: {reason}"),
        }

        let firewall = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules\{ABC-123}::Rule";
        assert!(
            matches!(classify_residue_op_in("reg_value", firewall, None), OpVerdict::Ready(_)),
            "固定反查的防火墙规则值不得被父键复检误杀"
        );

        let muicache = r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache::C:\probe.exe.FriendlyAppName";
        assert!(
            matches!(classify_residue_op_in("reg_value", muicache, None), OpVerdict::Ready(_)),
            "固定反查的 MuiCache 值不得被父键复检误杀"
        );
    }

    /// R2a-L04：A 的快照投给 B 必须拒，并提示重新扫描。
    #[test]
    fn r2a_snapshot_rejects_app_id_mismatch() {
        let label = "p2-snapshot-app-id";
        let app_a = r"HKCU|Software\AcmeA";
        let app_b = r"HKCU|Software\AcmeB";
        let accepted = residue_snapshot_put_for(
            label,
            app_a,
            "app",
            vec![json!({ "kind": "reg_key", "target": r"HKCU\Software\AcmeA" })],
        );
        assert_eq!(accepted.len(), 1);
        let stored_app = residue_snapshots()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(label)
            .map(|(a, _, _)| a.clone())
            .expect("快照必须落槽");
        assert_eq!(stored_app, app_a, "快照必须绑定扫描时的 app_id");
        assert!(snapshot_app_matches(&stored_app, app_a).is_ok());
        let err = snapshot_app_matches(&stored_app, app_b).expect_err("A 的快照投给 B 必须拒");
        assert!(err.contains("重新扫描"), "拒绝必须提示重新扫描: {err}");
        let _ = residue_snapshots().lock().map(|mut g| g.remove(label));
    }

    /// R2a-L06：`shortcut` 不得落 `_ => "file"`；回执路径保留原生反斜杠。
    #[test]
    fn r2a_shortcut_kind_and_backslash_preserved() {
        let line = concat!(
            r#"@@ITEM@@{"type":"delresult","path":"C:\\Users\\x\\Desktop\\Acme.lnk","#,
            r#""kind":"shortcut","status":"ok","freed":12,"mode":"recycled","message":"ok"}"#
        );
        match parse_delresult_row(line) {
            DelRowParse::Row(v) => {
                assert_eq!(v["kind"], "shortcut", "快捷方式必须保留 kind=shortcut");
                assert_eq!(v["path"], r"C:\Users\x\Desktop\Acme.lnk", "路径不得被改成 /");
            }
            _ => panic!("delresult 行必须解析成 Row"),
        }
        let dir_line = r#"@@ITEM@@{"type":"delresult","path":"C:\\x","kind":"dir","status":"ok","freed":0,"mode":"recycled","message":""}"#;
        match parse_delresult_row(dir_line) {
            DelRowParse::Row(v) => assert_eq!(v["kind"], "dir"),
            _ => panic!("目录行必须解析成 Row"),
        }
        assert!(matches!(parse_delresult_row("@@ITEM@@{bad"), DelRowParse::Malformed));
        // 扫描器侧同一条判据：del_item 必须用 display_path（保留 `\`），不得退回 unix_path。
        let scan_src = include_str!("../../../../native-scanner/src/scan.rs");
        let del_fn = scan_src
            .find("fn del_item")
            .map(|i| &scan_src[i..])
            // CRLF 兼容：裸 "\n}\n" 在 Windows 换行的 scan.rs 上恒不命中。
            .and_then(|s| {
                s.find("\n}\n").or_else(|| s.find("\r\n}\r\n")).map(|e| &s[..e])
            })
            .expect("找不到 del_item");
        assert!(del_fn.contains("display_path(path)"), "删除回执必须用 display_path 保留原生分隔符");
        assert!(
            !del_fn.contains("unix_path(path)"),
            "删除回执不得退回 unix_path（会把 \\ 改成 /）"
        );
    }

    /// R2a-L07：卸载键打不开必须判 incomplete 并留 note，与「真干净」分开。
    #[test]
    fn r2a_uninstall_key_open_failure_is_incomplete() {
        let mut notes = Vec::new();
        assert!(
            note_uninstall_key_open_failure(false, r"HKCU\Software\Acme", &mut notes),
            "开键失败必须判 incomplete"
        );
        assert!(notes[0].contains("清单不完整"), "{notes:?}");
        let data = residue_scan_data("Acme", Vec::new(), notes, false, true);
        assert_eq!(data["incomplete"], json!(true), "回执必须带 incomplete:true，不能与真干净同形");
        let mut ok_notes = Vec::new();
        assert!(!note_uninstall_key_open_failure(true, r"HKCU\Software\Acme", &mut ok_notes));
        assert!(ok_notes.is_empty(), "开键成功不得误报不完整");
    }
}

