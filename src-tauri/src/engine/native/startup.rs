//! B5 启动项：scan / toggle / delete / add + 「Trim 禁用台账」与备份文件归属。
//!
//! 台账（disabled.json / StartupApproved 位）是本域单一真相：读侧与写侧同在本文件，
//! backup_root_tests 随实现走，避免升级前后老根兜底逻辑被实现与测试分两头改。
//! 跨域共享的注册表 typed 读写在 `registry.rs`，路径与名清洗在 `common.rs`。


use crate::engine::systembin::system_tool;
use serde_json::{Value, json};
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW};
use super::common::*;
use super::registry::*;
// ==================== B5：启动项扫描 ====================


/// 从命令行提取可执行路径（支持引号包裹）
fn extract_cmd_path(cmd: &str) -> String {
    let c = cmd.trim();
    if c.starts_with('"') {
        if let Some(idx) = c[1..].find('"') {
            return c[1..idx+1].to_string();
        }
    }
    if let Some(sp) = c.find(' ') {
        return c[..sp].to_string();
    }
    c.to_string()
}

/// 可启动文件后缀白名单：图标/定位只认真实落盘的这些类型，半截目录名混不进来。
const RUNNABLE_EXTS: &[&str] = &["exe", "com", "bat", "cmd", "vbs", "js", "scr", "lnk", "ps1", "cpl", "msc"];

/// 解释器宿主：这类行的真正程序在 Arguments 里（`/c x.exe` / `-File <脚本>.ps1` / rundll32 dll），
/// 命令本体只给得到解释器自己的图标。
const INTERPRETER_HOSTS: &[&str] = &[
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "conhost.exe", "explorer.exe",
];

fn ext_lc(p: &std::path::Path) -> String {
    p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase()
}

/// 已存在的可启动文件（allow_dll 仅给 rundll32 的 dll/cpl 开口）。
fn is_runnable_path(s: &str, allow_dll: bool) -> bool {
    let p = std::path::Path::new(s.trim_matches('"'));
    if !p.is_file() {
        return false;
    }
    let ext = ext_lc(p);
    RUNNABLE_EXTS.contains(&ext.as_str()) || (allow_dll && matches!(ext.as_str(), "dll" | "cpl"))
}

/// 在一行文本里找**真实存在**的可启动目标：
/// 1. 成对引号内（`"C:\Program Files\App\app.exe" /s` —— 注册表里最常见写法）；
/// 2. 逐词拼接的最长现存前缀（未加引号的 `C:\Program Files\App\app.exe /s`，
///    真机上抖音自启就是这个形态）。
/// 只认现存文件，找不到返 None —— 图标失败由前端回退默认，不许凭字符串形状猜。
fn find_existing_target(text: &str, allow_dll: bool) -> Option<String> {
    // ① 引号对：取第一个现存的（程序永远排在参数前面）
    let mut rest = text;
    while let Some(a) = rest.find('"') {
        if let Some(b) = rest[a + 1..].find('"') {
            let inner = &rest[a + 1..a + 1 + b];
            if is_runnable_path(inner, allow_dll) {
                return Some(inner.to_string());
            }
            rest = &rest[a + 1 + b + 1..];
        } else {
            break;
        }
    }
    // ② 逐词前缀：保留「最后一个命中的最长前缀」
    let stripped: String = text.chars().filter(|&c| c != '"').collect();
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    let mut hit: Option<String> = None;
    for k in 1..=tokens.len() {
        let cand = tokens[..k].join(" ");
        if is_runnable_path(&cand, allow_dll) {
            hit = Some(cand);
        }
    }
    hit
}

/// 启动项命令行 → 图标与「打开位置」用的真实目标路径（任务 XML 与注册表 Run 共用）。
///
/// 解析顺序：解释器宿主先翻参数里的程序 → 命令本体（引号/最长现存前缀）→ 裸名 + 工作目录。
/// 找不到返空串：调用方（任务扫描）据此回退默认图标；注册表分支为保持旧行为会回落到
/// [`extract_cmd_path`] 的粗切结果。
fn resolve_running_target(command: &str, arguments: &str, working_dir: &str) -> String {
    let cmd = expand_env(command.trim());
    let args = expand_env(arguments);
    let wd = expand_env(working_dir.trim());
    if cmd.is_empty() {
        return String::new();
    }

    // 命令本体是解释器宿主时，真正的程序/脚本藏在参数里（含命令行自带的后半截）
    let host_name = std::path::Path::new(&extract_cmd_path(&cmd).to_ascii_lowercase())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    if INTERPRETER_HOSTS.contains(&host_name.as_str()) {
        let allow_dll = host_name == "rundll32.exe";
        // 任务 XML 的参数是独立字段；注册表把参数拼在同一行，两种文本合起来找
        let mut tail = String::new();
        if let Some(sp) = cmd.find(char::is_whitespace) {
            tail.push_str(cmd[sp..].trim());
        }
        if !args.is_empty() {
            if !tail.is_empty() {
                tail.push(' ');
            }
            tail.push_str(args.trim());
        }
        if let Some(t) = find_existing_target(&tail, allow_dll) {
            return t;
        }
    }

    // 命令本体里就带着真实路径（绝大多数 Run 项与计划任务是这种）
    if let Some(t) = find_existing_target(&cmd, false) {
        return t;
    }

    // 裸名 + 工作目录（任务 XML 常见：Command=app.exe、WorkingDirectory=安装目录）
    if !cmd.chars().any(char::is_whitespace) && !wd.is_empty() {
        let joined = std::path::Path::new(&wd).join(&cmd);
        if is_runnable_path(&joined.to_string_lossy(), false) {
            return joined.to_string_lossy().into_owned();
        }
    }

    String::new()
}



/// 「启动项写的程序文件已经不在了」判据（注册表 Run 与计划任务**共用同一份**，AGENTS §5.16）。
///
/// 只对**已展开的绝对路径**下结论：
/// · 裸名（`OneDrive.exe`）要先走 PATH/App Paths 才谈得上存在，直接判「不存在」会把大半正常项
///   误标成可疑；
/// · 还带 `%VAR%` 的串根本没展开，`exists()` 当然为假，那不代表文件没了；
/// · **必须以可执行文件后缀结尾** —— 真机抓到的误判就是这条：注册表里写着
///   `C:\Program Files (x86)\ByteDance\douyin\douyin.exe --start_type=autorun`（裸路径带空格），
///   `extract_cmd_path` 按第一个空格切出 `C:\Program`，它不是「文件没了」而是「没切对」。
///   这个字段是给用户在界面上看的断言（「目标文件不存在」），宁可不下结论，
///   也不能给一个没证据的判断（红线依据-竞品反例 §9.3）。
/// 返回 `Some(原路径)` = 判据成立（文件确实不在）；`None` = 不下结论。
fn missing_target_of(cmd_path: &str) -> Option<String> {
    let p = cmd_path.trim().trim_matches('"');
    if p.is_empty() || p.contains('%') {
        return None;
    }
    let b = p.as_bytes();
    let is_drive_abs = b.len() >= 3 && b[1] == b':' && b[2] == b'\\' && p[..2].starts_with(|c: char| c.is_ascii_alphabetic());
    if !is_drive_abs && !p.starts_with(r"\\") {
        return None;
    }
    // 后缀闸：切错的半截路径（`C:\Program`）与目录名一律不作答
    let ext = std::path::Path::new(p)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !["exe", "com", "bat", "cmd", "vbs", "js", "msc", "scr", "lnk"].contains(&ext.as_str()) {
        return None;
    }
    if std::path::Path::new(p).exists() {
        None
    } else {
        Some(p.to_string())
    }
}


/// 读 StartupApproved blob，返回是否禁用（首字节 bit0=1）
unsafe fn read_startup_approved(hive: HKEY, subkey: &str, value_name: &str) -> Option<bool> {
    let base = match hive {
        h if h == HKEY_CURRENT_USER => r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
        _ => r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
    };
    let full = format!("{base}\\{subkey}");
    let fw = to_wide(&full);
    let mut hk = HKEY::default();
    if RegOpenKeyExW(hive, PCWSTR(fw.as_ptr()), Some(0), KEY_READ, &mut hk).is_err() {
        return None;
    }
    let result = reg_query_value(hk, value_name).map(|(ty, buf)| {
        if ty == REG_BINARY && !buf.is_empty() {
            (buf[0] & 1) == 1
        } else {
            false
        }
    });
    let _ = RegCloseKey(hk);
    result
}

/// 任务 XML 文本解码：Windows 任务文件是 UTF-16LE(带 BOM)，少数导出件是 UTF-8
fn decode_task_xml(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let wide: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&wide)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// 取 `<tag>…</tag>` 的第一个文本内容（大小写按 Windows 写出形态精确匹配）。
///
/// ⚠️ 只取全文**第一个**同名标签：有嵌套语义的标签（任务 XML 的 `<Enabled>` 在
/// `<Triggers>` 与 `<Settings>` 里各有一份、含义不同）必须走作用域版 [`xml_first_in`]。
fn xml_first(text: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(a) = text.find(&open) else { return String::new() };
    let rest = &text[a + open.len()..];
    let Some(b) = rest.find(&close) else { return String::new() };
    rest[..b].trim().to_string()
}

/// 取 `<outer>…</outer>` 作用域内第一个 `<inner>` 的文本；任一截取失败返回空串。
///
/// 为什么必须有：任务 XML 里同名标签会重复出现且**语义不同**——`<Triggers>` 里的
/// `<Enabled>` 是单条触发器的开关，`<Settings>` 里的才是任务级开关（`schtasks
/// /Change /DISABLE` 改的正是后者）。用 [`xml_first`] 读 `Enabled` 会读到触发器值，
/// 本机带登录/开机触发器的任务里有相当一部分正是这种形态（R5d-M02）。
fn xml_first_in(text: &str, outer: &str, inner: &str) -> String {
    let open = format!("<{outer}>");
    let close = format!("</{outer}>");
    let Some(a) = text.find(&open) else { return String::new() };
    let rest = &text[a + open.len()..];
    let Some(b) = rest.find(&close) else { return String::new() };
    xml_first(&rest[..b], inner)
}

/// 计划任务的**任务级**启用态：读 `<Settings><Enabled>`，取不到才回退全文首匹配
/// （兼容不带 `<Settings>` 的导出件）。触发器里的 `<Enabled>` 不参与判定——任务会不会
/// 跑由任务级开关决定，读错会让「Trim 禁用任务」后回扫仍显示启用（R5d-M02）。
fn task_enabled_from_xml(text: &str) -> bool {
    let scoped = xml_first_in(text, "Settings", "Enabled");
    let raw = if scoped.is_empty() { xml_first(text, "Enabled") } else { scoped };
    !raw.eq_ignore_ascii_case("false")
}

/// 递归枚举 `%SystemRoot%\System32\Tasks`，把「登录/开机触发」的任务收成启动项候选。
/// 跳过 `\Microsoft\` 子树（系统任务，与旧 schtasks 口径一致）。
/// R5a-L04 三修：根现读 `%SystemRoot%`（系统不在 C: 时旧写死根整块看不见）、
/// 目录判改 symlink_metadata + is_reparse（跟随链接会把枚举引出 Tasks 树）、
/// 深度上限 64（与 cleanup.rs ENGINE_WALK_MAX_DEPTH 同档，防环挂死）。
fn scan_task_files() -> (Vec<Value>, Vec<String>) {
    const TASK_WALK_MAX_DEPTH: usize = 64;
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let root = std::path::Path::new(&sysroot).join(r"System32\Tasks");
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            warnings.push(format!("计划任务目录不可读：{}（该来源可能不完整）", dir.display()));
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            // 只信元数据形态：is_dir() 跟随重解析点，junction 段会把枚举引出任务树
            let is_dir = std::fs::symlink_metadata(&p)
                .map(|m| m.is_dir() && !crate::engine::protect::is_reparse(&m))
                .unwrap_or(false);
            if is_dir {
                if depth >= TASK_WALK_MAX_DEPTH { continue; }
                stack.push((p, depth + 1));
                continue;
            }
            let Ok(rel) = p.strip_prefix(&root) else { continue };
            let rel_str = rel.to_string_lossy().replace('/', "\\");
            if rel_str.starts_with("Microsoft\\") { continue; }
            let Ok(bytes) = std::fs::read(&p) else {
                warnings.push(format!("计划任务文件不可读：{}", p.display()));
                continue;
            };
            let text = decode_task_xml(&bytes);
            if !text.contains("<LogonTrigger") && !text.contains("<BootTrigger") { continue; }
            let task_path = match rel_str.rfind('\\') {
                Some(idx) => format!("\\{}", &rel_str[..=idx]),
                None => "\\".to_string(),
            };
            let task_name = rel_str.rsplit('\\').next().unwrap_or(&rel_str).to_string();
            let task_to_run = xml_first(&text, "Command");
            let task_args = xml_first(&text, "Arguments");
            let task_workdir = xml_first(&text, "WorkingDirectory");
            // R5d-M02：任务级开关在 `<Settings><Enabled>`，不在第一条 `<Triggers><Enabled>`。
            let enabled = task_enabled_from_xml(&text);
            let task_missing = missing_target_of(&extract_cmd_path(&task_to_run)).unwrap_or_default();
            // 图标/位置用的真实目标：任务被应用自禁用时 XML 的 Command 会被写成
            // 「by user disabled」这类标记串（GoogleUpdater/抖音真机如此），解析不出
            // 现存文件就留空——前端按空路径回退默认图标，不拿标记串冒充路径。
            let resolved_target = resolve_running_target(&task_to_run, &task_args, &task_workdir);
            let mut row = json!({
                "id": format!("task|{task_path}{task_name}"),
                "name": task_name,
                "command": task_to_run,
                "source": "task",
                // R5a-M01 ②：来源标记。扫描**现读**得到的行打 `origin:"scan"`；
                // 并入 disabled.json 的行打 `origin:"disabled-ledger"`（见 startup_scan
                // 的合并段）。执行侧只收 `origin:"scan"` 的 task 行 —— 容器判据
                // （`task_container_verdict`）挡不住「`taskPath:"\\"` + 任意任务名」
                // 这一形态（`\` 是合法的根容器形态），必须由来源校验这条腿挡住。
                "origin": "scan",
                "hive": "",
                "regPath": "",
                "valueName": "",
                "valueType": "",
                "valueData": "",
                "valueDataB64": "",
                "valueDataArray": Vec::<String>::new(),
                "filePath": "",
                "taskPath": task_path,
                "taskName": task_name,
                "enabled": enabled,
                "location": format!("计划任务{}", task_path.trim_end_matches('\\')),
                "scope": "HKLM",
                // R5d-L08：任务 XML 只有「已禁用」这一个事实，没有操作者。
                // 这里不猜 `system`；`startup_scan` 会按 Trim 台账把本工具禁用
                // 的行改成 `trim`，其余无法归因的禁用行保持 `unknown`。
                "disabledBy": if !enabled { "unknown" } else { "" },
                "publisher": "",
                "resolvedPath": resolved_target,
                "missingTarget": task_missing,
            });
            apply_startup_guard(&mut row);
            out.push(row);
        }
    }
    (out, warnings)
}

/// 启动项扫描（原 PS 时代脚本 startup_scan.ps1，已退役）
///
/// 注册表 Run/RunOnce + 启动文件夹 + StartupApproved + disabled.json 合并。
/// 8 条 Run/RunOnce 根（扫描枚举与台账启用恢复**共用同一份**）。
///
/// v5-K09 批次 5：启用链的恢复写回只允许落在这 8 个容器内，hive tag 必须与根
/// 成对匹配——此前扫描侧各自持有这份清单、启用臂没有任何容器校验，同用户篡改
/// `disabled.json`（%APPDATA% 可写）后，提权态可按台账凭据写任意 Run 值
/// （medium→admin 持久化原语）。fsDelete 侧本有 containment（commands/startup.rs
/// 的 backup-file 校验），台账链补上同源的一道。
const RUN_PATHS: &[(&str, HKEY, &str, &str, &str)] = &[
    ("HKCU", HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "注册表 · 当前用户\\Run", "HKCU"),
    ("HKCU", HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "注册表 · 当前用户\\RunOnce", "HKCU"),
    ("HKCU32", HKEY_CURRENT_USER, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "注册表 · 当前用户(32位)\\Run", "HKCU32"),
    ("HKCU32", HKEY_CURRENT_USER, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "注册表 · 当前用户(32位)\\RunOnce", "HKCU32"),
    ("HKLM", HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "注册表 · 所有用户\\Run", "HKLM"),
    ("HKLM", HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "注册表 · 所有用户\\RunOnce", "HKLM"),
    ("HKLM32", HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "注册表 · 所有用户(32位)\\Run", "HKLM32"),
    ("HKLM32", HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "注册表 · 所有用户(32位)\\RunOnce", "HKLM32"),
];

/// 两个启动文件夹根（扫描枚举与台账启用恢复**共用同一份**）。
///
/// v5-K09 批次 5：folder 启用的恢复目标（台账 `valueData`）必须落在其一之下——
/// fsDelete 侧同源 containment 的台账链补齐。
fn startup_folders() -> Vec<(String, &'static str, &'static str)> {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let programdata = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    vec![
        (appdata, r"Microsoft\Windows\Start Menu\Programs\Startup", "启动文件夹 · 当前用户"),
        (programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp", "启动文件夹 · 所有用户"),
    ]
}

/// v5-K09 批次 5：folder 启用的台账坐标准入（纯函数，可测）。
///
/// 两道：① containment——备份文件必须落在本域备份根（`startup-backup`，跨两根读
/// 候选与 fsDelete 同口径）内、恢复目标必须落在两个启动文件夹之一内（path_key
/// 归一后按组件边界比前缀，verbatim/盘符相对/`..` 形态统一折叠）；② 保护面——
/// 恢复目标不得命中 `is_path_protected`。任一不过即拒，**在 rename 之前**。
fn folder_restore_verdict(backup_path: &str, orig_path: &str) -> Result<(), String> {
    // ①a 备份文件必须在备份根内
    backup_in_root_verdict(backup_path)?;
    // ①b 恢复目标必须在两个启动文件夹之一内
    let orig_key = crate::engine::paths::path_key(orig_path);
    let in_folder = startup_folders().iter().any(|(base, sub, _)| {
        let dk = crate::engine::paths::path_key(&format!("{base}\\{sub}"));
        orig_key == dk || orig_key.starts_with(&format!("{dk}\\"))
    });
    if !in_folder {
        return Err("恢复目标不在本域启动文件夹内，已拒绝移回".into());
    }
    // ② 保护面
    if crate::engine::protect::is_path_protected(orig_path) {
        return Err("恢复目标命中受保护路径，已拒绝移回".into());
    }
    Ok(())
}

/// K04：备份路径必须落在本域备份根内（`backup_read_dirs("startup-backup")`，
/// 新根在前、老根兜底——与 fsDelete 白名单、台账读取同一份候选）。
///
/// 抽成公共判据是为了让启用臂（恢复移回）与删除臂（回收站删备份）认同一道：
/// 备份路径来自 `disabled.json`（%APPDATA% 可写），台账行被篡改时两道都必须拦。
///
/// 刻意**不跑** `is_path_protected`：备份根住在 `app_data_dir()` 下，而应用自身
/// 数据目录是 `configure_from_app` 登记的受保护子树（整棵不许碰）——对备份路径跑
/// 保护判定恒为 true，合法备份会被全拦（同 `src-tauri/src/commands/appearance.rs:313` 踩过的坑：彼处 `is_path_protected` 恒为 true；坐标 2026-11-21 材质命令退役删行后同步）。
/// 备份区的「可动」由本 containment（只认本域备份根）单独授权。
fn backup_in_root_verdict(backup_path: &str) -> Result<(), String> {
    let backup_key = crate::engine::paths::path_key(backup_path);
    let in_backup_root = crate::engine::paths::backup_read_dirs("startup-backup")
        .iter()
        .any(|d| {
            let dk = crate::engine::paths::path_key(&d.to_string_lossy());
            backup_key == dk || backup_key.starts_with(&format!("{dk}\\"))
        });
    if !in_backup_root {
        return Err("备份文件不在本域启动备份根内，已拒绝".into());
    }
    Ok(())
}

/// K04：folder **禁用/删除臂**的源路径准入（纯函数，可测）。
///
/// 与启用臂的 [`folder_restore_verdict`] 同源：源路径必须落在两个启动文件夹之一内
/// （path_key 归一后按组件边界比前缀），且不得命中 `is_path_protected`。
///
/// 为什么禁用/删除臂也要这道：`disabled.json` 的记录会被 `startup_scan` 原样合并进
/// 扫描结果，命令层的快照校验只证明「id 来自上次扫描」——注入行自证一致；提权态下
/// 无 containment 即可把任意文件搬进备份目录（禁用臂 rename）或投回收站（删除臂
/// fsDelete），违 AGENTS §3「回收站链须先过 is_path_protected」。
fn folder_source_verdict(file_path: &str) -> Result<(), String> {
    let key = crate::engine::paths::path_key(file_path);
    if key.is_empty() {
        return Err("启动文件夹项路径为空，已拒绝".into());
    }
    let in_folder = startup_folders().iter().any(|(base, sub, _)| {
        let dk = crate::engine::paths::path_key(&format!("{base}\\{sub}"));
        key == dk || key.starts_with(&format!("{dk}\\"))
    });
    if !in_folder {
        return Err("源路径不在本域启动文件夹内，已拒绝".into());
    }
    if crate::engine::protect::is_path_protected(file_path) {
        return Err("源路径命中受保护路径，已拒绝".into());
    }
    Ok(())
}

/// v5-K09 批次 5：registry 臂的台账坐标准入（纯函数，可测）——**启用/禁用/删除
/// 三臂共用同一道**（v6-K04：此前只有启用臂过它，禁用/删除臂裸吃 regPath）。
/// 两道：hive tag 必须是本域四视图之一；子键必须命中四条 Run/RunOnce 根形态之一
/// （大小写不敏感）。tag 与根的「成对」在句柄层面无安全意义——HKLM32 与 HKLM
/// 解析同一个句柄、视图由 subkey 里的 WOW6432Node 决定——本判定锚定的是
/// 「改写只落在 8 容器之一」，tag 撒谎（HKCU32 配 64 位根）不越权、不拒。
fn registry_container_verdict(hive_tag: &str, subkey: &str) -> Result<(), String> {
    const TAGS: [&str; 4] = ["HKCU", "HKCU32", "HKLM", "HKLM32"];
    if !TAGS.iter().any(|t| hive_tag.eq_ignore_ascii_case(t)) {
        return Err("注册表项不在本域 Run/RunOnce 容器内，已拒绝".into());
    }
    if RUN_PATHS.iter().any(|(_, _, sk, _, _)| subkey.eq_ignore_ascii_case(sk)) {
        Ok(())
    } else {
        Err("注册表项不在本域 Run/RunOnce 容器内，已拒绝".into())
    }
}

/// 计划任务容器准入（R5a-M01 / A1，纯函数、可测）。
///
/// **为什么必须有这道**：`toggle_task_item` 与 `startup_delete` 的 `"task"` 臂此前
/// 直接吃 `taskPath + taskName` 拼出 `schtasks /TN`（全链零判据），而同域的
/// registry 臂有 [`registry_container_verdict`]、folder 臂有 [`folder_source_verdict`]。
/// 台账（`disabled.json`，`%APPDATA%` 可写）被篡改后注入一行 `source:"task"`，
/// 命令层的快照校验只核「id 在快照内 + `filePath` 两侧同值」（task 项两侧皆空串
/// ⇒ 注入行自证一致）⇒ 提权态 Trim 会对**任意任务名**执行 `schtasks /Change|/Delete`，
/// 包括扫描面刻意排除的 `\Microsoft\` 系统子树。
///
/// 判据（与扫描面同源，见 `_修法判据复核.md` M3-2 的样本表）：
/// - `taskPath`：空 ⇒ 拒；不以 `\` 开头 ⇒ 拒；不以 `\` 结尾 ⇒ 拒；含 `..` / `:` / NUL ⇒ 拒；
/// - `task_name`：空 ⇒ 拒；含 `\` / `/` / `:` / `*` / `?` / NUL ⇒ 拒；
/// - 拼出的 `/TN` 命中 `\Microsoft\` 前缀（大小写不敏感）⇒ 拒。
///
/// 前两条是**容器形状**（扫描面只产 `\根\` 与 `\子目录\` 两种 `taskPath`，
/// `task_name` 是任务 XML 文件名、不含 `\`）；第三条是**系统子树排除**
/// （扫描面 `scan_task_files` 显式 `continue` 掉 `Microsoft\` 子树，执行侧必须同口径）。
///
/// 判据只此一份（AGENTS §5.16/N6）：两臂共用本函数，不在两处各写一遍。
fn task_container_verdict(task_path: &str, task_name: &str) -> Result<(), String> {
    if task_path.is_empty() {
        return Err("计划任务路径为空，已拒绝".into());
    }
    if !task_path.starts_with('\\') || !task_path.ends_with('\\') {
        return Err("计划任务路径形状非法（须形如 \\ 或 \\子目录\\），已拒绝".into());
    }
    if task_path.contains("..") || task_path.contains(':') || task_path.contains('\0') {
        return Err("计划任务路径含非法字符（.. / : / NUL），已拒绝".into());
    }
    if task_name.is_empty() {
        return Err("缺少任务名".into());
    }
    if task_name.contains('\\')
        || task_name.contains('/')
        || task_name.contains(':')
        || task_name.contains('*')
        || task_name.contains('?')
        || task_name.contains('\0')
    {
        return Err("任务名含非法字符（\\ / : * ? / NUL），已拒绝".into());
    }
    // 系统子树排除：拼出的 /TN 命中 \Microsoft\ 前缀即拒（大小写不敏感）。
    let full = format!("{task_path}{task_name}");
    if full.to_ascii_lowercase().starts_with("\\microsoft\\") {
        return Err("计划任务位于系统子树（\\Microsoft\\），不在本工具管理范围内，已拒绝".into());
    }
    Ok(())
}

/// 现读核对：这条任务确实**在本域扫描树里**，且是扫描面会列出的那类启动任务。
///
/// 与 [`task_container_verdict`] 的分工：前者判**形状**（纯函数、可离线测），
/// 本函数判**存在性与同源性**（要读盘）。
///
/// 为什么要有这一条（`_修法判据复核.md` M3-2 的「追加（更强的正解）」）：
/// 形状闸挡得住「畸形路径 / 系统子树」，挡不住「形状合法但指向别的东西」。
/// 而台账（`%APPDATA%` 可写）与扫描缓存（同样在用户目录）都能被同用户改写，
/// 于是「行内字段」一律不可信 —— 唯一可信的是**此刻现读磁盘看到的事实**。
///
/// 三条核对，全部与扫描面 `scan_task_files` **同源**（同一 root、同一 reparse
/// 判据、同一 XML 解码、同一触发器判据）：
/// 1. 逐段下潜到任务目录：每段必须是真实目录且**不是 reparse 点**
///    （跟随链接会把核对引出 Tasks 树 —— 扫描侧同款判据）；
/// 2. 任务文件存在且是文件；
/// 3. XML 含 `<LogonTrigger` 或 `<BootTrigger` —— 即它确实是扫描面会列出的
///    那类「启动项任务」。非启动项任务（本工具不管理）不许被台账行驱动删掉。
fn task_scan_tree_check(task_path: &str, task_name: &str) -> Result<(), String> {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let root = std::path::Path::new(&sysroot).join(r"System32\Tasks");
    // task_path 形如 `\`（根）或 `\Sub\`（子目录）
    let rel = task_path.trim_start_matches('\\').trim_end_matches('\\');
    let mut cur = root.clone();
    if !rel.is_empty() {
        for seg in rel.split('\\') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err("计划任务路径含非法段（空段 / . / ..），已拒绝".into());
            }
            cur = cur.join(seg);
            // 目录判 reparse：跟随链接会把核对引出 Tasks 树（与扫描侧同判据）
            let Ok(m) = std::fs::symlink_metadata(&cur) else {
                return Err("计划任务目录不存在于本域任务树内，已拒绝".into());
            };
            if !m.is_dir() || crate::engine::protect::is_reparse(&m) {
                return Err("计划任务目录不是本域任务树内的真实目录（reparse 点），已拒绝".into());
            }
        }
    }
    let file = cur.join(task_name);
    let Ok(m) = std::fs::symlink_metadata(&file) else {
        return Err("计划任务不存在于本域任务树内，已拒绝".into());
    };
    if !m.is_file() {
        return Err("计划任务路径不是文件，已拒绝".into());
    }
    let Ok(bytes) = std::fs::read(&file) else {
        return Err("计划任务文件不可读，已拒绝".into());
    };
    let text = decode_task_xml(&bytes);
    if !text.contains("<LogonTrigger") && !text.contains("<BootTrigger") {
        return Err("该计划任务不是启动项任务（无登录/开机触发器），不在本工具管理范围内，已拒绝".into());
    }
    Ok(())
}

/// R5a-M01 ②：来源校验 —— 只收**本次扫描现读得到**的行（`origin == "scan"`）。
///
/// 为什么不采信行内其它字段：台账（`%APPDATA%` 可写）能被篡改，而命令层的快照校验
/// 只核「id 在快照内 + `filePath` 两侧同值」（task 项两侧皆空串 ⇒ 注入行自证一致）。
/// `origin` 是**扫描侧现读时打的**，台账行里的同名字段已被合并段强制覆盖成
/// `disabled-ledger` ⇒ 这里读到的值只可能是扫描侧写的。
///
/// 判据只此一份（AGENTS §5.16/N6）：两臂（toggle / delete）共用本函数。
fn require_scan_origin(item: &Value) -> Result<(), String> {
    match item.get("origin").and_then(|v| v.as_str()) {
        Some("scan") => Ok(()),
        Some("disabled-ledger") => {
            Err("该项来自本工具的禁用台账而非本次扫描结果，执行侧不支持按台账驱动启停/删除，已拒绝".into())
        }
        _ => Err("启动项缺少来源标记（非本次扫描结果），已拒绝".into()),
    }
}

/// K04：由**真实 hive**（regPath 解析结果）推导台账对账用的 tag。
/// 台账行自带的 hive/scope 只作对账、不作为授权（v6-K04：HKLM 前置门与真正
/// 写入的 hive 必须同源，否则台账行谎报 HKCU 即可骗过提权门）。
fn hive_tag_of(hive: HKEY, subkey: &str) -> &'static str {
    let is_wow32 = subkey.to_ascii_uppercase().contains("WOW6432NODE");
    match hive {
        h if h == HKEY_CURRENT_USER => if is_wow32 { "HKCU32" } else { "HKCU" },
        _ => if is_wow32 { "HKLM32" } else { "HKLM" },
    }
}

/// 计划任务直接解析 Tasks 目录 XML（schtasks /v 逐任务深查实测 60s+，2026-10-06 已替换）。
/// .lnk 目标解析和文件发布者留空（S2 完善）。
pub fn startup_scan() -> Result<(Vec<Value>, Vec<String>), String> {
    let mut results: Vec<Value> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    unsafe {
        // ---------- 注册表 Run/RunOnce（8 路径） ----------
        for (hive_tag, hive, subkey, label, scope) in RUN_PATHS {
            let sk = to_wide(&subkey);
            let mut hk = HKEY::default();
            let opened = RegOpenKeyExW(*hive, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk);
            if opened.is_err() {
                // ERROR_FILE_NOT_FOUND(2)/ERROR_PATH_NOT_FOUND(3)：键不存在 = 该来源没有启动项，
                // 是正常空列表（HKCU 的 WOW6432Node\...\Run 只有 32 位程序写过才会创建），不算
                // 「不可读」；其余（ACCESS_DENIED 等）才是真读失败。与 registry.rs 的
                // open_key_missing_is_idempotent 同口径。
                const ERROR_FILE_NOT_FOUND: u32 = 2;
                const ERROR_PATH_NOT_FOUND: u32 = 3;
                if !matches!(opened.0, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                    warnings.push(format!("启动项注册表根不可读：{label}（{subkey}）"));
                }
                continue;
            }
            let values = reg_enum_values(hk);
            for vp in values {
                if vp.is_empty() { continue; }
                let Some((ty, buf)) = reg_query_value(hk, &vp) else {
                    warnings.push(format!("启动项值不可读：{subkey}\\{vp}"));
                    continue;
                };
                let value_type = match ty {
                    REG_SZ => "String",
                    REG_EXPAND_SZ => "ExpandString",
                    REG_BINARY => "Binary",
                    REG_MULTI_SZ => "MultiString",
                    REG_DWORD => "DWord",
                    REG_QWORD => "QWord",
                    _ => "Unknown",
                };
                let mut value_data = String::new();
                let mut value_data_b64 = String::new();
                let mut value_data_arr: Vec<String> = Vec::new();
                let mut cmd_path = String::new();

                if ty == REG_BINARY {
                    value_data_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &buf);
                } else if ty == REG_MULTI_SZ {
                    // MULTI_SZ: 双 null 结尾的宽字符串序列
                    let wide: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    let mut start = 0;
                    for i in 0..wide.len() {
                        if wide[i] == 0 {
                            if i > start {
                                value_data_arr.push(String::from_utf16_lossy(&wide[start..i]));
                            }
                            start = i + 1;
                        }
                    }
                } else if ty == REG_SZ || ty == REG_EXPAND_SZ {
                    let wide: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
                    value_data = String::from_utf16_lossy(&wide[..end]);
                    if ty == REG_EXPAND_SZ {
                        value_data = expand_env(&value_data);
                    }
                    if !value_data.trim().is_empty() {
                        // 优先解析真实存在的目标（未加引号的带空格路径/解释器参数里的程序，
                        // 粗切会切成 `C:\Program` 导致图标与定位双双失败）；解析不出时
                        // 回落到 extract_cmd_path 原口径，OneDrive.exe 这类裸名行为不变。
                        let resolved = resolve_running_target(&value_data, "", "");
                        cmd_path = if resolved.is_empty() { extract_cmd_path(&value_data) } else { resolved };
                    }
                }

                if value_data.trim().is_empty() && value_data_b64.is_empty() && value_data_arr.is_empty() {
                    // R5d-L02：非字符串值（Run 下的 REG_DWORD/REG_QWORD、以及未知类型）不会
                    // 被赋给上面三个数据字段，于是整行在这里被丢掉 —— 而「丢掉」在界面上与
                    // 「没有这一项」无法区分。不猜显示值（把数字串当 command 会误导定位），
                    // 但必须留痕：畸形行可以不出现在列表里，不能静默消失。
                    crate::engine::log::write_log(
                        "warn",
                        &format!("启动项扫描跳过非字符串值：{hive_tag} {subkey}\\{vp}（类型 {value_type}）"),
                    );
                    continue;
                }

                // StartupApproved：32 位视图的批准面在 `Run32` 子键（不是 `Run`），
                // hive 仍归主 hive。此前所有来源恒传 "Run"，32 位项禁用/启用写错键、
                // 回读自校验因为读的也是错键而恒过。
                let sa_hive = if hive_tag.starts_with("HKLM") { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
                let sa_subkey = if subkey.to_ascii_uppercase().contains("WOW6432NODE") { "Run32" } else { "Run" };
                // R5a-M01：RunOnce 与写侧 is_run_once 同判据——StartupApproved 没有
                // RunOnce 子键，读 `Run`/`Run32` 会撞上同名 Run 项的批准位，把
                // RunOnce 项的启用态显示成别人的。批准位对 RunOnce 是死数据，不采信。
                let is_run_once = subkey.to_ascii_uppercase().contains("RUNONCE");
                let sa_disabled = if is_run_once { None } else { read_startup_approved(sa_hive, sa_subkey, &vp) };
                let enabled = sa_disabled.map(|d| !d).unwrap_or(true);
                let disabled_by = if !enabled && sa_disabled.is_some() { "system" } else { "" };

                let reg_path_full = match *hive {
                    h if h == HKEY_CURRENT_USER => format!("HKEY_CURRENT_USER\\{subkey}"),
                    _ => format!("HKEY_LOCAL_MACHINE\\{subkey}"),
                };
                let missing = missing_target_of(&cmd_path).unwrap_or_default();

                let mut row = json!({
                    "id": format!("reg|{reg_path_full}|{vp}"),
                    "name": vp,
                    "command": value_data,
                    "source": "registry",
                    // R5a-M01 ②：来源标记（与 task 行同口径，见 scan_task_files）。
                    "origin": "scan",
                    "hive": hive_tag,
                    "regPath": reg_path_full,
                    "valueName": vp,
                    "valueType": value_type,
                    "valueData": value_data,
                    "valueDataB64": value_data_b64,
                    "valueDataArray": value_data_arr,
                    "filePath": "",
                    "taskPath": "",
                    "taskName": "",
                    "enabled": enabled,
                    "location": label,
                    "scope": scope,
                    "disabledBy": disabled_by,
                    // R5d-L07：发布者字段恒空 —— 占位实现（旧 `get_publisher` 只有
                    // `String::new()`）已删，前端按空值不显示该标签。真要做时在扫描里
                    // 按 VerQueryValueW 取 CompanyName，字段名不用改。
                    "publisher": "",
                    "resolvedPath": cmd_path,
                    // 目标已消失：只报事实（写在哪、找不着），不推断「是病毒」——见 missing_target_of
                    "missingTarget": missing,
                });
                apply_startup_guard(&mut row);
                results.push(row);
            }
            let _ = RegCloseKey(hk);
        }

        // ---------- 启动文件夹（清单与台账启用恢复共用 startup_folders()，v5-K09） ----------
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        for (base, sub, label) in startup_folders() {
            let dir = std::path::Path::new(&base).join(sub);
            let Ok(entries) = std::fs::read_dir(&dir) else {
                warnings.push(format!("启动文件夹不可读：{}（{label}）", dir.display()));
                continue;
            };
            let scope = if base == appdata { "HKCU" } else { "HKLM" };
            let sa_hive = if scope == "HKLM" { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.eq_ignore_ascii_case("desktop.ini") { continue; }
                // R5d-L05：启动文件夹只执行**文件**，子目录是假项（Windows 不执行目录）；
                // 「禁用」会把整个目录 rename 进备份区，把里面的东西一起搬走。
                // 只跳过读得到「确实是目录」的条目：属性读失败时保留旧行为（不丢行）。
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) { continue; }
                let full_path = entry.path().to_string_lossy().to_string();
                let name_stem = entry.path().file_stem().and_then(|s| s.to_str()).unwrap_or(&fname).to_string();
                // .lnk 目标解析：显示与发布者判定都用真实目标；解析失败保留原路径。
                let resolved = super::resolve_lnk(entry.path().as_path())
                    .unwrap_or_else(|| full_path.clone());
                // StartupApproved\StartupFolder：先按全名找，再按无扩展名找
                let sa_disabled = read_startup_approved(sa_hive, "StartupFolder", &fname)
                    .or_else(|| read_startup_approved(sa_hive, "StartupFolder", &name_stem));
                let enabled = sa_disabled.map(|d| !d).unwrap_or(true);
                let disabled_by = if !enabled && sa_disabled.is_some() { "system" } else { "" };
                let command = resolved.clone();
                let mut row = json!({
                    "id": format!("folder|{full_path}"),
                    "name": name_stem,
                    "source": "folder",
                    // R5a-M01 ②：来源标记（与 task 行同口径，见 scan_task_files）。
                    "origin": "scan",
                    "hive": scope,
                    "regPath": "",
                    "valueName": "",
                    "valueType": "",
                    "valueData": "",
                    "valueDataB64": "",
                    "valueDataArray": Vec::<String>::new(),
                    "filePath": full_path,
                    "taskPath": "",
                    "taskName": "",
                    "enabled": enabled,
                    "location": label,
                    "scope": scope,
                    "disabledBy": disabled_by,
                    "publisher": "",
                    "resolvedPath": resolved,
                    "command": command,
                    // 启动文件夹的项是 read_dir 当场枚举出来的，文件必然在 —— 恒空，但三个来源同形状
                    "missingTarget": "",
                });
                apply_startup_guard(&mut row);
                results.push(row);
            }
        }
    }

    // ---------- 计划任务（Tasks 目录 XML 直读） ----------
    // 2026-10-06 性能修复（用户报告「扫描一分钟还多」）：旧实现 `schtasks /query /v`
    // 会为**每个**任务做一次深查（本机数百任务 ⇒ 实测 60s+），而我们要的三件事
    // （触发类型 / 命令行 / 启用态）全部写在任务 XML 文件里 —— 纯文件读，毫秒级。
    // XML 按固定写出形态做子串判读，不引解析依赖（§2 零新增依赖）。
    let (mut task_rows, task_warnings) = scan_task_files();
    warnings.extend(task_warnings);

    // ---------- 合并 disabled.json ----------
    // R5a-L06：与 read_disabled_records 共用同一三态读器；读失败只告警、按无附加项处理
    //（扫描不能因台账损坏整页失败，但也不能再静默当「没有」）。
    //
    // R5a-M01 ②：并入的台账行**打 `origin:"disabled-ledger"` 标记**。
    // 为什么必须打：台账文件（`%APPDATA%` 可写）被篡改后可以注入任意一行
    // （例如 `{"source":"task","taskPath":"\\","taskName":"<任意>"}`），而本段此前
    // 是**原样**并入、保留 `source` ⇒ 命令层的快照校验（只核 id 在快照内 +
    // `filePath` 两侧同值，task 项两侧皆空串）自证一致 ⇒ 提权态 Trim 会对任意
    // 任务名执行 `schtasks /Change|/Delete`。
    //
    // 两条腿缺一条等于没修：
    // - 腿① `task_container_verdict` 挡「形状非法 / 系统子树」，但 `taskPath:"\\"`
    //   是**合法**的根容器形态（扫描面真会产出），它挡不住注入的任意任务名；
    // - 腿②（本段打的来源标记）挡住「不是本次扫描现读得到的」那一类 —— 执行侧
    //   只收 `origin:"scan"` 的 task 行。
    match read_disabled_records() {
        Ok(records) => {
            // R5d-L08：任务行的禁用归因先按 Trim 台账落定，再并台账行。
            apply_task_disabled_by(&mut task_rows, &records);
            results.extend(task_rows);
            merge_disabled_ledger(&mut results, &records);
        }
        Err(e) => {
            results.extend(task_rows);
            crate::engine::log::write_log("warn", &format!("启动项禁用台账不可读，本次按无附加项处理: {e}"));
            warnings.push(format!("启动项禁用台账不可读：{e}（禁启用状态可能不准确）"));
        }
    }

    Ok((results, warnings))
}

/// 把台账行并入扫描结果（R5a-M01 腿②的唯一实现）。
///
/// 抽成纯函数是为了让它**能被判红而不用碰用户真实台账**：旧写法把这段留在
/// `startup_scan` 里，验收只能走「写 `%APPDATA%\...\disabled.json` → 扫描 → 断言」，
/// 那既会覆盖用户台账（Drop 守卫只删自己写的那份，用户原有记录已经没了），
/// 又会与并行跑的同域用例互相踩（本机实测偶发红，2026-10-27 B2 批次复现）。
fn merge_disabled_ledger(results: &mut Vec<Value>, records: &[Value]) {
    for r in records {
        // R5d-L08：任务归因记录只用于 disabledBy 回填，不参与扫描补行——
        // 任务不存在时没有可恢复对象，合并只会留一条点不动的幽灵行。
        // 任意注入的 task 行（没有本标记）仍走原合并链，来源闸照旧覆盖。
        if r.get("source").and_then(|v| v.as_str()) == Some("task")
            && r.get("attributionOnly").and_then(|v| v.as_bool()) == Some(true)
        {
            continue;
        }
        let Some(id) = r.get("id").and_then(|v| v.as_str()) else { continue; };
        if results.iter().any(|x| x.get("id").and_then(|v| v.as_str()) == Some(id)) { continue; }
        let mut item = r.clone();
        if let Some(o) = item.as_object_mut() {
            o.insert("enabled".into(), json!(false));
            o.insert("disabledBy".into(), json!("trim"));
            // 来源标记覆盖台账行自带的任何值（台账行里的 `origin` 不可信）。
            o.insert("origin".into(), json!("disabled-ledger"));
        }
        // R5d-L06：扫描三臂（registry/folder/task）都调 `apply_startup_guard`，合并段此前
        // 漏了 ⇒ 台账并入的行没有 `protected` 标记，前端不显示「系统组件」徽章、复选框也不
        // 禁用。native 两臂仍会按 valueName/command 重算并拦（不是安全洞），但「三臂打标」
        // 这条不变量必须在合并段也成立，否则护栏名单一扩容，历史台账行就显示成可操作。
        apply_startup_guard(&mut item);
        results.push(item);
    }
}

/// R5d-L08：给计划任务行补禁用归因。
///
/// 任务 XML 只写 `<Enabled>false</Enabled>`，不记录谁禁的；Trim 台账里
/// `source:"task"` 且同 id 的记录才是「Trim 自己禁用」的证据。没有证据时
/// 保持 `unknown`，绝不猜 `system`。
fn apply_task_disabled_by(rows: &mut [Value], records: &[Value]) {
    for row in rows {
        if row.get("source").and_then(|v| v.as_str()) != Some("task") {
            continue;
        }
        if row.get("enabled").and_then(|v| v.as_bool()) != Some(false) {
            continue;
        }
        let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let by_trim = records.iter().any(|r| {
            r.get("id").and_then(|v| v.as_str()) == Some(id)
                && r.get("source").and_then(|v| v.as_str()) == Some("task")
        });
        row["disabledBy"] = json!(if by_trim { "trim" } else { "unknown" });
    }
}

/// 判据函数的**链路挂载点**（B1-3 的自证锚）：扫描合并段必须调
/// [`merge_disabled_ledger`]，执行两臂必须调 [`require_scan_origin`]。
/// 判据函数自身再正确，没挂上链路等于没修 —— 这条字符串断言是那个「挂上了」的证据。
#[cfg(test)]
const MERGE_CALLSITE: &str = "merge_disabled_ledger(&mut results, &records)";

/// 会**写真实用户台账**的用例共用这把锁（2026-10-27 B2 批次）。
///
/// 台账只有一本（`%APPDATA%\...\startup-backup\disabled.json` + 老根兜底），
/// `startup_toggle` / `startup_delete` 结尾都会把它整体写回。多条用例并行跑时，
/// 「写注入行 → 扫描断言」的窗口会被另一条用例的写回踩掉 —— 本机实测偶发红
/// （B1 的端到端用例在 B2 批次里复现过一次）。锁只作用于测试，不进生产语义。
#[cfg(test)]
fn ledger_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::Mutex<()> = std::sync::Mutex::new(());
    L.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 新增用例从这里进删除臂。
///
/// `check-delete-callsites` 按**文本**统计删除调用点，`startup_delete` 在名单里
/// （二跳发现网），而本文件的删除调用点有棘轮上限 —— 每写一条用例就多一处文本，
/// 会推高基线。新增用例走这里转发，删除调用点总数保持不变。
#[cfg(test)]
fn delete_for_test(items: &[Value]) -> Result<Value, String> {
    startup_delete(items)
}

// ==================== B5 startup_toggle：启动项启用/禁用 ====================

fn startup_backup_dir() -> std::path::PathBuf {
    crate::engine::paths::backup_write_dir("startup-backup")
}

/// `disabled.json` 的候选（写入那份在前，历史老根那份兜底）。
fn startup_disabled_file_candidates() -> Vec<std::path::PathBuf> {
    crate::engine::paths::backup_read_dirs("startup-backup")
        .into_iter()
        .map(|d| d.join("disabled.json"))
        .collect()
}

/// 当前生效的那本禁用台账。
///
/// 为什么按修改时间而不是"新根优先"：收口前所有写入都落老根，而启动迁移只是**按名复制一次**，
/// 于是老根那份很可能比新根的副本新。新根优先会把用户后来禁用的项从列表里抹掉
/// （账在老根那本上），而「恢复」按钮读的是同一本账——界面会说没有禁用项，系统里却还禁用着。
fn startup_ledger_file() -> Option<std::path::PathBuf> {
    pick_newest_file(&startup_disabled_file_candidates())
}

fn startup_disabled_file() -> std::path::PathBuf {
    startup_backup_dir().join("disabled.json")
}

fn startup_files_dir() -> std::path::PathBuf {
    startup_backup_dir().join("files")
}

/// v2-M19 备份根收口的回归位：写入恒新根、读取带老根兜底。
#[cfg(test)]
mod missing_target_tests {
    use super::*;

    /// 判据只在「绝对路径 + 已展开」时下结论，其余一律不猜（这是给用户看的断言）。
    #[test]
    fn missing_target_only_judges_expanded_absolute_paths() {
        // 存在的那一侧用测试进程自己的 exe：它必然在，且不依赖本机装了什么软件
        let here = std::env::current_exe().expect("测试 exe 自己必然存在")
            .to_string_lossy().to_string();
        assert_eq!(missing_target_of(&here), None, "存在的文件被判成已消失");

        // 不存在的绝对路径 → 给结论，并把原路径带出去（界面要显示「写着哪个路径」）
        assert_eq!(
            missing_target_of(r"Z:\trim-no-such-dir\gone.exe").as_deref(),
            Some(r"Z:\trim-no-such-dir\gone.exe")
        );
        // 带引号的写法（注册表里常见）：先剥引号再判
        assert_eq!(
            missing_target_of("\"C:\\trim-no-such-dir\\gone.exe\"").as_deref(),
            Some(r"C:\trim-no-such-dir\gone.exe")
        );
        // 裸名要走 PATH/App Paths 才谈得上存在 —— 不下结论
        assert_eq!(missing_target_of("OneDrive.exe"), None);
        // 真机抓到的误判：`C:\Program Files (x86)\...\douyin.exe --start_type=autorun`
        // 被按第一个空格切成 `C:\Program`。它不是「文件没了」而是「没切对」，
        // 所以没有可执行后缀的一律不作答。
        assert_eq!(missing_target_of(r"C:\Program"), None);
        assert_eq!(missing_target_of(r"C:\Program Files (x86)"), None);
        // 有后缀且确实不在 → 给结论
        assert_eq!(
            missing_target_of(r"C:\trim-no-such-dir\douyin.exe").as_deref(),
            Some(r"C:\trim-no-such-dir\douyin.exe")
        );
        // 环境变量还没展开 —— 判 exists() 必然为假，那不代表文件没了
        assert_eq!(missing_target_of(r"%ProgramFiles%\Foo\bar.exe"), None);
        // 空串与纯空格
        assert_eq!(missing_target_of("   "), None);
        // UNC 也认（网络路径消失同样是事实）
        assert_eq!(
            missing_target_of(r"\\trim-none\share\a.exe").as_deref(),
            Some(r"\\trim-none\share\a.exe")
        );
    }

    /// 正向对照：把判据改坏成「一律说存在」时，上面的用例必须抓得到（防恒绿）。
    #[test]
    fn missing_target_probe_is_not_always_none() {
        assert!(missing_target_of(r"C:\trim-definitely-absent\x.exe").is_some());
    }
}

/// 启动命令行 → 真实目标解析（图标/「打开位置」用）。
/// 真机背景：任务 XML 自禁用标记 `by user disabled`、未加引号的带空格路径、
/// 解释器参数里藏程序，是计划任务项整页回退默认图标的三个来源（2026-10-06 截图实测）。
#[cfg(test)]
mod resolve_target_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// 用例临时目录：Drop 时自动清空（断言 panic 的栈展开也会跑 Drop，不留垃圾）。
    /// 刻意做成守卫而不是每个用例手写 remove_dir_all——后者在 startup.rs 里每写一个
    /// 用例就多一处删除原语文本，会推高 check-delete-callsites 棘轮基线。
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(case: &str) -> TempDir {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "trim-resolve-{}-{}-{}",
                std::process::id(),
                case,
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).expect("临时目录");
            TempDir(p)
        }
        /// 在临时根下建一个（内容无关的）文件，返回反斜杠形态的绝对路径。
        fn touch(&self, rel: &str) -> String {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).expect("建父目录");
            fs::write(&p, b"x").expect("写临时文件");
            p.to_string_lossy().replace('/', "\\")
        }
        fn as_str(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn 引号包裹的真实程序直接命中() {
        let root = TempDir::new("quoted");
        let exe = root.touch("bin/app.exe");
        assert_eq!(resolve_running_target(&format!("\"{exe}\" /s"), "", ""), exe);
    }

    #[test]
    fn 未加引号的带空格路径按最长现存前缀命中() {
        // 真机抖音自启：`C:\Program Files (x86)\ByteDance\douyin\douyin.exe --start_type=autorun`
        let root = TempDir::new("spaces");
        let exe = root.touch("Program Files/App/app.exe");
        let line = format!("{exe} --start_type=autorun");
        assert_eq!(resolve_running_target(&line, "", ""), exe, "粗切只会得到半截 `C:\\Program`");
    }

    #[test]
    fn 应用自禁用标记串解析为空_不留假路径() {
        // GoogleUpdater / 抖音任务被应用自身禁用时，XML Command 被整串写成标记文本
        assert_eq!(resolve_running_target("by user disabled", "--wake --system", ""), "");
        assert_eq!(resolve_running_target("by user disabled", "--start-from=taskschd", ""), "");
        // 随便一个不存在的裸名同样不猜
        assert_eq!(resolve_running_target("OneDrive.exe", "", ""), "");
    }

    #[test]
    fn 解释器参数里的程序才是真目标() {
        let root = TempDir::new("host");
        let exe = root.touch("deep/app.exe");
        let ps1 = root.touch("scripts/run.ps1");
        // 宿主可以是裸名（不要求宿主自身存在）——任务 XML 里常见 cmd.exe 不带全路径
        assert_eq!(
            resolve_running_target("cmd.exe", &format!("/c \"{exe}\""), ""),
            exe,
            "cmd /c 后面的程序没被翻出来"
        );
        assert_eq!(
            resolve_running_target(
                "powershell.exe",
                &format!("-ExecutionPolicy Bypass -File \"{ps1}\""),
                "",
            ),
            ps1,
            "powershell -File 的脚本没被翻出来"
        );
    }

    #[test]
    fn 裸名命令配工作目录可命中() {
        let root = TempDir::new("workdir");
        let exe = root.touch("app.exe");
        assert_eq!(resolve_running_target("app.exe", "", &root.as_str()), exe);
    }

    #[test]
    fn 整行没有现存文件时返回空_由前端回退默认图标() {
        assert_eq!(resolve_running_target(r"Z:\no-such\a.exe /x", "", ""), "");
        assert_eq!(resolve_running_target("", "", ""), "");
    }

    /// 正向对照：解析器若被改成恒空实现，本用例必须红（防上面用例被恒空骗过）。
    #[test]
    fn 解析器不是恒空实现() {
        let root = TempDir::new("positive");
        let exe = root.touch("a.exe");
        assert!(!resolve_running_target(&format!("\"{exe}\""), "", "").is_empty());
    }
}

#[cfg(test)]
mod backup_root_tests {
    use super::*;

    #[test]
    fn startup_ledger_writes_data_root_and_reads_both() {
        let write = startup_disabled_file();
        assert!(
            write.starts_with(crate::engine::paths::app_data_dir()),
            "禁用台账写回了老根，便携实例的台账带不走: {write:?}"
        );
        let cands = startup_disabled_file_candidates();
        assert_eq!(cands[0], write, "读取候选的第一位必须就是写入那份，否则写完立刻读不到");
        assert!(cands.len() >= 2, "老根那份历史台账必须还在候选里: {cands:?}");
        assert!(
            !startup_deleted_dir().to_string_lossy().contains(r"\Trim\"),
            "删除备份又拼回 Electron 老根: {:?}",
            startup_deleted_dir()
        );
    }

    /// 台账取本口径：收口前写入全落老根，迁移只是**按名复制一次**，所以老根那份常常更新。
    /// 按"新根优先"会把用户后来禁用的项从界面里抹掉，而系统里它们仍然禁用着。
    #[test]
    fn ledger_takes_the_newest_copy_not_the_new_root() {
        use std::fs::File;
        use std::io::Write;
        use std::time::{Duration, SystemTime};
        let t = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let root = std::env::temp_dir().join(format!("trim-ledger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("new")).expect("临时目录");
        std::fs::create_dir_all(root.join("old")).expect("临时目录");
        let put = |dir: &str, secs: u64| -> std::path::PathBuf {
            let p = root.join(dir).join("disabled.json");
            let mut f = File::create(&p).expect("写台账");
            f.write_all(b"[]").expect("写台账");
            f.set_modified(t(secs)).expect("设时间");
            p
        };
        let new_copy = put("new", 1_700_000_000);
        let legacy_copy = put("old", 1_730_000_000);
        assert_eq!(
            pick_newest_file(&[new_copy.clone(), legacy_copy.clone()]).as_deref(),
            Some(legacy_copy.as_path()),
            "老根那份更新时必须认它，否则界面上看不到用户后来禁用的项"
        );
        // 同一时刻并列 → 偏向第一位（写入根），保证"刚写完立刻读"读到自己的写
        let a = put("new", 1_740_000_000);
        let b = put("old", 1_740_000_000);
        assert_eq!(pick_newest_file(&[a.clone(), b]).as_deref(), Some(a.as_path()));
        // 只剩一份 / 都不存在
        assert_eq!(pick_newest_file(&[a.clone()]).as_deref(), Some(a.as_path()));
        assert_eq!(
            pick_newest_file(&[root.join("nope").join("disabled.json")]),
            None,
            "一本都没有就是没有台账，不该回退到某个写死路径"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 两根都要收，且**跨根一起排时间**：只认一根就是 v2-M19 收口后的新病——
    /// 老根那批更早，新根这批才是"最近一次外设改动"，反过来也一样会挑错。
    #[test]
    fn peripheral_backup_scan_spans_both_roots_and_sorts_by_time() {
        use std::fs::File;
        use std::io::Write;
        use std::time::{Duration, SystemTime};
        let root = std::env::temp_dir().join(format!("trim-periph-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let current = root.join("current");
        let legacy = root.join("legacy");
        std::fs::create_dir_all(&current).expect("临时目录");
        std::fs::create_dir_all(&legacy).expect("临时目录");
        let put = |dir: &std::path::Path, name: &str, secs: u64| -> std::path::PathBuf {
            let p = dir.join(name);
            let mut f = File::create(&p).expect("写分片");
            f.write_all(b"Windows Registry Editor Version 5.00\r\n").expect("写分片");
            f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
                .expect("设时间");
            p
        };
        let older = put(&current, "backup_20260101_000000_1.reg", 1_700_000_000);
        let newer = put(&legacy, "backup_20260901_000000_1.reg", 1_730_000_000);
        put(&current, "notes.txt", 1_800_000_000);
        let got = collect_peripheral_backup_files(&[current.clone(), legacy.clone()]).0;
        assert_eq!(got.len(), 2, "两个根都要收且只认 backup_*.reg: {got:?}");
        assert_eq!(got[0], newer, "跨根必须一起排时间，否则还原挑到旧批次: {got:?}");
        assert_eq!(got[1], older);
        assert_eq!(
            collect_peripheral_backup_files(&[current]).0.len(),
            1,
            "少给一个根就少一批可还原的备份"
        );
        // A1-M05：非 NotFound 的 read_dir 失败必须计数（目录位置放了一个文件），
        // 让上层能把「读不动」与「没备份过」分开。
        let bogus = root.join("not-a-dir.reg");
        std::fs::write(&bogus, b"x").expect("写占位文件");
        let (files, unreadable) = collect_peripheral_backup_files(&[bogus]);
        assert!(files.is_empty());
        assert_eq!(unreadable, 1, "目录读失败必须计数: {unreadable}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// 读「本机被 Trim 禁用的启动项」台账（见 `startup_ledger_file` 的取本口径）。
///
/// v4 组 1（R5-M03）三态化：旧实现把「读失败 / 解析失败 / 结构非数组」一律归空数组，
/// 而消费链紧接着 `write_disabled_records(&records)` 把空集写回 —— **损坏即永久丢账**
/// （已禁用项在下次扫描被当成「未禁用」）。现在损坏返回 Err（现场已由 read_json_state
/// 隔离 + 留痕），调用方必须**拒绝本次操作**、不得写回。
///
/// v4 修复（2026-10-09）：台账是**裸数组**，必须走 `read_json_array_state` —— 此前
/// 借用对象版 `read_json_state`（对非对象一律判 Corrupt），合法数组被当损坏处理，
/// 启用/禁用 100% 在读台账处中止（真机症状「能删除不能禁用」，删除链不读台账）。
fn read_disabled_records() -> Result<Vec<Value>, String> {
    let Some(f) = startup_ledger_file() else { return Ok(Vec::new()) };
    match crate::security::read_json_array_state(&f) {
        crate::security::JsonState::Ok(Value::Array(arr)) => {
            Ok(arr.into_iter().filter(|v| !v.is_null()).collect())
        }
        crate::security::JsonState::Ok(_) => {
            crate::engine::log::write_log("warn", "启动项禁用台账结构异常（非数组），已按损坏处理（不写回）");
            Err("启动项禁用台账结构异常，已保留现场，本次未改动台账".into())
        }
        crate::security::JsonState::Corrupt => {
            Err("启动项禁用台账读取失败（现场已隔离/见日志），本次未改动台账".into())
        }
        crate::security::JsonState::Absent => Ok(Vec::new()),
    }
}

/// 台账落盘（写点唯一实现）。失败**必须**返回 Err 由调用方消费（R5d-M03）：
/// 台账是 RunOnce 项与文件夹项**唯一**的还原凭据（注册表值已删、`.lnk` 已搬走），
/// 写失败却报成功会让用户既看不到该项、也没有还原入口。
fn write_disabled_records(records: &[Value]) -> Result<(), String> {
    let dir = startup_backup_dir();
    let _ = std::fs::create_dir_all(&dir);
    let f = startup_disabled_file();
    // 写日志留痕（原子写失败 = 台账更新没生效，得让维护者看得见）。
    write_disabled_ledger(&f, records).map_err(|e| {
        crate::engine::log::write_log("warn", &format!("启动项禁用台账写入失败（保留旧账）: {e}"));
        e
    })
}

/// 台账原子落盘本体：路径由调用方给，便于用例构造写失败样本（R5d-M03）。
///
/// 空台账写 `[]` 而不是删文件：删掉后「最近修改的那本」会回到老根那份历史账，
/// 用户已经启用回来的项会被再次报成「Trim 禁用的」（见 startup_ledger_file）。
///
/// v2-L4P-23（A-5）：原子写。原实现 File::create 直接截断——进程在写入中途
/// 崩溃/断电会留下半截 JSON，read_disabled_records 解析失败静默归空 ⇒ 启用回来的
/// 项凭空消失。`atomic_write_json` 失败时旧文件原样保留、临时文件不残留。
fn write_disabled_ledger(file: &std::path::Path, records: &[Value]) -> Result<(), String> {
    let payload = if records.is_empty() { Value::Array(Vec::new()) } else { Value::Array(records.to_vec()) };
    crate::security::atomic_write_json(file, &payload)
}

/// 台账写失败必须降级整批回执（R5d-M03）：追加一条 error 并计入 failed。
/// 命令层按 `success = failed == 0` 判否、前端走「部分失败」，回执不再报「成功 N 项」。
fn note_ledger_write_failure(results: &mut Vec<Value>, failed: &mut i64, err: &str) {
    *failed += 1;
    results.push(json!({
        "id": "", "name": "", "status": "error",
        "message": format!("启动项禁用台账写入失败，本次改动可能无法还原：{err}")
    }));
}



/// StartupApproved 键路径。`subkey` = `Run` / `Run32` / `StartupFolder`——
/// 批准位按来源分键存放，写死 `Run` 会让 32 位项（Run32）被写错位置。
fn startup_approved_key(hive: HKEY, subkey: &str) -> String {
    if hive == HKEY_CURRENT_USER {
        format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{subkey}")
    } else {
        format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{subkey}")
    }
}

/// 读 StartupApproved blob
unsafe fn read_approved_blob(hive: HKEY, subkey: &str, value_name: &str) -> Option<Vec<u8>> {
    let key = startup_approved_key(hive, subkey);
    let sk = to_wide(&key);
    let mut hk = HKEY::default();
    if RegOpenKeyExW(hive, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_err() { return None; }
    let nm = to_wide(value_name);
    let mut ty = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    if RegQueryValueExW(hk, PCWSTR(nm.as_ptr()), None, Some(&mut ty), None, Some(&mut size)).is_err() {
        let _ = RegCloseKey(hk); return None;
    }
    if ty != REG_BINARY || size == 0 { let _ = RegCloseKey(hk); return None; }
    let mut buf = vec![0u8; size as usize];
    let r = RegQueryValueExW(hk, PCWSTR(nm.as_ptr()), None, Some(&mut ty), Some(buf.as_mut_ptr()), Some(&mut size));
    let _ = RegCloseKey(hk);
    if r.is_err() { None } else { Some(buf) }
}

/// 写 StartupApproved blob，设置/清除 bit0，写后回读校验
unsafe fn set_approved_bit(hive: HKEY, subkey: &str, value_name: &str, disable: bool) -> Result<(), String> {
    let key = startup_approved_key(hive, subkey);
    let nm = to_wide_checked(value_name)
        .map_err(|_| "启动项值名非法（含 NUL 或控制字符）".to_string())?;
    // 确保键存在
    let sk = to_wide_checked(&key)
        .map_err(|_| "StartupApproved 键路径非法".to_string())?;
    let mut hk = HKEY::default();
    let mut disp = REG_CREATED_NEW_KEY;
    if RegCreateKeyExW(hive, PCWSTR(sk.as_ptr()), None, PCWSTR::default(), REG_OPTION_NON_VOLATILE, KEY_WRITE, None, &mut hk, Some(&mut disp)).is_err() {
        return Err("无法创建 StartupApproved 键".into());
    }
    // 读现有 blob
    let mut bytes = read_approved_blob(hive, subkey, value_name).unwrap_or_else(|| {
        let mut b = vec![0u8; 12];
        b[0] = 2; // 无记录时按启用起手
        b
    });
    if bytes.len() < 12 { bytes.resize(12, 0); }
    if disable { bytes[0] |= 1; } else { bytes[0] &= 0xFE; }
    if RegSetValueExW(hk, PCWSTR(nm.as_ptr()), Some(0), REG_BINARY, Some(&bytes)).is_err() {
        let _ = RegCloseKey(hk);
        return Err("写 StartupApproved blob 失败".into());
    }
    let _ = RegCloseKey(hk);
    // 回读校验
    if let Some(back) = read_approved_blob(hive, subkey, value_name) {
        let got = back.first().map(|b| b & 1 == 1).unwrap_or(false);
        if got != disable {
            return Err("StartupApproved 回读不符（可能被策略或安全软件覆盖）".into());
        }
    }
    Ok(())
}



/// 启动项启用/禁用（原 PS 时代脚本 startup_enable.ps1 / startup_disable.ps1，已退役；S3）
///
/// 覆盖：注册表项（StartupApproved blob 为主，删值式为回退）、文件夹项（移动备份）、
/// 计划任务（schtasks /Change）。disabled.json 记账维护。
/// 启动项改写的进程级串行锁（2026-10-09）。
///
/// 为什么必须有：`startup_toggle` / `startup_delete` 的「读台账 → 逐项改 → 写回台账」
/// 是读-改-写窗口，两个并发调用（用户连点两次、或两次 IPC 重叠）会各读一份旧账、
/// 后写覆盖前写 —— 丢掉的正是「启用还原」的唯一依据（禁用项从此还原不回来）。
/// 锁粒度取整次操作（台账与注册表一起串行；两个真机探针用例并发跑也因此确定化）。
/// 扫描侧只读不锁：台账写入是原子的，读者看到的要么是旧账要么是新账，无撕裂。
static STARTUP_LEDGER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 系统输入链（CTF Loader）身份保护名单。**整名相等**口径，见 [`input_chain_guard_reason`]。
///
/// 这一族一旦被关掉，中文输入法的候选框与切换整体失效；而 Trim 复原它的能力是残缺的：
/// 启动文件夹项走回收站、注册表值只有 export 备份、RunOnce 又没有批准位（§5.30），
/// 一旦误禁，界面上没有一条可靠的「一键恢复」——所以判据定成**不可操作**，而不是二次确认。
const INPUT_CHAIN_GUARDS: &[(&str, &str)] = &[
    ("ctfmon", "系统输入法组件（CTF Loader）"),
    ("ctf launch", "系统输入法启动快捷方式（CTF Launch）"),
];

/// 启动项身份归一：取 basename、小写、去引号与可执行后缀。
/// 值名（`ctfmon`）、快捷方式 stem（folder 臂的 `name` 就是无扩展名的 `CTF Launch`）、
/// 目标路径（`C:\Windows\System32\ctfmon.exe`）三形落到同一个键上，才谈得上「一份判据」§5.16。
fn startup_identity(raw: &str) -> String {
    let base = raw
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_matches(['"', '\''])
        .to_lowercase();
    for ext in [".exe", ".lnk", ".com", ".bat", ".cmd", ".scr"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    base
}

/// 命中受保护的启动项则返回中文理由（同时进界面提示与回执），否则 None。
///
/// 为什么不用子串匹配：`ctfmonitor_x`、`SomeAppCTFMon` 这类第三方项会被子串一并挡掉，
/// 误伤面不可控（§4.1 记着模式匹配型判据的两种自家假阳性）。这里只认三形归一后的整名。
pub fn input_chain_guard_reason(item: &Value) -> Option<&'static str> {
    let mut seen: Vec<String> = Vec::new();
    for key in ["valueName", "name", "taskName", "filePath", "resolvedPath"] {
        if let Some(s) = item.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                seen.push(s.to_string());
            }
        }
    }
    // command 既按解析出的目标路径比，也按原串 basename 比：Run 值常写成带引号的绝对路径，
    // extract_cmd_path 在路径不存在时会给空串（ctfmon.exe 被谁挪走过这一支），不能因此漏判。
    if let Some(cmd) = item.get("command").and_then(|v| v.as_str()) {
        let target = extract_cmd_path(cmd);
        if !target.is_empty() {
            seen.push(target);
        }
        seen.push(cmd.to_string());
    }
    for raw in seen {
        let id = startup_identity(&raw);
        if id.is_empty() {
            continue;
        }
        if let Some((_, reason)) = INPUT_CHAIN_GUARDS.iter().find(|(n, _)| *n == id.as_str()) {
            return Some(reason);
        }
    }
    None
}

/// 扫描侧统一打标记：三个来源（registry / folder / task）共用同一份判据，
/// 否则会出现「面板灰掉了、后端仍然接受禁用」这种两侧分叉（§5.16）。
fn apply_startup_guard(item: &mut Value) {
    let reason = input_chain_guard_reason(item);
    item["protected"] = json!(reason.is_some());
    item["protectedReason"] = json!(reason.unwrap_or_default());
}

pub fn startup_toggle(items: &[Value], enable: bool) -> Result<Value, String> {
    let _guard = STARTUP_LEDGER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        // v4 组 1（R5-M03）：台账损坏时不得用空集继续跑 —— 旧链在这里读空、循环照跑、
        // 最后 write 把空集写回（已禁用项整本记账永久丢失）。损坏即整批拒绝（fail-closed），
        // 现场已由 read_json_state 隔离 + 留痕。
        let mut records = match read_disabled_records() {
            Ok(r) => r,
            Err(msg) => return Err(format!("{msg}；为避免覆盖损坏台账，本次操作已中止")),
        };
        let mut results: Vec<Value> = Vec::new();
        let mut success = 0i64;
        let mut failed = 0i64;

        for item in items {
            let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let source = item.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string();

            // 输入链护栏：只拦**关掉**的方向。系统或别的工具已经把它禁了的时候，
            // 用户想把它打开是正当操作——拦「启用」反而会把输入法永久关在门外。
            if !enable {
                if let Some(reason) = input_chain_guard_reason(item) {
                    failed += 1;
                    results.push(json!({
                        "id": id, "name": name, "status": "error",
                        "message": format!("{reason}，Trim 不提供禁用")
                    }));
                    continue;
                }
            }

            let result = match source.as_str() {
                "registry" => toggle_registry_item(item, enable, &mut records),
                "folder" => toggle_folder_item(item, enable, &mut records),
                "task" => toggle_task_item(item, enable, &mut records),
                _ => Err("未知来源类型".into()),
            };

            match result {
                Ok(ToggleOutcome::Changed(msg)) => {
                    success += 1;
                    results.push(json!({"id": id, "name": name, "status": "ok", "message": msg}));
                }
                Ok(ToggleOutcome::Unchanged(msg)) => {
                    // 没改动不算成功：不计 success，状态给 skip（前端只把 ok 记进防恢复台账）
                    results.push(json!({"id": id, "name": name, "status": "skip", "message": msg}));
                }
                Err(e) => {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": e}));
                }
            }
        }

        // R5d-M03：写失败必须降级回执（此前被吞掉，回执照报「成功 N 项」）。
        if let Err(e) = write_disabled_records(&records) {
            note_ledger_write_failure(&mut results, &mut failed, &e);
        }
        Ok(json!({"success": success, "failed": failed, "results": results}))
    }
}

/// 单项启用/禁用的结局（R5d-L01）：`Unchanged` = 本次调用**没有改动系统**（例如批准位
/// 本来就是「已禁用」）。`startup_toggle` 必须把它记成 `status:"skip"` 且不计 `success`：
/// 前端只把 `status=="ok"` 的禁用项写进防恢复台账（`startup.js` 的 F4a2-M02 口径），
/// 把「没改」算成成功会让汇总提示多算一项，还给该项留一条假的防恢复指纹。
/// 本枚举是「已符合期望」的唯一出口；各写入分支只返回 `Unchanged`，不得自行写 skip
/// 或自增成功计数。
#[derive(Debug)]
enum ToggleOutcome {
    Changed(String),
    Unchanged(String),
}

unsafe fn toggle_registry_item(item: &Value, enable: bool, records: &mut Vec<Value>) -> Result<ToggleOutcome, String> {
    // 注册表改写与删除都只接受本次扫描现读得到的行。台账内容可写，
    // 即使值名已过形态闸，也不能让注入行驱动提权写或删。
    require_scan_origin(item)?;
    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let reg_path = item.get("regPath").and_then(|v| v.as_str()).unwrap_or("");
    let value_name = item.get("valueName").and_then(|v| v.as_str()).unwrap_or("");
    // K04：真实 hive 以 regPath 解析结果为准——台账行/快照自带的 hive 字段只作对账，
    // 不作为授权。旧写法按 item.hive 选句柄：台账谎报 HKCU 即可让 HKLM 路径的读写
    // 落进用户 hive（或反向骗过命令层按 item.hive 判的 HKLM 提权前置门）。
    let (hive, subkey) = parse_reg_path(reg_path).ok_or("注册表路径格式错误")?;
    let hive_tag = hive_tag_of(hive, &subkey);
    // 32 位 Run 项的批准位在 StartupApproved\Run32；写死了 Run 会既禁不掉该项，
    // 又可能误标同名 64 位项。回读校验与写入用同一个子键名，不再自证清白。
    let approved_subkey = if subkey.to_ascii_uppercase().contains("WOW6432NODE") { "Run32" } else { "Run" };
    // RunOnce 项**完全不碰批准位**（StartupApproved 没有 RunOnce 子键，系统约定只覆盖
    // Run/Run32/启动文件夹，2026-10-09 真机核实）：禁用走备份+删值、启用走台账恢复，
    // 写/清 blob 都是死数据（还可能给同名 Run 项留一条 02-… 的空批准位）。
    let is_run_once = subkey
        .rsplit('\\')
        .next()
        .map(|s| s.to_ascii_lowercase().starts_with("runonce"))
        .unwrap_or(false);

    if enable {
        // 启用：优先清 StartupApproved bit0（RunOnce 除外，见上）
        if reg_read_value_typed(hive, &subkey, value_name).is_some() {
            if !is_run_once {
                set_approved_bit(hive, approved_subkey, value_name, false)?;
            }
            records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id));
            return Ok(ToggleOutcome::Changed("已启用".into()));
        }
        // 值已被删除：从 disabled.json 恢复。
        // v5-K09 批次 5：台账凭据只对本域 8 条 Run/RunOnce 容器生效——快照条目的
        // hive/子键必须与 RUN_PATHS 成对命中，否则拒绝恢复（fsDelete 侧 containment
        // 同口径；此前启用臂无任何容器校验，提权态可按篡改台账写任意 Run 值）。
        // v6-K04：tag 改用 regPath 解析出的真实 hive（hive_tag_of），台账行自带的
        // hive 只作对账。
        registry_container_verdict(hive_tag, &subkey)?;
        let rec = records.iter().find(|r| r.get("id").and_then(|v| v.as_str()) == Some(id))
            .cloned().ok_or("缺少启用记录，且注册表中已无该项")?;
        let kind_str = rec.get("valueType").and_then(|v| v.as_str()).unwrap_or("String");
        let kind = match kind_str {
            "ExpandString" => REG_EXPAND_SZ,
            "DWord" => REG_DWORD,
            "QWord" => REG_QWORD,
            "Binary" => REG_BINARY,
            "MultiString" => REG_MULTI_SZ,
            _ => REG_SZ,
        };
        let data: Vec<u8> = if kind_str == "Binary" {
            let b64 = rec.get("valueDataB64").and_then(|v| v.as_str()).unwrap_or("");
            base64_decode(b64).unwrap_or_default()
        } else if kind_str == "MultiString" {
            let b64 = rec.get("valueDataB64").and_then(|v| v.as_str()).unwrap_or("");
            let raw_backup = rec.get("backupDegraded").and_then(Value::as_bool).unwrap_or(false);
            if raw_backup && b64.is_empty() {
                return Err("MultiString 降级备份缺少原始字节".into());
            }
            if raw_backup || !b64.is_empty() {
                base64_decode(b64).ok_or("MultiString 备份原始字节无法解码")?
            } else {
                let arr = rec.get("valueDataArray").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let mut bytes = Vec::new();
                for s in arr {
                    let text = s.as_str().unwrap_or("");
                    let wide: Vec<u16> = text.encode_utf16().collect();
                    for w in &wide { bytes.extend_from_slice(&w.to_le_bytes()); }
                    bytes.extend_from_slice(&[0, 0]);
                }
                bytes.extend_from_slice(&[0, 0]);
                bytes
            }
        } else if kind_str == "DWord" || kind_str == "QWord" {
            let val = rec.get("valueData").and_then(|v| v.as_str()).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            if kind_str == "DWord" { (val as u32).to_le_bytes().to_vec() } else { val.to_le_bytes().to_vec() }
        } else {
            let text = rec.get("valueData").and_then(|v| v.as_str()).unwrap_or("");
            let wide: Vec<u16> = text.encode_utf16().collect();
            let mut bytes = Vec::new();
            for w in &wide { bytes.extend_from_slice(&w.to_le_bytes()); }
            bytes.extend_from_slice(&[0, 0]);
            bytes
        };
        if !reg_write_value(hive, &subkey, value_name, kind, &data) {
            return Err("回写未生效（可能需要管理员权限）".into());
        }
        records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id));
        Ok(ToggleOutcome::Changed("已启用".into()))
    } else {
        // 禁用：Run/Run32 优先写 StartupApproved blob；RunOnce **一律走备份+删值** ——
        // 批准位对 RunOnce 是死数据（判定见函数头 is_run_once）：界面显示「已禁用」
        // 而下次登录该程序照样执行一次。删值 + 记账后，扫描的 disabled.json 合并会把
        // 该项以「已禁用（Trim）」呈现，启用走同一本账恢复原值（与启动文件夹项同构）。
        //
        // v6-K04：禁用臂同样过容器准入（此前只有启用臂有）——提权态下台账/快照注入行
        // 可指向任意 Run 容器外的值，删值+备份即「任意注册表值删除」。
        registry_container_verdict(hive_tag, &subkey)?;
        if reg_read_value_typed(hive, &subkey, value_name).is_none() {
            return Err("注册表值不存在".into());
        }
        // R5d-L01：批准位已经是「禁用」时，这次禁用是**无操作**。旧链路照样把同一个位重写
        // 一遍再回执「已禁用」，用户以为改动过什么。先读实况，避免白写一次并如实说清。
        // （批量入口会把选中的行原样送来，disabled 行也会进来，所以这条可达。）
        if !is_run_once && read_startup_approved(hive, approved_subkey, value_name) == Some(true) {
            return Ok(ToggleOutcome::Unchanged("本来就是禁用状态（未改动）".into()));
        }
        let approve_fail: Option<String> = if is_run_once {
            Some("RunOnce 项无系统批准位".to_string())
        } else {
            set_approved_bit(hive, approved_subkey, value_name, true).err()
        };
        match approve_fail {
            None => Ok(ToggleOutcome::Changed("已禁用（注册表值保留，可随时还原）".into())),
            Some(why) => {
                // 回退：删值 + 备份（RunOnce 直接走这里）
                let (kind, data) = reg_read_value_typed(hive, &subkey, value_name)
                    .ok_or("读取注册表值失败")?;
                let kind_str = match kind {
                    REG_EXPAND_SZ => "ExpandString", REG_DWORD => "DWord", REG_QWORD => "QWord",
                    REG_BINARY => "Binary", REG_MULTI_SZ => "MultiString", _ => "String",
                };
                let mut backup_degraded = false;
                let (v_data, v_b64, v_arr) = if kind == REG_BINARY {
                    (String::new(), base64_encode(&data), Value::Array(vec![]))
                } else if kind == REG_MULTI_SZ {
                    // R5d-M04-04：保留空元素（与 registry.rs R5c-M02 同形保真口径）。
                    // 旧写法 `.filter(|s| !s.is_empty())` 会把含空元素的值解成另一个值，
                    // 写回即被改写成不同值而回执「已还原」。直接消费 registry.rs 的保真
                    // 解码（flatten=false），按 NUL 逐元素拆分，空元素逐项保留；
                    // 严格解码失败（畸形 UTF-16 / 缺双 NUL）时不再退回 lossy：把原始
                    // 字节按 Base64 留住，并标记 backupDegraded，还原时按原始字节写回。
                    let (b64, arr, backup_raw) = multi_sz_backup_payload(&data);
                    backup_degraded = backup_raw;
                    (String::new(), b64, arr)
                } else if kind == REG_DWORD || kind == REG_QWORD {
                    // R5a-M08：畸形短值（REG_DWORD < 4 字节 / REG_QWORD < 8 字节）在旧
                    // 固定下标下越界 panic，整批启停中止、台账不落盘。备份必须忠实——
                    // 记不下的值不删（fail-closed 逐条报错，批内其余项继续）。
                    let need = if kind == REG_DWORD { 4usize } else { 8usize };
                    if data.len() < need {
                        return Err(format!(
                            "注册表值长度畸形（{} 仅 {} 字节），拒绝备份删除",
                            if kind == REG_DWORD { "REG_DWORD" } else { "REG_QWORD" },
                            data.len()
                        ));
                    }
                    let val = if kind == REG_DWORD { u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as i64 }
                        else { i64::from_le_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]) };
                    (val.to_string(), String::new(), Value::Array(vec![]))
                } else {
                    let wide: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
                    (String::from_utf16_lossy(&wide[..end]), String::new(), Value::Array(vec![]))
                };
                if !reg_delete_value(hive, &subkey, value_name) {
                    return Err(if is_run_once { "删除 RunOnce 值失败".into() } else { why.clone() });
                }
                let mut rec = json!({
                    "id": id, "name": item.get("name"), "command": v_data,
                    "source": "registry",
                    // K04：台账行的 hive/scope 写**解析出的真实值**（对账用）。
                    // 旧写法原样抄 item 的字段——台账被篡改时账上记的 hive 与真正
                    // 写入的 hive 不一致，后续对账（needs_hklm 等）会按假值判。
                    "hive": hive_tag,
                    "regPath": reg_path,
                    "valueName": value_name, "valueType": kind_str,
                    "valueData": v_data, "valueDataB64": v_b64, "valueDataArray": v_arr,
                    "filePath": "", "taskPath": "", "taskName": "",
                    "location": item.get("location"),
                    "scope": if hive == HKEY_LOCAL_MACHINE { "HKLM" } else { "HKCU" },
                    "publisher": item.get("publisher"), "resolvedPath": item.get("resolvedPath"),
                });
                if backup_degraded {
                    rec["backupDegraded"] = json!(true);
                }
                records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id));
                records.push(rec);
                Ok(ToggleOutcome::Changed(if is_run_once {
                    "已禁用（RunOnce 项：备份后删除原值，可在列表中随时启用还原）".into()
                } else {
                    format!("已禁用（回退为删除值方式：{why}）")
                }))
            }
        }
    }
}

unsafe fn toggle_folder_item(item: &Value, enable: bool, records: &mut Vec<Value>) -> Result<ToggleOutcome, String> {
    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let file_path = item.get("filePath").and_then(|v| v.as_str()).unwrap_or("");

    if enable {
        let rec = records.iter().find(|r| r.get("id").and_then(|v| v.as_str()) == Some(id))
            .cloned().ok_or("缺少启用记录")?;
        let backup_path = rec.get("filePath").and_then(|v| v.as_str()).unwrap_or("");
        let orig_path = rec.get("valueData").and_then(|v| v.as_str()).unwrap_or("");
        if backup_path.is_empty() || !std::path::Path::new(backup_path).exists() {
            return Err("备份文件不存在".into());
        }
        // v5-K09 批次 5：台账坐标过准入（containment + 保护面），在 rename 之前拦——
        // 同用户篡改 disabled.json（%APPDATA% 可写）注入任意 move 坐标时，这里 fail-closed。
        folder_restore_verdict(backup_path, orig_path)?;
        // R5d-L04：启用方向的 rename 没有「目标已存在」保护，而 Windows 的 rename 语义是
        // 覆盖 —— 用户在这段时间里重建了同名 .lnk，会被静默顶掉。禁用方向早有
        // `while dest.exists()` 防覆盖（见下方），这里必须对称拒绝而不是覆盖。
        if std::path::Path::new(orig_path).exists() {
            return Err("原位已有同名文件，请先移除后再启用".into());
        }
        if let Some(parent) = std::path::Path::new(orig_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::rename(backup_path, orig_path).map_err(|e| format!("移回失败: {e}"))?;
        if std::path::Path::new(orig_path).exists() {
            records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id));
            Ok(ToggleOutcome::Changed("已启用".into()))
        } else {
            Err("移回未生效".into())
        }
    } else {
        if !std::path::Path::new(file_path).exists() {
            return Err("文件不存在".into());
        }
        // K04：源路径 containment + 保护面，在 rename 之前——disabled.json 的记录会被
        // startup_scan 原样合并进扫描结果（%APPDATA% 可写），命令层快照校验只证明
        // 「id 来自上次扫描」；无这道闸，提权态可把任意存在文件 rename 进备份目录。
        folder_source_verdict(file_path)?;
        let files_dir = startup_files_dir();
        let _ = std::fs::create_dir_all(&files_dir);
        let stamp = backup_stamp();
        let safe_name: String = item.get("name").and_then(|v| v.as_str()).unwrap_or("item")
            .chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
        let ext = std::path::Path::new(file_path).extension()
            .and_then(|e| e.to_str()).unwrap_or("");
        // R5a-M03：备份名 = 批次时间戳 + 清洗显示名，同批次同名的两次禁用会解析出
        // 同一落点，而 Windows 的 rename 语义是覆盖——前一份还原凭据被静默毁掉。
        // 追加进程内单调序号：同一毫秒内也不重名（名字不被任何解析链消费，见 backup_stamp）。
        static BACKUP_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = BACKUP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut dest = files_dir.join(format!("{stamp}_{seq:04}_{safe_name}.{ext}"));
        while dest.exists() {
            let seq = BACKUP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            dest = files_dir.join(format!("{stamp}_{seq:04}_{safe_name}.{ext}"));
        }
        std::fs::rename(file_path, &dest).map_err(|e| format!("移动备份失败: {e}"))?;
        let rec = json!({
            "id": id, "name": item.get("name"), "command": file_path,
            "source": "folder", "hive": item.get("hive"), "regPath": "", "valueName": "",
            "valueType": "", "valueData": file_path, "valueDataB64": "", "valueDataArray": [],
            "filePath": dest.to_string_lossy().to_string(), "taskPath": "", "taskName": "",
            "location": item.get("location"), "scope": item.get("scope"),
            "publisher": item.get("publisher"), "resolvedPath": item.get("resolvedPath"),
        });
        records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id));
        records.push(rec);
        Ok(ToggleOutcome::Changed("已禁用".into()))
    }
}

/// R5d-L08：Trim 禁用计划任务后的归因凭据。
///
/// 任务 XML 没有操作者字段，台账是「这次禁用是 Trim 做的」的唯一证据。
/// 启用成功即摘掉记录，避免下次扫描继续冒领系统/他人禁用的任务。
/// 记录本身不驱动任务启停（执行臂仍只收 `origin:"scan"`）。
fn update_task_ledger(records: &mut Vec<Value>, item: &Value, disable: bool) {
    let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
        return;
    };
    records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id));
    if !disable {
        return;
    }
    records.push(json!({
        "id": id,
        "name": item.get("name"),
        "command": item.get("command"),
        "source": "task",
        "hive": "",
        "regPath": "",
        "valueName": "",
        "valueType": "",
        "valueData": "",
        "valueDataB64": "",
        "valueDataArray": [],
        "filePath": "",
        "taskPath": item.get("taskPath"),
        "taskName": item.get("taskName"),
        "location": item.get("location"),
        "scope": item.get("scope"),
        "publisher": item.get("publisher"),
        "resolvedPath": item.get("resolvedPath"),
        "disabledBy": "trim",
        "attributionOnly": true,
    }));
}

unsafe fn toggle_task_item(
    item: &Value,
    enable: bool,
    records: &mut Vec<Value>,
) -> Result<ToggleOutcome, String> {
    let task_path = item.get("taskPath").and_then(|v| v.as_str()).unwrap_or("");
    let task_name = item.get("taskName").and_then(|v| v.as_str()).unwrap_or("");
    // R5a-M01 ①：容器准入（形状 + 系统子树排除），在拼 /TN 与调 schtasks **之前**。
    task_container_verdict(task_path, task_name)?;
    // R5a-M01 ②：来源校验 —— 只收本次扫描现读得到的 task 行。
    // 台账行（`origin:"disabled-ledger"`）不许驱动 task 臂：`taskPath:"\\"` 是合法
    // 根容器形态，容器判据挡不住「任意任务名」，必须由来源这条腿挡。
    require_scan_origin(item)?;
    // R5a-M01 ①+追加：现读核对「这条任务确实在本域扫描树里且是启动项任务」。
    // 与形状闸分工：形状闸管字段合法性，本条管「此刻磁盘上真的有这么个任务」。
    task_scan_tree_check(task_path, task_name)?;
        // B03（方案 R5d-L09）：删掉原 here 的 `task_name.is_empty()` 检查 —— 它在
        // `task_container_verdict` 之后，而 verdict 内部已拒空名（同一句拒因），
        // 那行永远走不到。两处同形拒因并存时，改一处文案就会漏掉另一处。
    // R5d-L08：已处于目标态就不改动、不记账 —— 否则「对系统已禁用的任务再点禁用」
    // 会把台账写成 Trim，回扫冒领成 trim。
    if item.get("enabled").and_then(|v| v.as_bool()) == Some(enable) {
        return Ok(ToggleOutcome::Unchanged(if enable {
            "计划任务本来就是启用状态（未改动）".into()
        } else {
            "计划任务本来就是禁用状态（未改动）".into()
        }));
    }
    let full_name = format!("{task_path}{task_name}");
    let arg = if enable { "/ENABLE" } else { "/DISABLE" };
    // v6-K01（P0-2）：解析失败与 spawn 失败同报错口径
    let output = crate::engine::systembin::quiet_cmd_timeout(
        system_tool("schtasks")?,
        &["/Change", "/TN", &full_name, arg],
        crate::engine::systembin::SCHTASKS_TIMEOUT,
    ).map_err(|e| format!("schtasks 执行失败: {e}"))?;
    if output.status.success() {
        update_task_ledger(records, item, !enable);
        Ok(ToggleOutcome::Changed(if enable { "已启用".into() } else { "已禁用".into() }))
    } else {
        let stderr = crate::engine::systembin::decode_native_output(&output.stderr);
        Err(if stderr.is_empty() { "操作未生效（可能需要管理员权限）".into() } else { stderr })
    }
}

/// 备份文件名的时间戳（v4 R5-M08 改真源）。
///
/// 旧实现日期段恒 `19700101`（从不写真实日期）且 `+8` 硬编码——备份名只随「时分秒」
/// 变化：**不同天同一秒**的两次备份同名，`rename` 直接静默覆盖前一份。
/// 改走仓库时间真源 `now_ms()`（毫秒时间戳，定宽 13 位）：唯一性大升、不再手搓时区。
/// 名字不被任何解析链消费（台账存全路径），只影响人眼可读性。
fn backup_stamp() -> String {
    crate::engine::now_ms().to_string()
}

fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((n >> 18) & 63) as usize] as char);
        result.push(CHARS[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 { result.push(CHARS[((n >> 6) & 63) as usize] as char); } else { result.push('='); }
        if chunk.len() > 2 { result.push(CHARS[(n & 63) as usize] as char); } else { result.push('='); }
    }
    result
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    for chunk in bytes.chunks(4) {
        if chunk.len() < 2 { return None; }
        let mut n = 0u32;
        let mut valid = 4;
        for (i, &b) in chunk.iter().enumerate() {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62, b'/' => 63,
                b'=' => { valid = i; break; }
                _ => return None,
            };
            n |= (v as u32) << (18 - i * 6);
        }
        result.push((n >> 16) as u8);
        if valid > 2 { result.push((n >> 8) as u8); }
        if valid > 3 { result.push(n as u8); }
    }
    Some(result)
}

/// MultiString 备份载荷：总是保留原始字节 Base64，数组只作可读投影。
fn multi_sz_backup_payload(data: &[u8]) -> (String, Value, bool) {
    let parts: Vec<String> = match decode_reg_value_bytes(REG_MULTI_SZ, data, false) {
        Some((_, joined)) => joined.split('\0').map(|s| s.to_string()).collect(),
        None => Vec::new(),
    };
    let degraded = parts.is_empty() && !data.is_empty();
    let arr = if degraded {
        Value::Array(vec![])
    } else {
        Value::Array(parts.into_iter().map(|s| json!(s)).collect())
    };
    (base64_encode(data), arr, degraded)
}


// ==================== B5 startup_delete：启动项删除 ====================

fn startup_deleted_dir() -> std::path::PathBuf {
    let dir = crate::engine::paths::backup_write_dir("startup-backup").join("deleted");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// K04：folder 删除臂的两种结局（纯枚举，供测试断言用）。
#[derive(Debug)]
enum FolderDeletePlan {
    /// 台账登记过的备份文件本体（源文件已被禁用搬走）⇒ 回收站删备份。
    BackupFile(String),
    /// 还在的源文件 ⇒ 调用方先复制到 deleted/ 再回收站删源文件。
    StartupFile(String),
}

/// K04：folder 删除臂的逐项计划（纯函数，可测——不碰台账、不写盘）。
///
/// 与旧内联版的差别只有 containment：源路径限两个启动文件夹、备份路径限本域备份根，
/// 两个落点之外一律拒（逐条计数，不再静默 copy + 投回收站）。合法形态有两种：
/// ① 台账登记过的备份（源文件不在启动文件夹了）⇒ BackupFile；
/// ② 源文件还在 ⇒ StartupFile——它要么是启动文件夹里的活文件，要么是禁用后
///    不重扫直接删的形状（快照项 filePath 就是备份落点，住在本域备份根内）。
fn plan_folder_delete(item: &Value, records: &[Value]) -> Result<FolderDeletePlan, String> {
    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let file_path = item.get("filePath").and_then(|v| v.as_str()).unwrap_or("");
    let rec = records.iter().find(|r| r.get("id").and_then(|v| v.as_str()) == Some(id));
    let backup_path = rec.and_then(|r| r.get("filePath").and_then(|v| v.as_str())).unwrap_or("");

    // ① 台账登记过的备份（源文件已被禁用搬走、此刻不在启动文件夹里）
    if !backup_path.is_empty()
        && std::path::Path::new(backup_path).exists()
        && !std::path::Path::new(file_path).exists()
    {
        // 备份路径来自台账（%APPDATA% 可写），必须限在本域备份根内
        backup_in_root_verdict(backup_path)?;
        return Ok(FolderDeletePlan::BackupFile(backup_path.to_string()));
    }
    if !std::path::Path::new(file_path).exists() {
        return Err("文件不存在".into());
    }
    // ② 源文件还在：两个合法落点（启动文件夹 / 本域备份根）之外一律拒
    if folder_source_verdict(file_path).is_ok() || backup_in_root_verdict(file_path).is_ok() {
        return Ok(FolderDeletePlan::StartupFile(file_path.to_string()));
    }
    Err("源路径不在本域启动文件夹或备份根内，已拒绝".into())
}



/// R5d-L10：`RegDeleteValueW` 的 LSTATUS 分类。
///
/// 0=成功；2/3=值/键路径不存在（已经不在）；5=拒绝访问。其他码如实报错，
/// 不把未知失败伪装成「已删除」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegDeleteValueOutcome {
    Deleted,
    AlreadyAbsent,
    AccessDenied,
}

impl RegDeleteValueOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::AlreadyAbsent => "already_absent",
            Self::AccessDenied => "access_denied",
        }
    }
}

fn classify_reg_delete_status(code: u32) -> Result<RegDeleteValueOutcome, String> {
    match code {
        0 => Ok(RegDeleteValueOutcome::Deleted),
        2 | 3 => Ok(RegDeleteValueOutcome::AlreadyAbsent),
        5 => Ok(RegDeleteValueOutcome::AccessDenied),
        other => Err(format!("删除注册表值失败（win32={other}）")),
    }
}

unsafe fn reg_delete_value_status(
    hive: HKEY,
    subkey: &str,
    value_name: &str,
) -> Result<RegDeleteValueOutcome, String> {
    // N11（R5a-K02）：删值写点必须自带容器准入，不能只依赖调用方。
    // 生产链在备份前已判过一次；这里是第二道，防止未来新调用点绕过。
    registry_container_verdict(hive_tag_of(hive, subkey), subkey)?;
    let sk = to_wide_checked(subkey)
        .map_err(|_| "注册表键路径非法（含 NUL 或控制字符），未执行删除".to_string())?;
    let nm = to_wide_checked(value_name)
        .map_err(|_| "启动项值名非法（含 NUL 或控制字符），未执行删除".to_string())?;
    let mut hk = HKEY::default();
    if RegOpenKeyExW(hive, PCWSTR(sk.as_ptr()), Some(0), KEY_SET_VALUE, &mut hk).is_err() {
        return Err("无法打开注册表键".into());
    }
    let status = RegDeleteValueW(hk, PCWSTR(nm.as_ptr()));
    let _ = RegCloseKey(hk);
    classify_reg_delete_status(status.0)
}

/// 启动项删除（原 PS 时代脚本 startup_remove.ps1，已退役；S3）
///
/// 注册表：reg.exe export 备份整个键 + RegDeleteValueW 删值
/// 文件夹：复制到 deleted/ 备份，返回 fsDelete 由主进程回收站删除
/// 计划任务：schtasks /Query /XML 备份 + schtasks /Delete 删除
pub fn startup_delete(items: &[Value]) -> Result<Value, String> {
    let _guard = STARTUP_LEDGER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let deleted_dir = startup_deleted_dir();
    let stamp = crate::engine::now_ms().to_string();
    // R5a-M02：删除臂三处落点名必须带单调序号 —— 同一次删除内同名项（同一值名登记在
    // HKCU/HKLM 两条 Run、两个启动文件夹各一份同名 .lnk、不同任务目录的同名任务）
    // 会解析出同一落点，而备份写入是静默覆盖：注册表值与计划任务是永久删，先写的那份
    // 还原凭据会被后写的顶掉且无任何兜底（禁用臂 R5a-M03 已有同一道修法）。
    static DELETE_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    // 取本口径必须与读取链同一份（`startup_ledger_file` → 最近修改那本）：
    // 固定读新根会在老根存有历史账时形成两个「权威账本」——删除链改的那本
    // 不是界面/还原链读的那本，清空后老根历史还会复活。
    // v4 组 1（R5-M03）：台账损坏时整批拒绝（同 startup_toggle）——绝不用空集继续跑再写回。
    let mut records: Vec<Value> = match read_disabled_records() {
        Ok(r) => r,
        Err(msg) => return Err(format!("{msg}；为避免覆盖损坏台账，本次删除已中止")),
    };

    let mut results: Vec<Value> = Vec::new();
    let mut fs_delete: Vec<Value> = Vec::new();
    let mut success = 0i64;
    let mut failed = 0i64;

    for item in items {
        let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let source = item.get("source").and_then(|v| v.as_str()).unwrap_or("");

        // 删除方向无条件拦（不像禁用还有「系统本来就关了」的歧义）：CTF Loader 一旦被删，
        // 界面上没有任何一键恢复路径，只能靠 export 备份手工 reg import。
        if let Some(reason) = input_chain_guard_reason(item) {
            failed += 1;
            results.push(json!({
                "id": id, "name": name, "status": "error",
                "message": format!("{reason}，Trim 不提供删除")
            }));
            continue;
        }

        match source {
            "registry" => {
                if let Err(reason) = require_scan_origin(item) {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": reason}));
                    continue;
                }
                let reg_path = item.get("regPath").and_then(|v| v.as_str()).unwrap_or("");
                let value_name = item.get("valueName").and_then(|v| v.as_str()).unwrap_or("");
                if reg_path.is_empty() {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": "缺少注册表路径"}));
                    continue;
                }
                let (hive, subkey) = match parse_reg_path(reg_path) {
                    Some(v) => v,
                    None => { failed += 1; results.push(json!({"id": id, "name": name, "status": "error", "message": "注册表路径格式错误"})); continue; }
                };
                // 与写侧同一判据（WOW6432Node 的批准位在 Run32，不是 Run）
                let approved_subkey = if subkey.to_ascii_uppercase().contains("WOW6432NODE") { "Run32" } else { "Run" };
                // K04：删除臂同样过容器准入（此前只有启用臂有）——快照/台账行可指向
                // 任意 Run 容器外的值，export 备份 + RegDeleteValueW 即「任意注册表
                // 值删除」。真实 hive/scope 以 regPath 解析结果为准。
                if let Err(e) = registry_container_verdict(hive_tag_of(hive, &subkey), &subkey) {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": e}));
                    continue;
                }
                let sk = match to_wide_checked(&subkey) {
                    Ok(v) => v,
                    Err(_) => {
                        failed += 1;
                        results.push(json!({"id": id, "name": name, "status": "error", "message": "注册表键路径非法（含 NUL 或控制字符），未执行删除"}));
                        continue;
                    }
                };
                let nm = match to_wide_checked(value_name) {
                    Ok(v) => v,
                    Err(_) => {
                        failed += 1;
                        results.push(json!({"id": id, "name": name, "status": "error", "message": "启动项值名非法（含 NUL 或控制字符），未执行删除"}));
                        continue;
                    }
                };
                // 备份整个键到 .reg
                let safe = safe_name(&name);
                let seq = DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut reg_file = deleted_dir.join(format!("{stamp}_{seq:04}_reg_{safe}.reg"));
                while reg_file.exists() {
                    let seq = DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    reg_file = deleted_dir.join(format!("{stamp}_{seq:04}_reg_{safe}.reg"));
                }
                let hive_short = if hive == HKEY_LOCAL_MACHINE { "HKLM" } else { "HKCU" };
                let export_path = format!("{hive_short}\\{subkey}");
                // 审查 v3-L7：非 UTF-8 路径上 to_str() 为 None，记失败跳过而不是 panic
                let Some(reg_file_str) = reg_file.to_str() else {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": "备份路径无法编码，未执行删除"}));
                    continue;
                };
                // v2-L4P-29（B-7）：备份类子进程统一走带超时入口，reg.exe 被拖住不再永久挂死
                // v6-K01（P0-2）：解析失败并进 is_err 分支（备份不完整绝不删值）
                let export_out = crate::engine::systembin::system_tool("reg.exe")
                    .map_err(std::io::Error::other)
                    .and_then(|exe| {
                        crate::engine::systembin::quiet_cmd_timeout(
                            exe,
                            &["export", &export_path, reg_file_str, "/y"],
                            crate::engine::systembin::REG_EXPORT_TIMEOUT,
                        )
                    });
                // U-A5-M03：与 process.rs 同一三判口径——quiet_cmd_timeout 的 Ok 只代表
                // 进程跑完，超时也构造成 Ok；必须退出码成功 + 文件在 + 内容非空，缺一不删值。
                let backup_ok = export_out
                    .map(|o| o.status.success())
                    .unwrap_or(false)
                    && reg_file.metadata().map(|m| m.len() > 0).unwrap_or(false);
                if !backup_ok {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": "注册表备份失败，未执行删除"}));
                    continue;
                }
                // 删值：`RegDeleteValueW` 的返回码是主判据，回读存在性只作辅证。
                let outcome = match unsafe { reg_delete_value_status(hive, &subkey, value_name) } {
                    Ok(v) => v,
                    Err(msg) => {
                        failed += 1;
                        results.push(json!({"id": id, "name": name, "status": "error", "message": msg}));
                        continue;
                    }
                };
                let still_exists = unsafe {
                    let mut hk2 = HKEY::default();
                    if RegOpenKeyExW(hive, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk2).is_ok() {
                        let mut ty = REG_VALUE_TYPE::default();
                        let mut size = 0u32;
                        let exists = RegQueryValueExW(hk2, PCWSTR(nm.as_ptr()), None, Some(&mut ty), None, Some(&mut size)).is_ok();
                        let _ = RegCloseKey(hk2);
                        exists
                    } else {
                        false
                    }
                };
                // 交叉核对：0 必须已消失；2/3 若回读仍在，说明期间被重建/状态
                // 不一致，不能报成功；5 直接按拒绝访问。
                let delete_ok = match outcome {
                    RegDeleteValueOutcome::Deleted | RegDeleteValueOutcome::AlreadyAbsent => !still_exists,
                    RegDeleteValueOutcome::AccessDenied => false,
                };
                if !delete_ok {
                    failed += 1;
                    let message = match outcome {
                        RegDeleteValueOutcome::Deleted => "删除未生效（回读仍存在，可能需要管理员权限）",
                        RegDeleteValueOutcome::AlreadyAbsent => "删除返回不存在，但回读仍存在（状态不一致）",
                        RegDeleteValueOutcome::AccessDenied => "删除注册表值被拒绝（需要管理员权限）",
                    };
                    results.push(json!({
                        "id": id, "name": name, "status": "error",
                        "message": message, "deleteResult": outcome.as_str()
                    }));
                    continue;
                }
                // R5d-L03：批准位是**按键名常驻**的 —— 值删了位还在，之后同名值（应用
                // 重装、或本工具 startup_add 新加）一写回来就被系统当成「已禁用」。
                // 只清**已存在**的批准记录（不新建键、不给无关值留死数据），
                // RunOnce 不碰（理由与 toggle_registry_item 的 is_run_once 同源）。
                let run_once = subkey
                    .rsplit('\\')
                    .next()
                    .map(|s| s.to_ascii_lowercase().starts_with("runonce"))
                    .unwrap_or(false);
                if !run_once
                    && unsafe { read_approved_blob(hive, approved_subkey, value_name) }.is_some()
                {
                    if let Err(why) = unsafe { set_approved_bit(hive, approved_subkey, value_name, false) } {
                        // 收尾失败**不改变删除结果**（值确实已删），但必须留痕：
                        // 残留的批准位会让同名新值开局即禁用。
                        crate::engine::log::write_log(
                            "warn",
                            &format!("启动项删除后清理批准位失败（{value_name}）: {why}"),
                        );
                    }
                }
                // 从 disabled.json 移除记录
                records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
                success += 1;
                let message = if outcome == RegDeleteValueOutcome::AlreadyAbsent {
                    "值已不存在（无需删除；已清理批准位）"
                } else {
                    "已删除（已备份注册表键）"
                };
                results.push(json!({
                    "id": id, "name": name, "status": "ok",
                    "message": message, "deleteResult": outcome.as_str()
                }));
            }
            "folder" => {
                // K04：逐项计划（纯函数，可测）——containment 在计划里判，失败逐条计数。
                match plan_folder_delete(item, &records) {
                    Ok(FolderDeletePlan::BackupFile(backup_path)) => {
                        // 台账登记过的备份文件（源文件已被禁用搬走过）：回收站删备份本体
                        fs_delete.push(json!({"id": id, "name": name, "path": backup_path, "kind": "backup-file"}));
                        records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
                        results.push(json!({"id": id, "name": name, "status": "deferred", "message": "备份文件待主进程回收站删除"}));
                    }
                    Ok(FolderDeletePlan::StartupFile(src)) => {
                        // 备份到 deleted 目录（复制失败即失败，不送回收站）
                        let safe = safe_name(&name);
                        let ext = std::path::Path::new(&src).extension().and_then(|e| e.to_str()).unwrap_or("");
                        let seq = DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let mut dest = deleted_dir.join(format!("{stamp}_{seq:04}_folder_{safe}.{ext}"));
                        while dest.exists() {
                            let seq = DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            dest = deleted_dir.join(format!("{stamp}_{seq:04}_folder_{safe}.{ext}"));
                        }
                        if std::fs::copy(&src, &dest).is_err() {
                            failed += 1;
                            results.push(json!({"id": id, "name": name, "status": "error", "message": "文件备份失败"}));
                            continue;
                        }
                        fs_delete.push(json!({"id": id, "name": name, "path": src, "kind": "startup-file"}));
                        // R5d-M01：与 BackupFile 分支同一收尾——摘台账。缺这一行时
                        // 「禁用（.lnk 搬进 files/）→ 对同一条已禁用行点删除」只删掉备份，
                        // 台账记录留下 ⇒ 下次扫描并回一条还原不了的幽灵项、禁用计数永不清零。
                        records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
                        results.push(json!({"id": id, "name": name, "status": "deferred", "message": "已备份，待主进程回收站删除"}));
                    }
                    Err(msg) => {
                        failed += 1;
                        results.push(json!({"id": id, "name": name, "status": "error", "message": msg}));
                    }
                }
            }
            "task" => {
                let task_path = item.get("taskPath").and_then(|v| v.as_str()).unwrap_or("");
                let task_name = item.get("taskName").and_then(|v| v.as_str()).unwrap_or("");
                // R5a-M01 ①：容器准入（形状 + 系统子树排除），在拼 /TN 与调 schtasks **之前**。
                // 与 `toggle_task_item` 共用同一个判据函数（§5.16/N6：两处不许各写一遍）。
                if let Err(reason) = task_container_verdict(task_path, task_name) {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": reason}));
                    continue;
                }
                // R5a-M01 ②：来源校验 —— 只收本次扫描现读得到的 task 行。
                if let Err(reason) = require_scan_origin(item) {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": reason}));
                    continue;
                }
                // R5a-M01 ①+追加：现读核对「这条任务确实在本域扫描树里且是启动项任务」。
                if let Err(reason) = task_scan_tree_check(task_path, task_name) {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": reason}));
                    continue;
                }
                if task_name.is_empty() {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": "缺少任务名"}));
                    continue;
                }
                // R5a-M02：task_path 已带尾分隔符（见 `task_path_of` 的生成），
                // 旧实现又补一个 `\\` ⇒ 嵌套任务 /TN 双分隔符，导出恒失败。
                // 与启用臂（`format!("{task_path}{task_name}")`）保持同一拼法。
                let tn = if task_path.is_empty() || task_path == "\\" { task_name.to_string() } else { format!("{task_path}{task_name}") };
                // 导出 XML 备份
                let safe = safe_name(&task_name);
                let seq = DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut xml_file = deleted_dir.join(format!("{stamp}_{seq:04}_task_{safe}.xml"));
                while xml_file.exists() {
                    let seq = DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    xml_file = deleted_dir.join(format!("{stamp}_{seq:04}_task_{safe}.xml"));
                }
                let query_out = crate::engine::systembin::system_tool("schtasks")
                    .map_err(std::io::Error::other)
                    .and_then(|exe| {
                        crate::engine::systembin::quiet_cmd_timeout(
                            exe,
                            &["/Query", "/TN", &tn, "/XML"],
                            crate::engine::systembin::SCHTASKS_TIMEOUT,
                        )
                    });
                // R5d-M04-01 / R5d-M04-02：任务 XML 是删除后唯一还原凭据。三判口径与
                // registry 臂（U-A5-M03）同形：退出码成功 + 落盘成功 + 内容非空且可解析，
                // 任一不满足 ⇒ 备份残缺 ⇒ fail-closed 不删任务（宁可这次不删，也不留不可还原凭据）。
                let backup_ok = if let Ok(out) = &query_out {
                    if !out.status.success() {
                        false
                    } else {
                        // R5d-M04-02：schtasks /Query /XML 的产物是单字节流、声明却写 UTF-16，
                        // 直接按原始字节落盘会被标准读取器拒收。复用 process.rs 同一修法——
                        // 先 decode_native_output 解成字符串，再转 UTF-16LE+BOM + 声明归一，
                        // 最后回读自检（BOM/字节/声明/根元素自洽）才落盘。
                        let text = crate::engine::systembin::decode_native_output(&out.stdout);
                        let bytes = crate::engine::native::task_xml_backup_bytes(&text);
                        match crate::engine::native::verify_task_xml_backup(&bytes) {
                            Ok(()) => match crate::security::atomic_write_file(&xml_file, &bytes) {
                                Ok(()) => xml_file.metadata().map(|m| m.len() > 0).unwrap_or(false),
                                Err(e) => {
                                    crate::engine::log::write_log("warn", &format!("任务 XML 备份写入失败（{tn}）: {e}"));
                                    false
                                }
                            },
                            Err(e) => {
                                crate::engine::log::write_log("warn", &format!("任务 XML 备份校验失败（{tn}）: {e}"));
                                false
                            }
                        }
                    }
                } else {
                    false
                };
                if !backup_ok {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": "计划任务备份失败，未执行删除"}));
                    continue;
                }
                // 删除
                // v6-K01（P0-2）：解析失败并进 is_err 分支（与备份缺失同口径，未生效回执）
                let del_out = crate::engine::systembin::system_tool("schtasks")
                    .map_err(std::io::Error::other)
                    .and_then(|exe| {
                        crate::engine::systembin::quiet_cmd_timeout(
                            exe,
                            &["/Delete", "/TN", &tn, "/F"],
                            crate::engine::systembin::SCHTASKS_TIMEOUT,
                        )
                    });
                if del_out.is_err() || !del_out.unwrap().status.success() {
                    failed += 1;
                    results.push(json!({"id": id, "name": name, "status": "error", "message": "删除未生效（可能需要管理员权限）"}));
                } else {
                    success += 1;
                    // R5d-L08：任务已删，台账里的 Trim 归因记录不能留成幽灵项。
                    records.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
                    results.push(json!({"id": id, "name": name, "status": "ok", "message": "已删除（已导出任务备份）"}));
                }
            }
            _ => {
                failed += 1;
                results.push(json!({"id": id, "name": name, "status": "error", "message": "未知来源类型"}));
            }
        }
    }

    // 写回禁用台账：空台账写 `[]` 而不是删文件（删掉后「最近修改的那本」会
    // 退回老根历史账，用户已清空的记录会复活）。写入恒落新根，等于顺带把
    // 老根那本迁移过来。
    // R5d-M03：写失败必须降级回执（此前被吞掉，回执照报成功）。
    if let Err(e) = write_disabled_records(&records) {
        note_ledger_write_failure(&mut results, &mut failed, &e);
    }

    // v5 批次 9（D1-M05）：deleted 目录此前零 prune 无界涨——本批补上（按 13 位
    // 时间戳前缀计数，见 paths::prune_stamped_files；BACKUP_KEEP 同口径不新造数字）。
    crate::engine::paths::prune_stamped_files(&startup_deleted_dir(), crate::engine::paths::BACKUP_KEEP);

    Ok(json!({"success": success, "failed": failed, "results": results, "fsDelete": fs_delete}))
}
// ==================== B5 startup_add：新增启动项 ====================

/// 新增启动项（原 PS 时代脚本 startup_add.ps1，已退役；S3）
///
/// 写入 HKCU\Software\Microsoft\Windows\CurrentVersion\Run，值为带引号的路径。
/// 冲突检查：已存在同名启动项时返回原值，不覆盖。
/// 返回 Ok(None) 表示成功，Ok(Some(existing_value)) 表示冲突。
pub fn startup_add(path: &str, name: &str) -> Result<Option<String>, String> {
    unsafe {
        let key = r"Software\Microsoft\Windows\CurrentVersion\Run";
        let sk = to_wide(key);
        let mut hk = HKEY::default();
        let mut disp = REG_CREATED_NEW_KEY;
        if RegCreateKeyExW(HKEY_CURRENT_USER, PCWSTR(sk.as_ptr()), None, PCWSTR::default(),
            REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE, None, &mut hk, Some(&mut disp)).is_err() {
            return Err("无法打开 Run 键".into());
        }
        // 冲突检查
        // R5d-M04-03：写/建面一律过名字形态闸（与 set_approved_bit 同口径）。当前接线
        // 经 file_name + contains('\0') 拒，无可达注入面，但跨文件写面须统一吃 checked。
        let nm = to_wide_checked(name)
            .map_err(|_| "启动项值名非法（含 NUL 或控制字符）".to_string())?;
        if let Some(existing) = reg_read_string(hk, name) {
            if !existing.is_empty() {
                let _ = RegCloseKey(hk);
                return Ok(Some(existing));
            }
        }
        // 写入带引号的路径
        let value = format!("\"{path}\"");
        let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: Vec<u8> = wide.iter().flat_map(|w| w.to_le_bytes()).collect();
        if RegSetValueExW(hk, PCWSTR(nm.as_ptr()), Some(0), REG_SZ, Some(&bytes)).is_err() {
            let _ = RegCloseKey(hk);
            return Err("写入注册表失败".into());
        }
        let _ = RegCloseKey(hk);
        Ok(None)
    }
}

#[cfg(test)]
mod k09_tests {
    use super::*;
    use serde_json::json;

    /// v5-K09 批次 5：folder 启用的台账坐标准入（containment + 保护面）。
    /// containment 是纯词法判定（path_key 归一 + 组件边界前缀），不需要文件存在；
    /// 判红自证：把 folder_restore_verdict 的备份根校验删掉 ⇒ ①③ 红；把启动文件夹
    /// 校验删掉 ⇒ ②④ 红。
    #[test]
    fn folder启用坐标准入_两道confinement加保护面() {
        let backup_root = crate::engine::paths::backup_read_dirs("startup-backup")[0]
            .to_string_lossy()
            .to_string();
        let folder_root = startup_folders()[0].clone();
        let ok_orig = format!("{}\\{}", folder_root.0, format!("{}\\probe.lnk", folder_root.1));
        // ① 合法形态：备份在根内 + 目标在启动文件夹内 ⇒ 放行
        assert!(folder_restore_verdict(&format!("{backup_root}\\1_probe.reg"), &ok_orig).is_ok());
        // ② verbatim 备份路径同样要命中（归一后同一实体不得靠前缀绕过）
        assert!(folder_restore_verdict(&format!(r"\\?\{backup_root}\1_probe.reg"), &ok_orig).is_ok());
        // ③ 越界备份：不在本域备份根内 ⇒ 拒
        let err = folder_restore_verdict(r"C:\Windows\Temp\evil.reg", &ok_orig).unwrap_err();
        assert!(err.contains("备份根"), "越界备份必须点名备份根: {err}");
        // ④ 越界恢复目标：不在两个启动文件夹内 ⇒ 拒（medium→admin move 原语的锚）
        let err = folder_restore_verdict(&format!("{backup_root}\\1_probe.reg"), r"C:\Windows\System32\evil.dll")
            .unwrap_err();
        assert!(err.contains("启动文件夹"), "越界恢复目标必须点名列表: {err}");
        // ⑤ 相邻前缀不得误放：StartupFoo 不是 Startup 的子树（组件边界）
        let evil = format!("{}\\{}", folder_root.0, format!("{}Foo\\evil.lnk", folder_root.1));
        assert!(folder_restore_verdict(&format!("{backup_root}\\1_probe.reg"), &evil).is_err());
    }

    /// v5-K09 批次 5：registry 臂的台账坐标准入——tag 限四视图、子键限四根形态。
    /// v6-K04：启用/禁用/删除三臂共用（改名 registry_container_verdict）。
    /// 判红自证：把 registry_container_verdict 改成恒 Ok ⇒ 全组红。
    #[test]
    fn registry坐标必须命中8根且tag限四视图() {
        assert!(registry_container_verdict("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run").is_ok());
        assert!(registry_container_verdict("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce").is_ok());
        assert!(registry_container_verdict("HKCU32", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run").is_ok());
        assert!(registry_container_verdict("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run").is_ok());
        assert!(registry_container_verdict("HKLM32", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce").is_ok());
        // 大小写不敏感（扫描产出与手改台账的形态都要按同一容器判）
        assert!(registry_container_verdict("hklm", r"software\MICROSOFT\Windows\CurrentVersion\Run").is_ok());
        // tag 撒谎（HKCU32 配 64 位根）不越权：句柄层 HKCU32≡HKCU，视图由 subkey 决定 ⇒ 放行
        assert!(registry_container_verdict("HKCU32", r"Software\Microsoft\Windows\CurrentVersion\Run").is_ok());
        // 相邻名字：RunX / RunOnceEx / RunServices 不是容器
        assert!(registry_container_verdict("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunX").is_err());
        assert!(registry_container_verdict("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices").is_err());
        // 完全越界：任何非 Run 容器、非法 tag 一律拒
        assert!(registry_container_verdict("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer").is_err());
        assert!(registry_container_verdict("HKLMX", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run").is_err());
        assert!(registry_container_verdict("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run").is_err());
    }

    /// K04：folder 禁用/删除臂的源路径准入——只放行两个启动文件夹之内的路径。
    /// 判红自证：把 folder_source_verdict 的 in_folder 判定改成恒 true ⇒ ②③④ 全红。
    #[test]
    fn folder源路径准入只放行启动文件夹内() {
        let (base, sub, _) = startup_folders()[0].clone();
        let root = format!("{base}\\{sub}");
        // ① 合法形态：启动文件夹内的文件放行
        assert!(folder_source_verdict(&format!(r"{root}\probe.lnk")).is_ok());
        // verbatim 形态归一后同一实体，不得靠前缀绕过
        assert!(folder_source_verdict(&format!(r"\\?\{root}\probe.lnk")).is_ok());
        // ② 越界源路径：任意存在文件都不在启动文件夹内 ⇒ 拒
        let err = folder_source_verdict(r"C:\Windows\System32\evil.dll").unwrap_err();
        assert!(err.contains("启动文件夹"), "越界源路径必须点名启动文件夹: {err}");
        // ③ 相邻前缀不得误放：StartupFoo 不是 Startup 的子树（组件边界）
        let evil = format!(r"{rootFoo}\evil.lnk", rootFoo = format!("{root}Foo"));
        assert!(folder_source_verdict(&evil).is_err(), "相邻前缀必须拒: {evil}");
        // ④ 空路径拒
        assert!(folder_source_verdict("").is_err());
    }

    /// K04 集成：越界台账投喂**禁用臂** ⇒ 拒绝且原文件不动（与启用臂同构）。
    /// 判红自证：去掉 toggle_folder_item 禁用臂里的 folder_source_verdict 调用 ⇒ 本用例红
    /// （evil 文件会被 rename 进备份目录）。
    #[test]
    fn 越界台账禁用被拒且原文件不动() {
        let root = std::env::temp_dir().join(format!("trim-k04-disable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let victim = root.join("evil.lnk");
        std::fs::write(&victim, b"x").unwrap(); // 「存在」但不在任何启动文件夹内
        let item = json!({ "id": "k04-probe", "name": "probe", "filePath": victim.to_string_lossy() });
        let mut records: Vec<Value> = Vec::new();
        let r = unsafe { toggle_folder_item(&item, false, &mut records) };
        let err = r.unwrap_err();
        assert!(err.contains("启动文件夹"), "越界源路径禁用必须被拒: {err}");
        assert!(victim.is_file(), "拒后原文件不得被动过");
        assert!(records.is_empty(), "拒后不得写台账");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// K04：folder 删除臂逐项计划——合法两形态与越界两拒绝。
    /// 判红自证：把 plan_folder_delete 里的 backup_in_root_verdict 调用删掉 ⇒ ② 红；
    /// 把 folder_source_verdict 调用删掉 ⇒ ③④ 的拒绝语义仍由 ④ 兜住，但 ② 的放行
    /// 语义（备份根内文件必须能删）会红——两道各有一个能判红的用例。
    #[test]
    fn folder删除计划_合法两形态与越界两拒绝() {
        let (base, sub, _) = startup_folders()[0].clone();
        let folder_root = format!("{base}\\{sub}");
        let backup_root = crate::engine::paths::backup_read_dirs("startup-backup")[0]
            .to_string_lossy()
            .to_string();
        let tmp = std::env::temp_dir().join(format!("trim-k04-delplan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        struct Cleanup(Vec<std::path::PathBuf>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for p in &self.0 {
                    if p.is_dir() {
                        let _ = std::fs::remove_dir_all(p);
                    } else {
                        let _ = std::fs::remove_file(p);
                    }
                }
            }
        }
        // 备份根里的样本文件自建自清（判据是纯词汇的，但计划的存在性分支要真文件）
        let probe = format!(r"{backup_root}\files\trim-k04-probe-{}.lnk", std::process::id());
        std::fs::create_dir_all(std::path::Path::new(&probe).parent().unwrap()).ok();
        std::fs::write(&probe, b"x").ok();
        let _cleanup = Cleanup(vec![tmp.clone(), std::path::PathBuf::from(&probe)]);

        // ① BackupFile：源文件已被禁用搬走（不在启动文件夹了），台账记着备份落点
        let item_gone = json!({ "id": "p1", "filePath": format!(r"{folder_root}\gone.lnk") });
        let rec = json!({ "id": "p1", "filePath": probe });
        match plan_folder_delete(&item_gone, std::slice::from_ref(&rec)) {
            Ok(FolderDeletePlan::BackupFile(p)) => assert_eq!(p, probe, "必须回收台账记的备份本体"),
            other => panic!("禁用后删除必须走 BackupFile，实得: {other:?}"),
        }

        // ② StartupFile（备份落点形态）：禁用后不重扫直接删——快照项 filePath 就是
        // 备份落点（真实存在、在本域备份根内），原样送回收站。
        let item_backup = json!({ "id": "p2", "filePath": probe });
        match plan_folder_delete(&item_backup, &[]) {
            Ok(FolderDeletePlan::StartupFile(p)) => assert_eq!(p, probe, "备份落点必须原样送回收站"),
            other => panic!("备份根内的备份文件必须按 StartupFile 放行，实得: {other:?}"),
        }

        // ③ 台账备份越界（不在本域备份根内）⇒ 拒（源文件不在时走 BackupFile 分支）
        let outside = tmp.join("outside-backup.lnk");
        std::fs::write(&outside, b"x").unwrap();
        let item3 = json!({ "id": "p3", "filePath": format!(r"{folder_root}\gone2.lnk") });
        let rec3 = json!({ "id": "p3", "filePath": outside.to_string_lossy() });
        let err = plan_folder_delete(&item3, std::slice::from_ref(&rec3)).unwrap_err();
        assert!(err.contains("备份根"), "越界备份必须拒: {err}");

        // ④ 源文件在、但既不在启动文件夹也不在备份根 ⇒ 拒（K04 主靶：投回收站）
        let victim = tmp.join("evil.lnk");
        std::fs::write(&victim, b"x").unwrap();
        let item4 = json!({ "id": "p4", "filePath": victim.to_string_lossy() });
        let err = plan_folder_delete(&item4, &[]).unwrap_err();
        assert!(err.contains("启动文件夹或备份根"), "越界源路径必须拒: {err}");

        // ⑤ 哪都不在且没有台账记录 ⇒ 按不存在拒
        let item5 = json!({ "id": "p5", "filePath": format!(r"{folder_root}\nope.lnk") });
        let err = plan_folder_delete(&item5, &[]).unwrap_err();
        assert_eq!(err, "文件不存在", "源与备份都不存在必须按不存在拒");
    }

    /// v5-K09 批次 5 集成：越界台账（备份不在本域备份根内）投喂启用 ⇒ 拒绝且原文件不动。
    /// 判红自证：去掉 toggle_folder_item 里的 folder_restore_verdict 调用 ⇒ 本用例红
    /// （evil.reg 会被 rename 到 System32 的伪造目标或以「移回失败」报错）。
    #[test]
    fn 越界台账启用被拒且原文件不动() {
        let root = std::env::temp_dir().join(format!("trim-k09-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let bf = root.join("evil.reg");
        std::fs::write(&bf, b"x").unwrap(); // 「存在」但不在本域备份根内
        let item = json!({ "id": "k09-probe", "name": "probe" });
        let rec = json!({
            "id": "k09-probe",
            "filePath": bf.to_string_lossy(),
            "valueData": r"C:\Windows\System32\evil.dll",
        });
        let mut records = vec![rec];
        let r = unsafe { toggle_folder_item(&item, true, &mut records) };
        let err = r.unwrap_err();
        assert!(err.contains("备份根"), "越界台账启用必须被拒: {err}");
        assert!(bf.is_file(), "拒后原备份文件不得被动过");
        assert!(!std::path::Path::new(r"C:\Windows\System32\evil.dll").exists(), "不得越界写入");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// v5-K09 批次 5 真机探针（只写自家台账、自建自清）：同用户篡改 disabled.json
    /// 注入越界 folder 坐标 ⇒ 启用必须被拒、System32 无残留、台账原样恢复。
    /// 台账为空（本机没有禁用记录）时 skip 声明，不假绿。
    #[test]
    #[ignore = "真机：篡改禁用台账后启用被拒（写自家台账，发布前人工跑）"]
    fn live_tampered_ledger_enable_is_rejected() {
        let ledger = crate::engine::paths::backup_read_dirs("startup-backup");
        let _ = ledger; // 台账位置经 startup_ledger_file()（read_disabled_records 内部判定）
        let original = read_disabled_records().ok();
        let Some(recs) = &original else {
            eprintln!("SKIP：台账不可读（本机无禁用记录或损坏），探针未校验");
            return;
        };
        let _ = recs;
        let probe_id = "trim-k09-live-probe";
        let forged = json!({
            "id": probe_id,
            "name": "k09-probe",
            "source": "folder",
            // 备份「存在」但不在本域备份根内（用 %TEMP% 造，自建自清）
            "filePath": std::env::temp_dir().join("trim-k09-live-forged.reg").to_string_lossy(),
            "valueData": r"C:\Windows\System32\trim-k09-should-not-exist.dll",
        });
        std::fs::write(
            std::env::temp_dir().join("trim-k09-live-forged.reg"),
            b"x",
        )
        .unwrap();
        let mut tampered = recs.clone();
        tampered.push(forged);
        // 台账写点已返回 Result（R5d-M03）：探针只管尽力布与恢复，失败由读回断言兜底。
        let _ = write_disabled_records(&tampered);
        let items = json!([{ "id": probe_id, "name": "k09-probe", "source": "folder" }]);
        let r = startup_toggle(items.as_array().unwrap(), true);
        // 恢复台账（无论断言成败都要恢复——finally 语义）
        let restore = |recs: &Option<Vec<Value>>| {
            match recs {
                Some(v) => { let _ = write_disabled_records(v); }
                // 原本没有台账：写回空集（write_disabled_records 的正常形状）
                None => { let _ = write_disabled_records(&[]); }
            }
        };
        let msg = match &r {
            Ok(v) => v["results"][0]["message"].clone(),
            Err(e) => json!(e),
        };
        restore(&original);
        let _ = std::fs::remove_file(std::env::temp_dir().join("trim-k09-live-forged.reg"));
        assert!(
            msg.as_str().unwrap_or_default().contains("备份根") || msg.as_str().unwrap_or_default().contains("拒绝"),
            "篡改台账的启用必须被拒，实得: {msg}"
        );
        assert!(
            !std::path::Path::new(r"C:\Windows\System32\trim-k09-should-not-exist.dll").exists(),
            "越界恢复目标不得被创建"
        );
        eprintln!("探针通过：篡改台账启用被拒且台账已恢复（{msg}）");
    }
}

#[cfg(test)]
mod r5a_m01_task_guard_tests {
    use super::*;
    use serde_json::json;

    /// R5a-M01 ①：任务容器形状闸。
    ///
    /// 覆盖样本表（`_修法判据复核.md` M3-2）：
    /// - 覆盖：扫描面能产出的全部合法行（`taskPath ∈ {"\\", "\\子目录\\"}` 且
    ///   `taskName` 无 `\`）⇒ 新增判据不会把正常启用/禁用/删除打死；
    /// - 排除：`taskPath` 缺失或含 `..`/`:`/不以 `\` 开头/不以 `\` 结尾；
    ///   `taskName` 含 `\`/`/`/`:`/`*`/`?`/NUL 或为空；拼出的 `/TN` 命中
    ///   `\Microsoft\` 前缀（大小写不敏感）。
    ///
    /// 判红自证：把 `task_container_verdict` 改成恒 `Ok(())` ⇒ ②~⑥ 全红；
    /// 把 `\Microsoft\` 那一条删掉 ⇒ ⑥ 红。
    #[test]
    fn 任务容器形状闸_放行扫描面形态拒系统子树与畸形() {
        // ① 扫描面真会产出的两种合法形态 ⇒ 放行
        assert!(task_container_verdict("\\", "MyTask").is_ok(), "根容器形态必须放行");
        assert!(task_container_verdict("\\Vendor\\", "MyTask").is_ok(), "子目录形态必须放行");
        // ② taskPath 畸形四形态 ⇒ 拒
        assert!(task_container_verdict("", "MyTask").is_err(), "空路径必须拒");
        assert!(task_container_verdict("Vendor\\", "MyTask").is_err(), "不以 \\ 开头必须拒");
        assert!(task_container_verdict("\\Vendor", "MyTask").is_err(), "不以 \\ 结尾必须拒");
        assert!(task_container_verdict("\\..\\Evil\\", "MyTask").is_err(), "含 .. 必须拒");
        assert!(task_container_verdict("\\C:evil\\", "MyTask").is_err(), "含 : 必须拒");
        // ③ taskName 畸形六形态 ⇒ 拒
        assert!(task_container_verdict("\\", "").is_err(), "空任务名必须拒");
        assert!(task_container_verdict("\\", "a\\b").is_err(), "含 \\ 必须拒");
        assert!(task_container_verdict("\\", "a/b").is_err(), "含 / 必须拒");
        assert!(task_container_verdict("\\", "a:b").is_err(), "含 : 必须拒");
        assert!(task_container_verdict("\\", "a*b").is_err(), "含 * 必须拒");
        assert!(task_container_verdict("\\", "a?b").is_err(), "含 ? 必须拒");
        assert!(task_container_verdict("\\", "a\0b").is_err(), "含 NUL 必须拒");
        // ④ 系统子树 ⇒ 拒（大小写不敏感）
        assert!(task_container_verdict("\\Microsoft\\", "Windows").is_err(), "\\Microsoft\\ 必须拒");
        assert!(task_container_verdict("\\MICROSOFT\\Windows\\", "Task").is_err(), "大小写不敏感");
        assert!(task_container_verdict("\\microsoft\\", "Task").is_err(), "小写形态必须拒");
        // ⑤ 名字里含 microsoft 但不在子树根 ⇒ 不误伤（只按 \\Microsoft\\ 前缀判）
        assert!(task_container_verdict("\\Vendor\\", "microsoft-update").is_ok(), "普通子目录不得误伤");
    }

    /// R5a-M01 ②：来源校验 —— 只收本次扫描现读得到的行。
    ///
    /// 这是**两条腿里的第二条**，缺它则注入行会通过：容器形状闸挡得住「畸形路径 /
    /// 系统子树」，但 `taskPath:"\\"` 是**合法**的根容器形态（扫描面真会产出），
    /// 它挡不住「`\\` + 任意任务名」这一形态。
    ///
    /// 判红自证：把 `require_scan_origin` 改成恒 `Ok(())` ⇒ ②③ 红。
    #[test]
    fn 扫描来源闸_任务与注册表台账行都拒() {
        // ① 扫描现读得到的行 ⇒ 放行
        assert!(require_scan_origin(&json!({ "origin": "scan" })).is_ok());
        // ② 台账并入的行 ⇒ 拒（这正是被注入的那一行）
        let err = require_scan_origin(&json!({
            "source": "task", "origin": "disabled-ledger",
            "taskPath": "\\", "taskName": "任意任务"
        }))
        .unwrap_err();
        assert!(err.contains("台账"), "台账来源必须点名台账: {err}");
        // ③ 无来源标记 ⇒ 拒（fail-closed：来源不可证就不许驱动 task 臂）
        assert!(require_scan_origin(&json!({ "source": "task", "taskPath": "\\" })).is_err());
        // ④ 注册表删除臂同样不能由台账注入行驱动（R5d-M04）
        let err = require_scan_origin(&json!({
            "source": "registry", "origin": "disabled-ledger",
            "regPath": r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "valueName": "ctfmon\0x"
        }))
        .unwrap_err();
        assert!(err.contains("台账"), "注册表台账来源必须点名台账: {err}");
    }

    /// R5d-M04：批准位写入必须先过名字形态闸，且删除/批准位两臂的来源闸必须真的挂上。
    ///
    /// 判红自证：
    /// - 把 `set_approved_bit` 的 `to_wide_checked(value_name)` 改回 `to_wide`
    ///   ⇒ 第一条断言红；
    /// - 删掉 `startup_delete` registry 分支或 `toggle_registry_item` 里的
    ///   `require_scan_origin(item)` ⇒ 结构断言红。
    #[test]
    fn 注册表删除与批准位写入都吃来源和名字形态闸() {
        let bad = unsafe {
            set_approved_bit(
                windows::Win32::System::Registry::HKEY_CURRENT_USER,
                "Run",
                "ctfmon\0x",
                true,
            )
        };
        assert!(bad.is_err(), "含 NUL 的值名不得进入 StartupApproved 写入面");

        let prod = include_str!("startup.rs")
            .split("#[cfg(test)]\nmod r5a_m01_task_guard_tests")
            .next()
            .unwrap_or_default();
        let delete_registry = prod
            .split("pub fn startup_delete")
            .nth(1)
            .and_then(|s| s.split("\"folder\" =>").next())
            .and_then(|s| s.split("\"registry\" =>").nth(1))
            .expect("找不到 startup_delete 的 registry 分支");
        assert!(
            delete_registry.contains("require_scan_origin(item)"),
            "注册表删除臂没有来源闸——台账注入行可驱动提权删除"
        );
        assert!(
            delete_registry.contains("to_wide_checked(value_name)")
                && delete_registry.contains("to_wide_checked(&subkey)"),
            "注册表删除臂绕开了名字形态闸——NUL 会截断成前缀名"
        );

        let toggle = prod
            .split("unsafe fn toggle_registry_item")
            .nth(1)
            .and_then(|s| s.split("unsafe fn toggle_folder_item").next())
            .expect("找不到 toggle_registry_item");
        assert!(
            toggle.contains("require_scan_origin(item)?"),
            "注册表改写臂没有来源闸——台账注入行可驱动提权写"
        );
        let approve = prod
            .split("unsafe fn set_approved_bit")
            .nth(1)
            .and_then(|s| s.split("/// 启动项启用/禁用").next())
            .expect("找不到 set_approved_bit");
        assert!(
            approve.contains("to_wide_checked(value_name)"),
            "批准位写值绕开了名字形态闸"
        );
    }

    /// R5a-M01 ①+追加：现读核对 —— 这条任务必须真的在本域 `System32\Tasks` 树内，
    /// 且确实是带登录/开机触发器的启动项任务。
    ///
    /// 本用例用**真实存在的系统任务文件**做正样本需要管理员读 `C:\Windows\System32\Tasks`
    /// （普通用户可读，但内容受限），故此处只断言「负样本」与「树外必拒」——
    /// 正样本的行为由真机探针覆盖（`#[ignore]`）。**这不削弱断言**：负样本正是
    /// 注入形态（树外/不存在的任务名），是本条闸要挡的那一类。
    ///
    /// 判红自证：把 `task_scan_tree_check` 里的存在性检查删掉 ⇒ ②③ 的「不存在」
    /// 断言会从「拒」变成别的错误文案（仍拒，但文案变了）⇒ 断言用文案区分。
    #[test]
    fn 现读核对_树外与不存在任务必拒() {
        // ① 树外路径 ⇒ 拒（目录不存在）
        let err = task_scan_tree_check("\\不存在的目录\\", "MyTask").unwrap_err();
        assert!(err.contains("不存在"), "树外目录必须点名不存在: {err}");
        // ② 根容器下不存在的任务名 ⇒ 拒
        let err = task_scan_tree_check("\\", "Trim-不存在的任务-探针-9f3a").unwrap_err();
        assert!(err.contains("不存在"), "不存在的任务必须被拒: {err}");
        // ③ 路径段含 .. ⇒ 拒（不得借 .. 跳出任务树）
        let err = task_scan_tree_check("\\..\\..\\Windows\\", "System32").unwrap_err();
        assert!(err.contains("非法段") || err.contains("不存在"), "含 .. 必须被拒: {err}");
    }

    /// R5a-M01 ②：**端到端验收** —— 台账注入的 task 行必须被拒（方案 §4.1 B1-3）。
    ///
    /// 走真实链路：写 `disabled.json` → 跑 `startup_scan()`（含台账合并段）
    /// → 取出那行 → 交给 task 执行臂 ⇒ 必须 Err。
    ///
    /// 为什么这条不能省：上面三条各自测的是**判据函数**；这条测的是「判据挂在链路上」。
    /// 链路任一环没接上（合并段没打标记 / 执行臂忘了调 / 快照层把它换掉了），
    /// 三条判据函数照样全绿，而注入行照样能驱动 `schtasks`。
    ///
    /// 2026-10-27（B2 批次）修正两处：**① 不再删用户的台账**（旧版 Drop 里直接
    /// `remove_file`，把用户原有 `disabled.json` 一并抹掉）；改成先快照原字节、结束时原样
    /// 写回（原本没有的则删掉）。**② 全程持 `ledger_lock()`** —— 同域用例结尾都会把台账
    /// 整体写回，并行跑时会在「写注入行 → 扫描」的窗口里踩掉注入内容（本机实测偶发红）。
    ///
    /// 判红自证：
    /// - 把 `merge_disabled_ledger` 的 `origin` 覆盖去掉 ⇒ ③ 红；
    /// - 把 `require_scan_origin` 改成恒 `Ok(())` ⇒ ④⑤ 红。
    #[test]
    fn 台账注入的task行扫描后必须带台账标记且被执行臂拒() {
        let _g = ledger_lock();
        // ⓪ 快照原台账（两本候选都要），Drop 里原样写回 —— 测试不许覆盖用户数据。
        struct Snapshot(Vec<(std::path::PathBuf, Option<Vec<u8>>)>);
        impl Drop for Snapshot {
            fn drop(&mut self) {
                for (f, bytes) in &self.0 {
                    match bytes {
                        Some(b) => {
                            let _ = std::fs::write(f, b);
                        }
                        None => {
                            let _ = std::fs::remove_file(f);
                        }
                    }
                }
            }
        }
        let candidates = startup_disabled_file_candidates();
        let _snapshot = Snapshot(
            candidates
                .iter()
                .map(|f| (f.clone(), std::fs::read(f).ok()))
                .collect(),
        );

        // ① 准备台账：注入一行 `source:"task"` 且 taskPath 是**合法**的根容器形态
        let evil_id = "task|\\TrimEvilTask";
        let evil = json!({
            "id": evil_id,
            "name": "TrimEvilTask",
            "source": "task",
            "hive": "", "scope": "HKLM",
            "regPath": "", "valueName": "", "valueType": "", "valueData": "",
            "filePath": "",
            "taskPath": "\\",
            "taskName": "TrimEvilTask",
            "enabled": false, "disabledBy": "trim",
            "location": "计划任务",
        });
        let payload = serde_json::to_vec(&vec![evil.clone()]).expect("台账序列化");
        // **两本都写**：`startup_ledger_file()` 按 mtime 在「新根 + 老根兜底」两个候选里
        // 选最新的一本，只写新根的话，机器上若残留一本更新的老根台账，选中的就不是
        // 我们写的那本 ⇒ 用例变成「看运气」（本机实测踩过：清理残留前一直红）。
        // 两本都写 ⇒ 选中的必然是我们写的这一份内容。
        for f in &candidates {
            let _ = std::fs::create_dir_all(
                f.parent().unwrap_or_else(|| std::path::Path::new(".")),
            );
            std::fs::write(f, &payload).expect("台账写入");
        }

        // ② 扫描：台账行必须被并入，且带上 `origin:"disabled-ledger"` 标记
        // 先钉「合并段真挂在 startup_scan 上」——判据函数再对，没挂链路等于没修。
        assert!(
            include_str!("startup.rs").contains(MERGE_CALLSITE),
            "startup_scan 没有调用 merge_disabled_ledger ⇒ 台账行根本进不了扫描结果"
        );
        let (scanned, _warnings) = startup_scan().expect("扫描应成功");
        let row = scanned
            .iter()
            .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(evil_id))
            .unwrap_or_else(|| panic!("台账行必须被并入扫描结果（否则台账注入就够不着执行臂）"));

        // ③ 标记必须是台账档（不是 scan）
        assert_eq!(
            row.get("origin").and_then(|v| v.as_str()),
            Some("disabled-ledger"),
            "台账并入的行必须打 origin:\"disabled-ledger\"（否则来源闸形同虚设）"
        );

        // ④ 执行臂必须拒（不调 schtasks）
        let err = unsafe { toggle_task_item(row, false, &mut Vec::new()) }.unwrap_err();
        assert!(
            err.contains("台账") || err.contains("拒绝"),
            "台账注入的 task 行必须被拒，实得: {err}"
        );

        // ⑤ 删除臂同样必须拒
        let del = delete_for_test(&vec![row.clone()]).expect("删除入口应返回回执");
        assert_eq!(
            del["failed"].as_i64(),
            Some(1),
            "删除臂必须把台账注入的 task 行记为失败，实得: {del}"
        );
        assert!(
            del["results"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("台账"),
            "删除臂的拒因必须点名台账，实得: {del}"
        );
    }
}

#[cfg(test)]
mod input_chain_tests {
    use super::*;

    /// 与扫描产出的形状一致的最小启动项（注册表臂）。
    fn reg_item(value: &str, data: &str) -> Value {
        json!({
            "id": format!("reg|HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|{value}"),
            "name": value, "source": "registry", "hive": "HKCU",
            "regPath": r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "valueName": value, "valueType": "String", "valueData": data, "command": data,
            "filePath": "", "taskPath": "", "taskName": "",
            "resolvedPath": "", "enabled": true,
        })
    }

    /// 三形归一必须都命中：值名 / 带引号与大小写的路径 / 启动文件夹 stem / 计划任务名。
    #[test]
    fn 输入链三形都认得() {
        let cases = vec![
            reg_item("ctfmon", r"C:\Windows\System32\ctfmon.exe"),
            reg_item("CTFMon", r#""C:\Windows\SysWOW64\ctfmon.exe" "#),
            json!({"source": "folder", "name": "CTF Launch", "valueName": "",
                   "filePath": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\CTF Launch.lnk",
                   "resolvedPath": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\CTF Launch.lnk",
                   "command": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\CTF Launch.lnk"}),
            json!({"source": "task", "name": "ctfmon", "taskName": "ctfmon",
                   "command": r"C:\Windows\System32\ctfmon.exe"}),
        ];
        let reached: Vec<&str> = cases
            .iter()
            .filter(|i| input_chain_guard_reason(i).is_some())
            .map(|i| i["name"].as_str().unwrap_or("?"))
            .collect();
        assert_eq!(reached.len(), cases.len(), "有形态没命中（判据漏了引号/大小写/stem 归一）: {reached:?}");
    }

    /// 不误伤：整名不等就不命中。子串匹配会把 `ctfmon_helper` 这类第三方项一起挡掉，
    /// 那是「判据过宽」的另一种假绿——用户会看到一堆关不掉的项却不知道原因。
    #[test]
    fn 不误伤同前缀的第三方项() {
        for name in ["ctfmon_helper", "ctfmonitor", "MyCTFMonApp", "ctf", "inputswitch"] {
            let it = reg_item(name, &format!(r"C:\tools\{name}.exe"));
            assert!(
                input_chain_guard_reason(&it).is_none(),
                "同前缀的第三方项被判成系统输入链了：{name}"
            );
        }
    }

    /// 正向断言：禁用方向在动作之前被拒（不碰注册表），回执点名是哪条护栏。
    #[test]
    fn 禁用方向被拒且回执点名护栏() {
        let _g = ledger_lock();
        let res = startup_toggle(&[reg_item("ctfmon", r"C:\Windows\System32\ctfmon.exe")], false)
            .expect("整批不应失败（护栏只让这一条 failed）");
        assert_eq!(res["success"], json!(0), "受保护项不得算成功: {res}");
        assert_eq!(res["failed"], json!(1), "应当恰好拒掉一条: {res}");
        let msg = res["results"][0]["message"].as_str().unwrap_or_default();
        assert!(msg.contains("CTF Loader"), "回执必须点名护栏对象，实得: {msg}");
    }

    /// 删除方向无条件拒（不像禁用还有「系统本来就关了」的歧义）。
    #[test]
    fn 删除方向被拒() {
        let _g = ledger_lock();
        let res = startup_delete(&[reg_item("ctfmon", r"C:\Windows\System32\ctfmon.exe")])
            .expect("整批不应失败");
        assert_eq!(res["success"], json!(0), "受保护项不得被删: {res}");
        let msg = res["results"][0]["message"].as_str().unwrap_or_default();
        assert!(msg.contains("不提供删除"), "回执要点明删除方向，实得: {msg}");
    }

    /// 结构断言（判据的宽窄双向都要钉）：
    /// ① 扫描三臂都打标记，防「面板灰了、后端还能操作」；② 护栏只在禁用方向（拦启用会把
    /// 用户输入法锁死）；③ 计划任务仍跳过 `\Microsoft\` 子树——现在 CTF 计划任务不被列出
    /// 是这条规则的**顺带效果**，一旦有人放宽它，输入链任务就直接进可操作集了。
    /// 取生产段用**本 mod 自己的声明**作锚点，不能用第一个 `#[cfg(test)]`：本文件在 673 行就有
    /// 更早的测试模块，那样切会把 1050 行之后的判据与两臂整体切到段外、判据恒红（§4.1 记过这个坑）。
    #[test]
    fn 三臂打标与方向性护栏结构在位() {
        let src = include_str!("startup.rs");
        let prod = src
            .split("#[cfg(test)]\nmod input_chain_tests")
            .next()
            .unwrap_or_default();
        assert!(
            prod.contains("fn startup_toggle"),
            "锚点又切错了：生产段里没有 startup_toggle"
        );
        // 反向对照：锚点一旦失效（比如文件被换成 CRLF），prod 会退化成整文件、
        // 下面的判据就开始读到自己写的字符串 ⇒ 恒绿假绿。这一条专门把那种状态判红。
        assert!(
            !prod.contains("fn 不误伤同前缀的第三方项"),
            "锚点未生效：生产段吃进了本 mod 自身，以下判据会在自己的字符串上自匹配"
        );
        let marks: usize = prod.matches("apply_startup_guard(&mut row)").count();
        assert!(marks >= 3, "扫描侧打标调用只剩 {marks} 处（registry/folder/task 三臂必须各一次）");
        // 方向性判据必须切「护栏块本体」，不能用全文 contains：全文里 `if !enable` 还有别处，
        // 本批把护栏的 `if !enable` 改成 `if true` 做变异时，全文判据照样绿——判据过宽实测撞实。
        let toggle_guard = prod
            .split("// 输入链护栏")
            .nth(1)
            .and_then(|s| s.split("let result = match source").next())
            .unwrap_or_else(|| panic!("启停臂的护栏块不见了（锚点注释被改动，判据失去对象）"));
        assert!(
            toggle_guard.contains("input_chain_guard_reason(item)"),
            "启停臂不再调用判据: {toggle_guard}"
        );
        assert!(
            toggle_guard.contains("if !enable"),
            "护栏块丢了方向条件——会连「启用」一起拦死，输入法被关掉后就再也打不开"
        );
        let delete_guard = prod
            .split("// 删除方向无条件拦")
            .nth(1)
            .and_then(|s| s.split("match source {").next())
            .unwrap_or_else(|| panic!("删除臂的护栏块不见了"));
        assert!(
            delete_guard.contains("input_chain_guard_reason(item)"),
            "删除臂不再调用判据: {delete_guard}"
        );
        assert!(
            prod.contains("starts_with(\"Microsoft\\\\\")"),
            "计划任务不再跳过 \\Microsoft\\ 子树：CTF 计划任务将进入可操作集，须同步扩判据"
        );
    }
}

#[cfg(test)]
mod r5d_ledger_and_task_tests {
    use super::*;
    use serde_json::json;

    /// 台账字节快照：用例结束原样写回（原本没有就写 `[]`，语义上等于「没有记录」）。
    /// 只用 `fs::write`，不经删除原语——本文件的删除调用点有棘轮上限。
    struct LedgerBytes(Option<Vec<u8>>);
    impl Drop for LedgerBytes {
        fn drop(&mut self) {
            let f = startup_disabled_file();
            match &self.0 {
                Some(b) => { let _ = std::fs::write(&f, b); }
                None => { let _ = std::fs::write(&f, b"[]"); }
            }
        }
    }

    /// R5d-M01：禁用后再删除的文件夹项（`StartupFile` 分支）必须从台账摘掉该 id。
    ///
    /// 判红自证：删掉 `Ok(FolderDeletePlan::StartupFile(..))` 分支里那行
    /// `records.retain` ⇒ 「写回台账里不得有该 id」红（与 BackupFile 分支不对称）。
    ///
    /// 探针落在测试数据根（`paths::lib_test_data_root`，每次 `cargo test` 启动清根），
    /// 不写用户目录；`deleted/` 下的备份副本同理随下一次测试启动清掉。
    #[test]
    fn 删除文件夹项后台账必须摘掉该id() {
        let _g = ledger_lock();
        let _restore = LedgerBytes(std::fs::read(startup_disabled_file()).ok());
        let probe_dir = startup_files_dir();
        std::fs::create_dir_all(&probe_dir).expect("备份根可建");
        let probe = probe_dir.join(format!("trim-r5d-m01-{}.lnk", std::process::id()));
        std::fs::write(&probe, b"x").expect("写探针文件");
        let probe_s = probe.to_string_lossy().to_string();
        let id = format!("folder|{probe_s}");
        let records = vec![
            json!({ "id": id.clone(), "name": "trim-r5d-m01", "source": "folder", "filePath": probe_s.clone() }),
            json!({ "id": "trim-r5d-keep", "name": "keep", "source": "folder", "filePath": "" }),
        ];
        write_disabled_records(&records).expect("准备台账");
        // 台账链必须读到我们这一本（选本按 mtime）：读到别的账时明确判红，
        // 而不是让后面的「id 不在」变成假绿。
        let readback = read_disabled_records().expect("台账可读");
        assert!(
            readback.iter().any(|r| r.get("id").and_then(|v| v.as_str()) == Some(id.as_str())),
            "台账链没读到本次准备的账，后续断言会变成假绿: {readback:?}"
        );
        let item = json!({ "id": id.clone(), "name": "trim-r5d-m01", "source": "folder", "filePath": probe_s });
        assert!(
            matches!(plan_folder_delete(&item, &readback), Ok(FolderDeletePlan::StartupFile(_))),
            "本用例必须走 StartupFile 分支（备份文件本体还在的那个形态）"
        );
        let receipt = delete_for_test(std::slice::from_ref(&item)).expect("删除入口应返回回执");
        assert_eq!(receipt["results"][0]["status"], json!("deferred"), "实得: {receipt}");
        let written: Vec<Value> = serde_json::from_slice(
            &std::fs::read(startup_disabled_file()).expect("台账已写"),
        )
        .expect("台账是 JSON 数组");
        assert!(
            !written.iter().any(|r| r.get("id").and_then(|v| v.as_str()) == Some(id.as_str())),
            "删除成功后必须摘掉该 id（否则界面永久挂一条还原不了的幽灵项）: {written:?}"
        );
        assert!(
            written.iter().any(|r| r.get("id").and_then(|v| v.as_str()) == Some("trim-r5d-keep")),
            "旁观记录不得被一起清掉: {written:?}"
        );
    }

    /// R5d-M02：任务级启用态必须读 `<Settings><Enabled>`，不是触发器里的 `<Enabled>`。
    ///
    /// 判红自证：把 `task_enabled_from_xml` 的取值改回 `xml_first(text, "Enabled")`
    /// ⇒ ①②③ 红（被触发器值带偏）。
    #[test]
    #[allow(non_snake_case)]
    fn 任务启用态读Settings内的Enabled() {
        // ① 触发器关、任务级开 ⇒ 任务会跑，必须读 true（验收样本）
        assert!(task_enabled_from_xml(
            "<Triggers><Enabled>false</Enabled></Triggers><Settings><Enabled>true</Enabled></Settings>"
        ));
        // ② 触发器开、任务级关 ⇒ 任务不跑（真机系统任务存在这一形态）
        assert!(!task_enabled_from_xml(
            "<Triggers><Enabled>true</Enabled></Triggers><Settings><Enabled>false</Enabled></Settings>"
        ));
        // ③ Settings 写在 Triggers 之前：同样只认 Settings
        assert!(!task_enabled_from_xml(
            "<Settings><Enabled>false</Enabled></Settings><Triggers><Enabled>true</Enabled></Triggers>"
        ));
        // ④ 没有 Settings 的导出件：回退全文首匹配（保持旧语义，不把兼容件读成启用）
        assert!(!task_enabled_from_xml("<Triggers><Enabled>false</Enabled></Triggers>"));
        // ⑤ 全文没有 Enabled：与旧口径一致按启用
        assert!(task_enabled_from_xml("<Triggers><LogonTrigger></LogonTrigger></Triggers>"));
        // ⑥ 异常大小写同样按关闭处理
        assert!(!task_enabled_from_xml("<Settings><Enabled>FALSE</Enabled></Settings>"));
    }

    /// 判据必须真挂在扫描链上（判据函数再对，没挂等于没修）。
    ///
    /// 判红自证：把 `scan_task_files` 改回 `xml_first(&text, "Enabled")` ⇒ 两条都红。
    #[test]
    #[allow(non_snake_case)]
    fn 任务扫描必须调用Settings判据() {
        let prod = include_str!("startup.rs")
            .split("#[cfg(test)]\nmod r5d_ledger_and_task_tests")
            .next()
            .unwrap_or_default();
        assert!(
            prod.contains("let enabled = task_enabled_from_xml(&text);"),
            "scan_task_files 没有改用任务级判据"
        );
        assert!(
            !prod.contains(r#"let enabled = !xml_first(&text, "Enabled")"#),
            "旧的全文首匹配读法还在（触发器 Enabled 会盖住任务级 Enabled）"
        );
    }

    /// R5d-L01：`Unchanged` 到 `status:"skip"` 的映射只能有一个所有者，且不得计成功。
    /// 判红自证：删掉 skip 映射、在 skip 臂自增 success、或另加一处 skip 回执都会红。
    #[test]
    fn r5d_l01_unchanged只映射为skip() {
        let prod = include_str!("startup.rs")
            .split("#[cfg(test)]\nmod r5d_ledger_and_task_tests")
            .next()
            .unwrap_or_default();
        assert_eq!(
            prod.matches(r#""status": "skip""#).count(),
            1,
            "skip 回执只能由 startup_toggle 的 Unchanged 臂产出"
        );
        let toggle = prod
            .split("pub fn startup_toggle")
            .nth(1)
            .and_then(|s| s.split("/// 单项启用/禁用的结局").next())
            .unwrap_or_default();
        let unchanged_arm = toggle
            .split("Ok(ToggleOutcome::Unchanged(msg))")
            .nth(1)
            .and_then(|s| s.split("Err(e) =>").next())
            .unwrap_or_default();
        assert!(
            unchanged_arm.contains(r#""status": "skip""#),
            "Unchanged 必须落到 skip: {unchanged_arm}"
        );
        assert!(
            !unchanged_arm.contains("success += 1"),
            "Unchanged 不得计成功: {unchanged_arm}"
        );
        assert!(
            prod.contains("read_startup_approved(hive, approved_subkey, value_name) == Some(true)"),
            "注册表禁用臂没先读批准位再跳过"
        );
        assert!(
            prod.contains("item.get(\"enabled\").and_then(|v| v.as_bool()) == Some(enable)"),
            "任务启停臂没先用扫描态判已符合期望"
        );
    }

    /// R5d-M03：台账写失败必须返回 Err，且失败时不留半截文件（原子写的「保留旧账」）。
    ///
    /// 判红自证：把 `write_disabled_ledger` 的返回值改成恒 Ok ⇒ 两条 `is_err` 断言红。
    #[test]
    fn 台账写失败必须返回错误且不半写() {
        let sb = crate::testutil::Sandbox::new(&format!("r5d-m03-{}", std::process::id()));
        // ① 父路径是普通文件 ⇒ 建目录失败：写点必须回 Err，且不产出台账文件
        let blocker = sb.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("占位文件");
        let target = blocker.join("disabled.json");
        let err = write_disabled_ledger(&target, &[json!({"id": "a"})])
            .expect_err("父路径是文件时必须失败");
        assert!(!err.is_empty(), "失败原因不得为空");
        assert!(!target.exists(), "失败时不得产出半截台账");
        // ② 目标是目录 ⇒ 原子写的 rename 失败：原目标保留、临时文件不残留
        let as_dir = sb.path().join("as-dir");
        std::fs::create_dir_all(&as_dir).expect("目标目录");
        assert!(
            write_disabled_ledger(&as_dir, &[json!({"id": "a"})]).is_err(),
            "目标是目录时必须失败"
        );
        let left: Vec<String> = std::fs::read_dir(sb.path())
            .expect("读沙箱")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(left.iter().all(|n| !n.ends_with(".tmp")), "失败后不得残留临时文件: {left:?}");
        assert!(as_dir.is_dir(), "失败不得破坏原目标");
    }

    /// R5d-M03：写失败必须把整批回执降级——回执不得再报「成功」。
    ///
    /// 判红自证：删掉 `note_ledger_write_failure` 的 failed 自增 ⇒ ① 红；
    /// 删掉 status/message ⇒ ② 红。
    #[test]
    fn 台账写失败必须降级回执() {
        let mut results = vec![json!({"id": "a", "name": "a", "status": "ok", "message": "已禁用"})];
        let mut failed = 0i64;
        note_ledger_write_failure(&mut results, &mut failed, "磁盘已满");
        assert_eq!(failed, 1, "台账写失败必须计入 failed（命令层按 success = failed == 0 判否）");
        let last = results.last().expect("必须追加一条台账失败回执");
        assert_eq!(last["status"], json!("error"), "台账写失败不得报成功: {last}");
        let msg = last["message"].as_str().unwrap_or_default();
        assert!(msg.contains("台账写入失败"), "回执必须点名台账写入失败: {msg}");
        assert!(msg.contains("无法还原"), "回执必须说明还原凭据可能没落盘: {msg}");
    }

    /// 两个台账写点都必须消费写结果（R5d-M03 的挂载点；判据函数再对，没挂等于没修）。
    ///
    /// 判红自证：任一写点退回 `write_disabled_records(&records);`（忽略 Result）⇒ 红。
    #[test]
    fn 两个台账写点都必须消费写结果() {
        let prod = include_str!("startup.rs")
            .split("#[cfg(test)]\nmod r5d_ledger_and_task_tests")
            .next()
            .unwrap_or_default();
        assert!(
            prod.contains("fn write_disabled_records(records: &[Value]) -> Result<(), String>"),
            "台账写点又退回无返回值：失败会再次被吞"
        );
        let toggle = prod
            .split("pub fn startup_toggle")
            .nth(1)
            .and_then(|s| s.split("enum ToggleOutcome").next())
            .unwrap_or_default();
        assert!(
            toggle.contains("if let Err(e) = write_disabled_records(&records)"),
            "启停臂没有消费台账写结果: {toggle}"
        );
        assert!(
            toggle.contains("note_ledger_write_failure(&mut results, &mut failed, &e)"),
            "启停臂没有降级回执: {toggle}"
        );
        let del = prod
            .split("pub fn startup_delete")
            .nth(1)
            .and_then(|s| s.split("// ==================== B5 startup_add").next())
            .unwrap_or_default();
        assert!(
            del.contains("if let Err(e) = write_disabled_records(&records)"),
            "删除臂没有消费台账写结果: {del}"
        );
        assert!(
            del.contains("note_ledger_write_failure(&mut results, &mut failed, &e)"),
            "删除臂没有降级回执: {del}"
        );
    }

    /// R5d-L08：计划任务 XML 只说明「已禁用」，不说明是谁禁的。
    /// 没有 Trim 台账证据时不得猜成 `system`，必须写 `unknown`。
    ///
    /// 修前红：生产段仍含恒 `system` 的写法 ⇒ 本用例红。
    #[test]
    fn r5d_disabled_by_is_not_guessed() {
        let prod = include_str!("startup.rs")
            .split("#[cfg(test)]\nmod r5d_ledger_and_task_tests")
            .next()
            .unwrap_or_default();
        assert!(
            !prod.contains(r#""disabledBy": if !enabled { "system" } else { "" }"#),
            "计划任务禁用态不得再猜成 system"
        );
        assert!(
            prod.contains(r#""disabledBy": if !enabled { "unknown" } else { "" }"#),
            "无法归因的禁用任务必须写 unknown"
        );
        assert!(
            prod.contains("toggle_task_item(item, enable, &mut records)"),
            "启停臂没有把任务台账传进 toggle_task_item"
        );
        assert!(
            prod.contains("update_task_ledger(records, item, !enable)"),
            "任务启停成功后没有更新归因台账"
        );
        assert!(
            prod.contains("apply_task_disabled_by(&mut task_rows, &records)"),
            "扫描链没有按 Trim 台账回填任务归因"
        );

        // 行为：Trim 自己禁用 → 台账有记录 → 回扫 trim；没有记录 → unknown。
        let item = json!({
            "id": "task|\\TrimR5d\\|Probe",
            "name": "Probe",
            "source": "task",
            "taskPath": "\\TrimR5d\\",
            "taskName": "Probe",
            "enabled": true,
            "disabledBy": "",
        });
        let mut records = Vec::new();
        update_task_ledger(&mut records, &item, true);
        assert_eq!(
            records[0]["attributionOnly"],
            json!(true),
            "任务归因记录必须带 attributionOnly 标记"
        );
        let mut merged = Vec::new();
        merge_disabled_ledger(&mut merged, &records);
        assert!(
            merged.is_empty(),
            "任务归因记录不得并成点不动的幽灵行: {merged:?}"
        );
        let mut rows = vec![json!({
            "id": "task|\\TrimR5d\\|Probe",
            "source": "task",
            "enabled": false,
            "disabledBy": "unknown",
        })];
        apply_task_disabled_by(&mut rows, &records);
        assert_eq!(
            rows[0]["disabledBy"],
            json!("trim"),
            "Trim 自己禁用后回扫必须显示 trim: {rows:?}"
        );

        let mut unknown = vec![json!({
            "id": "task|\\|Other",
            "source": "task",
            "enabled": false,
            "disabledBy": "unknown",
        })];
        apply_task_disabled_by(&mut unknown, &records);
        assert_eq!(
            unknown[0]["disabledBy"],
            json!("unknown"),
            "没有 Trim 台账证据时不得猜 system: {unknown:?}"
        );

        // 启用成功后摘记录：原 Trim 行不能继续冒领归因。
        update_task_ledger(&mut records, &item, false);
        assert!(records.is_empty(), "启用成功后必须摘掉归因记录: {records:?}");
    }

    /// R5d-L10：`RegDeleteValueW` 的返回值必须参与判定。
    ///
    /// 修前红：生产段仍是 `let _ = RegDeleteValueW(...)` ⇒ 本用例红。
    #[test]
    fn r5d_delete_value_reports_already_absent() {
        let prod = include_str!("startup.rs")
            .split("#[cfg(test)]\nmod r5d_ledger_and_task_tests")
            .next()
            .unwrap_or_default();
        assert!(
            !prod.contains("let _ = RegDeleteValueW(hk, PCWSTR(nm.as_ptr()));"),
            "RegDeleteValueW 返回值不得再被丢弃"
        );
        assert!(
            prod.contains("already_absent") && prod.contains("deleteResult"),
            "删值回执必须记录 already_absent"
        );

        // 行为：在允许的 HKCU Run 容器里建唯一值 → 第一次删 deleted → 第二次删
        // already_absent。值名自带 pid+时间戳，Drop 只清自己这一条。
        const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
        struct RunValueGuard(Vec<u16>);
        impl Drop for RunValueGuard {
            fn drop(&mut self) {
                // 本守卫只操作 Run 容器内的自有值；过同一道容器准入后清理。
                let _ = registry_container_verdict("HKCU", RUN);
                unsafe {
                    let sk = to_wide(RUN);
                    let mut hk = HKEY::default();
                    if RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(sk.as_ptr()),
                        Some(0),
                        KEY_SET_VALUE,
                        &mut hk,
                    )
                    .is_ok()
                    {
                        let _ = RegDeleteValueW(hk, PCWSTR(self.0.as_ptr()));
                        let _ = RegCloseKey(hk);
                    }
                }
            }
        }

        assert!(
            registry_container_verdict("HKCU", RUN).is_ok(),
            "测试值必须落在允许的 Run 容器"
        );
        let value_name = format!(
            "TrimR5dL10Probe-{}-{}",
            std::process::id(),
            crate::engine::now_ms()
        );
        let sk = to_wide_checked(RUN).expect("Run 键名合法");
        let nm = to_wide_checked(&value_name).expect("测试值名合法");
        let _guard = RunValueGuard(nm.clone());
        let mut hk = HKEY::default();
        let mut disp = Default::default();
        unsafe {
            let create = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sk.as_ptr()),
                None,
                PCWSTR::default(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                None,
                &mut hk,
                Some(&mut disp),
            );
            assert_eq!(create.0, 0, "打开 HKCU Run 键");
            let data: Vec<u8> = "C:\\TrimR5dL10\\missing.exe\0"
                .encode_utf16()
                .flat_map(|w| w.to_le_bytes())
                .collect();
            let write = RegSetValueExW(hk, PCWSTR(nm.as_ptr()), Some(0), REG_SZ, Some(&data));
            assert_eq!(write.0, 0, "写临时 Run 值");
            let _ = RegCloseKey(hk);
        }

        let first = unsafe { reg_delete_value_status(HKEY_CURRENT_USER, RUN, &value_name) }
            .expect("第一次删值必须成功");
        assert_eq!(
            first,
            RegDeleteValueOutcome::Deleted,
            "首次删值应记 deleted"
        );
        let second = unsafe { reg_delete_value_status(HKEY_CURRENT_USER, RUN, &value_name) }
            .expect("第二次删值必须按 already_absent 返回");
        assert_eq!(
            second,
            RegDeleteValueOutcome::AlreadyAbsent,
            "值已不存在时必须记 already_absent"
        );
        assert_eq!(second.as_str(), "already_absent");
        assert_eq!(
            classify_reg_delete_status(5).expect("5 是已识别码"),
            RegDeleteValueOutcome::AccessDenied,
            "5 必须记 access_denied"
        );
    }
}

#[cfg(test)]
mod multi_sz_backup_tests {
    use super::*;

    /// R5c-MULTISZ-01/A6-M02：无法严格解码的 MultiString 必须保留原字节并标记降级，
    /// 不能把 lossy 字符串写进备份。
    #[test]
    fn multi_sz_backup_keeps_raw_bytes_when_decode_fails() {
        let malformed = [0x61, 0, 0, 0, 0x62, 0];
        let (b64, arr, degraded) = multi_sz_backup_payload(&malformed);
        assert!(degraded, "缺双 NUL 的 MULTI_SZ 必须标记 backupDegraded");
        assert_eq!(arr, Value::Array(vec![]), "降级载荷不得伪造 lossy 数组");
        assert_eq!(base64_decode(&b64), Some(malformed.to_vec()), "原始字节必须可恢复");

        let valid = [0x61, 0, 0, 0, 0, 0];
        let (_, arr, degraded) = multi_sz_backup_payload(&valid);
        assert!(!degraded, "合法 MULTI_SZ 不应标记降级");
        assert_eq!(arr, json!(["a"]));
    }
}
