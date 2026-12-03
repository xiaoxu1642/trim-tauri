//! native 跨域助手（v3 D1）
//!
//! 只放**多模块共享**的东西：宽字符串编解码、环境变量展开、注册表路径解析、
//! 文件名片名化、备份目录枚举。单域 helper 留在所属文件，不为「看着像工具」搬进来。
//! 可见性用 `pub(super)`：对外仍由 `native/mod.rs` 的 `pub use` 决定，模块树内自由调用。


use std::ffi::OsStr;
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use std::os::windows::ffi::OsStrExt;
/// C 字符串解码的硬上限（元素数）。Win32 结构体未初始化/无 NUL 终止符时，原实现
/// 的 `take_while` 会一直读到相邻内存的越界位置 —— UB/崩溃。加上限后最坏只是截断，
/// 不再越界。32768 个 u16 = 64 KiB，远大于任何真实路径/键名/设备名（Win32 上限 32K）。
const MAX_C_STR_UNITS: isize = 32_768;

/// 从 `*const u16` 以 null 结尾宽字符串构造 String（null 指针返回空串）
/// 从 `*const u16` 以 null 结尾宽字符串构造 String（NUL 截断真源，v4 审查统一入口）。
/// 定长 UTF-16 数组（如 `PROCESSENTRY32W.szExeFile: [u16; 260]`）也走这里传 `.as_ptr()`——
/// 整体 `from_utf16_lossy(&array)` 会把尾部填充的 NUL 带进字符串，比较判据必然不命中。
pub unsafe fn wide_str(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let len = (0isize..MAX_C_STR_UNITS).take_while(|&i| *ptr.offset(i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

/// 注册表字符串解码失败的原因（A5 审查条目「注册表字符串奇数字节不得静默丢尾」）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RegStringDecodeError {
    /// 字节数是奇数 —— UTF-16 码元必须成对，最后一个字节是**半个字符**。
    /// 旧写法 `chunks_exact` 会直接丢掉这个尾字节：
    /// 三个字节的 REG_SZ 被解成只剩首字符（尾字符被静默吞掉），
    /// 调用方拿到的是一个「看起来正常、其实缺尾巴」的值名。
    OddBytes(usize),
}

impl std::fmt::Display for RegStringDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegStringDecodeError::OddBytes(n) => {
                write!(f, "注册表字符串字节数为奇数（{n}），最后半个字符无法解码")
            }
        }
    }
}

/// 注册表字符串（REG_SZ / REG_EXPAND_SZ 原始字节）的**唯一**解码出口。
///
/// 口径：
/// - 小端 u16 序列；遇到**首个 NUL** 截断（REG_SZ 的终止符）；
/// - **不 trim**：尾随空格是值名的一部分，trim 会把两个不同的值名合并成一个；
/// - 字节数为奇数 ⇒ `Err(OddBytes)`，绝不静默丢尾；
/// - UTF-16 不可解码（孤立代理项）⇒ 有损解码 + 返回标记。
pub(crate) fn decode_reg_utf16(bytes: &[u8]) -> Result<String, RegStringDecodeError> {
    if bytes.len() % 2 != 0 {
        return Err(RegStringDecodeError::OddBytes(bytes.len()));
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

/// 从 `*const u8` 以 null 结尾 ANSI 字符串构造 String
pub(super) unsafe fn pstr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let len = (0isize..MAX_C_STR_UNITS).take_while(|&i| *ptr.offset(i) != 0).count();
    String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).to_string()
}

/// Rust str → null 结尾宽字符串（全仓唯一实现：v3 C-1 把 `wide_str_from_str`、
/// `uninstall::helpers::to_wide`、早期 `contextmenu::to_wide16` 与 elevate/aidesc 的
/// 内联 `wide` 全部收敛到此；禁止再写第二份）
pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Rust str → null 结尾宽字符串，**先过名字形态闸**（R5c-M01 / A6-M05）。
///
/// 与 [`to_wide`] 的差别只有一处：拒内嵌 NUL 与控制字符。为什么必须拒：
/// `PCWSTR` 以**第一个 NUL** 为串尾 ⇒ `to_wide("a\0b")` 交给 Win32 的是 `"a"` ——
/// 「判定的名字」与「执行的名字」不是同一个（红线⑨）。值名方向此前**全仓零闸**
/// （键路径方向由 `protect::normalize_reg_target` 兜住，值名方向没人管）。
///
/// 写/删/建面一律吃本版；读面继续吃 [`to_wide`]（读到一个截断名不产生破坏性副作用，
/// 且读面判据要与磁盘现状对拍，改闸面会让既有夹具大面积漂移）。
///
/// 错误码用 `87`（ERROR_INVALID_PARAMETER）：调用方把它渲染成「名字非法」，
/// 与「键不存在(2)/拒绝访问(5)」区分得开。
pub(crate) fn to_wide_checked(s: &str) -> Result<Vec<u16>, u32> {
    if crate::engine::protect::name_has_control_chars(s) {
        return Err(87);
    }
    Ok(to_wide(s))
}

/// 展开环境变量（%VAR%）——委托给原生扫描器的唯一实现
/// `trim_finder::cleanup_scan::expand_env_path`（P0 统一，规则库最终优化方案 2026-09-27）。
///
/// 为什么不再自己展开：旧白名单版按**字面大小写**做字符串替换，规则库里的
/// `%WINDIR%`（大写）匹配不上白名单的 `"windir"` → 执行侧永远展不开，
/// `expand_glob_dirs` 拿字面量路径去 read_dir → 0 文件、状态 ok，正是
/// 「扫描命中、执行 0 删」的根因（printSpoolCache 实锤）。扫描侧用
/// `env::var_os`，Windows 语义下大小写不敏感，从未出过这个问题。
pub(super) fn expand_env(s: &str) -> String {
    trim_finder::cleanup_scan::expand_env_path(s)
}

/// P0 fail-closed 判据：展开结果里残留 %TOKEN% 即路径无效。
/// 统一走扫描器实现，避免执行侧再造一份残留检测（与 expand_env 同理）。
pub(super) fn first_unexpanded_token(s: &str) -> Option<String> {
    trim_finder::cleanup_scan::first_unexpanded_token(s)
}

/// 注册表子键拆分唯一实现：把 `/` 折成 `\`、逐段 `trim`、比较时大写、拒空段。
pub(crate) fn split_reg_subkey(subkey: &str) -> Option<(String, Vec<String>)> {
    if subkey.trim().is_empty() {
        return None;
    }
    let segs: Vec<String> = subkey
        .replace('/', "\\")
        .split('\\')
        .map(|s| s.trim().to_uppercase())
        .collect();
    if segs.iter().any(String::is_empty) {
        return None;
    }
    let hive = match segs[0].as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
        _ => return None,
    };
    Some((hive.to_string(), segs[1..].to_vec()))
}

/// 注册表执行子键归一唯一实现：横线单分隔、大写、拒空段；不接裸 hive。
pub(crate) fn normalize_reg_subkey(subkey: &str) -> Option<String> {
    let (_, segs) = split_reg_subkey(subkey)?;
    Some(segs.join("\\"))
}

/// 解析注册表路径为 (hive, subkey)
pub(super) fn parse_reg_path(reg_path: &str) -> Option<(HKEY, String)> {
    let rp = reg_path.trim();
    if rp.starts_with("HKEY_CURRENT_USER") || rp.starts_with("HKCU") {
        let rest = rp.splitn(2, '\\').nth(1).unwrap_or("");
        Some((HKEY_CURRENT_USER, rest.to_string()))
    } else if rp.starts_with("HKEY_LOCAL_MACHINE") || rp.starts_with("HKLM") {
        let rest = rp.splitn(2, '\\').nth(1).unwrap_or("");
        Some((HKEY_LOCAL_MACHINE, rest.to_string()))
    } else {
        None
    }
}

pub(super) fn safe_name(name: &str) -> String {
    name.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

/// 在多份同名候选文件里取**最近修改**的那份（同刻并列时偏向列表第一位）。
///
/// R5b-M12（v7.2 C06）：这是「按 mtime 取最新」的唯一实现——启动项台账
/// （`startup.rs`）与路径 glob（`paths_scan.rs`）都走它。并列语义是判据的一部分：
/// **严格大于才替换**，所以调用方把「优先根」放在列表第一位即可（启动项写入根
/// 在 `backup_read_dirs` 的第一位）。
pub(super) fn pick_newest_file(paths: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    let mut best: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    for p in paths {
        let Ok(md) = p.metadata() else { continue };
        let Ok(t) = md.modified() else { continue };
        match &best {
            Some((bt, _)) if *bt >= t => {}
            _ => best = Some((t, p.clone())),
        }
    }
    best.map(|(_, p)| p)
}

/// 跨候选根收集外设备份分片（`backup_<stamp>_*.reg`），按修改时间倒序。
///
/// 注意：这不是「取最新」的第二份实现——它返回**全部**命中文件（调用方要整批还原），
/// 排序只是让「最近一批」排在前面；「多根里挑唯一一份」仍只走 `pick_newest_file`（N7）。
/// 单独成函数只为让「新老两根都要收、且一起排时间」这条能被单测钉住：真正的还原要跑
/// `reg.exe import`，快速组碰不得。只认一根会出现「老根有三月那批、新根有今天那批，
/// 还原挑错一批」的错账（v2-M19 收口后两根都可能有条目）。
pub(super) fn collect_peripheral_backup_files(dirs: &[std::path::PathBuf]) -> (Vec<std::path::PathBuf>, usize) {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    let mut unreadable = 0usize;
    for d in dirs {
        match std::fs::read_dir(d) {
            Ok(rd) => {
                for e in rd.flatten() {
                    let p = e.path();
                    let hit = p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("backup_") && n.ends_with(".reg"))
                            .unwrap_or(false);
                    if hit {
                        files.push(p);
                    }
                }
            }
            // 根本不存在 = 「没备份过」，不是读失败；其它错误（权限/IO）必须计数
            // （A1-M05，v7.2 C06）。
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unreadable += 1,
        }
    }
    files.sort_by(|a, b| {
        let ta = a.metadata().and_then(|m| m.modified()).ok();
        let tb = b.metadata().and_then(|m| m.modified()).ok();
        tb.cmp(&ta)
    });
    // sort_by 是稳定排序：mtime 并列时保持候选顺序（`backup_read_dirs` 写入根在前），
    // 与 pick_newest_file 的「严格大于才替换」同一条并列裁决（R5b-M12）。
    (files, unreadable)
}

/// 删除失败原因分档（R4，2026-10-15）——把 io::Error 折成四档，供清理执行链与网速报告
/// 清空链共用（§5.16/N6：判据只此一份，调用点各写一遍 match 就是第二份实现）。
///
/// 分码口径沿用同一条判据：ACCESS_DENIED 与 SHARING_VIOLATION 必须分开说——前者提权重试
/// 有意义，后者提权没用（该判据原由重启后删登记链提出，登记/查看/撤回整条退役后只此一处）。
/// 注意**不能只看 `ErrorKind`**（1.99 实测）：ACCESS_DENIED(5) 的 kind 是
/// `PermissionDenied`，而 SHARING_VIOLATION(32) 的 kind 是 `Uncategorized`——
/// 只看 kind 的实现在这条链上会漏掉占用族，必须读 raw code。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeleteFailureKind {
    /// ERROR_ACCESS_DENIED(5)：权限不足（提权重试可能有效）
    Denied,
    /// ERROR_SHARING_VIOLATION(32)/ERROR_LOCK_VIOLATION(33)：被占用（关程序后重试）
    Busy,
    /// ERROR_FILE_NOT_FOUND(2)/ERROR_PATH_NOT_FOUND(3)：删除时已消失（无需重试）
    Gone,
    /// 其余：不猜（计数进「失败」总账）
    Other,
}

pub(crate) fn classify_delete_error(e: &std::io::Error) -> DeleteFailureKind {
    match e.raw_os_error() {
        Some(5) => DeleteFailureKind::Denied,
        Some(32) | Some(33) => DeleteFailureKind::Busy,
        Some(2) | Some(3) => DeleteFailureKind::Gone,
        // Windows 文件操作错误恒带 raw code，这里只是拿不到 code 时的近似：
        // 宁可把权限/不存在分开，也别再混回「被占用」。
        _ => match e.kind() {
            std::io::ErrorKind::PermissionDenied => DeleteFailureKind::Denied,
            std::io::ErrorKind::NotFound => DeleteFailureKind::Gone,
            _ => DeleteFailureKind::Other,
        },
    }
}

/// Kudu S2（2026-10-16）：文件「身份证」的出生时间分量（UNIX 纪元起纳秒）。
/// 与扫描器侧 `cleanup_scan.rs::birthtime_ns` 同口径（跨 crate 不能共享代码，共识写在注释）：
/// 读不到/早于纪元 → 0（= 无基线，删除侧对 0 不拦；父链重解析复检仍兜底）。
pub(crate) fn birthtime_ns_of(md: &std::fs::Metadata) -> u64 {
    md.created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v4/P2-2（R5-M01 根因形态）：定长 UTF-16 数组必须按 NUL 截断 —— 整体
    /// `from_utf16_lossy(&[u16; 260])` 会把尾部填充的 NUL 一起带进字符串，与
    /// "explorer.exe" 的等值比较恒不命中（重启资源管理器 100% 失效还谎报「没有运行中的」）。
    #[test]
    fn wide_str_truncates_fixed_array_at_nul() {
        let mut buf = [0u16; 260];
        for (i, c) in "explorer.exe".encode_utf16().enumerate() {
            buf[i] = c;
        }
        assert_eq!(unsafe { wide_str(buf.as_ptr()) }, "explorer.exe");
        // 反向对照：旧写法确实带 NUL（本用例为它而立；若旧写法也相等，对照就失效了）
        let old = String::from_utf16_lossy(&buf);
        assert_ne!(old, "explorer.exe", "旧写法若也相等，本用例失去对照意义");
        assert!(old.starts_with("explorer.exe\u{0}"));
    }

    /// R4（2026-10-15）：删除失败分档把「权限 / 占用 / 已消失」分开 —— 关键是 5 与 32
    /// 必须分开（提权对前者有用、对后者没用）；而 std 把两者的 kind 都折成 PermissionDenied，
    /// 所以先钉「只看 kind 判不出差异」这个前提，再钉 raw code 分档。
    #[test]
    fn delete_error_classification_splits_denied_from_busy() {
        use super::DeleteFailureKind::*;
        let w = |code: i32| classify_delete_error(&std::io::Error::from_raw_os_error(code));
        // 前提（采集，1.99 实测）：5 → PermissionDenied；32 → 不是它（Uncategorized）。
        // 只看 kind 的实现在这条链上会漏掉占用族——raw code 判读的存在理由就在这里。
        assert_eq!(
            std::io::Error::from_raw_os_error(5).kind(),
            std::io::ErrorKind::PermissionDenied,
            "前提变了：5 的 kind 不再是 PermissionDenied"
        );
        assert_ne!(
            std::io::Error::from_raw_os_error(32).kind(),
            std::io::ErrorKind::PermissionDenied,
            "前提变了：32 的 kind 与 5 相同——本判据的存在理由需要复核"
        );
        // 判定：四个码各归各档
        assert_eq!(w(5), Denied, "ACCESS_DENIED 是权限不足");
        assert_eq!(w(32), Busy, "SHARING_VIOLATION 是占用（不是权限）");
        assert_eq!(w(33), Busy, "LOCK_VIOLATION 与共享冲突同族");
        assert_eq!(w(2), Gone, "FILE_NOT_FOUND：删除时已消失");
        assert_eq!(w(3), Gone, "PATH_NOT_FOUND：删除时已消失");
        assert_eq!(w(145), Other, "未映射码不猜");
        // 兜底近似（raw code 拿不到时；Windows 上实际不可达）
        assert_eq!(classify_delete_error(&std::io::Error::new(std::io::ErrorKind::PermissionDenied, "x")), Denied);
        assert_eq!(classify_delete_error(&std::io::Error::new(std::io::ErrorKind::NotFound, "x")), Gone);
        assert_eq!(classify_delete_error(&std::io::Error::new(std::io::ErrorKind::TimedOut, "x")), Other);
    }

    /// 注册表字符串的奇数字节必须显式判错，**不得静默丢尾**。
    ///
    /// 旧写法 `chunks_exact` 把字节数为奇数的 REG_SZ 悄悄解成只剩首字符
    /// —— 尾字符被吞掉，调用方拿到一个「看起来正常、其实缺尾巴」的值名。
    /// 破坏自证：把 `decode_reg_utf16` 改回裸 `chunks_exact` ⇒ 本用例红。
    #[test]
    fn reg_string_odd_bytes_not_silently_dropped() {
        // ① 奇数字节 ⇒ Err（带字节数），不得返回任何字符串。
        let err = decode_reg_utf16(&[b'A', 0x00, b'B']).expect_err("奇数字节必须判错");
        assert_eq!(err, RegStringDecodeError::OddBytes(3));
        assert!(
            err.to_string().contains('3'),
            "错误消息必须带字节数（便于定位）：{err}"
        );

        // ② 偶数字节正常解码；首个 NUL 截断。
        assert_eq!(
            decode_reg_utf16(&[b'A', 0x00]).expect("偶数字节必须可解码"),
            "A"
        );
        // 首个 **u16 值为 0** 处截断（`[b'A',0x00]` 是 'A'，后面 `[b'B',0x00]` 是 'B'）。
        assert_eq!(
            decode_reg_utf16(&[b'A', 0x00, b'B', 0x00, 0x00, 0x00]).expect("首个 NUL 截断"),
            "AB"
        );
        assert_eq!(decode_reg_utf16(&[]).expect("空值可解码"), "");

        // ③ 不 trim：尾随空格是值名的一部分。
        assert_eq!(
            decode_reg_utf16(&[b'A', 0x00, b' ', 0x00]).expect("尾随空格必须保留"),
            "A "
        );

        // ④ 非 BMP 字符（代理对）必须原样保留，不得被替换符顶掉。
        let emoji: Vec<u16> = "🎮".encode_utf16().collect();
        let mut bytes = Vec::new();
        for u in &emoji {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(
            decode_reg_utf16(&bytes).expect("非 BMP 必须可解码"),
            "🎮"
        );
    }

    /// P1-04a：真 ACL 条件不是每个本机都有，先钉纯判据分档；真机 SKIP 留发布记录。
    #[test]
    fn classify_delete_error_denied_stays_separate_from_gone_and_occupied() {
        use DeleteFailureKind::{Denied, Gone, Other};
        assert_eq!(classify_delete_error(&std::io::Error::new(std::io::ErrorKind::PermissionDenied, "x")), Denied);
        assert_eq!(classify_delete_error(&std::io::Error::new(std::io::ErrorKind::NotFound, "x")), Gone);
        assert_eq!(classify_delete_error(&std::io::Error::new(std::io::ErrorKind::WouldBlock, "x")), Other);
    }
}
