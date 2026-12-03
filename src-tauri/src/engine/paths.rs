//! 数据目录解析与遗留数据迁移（迁移方案 D5 / R15）
//!
//! 目录口径（与 Electron 版逐条对齐）：
//! - 便携模式：<exe 目录>\Trim.portable 存在 → 数据目录 <exe 目录>\data
//! - 标准模式：%APPDATA%\com.xiaoxu.trim（Tauri identifier 目录；Electron 版为 %APPDATA%\Trim）
//! - 更早版本：%APPDATA%\CleanTool（Electron 版启动时也做同样迁移）
//!
//! Phase 1 起新目录与旧目录并存：启动时做一次性搬迁（旧目录保留、可重跑），
//! 搬迁清单含 `Local State`——Electron safeStorage 的 OSCrypt 主密钥在那里，
//! 不搬走则 settings.json 的 dpapi:v1: 密钥无法解密（Phase 0 第 6 项实测结论）。

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
// P0-2A/B：根级 reparse 判据的唯一真源在 protect，本文件只负责把「根 ⇄ 可信基」
// 这一层关系算出来（data_root_base），不复制判据。
use super::protect;
use super::log;

const APP_NAME: &str = "Trim";
/// 与 tauri.conf.json identifier 一致（升级链不断，D5）
pub const IDENTIFIER: &str = "com.xiaoxu.trim";
const PORTABLE_MARKER: &str = "Trim.portable";

/// 保留期裁剪的执行结果（A-03）：`removed` 是真正送进回收站的份数，
/// `failed` 是读目录失败这类「裁剪没做成」的条数，`reason` 带失败坐标
/// （目录 + 原因），供调用方写日志时不必自己再拼一遍。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PruneOutcome {
    pub removed: usize,
    pub failed: usize,
    pub reason: Option<String>,
}

/// 从旧数据目录一次性搬迁的文件清单。
/// 判据只有一条：**丢了用户就恢复不了 / 要重做** 的才进这里。
/// - D5 原有清单含 `Local State` = OSCrypt 主密钥载体；`checkup.json` 与
///   `system-info.json` 按「可重扫缓存」判据移出（见各自条目），清单长度不在注释里记数，
///   以 `MIGRATION_FILES` 数组现算为准
/// - `optimizer-backups.json` = 优化项的**值级注册表备份**；不搬过去，「还原」就只能
///   退化成反向判据，原来那个具体值再也回不来了（用户改完 Defender/UAC 想还原会失败）
/// - `bench-history.json` = 用户的历史测速/测速记录，重跑成本高且属个人数据
/// 不进清单的：`checkup.json` 之类扫描缓存（可重扫，见下方 `scan_cache_file`）、
/// `system-info.json`（同为缓存：`overview.rs` 首部就写明"首扫落盘、之后读缓存、
/// `refresh=true` 强扫"，与刚移出的 `checkup.json` 同一判据）、`cache`（可再生）、
/// `redist`（可重下）、`logs`/`tmp`（运行期产物）。
const MIGRATION_FILES: &[&str] = &[
    "appearance.json",
    "settings.json",
    "optimization-state.json",
    // 审查 M15：`checkup.json` 原先在本清单里，而同一个文件块下方（`scan_cache_file`）
    // 就把体检结果定义为「可重扫的扫描缓存」—— 与上面「丢了就恢复不了」的判据自相矛盾。
    // 按判据移出：首次启动不带旧体检结果，用户重跑一次体检即可（只读、秒级）。
    // 审查 v2-L10：`system-info.json` 与它同判据（可 `refresh=true` 重采），一并移出。
    "paths.json",
    "Local State",
    "optimizer-backups.json",
    "bench-history.json",
];

/// M1-L03：迁移完成标记（最后写）。此前用 `appearance.json` 当总闸——它先复制成功、
/// 后续文件失败时，剩余文件永远不会再补。标记独立于任何业务文件，只有本轮
/// missing-only 对账无失败才落盘。
const MIGRATION_MARKER: &str = ".migration-complete";

/// 需整体搬迁的**目录**清单（逐文件、缺失才复制）。同上加判据。
/// - `backgrounds`    用户手工导入的背景图
/// - `fonts`          用户导入字体的副本（不搬则字体设置里的"导入字体"整条失效）
/// - `startup-backup`     禁用启动项的原文件备份，「恢复」依赖它
/// - `peripheral-backup`  外设设置的 .reg 备份，「还原」依赖它
/// - `fileclean-backup`   删除清单（哪些文件被移进了回收站的凭据），丢了就无从交代删了什么
///
/// 不在列：contextmenu 的注册表备份 —— 实测 PS 时代脚本 `cm_backup.ps1`（已退役）写的是
/// `%USERPROFILE%\Desktop\右键菜单备份_<时间戳>`，本来就在桌面、不随数据目录迁移。
///
/// ⚠️ 审查 v2-M19（备份根分叉，2026-09-29 已收口）：这几处写侧原先硬编码
/// `%APPDATA%\Trim\*-backup`，于是便携模式下新产生的备份仍落在宿主机漫游目录、带不走，
/// 标准与便携实例还共写同一批目录。现在写入恒走 `app_data_dir()`，读取保留「新根 + 老根」
/// 双候选，唯一寻址口是 [`backup_write_dir`] / [`backup_read_dirs`]。
///
/// 但**同一本账有两份副本时不能按"新根优先"取**：迁移只是按名复制一次，而收口前所有写入都
/// 落老根，于是老根那份往往更新。新根优先会把用户后来禁用的启动项从界面里抹掉，而系统里它们
/// 还禁用着——台账取本口径见 `engine::native::startup_ledger_file`（取最近修改的那本）。
///
/// 这条注释此前还把写侧算到 PowerShell 头上（`startup_*.ps1`、`peripheral_apply.ps1`
/// 那批旧轨脚本）——它们在 S3 退役后已不存在，
/// 现在 `src-tauri/ps/` 只剩 1 个脚本（optimizer_build.ps1）、`grep -i appdata` 零命中，写侧全在 Rust
/// （`engine/native/` 的启动项与外设备份、`commands/cleanup/backup.rs` 的注册表备份）。
/// 留着错坐标比不留更坏：下一个人会去改一个不存在的文件。
const MIGRATION_DIRS: &[&str] = &[
    "backgrounds",
    "fonts",
    "startup-backup",
    "peripheral-backup",
    "fileclean-backup",
    // 规则库目录（决策清单 D1=A）：里面是用户下载的签名规则包、更新源覆盖与
    // 防回滚水位线——重做要重新联网取包并重新验签，按「丢了要重做」判据必须搬。
    // `uninstall` 同批进来是因为两个规则库必须同一口径，留一半会让便携模式只对半成立。
    "cleanup",
    "uninstall",
];

// N1（2026-09-29）**刻意不把 `cleanup-reg-backup` / `cleanup-files-backup` /
// `uninstall-reg-backup` 加进 MIGRATION_DIRS**，改走 `backup_read_entries` 兜底读，理由两条：
// ① 第二段迁移的闸门是「新根没有 appearance.json 才跑」，存量用户的新根早就有了 ⇒ 补清单
//   对他们一次都不会执行，等于修了个不生效的开关；兜底读对他们立刻生效。
// ② 便携模式的迁移目标在 U 盘上（`exe/data/`），把宿主机 `%APPDATA%\Trim` 里的历史备份
//   整批复制过去既拖慢首启动（这批可能有几百 MB），又把用户的本机路径带上共享介质。
// 结论：备份的"看得见 + 还能还原"由读取兜底负责，搬迁不是必要环节。

/// 集成测试数据根环境变量名的**唯一真源**（X1-M01）。
///
/// 读取侧在本文件，写入侧在 `tests/common/mod.rs`；写入侧直接引用本常量，
/// 不再各写一份字面量。门禁 `tools/check-tests-helper-parity.mjs` 对拍：
/// tests/ 里再出现该字符串字面量即判红。
pub const TEST_DATA_ROOT_ENV: &str = "TRIM_TEST_DATA_ROOT";

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 便携判定。开发期恒标准模式（对齐 Electron 的 `!app.isPackaged`），
/// 否则 target/debug 会被误判为便携盘。
pub fn is_portable() -> bool {
    !cfg!(debug_assertions) && exe_dir().join(PORTABLE_MARKER).is_file()
}

fn appdata_dir() -> PathBuf {
    PathBuf::from(std::env::var("APPDATA").unwrap_or_default())
}

/// 本应用数据目录（便携模式为 exe 目录 data 子目录）
pub fn app_data_dir() -> &'static PathBuf {
    DATA_DIR.get_or_init(|| {
        // C08（v7.2 R6b-M01🔴）：测试数据根优先。两侧注入互不越界，详见
        // [`lib_test_data_root`] 的文档——顺序即语义：测试根不可能是生产根。
        //
        // 两轨各自包在 cfg 里（而不是 cfg(test) 块 + 裸生产代码）：lib 单测构建下
        // 生产轨整段不存在，不会有「return 之后不可达」的 unreachable_code 警告
        // （AGENTS §4 零警告线；集成测试链的是非 cfg(test) 的 rlib，走不到本块）。
        #[cfg(test)]
        {
            let root = lib_test_data_root().clone();
            // 扫描器的名单根与主进程同源注入（N2 口径）：测试根下同样隔离，
            // 否则排除/忽略名单会读到真实根的用户名单，删除面在测试里失真。
            trim_finder::util::set_data_roots(root.clone(), legacy_data_dir());
            return root;
        }
        #[cfg(not(test))]
        {
            // 集成测试启动器（tests/common/mod.rs）注入；普通 release 进程
            // 不经 cargo test 运行、没有这个变量 ⇒ 生产行为逐字节不变。
            if let Ok(root) = std::env::var(TEST_DATA_ROOT_ENV) {
                if !root.is_empty() {
                    let dir = PathBuf::from(root);
                    trim_finder::util::set_data_roots(dir.clone(), legacy_data_dir());
                    return dir;
                }
            }
            let dir = if is_portable() {
                exe_dir().join("data")
            } else {
                appdata_dir().join(IDENTIFIER)
            };
            // N2（2026-09-29）：数据根一旦确定就把根注入原生扫描器。放在这里而不是各处记得调，
            // 理由是「谁能拿到数据根，谁就顺手把scanner 的名单根定下来」——漏注入的后果是
            // 排除/忽略名单按空处理，删除面**变大**（用户明确排除过的东西重新进候选），
            // 那比多排除更危险。`tools/check-fail-closed.mjs` D 段钉住这条注入。
            trim_finder::util::set_data_roots(dir.clone(), legacy_data_dir());
            dir
        }
    })
}

/// lib 单测的隔离数据根（C08 / v7.2，R6b-M01🔴 的修复载体）。
///
/// 背景：`cargo test` 曾把测试夹具写进**真实**数据根——`optimization-state.json` 的
/// `prefs.recent` 被 `e10` 夹具覆盖成 `id0..id11`，用户「最近使用」整列失真
/// （2026-10-19 现场：10 个 `__cleanup*` 假条目，mtime 22:26:54，小旭拍板留作证据）。
///
/// 机制分两侧，**互不越界**：
/// - lib 单测（本 crate 被 `cargo test` 编译为单测二进制时 `cfg(test)` 为真）：
///   无条件走本函数，不依赖环境变量——编译进单测二进制的只有测试代码，没有生产
///   调用方，无需开关，也就不存在「忘设变量」的假绿路径。
/// - 集成测试（`tests/` 链接的是**非** `cfg(test)` 的 rlib，走不到本分支）：由测试
///   启动器 `tests/common/mod.rs` 注入 `TRIM_TEST_DATA_ROOT` 环境变量。普通 release
///   进程不经 cargo test 运行、拿不到该变量 ⇒ 「不得据此改生产数据根」由
///   「它根本没有这个变量」保证，而不是靠约定。
///
/// 进程内首次调用即清根：上一次 cargo test 的残留会让「初始状态」类断言假红/假绿
/// （paths 迁移用例与 optimization_state 夹具都踩过「判红实验留残留」）。
#[cfg(test)]
pub(crate) fn lib_test_data_root() -> &'static PathBuf {
    static LIB_ROOT: OnceLock<PathBuf> = OnceLock::new();
    LIB_ROOT.get_or_init(|| {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            // 逐段 join，不写 "target/test-data-root/lib"：`join` 会把正斜杠**原样留在字符串**里，
            // 于是本根下的路径长这样：`C:\...\target/test-data-root/lib\...`。cmd 内建命令
            // （`mklink /J`）把 `/test-data-root` 当开关解析 ⇒ 报「无效参数」，junction 夹具
            // 静默退化成 SKIP（B1 的 restore_pack 探针同病）。一段一路径分隔符才是 Windows 形态。
            .join("target")
            .join("test-data-root")
            .join("lib");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("测试数据根可创建");
        root
    })
}

/// Electron 版数据目录（迁移来源）
pub fn legacy_data_dir() -> PathBuf {
    appdata_dir().join(APP_NAME)
}

/// 更早版本数据目录（CleanTool → Trim 迁移来源）
pub fn older_legacy_data_dir() -> PathBuf {
    appdata_dir().join("CleanTool")
}

pub fn join_data(name: &str) -> PathBuf {
    app_data_dir().join(name)
}

/// 备份类目录的**写入**根（v2-M19 收口）。
///
/// 只允许新根：双写会让两个根长期分叉，出现「还原时看到 A 根、写入落在 B 根」这种
/// 两边都自认正确的状态。规则库收口（决策清单 D1）用的就是同一条纪律。
pub fn backup_write_dir(sub: &str) -> PathBuf {
    app_data_dir().join(sub)
}

/// 备份类目录的**读取**候选，新根在前、取到即用。
///
/// 老根兜底不能删：启动搬迁是一次性「只补不覆盖」，磁盘满、权限异常、或便携盘插过别的
/// 机器，都可能让新根没有那份备份——而备份是「恢复 / 还原」按钮唯一的依据。
pub fn backup_read_dirs(sub: &str) -> Vec<PathBuf> {
    let mut dirs = vec![app_data_dir().join(sub)];
    let legacy = legacy_data_dir().join(sub);
    if legacy != dirs[0] {
        dirs.push(legacy);
    }
    dirs
}

/// 备份类的保留上限（N3，2026-09-29）：与 `delete_manifest::MANIFEST_KEEP`、还原包
/// `KEEP_BATCHES` 同一口径，不新造数字。
pub const BACKUP_KEEP: usize = 50;

/// 跨根列出备份条目：`(路径, 是否来自老根)`，新根在前、**按小写文件名去重**。
///
/// 为什么同名只留新根那份：还原入口是按文件名找实体的（`file` 参数来自渲染层），
/// 同一个名字挂两根会让"还原哪一个"变成掷硬币，而两根同名几乎只可能是搬迁残留的副本。
/// 老根兜底的意义是**让升级前的备份看得见、还能还原**，不是把它们再抄一份进来。
pub fn backup_read_entries(sub: &str) -> Vec<(PathBuf, bool)> {
    read_entries_across_roots(backup_read_dirs(sub))
}

/// `backup_read_entries` 的可注入内核：入参就是"根清单"（第一个算新根，其余算老根），
/// 单测才能拿临时目录测跨根去重与来源标记 —— 直接测上面那个只能对着真实数据根跑，
/// 本机有没有备份会让用例变成"碰巧绿"。
///
/// **只上报文件**：`cleanup-files-backup` 的根里混着 `<规则id>\` 目录，把它们当条目会让
/// "同名以新根为准"变成"新根一个目录屏蔽老根一份真备份"。目录过滤留在这一层，
/// 调用方就不必各写一遍 `is_file()`。
///
/// P0-2B：每个候选根先过 [`protect::inspect_root`]（可信基由本文件的 [`data_root_base`]
/// 给出，不在调用方各写前缀检查）。根自身或父组件是 junction 时整根跳过并把原因写进
/// 日志——否则链接另一头的外部文件会被当"我们的备份"展示，还原按钮点下去就是往那边写。
pub fn read_entries_across_roots(dirs: Vec<PathBuf>) -> Vec<(PathBuf, bool)> {
    read_entries_across_roots_state(dirs).0
}

/// A1-M06：与 [`read_entries_across_roots`] 同源，额外返回「不可读根/条目」计数。
/// 备份列表命令必须把「读坏」与「真的没有备份」分开，不能回 success:true 空集。
pub fn read_entries_across_roots_state(dirs: Vec<PathBuf>) -> (Vec<(PathBuf, bool)>, usize) {
    let mut out: Vec<(PathBuf, bool)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut unreadable = 0usize;
    for (i, dir) in dirs.into_iter().enumerate() {
        let verdict = protect::inspect_root(&dir, data_root_base(&dir).as_deref());
        if !verdict.is_trusted() {
            protect::note_root_skipped(&format!("备份枚举 {i} 号根"), &dir, &verdict);
            unreadable += 1;
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            unreadable += 1;
            continue;
        };
        for ent in rd {
            let Ok(ent) = ent else {
                unreadable += 1;
                continue;
            };
            let path = ent.path();
            // `is_file()` 跟随链接：子项自己是 junction 时它把链接另一头的实体报成
            // "我们有一份备份"。这里只看链接本体（symlink_metadata），reparse 一律不上报。
            let Ok(md) = std::fs::symlink_metadata(&path) else {
                unreadable += 1;
                continue;
            };
            if !md.is_file() || protect::is_reparse(&md) {
                continue;
            }
            let Some(name) = ent.file_name().to_str().map(str::to_string) else { continue };
            let key = name.to_lowercase();
            if seen.iter().any(|s| *s == key) {
                continue;
            }
            seen.push(key);
            out.push((path, i > 0));
        }
    }
    (out, unreadable)
}

/// P0-2A/B：**根与可信基的关系只在本文件（路径工厂）算一次**，调用方一律走这两行。
/// 新根基是 `app_data_dir()`，老根基是 `legacy_data_dir()` / `older_legacy_data_dir()`；
/// 都对不上返回 `None` —— `inspect_root` 在 `None` 下会一路查到文件系统根，只会更严不会放宽。
pub fn data_root_base(dir: &Path) -> Option<PathBuf> {
    [
        app_data_dir().as_path(),
        legacy_data_dir().as_path(),
        older_legacy_data_dir().as_path(),
    ]
    .into_iter()
    .find(|b| starts_with_ci(dir, b))
    .map(PathBuf::from)
}

/// 大小写不敏感的祖先判断（Windows 路径口径）。只做**祖先**判断，不做 reparse 观测——
/// 后者必须走 `symlink_metadata`，`canonicalize` 会跟随链接，两者在本仓不许混用。
fn starts_with_ci(p: &Path, base: &Path) -> bool {
    let n = |s: &Path| s.to_string_lossy().to_uppercase();
    let (a, b) = (n(p), n(base));
    a == b || a.starts_with(&format!("{}\\", b.trim_end_matches(['\\', '/'])))
}

/// 按文件名定位备份实体（新根优先）。还原侧**唯一**的路径解析入口——渲染层只给文件名，
/// 拼路径的权力留在这里，别让调用方各写一遍 `join` 而漏掉老根兜底。
///
/// P0-2B：旧实现 `join(name).is_file()` 会跟随链接——`name` 来自渲染层，若某根里躺着
/// 一个指向受保护文件的 junction，`is_file()` 说"是"，还原就把字节写到那边。现在先看根、
/// 再看**链接本体**是不是普通文件；两处判据与枚举侧同源。
pub fn resolve_backup_file(sub: &str, name: &str) -> Option<PathBuf> {
    // 只认根下的**一层**普通文件：含分隔符的 name 能拼出跨目录路径，先拒
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    for dir in backup_read_dirs(sub) {
        let verdict = protect::inspect_root(&dir, data_root_base(&dir).as_deref());
        if !verdict.is_trusted() {
            protect::note_root_skipped("备份实体定位", &dir, &verdict);
            continue;
        }
        let cand = dir.join(name);
        if let Ok(md) = std::fs::symlink_metadata(&cand) {
            if md.is_file() && !protect::is_reparse(&md) {
                return Some(cand);
            }
        }
    }
    None
}

/// 只保留最近 `keep` 份备份（名字里的毫秒时间戳是定宽 13 位 ⇒ 字典序即时序，与
/// delete_manifest / restore_pack 同姿势）。
///
/// **只管新根**：老根那份是用户升级前的唯一还原依据，删它等于替用户丢掉最后的退路；
/// 读取兜底负责"看得见"，这里负责"我们自己写的地方不无限涨"（N3）。
///
/// 形状 `RegSealed` = 主文件 `<ms>_..._.reg` + 同目录封条 `<该文件名>.meta.json`。
/// 两者必须同生同死：只删主文件会留下孤儿封条，而封条本身也以 `.reg` 结尾……不，封条名是
/// `x.reg.meta.json`，不以 `.reg` 结尾，所以不会被当主文件计数；反过来若只删封条，主文件
/// 就变成"无据可查"，还原侧会按 `missing` 拒 —— 那比留下孤儿更糟。
pub fn prune_backups(dir: &Path, keep: usize) -> PruneOutcome {
    prune_backups_ext(dir, keep, &["reg"])
}

/// 回收站投递的留痕闸（B-01 ③）。
///
/// 三个裁剪出口原来都是 `let _ = send_to_trash_os(...)`：投递失败（回收站不可用、
/// 目标被占用、用户取消）被静默吞掉，而「已裁份数」照加 ⇒ 上报裁掉了其实没裁。
/// 这里改成失败必留 warn（带路径与原因），投递成功才计入已裁份数。
///
/// 投递动作走闭包入参：真机回收站在测试里几乎不会失败，闭包注入是唯一能证明
/// 「失败必留痕」而不是「静默 `let _ =`」的手段。
///
/// 返回值：`Ok(())` = 已投递；`Err(warn 行)` = 投递失败，那一行**已经由
/// [`log::write_log`] 写出**（测试进程只返回不落盘），调用方拿它当失败原因。
fn trash_or_warn<F>(path: &Path, label: &str, send: F) -> Result<(), String>
where
    F: FnOnce(&std::ffi::OsStr) -> Result<(), String>,
{
    match send(path.as_os_str()) {
        Ok(()) => Ok(()),
        Err(reason) => Err(log::write_log(
            "warn",
            &format!("{label} {} 投递回收站失败: {reason}", path.display()),
        )),
    }
}

/// [`prune_backups`] 的形状泛化版（v5 批次 9，D1-M04）：按扩展名清单计数。
/// 原 `prune_backups` 只数 `.reg`——pagefile-backups 全是 `.json`，`prune_backups(50)`
/// 对它恒空转（上限从未生效，盘上 9 个 .json 无界涨）。封条名 `x.reg.meta.json`
/// 以 .reg 开头**不以 .reg 结尾** ⇒ 泛化后同样不参与计数，孤儿封条语义不变。
pub fn prune_backups_ext(dir: &Path, keep: usize, extensions: &[&str]) -> PruneOutcome {
    // P0-2A：先判根再 read_dir。子项各自的 reparse 判定（下方 `reparse` 闭包）挡不住
    // 「根被换成 junction」——那时 read_dir 已经在链接另一头，子项全是别人的文件。
    let verdict = protect::inspect_root(dir, data_root_base(dir).as_deref());
    if !verdict.is_trusted() {
        protect::note_root_skipped("按扩展名计数裁剪", dir, &verdict);
        // A-03：根闸拒绝也是「裁剪没做成」，必须计入失败并带原因，
        // 否则调用方看不到「这批备份没裁」，静默 return 就是原缺陷本身。
        let reason = format!("{}: 根判定未通过（{}）", dir.display(), verdict.reason());
        log::write_log("warn", &format!("保留期裁剪失败 {reason}"));
        return PruneOutcome {
            removed: 0,
            failed: 1,
            reason: Some(reason),
        };
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        log::write_log(
            "warn",
            &format!("保留期裁剪失败 {}: {}", dir.display(), "读取失败"),
        );
        return PruneOutcome {
            removed: 0,
            failed: 1,
            reason: Some(format!("{}: 读取失败", dir.display())),
        };
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| {
            !n.starts_with('.') && extensions.iter().any(|e| {
                n.ends_with(&format!(".{e}"))
                    // 值级还原封条与主文件同生同死：主文件被裁时封条一起走（见下方 seal）
                    && !n.ends_with(".meta.json")
            })
        })
        .collect();
    names.sort();
    let mut removed = 0usize;
    let mut failed = 0usize;
    let mut reason: Option<String> = None;
    while names.len() > keep {
        let oldest = names.remove(0);
        // v2-L4P-33（C-5）：引擎级裁剪出口一律回收站优先（AGENTS §3）。目录受 v2-M19
        // 寻址口约束（backup_write_dir 单根、非外部输入），再加一层 reparse 拒——
        // 链接件进回收站等于把它指向的实体卷进来。
        let main = dir.join(&oldest);
        let mut seal = oldest;
        seal.push_str(".meta.json");
        let seal_path = dir.join(&seal);
        let reparse = |p: &Path| {
            std::fs::symlink_metadata(p)
                .map(|m| crate::engine::protect::is_reparse(&m))
                .unwrap_or(true) // 读不到元数据按 reparse 处理（宁可不清，不误投）
        };
        if !reparse(&main) {
            match trash_or_warn(&main, "保留期裁剪", |p| {
                trim_finder::scan::recycle::send_to_trash_os(p)
            }) {
                Ok(()) => removed += 1,
                Err(line) => {
                    failed += 1;
                    reason.get_or_insert(line);
                }
            }
        }
        if !reparse(&seal_path) {
            if let Err(line) = trash_or_warn(&seal_path, "保留期裁剪封条", |p| {
                trim_finder::scan::recycle::send_to_trash_os(p)
            }) {
                failed += 1;
                reason.get_or_insert(line);
            }
        }
    }
    PruneOutcome {
        removed,
        failed,
        reason,
    }
}

/// 按「Trim 写入的备份名都以 13 位毫秒时间戳开头」形状计数裁剪（v5 批次 9，D1-M05）。
///
/// `startup-backup/deleted`（reg/lnk/xml/任意原扩展名）与 `pagefile-backups`（`<ts>.json`）
/// 的写入形状都是 `{13位ms}[_]…`，扩展名开放 ⇒ 按 stamp 前缀过滤，只裁自己写的文件；
/// `disabled.json` 这类不带 stamp 的文件永不参与计数。回收站优先与 reparse 拒同
/// [`prune_backups`]。
pub fn prune_stamped_files(dir: &Path, keep: usize) -> PruneOutcome {
    // P0-2A：与 prune_backups_ext 同一道根判定（判据同源，见 protect::inspect_root）。
    let verdict = protect::inspect_root(dir, data_root_base(dir).as_deref());
    if !verdict.is_trusted() {
        protect::note_root_skipped("按时间戳计数裁剪", dir, &verdict);
        return PruneOutcome::default();
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        log::write_log(
            "warn",
            &format!("保留期裁剪失败 {}: {}", dir.display(), "读取失败"),
        );
        return PruneOutcome {
            removed: 0,
            failed: 1,
            reason: Some(format!("{}: 读取失败", dir.display())),
        };
    };
    let stamp_re = |n: &str| {
        n.len() >= 13
            && n.as_bytes()[..13].iter().all(|b| b.is_ascii_digit())
            && n.as_bytes().get(13).map(|b| *b == b'_' || *b == b'.').unwrap_or(false)
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| !n.starts_with('.') && stamp_re(n))
        .collect();
    names.sort();
    let mut removed = 0usize;
    let mut failed = 0usize;
    let mut reason: Option<String> = None;
    while names.len() > keep {
        let oldest = names.remove(0);
        let p = dir.join(&oldest);
        let reparse = std::fs::symlink_metadata(&p)
            .map(|m| crate::engine::protect::is_reparse(&m))
            .unwrap_or(true);
        if !reparse {
            match trash_or_warn(&p, "按时间戳计数裁剪", |p| {
                trim_finder::scan::recycle::send_to_trash_os(p)
            }) {
                Ok(()) => removed += 1,
                Err(line) => {
                    failed += 1;
                    reason.get_or_insert(line);
                }
            }
        }
    }
    PruneOutcome {
        removed,
        failed,
        reason,
    }
}

/// 规则库目录收口（2026-09-28 决策清单 D1=A）用的三个入口。
///
/// 为什么要这三个而不是各处自己拼路径：清理/残留规则库长期写死 `%APPDATA%\Trim\{cleanup,uninstall}`
/// （Electron 时代的口径），于是便携模式下用户下载的更新落在宿主机漫游目录、带不走；
/// 标准实例与便携实例还共写同一个文件、互相覆盖水位线。收口到 `app_data_dir()` 后
/// 便携模式自动获得「规则随盘走」语义，发版手册 §7.3 的清缓存步骤也能真正覆盖规则。
///
/// 收口必须带**只读兜底**：启动搬迁是一次性「只补不覆盖」，磁盘满/权限异常时新根可能仍空，
/// 此时功能不能断。反过来**写入恒走新根**——双写会让两个根长期分叉，那正是 v2-M19 记下的旧病。

/// 写入用子目录（永远是新根；不存在时由调用方 create_dir_all）
pub fn data_subdir_for_write(rel: &str) -> PathBuf {
    app_data_dir().join(rel)
}

/// 读取用子目录：新根存在 → 新根，否则老根兜底
pub fn data_subdir_for_read(rel: &str) -> PathBuf {
    let fresh = app_data_dir().join(rel);
    if fresh.is_dir() {
        return fresh;
    }
    legacy_data_dir().join(rel)
}

/// 读取用文件：新根有这份 → 新根，否则老根兜底
/// （新根目录已存在但没有这份文件时，也必须回老根——那是搬迁没跑成的典型形态）
pub fn data_file_for_read(rel: &str) -> PathBuf {
    let fresh = app_data_dir().join(rel);
    if fresh.is_file() {
        return fresh;
    }
    legacy_data_dir().join(rel)
}

/// 跨进程「读-改-写」锁的等待上限（R2a-01）。
/// 有限等待而不是无限阻塞：清理回写跑在异步 worker 上，等太久会把响应链拖住；
/// 超时只降级成「这轮回写不算」并留因，清理结果本身不受影响。
pub(crate) const DATA_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// 跨进程独占锁（R2a-01）。锁的必须是**不会被原子替换的独立锁文件**：
/// 数据文件走 temp→rename 替换，锁它等于锁一个随时被换掉的 inode，两个实例可能各锁各的。
///
/// 锁文件放在当前数据根（写根）内：不进 `MIGRATION_FILES/DIRS`、不叫 `.json`（不会被隔离回收器
/// 当成配置隔离件），也不在任何裁剪根里。句柄随本结构体 Drop 关闭，Windows 随之释放字节区间锁。
pub(crate) struct DataFileLock {
    _file: std::fs::File,
}

/// 锁文件路径的唯一出口（跟随当前数据根）
pub(crate) fn data_lock_file(rel: &str) -> PathBuf {
    app_data_dir().join("locks").join(rel)
}

/// 取独占锁；争用时按 25ms 间隔重试到 `wait` 上限。锁文件及其父链落在重解析点上时直接拒用，
/// 避免把锁放进不可信路径。
pub(crate) fn acquire_data_lock(rel: &str, wait: std::time::Duration) -> Result<DataFileLock, String> {
    acquire_lock_path(&data_lock_file(rel), wait)
}

/// [`acquire_data_lock`] 的路径显式版本：测试注入隔离锁路径，生产调用由 rel 推导。
pub(crate) fn acquire_lock_path(path: &Path, wait: std::time::Duration) -> Result<DataFileLock, String> {
    let Some(dir) = path.parent() else {
        return Err("锁文件路径缺少父目录".to_string());
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("创建锁目录失败: {e}"))?;
    if std::fs::symlink_metadata(dir).map(|m| protect::is_reparse(&m)).unwrap_or(false) {
        return Err("锁目录是重解析点，拒用".to_string());
    }
    if std::fs::symlink_metadata(path).map(|m| protect::is_reparse(&m)).unwrap_or(false) {
        return Err("锁文件是重解析点，拒用".to_string());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .map_err(|e| format!("打开锁文件失败（{}）: {e}", path.display()))?;
    lock_exclusive(&file, wait, path)?;
    Ok(DataFileLock { _file: file })
}

#[cfg(windows)]
fn lock_exclusive(file: &std::fs::File, wait: std::time::Duration, path: &Path) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LOCK_FILE_FLAGS,
    };
    use windows::Win32::System::IO::OVERLAPPED;

    let handle = HANDLE(file.as_raw_handle() as _);
    // 字节区间由 OVERLAPPED 的偏移决定；重试用同一个偏移即可，区间仍是同一个 1 字节。
    let mut overlapped = OVERLAPPED::default();
    let flags = LOCK_FILE_FLAGS(LOCKFILE_EXCLUSIVE_LOCK.0 | LOCKFILE_FAIL_IMMEDIATELY.0);
    let deadline = std::time::Instant::now() + wait;
    loop {
        match unsafe { LockFileEx(handle, flags, None, 1, 0, &mut overlapped) } {
            Ok(()) => return Ok(()),
            Err(e) => {
                if std::time::Instant::now() >= deadline {
                    return Err(format!("锁争用或加锁失败（{}）: {e}", path.display()));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
}

/// 非 Windows 构建没有 LockFileEx；生产面只在 Windows，这里退化成不打锁以保编译。
#[cfg(not(windows))]
fn lock_exclusive(_file: &std::fs::File, _wait: std::time::Duration, _path: &Path) -> Result<(), String> {
    Ok(())
}

pub fn log_dir() -> PathBuf {
    app_data_dir().join("logs")
}

pub fn appearance_file() -> PathBuf {
    join_data("appearance.json")
}

pub fn paths_config_file() -> PathBuf {
    join_data("paths.json")
}

pub fn system_info_file() -> PathBuf {
    join_data("system-info.json")
}

/// 扫描结果缓存文件（checkup.json / contextmenu-scan.json 等）
pub fn scan_cache_file(name: &str) -> PathBuf {
    join_data(name)
}

/// 实时网速记录报告目录（cache/realtime-reports，7 天自动清理）
pub fn realtime_report_dir() -> PathBuf {
    app_data_dir().join("cache").join("realtime-reports")
}

/// OSCrypt 主密钥候选来源：先新目录（搬迁副本），后旧目录（未搬迁/搬迁失败时兜底）
pub fn local_state_candidates() -> Vec<PathBuf> {
    vec![
        app_data_dir().join("Local State"),
        legacy_data_dir().join("Local State"),
    ]
}

/// 临时脚本目录：%APPDATA%\<id>\tmp。
///
/// 审查 v2-L2 订正措辞：隔离度**不是本函数施加的** —— 全仓没有任何 ACL API 调用
/// （`SetNamedSecurityInfo`/`CreateSecurityDescriptor` 实测 0 命中，`set_permissions`
/// 在 Windows 上只能改只读位），实际保护来自 `%APPDATA%` 的**每用户默认 DACL**
/// （只有当前用户与 SYSTEM 可写）。本函数只做三件事：建目录、拒把脚本写进被
/// reparse（符号链接/联接点）替换过的目录、目录元数据读不到时具名拒（B-01 ②）。
/// 不用 %TEMP%：那是全局可写目录，提权后执行脚本存在 TOCTOU 本地提权窗口（审查 A1）。
pub fn temp_script_dir() -> Result<PathBuf, String> {
    let dir = app_data_dir().join("tmp");
    if !dir.exists() {
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建临时脚本目录失败: {e}"))?;
    }
    temp_script_dir_verdict(&dir)?;
    Ok(dir)
}

/// 临时脚本目录的**双检**判定（R7-L03，可测形态）。
///
/// 抽成独立函数是为了可测：`temp_script_dir` 依赖真实 `app_data_dir()`，
/// 而这里要能在沙箱里造出「路径是普通目录、但打开后指向别处」的形态。
///
/// B-01 ②：元数据读不到必须**具名拒**。旧形态是 `if let Ok(meta) = …`，
/// 读失败被当成「不是 reparse」直接放行 —— 与 `protect::inspect_root`
/// 的「读不到即不信任」不同口径，等于给「判定时刻目录被删/被换」留了活门。
fn temp_script_dir_verdict(dir: &std::path::Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("临时脚本目录元数据不可读，已拒绝写入: {e}"))?;
    if super::protect::is_reparse(&meta) {
        return Err("临时脚本目录已被替换（符号链接/联接点），已拒绝写入".into());
    }
    // R7-L03：按**目录句柄**再判一次。`symlink_metadata` 判的是「路径现在指向的那个
    // 目录」，而创建临时脚本与判定之间存在时间窗：此刻是普通目录、下一刻被换成
    // junction ⇒ 后续写入落到链接另一头（提权脚本写到别处）。
    // 句柄判的是「打开后真正指向的那个对象」，与路径解析无关。
    let handle_dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if let Some(final_path) = final_path_by_handle(&handle_dir) {
        if !same_fs_path(&final_path, &handle_dir) {
            return Err("临时脚本目录的实际落点与预期不符（目录被换成了链接），已拒绝写入".into());
        }
    }
    Ok(())
}


/// 两个文件系统路径是否指向**同一个**目录（R7-L03 的比较口径）。
///
/// `GetFinalPathNameByHandleW` 给的是 `\\?\C:\...` 形态，`canonicalize()` 给的是
/// `C:\...`；两者都要归一（去 `\\?\` 前缀、去尾分隔符、转小写）才能比。
fn same_fs_path(a: &str, b: &std::path::Path) -> bool {
    let norm = |s: &str| {
        let s = s.trim_start_matches(r"\\?\");
        let s = s.trim_end_matches(['\\', '/']);
        s.to_ascii_lowercase()
    };
    norm(a) == norm(&b.to_string_lossy())
}
/// 按**目录句柄**取最终路径（R7-L03）。
///
/// 路径判据（`symlink_metadata` / `canonicalize`）说的都是「路径现在指向谁」，
/// 而句柄判据说的是「打开之后真正是谁」—— 两者在「判定与使用之间被换掉」时结论相反。
/// 取不到（权限/平台不支持）时返回 `None`：宁可少一道复核，也不把正常路径判死。
#[cfg(windows)]
fn final_path_by_handle(dir: &std::path::Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_MODE,
        GETFINALPATHNAMEBYHANDLE_FLAGS, OPEN_EXISTING,
    };

    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // FILE_FLAG_BACKUP_SEMANTICS：目录要靠它才能打开（无此标志 CreateFileW 拒目录）。
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_MODE(1 | 2 | 4),
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    let mut buf = vec![0u16; 1024];
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, GETFINALPATHNAMEBYHANDLE_FLAGS(0)) } as usize;
    unsafe {
        let _ = CloseHandle(handle);
    }
    if len == 0 || len >= buf.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buf[..len]);
    // 形如 `\\?\C:\Users\...\tmp` —— 去掉 `\\?\` 前缀便于与 dir 比较。
    Some(text.trim_start_matches(r"\\?\").to_string())
}

/// 非 Windows 平台无句柄判据，直接跳过（该平台也不是 Trim 的目标平台）。
#[cfg(not(windows))]
fn final_path_by_handle(_dir: &std::path::Path) -> Option<String> {
    None
}
/// 名单类文件（每行一条路径）的一次性搬迁（N2）。
///
/// 为什么单独一条、且**不走** `MIGRATION_FILES` 那条闸门：那份迁移只在「新根没有
/// appearance.json」时执行，存量用户永远碰不到；而名单是扫描器每轮都要读的活性文件，
/// 不搬就会出现"读取走老根、写入落新根"的两份真相 —— 用户删掉一条排除项，下轮又生效。
/// 搬完只留新根一份可写实体；老根那份原样保留（可重跑、也可人工回退）。合并细则见
/// `migrate_list_files_into`（逐行并集，不是二选一）。
pub fn migrate_list_files_once() -> Option<String> {
    migrate_list_files_into(app_data_dir().as_ref(), &legacy_data_dir())
}

/// 同上，但两个根由入参给 —— 名单合并的判定必须能拿临时目录测，对着真实数据根跑会变成
/// "这台机器恰好没有老名单"式的假绿。
///
/// 合并口径是**逐行并集**，不是"存在即用某一侧"（v2 报告 N2 第 3 条，纠正本仓初版）：
/// 名单是行集合，二选一会让用户在新根加了第一条排除项之后、老根那几十条**整批静默失效**，
/// 而"排除失效"的方向是**多删**，比"看不见备份"更坏。
/// 归一行 = trim → 去尾 `\` → 小写（与 `load_empty_ignore` 同口径），所以只差大小写
/// 或尾斜杠的同一行不会被重复追加 ⇒ 幂等。
///
/// U1-b（2026-10-01）：`cleanup-exclude.txt` 随「排除名单」、`cleanup-custom.txt` 随
/// 「自定义目录」整链下线，均已从本清单摘除。
fn migrate_list_files_into(target: &Path, legacy: &Path) -> Option<String> {
    const LIST_FILES: &[&str] = &["empty-ignore.txt"];
    let normalize = |raw: &str| -> String { raw.trim().trim_end_matches('\\').to_lowercase() };
    let mut moved: Vec<String> = Vec::new();
    for name in LIST_FILES {
        let src = legacy.join(name);
        if !src.is_file() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&src) else { continue };
        let dst = target.join(name);
        if !dst.is_file() {
            // 新根还没有：整份搬过去（老根原件保留，可重跑、也可人工回退）
            if std::fs::create_dir_all(target).is_err() {
                break;
            }
            if std::fs::copy(&src, &dst).is_ok() {
                moved.push(format!("{name}(整份)"));
            }
            continue;
        }
        // 两边都有：只把新根缺的行并进去
        let Ok(cur_text) = std::fs::read_to_string(&dst) else { continue };
        let have: std::collections::HashSet<String> = cur_text
            .lines()
            .map(&normalize)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let mut missing: Vec<String> = Vec::new();
        let mut queued: std::collections::HashSet<String> = std::collections::HashSet::new();
        for line in text.lines() {
            let key = normalize(line);
            if key.is_empty() || key.starts_with('#') || have.contains(&key) || !queued.insert(key) {
                continue;
            }
            missing.push(line.trim().to_string());
        }
        if missing.is_empty() {
            continue;
        }
        let mut merged = cur_text;
        if !merged.ends_with('\n') {
            merged.push('\n');
        }
        merged.push_str(&missing.join("\n"));
        merged.push('\n');
        // 写走原子写：名单是保护面，半截写入会让后面的行整批读不到（= 多删）
        if crate::security::atomic_write_file(&dst, merged.as_bytes()).is_ok() {
            moved.push(format!("{name}(并 {n} 行)", n = missing.len()));
        }
    }
    if moved.is_empty() {
        return None;
    }
    Some(format!("已把名单文件迁入当前数据目录：{}", moved.join("、")))
}

/// 启动迁移：CleanTool → Trim → com.xiaoxu.trim 两段式，均为「仅在目标不存在时复制」。
/// 返回写日志用的说明行；失败一律不阻塞启动（D5）。
pub fn migrate_legacy_once() -> Option<String> {
    let target = app_data_dir().to_path_buf();
    let mut notes: Vec<String> = Vec::new();

    // 第一段：CleanTool → Trim（仅在 Trim 目录整体缺失时）
    // 审查 v2-L10：这一段刻意**不走** MIGRATION_FILES/DIRS 白名单，与第二段口径不同，
    // 不是漏改。判据是风险不对称：白名单漏一项 = 用户数据静默丢失且无法补救，
    // 而整树多带几份 cache/logs 只多占空间、且都是可再生内容。
    // 真正的搬迁闸门在第二段（往**在用的**数据目录里写），那里逐名走清单、有断言守着。
    let legacy = legacy_data_dir();
    let older = older_legacy_data_dir();
    if !legacy.exists() && older.exists() {
        if copy_dir_missing_only(&older, &legacy).is_ok() {
            notes.push("已迁移历史数据目录 CleanTool → Trim".into());
        }
    }

    // 第二段：Trim → com.xiaoxu.trim（M1-L03：独立完成标记，missing-only 对账）
    if legacy.exists() && !target.join(MIGRATION_MARKER).exists() {
        let mut copied = 0usize;
        let mut failed = 0usize;
        for name in MIGRATION_FILES {
            let src = legacy.join(name);
            let dst = target.join(name);
            if !src.is_file() || dst.exists() {
                continue;
            }
            if std::fs::create_dir_all(&target).is_err() {
                failed += 1;
                break;
            }
            match std::fs::copy(&src, &dst) {
                Ok(_) => copied += 1,
                Err(e) => {
                    failed += 1;
                    crate::engine::log::write_log(
                        "warn",
                        &format!("迁移文件失败（保留标记缺失，下次启动重试）: {} -> {}（{e}）", src.display(), dst.display()),
                    );
                }
            }
        }
        if copied > 0 {
            notes.push(format!(
                "已从旧数据目录迁移 {copied} 个文件（含 Local State 密钥载体）；旧目录保留可重跑"
            ));
        }
        // 目录类：同样「缺失才复制」，失败不阻塞启动。
        // 学习库是唯一被两个实例并发回写的迁移文件：先从普通目录清单摘出，
        // 由权威入口在锁下重查、缺失才用原子写发布，避免与刚提交的内容交错覆盖。
        // 其他文件仍按既有顺序与「缺失才复制」语义迁移，不在本包改动范围内。
        let dirs_without_learned: Vec<&str> = MIGRATION_DIRS
            .iter()
            .copied()
            .filter(|name| *name != "uninstall")
            .collect();
        let mut moved_dirs: Vec<String> = Vec::new();
        match migrate_learned_dir_locked_into(&target, &legacy) {
            Ok(true) => moved_dirs.push("uninstall/residue-learned.json(权威锁补位)".to_string()),
            Ok(false) => {}
            Err(e) => {
                failed += 1;
                crate::engine::log::write_log(
                    "warn",
                    &format!("学习库迁移失败（保留标记缺失，下次启动重试）: {e}"),
                );
            }
        }
        // 注意这是**首次启动同步执行**的一次性开销（仅当新目录无 appearance.json 时），
        // fonts/ 可能几十 MB；日志带上目录名与文件数，便于日后排查首启动耗时。
        for name in dirs_without_learned {
            let src = legacy.join(name);
            if !src.is_dir() {
                continue;
            }
            let n = std::fs::read_dir(&src).map(|r| r.count()).unwrap_or(0);
            match copy_dir_missing_only(&src, &target.join(name)) {
                Ok(()) => moved_dirs.push(format!("{name}({n} 项)")),
                Err(e) => {
                    failed += 1;
                    crate::engine::log::write_log(
                        "warn",
                        &format!("迁移目录失败（保留标记缺失，下次启动重试）: {}（{e}）", src.display()),
                    );
                }
            }
        }
        // uninstall 目录里除学习库外的文件沿用原迁移顺序：先补位学习库，
        // 再由 copy_dir_missing_only 逐文件复制；已发布的学习库因目标存在会被跳过。
        let src_uninstall = legacy.join("uninstall");
        if src_uninstall.is_dir() {
            let n = std::fs::read_dir(&src_uninstall).map(|r| r.count()).unwrap_or(0);
            match copy_dir_missing_only(&src_uninstall, &target.join("uninstall")) {
                Ok(()) => moved_dirs.push(format!("uninstall({n} 项)")),
                Err(e) => {
                    failed += 1;
                    crate::engine::log::write_log(
                        "warn",
                        &format!("迁移目录失败（保留标记缺失，下次启动重试）: {}（{e}）", src_uninstall.display()),
                    );
                }
            }
        }
        if !moved_dirs.is_empty() {
            notes.push(format!("已迁移数据子目录：{}", moved_dirs.join("、")));
        }
        // 标记必须最后写：任何文件/目录失败都不写，下一轮继续 missing-only 补齐。
        if failed == 0 {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let marker = format!("{{\"version\":1,\"at\":{at}}}\n");
            if crate::security::atomic_write_file(&target.join(MIGRATION_MARKER), marker.as_bytes()).is_ok() {
                notes.push("数据目录迁移完成标记已写入".into());
            } else {
                crate::engine::log::write_log("warn", "迁移完成标记写入失败，下次启动重试 missing-only 对账");
            }
        }
    }

    if notes.is_empty() {
        None
    } else {
        Some(notes.join("；"))
    }
}

/// 学习库迁移（R2a-01）：同一把锁下重查目标，目标仍缺失才从旧根发布内容。
/// 源文件读错或语义不过按迁移失败留因，留待下次启动重试；不碰其他迁移文件。
/// 两个根由入参给：lib 单测要拿临时根隔离，生产调用由 [`migrate_learned_dir_once`] 传当前根。
fn migrate_learned_dir_locked_into(new_root: &Path, legacy_root: &Path) -> Result<bool, String> {
    let lock_path = new_root.join("locks").join("uninstall").join("residue-learned.lock");
    let _guard = acquire_lock_path(&lock_path, DATA_LOCK_WAIT)?;
    let dst = new_root.join("uninstall/residue-learned.json");
    if dst.exists() {
        // 新根已有该文件：不覆盖，保持既有迁移口径。
        return Ok(false);
    }
    let src = legacy_root.join("uninstall/residue-learned.json");
    if !src.is_file() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(&src)
        .map_err(|e| format!("学习库迁移源读取失败（{}）: {e}", src.display()))?;
    // 只读校验，不让损坏内容直接发布到新根；失败留因，下次启动重试。
    validate_learned_text(&text).map_err(|e| format!("学习库迁移源校验失败（{}）: {e}", src.display()))?;
    if let Some(dir) = dst.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建学习库迁移目标目录失败: {e}"))?;
    }
    crate::security::atomic_write_file(&dst, text.as_bytes())?;
    Ok(true)
}

/// 生产入口：学习库迁移走当前数据根，老根只读兜底。
pub(crate) fn migrate_learned_dir_once() -> Result<bool, String> {
    migrate_learned_dir_locked_into(app_data_dir().as_ref(), &legacy_data_dir())
}

/// 学习库文本校验。本模块不反向依赖 commands 层（check-layering），保留最小结构校验；
/// 完整字段/签名校验仍由 learned::from_text 在权威入口内执行，迁移只挡明显损坏的内容。
fn validate_learned_text(text: &str) -> Result<serde_json::Value, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let rules = v.get("rules").and_then(|x| x.as_array()).ok_or("rules 缺失或非数组")?;
    for r in rules {
        if r.get("id").and_then(|x| x.as_str()).map(|s| s.is_empty()).unwrap_or(true) {
            return Err("规则缺少 id".to_string());
        }
    }
    Ok(v)
}

/// 目录级「缺失才复制」：逐文件递归，已存在的一律跳过（防覆盖用户新数据）
fn copy_dir_missing_only(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_missing_only(&from, &to)?;
        } else if !to.exists() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// 路径比较键（纯词法，不触盘）：`path.resolve(p).toLowerCase()` 的等价物。
///
/// P2-1（审查 2026-10-07）：此前 finder / fileclean / startup / appearance 各有一份
/// 宽严不一的实现（有的只 replace + lowercase、有的走 `std::path::absolute`），
/// 同一路径在不同域可能算成两个键，于是「刚扫到的项」在写操作里被判成「不是本次扫描结果」。
/// 收敛为这里的唯一实现。
///
/// v5-K02 批次 1（R6a-M02）：该「唯一实现」与 protect 判据层的词法归一仍是两份，
/// 差在「设备路径是否拒 / 尾点尾空格是否去 / `//` 是否还原 / 盘符相对是否按盘根拼」。
/// 现并轨为 [`crate::engine::protect::normalize_lexical`] 一份，本函数只做转接。
///
/// v6-K02（P0-1）：本函数是比较键，**永不失败、不触盘**（无 8.3 展开）；fail-closed
/// 是 protect 判据层的安全策略（[`crate::engine::protect::normalize_for_compare`]），
/// 不适用于比较键。对**不可折回形态**（`\\?\Volume{...}` / `\\?\GLOBALROOT\...` /
/// `\\.\` / `\??\`）返回**保留前缀的字面键**（只小写）：verbatim 路径 OS 不做组件
/// 折叠，键也逐字稳定——同形态归并、绝不与普通盘符键塌并（塌并即穿闸；本机
/// pending-delete.json 真实条目即 verbatim 形态，撤回按键匹配，归一变键 = 撤不回）。
pub fn path_key(p: &str) -> String {
    // P1-01b：先与扫描器排除键共用兼容折叠，再走已有词法归一；
    // 保护闸仍只消费 protect::normalize_for_compare，语义不变。
    crate::engine::protect::normalize_lexical(&trim_finder::scan::normalize_path_key_shape(p))
}

#[cfg(test)]
mod p1_01b_tests {
    use super::path_key;

    #[test]
    fn path_key_三形态反例与扫描器归一一致() {
        for (odd, canonical) in [
            (r"c:/tmp/cache/./sub\", r"C:\tmp\cache\sub"),
            (r"C:\tmp\cache\sub. ", r"C:\tmp\cache\sub"),
            (r"\\?\C:\tmp\cache\sub", r"C:\tmp\cache\sub"),
        ] {
            assert_eq!(path_key(odd), path_key(canonical));
        }
    }
}

/// 入参长度闸的唯一口径：**字符数**，不是字节数（v7.2 `R1d-L05`）。
///
/// 为什么要有它：本仓长度闸原先两种写法并存 —— `s.len()` 数 UTF-8 字节，中文目录名
/// 一个字占 3 字节，同一条路径在两种口径下结论不同（字节口径更严 ⇒ 静默拒掉合法路径，
/// 用户看到的是「路径过长」但他数的长度没超）；`chars().count()` 才是用户能数的长度。
/// 新增长度闸一律走这里，别再直接写 `len()`。
pub fn exceeds_char_len(s: &str, max_chars: usize) -> bool {
    s.chars().count() > max_chars
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一个唯一命名的临时根，测试结束自行删除（不依赖 tempfile crate）
    fn sandbox(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trim-paths-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 审查 v2-M13：Tauri v2 的 `$APPDATA` **已经含 identifier**
    /// （crate `path/desktop.rs` 的 `app_data_dir()` = `dirs::data_dir().join(identifier)`，
    /// `path/mod.rs` 又把 `BaseDirectory::AppData` 映射到它）。当初按「`%APPDATA%` 根」的直觉
    /// 写成 `$APPDATA/com.xiaoxu.trim/backgrounds/**`，展开成双份目录 ⇒ 背景图与导入字体
    /// 的 URL 永不命中，也就是 P1 那个「已修好」实际没生效。这条断言钉住「别再多写一层」，
    /// 并顺手确认两个目录仍在白名单里（去掉整条 allow 会让同一个功能以另一种方式坏掉）。
    #[test]
    fn asset_scope_does_not_repeat_identifier() {
        let conf = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tauri.conf.json"))
            .expect("读不到 tauri.conf.json");
        let v: serde_json::Value =
            serde_json::from_str(&conf).expect("tauri.conf.json 不是合法 JSON");
        assert!(
            v["app"]["security"]["assetProtocol"]["enable"] == true,
            "asset 协议未启用，本断言的口径需要先同步"
        );
        let allow = v["app"]["security"]["assetProtocol"]["scope"]["allow"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(!allow.is_empty(), "asset 协议启用但 allow 清单为空");
        let mut seen = Vec::new();
        for item in &allow {
            let s = item.as_str().unwrap_or("");
            let rest = s
                .strip_prefix("$APPDATA/")
                .unwrap_or_else(|| panic!("asset scope 只能用 $APPDATA 根（当前：{s}）"));
            assert!(
                !rest.starts_with(&format!("{IDENTIFIER}/")),
                "asset scope 多写了一层 identifier，会展开成双份目录：{s}"
            );
            seen.push(rest);
        }
        assert!(
            seen.iter().any(|r| r.ends_with("backgrounds/**")),
            "背景图目录被移出 asset 白名单"
        );
        assert!(
            seen.iter().any(|r| r.ends_with("fonts/**")),
            "字体目录被移出 asset 白名单"
        );
        // 白名单只能是静态 glob，且必须收在应用私有目录内（不得出现 .. 或绝对盘符）
        for r in &seen {
            assert!(!r.contains("..") && !r.contains(':'), "asset scope 越界：{r}");
        }
    }

    /// 审查 v7 D1-M01：上一条断言只断「清单形状」，**便携档整条失效时它照样绿**。这里补的是可达性。
    ///
    /// 根因：asset 协议的 `$APPDATA` 由 Tauri 从 identifier 直接推出（`BaseDirectory::AppData`），
    /// 完全不感知本仓的便携判定；便携档数据根是 exe 同级 `data`，于是 `backgrounds` / `fonts`
    /// 两个实际写入目录必然落在任何 allow pattern 之外 —— 症状是背景图与导入字体预览结构性 403。
    ///
    /// 为什么便携态那条断言写的是「必须不命中」而不是「必须命中」：`scope` 是编译期静态清单
    /// （tauri-build 把 conf 烘进二进制），运行期才知道的可移动盘符写不进去。真闭合只能走
    /// 运行期 `asset_protocol_scope().allow_directory()`（本仓已有同款机制：
    /// `commands/cleanup/preview_assets.rs` 的逐文件放行），**不是**往 conf 里塞 pattern，
    /// 也不是把便携根挪回 `%APPDATA%`（那等于取消「数据随盘走」）。
    ///
    /// 判红方式：① 从 conf 删掉 `backgrounds/**` ⇒ 标准档 `reached` 少一项；
    /// ② 把便携根改到 `%APPDATA%` 之下 ⇒ 便携档两条断言同时红（「随盘走」的语义也就没了）。
    #[test]
    fn asset_scope_reachability_split_by_data_root_state() {
        // 静态代理：清单今天的形态是 `$APPDATA/<目录>/**`，`**` 在 Tauri 的
        // require_literal_separator 下仍跨段命中 ⇒ 可达性退化成「目标目录是否落在该目录之下」。
        // 形态一变（出现扩展名 glob、单层 `*`、别的根）这个代理就不成立，必须判红逼人来复核，
        // 不许静默放宽（AGENTS §5.6：glob 语法没实测前宁可不改）。
        let appdata = appdata_dir();
        if appdata.as_os_str().is_empty() {
            eprintln!("skip: 本机无 APPDATA 环境变量，两态数据根无从计算（不判绿也不判红）");
            return;
        }
        let conf = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tauri.conf.json"))
            .expect("读不到 tauri.conf.json");
        let v: serde_json::Value =
            serde_json::from_str(&conf).expect("tauri.conf.json 不是合法 JSON");
        let allow = v["app"]["security"]["assetProtocol"]["scope"]["allow"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        // 基目录 = Tauri 展开 `$APPDATA` 的实际落点（已含 identifier，见上一条断言）
        let base = appdata.join(IDENTIFIER);
        let mut pattern_dirs: Vec<String> = Vec::new();
        for item in &allow {
            let s = item.as_str().unwrap_or("");
            let rest = s
                .strip_prefix("$APPDATA/")
                .unwrap_or_else(|| panic!("asset scope 只能用 $APPDATA 根（当前：{s}）"));
            let dir = rest
                .strip_suffix("/**")
                .unwrap_or_else(|| panic!("清单形态变了，静态代理不再成立、需按上游 glob 语义复核：{s}"));
            pattern_dirs.push(dir.to_string());
        }
        assert!(!pattern_dirs.is_empty(), "asset 清单为空，本断言的口径需要先同步");

        // 目录名的第二处真源：这两个目录同时是「必须随盘走」的迁移对象，名字对不上就是分叉。
        let served: &[&str] = &["backgrounds", "fonts"];
        for name in served {
            assert!(
                MIGRATION_DIRS.contains(name),
                "asset 可达目录 {name} 不在迁移清单里：便携档连目录都不会带过去，可达性更无从谈起"
            );
        }

        let covered = |dir: &std::path::Path| -> Option<String> {
            pattern_dirs
                .iter()
                .find(|p| dir.starts_with(base.join(p.as_str())))
                .cloned()
        };

        // 标准档：两个目录各必须命中一条 pattern，命中对象点名到目录名（不是「没报错」）。
        let standard_root = base.clone();
        let mut reached_standard: Vec<String> = Vec::new();
        for name in served {
            if let Some(p) = covered(&standard_root.join(name)) {
                reached_standard.push(format!("{name}<-{p}"));
            }
        }
        assert_eq!(
            reached_standard.len(),
            served.len(),
            "标准档 asset 可达性缺口（实际命中：{reached_standard:?}，应为 backgrounds/fonts 各一条）"
        );

        // 便携档：数据根 = exe 同级 data（这里直接算，不走 app_data_dir()——lib 单测下它返回隔离根）。
        let portable_root = exe_dir().join("data");
        assert!(
            !portable_root.starts_with(&appdata),
            "便携根落回 %APPDATA% 之下 ⇒ 「数据随盘走」不成立，本断言与上面的标准档口径都要重定：{portable_root:?}"
        );
        let reached_portable: Vec<String> = served
            .iter()
            .filter_map(|name| covered(&portable_root.join(name)).map(|p| format!("{name}<-{p}")))
            .collect();
        assert!(
            reached_portable.is_empty(),
            "静态清单居然覆盖了便携根 —— 说明有人往 conf 里塞了非 $APPDATA 根或改了便携根，运行期放行这条腿的必要性必须重新裁决：{reached_portable:?}"
        );
    }

    /// v2-M19 备份根收口的口径：写入恒新根，读取第一位=写入根、后面挂老根兜底。
    /// 两根在开发/标准形态下必然不同（`com.xiaoxu.trim` vs `Trim`），所以候选是 2 条；
    /// 断言写成"包含老根"而不是"第二条就是老根"，是为了让以后加第三本历史根（CleanTool）
    /// 时不必改这条测试。
    #[test]
    fn backup_root_writes_new_and_reads_with_legacy_fallback() {
        let sub = "startup-backup";
        let write = backup_write_dir(sub);
        assert_eq!(write, app_data_dir().join(sub), "备份写入必须落当前数据目录");
        assert!(
            !write.starts_with(legacy_data_dir()),
            "写入又回到老根，v2-M19 的分叉就没被收掉：{write:?}"
        );
        let dirs = backup_read_dirs(sub);
        assert_eq!(dirs[0], write, "读取候选的第一位就是写入根");
        assert!(
            dirs.iter().any(|d| d.starts_with(legacy_data_dir())),
            "老根兜底被删：收口前留下的备份将读不到，而它是「恢复」按钮唯一的依据：{dirs:?}"
        );
        assert_eq!(
            dirs.len(),
            dirs.iter().collect::<std::collections::HashSet<_>>().len(),
            "候选里有重复根"
        );
    }

    #[test]
    fn 迁移清单覆盖不可再生与还原依赖的数据() {
        // 判据：丢了用户就恢复不了 / 要重做的，必须在此列。
        // 这几项被移出清单不会有任何编译或测试失败，只会静默丢数据，故用断言钉住。
        for f in [
            "appearance.json",
            "settings.json",
            "paths.json",
            "Local State",
            "optimizer-backups.json",
            "bench-history.json",
        ] {
            assert!(MIGRATION_FILES.contains(&f), "{f} 不在迁移文件清单");
        }
        for d in [
            "backgrounds",
            "fonts",
            "startup-backup",
            "peripheral-backup",
            "fileclean-backup",
            // 规则库目录进了写入路径：漏掉这两项 = 收口后老根的规则文件不再被读到
            // （用户已下载的更新静默失效，且没有任何报错），与备份目录同一条判据。
            "cleanup",
            "uninstall",
        ] {
            assert!(MIGRATION_DIRS.contains(&d), "{d} 不在迁移目录清单");
        }
        // 反向断言：可再生内容不该混进来（会让首次启动做无谓的大量复制）
        for junk in ["cache", "redist", "logs", "tmp"] {
            assert!(!MIGRATION_DIRS.contains(&junk), "{junk} 可再生，不该整体搬迁");
        }
        // 审查 v2-L10：文件侧同样反向钉。`checkup.json`(M15) 与 `system-info.json`(L10)
        // 都是「可重扫/可重采」的缓存，一旦被"顺手"加回清单，判据就又自相矛盾了——
        // 而那正是本清单唯一的一条线。
        for cache in ["checkup.json", "system-info.json"] {
            assert!(
                !MIGRATION_FILES.contains(&cache),
                "{cache} 是可重扫缓存，按判据不得进迁移清单（移出后重扫/重采即可）"
            );
        }
    }

    /// 规则库目录收口（D1=A）的两个入口不许互换语义：
    /// 写入恒新根 —— 若写成「看哪边存在就写哪边」，两个根会各自持有一份规则与水位线，
    /// 读取侧 `max(内置版本, 水位线)` 的口径当场失效（v2-M19 记的同一类病不能重犯）；
    /// 读取在两边都没有时回落老根 —— 一次性搬迁没跑成（磁盘满/权限）时功能不能断。
    #[test]
    fn 规则目录写入口不随存在性漂移() {
        let ghost = "trim-nonexistent-9f3a";
        assert_eq!(data_subdir_for_write(ghost), app_data_dir().join(ghost));
        assert_eq!(data_subdir_for_write("cleanup"), app_data_dir().join("cleanup"));
        assert_ne!(
            data_subdir_for_write("cleanup"),
            legacy_data_dir().join("cleanup"),
            "写入入口落到老根 = 双根分叉"
        );
        assert_eq!(data_subdir_for_read(ghost), legacy_data_dir().join(ghost));
        assert_eq!(data_file_for_read(ghost), legacy_data_dir().join(ghost));
        // 便携模式下新根随 exe 走（规则随盘携带是本次收口的目的）
        assert!(data_subdir_for_write("cleanup").starts_with(app_data_dir().as_path()));
    }

    /// N1：跨根列举必须是「新根同名优先 + 老根标来源」。
    /// 同名挂两根时还原按文件名找实体，两条同名等于让用户掷硬币。
    #[test]
    fn 跨根列举_新根优先且老根标来源() {
        let root = sandbox("cross-root");
        let new = root.join("new");
        let legacy = root.join("legacy");
        std::fs::create_dir_all(&new).unwrap();
        std::fs::create_dir_all(legacy.join("sub")).unwrap();
        std::fs::write(new.join("a.reg"), b"new-a").unwrap();
        std::fs::write(legacy.join("a.reg"), b"legacy-a").unwrap(); // 与新根同名
        std::fs::write(legacy.join("b.reg"), b"legacy-b").unwrap();
        std::fs::write(legacy.join("sub/c.txt"), b"x").unwrap(); // 子目录不得被当条目上报

        let got = read_entries_across_roots(vec![new.clone(), legacy.clone()]);
        let mut by_name: Vec<(String, bool)> = got
            .iter()
            .map(|(p, legacy_flag)| {
                (p.file_name().unwrap().to_string_lossy().to_string(), *legacy_flag)
            })
            .collect();
        by_name.sort();
        assert_eq!(
            by_name,
            vec![("a.reg".to_string(), false), ("b.reg".to_string(), true)],
            "同名必须以新根为准且只留一条，老根独有项要标 fromLegacy"
        );

        // 判红自测口径：去掉去重 ⇒ 两条 a.reg；去掉 i>0 ⇒ b.reg 不再标老根
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 新根的**同名目录**不得屏蔽老根的真备份（本轮实测到旧写法就会这样：目录被当条目
    /// 上报并占掉去重名，结果列表里没有那份能还原的 .reg）
    #[test]
    fn 新根同名目录不屏蔽老根实体() {
        let root = sandbox("shadow");
        let new = root.join("new");
        let legacy = root.join("legacy");
        std::fs::create_dir_all(new.join("1700000000007_Alpha.reg")).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("1700000000007_Alpha.reg"), b"Windows Registry Editor").unwrap();
        let got = read_entries_across_roots(vec![new, legacy]);
        assert_eq!(got.len(), 1, "目录不是备份条目: {got:?}");
        assert!(got[0].1, "唯一那份来自老根，要标 fromLegacy");
        assert!(got[0].0.is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// N3：保留上限裁最老批次，并让封条与主文件同生同死。
    /// 只管新根由调用方保证（`backup_write_dir`），老根那份是升级前唯一还原依据。
    #[test]
    fn 备份保留上限裁最老份且连封条一起删() {
        let root = sandbox("prune");
        let dir = root.join("cleanup-reg-backup");
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..5u64 {
            let name = format!("170000000{i}_key_{i}.reg");
            std::fs::write(dir.join(&name), b"Windows Registry Editor").unwrap();
            let mut seal = name;
            seal.push_str(".meta.json");
            std::fs::write(dir.join(seal), b"{}").unwrap();
        }
        let _prune_result = prune_backups(&dir, 3);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec![
                "1700000002_key_2.reg".to_string(),
                "1700000002_key_2.reg.meta.json".to_string(),
                "1700000003_key_3.reg".to_string(),
                "1700000003_key_3.reg.meta.json".to_string(),
                "1700000004_key_4.reg".to_string(),
                "1700000004_key_4.reg.meta.json".to_string(),
            ],
            "必须裁掉最老两份，且它们的封条一起消失"
        );

        // 孤儿封条（主文件已被用户删掉）不得占保留额度：只数 .reg
        std::fs::write(dir.join("1700000009_orphan.reg.meta.json"), b"{}").unwrap();
        let _prune_result2 = prune_backups(&dir, 3);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().flatten().count(),
            7,
            "三份主文件 + 三份封条 + 一份孤儿封条，孤儿不参与计数"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A-03 判红样本：文件路径当目录传入时，保留期裁剪必须显式记失败，不得静默返回。
    /// 判红自证：恢复 `read_dir` 失败的静默 `return` ⇒ 本用例红。
    #[test]
    fn prune_backups_reports_read_error() {
        let file = lib_test_data_root().join("cleanup-reg-backup").join("prune-read-error");
        std::fs::create_dir_all(file.parent().unwrap()).expect("创建判红样本目录失败");
        std::fs::write(&file, b"not-a-directory").expect("写入判红样本失败");
        let outcome = prune_backups_ext(&file, 3, &["reg"]);
        std::fs::remove_file(&file).expect("清理判红样本失败");
        assert_eq!(outcome.removed, 0, "读目录失败时不得报成删过东西");
        assert_eq!(outcome.failed, 1, "读目录失败必须计入失败数");
        let reason = outcome.reason.expect("失败必须带原因");
        assert!(
            reason.contains(&file.to_string_lossy().into_owned()),
            "失败原因必须带目录坐标: {reason}"
        );
        assert!(!reason.is_empty(), "失败原因不得为空");
    }

    /// 还原侧的跨根定位：新根优先，新根缺失才回老根；两处都没有 ⇒ None（不得凭空缺路径 import）
    #[test]
    fn 备份实体定位新根优先且缺文件返回空() {
        let root = sandbox("resolve");
        let new = root.join("new");
        let legacy = root.join("legacy");
        std::fs::create_dir_all(&new).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("only_legacy.reg"), b"l").unwrap();
        std::fs::write(new.join("both.reg"), b"n").unwrap();
        std::fs::write(legacy.join("both.reg"), b"l").unwrap();
        let dirs = vec![new.clone(), legacy.clone()];
        let pick = |name: &str| -> Option<PathBuf> {
            dirs.iter().map(|d| d.join(name)).find(|p| p.is_file())
        };
        assert_eq!(pick("only_legacy.reg"), Some(legacy.join("only_legacy.reg")));
        assert_eq!(pick("both.reg"), Some(new.join("both.reg")));
        assert_eq!(pick("missing.reg"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn 目录搬迁绝不覆盖目标已有文件() {
        let root = sandbox("noclobber");
        let src = root.join("src");
        let dst = root.join("dst");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("a.txt"), b"old-from-legacy").unwrap();
        std::fs::write(src.join("nested/b.txt"), b"deep").unwrap();
        // 目标已存在同名文件（用户在新版里重新导入过）—— 必须保留新数据
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("a.txt"), b"new-user-data").unwrap();

        copy_dir_missing_only(&src, &dst).unwrap();

        assert_eq!(std::fs::read(dst.join("a.txt")).unwrap(), b"new-user-data", "旧目录覆盖了用户新数据");
        assert_eq!(std::fs::read(dst.join("nested/b.txt")).unwrap(), b"deep", "递归子目录未搬迁");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn 便携判定在开发构建下恒为标准模式() {
        // 防回归：dev 下 exe 位于 target/debug，若真按 Trim.portable 判定会把
        // 构建目录当数据盘。当前实现用 cfg!(debug_assertions) 短路，测试必然跑在 dev。
        assert!(!is_portable(), "调试构建不得判为便携模式");
    }

    /// N2：名单搬迁必须是**逐行并集**。老根那本有 2 条、用户在新版里又加了 1 条 ⇒ 新根
    /// 文件已存在；"二选一"会让老根那 2 条整批静默失效，而忽略名单失效的方向是**多删**。
    /// 夹具用 empty-ignore.txt —— U1-b 之后本清单里唯一还活着的名单，性质必须仍然被钉住。
    /// 同时守住：新根原有行不动、只差大小写或尾斜杠的同一行不重复追加、重跑幂等。
    #[test]
    fn 名单搬迁逐行合并而非二选一() {
        let root = sandbox("lists");
        let cur = root.join("cur");
        let old = root.join("old");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(
            old.join("empty-ignore.txt"),
            "# 旧版注释\r\nC:\\Users\\me\\Keep\\\r\nC:\\Users\\me\\AlsoKeep\r\n".as_bytes(),
        )
        .unwrap();
        std::fs::write(cur.join("empty-ignore.txt"), b"C:\\Users\\me\\NewOne\r\n").unwrap();

        let note = migrate_list_files_into(&cur, &old).expect("应合并出缺失行");
        assert!(note.contains("2 行"), "老根两条都该并进来: {note}");
        let text = std::fs::read_to_string(cur.join("empty-ignore.txt")).unwrap();
        assert!(text.contains("NewOne"), "新根原有行不得丢: {text}");
        assert!(text.contains("me\\Keep"), "尾斜杠行要并入（写入保持原样）: {text}");
        assert!(text.contains("AlsoKeep"), "另一条老行同样要并入: {text}");
        assert!(!text.contains('#'), "注释不是路径，不并入: {text}");
        assert!(old.join("empty-ignore.txt").is_file(), "老根原件保留（可人工回退）");

        // 幂等：再跑一次既不得重复追加，也不得产生搬迁日志（启动每次都调这条）
        let again_note = migrate_list_files_into(&cur, &old);
        assert!(again_note.is_none(), "已合并完不得再改写名单: {again_note:?}");
        assert_eq!(
            std::fs::read_to_string(cur.join("empty-ignore.txt")).unwrap(),
            text,
            "第二次运行必须逐字节不变"
        );

        // 只差大小写 = 同一行，不得当成缺失行追加（否则名单越跑越长）
        std::fs::write(old.join("empty-ignore.txt"), b"C:\\Users\\me\\X\r\n").unwrap();
        std::fs::write(cur.join("empty-ignore.txt"), b"c:\\users\\me\\x\r\n").unwrap();
        assert!(migrate_list_files_into(&cur, &old).is_none(), "大小写差异不得被当成新行");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 新根完全没有名单时才走"整份搬"（启动只调一次的机会不会重来）
    #[test]
    fn 新根无名单时整份搬迁() {
        let root = sandbox("lists-copy");
        let cur = root.join("cur");
        let old = root.join("old");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("empty-ignore.txt"), b"C:\\b\r\n").unwrap();
        let note = migrate_list_files_into(&cur, &old).expect("名单该整份搬过来");
        assert!(note.contains("empty-ignore.txt(整份)"), "{note}");
        assert_eq!(std::fs::read(cur.join("empty-ignore.txt")).unwrap(), b"C:\\b\r\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// P0-2B 的三条腿：① 新根（普通目录）照常可读；② **老根是 junction** ⇒ 整根不上报
    /// （否则链接另一头的 `*.reg` 被当"升级前的备份"展示，还原按钮点下去写的是那边）；
    /// ③ **条目自身是链接** ⇒ 该条不上报（旧写法 `path.is_file()` 跟随链接，会把外部文件
    /// 认成我们的一份备份）。
    ///
    /// junction 用 `mklink /J`（免特权，仓内既有夹具同口径）；文件符号链接需特权或开发者
    /// 模式，建不出来时③显式声明未校验并跳过，不假绿。
    /// 判红自证：删掉 `read_entries_across_roots` 里的 `inspect_root` ⇒ ②红；
    /// 把 `symlink_metadata(...).is_file()` 换回 `path.is_file()` ⇒ ③红。
    #[test]
    fn p0_2b_备份枚举整根拒junction条目拒链接() {
        let root = sandbox("p02b");
        let outside = root.join("outside");
        let new = root.join("new");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(outside.join("x.reg"), "别人家的备份".as_bytes()).unwrap();
        std::fs::write(new.join("a.reg"), "我们的备份".as_bytes()).unwrap();

        // ② 老根是 junction → outside
        let legacy_link = root.join("legacy");
          // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
          let mut mk_legacy_link = std::process::Command::new("cmd");
          mk_legacy_link.args(["/C", "mklink", "/J"]).arg(&legacy_link).arg(&outside);
          let made = crate::engine::testcmd::run_test_cmd(&mut mk_legacy_link, std::time::Duration::from_secs(10))
              .map(|o| o.status.success())
              .unwrap_or(false);
        assert!(made, "夹具：本机建不出 junction，②无法钉住（受限环境请直接判失败）");
        let got = read_entries_across_roots(vec![new.clone(), legacy_link.clone()]);
        let names: Vec<String> = got
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["a.reg".to_string()], "junction 老根整根必须跳过，实得 {names:?}");

        // ① 合法老根（普通目录）仍可读、仍标老根
        let legacy_plain = root.join("legacy-plain");
        std::fs::create_dir_all(&legacy_plain).unwrap();
        std::fs::write(legacy_plain.join("b.reg"), "升级前的备份".as_bytes()).unwrap();
        let got2 = read_entries_across_roots(vec![new.clone(), legacy_plain.clone()]);
        assert_eq!(got2.len(), 2, "普通老根不得被根判定误伤");
        assert!(got2.iter().any(|(p, l)| *l && p.ends_with("b.reg")), "老根那份要标 fromLegacy");

        // ③ 条目自身是文件符号链接 → 不上报
        let victim = root.join("victim.txt");
        std::fs::write(&victim, "受保护的外部文件".as_bytes()).unwrap();
        let file_link = new.join("c.reg");
        match std::os::windows::fs::symlink_file(&victim, &file_link) {
            Ok(_) => {
                let got3 = read_entries_across_roots(vec![new.clone()]);
                let n3: Vec<String> = got3
                    .iter()
                    .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
                    .collect();
                assert!(!n3.contains(&"c.reg".to_string()), "链接条目不得被当备份上报，实得 {n3:?}");
            }
            Err(e) => eprintln!("SKIP：本机建不出文件符号链接（{e}），条目级链接档未校验"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// P0-2A 真机 `#[ignore]` 探针（**本轮未执行**，归发布前门禁）：在 lib 单测隔离数据根
    /// 内自建 `junction → 真目录`，把裁剪入口指向 junction，要求真目录内容一字不动。
    ///
    /// 覆盖的是两条**通用实现**：`prune_backups_ext`（被 reg/pagefile/startup 等多条保留期
    /// 链共用，方案 E2 明写「判一处即收多处」）与 `prune_stamped_files`。其余入口
    /// 走的是同一道 `protect::inspect_root`，由 `check-delete-root-guard` 的函数体扫描
    /// 逐个点名（含 caller 判定），不再各写一份真机探针。
    ///
    /// 判红自证：删掉 `prune_backups_ext` 里的 `inspect_root` ⇒ 第三条断言红
    /// （真目录里最旧的 `.reg` 会被投进回收站）。
    #[test]
    #[ignore = "真写盘 + 需建 junction（lib 单测隔离数据根内），发布前门禁跑"]
    fn p0_2a_裁剪入口拒绝junction根且另一头完好() {
        use crate::engine::protect;
        let stamp = crate::engine::now_ms();
        let base = lib_test_data_root().join(format!("p02a-{stamp}"));
        let real = base.join("real");
        let link = base.join("jlink");
        struct G(std::path::PathBuf, std::path::PathBuf);
        impl Drop for G {
            fn drop(&mut self) {
                // junction 先按链接本体摘掉再清树：跟着链接 remove_dir_all 会把另一头一起删
                let _ = std::fs::remove_dir(&self.1);
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _g = G(base.clone(), link.clone());
        std::fs::create_dir_all(&real).unwrap();
        for i in 0..5u64 {
            std::fs::write(real.join(format!("170000000{i}_k_{i}.reg")), b"REG").unwrap();
        }
          // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
          let mut mk_prune_link = std::process::Command::new("cmd");
          mk_prune_link.args(["/C", "mklink", "/J"]).arg(&link).arg(&real);
          let built = crate::engine::testcmd::run_test_cmd(&mut mk_prune_link, std::time::Duration::from_secs(10))
              .map(|o| o.status.success())
              .unwrap_or(false);
        if !built {
            eprintln!("SKIP：本机建不出 junction（受限环境），裁剪穿链档未校验");
            return;
        }
        // 前置：判定本身必须拒这个根
        assert!(matches!(
            protect::inspect_root(&link, None),
            protect::RootVerdict::Rejected(_)
        ));
        // 入口必须整轮跳过：只裁到 keep=3 的话真目录会少两份
        prune_backups_ext(&link, 3, &["reg"]);
        prune_stamped_files(&link, 3);
        let left = std::fs::read_dir(&real).unwrap().flatten().count();
        assert_eq!(left, 5, "junction 另一头的 5 份备份必须原样完好，实得 {left}");
    }

    /// R7-L03：临时脚本目录必须**双检** —— 路径判据 + 句柄判据。
    ///
    /// 旧形态只判路径：判定与真正写脚本之间存在时间窗，目录被换成 junction ⇒
    /// 提权脚本写到链接另一头。句柄判据（`GetFinalPathNameByHandleW`）说的是
    /// 「打开后真正指向谁」，与路径解析无关。
    /// 判红自证：把 `temp_script_dir_verdict` 里的句柄判据去掉 ⇒ 本用例红。
    #[test]
    fn temp_dir_swap_between_check_and_create_is_rejected() {
        let root = sandbox("temp-dir-swap");
        let real = root.join("real");
        std::fs::create_dir_all(&real).expect("创建真实目录失败");

        // ① 正常目录必须放行。
        assert!(
            temp_script_dir_verdict(&real).is_ok(),
            "普通目录必须放行：{:?}",
            temp_script_dir_verdict(&real)
        );

        // ② junction（指向别处）必须被**路径判据**拒收。
        #[cfg(windows)]
        {
            let link = root.join("link");
            let linked = std::os::windows::fs::symlink_dir(&real, &link).is_ok();
            if linked {
                let err = temp_script_dir_verdict(&link)
                    .expect_err("junction 目录必须被拒收");
                assert!(
                    err.contains("已被替换") || err.contains("实际落点"),
                    "拒因必须说清是链接形态：{err}"
                );
            } else {
                println!("SKIP：本机无创建目录符号链接权限，junction 形态未取证");
            }
        }

        // ③ 句柄判据必须真的在跑（形态断言）：最终路径与预期不一致时必须拒。
        let src = include_str!("paths.rs");
        let verdict_body = src
            .split("fn temp_script_dir_verdict")
            .nth(1)
            .and_then(|s| s.split("\n}\n").next())
            .unwrap_or_default();
        assert!(
            !verdict_body.is_empty(),
            "必须存在双检判定函数（路径判据 + 句柄判据）"
        );
        assert!(
            verdict_body.contains("final_path_by_handle(&handle_dir)"),
            "句柄判据必须在双检函数里（去掉它 ⇒ 目录被换掉就写进去了）"
        );
        assert!(
            src.contains("GetFinalPathNameByHandleW"),
            "必须用句柄取最终路径"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// B-01 ②：临时脚本目录的元数据读不到必须**具名拒**。
    ///
    /// 旧形态是 `if let Ok(meta) = symlink_metadata(…)`，读失败被当成「不是 reparse」
    /// 直接放行 —— 与 `protect::inspect_root` 的「读不到即不信任」不是同一口径。
    /// 判红自证：把 `temp_script_dir_verdict` 里的 `map_err` 改回 `if let Ok(...)` ⇒
    /// 本用例红（不存在的路径会被当成「可写」放行）。
    #[test]
    fn 临时脚本目录元数据不可读时具名拒() {
        let missing = sandbox("temp-meta").join("not-exist");
        let err = temp_script_dir_verdict(&missing)
            .expect_err("元数据读不到必须拒收，不得当成不是 reparse 放行");
        assert!(
            err.contains("元数据不可读"),
            "拒因必须具名（元数据不可读）: {err}"
        );
        assert!(
            err.contains("已拒绝写入"),
            "拒因必须说清已拒绝写入: {err}"
        );
    }

    /// B-01 ③：回收站投递失败必须留 warn（带路径与原因），且不得计入已裁份数。
    ///
    /// 判红自证：把 `trash_or_warn` 的 Err 分支改回 `Ok(())`（吞掉失败）⇒ 本用例红。
    #[test]
    fn 回收站投递失败必留warn且不计已裁() {
        let target = std::path::PathBuf::from(r"C:\注入样本\backup.reg");
        assert!(
            trash_or_warn(&target, "保留期裁剪", |_p| Ok(())).is_ok(),
            "投递成功必须记为已裁"
        );
        let err = trash_or_warn(&target, "保留期裁剪", |_p| Err("注入失败".to_string()))
            .expect_err("投递失败必须留痕，不得静默吞掉");
        assert!(err.contains("[WARN]"), "失败必须以 warn 级别留痕: {err}");
        assert!(err.contains("注入失败"), "留痕必须带失败原因: {err}");
        assert!(
            err.contains(&target.to_string_lossy().into_owned()),
            "留痕必须带路径: {err}"
        );
    }

    /// R2a-01：锁文件必须与数据文件分离，锁的路径跟随当前数据根。
    /// 把锁改成锁数据文件本身会在原子替换后失效；把锁固定到老根会让便携实例各锁各的。
    #[test]
    fn 学习库锁路径跟随数据根且独立于数据文件() {
        let lock = data_lock_file("uninstall/residue-learned.lock");
        assert!(lock.starts_with(app_data_dir().as_path()), "锁文件未跟随当前数据根");
        assert_ne!(
            lock,
            app_data_dir().join("uninstall/residue-learned.json"),
            "锁文件不能与数据文件同名，否则会被原子替换失效"
        );
        assert!(!lock.ends_with(".json"), "锁文件不得伪装成配置，避免被隔离回收器收走");
    }

    /// R2a-01：同一锁文件必须互斥，互斥失败必须留因。
    /// 判红方式：把 LockFileEx 去掉或改成恒 Ok，两个守卫都会拿到锁而互不阻塞。
    #[test]
    fn 学习库锁同文件互斥且失败留因() {
        let root = sandbox("learned-lock");
        let lock_path = root.join("residue-learned.lock");
        let wait = std::time::Duration::from_secs(1);
        let first = acquire_lock_path(&lock_path, wait).expect("首次取锁应成功");
        let second = acquire_lock_path(&lock_path, wait);
        assert!(second.is_err(), "同一锁文件被第二次独占取到，并发 read-modify-write 失去互斥");
        drop(first);
        let third = acquire_lock_path(&lock_path, wait).expect("释放后取锁应成功");
        drop(third);
        assert!(
            std::fs::symlink_metadata(&lock_path).is_ok(),
            "锁文件未随数据根持久存在，重启后锁会退化为无锁"
        );
    }

    /// R2a-01：启动迁移补位必须「同一把锁下、目标仍缺失才发布」，损坏源不得发布。
    /// 判红方式：去掉锁、或目标已存在仍覆盖，都会破坏并发提交语义。
    #[test]
    fn 学习库迁移_锁下重查且损坏源拒发布() {
        let root = sandbox("learned-migrate");
        let new_root = root.join("new");
        let legacy_root = root.join("legacy");
        std::fs::create_dir_all(&new_root).unwrap();
        std::fs::create_dir_all(&legacy_root).unwrap();
        std::fs::create_dir_all(legacy_root.join("uninstall")).unwrap();
        let valid = r#"{"rulesVersion":1.0,"prov":[{"sourceClass":"本机自采（未签名、未经人工评审）","reviewedAt":""}],"rules":[{"id":"learned-a","displayName":"A","publisher":"","keyPath":"HKCU\\Software\\A","learnedAt":1,"residue":[]}]}"#;
        std::fs::write(legacy_root.join("uninstall/residue-learned.json"), valid).unwrap();
        assert!(migrate_learned_dir_locked_into(&new_root, &legacy_root).unwrap(), "合法源应发布到新根");
        assert_eq!(
            std::fs::read_to_string(new_root.join("uninstall/residue-learned.json")).unwrap(),
            valid,
            "发布内容与源不一致"
        );
        // 重查：目标已存在，不再覆盖（模拟另一实例已提交）
        std::fs::write(new_root.join("uninstall/residue-learned.json"), "{\"rulesVersion\":1.0,\"prov\":[{\"sourceClass\":\"x\",\"reviewedAt\":\"\"}],\"rules\":[]}").unwrap();
        assert!(!migrate_learned_dir_locked_into(&new_root, &legacy_root).unwrap(), "目标已存在时迁移不应覆盖");
        // 损坏源拒发布：先移除目标，否则「目标已存在早退」掩盖源校验
        std::fs::remove_file(new_root.join("uninstall/residue-learned.json")).unwrap();
        std::fs::write(legacy_root.join("uninstall/residue-learned.json"), "{bad json").unwrap();
        assert!(migrate_learned_dir_locked_into(&new_root, &legacy_root).is_err(), "损坏源必须拒发布");
    }
}
