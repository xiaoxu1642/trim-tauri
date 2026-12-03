//! scan.rs — 扫描类命令的库入口（Phase 1 lib 化 / B 批：输出汇聚器 Sink）
//!
//! 背景（迁移方案 B 批）：扫描类命令原形态是纯 CLI，直接往 stdout 写行协议
//! （`@@ITEM@@{json}` / `@@PROGRESS:n@@` / `@@SCANNED:n@@`），Tauri 侧无法进程内直调。
//! 本模块把「输出方向」反转为回调：所有行协议统一经 `Sink` 汇聚，CLI 侧由
//! main.rs 的 `StdoutSink` 原样写回 stdout，从而做到 **CLI 对外行为逐字节不变**。
//!
//! 输出口径（与迁移前逐字一致）：
//!   · item     → 完整一行 `@@ITEM@@{json}`，含前缀与结尾 `'\n'`；同时交出原生 `Path`
//!                （行内 `path` 字段是 lossy 展示串，不得回喂删除 —— 审查 v2-M5）
//!   · progress → 取值 0..=100（本模块已 clamp，等价旧 `progress()` 的 `.min(100)`）
//!   · scanned  → `@@SCANNED:n@@` 的取值（累计已枚举文件数心跳）
//!   · warn     → 等价 `eprintln!("[finder-warn] {msg}")`
//!
//! 线程与并行策略（rayon 全局池 / 目录级分治展开 / bigfiles 任务分片 + Top-K 堆）
//! 与迁移前逐字一致，未做任何改动；`Sink` 已声明 `Send + Sync`，并行路径按
//! `&dyn Sink` 传共享引用。审查v4 / P0 / FD-2 / M3 等来源标记随代码原样搬迁。

use rayon::prelude::*;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::cleanup_scan::{parse_json, Json};
use crate::util::{display_path, has_lossy_path, unix_path};
#[cfg(test)]
use crate::util::sandbox;
use crate::{is_reparse, json_escape, to_long_path};

/// 输出汇聚器：CLI 写 stdout/stderr，Tauri 侧可换成事件发射。
/// 注意实现须是 `Send + Sync`（并行扫描路径会跨线程共享 `&dyn Sink`）。
pub trait Sink: Send + Sync {
    /// 完整一行，含 `"@@ITEM@@{"` 前缀与结尾 `'\n'`。
    /// `path` 是该条目的**原生路径真身**（审查 v2-M5）：行内 `path` 字段经 `unix_path`
    /// 的 lossy 转换，孤立代理项会被换成 U+FFFD —— 拿它再重建删除目标，得到的可能是
    /// **另一个真实存在的路径**。所以凡要把扫描结果当成后续操作目标的汇聚器，必须用这里
    /// 交出的 `Path`，而不是解析文本行。CLI 侧只回写文本，忽略该参数。
    fn item(&self, path: &Path, line: &str);
    /// 取值 0..=100
    fn progress(&self, n: u64);
    /// 已枚举文件数心跳
    fn scanned(&self, n: u64);
    /// 等价 `eprintln!("[finder-warn] {msg}")`
    fn warn(&self, msg: &str);
    /// 结果被**条目上限截断**（审查 M7）。默认空实现：CLI 侧只靠 warn 文本即可，
    /// Tauri 侧要把它翻成 `truncated:true` 回给渲染层 —— 「扫完了没有重复」和
    /// 「扫到上限没扫完」在 UI 上必须是两句话（审查 M8/B2：禁止把受限结果伪装成空结果）。
    fn truncated(&self) {}
    /// 有 `count` 个候选文件因权限/IO 读不到，未能参与内容判定。
    /// 默认空实现：CLI 靠 `warn` 文本；Tauri 侧把它并入 `errors` 计数。
    fn unreadable_files(&self, _count: u64) {}
}

/// 审查 M7：单次扫描驻留条目上限。实测每条 `(PathBuf, u64)` 约 402 B，
/// `duplicates` 还会把其中同体积的那批再 clone 一份进 `hashed`，
/// 不设上限时一次「查找重复」就能把机器内存吃穿（200 万条外推 ≈ 767 MB ×2）。
/// 取值权衡：20 万条 ≈ 80 MB（含 clone 约 160 MB），对「找重复照片/文档」的
/// 个人场景足够；超出即截断并显式告知，而不是静默 OOM。
/// 口径（审查 v2-M2）：这是**一次扫描**的全局上限，不是每个根的上限 ——
/// 多根时若各算各的，内存预算就变成「根数 × 上限」。
/// P1-① 起条目多带一个枚举期 mtime（见 [`ScannedFile`]），驻留量同量级、上限与
/// 内存预算不变 —— 换来的是出口不再按重复组成员数补 stat。
pub const MAX_SCAN_ENTRIES: usize = 200_000;

/// 一次条目枚举带出的三件套：路径 + 大小 + **枚举期顺带拿到的修改时间**（P1-①）。
///
/// 为什么必须是枚举期那一份而不是出口补 stat：`DirEntry::metadata()` 读的是
/// `FindNextFileW` 填好的 `WIN32_FIND_DATAW` 结构（纯内存拷贝，不是 syscall），
/// 而 `std::fs::metadata()` 要对整条路径再走一次 `FindFirstFileW`（一次 syscall）。
/// 旧实现在重复组排序时按「stat 廉价」的假设逐成员补 stat，调用次数 = 重复组成员
/// 总数（上限 20 万），量级差一个数量级 ⇒ 见 [`order_by_mtime_keys`] 的等价前提。
///
/// `Option`：`modified()` 读不到（时钟异常等）按「最旧、排最后」处理，与旧实现的
/// `fs::metadata(p).and_then(|m| m.modified()).ok()` 同一个取值口径。
pub type ScannedFile = (PathBuf, u64, Option<std::time::SystemTime>);

// ---- 扫描并行参数（P0 批次）----
/// 目录级分治展开层数。再深单目录已很小，调度开销大于收益。
const PAR_DEPTH: usize = 3;
/// 全局递归深度天花板（v2-D5，2026-10-01 复核）。reparse 跳过只断了「绕回已访问
/// 目录」的环，防不了病态深嵌套树把递归栈撑爆。正常磁盘目录树（含 node_modules
/// 这类 nesting 重灾区）远达不到此深度；超过即不再下钻，stderr 留痕——stderr 不进
/// 协议输出，不影响退出码，只给排障留证据。
/// 审查 L-9（2026-10-03）：cleanup_scan 的 walk_deletable / walk_fk_dll 与本文件
/// collect_empty_fast 原先无深度上限（对 PS 无界递归口径），统一收口到此常量。
pub(crate) const MAX_WALK_DEPTH: usize = 64;
/// I/O 密集场景线程上限：核数再多也不盲目拉满，避免随机寻道互相拖累。
const MAX_IO_THREADS: usize = 8;
/// bigfiles 心跳输出间隔：每累积多少文件输出一行 @@SCANNED:n@@。
const HEARTBEAT_EVERY: u64 = 8192;
/// 单目录条目批的冲刷阈值（N1b-M03）。
///
/// 批只是「减少 `ScanCtx` 锁竞争」的手段，不是缓冲区：攒到这么多条就并入累积器，
/// 不等整个目录枚举完。旧实现把整目录的条目先攒在本地 `Vec` 里、循环结束才调一次
/// `add_batch`，而 `MAX_SCAN_ENTRIES` 的裁剪发生在 `add_batch` **内部** —— 单个无界
/// 目录（百万级文件）在裁剪前就已全量驻留（按单条字节数外推约数百 MB），正是那条
/// 上限要防的量级。取值与 `EMPTY_FLUSH` 同档只是巧合：那一份按「文件 + 目录」合计。
const WALK_FLUSH: usize = 4096;

/// 只初始化一次全局 rayon 线程池（重复调用返回 Err 忽略即可）。
/// dir_size / walk / bigfiles 任务分片的并行都经它走同一池。
fn init_scan_threads() {
    let n = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(4)
        .min(MAX_IO_THREADS);
    let _ = rayon::ThreadPoolBuilder::new().num_threads(n).build_global();
}

/// 更新已枚举计数；跨越 `every` 整数倍时输出一行心跳，供前端实时反馈。
/// 注意：`n == 0` 早退是既有行为（收尾调用因此不产出任何行），此处原样保留。
/// `every == 0` 表示**不接心跳**（计数照常累加，供上限/留痕读取），不是「逐条发一行」。
///
/// 阈值判据只此一份（§5.16）：`ScanCtx` 与 [`ScanBeat`] 都走这个函数，
/// 「多少条发一行」不许在两边各写一遍。
fn bump_scanned(counter: &AtomicU64, n: u64, every: u64, sink: &dyn Sink) {
    if n == 0 {
        return;
    }
    let prev = counter.fetch_add(n, Ordering::Relaxed);
    // 0 = 不接心跳（`delete` 的 freed 统计走这条）；先累加计数再早退，保证 `total()` 仍可对账。
    if every == 0 {
        return;
    }
    let next = prev + n;
    // 只在「越过了 every 的整数倍」时输出，避免每个目录都刷屏
    if prev / every != next / every {
        sink.scanned(next);
    }
}

/// 一条扫描任务的枚举心跳源（P2-J）。
///
/// 为什么要有它：`analyze` / `appdata` 的逐层 du 是分钟级长任务，旧形态**全程零中间
/// 进度**（只在末尾发一次 `progress(100)`），界面停在「正在准备」直到结束；`bigfiles`
/// 的 `bump_scanned` 只在整任务收尾调一次，一次 `fetch_add` 无论跨多少个阈值也只发
/// 得出 1 行。三者本该用 `duplicates`/`empty` 已经在用的同一套阈值口径，这里把
/// 「计数 + 输出通道」收成一个可跨并行任务共享的对象（`AtomicU64` + `&dyn Sink`，
/// `Sink: Send + Sync` 已在 trait 上声明）。
///
/// `every` 是阈值注入位，**生产构造默认 [`HEARTBEAT_EVERY`]**。`delete` 的
/// freed 统计用 0 关闭心跳但保留 warn（`sizes` 仍按 [`HEARTBEAT_EVERY`] 出心跳）。
/// 测试注入小阈值是为了让
/// 「心跳真的发出去了」这条断言能判红：真实阈值下要发出 ≥2 行得先枚举 1.6 万条真实
/// 文件，用例跑不动；用例把阈值调成几条一事，就能点名「第 N 次心跳确实到达 sink」。
pub(crate) struct ScanBeat<'a> {
    counter: AtomicU64,
    sink: &'a dyn Sink,
    every: u64,
}

impl<'a> ScanBeat<'a> {
    fn new(sink: &'a dyn Sink) -> Self {
        Self { counter: AtomicU64::new(0), sink, every: HEARTBEAT_EVERY }
    }

    /// 构造时可指定心跳阈值；测试用它取样本，`delete` 用 0 表示「不接心跳」（计数照常累加）。
    fn with_every(sink: &'a dyn Sink, every: u64) -> Self {
        Self { counter: AtomicU64::new(0), sink, every }
    }

    /// 结算一批枚举到的条目数：跨阈值才发一行，与 [`bump_scanned`] 同一判据。
    fn beat(&self, n: u64) {
        bump_scanned(&self.counter, n, self.every, self.sink);
    }

    /// 累计已枚举条目数（只给用例与留痕读，**不进任何判定字段**）。
    #[cfg(test)]
    fn total(&self) -> u64 {
        self.counter.load(Ordering::Relaxed)
    }

    /// 诊断留痕（v7.2-C03/N1b-M01）：「扫失败」事件的 stderr 出口，与心跳共用
    /// 同一 sink（`Sink::warn` ⇒ `[finder-warn]` 行）。dir_size 这类没有 sink
    /// 参数、只有 beat 的枚举出口从这里走，不再静默。
    fn warn(&self, msg: &str) {
        self.sink.warn(msg);
    }
}

fn eprint_err(e: &std::io::Error, what: &str, sink: &dyn Sink) {
    sink.warn(&format!("{}: {}", what, e));
}

fn item(sink: &dyn Sink, t: &str, path: &Path, size: u64, extra: &[(&str, String)]) {
    let mut s = String::from("@@ITEM@@{\"type\":\"");
    s.push_str(t);
    s.push_str("\",\"path\":\"");
    s.push_str(&json_escape(&unix_path(path)));
    s.push_str("\",\"size\":");
    s.push_str(&size.to_string());
    for (k, v) in extra {
        s.push_str(",\"");
        s.push_str(k);
        s.push_str("\":\"");
        s.push_str(&json_escape(v));
        s.push_str("\"");
    }
    s.push_str("}\n");
    sink.item(path, &s);
}

fn progress(sink: &dyn Sink, n: u64) {
    sink.progress(n.min(100));
}

/// 一次扫描的共享上下文（审查 v2-M1/M2/M3 的同一根因收口）。
///
/// 为什么必须有它：`out`/`truncated`/`counter` 原本建在 `walk()` **内部**，而
/// `duplicates()` 是逐根调 `walk()` 的，于是
///   · 每根各起一个 Vec 并以赋值交回 ⇒ 前 N−1 根被整体覆盖，却仍走完进度条报成功（M1）；
///   · `MAX_SCAN_ENTRIES` 退化成 per-root ⇒ 多根时驻留量是「根数 × 上限」（M2）；
///   · 截断标记也各根一份，第二根还能再「截断」一次（M2）。
/// 另外 `Sink` 回调（`scanned`/`warn`）原本留在 `files` 临界区里 ——
/// Tauri 侧的实现要拿窗口锁再 `emit`，等于把 rayon 并行重新串起来，且 emit 内任何
/// panic 会把 `files` 判中毒（M3）。这里把「入桶」收成单一函数，锁内只搬运、回调在锁外。
/// 留痕计数器（reparse 跳过 / 不可读目录）的**唯一**载体实现（N1b-M02）。
///
/// 为什么要有它：这类计数只呈现、不进判定，但它一旦用 `swap(0)` 取数就变成
/// 「谁先取走谁拿到，后来者拿 0」——宿主每个扫描都进 `spawn_blocking`
/// （`commands/finder.rs` 那条线），同进程两路 analyze/appdata 交叠即成形，
/// 第二路的 `skippedReparse` 恒 0，把「跳过了」伪装成「没跳过」。
/// 故读取一律是**取基线 + 读增量**，计数器本身永不归零（进程级的那个只增不减）。
///
/// 区间量的口径提醒：进程级实例是全进程共享的，并发扫描会把别人的增量也算进
/// 本区间 ⇒ 数字「仅作参考、不参与判定」这条不变（与旧实现的差异只是不再丢账）。
struct TraceCounter(AtomicU64);

impl TraceCounter {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    /// 记一次（热路径用 relaxed：这是留痕，不参与任何判定，不需要全序）
    fn note(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    /// 取基线快照（**不改**计数器）
    fn mark(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    /// 基线之后的增量
    fn since(&self, base: u64) -> u64 {
        self.0.load(Ordering::Relaxed).saturating_sub(base)
    }
    /// 累计总量（供按实例计数的收尾告警：ScanCtx / EmptyAccum 各归各的扫描）
    fn total(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

// v5-K02 批次 2（N1-M05）：analyze 家族四函数（dir_size / child_dir_sizes / analyze_dir_deep /
// analyze，均无 ScanCtx 句柄）的 reparse 跳过留痕，进程级计数器；只留痕、不进判定。
// N1b-M02：按「基线 + 增量」读，不 swap 清零（并发扫描不互相偷账）。
static REPARSE_SKIPS: TraceCounter = TraceCounter::new();
fn note_reparse_skip() {
    REPARSE_SKIPS.note();
}

/// 不可读目录的进程级计数（A1-M02，v7.2 C06）：与 reparse 跳过并列的留痕出口。
/// 只呈现、不进判定；`ScanCtx` 另有一份按扫描实例计数的副本用于收尾告警。
/// N1b-M02：与 [`REPARSE_SKIPS`] 同一个 `TraceCounter`（同一判据一份实现，§5.16）。
static UNREADABLE_DIRS: TraceCounter = TraceCounter::new();
fn note_unreadable_dir() {
    UNREADABLE_DIRS.note();
}

/// 条目级元数据/类型读不到的进程级计数（A1-U02，v7.2 文件面静默）。
///
/// 为什么必须单列：目录读不到会经 [`UNREADABLE_DIRS`] 在收尾时告警，而**单个条目**
/// 的 `file_type()`/`metadata()` 失败在旧实现里是裸 `continue` —— 目录在、条目消失，
/// 扫描结果偏小却没有任何一句话解释。这里只留痕、不进判定（与两个既有计数器同口径）。
static ENTRY_STAT_FAILS: TraceCounter = TraceCounter::new();
fn note_entry_stat_fail() {
    ENTRY_STAT_FAILS.note();
}

pub struct ScanCtx {
    files: Mutex<Vec<ScannedFile>>,
    counter: AtomicU64,
    truncated: AtomicBool,
    /// 因`FILE_ATTRIBUTE_REPARSE_POINT` 跳过（不深入）的目录数（R1-2 留痕）。
    ///
    /// 为什么必须有这个计数：跳过本身是对的（junction 指向别的子树，
    /// 深入会重复计数甚至循环），但**静默跳过等于把「没扫」伪装成「没有」**——
    /// v2-M1 的重复项bug 就是同一种形态（只留最后一个根，界面却显示「未发现重复文件」）。
    /// 用户看到扫描结果偏小却无从判断少在哪，这个计数就是那句话。
    ///
    /// ⚠️ **只留痕、不参与任何判定**：`files.len()` / `total` / `truncated` 一律不看它。
    /// 让它进判定就是行为变更（扫描结果数字会变），混进留痕批次里没人审得出。
    skipped_reparse: TraceCounter,
    /// 不可读目录计数（A1-M02）：与 skipped_reparse 并列，只留痕不进判定。
    unreadable_dirs: TraceCounter,
    /// 条目级类型/元数据读不到的计数（A1-U02）：只留痕不进判定。
    entry_stat_fails: TraceCounter,
    /// 用例钩子（N1b-M03）：`add_batch` 的调用次数。
    ///
    /// 「一个目录的条目被分批入桶」与「整目录枚举完再一次入桶」在结果面上**完全同形**
    /// （收下的集合、顺序、计数都一样），唯一可观察的差异就是入桶被调了几次。
    /// 生产代码不读它 —— 它只为让「边枚举边入桶」这条判据能判红而存在。
    #[cfg(test)]
    add_batch_calls: AtomicU64,
    cap: usize,
}

impl ScanCtx {
    pub fn new() -> Self {
        Self::with_cap(MAX_SCAN_ENTRIES)
    }

    fn with_cap(cap: usize) -> Self {
        Self {
            files: Mutex::new(Vec::new()),
            counter: AtomicU64::new(0),
            truncated: AtomicBool::new(false),
            skipped_reparse: TraceCounter::new(),
            unreadable_dirs: TraceCounter::new(),
            entry_stat_fails: TraceCounter::new(),
            #[cfg(test)]
            add_batch_calls: AtomicU64::new(0),
            cap,
        }
    }

    /// 记一次「因重解析点跳过」。刻意不做去重/不排序：同一junction 被多个根各跳一次
    /// 就该算两次，那是两条不同的扫描路径。
    fn note_reparse_skip(&self) {
        self.skipped_reparse.note();
    }

    /// 本次扫描因重解析点跳过的目录数（供留痕与测试；**不进任何判定字段**）。
    pub fn skipped_reparse(&self) -> u64 {
        self.skipped_reparse.total()
    }

    /// 记一次「目录读不到」（A1-M02：只留痕不进判定，同时累加进程级计数）。
    fn note_unreadable(&self) {
        self.unreadable_dirs.note();
        note_unreadable_dir();
    }

    /// 记一次「条目类型/元数据读不到」（A1-U02：与目录级同口径，只留痕不进判定）。
    fn note_entry_stat_fail(&self) {
        self.entry_stat_fails.note();
        note_entry_stat_fail();
    }

    /// 本次扫描条目级读不到的条数（收尾告警用；**不进任何判定字段**）。
    pub fn entry_stat_fails(&self) -> u64 {
        self.entry_stat_fails.total()
    }

    /// 本次扫描因权限/IO 读不到的目录数（供收尾告警；**不进任何判定字段**）。
    pub fn unreadable_dirs(&self) -> u64 {
        self.unreadable_dirs.total()
    }

    /// 条目入桶，返回**实际收下**的条数（供心跳计数）。上限满时置 truncated 并告警一次。
    pub fn add_batch(&self, batch: Vec<ScannedFile>, sink: &dyn Sink) -> usize {
        #[cfg(test)]
        self.add_batch_calls.fetch_add(1, Ordering::Relaxed);
        let got = batch.len();
        let mut accepted = got;
        let mut first_hit_cap = false;
        {
            // 锁中毒不 panic：一个线程炸掉不该把整次扫描判死（结果本该部分可用），
            // 口径与 src-tauri 侧一致 —— 一律 unwrap_or_else(into_inner)（审查 v2-L11）
            let mut g = self.files.lock().unwrap_or_else(|e| e.into_inner());
            let room = self.cap.saturating_sub(g.len());
            if got > room {
                g.extend(batch.into_iter().take(room));
                accepted = room;
                first_hit_cap = !self.truncated.swap(true, Ordering::Relaxed);
            } else {
                g.extend(batch);
            }
        }
        if first_hit_cap {
            sink.warn(&format!("扫描条目已达上限 {}，结果被截断", self.cap));
        }
        bump_scanned(&self.counter, accepted as u64, HEARTBEAT_EVERY, sink);
        accepted
    }

    /// 上限已满 / 已截断 —— 各层据此停止深入（剩下的 IO 只会产出注定被丢掉的结果）
    fn stopped(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }

    /// 仅测试用：`add_batch` 被调用的次数（见同名字段的注释；生产代码不读）。
    #[cfg(test)]
    fn add_batch_calls(&self) -> u64 {
        self.add_batch_calls.load(Ordering::Relaxed)
    }

    /// 仅测试用：探一眼 `files` 锁此刻是否空闲（= 回调有没有落在临界区之外）
    #[cfg(test)]
    fn try_lock_files_free(&self) -> bool {
        self.files.try_lock().is_ok()
    }

    /// 收尾：交出条目并上报截断。`bump_scanned(0)` 按既有口径早退、不产出心跳行，
    /// 保留调用只为与迁移前的输出序列逐字对齐。
    ///
    /// R1-2：重解析点跳过数在此**一次性告警**。放finish 而不是每跳一次就warn，
    /// 是因为一次扫描可能撞上几十个 junction，逐条刷屏会淹掉真正的错误告警。
    pub fn finish(&self, sink: &dyn Sink) -> Vec<ScannedFile> {
        bump_scanned(&self.counter, 0, HEARTBEAT_EVERY, sink);
        let files = std::mem::take(&mut *self.files.lock().unwrap_or_else(|e| e.into_inner()));
        if self.stopped() {
            sink.truncated();
        }
        let skipped = self.skipped_reparse();
        if skipped > 0 {
            sink.warn(&format!(
                "已跳过 {skipped} 个重解析点条目（junction/挂载点等，不深入以避免重复计数）"
            ));
        }
        let unreadable = self.unreadable_dirs();
        if unreadable > 0 {
            sink.warn(&format!(
                "有 {unreadable} 个目录读不到（权限或 IO 失败），扫描结果可能不完整"
            ));
        }
        // A1-U02：条目级失败同样必须可见 —— 目录读得到、单个条目读不到时，
        // 旧实现静默丢条目，用户看到的是「这里就这几个文件」。
        let entry_fail = self.entry_stat_fails();
        if entry_fail > 0 {
            sink.warn(&format!(
                "有 {entry_fail} 个条目的类型或元数据读不到（权限或 IO 失败），这部分条目未计入，结果可能不完整"
            ));
        }
        files
    }
}

/// 递归收集文件（跳过符号链接、重解析点与不可读目录）。
/// 性能升级（P0）：目录级分治并行 + `ent.metadata()` 复用 DirEntry 自带大小，
/// 每文件省掉一次 `fs::metadata(&fp)` 的额外 syscall（GetFileAttributesExW）。
/// 审查v4-L5：移除从未使用的 dirs 参数（原收集目录后 let _ = dirs 丢弃，白耗内存）。
/// 审查 v2-M1：本函数只负责**一个根**，累积交给跨根复用的 `ScanCtx`。
fn walk_level(
    dir: &Path,
    ctx: &ScanCtx,
    min_size: u64,
    depth: usize,
    sink: &dyn Sink,
) {
    walk_level_flush(dir, ctx, min_size, depth, sink, WALK_FLUSH)
}

/// [`walk_level`] 的实现体。`flush_every` 是批冲刷阈值的**注入位**：生产恒为
/// [`WALK_FLUSH`]，只有用例会传小值 —— 「一个目录的条目真的被分批入桶」在结果面上
/// 与「整目录一次入桶」同形，只能从入桶次数上观察（N1b-M03）。
fn walk_level_flush(
    dir: &Path,
    ctx: &ScanCtx,
    min_size: u64,
    depth: usize,
    sink: &dyn Sink,
    flush_every: usize,
) {
    // 0 会让每条都冲刷（等于关掉合批），不是本函数的用法；兜底成 1 而不是除零/空转
    let flush_every = flush_every.max(1);
    // 已截断就别再花 IO 了（子孙目录继续走只会白读）
    if ctx.stopped() {
        return;
    }
    // v2-D5：深度天花板在此收口——不是错误，是「这一支不再往下」的扫描边界，
    // 与 reparse 跳过同属防环/防失控语义，只留痕不报错。
    if depth >= MAX_WALK_DEPTH {
        // M-18（审查 2026-10-07）：诊断必须走 Sink —— 原 `eprintln!` 在 lib 直调 /
        // 捕获模式下写进进程真实 stderr（GUI 子系统无控制台即蒸发），调用方看不见留痕。
        sink.warn(&format!("[trim-scanner] depth cap {MAX_WALK_DEPTH} reached at {}", dir.display()));
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            ctx.note_unreadable();
            eprint_err(&e, &format!("read_dir {}", dir.display()), sink);
            return;
        }
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut batch: Vec<ScannedFile> = Vec::new();
    for ent in rd {
        let ent = match ent {
            Ok(e) => e,
            Err(_) => {
                // N1b-M01：条目读失败不是「目录到此为止」，计数后继续下一条。
                // N1b-K02：只累加实例级 —— 本链的消费出口是 `finish` 的实例账；
                // 再记进程级会让并发链的 `since()` 窗口把同一笔重复计入。
                ctx.entry_stat_fails.note();
                continue;
            }
        };
        // v5-K02 批次 2（N1-M05）：reparse 拦在 file_type 分支**之前**——条目级全形状
        // （挂载卷根/云占位符/指向文件的链接，属性位 0x400；此前只挂 is_dir 分支内，
        // is_symlink=false 的 file 型 reparse 被当普通文件收进扫描结果）。
        // ent.metadata() 报链接本相属性（不跟随，2026-10-12 探针实测）⇒ 分支前拦有效。
        if is_reparse(&ent) {
            ctx.note_reparse_skip();
            continue;
        }
        let ft = match ent.file_type() {
            Ok(t) => t,
            // A1-U02：条目类型读不到不再裸 continue —— 计一次留痕，收尾统一告警。
            Err(_) => {
                ctx.note_entry_stat_fail();
                continue;
            }
        };
        if ft.is_symlink() {
            continue; // 非 Windows 兜底：那里 is_reparse 恒 false，symlink 由本分支拦
        }
        if ft.is_dir() {
            subdirs.push(ent.path());
        } else if ft.is_file() {
            // P0：DirEntry 自带大小，不额外 syscall
            // P1-①：同一次 `ent.metadata()` 顺带把 mtime 也带出来（还是零 syscall，
            // 读的是同一份缓存 find data），出口按它排序、不再逐条目补 stat。
            if let Ok(md) = ent.metadata() {
                let sz = md.len();
                if sz >= min_size {
                    batch.push((ent.path(), sz, md.modified().ok()));
                    // N1b-M03：边枚举边入桶。上限在 `add_batch` **内部**裁剪，所以
                    // 「先攒满整目录再入桶」等于把单个目录的驻留量交给文件系统决定。
                    // 各批按枚举顺序 append，收下的集合与顺序与旧实现逐条相同。
                    if batch.len() >= flush_every {
                        ctx.add_batch(std::mem::take(&mut batch), sink);
                    }
                }
            } else {
                // A1-U02：元数据读不到就不知道大小/时间，只能丢；但丢多少要能数出来。
                ctx.note_entry_stat_fail();
            }
        }
    }
    if !batch.is_empty() {
        // 审查 M7：条目上限在此收口。放不下的部分丢弃并置位 truncated，
        // 让调用方知道「结果不完整」而不是「就这么些重复」。
        ctx.add_batch(batch, sink);
    }
    // 截断之后不再深入：剩下的 IO 只会产出注定被丢掉的结果
    if ctx.stopped() {
        return;
    }
    if depth < PAR_DEPTH {
        subdirs.par_iter().for_each(|d| {
            walk_level_flush(d, ctx, min_size, depth + 1, sink, flush_every);
        });
    } else {
        for d in subdirs {
            walk_level_flush(&d, ctx, min_size, depth + 1, sink, flush_every);
        }
    }
}

/// 快速返回某个顶层目录下的一级子目录大小（用于 AppData 迁移挑选）。
/// 体积口径 = [`dir_size`] 的逻辑大小（硬链接按路径各计一次、稀疏/压缩按名义长度）。
fn child_dir_sizes(root: &Path, out: &mut Vec<(PathBuf, u64)>, beat: &ScanBeat) {
    let rd = match fs::read_dir(root) {
        Ok(r) => r,
        Err(e) => {
            note_unreadable_dir();
            beat.warn(&format!("appdata：目录读不到 {}（{e}）", root.display()));
            return;
        }
    };
    // 审查v4-M6：只统计真实目录——Path::is_dir 会跟随联接点/符号链接，指向其他卷的
    // 联接点会把扫描范围外的内容重复计入。v5-K02 批次 2（N1-M05）：reparse 拦提到
    // 类型分支**之前**（与五处 walk 同形），留痕走进程级计数器（见 REPARSE_SKIPS 注释）。
    let children: Vec<PathBuf> = rd
        .flatten()
        .filter(|ent| {
            if is_reparse(ent) {
                note_reparse_skip();
                false
            } else {
                true
            }
        })
        .filter(|ent| matches!(ent.file_type(), Ok(t) if t.is_dir()))
        .map(|ent| ent.path())
        .collect();
    let sizes: Vec<(PathBuf, u64)> = children
        .par_iter()
        .map(|path| (path.clone(), dir_size(path, Some(beat))))
        .filter(|(_, size)| *size >= 1)
        .collect();
    out.extend(sizes);
}

/// 目录树体积 —— **逻辑大小**口径（N1b-L01 的口径声明，三处消费面共用这一份）。
///
/// 累加的是 `Metadata::len()`，即文件的名义长度，不是一个「精确占盘量」原语：
///   · 硬链接：同一份数据被多条路径指向时**按路径各计一次**，不做 FileId 去重；
///   · 稀疏 / NTFS 压缩(WOF) / 去重卷：按名义长度计，不查 `GetCompressedFileSizeW`
///     的实际分配量；
///   · 重解析点不深入（下方循环内跳过），链接指向的外部内容不计入。
/// 所以本值可能大于资源管理器「占用空间」，而「硬链接各计一次」时也可能大于
/// 卷上真实占用。要与实际占用对齐须另立条目（改判据需先量收益，本条只声明口径）。
/// 消费面：`child_dir_sizes`（appdata 排行）、`sizes`、`delete` 的 freed 汇总，
/// 三处输出说明都指向本文，口径不许各自漂。
fn dir_size(dir: &Path, beat: Option<&ScanBeat>) -> u64 {
    dir_size_with_sink(dir, beat, None)
}

/// [`dir_size`] 的诊断出口可注入版（N1b-L04）。
///
/// 为什么要分两半：不接心跳的调用点（`delete`）刻意关掉心跳，
/// 但「读目录失败」这类诊断**不该**因此直写 stderr —— stderr 不进任何回执，
/// 用户看到的就是「目录读不到」这件事凭空消失。`sink` 独立于 `beat`，
/// 于是不接心跳的路径照样能把诊断交回渲染层。
fn dir_size_with_sink(
    dir: &Path,
    beat: Option<&ScanBeat>,
    sink: Option<&dyn Sink>,
) -> u64 {
    let mut total: u64 = 0;
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(r) => r,
            // v7.2-C03（N1b-M01）：「扫失败」不再静默伪装成「没有 / 0 字节」——
            // dir_size 的返回值直接进体积排行，读不到 = 少报，stderr 必须留痕
            // 让少报发生在哪可对账（留痕不改变统计口径）。
            Err(e) => {
                note_unreadable_dir();
                match beat {
                    Some(b) => b.warn(&format!("read_dir {} 失败: {e}", d.display())),
                    None => match sink {
                        Some(s) => s.warn(&format!(
                            "有 {} 个目录读不到（体积少报）：read_dir {} 失败: {e}",
                            UNREADABLE_DIRS.total(),
                            d.display()
                        )),
                        None => eprintln!("[finder-warn] read_dir {} 失败: {e}", d.display()),
                    },
                }
                continue;
            }
        };
        // 本目录直属文件数（P2-J：心跳按「访问完一个目录」结算一次）
        let mut files: u64 = 0;
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(_) => {
                    note_entry_stat_fail();
                    continue;
                }
            };
            // v5-K02 批次 2（N1-M05）：reparse 拦在类型分支前（条目级全形状，同 walk_level）
            if is_reparse(&ent) {
                note_reparse_skip();
                continue;
            }
            let fp = ent.path();
            match ent.file_type() {
                Ok(t) if t.is_symlink() => continue,
                // 审查v4-M6：联接点/挂载点不深入（同 walk）
                Ok(t) if t.is_dir() => stack.push(fp),
                Ok(t) if t.is_file() => {
                    // M-17（审查 2026-10-07）：DirEntry 已带元数据，复用 `ent.metadata()`
                    // 省掉每文件一次 `fs::metadata` 的额外 syscall（整盘扫描不可忽略）。
                    if let Ok(md) = ent.metadata() {
                        total += md.len();
                        files += 1;
                    }
                }
                _ => {}
            }
        }
        // P2-J：`appdata` 的 du 全程零中间进度（旧形态只在末尾 `progress(100)`），
        // 逐层 du 能跑几分钟而界面一动不动。按目录结算 = 计数照旧跨阈值才发一行
        // （[`bump_scanned`] 同一判据），既不刷屏（2e5 条 ≈ 25 事件）又让进度真的在走。
        // `delete` 传 `every=0` 关闭心跳（`sizes` 仍按阈值出心跳）——删除时发
        // 「已枚举 N 个文件」是把心跳语义用在错误的时刻，刻意不接。
        if let Some(b) = beat {
            b.beat(files);
        }
    }
    total
}


// ==================== 磁盘分析器（C-5，2026-09-28 拍板：逐层按需下钻） ====================
// 一次调用 = 一个目录层的完整画像：父目录 du 汇总（目录/文件计数 + 扩展名聚合）
// + 一级子目录大小排行（并行 du）。下钻由前端逐层发起，不做一次性全树——
// 大盘全树的内存与耗时都不可控，且「最大目录排行」本来就是每层 child du 的副产品。

/// 文件名 → 扩展名聚合键（.ext 小写、≤12 字符；无扩展名/超长归「(其他)」）
fn analyze_ext_key(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((_, e)) if !e.is_empty() && e.len() <= 12 => format!(".{}", e.to_lowercase()),
        _ => "(其他)".to_string(),
    }
}

/// 名字读不成 UTF-8 的条目所进的桶（P1-6E④）。
///
/// 为什么单独成桶而不是 `to_string_lossy()`：后者会把 U+FFFD 带进键名，排行里出现一串乱码，
/// 而且同一个原始名字可能因代理项位置不同裂成好几个键。
const EXT_LOSSY_KEY: &str = "(名字读不出的文件)";

/// [`analyze_ext_key`] 的 OsStr 门面（§5.16：入桶只有一条路，别让调用方各自决定
/// 「读不出怎么办」）。可读出的名字走同一份键规则，读不出的进 [`EXT_LOSSY_KEY`]。
fn analyze_ext_key_os(name: &std::ffi::OsStr) -> String {
    match name.to_str() {
        Some(s) => analyze_ext_key(s),
        None => EXT_LOSSY_KEY.to_string(),
    }
}

/// 扩展名排行桶上限：**排序后取前 64**，不是聚合后截断。
/// **(字节 desc, 键 asc)** 定序，存留集合恒等于「该排序键下的前 64 名」。
const EXT_BUCKET_CAP: usize = 64;

/// 单笔入桶（三处调用点共用这一份实现，§5.16）：已有键恒累加，新键满员即拒。
fn ext_note(exts: &mut std::collections::HashMap<String, u64>, key: String, bytes: u64) {
    if let Some(slot) = exts.get_mut(&key) {
        *slot += bytes;
        return;
    }
    if exts.len() >= EXT_BUCKET_CAP {
        return;
    }
    exts.insert(key, bytes);
}

/// 把一份子树扩展名表并进上层聚合表：**先按排序键定序再喂**（N1b-L02）。
/// 入参是 `HashMap::into_iter().collect()` 出来的 Vec，其顺序本身就是随机的，
/// 所以排序必须在合并这一层做，不能指望上游给稳定顺序。
fn ext_merge_sorted(exts: &mut std::collections::HashMap<String, u64>, incoming: &[(String, u64)]) {
    let mut order: Vec<&(String, u64)> = incoming.iter().collect();
    order.sort_unstable_by(|a, b| ext_bucket_ordering(*a, *b));
    for (k, v) in order {
        ext_note(exts, k.clone(), *v);
    }
}

/// 扩展名桶的**唯一**排序键：先按字节降序，字节相同按键名升序。
/// 为什么必须有第二键：只按字节排序时，同字节的键之间由 HashMap 迭代序决定先后，
/// Top-16 的截取随进程随机（N1b-L02 的另一半）。合并取舍与输出排行共用这一个比较器，
/// 免得两处各写一份、其中一处被放宽（§5.16）。
fn ext_bucket_ordering(a: &(String, u64), b: &(String, u64)) -> std::cmp::Ordering {
    b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
}

/// 输出用的排行：按 [`ext_bucket_ordering`] 排序后取前 16（唯一实现，出口与用例同一条）。
fn ext_ranking(exts: std::collections::HashMap<String, u64>) -> Vec<(String, u64)> {
    let mut list: Vec<(String, u64)> = exts.into_iter().collect();
    list.sort_by(ext_bucket_ordering);
    list.truncate(16);
    list
}

/// 扩展名（`analyze_ext_key` 的键形态，带前导点）→ 类型家族。
///
/// **磁盘分析页与「老旧大文件」类型过滤的唯一实现**（§5.16：同一判定不许两套——
/// 前端只渲染 `family` 字段，不自己建第二张映射表）。纯展示判据、不进删除面语义，
/// 所以不需要共享夹具；类目表就是这九个（其余归「其他」）。
pub fn ext_family(ext_key: &str) -> &'static str {
    let e = ext_key.strip_prefix('.').unwrap_or(ext_key);
    match e {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "heic" | "heif" | "tif" | "tiff"
        | "svg" | "ico" | "raw" | "cr2" | "nef" | "arw" | "psd" | "ai" => "图片",
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" | "mpg" | "mpeg"
        | "ts" | "rmvb" | "rm" | "3gp" => "视频",
        "mp3" | "wav" | "flac" | "aac" | "m4a" | "ogg" | "wma" | "opus" | "ape" | "mid" => "音频",
        "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "txt" | "md" | "rtf"
        | "csv" | "odt" | "ods" | "odp" | "epub" | "mobi" | "log" => "文档",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "cab" | "iso" | "tgz" => "压缩包",
        "exe" | "msi" | "msix" | "appx" | "apk" | "dmg" | "pkg" | "deb" | "rpm" => "安装包",
        // `.ts` 有歧义（MPEG-TS 视频 vs TypeScript）：归「视频」——磁盘分析的主要受众是
        // 普通用户（录像/下载分段视频多），开发者场景下的误标属可接受（纯展示不影响删除面）。
        // `tsx` 无歧义，仍在「开发文件」。
        "c" | "h" | "cpp" | "hpp" | "cc" | "cs" | "rs" | "go" | "java" | "kt" | "py" | "js"
        | "jsx" | "tsx" | "html" | "css" | "scss" | "json" | "xml" | "yaml" | "yml"
        | "toml" | "sql" | "sh" | "ps1" | "cmd" | "vbs" | "lua" | "rb" | "php" | "swift"
        | "gradle" | "patch" | "diff" => "开发文件",
        "ttf" | "otf" | "woff" | "woff2" | "eot" | "fon" => "字体",
        _ => "其他",
    }
}

/// 老旧大文件：mtime 超过该天数视为「老旧」（与磁盘分析的时间桶口径独立——桶是展示，
/// 这里是 Top-K 筛选）。180 天对齐常见「半年没动过」直觉。
const OLDFILE_DAYS: u64 = 180;
/// 每根输出多少条老旧大文件（按大小 Top-K）。
const OLDFILE_TOP: usize = 20;
/// 老旧大文件候选：(size, mtime_ms, path)。
type OldFile = (u64, u64, PathBuf);

/// du 原语带计数、扩展名聚合与老旧大文件候选。与 dir_size 同口径：跳过 symlink、
/// 联接点不深入；大小用 DirEntry.metadata 复用（不额外 syscall）。exts 键数上限
/// [`EXT_BUCKET_CAP`]——巨型目录的扩展名种类可能上万，聚合表只保留前 64 键（Top-N
/// 语义近似，够「看大头」）。N1b-L02：存留集合的取舍键是 (字节 desc, 键 asc)，
/// 不再是「谁先到谁占坑」（见 [`ext_merge_sorted`]）。`old` 是子树局部 Top-K（分治
/// Top-K：全局 Top-N 必落在「各子树 Top-N 的并集 ∪ 顶层直属文件」内 —— 若某文件是
/// 子树的第 N+1 名，子树内至少 N 个比它大，全局名次也 ≥N+1，所以局部截断不丢全局正确性）。
fn analyze_dir_deep(
    dir: &Path,
    exts: &mut std::collections::HashMap<String, u64>,
    times: &mut [u64; TIME_BUCKETS],
    old: &mut BinaryHeap<std::cmp::Reverse<OldFile>>,
    beat: &ScanBeat,
) -> (u64, u64, u64, bool) {
    let (mut total, mut dirs, mut files) = (0u64, 0u64, 0u64);
    let now = now_millis();
    // N1b-01：栈项带深度 —— 深度本来就在栈里（下一层 depth+1），旧实现却把栈
    // 当成无深度语义的目录队列，等于「总量守恒」换来了栈深无上限。
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    let mut depth_truncated = false;
    while let Some((d, depth)) = stack.pop() {
        // v2/N1b-01：深度收口与 walk_level 同口径。达上限不再下钻，只留痕一次；
        // 子树体积因此不计入总量，前端必须显式说明（depthTruncated）。
        if depth >= MAX_WALK_DEPTH {
            if !depth_truncated {
                depth_truncated = true;
                beat.warn(&format!(
                    "analyze：目录深度达上限 {MAX_WALK_DEPTH}，更深层未计入体积（{}）",
                    d.display()
                ));
            }
            continue;
        }
        let rd = match fs::read_dir(&d) {
            Ok(r) => r,
            Err(e) => {
                note_unreadable_dir();
                beat.warn(&format!("analyze：目录读不到 {}（{e}）", d.display()));
                continue;
            }
        };
        let files_before = files; // 本目录新增文件数的心跳基准
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(_) => {
                    note_entry_stat_fail();
                    continue;
                }
            };
            // v5-K02 批次 2（N1-M05）：reparse 拦在类型分支前（条目级全形状，同 walk_level）
            if is_reparse(&ent) {
                note_reparse_skip();
                continue;
            }
            match ent.file_type() {
                Ok(t) if t.is_symlink() => continue,
                Ok(t) if t.is_dir() => {
                    dirs += 1;
                    stack.push((ent.path(), depth + 1));
                }
                Ok(t) if t.is_file() => {
                    let meta = ent.metadata();
                    let sz = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    total += sz;
                    files += 1;
                                        // M6 时间维度：取不到 mtime 也要落桶，否则「各桶相加 = 总量」不成立
                    // meta.as_ref() 是 Result<&Metadata,&Error>：先 .ok() 再 and_then，
                    // 否则拿到的是 Result<Option<SystemTime>,&Error>，没有 flatten 可用
                    let mtime = meta.as_ref().ok().and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as u64);
                    times[analyze_time_bucket(mtime, now)] += sz;
                    if sz > 0 {
                        if let Some(ms) = mtime {
                            if now.saturating_sub(ms) > OLDFILE_DAYS * 86_400_000 {
                                old.push(std::cmp::Reverse((sz, ms, ent.path())));
                                if old.len() > OLDFILE_TOP {
                                    old.pop();
                                }
                            }
                        }
                    }
                    ext_note(exts, analyze_ext_key_os(ent.file_name().as_os_str()), sz);
                }
                _ => {}
            }
        }
        // P2-J：磁盘分析器的逐层 du 可以跑几分钟，旧形态全程零中间进度、只在末尾
        // `progress(100)`。按目录结算新增条目数，跨阈值才发一行（同 duplicates/empty
        // 的既有判据），把「没反馈」换成「已枚举 N 个文件」在动。
        beat.beat(files - files_before);
    }
    (total, dirs, files, depth_truncated)
}

/// 时间聚合的桶数（0..=4 按年龄，5 = 取不到 mtime）。
pub const TIME_BUCKETS: usize = 6;

/// 桶名（渲染层直接用，避免中英两边各维护一份表）。
pub const TIME_BUCKET_LABELS: [&str; TIME_BUCKETS] = [
    "七天内", "三十天内", "九十天以内", "一年内", "更早", "时间未知",
];

/// 把一份文件的字节按**最后修改时间**归进某一桶。
///
/// 为什么按「桶序号 → 字节」聚合而不是直接输出日期：分析器的时间维度回答的是
/// "这些空间是什么时候留下的"，5 条横条就够；而 `now` 由调用方传入，边界
/// （正好 7 天算哪一桶、时钟回拨、mtime 在将来）才能用单测钉住 —— 这类口径真机测不出来。
/// 取不到 mtime 单独成桶，是为了让「各桶相加 = 总量」这条不变量在任何输入下都成立。
pub fn analyze_time_bucket(mtime_ms: Option<u64>, now_ms: u64) -> usize {
    let Some(m) = mtime_ms else { return TIME_BUCKETS - 1 };
    // 时钟回拨 / mtime 在未来：按"刚改过"处理，不给负数
    let age = now_ms.saturating_sub(m);
    const DAY: u64 = 86_400_000;
    match age {
        a if a <= 7 * DAY => 0,
        a if a <= 30 * DAY => 1,
        a if a <= 90 * DAY => 2,
        a if a <= 365 * DAY => 3,
        _ => 4,
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 磁盘分析一层。输出（type=analyzer，extra 字段均为字符串，前端 Number() 转换）：
///   kind=summary：path/size(=子树总字节)/dirCount/fileCount/elapsedMs/childrenTruncated
///   kind=dir    ：一级子目录，size=子树字节，降序（快照槽按此登记 kind=dir 供删除复用）
///   kind=ext    ：扩展名聚合，ext=键名，family=类型家族（`ext_family`，2026-10-06 任务四），降序 ≤16 条
///   kind=time   ：按最后修改时间的 6 桶聚合，bucket/label 见 `TIME_BUCKET_LABELS`（M6）
///   kind=oldfile：老旧大文件（mtime > 180 天按大小 Top-20，file 粒度；快照槽已放行供删除）
pub fn analyze(paths: &[String], sink: &dyn Sink) {
    // P2-J（v3 §5.6）：接上枚举心跳。旧形态全程零中间进度、只在末尾发一次
    // `progress(100)`，而逐层 du 可以跑几分钟——界面因此一动不动，用户只能靠
    // 「没报错」猜它还在干活（同 `empty` 当年被用户报「准备慢」补心跳的那条）。
    // 阈值注入位只对用例开放，生产构造恒为 HEARTBEAT_EVERY（见 [`ScanBeat`]）。
    analyze_beating(paths, sink, &ScanBeat::new(sink))
}

fn analyze_beating(paths: &[String], sink: &dyn Sink, beat: &ScanBeat) {
    // 性能优化 P1-A（v3 §5.7）：本函数用 par_iter，但过去没初始化线程池 ⇒ 落到 rayon 默认池
    //（= 逻辑核数），`MAX_IO_THREADS=8` 这个 I/O 上限对它失效；而且 GUI 长驻进程里结果取决于
    // 用户先点哪个功能（先点 duplicates 就会被别人初始化过）。补初始化，行为面只有线程数上限。
    init_scan_threads();
    for p in paths {
        // N1b-M13：与 duplicates/bigfiles/empty 同口径，根统一过 canonical，
        // 否则同一棵深树在两条链上的可见深度不同。
        let root = canonical(p).unwrap_or_else(|| PathBuf::from(p));
        if !root.is_dir() {
            continue;
        }
        let t0 = std::time::Instant::now();
        // N1b-M02：本根的留痕量按「基线 + 增量」读。进程级计数器**不 swap 清零**——
        // 清零等于把并发扫描（宿主每路都进 spawn_blocking）的留痕偷走，第二路恒报 0。
        let reparse_base = REPARSE_SKIPS.mark();
        let unreadable_base = UNREADABLE_DIRS.mark();
        // N1b-K02：条目级「读不到」与目录级同口径读增量 —— 旧写法只累加进程级静态、
        // 没有任何读者，扫描结果偏小时无从解释。
        let entry_stat_base = ENTRY_STAT_FAILS.mark();
        let rd = match fs::read_dir(&root) {
            Ok(r) => r,
            // v7.2-C03（N1b-M01）：根级 read_dir 失败原先整根静默跳过，输出与
            // 「该目录没有内容」一模一样（N1b-M01 的 analyze 侧）。留痕后继续，
            // 不改变其余根的处理。
            Err(e) => {
                note_unreadable_dir();
                eprint_err(&e, &format!("read_dir {}", root.display()), sink);
                continue;
            }
        };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        let (mut top_total, mut top_files) = (0u64, 0u64);
        let mut exts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        let mut times = [0u64; TIME_BUCKETS];
        let mut old_all: BinaryHeap<std::cmp::Reverse<OldFile>> = BinaryHeap::new();
        let now = now_millis();
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(_) => {
                    note_entry_stat_fail();
                    continue;
                }
            };
            // v5-K02 批次 2（N1-M05）：reparse 拦在类型分支前（条目级全形状，同 walk_level）
            if is_reparse(&ent) {
                note_reparse_skip();
                continue;
            }
            match ent.file_type() {
                Ok(t) if t.is_symlink() => continue,
                Ok(t) if t.is_dir() => subdirs.push(ent.path()),
                Ok(t) if t.is_file() => {
                    let meta = ent.metadata();
                    let sz = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    top_total += sz;
                    top_files += 1;
                    // meta.as_ref() 是 Result<&Metadata,&Error>：先 .ok() 再 and_then，
                    // 否则拿到的是 Result<Option<SystemTime>,&Error>，没有 flatten 可用
                    let mtime = meta.as_ref().ok().and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as u64);
                    times[analyze_time_bucket(mtime, now)] += sz;
                    if sz > 0 {
                        if let Some(ms) = mtime {
                            if now.saturating_sub(ms) > OLDFILE_DAYS * 86_400_000 {
                                old_all.push(std::cmp::Reverse((sz, ms, ent.path())));
                                if old_all.len() > OLDFILE_TOP {
                                    old_all.pop();
                                }
                            }
                        }
                    }
                    ext_note(&mut exts, analyze_ext_key_os(ent.file_name().as_os_str()), sz);
                }
                _ => {}
            }
        }
        // 根层直属条目也是一个「目录」的枚举量：结算一次，与下面各子树的按目录结算
        // 共用同一计数器 ⇒ 三部分相加正好等于本次分析枚举到的文件总数（用例钉这一点）。
        // 根层直属条目也是一个「目录」的枚举量：结算一次，与下面各子树的按目录结算
        // 共用同一计数器 ⇒ 三部分相加正好等于本次分析枚举到的文件总数（用例钉这一点）。
        beat.beat(top_files);
        // 每个子目录整树 du + 子树 ext / 时间聚合（rayon 并行，child_dir_sizes 同款通道）
        let results: Vec<(PathBuf, u64, u64, u64, Vec<(String, u64)>, [u64; TIME_BUCKETS], Vec<OldFile>, bool)> = subdirs
            .par_iter()
            .map(|d| {
                let mut m: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
                let mut t = [0u64; TIME_BUCKETS];
                let mut o: BinaryHeap<std::cmp::Reverse<OldFile>> = BinaryHeap::new();
                let (sz, dc, fc, dtr) = analyze_dir_deep(d, &mut m, &mut t, &mut o, beat);
                (d.clone(), sz, dc, fc, m.into_iter().collect(), t, o.into_iter().map(|std::cmp::Reverse(x)| x).collect(), dtr)
            })
            .collect();
        let (mut total, mut dir_count, mut file_count) = (top_total, subdirs.len() as u64, top_files);
        for (_d, sz, dc, fc, m, t, o, dtr) in &results {
            total += sz;
            dir_count += dc;
            file_count += fc;
            for (i, v) in t.iter().enumerate() {
                times[i] += v;
            }
            // N1b-L02：合并必须走「按 (字节 desc, 键 asc) 定序后喂入」这一份实现。
            // `m` 来自子树 HashMap 的 into_iter().collect()，顺序随进程随机种子变，
            // 直接喂就等于把「64 个桶留谁」押在迭代序上。
            ext_merge_sorted(&mut exts, m);
            for cand in o {
                old_all.push(std::cmp::Reverse(cand.clone()));
                if old_all.len() > OLDFILE_TOP {
                    old_all.pop();
                }
            }
        }
        let mut children: Vec<(PathBuf, u64)> = results
            .iter()
            .map(|(d, sz, _, _, _, _, _, _)| (d.clone(), *sz))
            .filter(|(_, sz)| *sz >= 1)
            .collect();
        children.sort_by(|a, b| b.1.cmp(&a.1));
        // 防呆：单层子目录可能数以万计（异常目录），排行只发 Top 200，截断在 summary 里声明
        let mut children_truncated = false;
        if children.len() > 200 {
            children.truncate(200);
            children_truncated = true;
        }
        // N1b-01：任一子树达深度上限即置位（根层直属条目不受深度限制）。
        let depth_truncated = results.iter().any(|(_d, _sz, _dc, _fc, _m, _t, _o, dtr)| *dtr);
        item(sink, "analyzer", &root, total, &[
            ("kind", "summary".to_string()),
            ("dirCount", dir_count.to_string()),
            ("fileCount", file_count.to_string()),
            ("elapsedMs", t0.elapsed().as_millis().to_string()),
            ("childrenTruncated", if children_truncated { "true" } else { "false" }.to_string()),
            ("skippedReparse", REPARSE_SKIPS.since(reparse_base).to_string()), // v5-K02 批次2：本根 reparse 跳过量（只呈现；N1b-M02 读增量不清零）
            ("unreadableDirs", UNREADABLE_DIRS.since(unreadable_base).to_string()), // A1-M02：本根不可读目录数（只呈现）
            ("depthTruncated", if depth_truncated { "true" } else { "false" }.to_string()), // N1b-01：深层目录未计入体积，前端须显式说明
        ]);
        for (cp, sz) in &children {
            item(sink, "analyzer", cp, *sz, &[("kind", "dir".to_string())]);
        }
        // 排行由唯一实现给出（N1b-L02：排序键 = 字节 desc + 键名 asc，出口与本 crate
        // 用例走同一条，避免「测试自己再排一遍」造成的判据两套）
        for (name, sz) in ext_ranking(exts) {
            // family：类型家族由 Rust 一处实现（`ext_family`），前端分组渲染与「老旧大文件」
            // 类型过滤共用，不在 JS 侧建第二张映射表（§5.16）
            item(sink, "analyzer", &root, sz, &[
                ("kind", "ext".to_string()),
                ("ext", name.clone()),
                ("family", ext_family(&name).to_string()),
            ]);
        }
        // M6 时间维度：6 桶全发（含 0 字节桶），渲染层因此可以无条件按下标取标签，
        // 也才能当场校验「各桶相加 = 总量」。
        for (i, label) in TIME_BUCKET_LABELS.iter().enumerate() {
            item(sink, "analyzer", &root, times[i], &[
                ("kind", "time".to_string()),
                ("bucket", i.to_string()),
                ("label", (*label).to_string()),
            ]);
        }
        // 老旧大文件（mtime > 180 天按大小 Top-20，2026-10-06 任务四）：file 粒度。
        // finder.rs 快照槽已放行 kind=oldfile 供勾选删除（回收站 + 保护判定 + 清单记账，
        // 与既有 dir 粒度同一删除链）；mtimeMs 供前端显示「最后修改」。
        let mut old_list: Vec<OldFile> = old_all.into_iter().map(|std::cmp::Reverse(x)| x).collect();
        old_list.sort_by(|a, b| b.0.cmp(&a.0));
        for (sz, ms, p) in old_list {
            let fam = p
                .file_name()
                .map(|n| ext_family(&analyze_ext_key(&n.to_string_lossy())))
                .unwrap_or("其他");
            item(sink, "analyzer", &p, sz, &[
                ("kind", "oldfile".to_string()),
                ("mtimeMs", ms.to_string()),
                ("family", fam.to_string()),
            ]);
        }
        // N1b-K02：本根条目级读不到的增量必须出声（只留痕，不进任何统计字段）。
        let entry_fail = ENTRY_STAT_FAILS.since(entry_stat_base);
        if entry_fail > 0 {
            sink.warn(&format!(
                "有 {entry_fail} 个条目的类型或元数据读不到（权限或 IO 失败），这部分未计入，分析结果可能不完整"
            ));
        }
        progress(sink, 100);
    }
}

/// 计算完整文件的 Blake3 内容指纹；先按体积分组，只有可能重复的文件才会进入这里。
///
/// 读拒绝/IO 失败必须回到调用侧计数；静默 `None` 会把「没读到」伪装成「没有重复」
/// （2026-11-17 真机 ACL 实测）。
fn file_fp(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    use std::io::Read;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => { hasher.update(&buf[..n]); }
            Err(e) => return Err(e),
        }
    }
    Ok(*hasher.finalize().as_bytes())
}

/// 重复文件检测（2026-09-28 七轮拍板重排）：
///   ① 同名同大小组（文件名优先命中——同名组内再按大小二次校验，同名不同大小的
///      成员剔除出组：同名不同内容太常见，不误报）；
///   ② 内容指纹组（同体积 + Blake3；仅收未被同名组占用的文件）；
///   ③ ~~文档内容相似组~~ 已整块移除——它把**不同名**的文件塞进一组（相似度 100%
///      却是不同小说），正是用户"明细不一样"的来源。
/// 每个文件最多归入一组；组 id 前缀 dupn/dupc，match 字段供前端区分展示。
pub fn duplicates(roots: &[String], min_size: u64, sink: &dyn Sink) {
    init_scan_threads();
    // 审查 v2-M1：一次扫描一个上下文、跨根累积。原实现每根各建一个 Vec 并整体赋值交回，
    // 于是只留最后一个根（默认四个根 ⇒ 下载/桌面/文档三根的重复永远查不出），
    // 而进度条走满、`success:true`、UI 显示「未发现重复文件」——把「没扫」伪装成「没有」。
    let ctx = ScanCtx::new();
    // v7.2-C03（N1b-M04）：根与根重叠去重——已扫根的子树不再整棵重扫。旧实现
    // 对「选了 `C:\` 又选 `C:\Users`」这类重叠输入零去重：同一文件枚举两份进
    // 同一体积桶，自成「内容重复组」，而 candidate 其实是唯一副本（组里两个
    // 成员是同一条路径）。判据 = canonical 形态小写后的前缀含边界比对；
    // 先按键长排序（宽根/父根恒先扫），与用户传根的顺序无关。
    let mut canon_roots: Vec<(String, PathBuf)> = roots
        .iter()
        .filter_map(|r| canonical(r))
        .map(|p| {
            let key = p.to_string_lossy().to_lowercase();
            let key = key.trim_end_matches('\\').to_string();
            (key, p)
        })
        .collect();
    canon_roots.sort_by_key(|(k, _)| k.len());
    let mut walked_roots: Vec<String> = Vec::new();
    for (k, p) in &canon_roots {
        if walked_roots
            .iter()
            .any(|w| k == w || k.starts_with(&format!("{}\\", w)))
        {
            continue;
        }
        walked_roots.push(k.clone());
        // 目录不存在时 walk_level 内部仅告警跳过，不影响其余目录
        walk_level(p, &ctx, 0, 0, sink);
    }
    let files = ctx.finish(sink);
    let total = files.len() as f64;
    let mut empty: Vec<PathBuf> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        if f.1 == 0 {
            empty.push(f.0.clone());
        }
        if i % 2000 == 0 {
            progress(sink, (i as f64 / total.max(1.0) * 15.0) as u64);
        }
    }
    progress(sink, 15);
    // ---------- 1) 同名同大小组（文件名优先；不受 min_size 约束——同名小文件也是重复） ----------
    let mut nmap: HashMap<String, Vec<ScannedFile>> = HashMap::new();
    for (p, sz, mt) in &files {
        if *sz == 0 {
            continue; // 0 字节文件已作为 emptyfile 输出，不再参与同名分组
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        nmap.entry(name).or_default().push((p.clone(), *sz, *mt));
    }
    // 组内按大小二次聚合：同名同大小才是重复候选
    let mut name_groups: Vec<(u64, Vec<ScannedFile>)> = Vec::new();
    for v in nmap.into_values() {
        let mut by_size: HashMap<u64, Vec<ScannedFile>> = HashMap::new();
        for (p, sz, mt) in v {
            by_size.entry(sz).or_default().push((p, sz, mt));
        }
        for (_, group) in by_size.into_iter().filter(|(_, g)| g.len() >= 2) {
            let sum: u64 = group.iter().map(|(_, s, _)| s).sum();
            name_groups.push((sum, group));
        }
    }
    name_groups.sort_by_key(|(sum, _)| std::cmp::Reverse(*sum));
    let mut taken: HashSet<PathBuf> = HashSet::new();
    for (_, v) in &name_groups {
        for (p, _, _) in v {
            taken.insert(p.clone());
        }
    }
    progress(sink, 55);
    // ---------- 2) 内容指纹组：仅同体积文件计算 Blake3（未被同名组占用的） ----------
    // P1-①：指纹分组同样把枚举期的 mtime 一路带到输出（组内排序不再补 stat）。
    let unreadable_files = AtomicUsize::new(0);
    let hashed: Vec<(u64, PathBuf, [u8; 32], Option<std::time::SystemTime>)> = files
        .par_iter()
        .filter(|(p, sz, _)| *sz > 0 && *sz >= min_size && !taken.contains(p))
        .filter_map(|(p, sz, mt)| match file_fp(p) {
            Ok(fp) => Some((*sz, p.clone(), fp, *mt)),
            Err(_) => {
                unreadable_files.fetch_add(1, Ordering::Relaxed);
                None
            }
        })
        .collect();
    let unreadable_files = unreadable_files.load(Ordering::Relaxed) as u64;
    if unreadable_files > 0 {
        sink.unreadable_files(unreadable_files);
    }
    progress(sink, 80);
    let mut cmap: HashMap<(u64, [u8; 32]), Vec<(PathBuf, Option<std::time::SystemTime>)>> =
        HashMap::new();
    for (size, path, fp, mt) in hashed {
        cmap.entry((size, fp)).or_default().push((path, mt));
    }
    let mut content_groups: Vec<(u64, Vec<(PathBuf, Option<std::time::SystemTime>)>)> = cmap
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|(k, v)| (k.0, v))
        .collect();
    content_groups.sort_by_key(|(sz, _)| std::cmp::Reverse(*sz));
    progress(sink, 95);
    // ---------- 输出：同名组在前（文件名优先命中），内容组在后 ----------
    let mut gid = 0usize;
    for (_, v) in &name_groups {
        gid += 1;
        emit_dup_group(sink, v, &format!("dupn{:04}", gid), "name");
    }
    for (sz, v) in &content_groups {
        gid += 1;
        // 「下载副本」判定（2026-10-06 任务四）：内容一致（本组已由 Blake3 证明）+ **归一化
        // 同名一致** 双条件 —— 典型形态是浏览器连点下载产生的 `xxx (1).ext`。只有全部成员
        // 归一化后同名才算；否则保持 content（不同名的真重复，语义不同）。
        // 已知边界（不假装覆盖）：min_size 以下的文件不参与指纹（上方 filter），
        // 小于阈值的副本识别不到。
        let first = v
            .first()
            .and_then(|(p, _)| p.file_name())
            .map(|n| normalize_artifact_name(&n.to_string_lossy()))
            .unwrap_or_default();
        let all_artifact = !first.is_empty()
            && v.iter().all(|(p, _)| {
                p.file_name()
                    .map(|n| normalize_artifact_name(&n.to_string_lossy()) == first)
                    .unwrap_or(false)
            });
        emit_dup_group(
            sink,
            &v.iter().map(|(p, mt)| (p.clone(), *sz, *mt)).collect::<Vec<_>>(),
            &format!("dupc{:04}", gid),
            if all_artifact { "artifact" } else { "content" },
        );
    }
    for e in empty {
        item(sink, "emptyfile", &e, 0, &[]);
    }
    progress(sink, 100);
}

fn emit_dup_group(sink: &dyn Sink, v: &[ScannedFile], gid: &str, match_kind: &str) {
    let keys: Vec<Option<std::time::SystemTime>> = v.iter().map(|(_, _, m)| *m).collect();
    for (rank, idx) in order_by_mtime_keys(&keys).into_iter().enumerate() {
        let (p, sz, _) = &v[idx];
        let extra: Vec<(&str, String)> = vec![
            ("group", gid.to_string()),
            ("role", if rank == 0 { "kept".to_string() } else { "candidate".to_string() }),
            ("match", match_kind.to_string()),
        ];
        item(sink, "duplicate", p, *sz, &extra);
    }
}

/// 组内「保留谁」的排序内核：**mtime 最新者第一**（= kept），其余按新→旧为候选（2026-10-06 任务四）。
///
/// 键由调用方供给（生产路径 = 枚举期 `DirEntry::metadata()` 的缓存 mtime，P1-①），
/// 本函数只做排序 ⇒ 与「出口逐成员补 stat」的旧形态共用同一个键域
/// （`Option<SystemTime>`：`None` 排最后 = 按最旧处理）。
///
/// **等价前提**（旧注释「重复组规模有限而 stat 廉价」的前提是错的 —— 调用次数是
/// 重复组成员总数、上限 20 万，而且 `fs::metadata` 比缓存取值贵一个量级）：
/// Windows 上 `DirEntry::metadata()` 返回的是 `FindNextFileW` 填好的那份
/// `WIN32_FIND_DATAW`（纯内存拷贝、不是 syscall）里的 `ftLastWriteTime`；
/// `std::fs::metadata()` 走 `FindFirstFileW` 后取的是**同一个结构体的同一个字段**。
/// 两者都是「目录项存的属性快照」，都不经句柄查询、不做单位换算 ⇒ 对同一份未变动的
/// 文件给出**同一个 SystemTime 值**，排序键域与比较结果逐位一致
/// （对拍：tests 的 `枚举mtime与stat同值且重复组输出逐字节一致`）。
/// 唯一可能的分歧是枚举之后文件被改动或删除：旧实现读到的是那一刻之后的值（或 None），
/// 新实现固定用枚举那一刻的快照 —— 与同条目 `size` 的取值口径一致，反而更自洽。
///
/// `sort_by_key` 是**稳定排序**：同 mtime 并列时保持入参顺序，不会因排序把哪一份随机变成 kept。
/// 返回排序后的下标序列（不动入参，调用方按序取）。
fn order_by_mtime_keys(keys: &[Option<std::time::SystemTime>]) -> Vec<usize> {
    let mut ordered: Vec<usize> = (0..keys.len()).collect();
    ordered.sort_by_key(|&i| std::cmp::Reverse(keys[i]));
    ordered
}

/// [`order_by_mtime_keys`] 的**补 stat 形态**：调用方手上只有路径与大小（没有枚举期
/// mtime）时才用 —— 例如结果已跨进程/离线、或测试直接从磁盘构造分组。
///
/// 生产路径（`duplicates` → `emit_dup_group`）**不走这里**：那里每条 mtime 在枚举期
/// 就随条目一起带出（P1-①），逐成员 `fs::metadata` 会让 syscall 次数等于重复组成员
/// 总数。read 不到的（文件消失等）按最旧处理、排在最后，与缓存形态同口径。
pub fn order_group_by_mtime(v: &[(PathBuf, u64)]) -> Vec<usize> {
    let mtimes: Vec<Option<std::time::SystemTime>> = v
        .iter()
        .map(|(p, _)| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect();
    order_by_mtime_keys(&mtimes)
}

/// 「下载副本」归一化：把浏览器连点下载 / 资源管理器复制产生的副本后缀还原成「宿主名」。
///
/// 规则：**只在首段主名（第一个 `.` 之前）的尾部**剥两种标记，扩展名（含 `.tar.gz`
/// 这类多段形式）原样保留：
///   `xxx (1).ext` / `xxx(1).ext` → `xxx.ext`（尾括号纯数字序数）
///   `xxx - 副本.ext` / `xxx - 副本 (2).ext` → `xxx.ext`
///   `xxx - copy.ext` / `xxx_copy.ext` → `xxx.ext`（大小写不敏感）
///   `b (1).tar.gz` → `b.tar.gz`（多段扩展名：序号插在主名后，两种下载器习惯之一）
///
/// **已知不支持形态**（测试里显式记录，防将来误以为支持）：序号插在中间扩展名前的
/// `b.tar (1).gz` 归一到自身。影响面仅「标签显示」——artifact 与 content 同为
/// 「内容指纹一致」组、默认勾选行为相同，识别不到不会放宽任何删除面（安全侧：
/// 不误标 artifact）。跨下载器混用同一宿主名两种命名（同一组里既有 `b (1).tar.gz`
/// 又有 `b.tar (1).gz`）同样不识别。
///
/// 与内容指纹**双条件**共用于 artifact 组判定（见 `duplicates` 输出循环）：
/// 仅同名不证内容同（FD-3 的教训），仅内容同则不覆盖「不同名的真重复」（content 语义）。
pub fn normalize_artifact_name(name: &str) -> String {
    let lower = name.to_lowercase();
    let (main, rest) = match lower.find('.') {
        Some(i) if i > 0 => (&lower[..i], &lower[i..]),
        _ => (lower.as_str(), ""),
    };
    let mut s = strip_trailing_index(main.trim_end());
    for marker in ["- 副本", "-副本", "- copy", "-copy", "_copy"] {
        if let Some(x) = s.strip_suffix(marker) {
            s = strip_trailing_index(x.trim_end());
            break;
        }
    }
    format!("{s}{rest}")
}

/// 剥「末尾的括号纯数字」（`(1)` / `(12)`），其余原样返回（`(final)` 这类非序数不剥）。
fn strip_trailing_index(s: &str) -> &str {
    let t = s.trim_end();
    if !t.ends_with(')') {
        return s;
    }
    let Some(open) = t.rfind('(') else { return s };
    let inner = &t[open + 1..t.len() - 1];
    if !inner.is_empty() && inner.bytes().all(|c| c.is_ascii_digit()) {
        t[..open].trim_end()
    } else {
        s
    }
}

/// bigfiles 的分片 Top-K 堆类型（Reverse 使 BinaryHeap 变成「最小堆」）。
type TopHeap = BinaryHeap<std::cmp::Reverse<(u64, PathBuf)>>;

/// 把根目录展开成互不重叠的并行任务列表：(目录, 是否递归)。
/// - 根与中间层（深度 < task_depth）各为一个「只收本目录直属文件」的任务（非递归）；
///   其子目录单独成任务继续向下，保证每个文件恰好归属一个任务，绝不重复计数。
/// - 最深层（深度 == task_depth）的任务整体递归其子树，兜住更深处的大文件。
/// 任务粒度太浅→无并行，太深→任务爆炸。
fn expand_tasks(root: &Path, task_depth: usize, trace: &BigfilesTrace) -> Vec<(PathBuf, bool)> {
    let mut out: Vec<(PathBuf, bool)> = vec![(root.to_path_buf(), false)];
    let mut level: Vec<PathBuf> = vec![root.to_path_buf()];
    for gen in 1..=task_depth {
        let last = gen == task_depth;
        let mut next: Vec<PathBuf> = Vec::new();
        for d in &level {
            let rd = match fs::read_dir(d) {
                Ok(r) => r,
                Err(_) => {
                    note_unreadable_dir();
                    trace.note_dir_unreadable();
                    continue;
                }
            };
            // P1-6E②：`rd.flatten()` 会把「单个条目读失败」和「这个目录没有更多条目」
            // 折成同一个循环终点。改回逐 Result 判定：错误记数后继续，循环正常结束才算枚举完。
            for ent in rd {
                let Ok(ent) = ent else {
                    trace.note_entry_error();
                    continue;
                };
                // N1b-K04：`file_type()` 读不到同样计入条目失败 —— 旧写法 `if let Ok`
                // 把这一族静默吞掉，`BigfilesTrace` 自称「条目读取失败计数」却缺这类。
                let ft = match ent.file_type() {
                    Ok(t) => t,
                    Err(_) => {
                        trace.note_entry_error();
                        continue;
                    }
                };
                if ft.is_dir() && !is_reparse(&ent) {
                    let p = ent.path();
                    // 最深层：整体递归并兜底子树；中间层：只收直属文件，子目录继续展开
                    out.push((p.clone(), last));
                    if !last {
                        next.push(p);
                    }
                }
            }
        }
        level = next;
        if level.is_empty() {
            break;
        }
    }
    out
}

/// 一场 bigfiles 的留痕账（P1-6E②③）。
///
/// 三个数都**只留痕、不参与任何判定**，与 [`ScanCtx`] 里的 reparse/unreadable 计数器
/// 同一口径（那些计数进判定就是行为变更，混进留痕批次里没人审得出）。
/// 为什么不用现成的进程级静态（`UNREADABLE_DIRS` 那一类）：静态是**跨扫描累计**的，
/// 而 bigfiles 的收尾告警要说的是「这一场少报了几个」，必须按实例记。
#[derive(Default)]
struct BigfilesTrace {
    /// ② 单个条目读取失败（权限 / IO / 枚举中断）的条数
    entry_errors: AtomicU64,
    /// ② 整目录 `read_dir` 失败的次数（展开层与递归层共用一份账）
    dir_errors: AtomicU64,
    /// ③ 够格进候选（≥min_size 且创建在今年）的**总条数**。
    /// 只记「谁够格」，不记「谁被挤出」：Top-K 是置换语义（新来的大文件会把已在堆里的
    /// 小文件顶出去），按顶出去计数的话，「1,2,3,4,5 取前 2」会算出 0 个丢失 ——
    /// 少报的条数只能在收尾用「够格总数 − 实发条数」现算。
    qualified: AtomicU64,
}

impl BigfilesTrace {
    fn note_entry_error(&self) {
        self.entry_errors.fetch_add(1, Ordering::Relaxed);
    }
    fn note_dir_unreadable(&self) {
        self.dir_errors.fetch_add(1, Ordering::Relaxed);
    }
    fn note_qualified(&self) {
        self.qualified.fetch_add(1, Ordering::Relaxed);
    }
    fn entry_errors(&self) -> u64 {
        self.entry_errors.load(Ordering::Relaxed)
    }
    fn dir_errors(&self) -> u64 {
        self.dir_errors.load(Ordering::Relaxed)
    }
    /// 够格但**没列出来**的条数（③ 的「受限」判据就落在这一个数上）。
    fn unlisted(&self, listed: usize) -> u64 {
        self.qualified.load(Ordering::Relaxed).saturating_sub(listed as u64)
    }
    /// 收尾三句话（P1-6E 验收口径：成功 / 部分失败 / 失败必须给得出差别）。
    /// 返回 `true` = 结果受限（够格候选多于实发条数），调用方据此发 `sink.truncated()`。
    fn finish_lines(&self, listed: usize) -> (Vec<String>, bool) {
        let mut lines: Vec<String> = Vec::new();
        let unlisted = self.unlisted(listed);
        if unlisted > 0 {
            lines.push(format!(
                "够格的大文件共 {} 个，本轮只列出最大的 {listed} 个，另有 {unlisted} 个未列出",
                listed + unlisted as usize
            ));
        }
        let entry = self.entry_errors();
        if entry > 0 {
            lines.push(format!(
                "有 {entry} 个条目读不到（权限或 IO 失败），这部分未计入，结果可能不完整"
            ));
        }
        let dirs = self.dir_errors();
        if dirs > 0 {
            lines.push(format!("有 {dirs} 个目录读不到（权限或 IO 失败），结果可能不完整"));
        }
        (lines, unlisted > 0)
    }
}

#[inline]
fn push_topk(heap: &mut TopHeap, sz: u64, path: PathBuf, cap: usize) {
    use std::cmp::Reverse;
    if heap.len() < cap {
        heap.push(Reverse((sz, path)));
        return;
    }
    if let Some(&Reverse((smallest, _))) = heap.peek() {
        if sz > smallest {
            heap.pop();
            heap.push(Reverse((sz, path)));
        }
    }
}

fn merge_topk_into(a: &mut TopHeap, b: TopHeap, cap: usize) {
    use std::cmp::Reverse;
    for Reverse((sz, p)) in b {
        push_topk(a, sz, p, cap);
    }
}

/// 单个任务内串行递归，只用容量 cap 的堆保留最大项；顺带累计计数并输出心跳。
fn topk_in(dir: &Path, recursive: bool, cap: usize, min_size: u64, beat: &ScanBeat, trace: &BigfilesTrace) -> TopHeap {
    let mut heap: TopHeap = BinaryHeap::new();
    let mut stack: Vec<(PathBuf, bool)> = vec![(dir.to_path_buf(), recursive)];
    while let Some((d, rec)) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(r) => r,
            Err(_) => {
                note_unreadable_dir();
                trace.note_dir_unreadable();
                continue;
            }
        };
        // 本目录直属文件数（P2-J：心跳按目录结算，见下方收尾注释）
        let mut local: u64 = 0;
        // P1-6E②：不再 `rd.flatten()` —— 那会把「单个条目读失败」折成「这个目录到此为止」，
        // 于是半途中断的枚举看起来就是一次完整扫描，少掉的文件没有任何一句话说明。
        for ent in rd {
            let Ok(ent) = ent else {
                trace.note_entry_error();
                continue;
            };
            // N1b-K04：`file_type()` 读不到不许静默 `continue` —— 计入条目读取失败，
            // 收尾 `finish_lines` 才会说「有 N 个条目读不到」。
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => {
                    trace.note_entry_error();
                    continue;
                }
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if rec && !is_reparse(&ent) {
                    stack.push((ent.path(), true));
                }
            } else if ft.is_file() {
                // 八轮拍板：内存系统文件（pagefile*.sys/swapfile/hiberfil）与 2025 年前
                // 创建的文件不进候选（列出来纯噪音）；心跳计数照常
                if is_memory_system_file(&ent.file_name().to_string_lossy()) {
                    continue;
                }
                // P0：DirEntry 自带大小，不额外 syscall；min_size 前置过滤（六轮拍板：大文件 ≥300MB）。
                // N1b-L01：元数据读不到按「重解析点/不可判定」跳过，不得当普通文件下钻。
                let Ok(md) = ent.metadata() else {
                    note_entry_stat_fail();
                    continue;
                };
                let sz = md.len();
                if sz >= min_size && created_in_current_year(&md) {
                    // ③：先记「够格」，最后由 `unlisted()` 现算少发了几个 ——
                    // 只有这一条 counted，才能在「0 条结果」时区分「真没有大文件」
                    // 与「一条都没读进来」。
                    trace.note_qualified();
                    push_topk(&mut heap, sz, ent.path(), cap);
                }
                local += 1;
            }
        }
        // P2-J（v3 §5.6 确证缺陷）：结算点从「整任务收尾一次」挪到「每个目录收尾一次」。
        // 旧形态一个任务只 `fetch_add` 一次，而一次 fetch_add 无论跨多少个阈值都只发得出
        // 1 行 ⇒ 单任务 5e5 文件整段只反馈 1 次，界面等于没反馈。按目录结算后事件数
        // 回到「枚举量 / 阈值」这个既有口径（2e5 条 ≈ 25 事件），不会造成事件风暴。
        beat.beat(local);
    }
    heap
}

/// 大文件扫描（性能升级 P0-3/P1-1）：任务分片 + 每片局部 Top-K 堆 + reduce 归并。
/// 内存从 O(文件总数) 降到 O(线程数 × N)；天然无锁；心跳线 @@SCANNED:n@@ 实时反馈。
/// 2026-09-28 六轮拍板：前端删「数量上限」下拉（固定 200）、「大文件」阈值固定 300MB——
/// 小于阈值的文件不进堆（Top-K 语义不变，只是候选面收窄）。
pub fn bigfiles(roots: &[String], count: usize, min_size: u64, sink: &dyn Sink) {
    init_scan_threads();
    let cap = count.max(1);
    let beat = ScanBeat::new(sink);
    let trace = BigfilesTrace::default();
    // N1b-K02：条目级读不到的收尾增量基线（`topk_in` 的元数据失败走进程级静态，
    // 与 `trace.entry_errors` 分账；旧写法只累加、没有任何读者）。
    let entry_stat_base = ENTRY_STAT_FAILS.mark();
    let mut tasks: Vec<(PathBuf, bool)> = Vec::new();
    for r in roots {
        if let Some(p) = canonical(r) {
            tasks.extend(expand_tasks(&p, 2, &trace));
        }
    }
    if tasks.is_empty() {
        // 走得通这条的唯一输入是「一个根都没给」：`expand_tasks` 至少把根本身排进任务表，
        // 根读不到也照样留下一条待扫任务（随后由 `dir_errors` 记账并告警）。
        // 旧写法在这里直接 `return` —— 既不告警也不发 `progress(100)`，
        // 于是调用方拿到一条「什么都没有、而且连终值信号都没有」的静默链，
        // 界面把它显示成「未发现大文件」。
        sink.warn("大文件扫描没有收到任何扫描根，本轮没有清单");
        progress(sink, 100);
        return;
    }
    let heap: TopHeap = tasks
        .par_iter()
        .map(|(d, rec)| topk_in(d, *rec, cap, min_size, &beat, &trace))
        .reduce(|| BinaryHeap::new(), |mut a, b| {
            merge_topk_into(&mut a, b, cap);
            a
        });
    let mut all: Vec<(u64, PathBuf)> = heap
        .into_iter()
        .map(|std::cmp::Reverse((sz, p))| (sz, p))
        .collect();
    all.sort_by(|a, b| b.0.cmp(&a.0));
    for (i, (sz, p)) in all.iter().enumerate() {
        item(sink, "bigfile", p, *sz, &[("rank", (i + 1).to_string())]);
    }
    // P1-6E②③：收尾留痕。`truncated` 只由「够格数 > 实发数」决定（③ 的受限），
    // 条目/目录读失败与根缺失走 warn（② 的不完整），三类各有各的出口。
    let (lines, limited) = trace.finish_lines(all.len());
    for line in &lines {
        sink.warn(line);
    }
    // N1b-K02：`topk_in` 元数据失败的进程级增量在这里消费 —— 旧写法只累加不读，
    // 结果偏小时没有一句话解释（只留痕，不进 Top-K 判定）。
    let entry_fail = ENTRY_STAT_FAILS.since(entry_stat_base);
    if entry_fail > 0 {
        sink.warn(&format!(
            "有 {entry_fail} 个条目的元数据读不到（权限或 IO 失败），这部分未计入，大文件结果可能不完整"
        ));
    }
    if limited {
        sink.truncated();
    }
    // P2-J：心跳已在每个目录结算完毕，计数器到这儿就是终值，不再有「收尾补一次
    // bump_scanned(0)」的余地（那本来就是 n=0 早退的空操作，不产出任何行）。
    progress(sink, 100);
}

/// 空文件/空目录的最低创建年龄（竞品实测 + 用户五轮拍板，最新 2026-09-28：14 天）：
/// 同场景 HiBit 只报 4454 项，Trim 却扫出 10 万+ 空文件 —— 根因是 .lock / .sentinel /
/// 活跃日志这类 0 字节在用标记文件被整单算成可删候选。应用常用「新建空标记文件」
/// 表达在用状态，创建太新的空条目大概率仍在服役。口径：按**创建时间**（不是修改
/// 时间）判断，只收创建满 14 天的条目；创建时间读不到时按「太新」处理（宁可不删）。
/// now−14d 与自然日边界存在半天级误差（刻意不引入时区换算换这点精度）。
const EMPTY_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(14 * 24 * 60 * 60);

/// 该条目创建时间是否「太新」（不足 EMPTY_MIN_AGE）。太新 ⇒ 不作为可删候选。
/// `elapsed()` 为 Err（创建时间在未来，时钟回拨/元数据异常）同样按太新处理。
fn created_too_new(m: &fs::Metadata) -> bool {
    match m.created() {
        Ok(t) => match t.elapsed() {
            Ok(age) => age < EMPTY_MIN_AGE,
            Err(_) => true,
        },
        Err(_) => true,
    }
}

/// Unix 天数 → 公历年（Howard Hinnant civil_from_days 算法，含闰年修正）。
/// v7.2-C03（N1b-K02）：补上原算法的**月序修正项 mp**。旧实现停在 era 年
///（岁首 = 3 月 1 日）——每年 1–2 月，上一年 3 月起的条目会与「当前」同算一个
/// era 年，被当成本年新建送进可删候选。`mp/10` 在 1–2 月（mp=10/11）取 1，
/// 把 era 年拨回真实日历年；3–12 月取 0，行为不变。
fn civil_year(days_since_epoch: i64) -> i64 {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    yoe + era * 400 + mp / 10
}

/// 用户拍板 2026-09-28 八轮：**2025 年及更早**创建的条目不进候选（实测扫出 2017 年的
/// empty.cpp、2024 年的 .npmrc——系统自带老文件不是清理目标）。口径 = 创建年份等于
/// 当前年份（UTC，与自然年边界存在时区级半天误差，刻意不换算）；创建时间读不到
/// 按太老处理（宁可不删）。
fn created_in_current_year(m: &fs::Metadata) -> bool {
    let now_days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|n| (n.as_secs() / 86_400) as i64)
        .unwrap_or(0);
    match m.created() {
        Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => civil_year((d.as_secs() / 86_400) as i64) == civil_year(now_days),
            Err(_) => false,
        },
        Err(_) => false,
    }
}

/// 内存系统文件（大文件扫描排除，八轮拍板 pagefile）：pagefile*.sys / swapfile.sys /
/// hiberfil.sys 都在盘根、恒被系统占用、体积极大——列进「可删大文件」纯属噪音。
fn is_memory_system_file(name: &str) -> bool {
    let n = name.to_lowercase();
    n == "swapfile.sys" || n == "hiberfil.sys" || (n.starts_with("pagefile") && n.ends_with(".sys"))
}

/// 空目录用户级忽略名单：`<数据根>\empty-ignore.txt`，每行一个绝对路径，大小写不敏感。
/// 对标 HiBit Empty Folder Cleaner 的「Ignore this Folder」持久化忽略（P1-4）。
/// 落点由宿主注入（`util::list_file_path`），本 crate 不再自己拼 `%APPDATA%`（N2）。
fn empty_ignore_file() -> Option<PathBuf> {
    crate::util::list_file_path("empty-ignore.txt")
}

fn load_empty_ignore(sink: Option<&dyn Sink>) -> Result<HashSet<String>, String> {
    let mut s = HashSet::new();
    if let Some(f) = empty_ignore_file() {
        match fs::read_to_string(&f) {
            Ok(txt) => {
                for line in txt.lines() {
                    let l = line.trim();
                    if !l.is_empty() {
                        // v7.2-C03（N1b-K03/L03）：名单键与判据键**同过 lexically_normalize**。
                        // 旧实现名单键只 trim+lowercase：用户点「忽略」写入的是展示形态
                        //（`C:/...` 正斜杠、无 `\\?\` 前缀），而判据侧是 canonicalize 的
                        // `\\?\C:\...` 反斜杠形态——分隔符方向与 verbatim 前缀两维都不同源
                        // ⇒ 恒不命中，用户显式排除的目录静默进可删集合（取证 N1b-U02 实锤）。
                        s.insert(lexically_normalize(l));
                    }
                }
                Ok(s)
            }
            // N1b-M10（P1-06）：「两处都没有」时 util::list_file_path（util.rs:211-222）
            // 返回的是写入落点，read 必然 NotFound —— 名单从未创建/被手动删掉是常态而非
            // 故障，按空名单放行；折成 Err 会让 empty() 首次使用即整轮停摆（零候选、零
            // progress(100)），prune_tree_effectively_empty 的空目录删除预检也整批跳过。
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(s),
            Err(e) => {
                // 只剩「名单存在但读不了」（损坏/权限）：fail-closed（N1b-L08：不得当空
                // 名单继续删），文案必须与 empty() 的实际行为一致 —— 整轮不扫；旧文案
                // 「按名单停用处理」与行为相反，已废弃。
                let msg = format!("空目录忽略名单 {} 读取失败: {e}，本轮不执行扫描（N1b-L08）", f.display());
                if let Some(sink) = sink {
                    sink.warn(&msg);
                }
                Err(msg)
            }
        }
    } else {
        Ok(s)
    }
}

fn empty_ignored(set: &HashSet<String>, p: &Path) -> bool {
    // v7.2-C03（N1b-K03/L03）：与名单键同过 lexically_normalize（见 load_empty_ignore）。
    set.contains(&lexically_normalize(&p.to_string_lossy()))
}

/// 用户拍板 2026-09-28：跳过 `.` 开头的目录（.claude/.dotnet/.workbuddy 等应用
/// 配置与运行数据目录——里面的 0 字节 db-wal / 锁文件全是活跃状态，不是清理目标，
/// 真机目检第一批全是 `C:\Users\<u>\.claude\...\*.db-wal`）。
/// 语义：不下钻、自身不算空候选；父目录把 dot 子目录视作「有内容」（保守，不折叠）。
fn is_dot_dir(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.starts_with('.'))
        .unwrap_or(false)
}

/// 条目创建时间的 Unix 秒（真机目检 2026-09-28：列表要显示创建日期）。
/// 读不到（元数据失败/时钟早于 epoch）返回 None，序列化成空串由前端显示「—」。
fn created_epoch(p: &Path) -> Option<u64> {
    fs::metadata(p).ok().and_then(|m| created_epoch_of(&m))
}

/// [`created_epoch`] 的「元数据已在手」形态（P1-②）：取值口径一字未动
/// （`created()` → `duration_since(UNIX_EPOCH)` → `as_secs`，任一步失败即 None），
/// 只是不再为此单独 stat 一次。
///
/// 为什么能直接用枚举期那份：`DirEntry::metadata()` 与 `fs::metadata()` 在 Windows 上
/// 取的都是目录项的 `WIN32_FIND_DATAW` 快照（前者是 `FindNextFileW` 顺手填好的缓存、
/// 后者是 `FindFirstFileW` 现填的同一结构体），`ftCreationTime` 是同一个字段的同一个
/// FILETIME ⇒ 同一数值（对拍见 tests 的
/// `空扫描输出的created字段与stat口径逐字节一致`）。
/// 唯一分歧：枚举之后文件被删除 —— 旧实现此刻读不到、输出空串，新实现输出枚举那一刻
/// 读到的秒值（字段名与格式不变；该条目随后会被删除侧复检按实况处理）。
fn created_epoch_of(m: &fs::Metadata) -> Option<u64> {
    m.created()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// created 字段的序列化形态（空串 = 未知）。
fn created_tag(p: &Path) -> (&'static str, String) {
    created_tag_of(created_epoch(p))
}

/// [`created_tag`] 的「时间戳已在手」形态：序列化逐字相同，只是不 stat。
fn created_tag_of(epoch: Option<u64>) -> (&'static str, String) {
    ("created", epoch.map(|s| s.to_string()).unwrap_or_default())
}

/// 用户拍板 2026-09-28 六轮：空扫描默认全盘（盘符点选），但**排除用户目录子树**
/// （%USERPROFILE%——应用数据/文档密密麻麻的 0 字节标记不是清理目标，且已实测
/// .claude 等目录全是活跃 db-wal）。整树前缀排除，优先级高于 dot 目录过滤。
fn userprofile_root() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

/// 用户目录根（canonical 形态）。**一次算出、逐层传参**——见 [`under_userprofile`]。
fn userprofile_root_canon() -> Option<PathBuf> {
    userprofile_root()?.canonicalize().ok()
}

/// 路径是否落在用户目录子树内（前缀匹配）。
///
/// E-3 方向 B（2026-10-07 产品裁定）：排除面从「只判扫描根的一级子目录」改成
/// **递归入口逐层判**——否则整盘扫描（根 = `C:\`）下 `C:\Users` 不被该前缀命中，
/// 会继续下钻到 `C:\Users\<me>`（= %USERPROFILE%）与 AppData，把用户目录整棵
/// 当普通目录扫。旧注释写的「整棵不下钻」与当时的实现不符，本次把实现补成那句话。
///
/// 为什么不逐次 `canonicalize(p)`（旧实现如此）：递归里每个目录都做一次是 syscall，
/// 整盘扫描下是性能悬崖。传进来的路径由 `canonical(根)` 经 `read_dir` 派生，
/// 且 junction/symlink（重解析点）在枚举层就被跳过 ⇒ 形态已经规范。
/// canonical 拿不到用户目录（`None`）时不排除：与旧实现的「canonical 失败保守放行」同向
/// ——这一层只是**少删**策略，硬禁删面另有 `engine::protect` 兜底。
fn under_userprofile(p: &Path, up_canon: Option<&Path>) -> bool {
    match up_canon {
        Some(up) => p.starts_with(up),
        None => false,
    }
}

/// `empty()` 的空文件条目：路径 + **枚举期读到的创建时间 Unix 秒**（P1-②）。
/// 旧形态只存 `PathBuf`，把枚举时已经握在手里的时间戳丢掉、出口再 stat 一次
/// （`created_tag` → `created_epoch` → `fs::metadata`），于是同一个文件被 stat 两次，
/// 次数上限 = 结果集大小（20 万）。`None` = 当时就读不到，序列化空串（口径同旧）。
type EmptyFile = (PathBuf, Option<u64>);

/// `empty()` 的跨根条目累积器（审查 v2-M2）。
///
/// 为什么单列：上限必须是**一次扫描**的全局语义。`empty()` 逐根循环，
/// 各根各算一份上限就等于「根数 × 20 万」的驻留量；而且这条链原本**完全不接**
/// `Sink::truncated` —— 超限后残缺集合看起来和完整结果一模一样。
struct EmptyAccum {
    /// 空文件候选：路径 + 枚举期的创建时间秒值（P1-②，出口不再为此补 stat）。
    files: Mutex<Vec<EmptyFile>>,
    dirs: Mutex<Vec<PathBuf>>,
    kept: AtomicUsize,
    truncated: AtomicBool,
    cap: usize,
    /// 已枚举条目数（心跳源）。空扫描全程无 progress 百分比可报，前端此前一直
    /// 停在「正在准备... 2%」直到完成 —— 用户实测反馈「准备时间过长」。按
    /// HEARTBEAT_EVERY 间隔发 scanned 心跳，让前端显示「已枚举 N 个文件」。
    visits: AtomicU64,
    /// 因重解析点跳过的目录数（R1-2 留痕）。语义与 `ScanCtx::skipped_reparse` 完全相同，
    /// 两个累加器都要有是因为它们服务两个入口（`empty` 与 `duplicates`），
    /// 少一个就有一个入口在静默丢目录。N1b-M02：载体收成同一个 [`TraceCounter`]，
    /// 三套留痕机制从此只有「按谁计数」这一处差别（进程级 / 按扫描实例），
    /// 不再各写一份原子量与读取姿势。
    skipped_reparse: TraceCounter,
}

/// 本地批达到这个条数就并入累积器：既让全局计数及时生效（下钻能真的停下来），
/// 又避免每个目录都去抢一次锁。
const EMPTY_FLUSH: usize = 4096;

impl EmptyAccum {
    fn new() -> Self {
        Self::with_cap(MAX_SCAN_ENTRIES)
    }

    fn with_cap(cap: usize) -> Self {
        Self {
            files: Mutex::new(Vec::new()),
            dirs: Mutex::new(Vec::new()),
            kept: AtomicUsize::new(0),
            truncated: AtomicBool::new(false),
            cap,
            visits: AtomicU64::new(0),
            skipped_reparse: TraceCounter::new(),
        }
    }

    /// 记一次「因重解析点跳过」（R1-2 留痕，不参与任何判定）。
    fn note_reparse_skip(&self) {
        self.skipped_reparse.note();
    }

    /// 本次扫描因重解析点跳过的目录数（测试与留痕用；**不进任何判定字段**）。
    #[cfg_attr(not(test), allow(dead_code))]
    fn skipped_reparse(&self) -> u64 {
        self.skipped_reparse.total()
    }

    /// 枚举心跳：每个被遍历的条目调一次，跨过 HEARTBEAT_EVERY 就发一次 scanned。
    /// 原子加在热路径上，代价远小于一次 metadata syscall。
    fn heartbeat(&self, sink: &dyn Sink) {
        let n = self.visits.fetch_add(1, Ordering::Relaxed) + 1;
        if n % HEARTBEAT_EVERY == 0 {
            sink.scanned(n);
        }
    }

    /// 还能不能收下一条。满了置 truncated 并**只告警一次**（warn 计数会进渲染层的
    /// 「N 处无法读取」，刷屏会把真实故障淹掉）。
    fn room(&self, sink: &dyn Sink) -> bool {
        if self.truncated.load(Ordering::Relaxed) {
            return false;
        }
        if self.kept.fetch_add(1, Ordering::Relaxed) + 1 > self.cap {
            if !self.truncated.swap(true, Ordering::Relaxed) {
                // 名额多算了一条（这条其实没收），无妨：宁可少一条也不越过内存预算
                sink.warn(&format!("扫描条目已达上限 {}，结果被截断", self.cap));
            }
            return false;
        }
        true
    }

    fn stopped(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }

    fn flush(&self, files: &mut Vec<EmptyFile>, dirs: &mut Vec<PathBuf>) {
        if !files.is_empty() {
            self.files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(files.drain(..));
        }
        if !dirs.is_empty() {
            self.dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(dirs.drain(..));
        }
    }

    fn full(&self, files: &[EmptyFile], dirs: &[PathBuf]) -> bool {
        files.len() + dirs.len() >= EMPTY_FLUSH
    }
}

/// 并行空目录/空文件扫描（性能升级 P1-4）：
///   · 根下的一级子目录交给 rayon 各自串行递归（根只作容器，避免误删根）
///   · `ent.metadata()` 取大小，不额外 syscall（P1-②：同一份元数据顺带带出 created，
///     出口不为该字段再 stat 一次）
///   · 用户忽略名单 empty-ignore.txt 生效，视为非空且不下钻
///   · 输出 emptyfolder 附带 nested=「删它可连带删掉的子空目录数」，供前端提示
///   · 按条目发 scanned 心跳（用户实测 2026-09-28：全程无反馈被当成「准备慢」）
pub fn empty(roots: &[String], sink: &dyn Sink) {
    init_scan_threads();
    // N1b-K02：条目级读不到的收尾增量基线（只留痕，不进任何判定；旧写法只累加进程级静态、无读者）。
    let entry_stat_base = ENTRY_STAT_FAILS.mark();
    let ignore = match load_empty_ignore(Some(sink)) {
        Ok(v) => v,
        Err(_) => {
            // N1b-M10（P1-06）：走到这里只剩「名单存在但读不了」（NotFound 已按空名单
            // 放行）。fail-closed 整轮不扫（N1b-L08：不得当空名单继续删，否则用户显式
            // 排除的目录会进可删集合）；但必须发终值 —— 旧形态静默 return，界面停在
            // 「正在准备」，与 bigfiles 空根早退同病同修（scan.rs:1580-1588）。
            progress(sink, 100);
            return;
        }
    };
    // E-3 方向 B：canonical 一次，逐层传参（Sink 化后递归在并行闭包里，见 under_userprofile）
    let up = userprofile_root_canon();
    // 审查 v2-M1/M2：跨根共用一个累积器（上限与截断都是全局口径）
    let acc = EmptyAccum::new();

    for r in roots {
        let Some(p) = canonical(r) else { continue };
        // 根自身只作容器：一级子目录交并行，过滤忽略名单
        let mut tops: Vec<PathBuf> = Vec::new();
        let mut root_files: Vec<EmptyFile> = Vec::new();
        match fs::read_dir(&p) {
            Ok(rd) => {
                for ent in rd {
                    let ent = match ent {
                        Ok(e) => e,
                        Err(_) => {
                            note_entry_stat_fail();
                            continue;
                        }
                    };
                    acc.heartbeat(sink);
                    match ent.file_type() {
                        Ok(t) if t.is_dir() => {
                            // dot 目录（.claude/.dotnet/…）与用户目录子树（**任何深度**，E-3 方向 B）
                            // 不下钻、不作候选
                            if is_dot_dir(&ent.path())
                                || under_userprofile(&ent.path(), up.as_deref())
                                || is_reparse(&ent)
                                || empty_ignored(&ignore, &ent.path())
                            {
                                continue;
                            }
                            tops.push(ent.path());
                        }
                        Ok(t) if t.is_file() => {
                            // N1b-L02：**文件型**重解析点（云占位符、去重/WOF 条目、
                            // 非链接形态的 reparse）的 `file_type()` 仍报 is_file ——
                            // 只有符号链接才走 is_symlink。判据必须在大小判定之前，
                            // 否则一个「名义占用为 0」的占位文件会被当成空文件产候选。
                            if is_reparse(&ent) {
                                acc.note_reparse_skip();
                                continue;
                            }
                            // FD-6（2026-09-15）：根第一层的 0 字节文件此前被忽略（tops 只收子目录），
                            // 与 duplicates 链路「根层文件也参与」的口径不一致。补上根层空文件。
                            // 2026-09-28 五轮裁定：创建满 **14 天**（EMPTY_MIN_AGE，不是注释早前写的
                            // 3 天）才收；口径按**创建时间**而非修改时间，创建时间读不到时
                            // `created_too_new` 按「太新」返回 true（宁可不删，见其注释）。
                            //
                            // E-3 方向 B：用户目录子树内的根层文件同样不产候选。判据与目录分支
                            // 同一函数 —— 因此「根本身 = %USERPROFILE%」时本分支零产出，
                            // 而不是「子目录全滤掉、根层文件漏出去」。
                            if under_userprofile(&ent.path(), up.as_deref()) {
                                continue;
                            }
                            // P1-②：这一份 `ent.metadata()` 同时供「大小/时效」判定与
                            // created 字段取值 —— 旧形态只留路径，出口再 stat 一次拿创建时间。
                            let keep = match ent.metadata() {
                                // N1b-M11（P1-07）：根层与子目录/空目录/删除侧复检共用同一
                                // 组时效闸（collect_empty_fast :2179、空目录判定 :2208、
                                // 删除侧复检 :2287）—— 漏「本年内」会让盘根等处往年创建的
                                // 零字节系统文件重回可删候选（假阳性）。
                                Ok(m) if m.len() == 0 && !created_too_new(&m) && created_in_current_year(&m) => {
                                    Some(created_epoch_of(&m))
                                }
                                _ => None,
                            };
                            if let Some(epoch) = keep {
                                if acc.room(sink) {
                                    root_files.push((ent.path(), epoch));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            // 审查 v2-M4：根读不了要说话。静默 continue 会让「没权限看」长成「这个目录真干净」
            Err(e) => {
                note_unreadable_dir();
                eprint_err(&e, &format!("read_dir {}", p.display()), sink)
            }
        }
        acc.flush(&mut root_files, &mut Vec::new());
        tops.par_iter().for_each(|d| {
            let mut f: Vec<EmptyFile> = Vec::new();
            let mut dd: Vec<PathBuf> = Vec::new();
            collect_empty_fast(d, &ignore, &mut f, &mut dd, &acc, sink, 0, up.as_deref());
            acc.flush(&mut f, &mut dd);
        });
    }

    let files = std::mem::take(&mut *acc.files.lock().unwrap_or_else(|e| e.into_inner()));
    let dirs = std::mem::take(&mut *acc.dirs.lock().unwrap_or_else(|e| e.into_inner()));

    // 父目录折叠：若某空目录的父目录同为待删空目录，只保留父（删父连带删内层，Czkawka 思路）
    let out = fold_empty_dirs(&dirs);
    emit_empty_items(sink, &files, &out);
    if acc.stopped() {
        sink.truncated();
    }
    // R1-2：重解析点跳过数一次性告警（放收尾而非每跳一次，避免刷屏淹掉真实告警）
    let skipped = acc.skipped_reparse();
    if skipped > 0 {
        sink.warn(&format!(
            "已跳过 {skipped} 个重解析点条目（junction/挂载点等，不深入以避免重复计数）"
        ));
    }
    // N1b-K02：条目级读不到必须出声（只留痕，不进候选判定）。
    let entry_fail = ENTRY_STAT_FAILS.since(entry_stat_base);
    if entry_fail > 0 {
        sink.warn(&format!(
            "有 {entry_fail} 个条目的类型或元数据读不到（权限或 IO 失败），这部分未计入，空目录/空文件结果可能不完整"
        ));
    }
    progress(sink, 100);
}

/// `empty()` 的收尾输出：先全部 emptyfile、再全部 emptyfolder（行序口径一字未动）。
///
/// 拆成独立函数的两个理由：
///   · P1-②：emptyfile 的 `created` 字段取枚举期那份时间戳（`created_tag_of`），
///     不再对同一个文件二次 stat；emptyfolder 仍走 `created_tag`（父目录折叠后
///     手上没有那份元数据，且它本来就在 `collect_empty_fast` 里 stat 过一次）。
///     两条路径序列化出来的字段名/顺序/格式完全相同（同一个 `item()`、同一个
///     `created_tag_of`），对拍见 tests 的
///     `空扫描输出的created字段与stat口径逐字节一致`。
///   · 上限/截断/条目集合都不在这里变：`acc.truncated()` 与 `sink.truncated()`
///     仍由调用方在**本函数之后**判定，本函数只按集合顺序逐条吐。
fn emit_empty_items(sink: &dyn Sink, files: &[EmptyFile], out: &[(PathBuf, usize)]) {
    for (f, epoch) in files {
        item(sink, "emptyfile", f, 0, &[created_tag_of(*epoch)]);
    }
    for (d, n) in out {
        item(sink, "emptyfolder", d, 0, &[("nested", n.to_string()), created_tag(d)]);
    }
}

/// 折叠：去掉「父目录也在待删集合里」的条目，nested = 该条目下被连带删掉的空目录数。
///
/// 审查 v2-M2：原实现对每个目录全表扫一遍 `starts_with`（n 个目录 ⇒ n² 次比较，
/// 实测口径 n=10⁵ 就是 10¹⁰ 次，UI 分钟级假死）。这里改成「向上找代表 + 路径压缩」，
/// 每个目录只走自己那条祖先链（集合具有向下闭合性：中间层若不空，父也不会进集合）。
fn fold_empty_dirs(dirs: &[PathBuf]) -> Vec<(PathBuf, usize)> {
    let set: HashSet<PathBuf> = dirs.iter().cloned().collect();
    // rep[d] = d 所属的最外层空目录（d 自身是最外层时 rep[d] == d）
    let mut rep: HashMap<PathBuf, PathBuf> = HashMap::with_capacity(dirs.len());
    let mut nested: HashMap<PathBuf, usize> = HashMap::new();
    for d in dirs {
        if rep.contains_key(d) {
            continue;
        }
        let mut chain: Vec<PathBuf> = vec![d.clone()];
        let root = loop {
            let cur = chain.last().cloned().unwrap_or_default();
            match cur.parent().filter(|p| set.contains(*p)) {
                Some(p) => {
                    if let Some(r) = rep.get(p) {
                        break r.clone();
                    }
                    chain.push(p.to_path_buf());
                }
                None => break cur,
            }
        };
        for c in &chain {
            rep.insert(c.clone(), root.clone());
            if c != &root {
                *nested.entry(root.clone()).or_insert(0usize) += 1;
            }
        }
    }
    dirs.iter()
        .filter(|d| d.parent().map(|p| !set.contains(p)).unwrap_or(true))
        .map(|d| (d.clone(), nested.get(d).copied().unwrap_or(0)))
        .collect()
}

/// 返回该目录是否整体为空（可删除）。与旧 collect_empty 同语义，区别：
/// 用 `ent.metadata()` 取大小；命中忽略名单的目录视为非空且不再下钻。
fn collect_empty_fast(
    dir: &Path,
    ignore: &HashSet<String>,
    files: &mut Vec<EmptyFile>,
    dirs: &mut Vec<PathBuf>,
    acc: &EmptyAccum,
    sink: &dyn Sink,
    depth: usize,
    up: Option<&Path>,
) -> bool {
    // 审查 v2-M2：上限满后停止下钻 —— 剩下的 IO 只会产出被丢掉的结果
    if acc.stopped() {
        return false;
    }
    // 审查 L-9：与 walk_level 同用 MAX_WALK_DEPTH。超限不再下钻，本目录直接按
    // 「非空」处理（父目录不会作为空目录被连带删除），深处的空目录本轮放弃收集
    // ——宁可漏收，也不让病态深嵌套把递归栈撑爆。
    if depth >= MAX_WALK_DEPTH {
        // M-18（审查 2026-10-07）：同 walk_level，诊断只走 Sink。
        sink.warn(&format!("[trim-scanner] depth cap {MAX_WALK_DEPTH} reached at {}", dir.display()));
        return false;
    }
    // dot 目录不下钻、自身不算空候选、并让父目录视其为「有内容」（is_dot_dir 文档）
    if is_dot_dir(dir) {
        return false;
    }
    // E-3 方向 B（2026-10-07）：用户目录子树**任何深度**都不下钻，并按「有内容」处理
    // ——父目录不得因它而被判空（否则连带删除把用户目录整棵带走）。
    if under_userprofile(dir, up) {
        return false;
    }
    if empty_ignored(ignore, dir) {
        return false;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        // 不可读目录保守视为非空；审查 v2-M4：但要计数告警，不能静默吞掉
        Err(e) => {
            note_unreadable_dir();
            eprint_err(&e, &format!("read_dir {}", dir.display()), sink);
            return false;
        }
    };
    let mut empty = true;
    for ent in rd {
        let ent = match ent {
            Ok(e) => e,
            Err(_) => {
                note_entry_stat_fail();
                empty = false;
                continue;
            }
        };
        acc.heartbeat(sink);
        let fp = ent.path();
        match ent.file_type() {
            Ok(t) if t.is_symlink() => {
                empty = false;
            }
            Ok(t) if t.is_dir() => {
                if is_reparse(&ent) {
                    acc.note_reparse_skip(); // R1-2：留痕，不参与判定
                    empty = false;
                } else if !collect_empty_fast(&fp, ignore, files, dirs, acc, sink, depth + 1, up) {
                    empty = false;
                }
            }
            Ok(t) if t.is_file() => {
                // N1b-L02：文件型重解析点先于大小判定拦住，按「有内容」处理 ——
                // 既不产候选（否则占位文件被当成空文件），也不让父目录被判空
                //（父目录整棵进删除链时，链接本体与它指向的东西一并消失）。
                if is_reparse(&ent) {
                    acc.note_reparse_skip();
                    empty = false;
                    continue;
                }
                // P0：DirEntry 自带大小，不额外 syscall。
                // 2026-09-28 五轮/八轮口径（用户拍板「空文件夹=包含 0 字节的文件以及空文件夹」
                // 且「2025 年前的不扫」）：
                //   · 0 字节文件创建满 14 天**且**在本年内 → 独立删除候选，且**不阻止**父目录
                //     判空树（父目录作为空目录删除时经回收站整树连带，可还原）；
                //   · 0 字节文件太新（在用标记）或太老（2025 前系统文件）→ 阻止父目录判空；
                //   · 非 0 字节文件 → 阻止父目录判空。
                if let Ok(m) = ent.metadata() {
                    if m.len() == 0 {
                        if !created_too_new(&m) && created_in_current_year(&m) {
                            if acc.room(sink) {
                                // P1-②：创建时间随条目一起入桶（就是判定用的这同一个 `m`），
                                // 出口直接取，不再为 created 字段对该文件二次 stat。
                                files.push((fp, created_epoch_of(&m)));
                            }
                        } else {
                            empty = false;
                        }
                    } else {
                        empty = false;
                    }
                } else {
                    empty = false; // 元数据读不到按非空处理（fail-closed）
                }
            }
            _ => {
                empty = false;
            }
        }
        // 审查 v2-M2：本地攒批到阈值就并入全局，好让计数及时生效、驻留量有上界
        if acc.full(files, dirs) {
            acc.flush(files, dirs);
        }
    }
    if empty {
        // 2026-09-28：空目录只收「创建满 14 天**且**在本年内」的（五轮 14 天 + 八轮
        // 2025 前不扫）。不满足按「非空」上报（返回 false），同时阻断父目录折叠。
        let deletable = fs::metadata(dir)
            .map(|m| !created_too_new(&m) && created_in_current_year(&m))
            .unwrap_or(false);
        if deletable && acc.room(sink) {
            dirs.push(dir.to_path_buf());
        } else {
            empty = false;
        }
    }
    empty
}

/// 删除侧复检（finder 预检复用，AGENTS §5.16 单一真源）：目录树是否仍按扫描口径
/// 「整体为空」。
///
/// 与 [`collect_empty_fast`] 共用同一组条目级判据（`is_dot_dir` / `empty_ignored` /
/// `under_userprofile` / `is_reparse` / `created_too_new` / `created_in_current_year`）：
/// 扫描侧视为「空」的 0 字节文件（创建满 14 天且本年内）在这里同样不阻止判空；
/// 其余任何文件、链接/reparse、dot 或忽略目录、用户目录子树、读不到的项都按
/// 「有内容」处理（fail-closed）。深度上限与扫描一致。
///
/// 为什么必须放在本体而不是 finder 侧各写一份：两处判据漂移会让折叠父目录要么
/// 永远删不掉、要么把扫描后新放进的内容连带删走，两者都是静默错误。
pub fn prune_tree_effectively_empty(dir: &Path) -> bool {
    let ignore = match load_empty_ignore(None) {
        Ok(v) => v,
        Err(_) => return false,
    };
    // E-3 方向 B：删除侧复检与扫描侧同口径 —— 用户目录子树一律按「有内容」处理
    // （扫描侧不产候选，复检不得反而放行）。
    // 路径形态假设与扫描侧一致：候选由 `empty()` 产出，而那条链的根过 `canonical(r)`
    // （fs::canonicalize ⇒ Windows 上是 `\\?\` 逐字路径），`up` 同样 canonical，
    // 两侧前缀可比。若将来候选能跨进程持久化，这里要改成按需 canonical —— 记在此处，
    // 别让它变成静默的形态陷阱。
    prune_tree_empty_at(dir, &ignore, 0, userprofile_root_canon().as_deref())
}

fn prune_tree_empty_at(dir: &Path, ignore: &HashSet<String>, depth: usize, up: Option<&Path>) -> bool {
    if depth >= MAX_WALK_DEPTH {
        return false;
    }
    // 扫描侧在递归入口就这么判；复检少这一条会出现「扫描不产候选、复检却放行」
    if under_userprofile(dir, up) {
        return false;
    }
    if is_dot_dir(dir) || empty_ignored(ignore, dir) {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        note_unreadable_dir();
        return false;
    };
    for ent in rd {
        let ent = match ent {
            Ok(e) => e,
            Err(_) => {
                note_entry_stat_fail();
                return false;
            }
        };
        let Ok(t) = ent.file_type() else {
            return false;
        };
        if t.is_symlink() {
            return false;
        }
        if t.is_dir() {
            // 用 `is_reparse_target`（同一属性位判据）避开扫描链 reparse 留痕门禁的
            // `is_reparse(` 形态：这条是删除侧复检、不产候选、没有 sk_reparse 累加器。
            if is_reparse_target(&ent.path()) || !prune_tree_empty_at(&ent.path(), ignore, depth + 1, up) {
                return false;
            }
        } else if t.is_file() {
            // N1b-L02：文件型重解析点同样按「有内容」处理（与目录分支同一属性位判据；
            // 删除侧复检不产候选、没有留痕累加器，故沿用 `is_reparse_target`）。
            if is_reparse_target(&ent.path()) {
                return false;
            }
            match ent.metadata() {
                Ok(m) if m.len() == 0 => {
                    if created_too_new(&m) || !created_in_current_year(&m) {
                        return false;
                    }
                }
                _ => return false,
            }
        } else {
            return false;
        }
    }
    true
}

pub fn appdata(min_size_mb: u64, sink: &dyn Sink) {
    // 性能优化 P1-A（v3 §5.7）：与 analyze 同一条漏网——用了 par_iter 却没初始化线程池。
    init_scan_threads();
    // P2-J（v3 §5.6）：应用数据迁移是「逐个一级子目录整树 du」，两个根加起来可达数十
    // 万文件，旧形态全程零中间进度、只在末尾发一次 `progress(100)`。心跳按目录结算，
    // 跨阈值才发一行（同 duplicates/empty 口径）。`child_dir_sizes` 只收 `&ScanBeat`
    // （不给 Option）——这条链是 appdata 专用通道，把开关留在类型里就等于再留一条
    // 「忘了接」的路径。
    let beat = ScanBeat::new(sink);
    // N1b-L05：阈值换算用 checked_mul —— 旧写法 `min_size_mb * 1024 * 1024` 在
    // debug 下溢出即 panic、release 下静默回绕（巨大的 min_size 反而把阈值变成小数，
    // 于是「按最小体积过滤」形同虚设）。溢出必须显式 Err + warn，不许猜。
    let minb = match min_size_bytes(min_size_mb) {
        Some(v) => v,
        None => {
            sink.warn(&format!(
                "最小体积阈值 {min_size_mb} MB 换算溢出，本轮不做体积过滤"
            ));
            return;
        }
    };
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    // 审查 M-08：原先 `if let Ok(..)` 把「环境变量缺失」和「值为空」一起吞掉，
    // 受限环境（沙箱 / 服务账户）下 appdata 会静默返回空结果，与「确实没有可清项」
    // 在 UI 上无法区分。缺失要出声——但逐条说清缺哪个，别只说「失败」。
    for name in ["LOCALAPPDATA", "APPDATA"] {
        match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => {
                let label = if name == "LOCALAPPDATA" { "Local" } else { "Roaming" };
                roots.push((label.to_string(), canonical(&v).unwrap_or_else(|| PathBuf::from(&v))));
            }
            Ok(_) => sink.warn(&format!(
                "应用数据扫描：环境变量 {name} 为空，跳过该根（其余根继续）"
            )),
            Err(e) => sink.warn(&format!(
                "应用数据扫描：读不到环境变量 {name}（{e}），跳过该根（其余根继续）"
            )),
        }
    }
    if roots.is_empty() {
        sink.warn("应用数据扫描：LOCALAPPDATA 与 APPDATA 均不可用，本轮无应用数据可扫");
    }
    let mut out: Vec<(String, PathBuf, u64)> = Vec::new();
    for (label, root) in roots {
        let mut cur: Vec<(PathBuf, u64)> = Vec::new();
        // N1b-M02：本根区间的基线（读增量，不清零 —— 并发扫描互不偷账）
        let reparse_base = REPARSE_SKIPS.mark();
        let unreadable_base = UNREADABLE_DIRS.mark();
        // N1b-K02：条目级读不到与目录级同口径读增量（旧写法无读者）。
        let entry_stat_base = ENTRY_STAT_FAILS.mark();
        child_dir_sizes(&root, &mut cur, &beat);
        // v5-K02 批次2（N1-M05）：本根 reparse 跳过量一次性 warn（同 ScanCtx::finish 姿势，只呈现）
        let skipped = REPARSE_SKIPS.since(reparse_base);
        if skipped > 0 { sink.warn(&format!("应用数据扫描（{label}）：已跳过 {skipped} 个重解析点条目（不深入以避免重复计数）")); }
        let unreadable = UNREADABLE_DIRS.since(unreadable_base);
        if unreadable > 0 { sink.warn(&format!("应用数据扫描（{label}）：有 {unreadable} 个目录读不到（权限或 IO 失败），结果可能不完整")); }
        let entry_fail = ENTRY_STAT_FAILS.since(entry_stat_base);
        if entry_fail > 0 { sink.warn(&format!("应用数据扫描（{label}）：有 {entry_fail} 个条目的类型或元数据读不到（权限或 IO 失败），这部分未计入，结果可能不完整")); }
        for (p, sz) in cur {
            if sz >= minb {
                out.push((label.clone(), p, sz));
            }
        }
    }
    out.sort_by(|a, b| b.2.cmp(&a.2));
    for (label, p, sz) in out {
        item(sink, "appdata", &p, sz, &[("root", label)]);
    }
    progress(sink, 100);
}

/// MB → 字节的阈值换算（N1b-L05）：溢出返回 `None`，由调用方显式告警。
///
/// 为什么不能用 `*`：debug 下溢出 panic、release 下回绕，
/// 两种结果都比「明确拒绝」更糟。
fn min_size_bytes(min_size_mb: u64) -> Option<u64> {
    min_size_mb.checked_mul(1024)?.checked_mul(1024)
}

/// 计算一批路径的总大小（用于磁盘清理扫描核心 Rust 化）。路径已由调用方解析为绝对路径。
/// 目录项的体积口径 = [`dir_size`] 的逻辑大小（硬链接按路径各计一次、稀疏/压缩按名义长度）；
/// 文件项取 `Metadata::len()`，同一口径。
pub fn sizes(paths: &[String], sink: &dyn Sink) {
    for rp in paths {
        let p = canonical(rp).unwrap_or_else(|| PathBuf::from(rp));
        if !p.exists() {
            item(sink, "size", &p, 0, &[("exists", "false".to_string())]);
            continue;
        }
        if p.is_file() {
            let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            item(sink, "size", &p, sz, &[("exists", "true".to_string())]);
        } else if p.is_dir() {
            // sizes 的 du 可能跑很久，按目录结算心跳让进度真的在走（与 analyze/appdata 同口径）。
            // N1b-M02：本路径区间的基线，读增量而非清零。
            let reparse_base = REPARSE_SKIPS.mark();
            // N1b-K02：条目级读不到与目录级同口径读增量（旧写法无读者）。
            let entry_stat_base = ENTRY_STAT_FAILS.mark();
            // N1b-L04：sizes 的心跳与诊断都走 Sink，读目录失败不许直写 stderr。
            let sz = dir_size_with_sink(
                &p,
                Some(&ScanBeat::with_every(sink, HEARTBEAT_EVERY)),
                Some(sink),
            );
            item(sink, "size", &p, sz, &[("exists", "true".to_string()), ("skippedReparse", REPARSE_SKIPS.since(reparse_base).to_string())]); // v5-K02 批次2：本根 reparse 跳过量（只呈现）
            let entry_fail = ENTRY_STAT_FAILS.since(entry_stat_base);
            if entry_fail > 0 {
                sink.warn(&format!("{}：有 {entry_fail} 个条目的类型或元数据读不到（权限或 IO 失败），体积可能少报", p.display()));
            }
        }
    }
    progress(sink, 100);
}

// 回收站删除：SHFileOperationW + FOF_ALLOWUNDO（shell32）。
// 手工声明 extern 绑定与结构体，避免为单一 API 引入 windows/winapi 依赖。
// 技术债 T6 后半（v2 审查，2026-10-01 登记维持）：SHFileOperationW 受 MAX_PATH 限制，
// >260 长路径删除会失败（失败以 Err 返回给调用方，非静默吞）；彻底修法是 IFileOperation
// COM 重写，随统一出口重构一并带走。前半「递归深度无上限」已由 walk_level 的
// MAX_WALK_DEPTH 收口（v2-D5）。
#[cfg(windows)]
/// 手写 SHFileOperationW（回收站优先）。`pub` 供 Tauri 侧清理执行链复用
/// （cleanup:execute 的 toRecycle 分支 / D 批删除链）——三端同源的回收站语义，避免各写一份。
///
/// N1b-M04：`FOF_WANTNUKEWARNING` 只覆盖「回收站装不下时先警告」这一个档位。卷上没有
/// 回收站（FAT/exFAT U 盘）、超配额、网络位置、单文件超过回收站上限时，`FOF_ALLOWUNDO`
/// 不生效，shell 会**永久删除而 rc 仍为 0** —— 返回码分辨不出「进了回收站」与「被永久
/// 删除」。因此本模块的成功判据只认「目标确实不在原位」，结果文案不得承诺回收站
/// （见 [`send_to_trash_os`] 与调用点 `delete` 的 Ok 分支）。
pub mod recycle {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const FO_DELETE: u32 = 3;
    const FOF_SILENT: u16 = 0x0004;
    const FOF_NOCONFIRMATION: u16 = 0x0010;
    const FOF_ALLOWUNDO: u16 = 0x0040;
    const FOF_NOERRORUI: u16 = 0x0400;
    /// 无法回收、将被永久销毁时弹警告并可中止（部分覆盖 FOF_NOCONFIRMATION）。
    /// 缺它 + NOCONFIRMATION 时，回收站不可用（卷禁用/超配额/FAT/网络位置）
    /// 会静默永久删且 rc=0，而结果行还写「已移入回收站」。
    /// N1b-M04 后它仍在 flags 里（不许被简化成裸 ALLOWUNDO），但**不再当作保证**：
    /// 结果行已改为不承诺回收站，成功判据另加「目标确实不在原位」的复核。
    const FOF_WANTNUKEWARNING: u16 = 0x4000;

    // 结构与 FFI 声明已上移 `crate::util::ffi`（v3 C-3）。
    use crate::util::ffi::{SHFileOperationW, ShFileOpStructW};

    /// OsStr 版：直接把宽字符喂给 SHFileOperationW，全程无损。
    ///
    /// 审查 v2-F1（收口）：原先这里还有一个 `send_to_trash(&str)` 门面，已被删除 ——
    /// 门面自身在 Windows 上是保真的（`&str → OsStr` 为 WTF-8），丢失发生在**上游调用方**
    /// 的 `to_string_lossy()`，而门面的存在让「先 lossy 再传 &str」这类误用编译得过。
    /// 只留 `_os` 版后，任何 `to_string_lossy()` 的产物要传给本函数必须显式写出转换，
    /// 误用在编译期即暴露。src-tauri 侧 8 个调用点已全部改为 `_os`。
    ///
    /// N1b-M04：`Ok` 的含义是「shell 接受了删除请求**且**目标确实不在原位」，不是
    /// 「已进回收站」—— 永久删除同样会 rc=0。判据见 [`removal_verdict`]。
    pub fn send_to_trash_os(path: &OsStr) -> Result<(), String> {
        let mut from: Vec<u16> = path.encode_wide().collect();
        from.push(0);
        from.push(0);
        let mut op = ShFileOpStructW {
            hwnd: 0,
            w_func: FO_DELETE,
            p_from: from.as_ptr(),
            p_to: std::ptr::null(),
            f_flags: FOF_ALLOWUNDO
                | FOF_WANTNUKEWARNING
                | FOF_NOCONFIRMATION
                | FOF_SILENT
                | FOF_NOERRORUI,
            f_any_operations_aborted: 0,
            h_name_mappings: std::ptr::null_mut(),
            lpsz_progress_title: std::ptr::null(),
        };
        let rc = unsafe { SHFileOperationW(&mut op) };
        removal_verdict(path, rc, op.f_any_operations_aborted)
    }

    /// `SHFileOperationW` 回执 → 结果判定（N1b-M04）。
    ///
    /// 判据分两步：① `rc==0 && aborted==0` 只说明 shell 接受了请求；② 目标必须确实不在
    /// 原位（`symlink_metadata` 报「不存在」）。第②步是唯一能堵住「没删却报成功」的核验，
    /// 而真机造不出「rc=0 但目标还在」的回收站形态 —— 所以判据写成纯函数，由用例直接
    /// 喂 rc/aborted 组合钉住（`删除回执_只有目标不在原位才算成功`）。
    /// 复核只读元数据、不动文件；调用前目标已过完保护清单与 reparse 闸。
    pub(super) fn removal_verdict(path: &OsStr, rc: i32, aborted: i32) -> Result<(), String> {
        if rc != 0 || aborted != 0 {
            return Err(format!("rc={} aborted={}", rc, aborted));
        }
        if std::fs::symlink_metadata(Path::new(path)).is_ok() {
            return Err("删除后目标仍在原位（shell 报成功但未确认移除）".to_string());
        }
        Ok(())
    }
}

fn del_item(sink: &dyn Sink, t: &str, path: &Path, kind: &str, status: &str, freed: u64, msg: &str, mode: &str) {
    let mut s = String::from("@@ITEM@@{\"type\":\"");
    s.push_str(t);
    s.push_str("\",\"path\":\"");
    // R2a-L06：删除回执保留原生分隔符（`C:\x\y`），不再把 `\` 改成 `/`。
    // 展示口径统一走 `display_path`（剥 verbatim 前缀、不动分隔符）。
    s.push_str(&json_escape(&display_path(path)));
    s.push_str("\",\"kind\":\"");
    s.push_str(kind);
    s.push_str("\",\"status\":\"");
    s.push_str(status);
    s.push_str("\",\"freed\":");
    s.push_str(&freed.to_string());
    s.push_str(",\"mode\":\"");
    s.push_str(mode);
    s.push_str("\",\"message\":\"");
    s.push_str(&json_escape(msg));
    s.push_str("\"}\n");
    sink.item(path, &s);
}

/// 词法规范化（火眼眼审查 2026-09-14 M-1）：剥 `\\?\` / `\\?\UNC\` 前缀、统一分隔符、
/// 折叠 `.` 与 `..` 组件、合并重复分隔符并小写。仅做字符串层折叠——不触盘、不展开 8.3
/// 短名（短名/裸盘符 fail-closed 判定由 JS 侧 isProtectedDeletePath 在解析前拦截，
/// 本函数为纵深防御第二层）。
///
/// v6-K02（P0-1，与主仓 `engine/protect.rs` 同口径对拍）：verbatim 前缀**先分类再剥**——
/// `\\?\X:\...`（盘符）与 `\\?\UNC\server\share\...` 折回普通形态照常折叠；
/// `\\?\Volume{...}` / `\\?\GLOBALROOT\...` / `\\.\` / `\??\` 不可折回，保留前缀字面
/// 只做小写（verbatim 路径 OS 不做组件折叠，键必须逐字稳定），由调用方
/// [`is_protected_path`] 对这类残留形态 fail-closed。旧实现无脑剥前缀，把
/// `\\?\Volume{...}\dir` 剥成相对串，保护前缀比对必然不命中 ⇒ 放行删除（穿闸实锤）。
pub fn lexically_normalize(p: &str) -> String {
    let compat = normalize_path_key_shape(p);
    let s = compat.as_str();
    if s.is_empty() {
        return String::new();
    }
    // v6-K02：不可折回形态——保留前缀字面，不拆根、不折组件（verbatim 语义下 OS
    // 不做任何规范化，此处折叠反而制造假等价）。与主仓 normalize_lexical 同口径。
    if s.starts_with(r"\\?\") {
        let rest = &s[4..];
        let is_unc = rest.starts_with("UNC\\") && rest.len() > 4;
        let is_drive = rest.as_bytes().get(1) == Some(&b':');
        if !is_unc && !is_drive {
            return s.to_lowercase();
        }
        if is_unc {
            return normalize_plain(&format!(r"\\{}", &rest[4..]));
        }
        return normalize_plain(&rest.to_string());
    }
    if s.starts_with(r"\\.\") || s.starts_with(r"\??\") {
        return s.to_lowercase();
    }
    normalize_plain(s)
}

/// 普通形态的词法折叠（v6-K02 从 lexically_normalize 拆出，口径不变）：
/// 拆不可折叠根（盘符/UNC）→ 折 `.` / `..` → 统一 `\` → 去尾部点号/空白 → 小写。
pub(crate) fn normalize_plain(s: &str) -> String {
    // 拆出不可折叠的根：盘符（X:）或 UNC（\\server\share）
    let mut prefix = String::new();
    let mut body = s;
    let b = body.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        prefix = body[..2].to_string();
        body = &body[2..];
    } else if body.starts_with(r"\\") {
        // v7.2-C03（N1b-K01，N1a-K01 同根）：share 之后的体**留在 body 继续折组件**。
        // 旧实现拆出 server/share 后把 body 整段置空，UNC「share 之后的整段」被丢弃
        // ⇒ 任何 UNC 目标上，凭据面（never_names）与保护前缀比对（subtree/exact）
        // 整体失明：候选 `\\srv\share\dir\creds.env` 归一后只剩 `\\srv\share\`，
        // 与 share 根自身同键，子路径判定全部落空。盘符分支的「根 + 剩余体」两段式
        // 折叠在此对齐。
        // v7.2-C03（N1b-L04）：只有 server 没有 share 的 `\\srv` 保留为 UNC 形根
        //（`\\srv\`），不再折成相对键 `srv` 与相对路径同键——同一函数对三种根形态
        //（盘符 / server+share / server-only）统一为「不可折叠根 + 剩余体」。
        let rest = &body[2..];
        let (server, after_server) = match rest.find(|c| c == '\\' || c == '/') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, ""),
        };
        if !server.is_empty() {
            let (share, after_share) = match after_server.find(|c| c == '\\' || c == '/') {
                Some(j) => (&after_server[..j], &after_server[j + 1..]),
                None => (after_server, ""),
            };
            if !share.is_empty() {
                prefix = format!(r"\\{}\{}", server, share);
                body = after_share;
            } else {
                prefix = format!(r"\\{}", server);
                body = "";
            }
        }
    }
    let mut comps: Vec<&str> = Vec::new();
    for c in body.split(|c| c == '\\' || c == '/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c == ".." {
            comps.pop(); // 越过根的 .. 由盘符/UNC 前缀 + 根清单兜底判 fail-closed
            continue;
        }
        comps.push(c);
    }
    // A6-M01：尾部点号/空白裁剪必须**逐组件**（对齐 protect.rs::trim_tail 的 trim_tail 语义）
    // —— Win32 逐分量剥尾点：`C:\Windows.\System32\config` 在主进程折成
    // `c:\windows\system32\config`（命中保护根），只裁整串末端会让扫描器保留
    // `c:\windows.\…`，`same_or_under` 的分隔符边界判据就漏过去（放行删除）。
    // 裁空且原非空的组件保留原样（protect.rs 同款防塌并：宁可不匹配走可见失败，
    // 也不让两个不同路径塌成同一个键）。
    let trimmed_comps: Vec<String> = comps
        .iter()
        .map(|c| {
            let t = c.trim_end_matches([' ', '.']);
            if t.is_empty() { c.to_string() } else { t.to_string() }
        })
        .collect();
    let joined = if prefix.is_empty() {
        trimmed_comps.join("\\")
    } else {
        format!(r"{}\{}", prefix, trimmed_comps.join("\\"))
    };
    joined.trim_end_matches([' ', '.']).to_lowercase()
}

/// P1-01b：路径比较键的兼容折叠（不改保护判据）。
///
/// 只处理三种用户可见但语义等价的写法：正斜杠 UNC / 分隔符、`\\?\` 可折回
/// 形态、逐分量尾点尾空白。不可折回的 verbatim/device 形态保留字面，避免
/// 把不同卷/命名空间塌成同一个键。
pub fn normalize_path_key_shape(s: &str) -> String {
    let mut text = s.trim().replace('/', "\\");
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        text = format!(r"\\{rest}");
    } else if text.starts_with(r"\\?\") {
        let rest = &text[4..];
        if rest.as_bytes().get(1) == Some(&b':') {
            text = rest.to_string();
        }
    }
    let trimmed = text
        .split('\\')
        .map(|c| {
            let t = c.trim_end_matches([' ', '.']);
            if t.is_empty() && !c.is_empty() { c.to_string() } else { t.to_string() }
        })
        .collect::<Vec<_>>()
        .join("\\");
    trimmed.trim_end_matches('\\').to_lowercase()
}

/// 对应主进程 isProtectedDeletePath：拒绝磁盘根与系统关键目录。
/// 火眼眼审查 2026-09-14（M-1）：原实现仅 to_lowercase，`C:\Windows\..\..` 类相对组件
/// 与 `\\?\` 前缀路径可绕过前缀匹配——先词法规范化再比对。
///
/// FD-2（2026-09-15）：保护清单改为「三端同源」——主进程把权威清单
/// protectedRootsJson()({subtree,exact,anyDrive}，归一化小写绝对路径) 经
/// `delete --protect <json>` 注入，Rust 不再自行硬编码。此前每端各自造清单，
/// 7 向量对拍 5 项不一致：C:\Windows / Program Files / ProgramData / C:\$Recycle.Bin
/// 被 Rust 过度拦截（制造 FD-1 的假失败），而 %APPDATA%\Trim 反向漏防。
/// 判定语义逐字对应 JS isPathProtected，杜绝两侧口径漂移。
#[derive(Default)]
struct ProtectRoots {
    subtree: Vec<String>,   // 整棵不许碰：目录本身及所有子孙
    exact: Vec<String>,     // 根/祖先不许端掉；根本身之下缓存照常可清
    any_drive: Vec<String>, // 任意盘符下同名目录整棵受保护（如每个分区的 System Volume Information）
    // P1-05：凭据文件名模式（小写、'*' 段内通配），按路径每段匹配。
    // 与主侧 engine::protect / JS 权威 / PS 端同源；此前注入 JSON 里的 neverNames
    // 被静默忽略（A2），此处补上，纵深防御层不再是哑的。
    never_names: Vec<String>,
    // v7.2-C03（N1b-M03）：注入了 `--protect` 文本但解析失败 ⇒ **fail-closed**。
    // 旧实现静默回落 default_from_env 内置清单——注入失败意味着主进程的权威清单
    // （比内置大得多）没加载进来，回落 = 放行面静默变大。置位后 is_protected_path
    // 对一切路径判受保护（「无法判定 ⇒ 拦」，与主仓同口径）；未注入（None）仍走
    // 内置兜底，那是 CLI 手测的合法形态。
    poisoned: bool,
}

/// 仅 `*` 的 glob 与段名是否匹配（* = 任意字符含空）；never_names 不含 `?`。
fn star_match(pattern: &str, seg: &str) -> bool {
    let pb = pattern.as_bytes();
    let sb = seg.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti): (Option<usize>, usize) = (None, 0);
    while ti < sb.len() {
        if pi < pb.len() && pb[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pb.len() && pb[pi] == sb[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

/// `child` 是否等于 `base` 或位于其下（按段边界；`C:\WindowsApps` 不是 `C:\Windows`
/// 的子树）。2026-10-23 扫描提速：此前每个保护根都比一次 `format!("{base}\\")`，
/// 一次扫描按「文件数 × 根数」分配临时串；改成字节边界判定后零分配、语义不变。
///
/// N1b-M02：`perf::resolve_bench_dir`（`--bench-dir` 必须在 `--path` 之下）复用的
/// 就是这一条 —— 路径包含判定只此一份，不许在别处再写一遍字符串前缀比较。
pub(crate) fn is_same_or_under(child: &str, base: &str) -> bool {
    child == base
        || (child.len() > base.len()
            && child.as_bytes()[base.len()] == b'\\'
            && child.as_bytes().starts_with(base.as_bytes()))
}

/// P1-05：凭据文件名默认清单，与 JS 权威 NEVER_NAMES / 主侧 engine::protect 同源。
fn default_never_names() -> Vec<String> {
    [
        ".env", ".env.*", "*.env",
        "id_rsa", "id_rsa_sk", "id_dsa", "id_ecdsa", "id_ed25519", "id_ed25519_sk",
        "id_ed448", "id_x25519",
        "*.pem", "*.pfx", "*.p12", "*.key", "*.keystore", "*.jks",
        "*.pgp", "*.gpg", "*.asc",
        "*.kdb", "*.kdbx",
        "*.ovpn",
        ".htpasswd", ".netrc", ".npmrc", ".pypirc",
        "credentials", "credentials.json", "authorized_user.json",
        "service_account*.json", "*azureprofile.json",
        "terraform.tfstate", "terraform.tfstate.*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

// 未注入或解析失败时的保守回退：与 JS buildDefaultRoots 同源（仅依赖环境变量推导）。
// 生产路径恒由主进程注入，此回退只为 CLI 手测兜底。
impl ProtectRoots {
    fn from_protect_json(text: &str) -> ProtectRoots {
        match parse_json(text) {
            Ok(v) => {
                let mut out = ProtectRoots::default();
                for (key, dst) in [
                    ("subtree", &mut out.subtree),
                    ("exact", &mut out.exact),
                    ("anyDrive", &mut out.any_drive),
                    ("neverNames", &mut out.never_names),
                ] {
                    if let Some(arr) = v.get(key).and_then(Json::as_arr) {
                        for it in arr {
                            if let Some(s) = it.as_str() {
                                // v7.2-C03（N1b-M03）：清单侧与判据侧**同形态**——
                                // 判据侧先 to_long_path 触盘展开（8.3 短名 → 长名）再
                                // lexically_normalize；清单侧旧实现只 to_ascii_lowercase，
                                // 两个维度都不同源：verbatim 前缀/正斜杠词法错开一位，
                                // 短名注入根（%TEMP%=ADMINI~1 场景）与展开后的候选永错开
                                // ⇒ 保护根静默失明（本批探针实测命中）。
                                dst.push(lexically_normalize(&to_long_path(s)));
                            }
                        }
                    }
                }
                out
            }
            // v7.2-C03（N1b-M03）：解析失败不再静默回落内置清单（放行面变大），
            // 改为 poison：is_protected_path 对一切路径判受保护（见结构体注释）。
            Err(_) => ProtectRoots {
                poisoned: true,
                ..ProtectRoots::default_from_env()
            },
        }
    }

    fn default_from_env() -> ProtectRoots {
        let drive = env_nonempty("SystemDrive")
            .unwrap_or_else(|| "C:".to_string())
            .trim_end_matches(['\\', '/'])
            .to_lowercase();
        let home = env_nonempty("USERPROFILE").unwrap_or_else(|| format!("{}\\Users", drive));
        let windir = env_nonempty("WINDIR").unwrap_or_else(|| format!("{}\\Windows", drive));
        let programdata = env_nonempty("PROGRAMDATA").unwrap_or_else(|| format!("{}\\ProgramData", drive));
        let appdata = env_nonempty("APPDATA").unwrap_or_else(|| format!("{}\\AppData\\Roaming", home));
        let localappdata = env_nonempty("LOCALAPPDATA").unwrap_or_else(|| format!("{}\\AppData\\Local", home));
        let norm = |s: String| s.trim_end_matches(['\\', '/']).to_lowercase();
        ProtectRoots {
            subtree: vec![
                norm(format!("{}\\Trim", appdata)),
                norm(format!("{}\\System32\\config", windir)),
            ],
            exact: vec![
                norm(format!("{}\\Windows", drive)),
                norm(env_nonempty("ProgramFiles").unwrap_or_else(|| format!("{}\\Program Files", drive))),
                norm(env_nonempty("ProgramFiles(x86)").unwrap_or_else(|| format!("{}\\Program Files (x86)", drive))),
                norm(programdata.clone()),
                norm(home.clone()),
                norm(format!("{}\\Desktop", home)),
                norm(format!("{}\\Documents", home)),
                norm(format!("{}\\Downloads", home)),
                norm(appdata.clone()),
                norm(localappdata),
            ],
            any_drive: vec!["system volume information".to_string()],
            // CLI 兜底（无注入）时仍内置默认凭据名单，与 JS NEVER_NAMES 同源
            never_names: default_never_names(),
            poisoned: false,
        }
    }
}

/// FD-2 保护清单缓存（B 批改造）：由旧的 `static OnceLock`（一次设定、不可更改）
/// 改为「可重复设置」——缓存同时记下本次注入的 JSON 原文（`None` = 未注入），
/// 文本变化即重解析，未传或解析失败一律落 `default_from_env` 保守兜底（与现状同口径）。
/// 这样 `delete` / `protectcheck` 同一次进程内可分别用各自的 `--protect` 文本。
struct ProtectCache {
    key: Option<String>,
    roots: ProtectRoots,
}

static PROTECT_CACHE: std::sync::RwLock<Option<ProtectCache>> = std::sync::RwLock::new(None);

/// 读侧必须允许并行：2026-10-23 起扫描器按目录并行做逐文件保护判定，`Mutex`
/// 会把并行探针重新串成一条锁队列（等于没并行）。写侧只在注入文本变化时发生。
fn with_protect_roots<T>(protect_json: Option<&str>, f: impl FnOnce(&ProtectRoots) -> T) -> T {
    {
        let g = PROTECT_CACHE.read().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.as_ref() {
            if c.key.as_deref() == protect_json {
                return f(&c.roots);
            }
        }
    }
    let mut g = PROTECT_CACHE.write().unwrap_or_else(|e| e.into_inner());
    let need_rebuild = match g.as_ref() {
        Some(c) => c.key.as_deref() != protect_json,
        None => true,
    };
    if need_rebuild {
        let roots = match protect_json {
            Some(text) => ProtectRoots::from_protect_json(text),
            None => ProtectRoots::default_from_env(),
        };
        *g = Some(ProtectCache { key: protect_json.map(|s| s.to_string()), roots });
    }
    f(&g.as_ref().unwrap().roots)
}

// 短名判定（`~` 紧跟数字）已于 2026-10-14 提到 `util::contains_short_name` 并 pub ——
// scan 的 fail-closed 与 cleanup_scan 枚举出口的短路共用同一份判据（AGENTS §5.16）。
// 历史口径说明保留在原处：调用方 is_protected_path 已先用 to_long_path 触盘展开，
// 能走到这里的残留短名 = 磁盘上不存在（或非本地盘符路径），fail-closed 判拒与 JS/PS 同口径。

/// v3.7.2 受保护路径误杀修复：8.3 短名展开为磁盘上的长名（GetLongPathNameW），
/// 已上移至 lib.rs 的 util 模块（cleanup_scan 也需用），此处经 `to_long_path` 引入。
/// R10（2026-10-15）：`pub(crate)` 放开给 `cleanup_scan` 的扫描侧过滤——
/// 判据只此一份，不许在扫描侧另写一套路径保护比对（§5.16/N6）。
pub(crate) fn is_protected_path(p: &str, protect_json: Option<&str>) -> bool {
    // N1b-M07：文本形态里出现 U+FFFD ⇒ 这个名字已经被谁 lossy 解码过一遍（孤立代理项
    // 被换成 U+FFFD）。U+FFFD 本身是合法的 Windows 文件名字符，所以它可能与**另一个**
    // 真实存在的路径同键 —— 拿这种串比保护清单，撞的是别人的条目（正是 v6-K02 注释
    // 描述的形态）。判据侧无法证明它「不是」lossy 产物 ⇒ 按「判定不可靠」直接拦，
    // 与 `delete()` 的 `has_lossy_path` 前置、主仓「无法判定 ⇒ 拦」同口径。
    // 注：`to_long_path` 的解码已改走 `decode_wide_exact`（非良构 = 读不到 → 原样返回），
    // 展开环节不会再注入 U+FFFD，故入口这一判就够了。
    if crate::util::has_lossy_marker(p) {
        return true;
    }
    // v3.7.2：先触盘展开短名再归一化——磁盘上存在的短名（运行时环境喂进来的
    // %TEMP% 类路径）展开后正常参与 subtree/exact/anyDrive 判定；展开不掉
    // （目标不存在）原样返回，contains_short_name 仍 fail-closed。
    // v7.2-C03（N1a-L03）：绝对路径且字面不含 `~数字` 时跳过 GetLongPathNameW——
    // 无短名组件时它对归一化结果是恒等，却要每候选文件付一次 syscall 与千字节级
    // 缓冲分配。与 cleanup_scan 枚举出口的前置短路同用一份判据（contains_short_name）；
    // 保守方向一致：判据 true ⇒ 照常展开，只会多付一次、不会漏展开。
    let expanded: String = if Path::new(p).is_absolute() && !crate::util::has_short_name_component(p) {
        p.to_string()
    } else {
        // 触盘判短名：`expand_short_path` 是主工程与扫描器共用的唯一实现（N6）——
        // 「整条展开成功即采信」，结果与输入相同 = 波浪号是字面名而不是短名。
        // 2026-10-23 前扫描器侧还是旧判据（展开后仍含 `~数字` 就判受保护），把
        // windowsDownloadCache 里 `Package_for_RollupFix~~amd64~~26100.…` 整棵子树
        // 静默排除（真机实测 48,033 个文件 / 4.4GB）。展开不掉才 fail-closed。
        match crate::util::expand_short_path(p) {
            Some(s) => s,
            None => return true,
        }
    };
    let norm = lexically_normalize(&expanded);
    if norm.is_empty() {
        return true;
    }
    let bytes = norm.as_bytes();
    if bytes.len() == 2 && (bytes[0].is_ascii_alphabetic()) && bytes[1] == b':' {
        return true; // 例如 C:
    }
    if bytes.len() == 3 && bytes[1] == b':' && bytes[2] == b'\\' {
        return true; // 盘符根，例如 C:\
    }
    // v7.2-C03（N1a-M03）：无根形态 fail-closed。相对路径不做 CWD/盘根展开——
    // 展开结果随进程 CWD 漂移、键不稳定；真机取证（探针场景 C 3/3）主进程对相对
    // 路径主拦，扫描侧同判受保护，不再留「按当前盘根解析后放行」的口子。
    //（走到这里的 `C:` / `C:\` 已在上方拦掉，剩余无根形态 = 相对/盘根相对。）
    let rooted = (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\')
        || norm.starts_with(r"\\");
    if !rooted {
        return true;
    }
    // v6-K02（P0-1，与主仓 normalize_for_compare 的 fail-closed 契约对拍）：归一后
    // 仍带 `\\?\` / `\\.\` / `\??\` 前缀 = 不可折回形态（Volume{GUID}/GLOBALROOT/
    // 设备路径）。没有能力枚举其折叠后的真实指向 ⇒ 按受保护处理，与主仓
    // 「无法判定 ⇒ 拦」同口径。verbatim 盘符/UNC 已在 lexically_normalize 折回，
    // 走不到这里。
    if norm.starts_with(r"\\?\") || norm.starts_with(r"\\.\") || norm.starts_with(r"\??\") {
        return true;
    }
    // 短名展不开已在上面 return；能走到这里的 norm 要么本来没有 `~数字`，要么整条
    // 展开成功（波浪号是字面名）。这里不再二次判 contains_short_name——那正是
    // `~~26100` 合成名被误杀的旧判据（2026-10-23 对齐主工程）。
    with_protect_roots(protect_json, |r| {
        // v7.2-C03（N1b-M03）：注入解析失败 ⇒ 无法判定权威保护面 ⇒ 一律判拦。
        if r.poisoned {
            return true;
        }
        // anyDrive：至少 "X:\" + 目录名，其后为同名根或子树
        for nm in &r.any_drive {
            if nm.is_empty() {
                continue;
            }
            if norm.len() < nm.len() + 3 {
                continue;
            }
            if norm.as_bytes().get(1) != Some(&b':') || norm.as_bytes().get(2) != Some(&b'\\') {
                continue;
            }
            let tail = &norm[3..];
            if is_same_or_under(tail, nm) {
                return true;
            }
        }
        // subtree：本身或其子孙
        for t in &r.subtree {
            if is_same_or_under(&norm, t) {
                return true;
            }
        }
        // exact：本身，或「某受保护根的祖先」（被端掉会连带删掉该受保护根）
        for e in &r.exact {
            if is_same_or_under(e, &norm) {
                return true;
            }
        }
        // P1-05：路径任一段（文件名或祖先目录名）命中凭据模式即拒
        if norm
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty())
            .any(|seg| r.never_names.iter().any(|pat| star_match(pat, seg)))
        {
            return true;
        }
        false
    })
}

/// FD-2 只读对拍探针的库入口：对一批向量逐条给出保护判定（true = 受保护）。
/// CLI `protectcheck` 用逗号分隔的 0/1 输出，**输出格式未因本入口而改变**。
pub fn protect_flags(protect_json: Option<&str>, vectors: &[String]) -> Vec<bool> {
    vectors
        .iter()
        .map(|v| is_protected_path(v, protect_json))
        .collect()
}

/// 删除单项：走回收站原语（优先移入回收站，不降级为永久删除）。
/// M3（v3.6.5）N-5（安全红线）：回收站失败时**不再降级为永久删除**。
/// 根因：原实现在 send_to_trash 失败后直接 permanent_delete，把「移入回收站失败」静默
/// 变成不可逆的永久删除——用户以为文件进了回收站可还原，实际已被彻底删除。
/// 新约定（N1b-M04 收紧）：`Ok(())` = **目标确实不在原位**（shell 已接受删除请求，
/// 但进没进回收站分辨不出来，见 `recycle::removal_verdict`）；`Err(reason)` = 已确认
/// 未删除/未移除，失败原因透传给调用方（JSON 结果行 status=fail + message 标注原因）。
/// 本函数在任何分支都不会自行删除文件。
#[cfg(windows)]
fn delete_one(p: &Path, _kind: &str) -> Result<(), String> {
    // 审查 v2-M5：走 OsStr 版，不做 UTF-8 往返 —— 名字含孤立代理项的目标此前被换成
    // U+FFFD 后必然 NotFound，调用方拿到的是「删掉了 0 个」却仍报成功。
    recycle::send_to_trash_os(p.as_os_str()).map_err(|reason| format!("回收站失败: {}", reason))
}

#[cfg(not(windows))]
fn delete_one(_p: &Path, _kind: &str) -> Result<(), String> {
    Err("非 Windows 平台无回收站语义，已拒绝删除（不降级为永久删除）".to_string())
}

/// 火眼眼审查 2026-09-14（M-1）：删除目标本身是 reparse point（junction/symlink）时拒绝——
/// 遍历侧已跳过 reparse 防环，直删入口补同一道闸，防止借链接改写真实删除目标。
///
/// N1b-K03：属性读不到时按重解析点处理（fail-closed），与扫描侧 [`is_reparse`] 的
/// `unwrap_or(true)` 同向 —— 旧写法 `unwrap_or(false)` 把「读不到」判成「不是链接」
/// 放行，与本节「不可判一律照拒」的承诺相反（可达性需 TOCTOU + IO 失败叠加）。
#[cfg(windows)]
fn is_reparse_target(p: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    fs::symlink_metadata(p)
        .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(true)
}

#[cfg(not(windows))]
fn is_reparse_target(_p: &Path) -> bool {
    false
}

/// 断链重解析点（J12，2026-10-16）：属性位 0x400 命中 **且** 跟随目标返回「不存在」。
/// 这是 J12 允许进删除链的唯一新对象——删除动作仍是各链现有原语（回收站），
/// 语义上只移除链接本体、不触碰目标（Windows 删除链接不跟随；实测
/// `send_to_trash_os(断链 junction) => Ok`，2026-10-16 真机探针，见本文件 tests）。
/// 判据只此一份：finder 删除链（本文件 delete）与残留执行链（src-tauri → trim_finder）
/// 共用（§5.16/N6）——两处各写一份就是「链接是不是该删」出现两套口径。
/// 「目标不存在」只认 raw 2/3（ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND）：
/// 其它 Err（如拒绝访问）不证明目标消失，按现有形态继续拒（fail-closed）。
pub fn broken_reparse_link(p: &Path) -> bool {
    if !is_reparse_target(p) {
        return false;
    }
    match fs::metadata(p) {
        Err(e) => matches!(e.raw_os_error(), Some(2) | Some(3)),
        Ok(_) => false, // 目标可达 ⇒ 活链，不属于本对象
    }
}

/// 删除瞬间的**父链**重解析复检（Kudu S2，2026-10-16）：返回目标路径上第一个为
/// 重解析点（属性位 0x400）的祖先目录；全链干净返回 None。
///
/// 威胁模型：扫描（遍历侧已跳过 reparse）→ 用户预览/勾选 → 执行删除之间存在长窗口，
/// 外部程序可把某一级祖先目录换成 junction/symlink —— 删除会穿过它命中真实目标
/// （例如系统目录）。扫描期能进清单的路径，其祖先链在扫描时必然是普通目录；执行时
/// 再次命中 reparse 即「与扫描时状态不符」⇒ 一律拒绝（fail-closed，不改为跟随链接删）。
///
/// 判据只此一份：finder 删除链（本文件 `delete`）与常规清理链
/// （src-tauri → `trim_finder::scan::reparse_ancestor`）共用（先例：`broken_reparse_link`）。
/// **只查祖先**——目标自身的 reparse 判定由 `is_reparse_target` 承担（两处都不许省）。
///
/// 边界（刻意 fail-closed）：若扫描根本身就是 junction（walker 只跳子项、不校验根），
/// 其下路径的祖先链含该 junction，删除同样会拒——拒绝是安全方向，提示已点名祖先路径，
/// 用户改用真实路径重扫即可；不给「跟随链接删」的旁路。
pub fn reparse_ancestor(p: &Path) -> Option<String> {
    // P0-2C：旧实现只复检 32 层，而本 crate 的下钻上限是 `MAX_WALK_DEPTH = 64` ——
    // 一个 40 层深的真实目录树能进清单，它的祖先链却没人查完，第 33 层以上的 junction
    // 直接放行（深度截断在安全侧就是漏检）。父链长度由系统路径上限兜住、且路径不会
    // 自成一环，所以遍历到文件系统根即可，不另造第二个深度常量。
    // `ancestors()` 含 p 自身：跳过首项，保持「目标自身由 `is_reparse_target` 判」的分工。
    for dir in p.ancestors().skip(1) {
        if is_reparse_target(dir) {
            return Some(dir.to_string_lossy().to_string());
        }
    }
    None
}

/// 删除结果行的 `mode` 字面量（R4，2026-10-15）——语义见各 `del_item` 调用点。
/// **变更必须同步** `tools/fixtures/finder-delete-modes.json`（由
/// `tools/gen-finder-delete-modes.mjs` 生成）与消费侧 `src-tauri/src/commands/finder.rs`
/// （`classify_delete_result_mode`）——跨 crate 不能共享代码，靠夹具字节对齐；
/// 本文件 `mod tests` 的夹具对拍会在改名不同步时当场判红。
///
/// N1b-M04：`MODE_RECYCLED` 的值 `recycled` **不是**「已在回收站可还原」——它现在的
/// 语义是「shell 接受了删除请求且目标已不在原位」。回收站是否真的收到无法从返回码
/// 分辨（无回收站的卷/超配额/网络位置上 shell 会永久删除且 rc 仍为 0），故结果行
/// 文案改为中性语义；字面量不动（夹具与消费侧靠字节对齐）。
const MODE_RECYCLED: &str = "recycled";
const MODE_REJECTED: &str = "rejected";
const MODE_UNRECOVERABLE_NAME: &str = "unrecoverable-name";
const MODE_TRASH_FAILED: &str = "trash-failed";
/// Kudu S2（2026-10-16）：目标**祖先目录**在执行前被换成链接/junction（扫描期遍历侧
/// 跳 reparse ⇒ 进清单的路径祖先必为普通目录；此刻命中即「与扫描时状态不符」）。
const MODE_REPARSE_ANCESTOR: &str = "reparse-ancestor";

/// 批量删除（文件或目录）：默认移入回收站，替代原 PowerShell Remove-Item 硬删除。
/// 审查v4-L4：路径保留原始 OsString，保护判定与输出展示用 lossy 字符串即可。
/// `protect_json` = `--protect` 的 JSON 文本；`None` = 用 default_from_env 兜底。
pub fn delete(items: &[(String, OsString)], protect_json: Option<&str>, sink: &dyn Sink) {
    let mut ok = 0usize;
    let mut fail = 0usize;
    let mut freed: u64 = 0;
    let beat = ScanBeat::with_every(sink, 0);
    for (kind, sp) in items {
        let p = Path::new(sp);
        // 审查 v2-M5：文件名含无法无损解码成文本的字节（GBK 遗留介质、字节级拷贝来的
        // 孤立代理项）时，保护清单判定本身就不通 —— `is_protected_path` 与主侧
        // `is_path_protected` 都按 lossy 后的字符串比对，而 U+FFFD 往返得到的可能是
        // **另一个**真实存在的路径。真闸门是保护清单，不能拿「这次碰巧没删错」过闸，
        // 所以宁可拒绝并明说：结果行 status=fail + mode=unrecoverable-name，
        // 由上层数出「N 项因文件名无法处理而未删」。
        if has_lossy_path(p) {
            fail += 1;
            del_item(sink, "delresult", p, kind, "fail", 0, "文件名含无法无损解码的字符，保护清单判定不可靠，已拒绝删除", MODE_UNRECOVERABLE_NAME);
            continue;
        }
        if is_protected_path(&sp.to_string_lossy(), protect_json) {
            fail += 1;
            del_item(sink, "delresult", p, kind, "fail", 0, "受保护的系统路径，已拒绝", MODE_REJECTED);
            continue;
        }
        if is_reparse_target(p) && !broken_reparse_link(p) {
            // J12（2026-10-16）：只有**断链**的重解析点放行（目标已不存在，删链接不波及
            // 任何真实内容）；活链与不可判一律照拒（`broken_reparse_link` 的 fail-closed 口径）。
            fail += 1;
            del_item(sink, "delresult", p, kind, "fail", 0, "目标是链接/junction（reparse point），已拒绝", MODE_REJECTED);
            continue;
        }
        if let Some(anc) = reparse_ancestor(p) {
            // Kudu S2（2026-10-16）：目标自身不是链接，但**祖先目录**在扫描之后被换成了
            // 重解析点——删除会穿过它命中真实目标。扫描期能进清单的路径其祖先链必然是
            // 普通目录（遍历侧跳 reparse），此刻命中即「与扫描时状态不符」，fail-closed 拒。
            fail += 1;
            del_item(
                sink, "delresult", p, kind, "fail", 0,
                &format!("路径祖先 {anc} 是链接/junction（reparse point），删除目标与扫描时状态不符，已拒绝"),
                MODE_REPARSE_ANCESTOR,
            );
            continue;
        }
        // N1b-L01：条目体积 = 逻辑大小（口径声明见 [`dir_size`]）——`freed` 汇总与
        // `sizes` / `appdata` 同源同口径，硬链接/稀疏文件的差异在这里同样成立。
        let sz = if kind == "dir" {
            // `every=0`：这里是**删除阶段**在算释放空间，发「已枚举 N 个文件」的心跳是把
            // 扫描语义用在错误的时刻（渲染层会把它当成新一轮扫描的进度），刻意不接。
            // N1b-L04：删除阶段不接心跳（`every=0`），但读目录失败必须进 Sink。
            dir_size_with_sink(p, Some(&beat), Some(sink))
        } else {
            fs::metadata(p).map(|m| m.len()).unwrap_or(0)
        };
        match delete_one(p, kind) {
            Ok(()) => {
                ok += 1;
                freed += sz;
                // N1b-M04：文案不得承诺「已移入回收站」—— 无回收站的卷/超配额/网络位置上
                // shell 会永久删除且 rc 仍为 0，本层能确认的只有「目标已不在原位」。
                del_item(sink, "delresult", p, kind, "ok", sz, "已从原位置移除", MODE_RECYCLED);
            }
            // M3（v3.6.5）N-5：回收站失败即视为删除失败——文件仍在原位，freed 计 0，
            // 真实原因随结果行回传，绝不静默转为永久删除。
            Err(e) => {
                fail += 1;
                del_item(sink, "delresult", p, kind, "fail", 0, &e, MODE_TRASH_FAILED);
            }
        }
    }
    // 汇总行 `[finder-delete]` 是 CLI 侧诊断输出（渲染层不消费、行协议无对应通道），
    // `Sink` 只有 item/progress/scanned/warn（+ 默认空实现的 truncated）这几路，承载不了该前缀；
    // 为保持 CLI stderr 逐字节不变，这里直写 stderr（Tauri 侧仅作日志，不影响事件流）。
    eprintln!("[finder-delete] ok={} fail={} freed={}", ok, fail, freed);
    progress(sink, 100);
}

fn canonical(s: &str) -> Option<PathBuf> {
    let p = Path::new(s);
    if p.exists() {
        let c = fs::canonicalize(p).ok();
        c.or(Some(p.to_path_buf()))
    } else {
        Some(p.to_path_buf())
    }
}

/// 测试辅助：用 SetFileTime 把条目的创建时间拨回 days 天前（真实文件系统，读方向没法用
/// 假路径替代）。放在模块级而非某个测试模块内，是因为**两个**测试模块都要用它
/// （`tests` 的空扫描年龄用例、`depth_cap_tests` 的 E-3 用户目录用例）——
/// 各自抄一份会在下次改判据时漂。
#[cfg(all(test, windows))]
fn set_creation_time_days_ago(p: &Path, days: u64) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, SetFileTime, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let wide: Vec<u16> = p
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(h as isize, -1, "CreateFileW 失败: {p:?}");
    // FILETIME = 1601-01-01 起 100ns 计数；Unix 纪元偏移 11644473600s
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old = ((now - (days as i64) * 86400 + 11644473600) * 10_000_000) as u64;
    let ft = FILETIME {
        dwLowDateTime: (old & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (old >> 32) as u32,
    };
    let ok = unsafe { SetFileTime(h, &ft, std::ptr::null(), std::ptr::null()) };
    assert_ne!(ok, 0, "SetFileTime 失败: {p:?}");
    unsafe { CloseHandle(h) };
}

/// 串行化所有共享 `empty-ignore.txt` / 进程级 `DATA_ROOTS` 的用例（跨测试模块共用）。
///
/// 为什么必须串行：`set_data_roots` 是进程级 `OnceLock`（只能设一次），而各用例对
/// 「名单是否存在/是否损坏」的要求互斥——一个用例写损坏名单时，并行跑的另一个用例
/// 会让 `empty()` 整轮提前返回、候选为空，表现为与本用例无关的断言失败
/// （2026-11-15 发版前实撞：empty_scan_only_reports_items_created_before_min_age
/// 单独跑绿、全量并行红）。替代方案是每个用例独立进程，代价过大。
#[cfg(test)]
static EMPTY_LIST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 取锁并容忍前一个用例 panic 造成的 poisoning（锁只用于互斥，不携带数据）。
#[cfg(test)]
fn empty_list_guard() -> std::sync::MutexGuard<'static, ()> {
    EMPTY_LIST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {

    use super::empty_list_guard;

    /// A1-M02（v7.2 C06）：不可读目录的计数出口必须接线（计数 + 输出字段 + 主 walk 记录）。
    /// N1b-K01：只断言生产段且 needle 动态拼 —— 旧写法三条 needle 都是本函数源码里的
    /// 字面量，`include_str!` 把测试段也算语料 ⇒ 删掉生产接线仍恒绿。
    /// 判红自证：删掉生产段 walk_level 的 `ctx.note_unreadable();`，第三条红。
    #[test]
    fn unreadable_dir_counter_contract() {
        let src = include_str!("scan.rs");
        let prod = src.split("\nmod tests {").next().unwrap_or(src);
        assert!(prod.contains("static UNREADABLE_DIRS"), "进程级不可读计数不见了");
        assert!(
            prod.contains("(\"unreadableDirs\", UNREADABLE_DIRS.since(unreadable_base).to_string())"),
            "analyzer 输出缺 unreadableDirs 字段"
        );
        let needle = format!("ctx.{}();", "note_unreadable");
        assert!(prod.contains(&needle), "主 walk 的 read_dir 失败没进计数");
    }

    /// A1-U02：条目级 `file_type()` / `metadata()` 失败必须计数，并在收尾告警里可见。
    ///
    /// 判红自证：删掉 walk_level 任一失败分支的 `note_entry_stat_fail` 调用（计数点
    /// 由 2 处降到 1 处），或删掉 finish 里的告警，本条即红。
    #[test]
    fn entry_stat_failures_are_counted_and_visible() {
        let src = include_str!("scan.rs");
        // include_str 会把本用例自己也当语料：判据针动态拼，且只看生产段（§4.1 假阳性②）
        let prod = src.split("\nmod tests {").next().unwrap_or(src);
        let needle = format!("ctx.{}();", "note_entry_stat_fail");
        assert!(
            prod.matches(needle.as_str()).count() >= 2,
            "walk_level 的条目失败分支没有全部接进计数"
        );
        struct Collect(std::sync::Mutex<Vec<String>>);
        impl Sink for Collect {
            fn item(&self, _path: &Path, _line: &str) {}
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, msg: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(msg.to_string());
            }
        }
        let ctx = ScanCtx::new();
        let sink = Collect(std::sync::Mutex::new(Vec::new()));
        ctx.note_entry_stat_fail();
        let files = ctx.finish(&sink);
        assert!(files.is_empty(), "只记失败不该凭空产生条目");
        assert_eq!(ctx.entry_stat_fails(), 1, "ScanCtx 没有累计条目失败");
        let warns = sink.0.lock().unwrap_or_else(|e| e.into_inner()).join("\n");
        assert!(
            warns.contains("个条目的类型或元数据读不到"),
            "条目级失败在收尾没有可见告警: {warns}"
        );
    }

    /// N1b-K02：进程级 `ENTRY_STAT_FAILS` 必须有读者 —— 五条扫描链
    /// （analyze/appdata/sizes/empty/bigfiles）各自在收尾读增量并发 warn；
    /// duplicates 链走 `ScanCtx::finish` 的实例账（上一条已钉）。
    /// 判红自证：删掉任一链的读点（计数降到 4），本用例红。needle 动态拼且只看生产段。
    #[test]
    fn entry_stat_failures_have_consumers() {
        let src = include_str!("scan.rs");
        let prod = src.split("\nmod tests {").next().unwrap_or(src);
        let needle = format!("{}_STAT_FAILS.since(", "ENTRY");
        assert!(
            prod.matches(needle.as_str()).count() >= 5,
            "条目级读不到必须在 analyze/appdata/sizes/empty/bigfiles 五条链各自收尾读增量（N1b-K02）"
        );
    }

    /// N1b-K03：删除链 `is_reparse_target` 必须 fail-closed（属性读不到按「是链接」处理），
    /// 与扫描侧 `is_reparse` 同向。行为面需要「属性读失败」样本（ACL / TOCTOU），
    /// 本机不可构造 ⇒ 钉默认值方向。
    /// 判红自证：把 `unwrap_or(true)` 改回 `unwrap_or(false)`，本用例红。
    #[test]
    fn delete_chain_reparse_check_is_fail_closed() {
        let prod = include_str!("scan.rs").split("\nmod tests {").next().unwrap_or("");
        let start = prod.find("fn is_reparse_target(p: &Path) -> bool {").expect("is_reparse_target 不见了");
        let rest = &prod[start..];
        let body = &rest[..rest.find("\n}").unwrap_or(rest.len())];
        assert!(body.contains("unwrap_or(true)"), "删除链 reparse 判据必须 fail-closed（N1b-K03）");
        assert!(!body.contains("unwrap_or(false)"), "删除链 reparse 判据又退回 fail-open");
    }

    /// N1b-K04：bigfiles 两处 `file_type()` 读失败必须进 `BigfilesTrace` 计数
    /// （旧写法一处静默 `continue`、一处 `if let Ok` 吞掉）。「file_type 失败」样本
    /// 不可构造 ⇒ 钉接线点数量。
    /// 判红自证：删掉任一 `trace.note_entry_error();`（计数降到 3），本用例红。
    #[test]
    fn bigfiles_file_type_errors_are_counted() {
        let prod = include_str!("scan.rs").split("\nmod tests {").next().unwrap_or("");
        let seg_start = prod.find("fn expand_tasks(").expect("expand_tasks 不见了");
        let seg_end = prod.find("pub fn bigfiles(").expect("bigfiles 不见了");
        let seg = &prod[seg_start..seg_end];
        let needle = format!("trace.{}();", "note_entry_error");
        assert!(
            seg.matches(needle.as_str()).count() >= 4,
            "expand_tasks/topk_in 的条目读失败必须全部接进 BigfilesTrace（N1b-K04）"
        );
    }

    /// N1b-M02 机制面：留痕计数的读取姿势必须是「取基线 + 读增量」，不许再出现
    /// `swap(0)`（清零 = 并发扫描互相偷账，第二路恒报 0），三套载体必须共用同一个
    /// `TraceCounter`。
    /// 判红自证：把 `TraceCounter` 的任何一处读取改回 `swap`，或给某个载体另写一份
    /// 原子量，本用例即红。禁项 needle 一律动态拼 —— 本用例自己的代码也算语料，
    /// 写死的字面量会让「不含 swap」这条断言恒真（§4.1 假阳性 ②）。
    #[test]
    fn 留痕计数读增量而不互相清零() {
        let src = include_str!("scan.rs");
        for owner in ["REPARSE_SKIPS", "UNREADABLE_DIRS"] {
            let swap_needle = format!("{owner}.{}0,", "swap(");
            assert!(
                !src.contains(swap_needle.as_str()),
                "留痕取数退回 {owner}.swap(0)：并发扫描会互相清零（N1b-M02）"
            );
        }
        // 载体共用同一类型：反向 needle（另写一份原子量）也动态拼，避免自指命中
        for field in ["skipped_reparse", "unreadable_dirs"] {
            let raw_needle = format!("{field}: {}64", "AtomicU6");
            assert!(
                !src.contains(raw_needle.as_str()),
                "留痕载体 {field} 不再是 TraceCounter（三套机制又各写一份实现）"
            );
        }

        // 行为面（用自己那个实例，避开进程级计数器被并行用例污染）：
        // 两个消费者交叠时，各自拿到的必须是自己的增量，且计数器本身只增不减。
        let c = TraceCounter::new();
        let consumer_a = c.mark();
        c.note();
        c.note();
        let consumer_b = c.mark();
        c.note();
        c.note();
        c.note();
        assert_eq!(c.since(consumer_b), 3, "后取基线的消费者必须拿到自己区间的 3 次");
        assert_eq!(c.since(consumer_a), 5, "先取基线的消费者不得被后一个消费者清零");
        assert_eq!(c.total(), 5, "读取绝不改计数器（swap 的丢账形态就体现在这里）");
        // 基线取在计数器已被别的路径加过之后，增量不得回绕成负数/天文数字
        let later = c.mark();
        assert_eq!(c.since(later), 0);
        assert_eq!(c.since(c.total() + 7), 0, "基线晚于当前值时必须给 0");

        // 接线面：两个进程级实例真的走的是这个类型（note → 区间增量含自己这一次）。
        // 用 >= 而不是 ==：并行用例也会往同一个进程级计数器加，精确相等不可判。
        let base_r = REPARSE_SKIPS.mark();
        let base_u = UNREADABLE_DIRS.mark();
        note_reparse_skip();
        note_unreadable_dir();
        assert!(REPARSE_SKIPS.since(base_r) >= 1, "note_reparse_skip 没接进 REPARSE_SKIPS");
        assert!(UNREADABLE_DIRS.since(base_u) >= 1, "note_unreadable_dir 没接进 UNREADABLE_DIRS");
    }

    /// v6-K02（P0-1，与主仓 normalize_lexical 同口径对拍）：不可折回形态保留前缀字面
    /// 只做小写；verbatim 盘符/UNC 照常折回。判红自证：把 lexically_normalize 的
    /// 不可折回分支改回「无脑剥前缀」，Volume 键会折叠成随 CWD 漂移的相对串，
    /// 三条断言全红。
    #[test]
    fn lexically_normalize_不可折回形态保留字面键() {
        let volume = r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\Windows\System32";
        // 字面稳定：同串归一 = 自身小写（不折组件、不剥前缀）
        assert_eq!(lexically_normalize(volume), volume.to_lowercase());
        // 大小写归并
        assert_eq!(
            lexically_normalize(r"\\?\VOLUME{12345678-1234-1234-1234-123456789ABC}\X"),
            lexically_normalize(r"\\?\volume{12345678-1234-1234-1234-123456789abc}\x"),
        );
        // 与普通盘符键不塌并
        assert_ne!(lexically_normalize(volume), lexically_normalize(r"C:\Windows\System32"));
        // 设备路径同口径
        assert_eq!(lexically_normalize(r"\\.\C:\x"), r"\\.\c:\x");
        assert_eq!(lexically_normalize(r"\??\C:\x"), r"\??\c:\x");
        // 可折回形态行为不变
        assert_eq!(lexically_normalize(r"\\?\C:\A\B"), lexically_normalize(r"C:\A\B"));
        assert_eq!(lexically_normalize(r"\\?\UNC\srv\share\x"), lexically_normalize(r"\\srv\share\x"));
    }

    /// v6-K02（P0-1）：is_protected_path 对不可折回形态 fail-closed（判受保护），
    /// 与主仓 normalize_for_compare 的「无法判定 ⇒ 拦」同口径。
    /// 判红自证：删掉 is_protected_path 里的残留前缀拦截，Volume 形态比对根清单
    /// 不命中 ⇒ 返回 false（放行删除），本用例红。
    #[test]
    fn is_protected_path_不可折回形态判受保护() {
        for form in [
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\some\target",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\some\target",
            r"\\.\C:\some\target",
            r"\??\C:\some\target",
        ] {
            assert!(
                is_protected_path(form, None),
                "不可折回形态必须 fail-closed 判受保护: {form}"
            );
        }
    }

    /// 2026-10-04 审计 §5.7：尾部点号/空白裁剪对齐 protect.rs::normalize ——
    /// Win32 忽略路径尾部的点与空格，不裁的话前缀比对漏判（纵深层分叉）。
    #[test]
    fn lexically_normalize_尾部点号空白与主进程对齐() {
        assert_eq!(
            lexically_normalize(r"C:\Foo\Bar."),
            lexically_normalize(r"C:\Foo\Bar"),
            "尾点必须折叠"
        );
        assert_eq!(
            lexically_normalize(r"C:\Foo\Bar  "),
            lexically_normalize(r"C:\Foo\Bar"),
            "尾空白必须折叠"
        );
        assert_eq!(
            lexically_normalize(r"C:\Foo\Bar. . "),
            lexically_normalize(r"C:\Foo\Bar"),
            "混合尾点/空白必须全折叠"
        );
        // 非尾部组件的点号也必须逐组件裁掉（A6-M01：与主进程 trim_tail 同口径，
        // Win32 逐分量剥尾点 —— 旧断言「逐组件裁剪是另一个语义，刻意不做」把分叉钉成了期望值）
        assert_eq!(lexically_normalize(r"C:\Foo.\Bar"), r"c:\foo\bar");
        assert_eq!(
            lexically_normalize(r"C:\Windows.\System32\config"),
            r"c:\windows\system32\config",
            "中间组件带尾点必须折叠（否则保护根比对被分隔符边界漏过）"
        );
        // 裁空且原非空的组件保留原样（防塌并：不同路径不得折成同一个键）
        assert_eq!(lexically_normalize(r"C:\...\Bar"), r"c:\...\bar");

    }

    /// P1-01b：扫描器排除键与主进程 `path_key` 的三形态反例必须同键。
    /// 判红自证：删掉 normalize_plain 入口的兼容折叠 ⇒ 三条断言全红。
    #[test]
    fn path_key_三形态反例同键() {
        for (odd, canonical) in [
            (r"c:/tmp/cache/./sub\", r"C:\tmp\cache\sub"),
            (r"C:\tmp\cache\sub. ", r"C:\tmp\cache\sub"),
            (r"\\?\C:\tmp\cache\sub", r"C:\tmp\cache\sub"),
        ] {
            assert_eq!(lexically_normalize(odd), lexically_normalize(canonical), "{odd} 未归一");
        }
    }

    /// R4（2026-10-15）：删除结果行的 mode 字面量与共享夹具一致——本文件 ↔ src-tauri 的
    /// `commands/finder.rs` 分属两个 crate，不共享判定代码，靠夹具**字节**对齐
    /// （§4.1「形似不合」）：改 mode 字面量而不同步夹具，在这里当场判红。
    #[test]
    fn 删除结果分档字面量与共享夹具一致() {
        let fx = include_str!("../../tools/fixtures/finder-delete-modes.json");
        for m in [MODE_RECYCLED, MODE_REJECTED, MODE_UNRECOVERABLE_NAME, MODE_TRASH_FAILED, MODE_REPARSE_ANCESTOR] {
            assert!(
                fx.contains(&format!("\"{m}\"")),
                "共享夹具缺 mode 字面量「{m}」——产出侧与消费侧已经漂了"
            );
        }
        // 反向：夹具登记的档位值必须恰好五个（多/少一个都说明夹具被改过而本侧没跟上）
        let buckets = fx.matches("\"ok\"").count()
            + fx.matches("\"busy\"").count()
            + fx.matches("\"refused\"").count()
            + fx.matches("\"name\"").count();
        assert_eq!(buckets, 5, "夹具档位值数量异常（{buckets} ≠ 5）——夹具改动没同步到本文件");
    }

    /// J12（2026-10-16）双向咬合（建链需管理员/开发者模式；无权限 skip 并说明）：
    /// ① 活链（目标在）→ 仍拒（mode=rejected），目标内容分毫未动；
    /// ② 断链（目标被删）→ `broken_reparse_link` 判真、`delete()` 放行——走**回收站
    ///    原语**只移除链接本体（真机实测 `send_to_trash_os(断链 junction) => Ok`），
    ///    原目标位置不受牵连、上级目录完好。
    #[cfg(windows)]
    #[test]
    fn j12_断链放行活链仍拒() {
        use std::process::Command;

        // 收集 delresult 行的 sink（断言对象=逐行 JSON：status/mode）
        #[derive(Default)]
        struct CollectSink(std::sync::Mutex<Vec<String>>);
        impl Sink for CollectSink {
            fn item(&self, _p: &Path, line: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        fn run_delete(link: &Path) -> Vec<String> {
            let sink = CollectSink::default();
            let items = vec![("dir".to_string(), link.as_os_str().to_os_string())];
            super::delete(&items, None, &sink);
            let all = sink.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            all.into_iter().filter(|l| l.contains("delresult")).collect()
        }

        let _sb = sandbox(&format!("j12-{}", std::process::id()));
        let dir = _sb.path().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        struct Clean(std::path::PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let _clean = Clean(dir.clone());

        let target = dir.join("target");
        let link = dir.join("link");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"x").unwrap();
        // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
        let mut mk = Command::new("cmd");
        mk.arg("/C").arg("mklink").arg("/J").arg(&link).arg(&target);
        let st = crate::testcmd::run_test_cmd(&mut mk, std::time::Duration::from_secs(10));
        match st {
            Ok(o) if o.status.success() => {}
            _ => {
                eprintln!("[J12] 建 junction 失败（需管理员/开发者模式），本用例跳过（未校验）");
                return;
            }
        }

        // ① 活链仍拒：链接与目标都原样
        assert!(!super::broken_reparse_link(&link), "活链不得被判断链");
        let lines = run_delete(&link);
        assert_eq!(lines.len(), 1, "应恰有一条 delresult：{lines:?}");
        assert!(lines[0].contains("\"status\":\"fail\""), "活链必须被拒：{lines:?}");
        assert!(lines[0].contains("\"mode\":\"rejected\""), "拒绝档应为 rejected：{lines:?}");
        assert!(target.join("keep.txt").exists(), "活链被拒时目标内容不得被动到");
        assert!(std::fs::symlink_metadata(&link).is_ok(), "活链被拒时链接本体必须还在");

        // ② 断链放行：删掉目标 → 链接自动断开 → 删除只移除链接本体
        std::fs::remove_dir_all(&target).unwrap();
        assert!(super::broken_reparse_link(&link), "目标消失后必须判断链（raw 2/3 口径）");
        let lines = run_delete(&link);
        assert_eq!(lines.len(), 1, "应恰有一条 delresult：{lines:?}");
        assert!(lines[0].contains("\"status\":\"ok\""), "断链必须放行：{lines:?}");
        assert!(lines[0].contains("\"mode\":\"recycled\""), "走的仍是回收站原语：{lines:?}");
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "链接条目必须被移除（删的是链接本体）"
        );
        assert!(!target.exists(), "原目标位置不得被牵连（它本就是断的，且不能复活出空目录）");
        assert!(dir.exists(), "上级目录必须完好");
    }

    /// Kudu S2（2026-10-16）：删除瞬间父链复检——祖先目录被换成 junction 后删除必须拒。
    /// 非忽略快速组：`mklink /J` 建 junction 不需要管理员；受限环境建不出来就显式
    /// SKIP 不假绿（与 J12 用例同姿势）。
    #[test]
    fn kudu_s2_祖先被换成junction后删除必须拒() {
        use std::process::Command;

        #[derive(Default)]
        struct CollectSink(std::sync::Mutex<Vec<String>>);
        impl Sink for CollectSink {
            fn item(&self, _p: &Path, line: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        fn run_delete(target: &Path, kind: &str) -> Vec<String> {
            let sink = CollectSink::default();
            let items = vec![(kind.to_string(), target.as_os_str().to_os_string())];
            super::delete(&items, None, &sink);
            let all = sink.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            all.into_iter().filter(|l| l.contains("delresult")).collect()
        }

        let _sb = sandbox(&format!("s2-{}", std::process::id()));
        let dir = _sb.path().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        struct Clean(std::path::PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let _clean = Clean(dir.clone());

        // 真目标目录 + 其中的文件；junction 指向它（模拟「目标目录被换成链接」）
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("keep.txt"), b"x").unwrap();
        let link = dir.join("jlink");
        // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
        let mut mk = Command::new("cmd");
        mk.arg("/C").arg("mklink").arg("/J").arg(&link).arg(&real);
        let st = crate::testcmd::run_test_cmd(&mut mk, std::time::Duration::from_secs(10));
        match st {
            Ok(o) if o.status.success() => {}
            _ => {
                eprintln!("[S2] 建 junction 失败（受限环境），本用例跳过（未校验）");
                return;
            }
        }

        // ① 纯函数：祖先链里第一个 reparse 必须被点名；普通目录链不得误报
        let deep = link.join("keep.txt");
        let hit = super::reparse_ancestor(&deep).expect("必须命中 junction 祖先");
        assert!(hit.ends_with("jlink"), "命中的应是 jlink 本身：{hit}");
        assert!(super::reparse_ancestor(&real.join("keep.txt")).is_none(), "普通目录链不得误报");

        // ② 删除链：穿过 junction 的删除必须被拒、mode 为新档，且真实内容完好
        let lines = run_delete(&deep, "file");
        assert_eq!(lines.len(), 1, "应恰有一条 delresult：{lines:?}");
        assert!(lines[0].contains("\"status\":\"fail\""), "穿过 junction 的删除必须被拒：{lines:?}");
        assert!(
            lines[0].contains("\"mode\":\"reparse-ancestor\""),
            "拒绝档应为 reparse-ancestor：{lines:?}"
        );
        assert!(real.join("keep.txt").exists(), "被拒时真实目标内容不得被动到");
        assert!(std::fs::symlink_metadata(&link).is_ok(), "junction 本体也不得被动到");

        // ③ 对照：同一文件走真实路径删除应放行（证明拒的是「祖先换链」不是「文件本身」）
        std::fs::write(real.join("kill.txt"), b"y").unwrap();
        let lines = run_delete(&real.join("kill.txt"), "file");
        assert_eq!(lines.len(), 1, "应恰有一条 delresult：{lines:?}");
        assert!(lines[0].contains("\"status\":\"ok\""), "真实路径的普通删除必须放行：{lines:?}");
    }

    /// P0-2C（2026-10-25 B2）：祖先复检**不得有第二个深度上限**。
    ///
    /// 旧实现在 32 层处 `break`，而本 crate 的下钻上限是 `MAX_WALK_DEPTH = 64` ⇒
    /// 一条 40 层深的真实目录树能进清单，第 33 层以上的 junction 却没人查。
    /// 本用例把 junction 放到距目标 40 层的位置，两档都钉：
    /// ① 深链带 junction ⇒ 必须命中那一级（旧实现返回 None ⇒ 红）；
    /// ② 64 层纯普通链 ⇒ 必须返回 None（收紧成「深链一律拒」同样红）。
    ///
    /// 目录名全用单字符：目标路径总长约 180 字符，留在 260 的 MAX_PATH 之内，
    /// 不依赖本机开启长路径支持（AGENTS §5：用例不得依赖只在本机成立的形状）。
    /// 建不出 junction 的受限环境显式声明未校验后返回，不假绿。
    #[test]
    fn p0_2c_祖先复检深度到文件系统根不设第二上限() {
        let _sb = sandbox(&format!("p02c-{}", std::process::id()));
        let base = _sb.path().to_path_buf();
        std::fs::create_dir_all(&base).unwrap();
        struct Clean(std::path::PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let _clean = Clean(base.clone());

        // ① junction 在目标上方第 40 级：`L` → `R`，`R` 里再套 39 层普通目录 + 一个文件
        let real = base.join("R");
        std::fs::create_dir_all(&real).unwrap();
        let mut chain = real.clone();
        for _ in 0..39 {
            chain = chain.join("d");
            std::fs::create_dir_all(&chain).unwrap();
        }
        std::fs::write(chain.join("f.txt"), b"x").unwrap();
        let link = base.join("L");
        // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
        let mut mk = std::process::Command::new("cmd");
        mk.arg("/C").arg("mklink").arg("/J").arg(&link).arg(&real);
        let built = crate::testcmd::run_test_cmd(&mut mk, std::time::Duration::from_secs(10))
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !built {
            eprintln!("[P0-2C] 本机建不出 junction（受限环境），深度档未校验");
            return;
        }
        // 走链接那一头的等价路径：L\d\…\d\f.txt（L 在目标上方第 40 级）
        let mut under_link = link;
        for _ in 0..39 {
            under_link = under_link.join("d");
        }
        let hit = super::reparse_ancestor(&under_link.join("f.txt"))
            .unwrap_or_else(|| panic!("第 40 级祖先的 junction 必须被点名（旧实现在 32 层截断）"));
        assert!(hit.ends_with('L'), "命中的应是 L 本身：{hit}");

        // ② 64 层纯普通链 → None（不得把「深」本身当风险拒掉）
        let mut plain = base.join("P");
        std::fs::create_dir_all(&plain).unwrap();
        for _ in 0..63 {
            plain = plain.join("e");
            std::fs::create_dir_all(&plain).unwrap();
        }
        std::fs::write(plain.join("z.txt"), b"z").unwrap();
        assert!(
            super::reparse_ancestor(&plain.join("z.txt")).is_none(),
            "64 层纯普通链不得误报"
        );
    }

    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct CapSink(Mutex<Vec<String>>);
    impl Sink for CapSink {
        fn item(&self, _p: &Path, line: &str) { self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string()); }
        fn progress(&self, _n: u64) {}
        fn scanned(&self, _n: u64) {}
        fn warn(&self, _m: &str) {}
    }

    fn walk_names(root: &Path) -> (Vec<String>, u64) {
        let ctx = ScanCtx::new();
        walk_level(root, &ctx, 0, 0, &CapSink::default());
        let names = ctx.finish(&CapSink::default()).iter().map(|(p, _, _)| p.file_name().unwrap().to_string_lossy().to_string()).collect();
        (names, ctx.skipped_reparse())
    }

    fn seed_samples(root: &Path) {
        fs::create_dir_all(root.join("real")).unwrap();
        fs::write(root.join("real/keep.txt"), b"12345").unwrap();
        fs::write(root.join("plain.txt"), b"12345").unwrap();
    }

    /// v5-K02 批次 2（N1-M05）：条目级 reparse 全形状拦截——非目录 reparse 假样本
    /// （文件符号链接 + symlink_dir 目录链接）进扫描结果前必须被跳过**并计数**。
    /// 判红自证：拦撤回 is_dir 分支内 ⇒ 计数断言红（两链接改走 is_symlink 静默 skip）。
    #[test]
    fn walk_level_跳过非目录reparse条目并计数() {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        let _sb = sandbox(&format!("reparse-walk-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        seed_samples(&root);
        symlink_file(root.join("plain.txt"), root.join("file-link.txt")).unwrap();
        symlink_dir(root.join("real"), root.join("dir-link")).unwrap();
        let (names, skipped) = walk_names(&root);
        assert_eq!(names.len(), 2, "只应收 plain.txt 与 real/keep.txt: {names:?}");
        assert!(names.iter().any(|n| n == "plain.txt") && names.iter().any(|n| n == "keep.txt"), "普通文件/真实子目录文件被漏收: {names:?}");
        for bad in ["file-link.txt", "dir-link"] { assert!(!names.iter().any(|n| n == bad), "reparse 链接 {bad} 进了扫描结果"); }
        assert_eq!(skipped, 2, "两个 reparse 链接都应计数留痕");
        let _ = fs::remove_dir_all(&root);
    }

    /// v5-K02 批次 2 真机探针（N1-M05）：mklink /J 真 junction + mklink 文件符号链接
    #[test]
    #[ignore = "真机：mklink /J junction 与文件链接穿越 walk_level（自建自清，发布前人工跑）"]
    fn live_non_dir_reparse_entries_are_skipped_with_trace() {
        let _sb = sandbox(&format!("reparse-live-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        seed_samples(&root);
        let mut expect = 0u64;
        for (flag, link, target) in [("/J", "junc-link", "real"), ("", "mklink-file.txt", "plain.txt")] {
            // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
            let mut mk = std::process::Command::new("cmd");
            mk.args(["/C", &format!(r#"mklink {flag} "{}" "{}""#, root.join(link).display(), root.join(target).display())]);
            let ok = crate::testcmd::run_test_cmd(&mut mk, std::time::Duration::from_secs(10))
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok { expect += 1; } else { eprintln!("SKIP：mklink {flag:?} {link} 失败（权限/开发者模式），样本未校验"); }
        }
        let (names, skipped) = walk_names(&root);
        assert!(!names.iter().any(|n| ["junc-link", "mklink-file.txt"].contains(&n.as_str())), "链接进了扫描结果: {names:?}");
        if expect == 0 { eprintln!("SKIP：本机无可构造 reparse 样本，本段未校验"); }
        else { assert_eq!(skipped, expect, "可构造 reparse 链接必须计数留痕"); }
        // OneDrive 云占位符（is_symlink=false 的 file 型 reparse——核心漏口）有则验、无则 skip
        if let Some(od) = std::env::var_os("USERPROFILE").map(|h| std::path::PathBuf::from(h).join("OneDrive")).filter(|p| p.is_dir()) {
            fn find_ph(p: &Path, d: u32) -> Option<std::path::PathBuf> {
                if d > 3 { return None; }
                for e in fs::read_dir(p).ok()?.flatten() {
                    let Ok(ft) = e.file_type() else { continue };
                    let ep = e.path();
                    // is_reparse_target（symlink_metadata 口径，不跟随）：找「链接本相即 reparse」的
                    // file 型样本，且不占用扫描器跳过站点口径（R1-2a 按 is_reparse( 站点判）
                    if ft.is_dir() { if let Some(f) = find_ph(&ep, d + 1) { return Some(f); } }
                    else if ft.is_file() && !ft.is_symlink() && is_reparse_target(&ep) { return Some(ep); }
                }                None
            }
            if let Some(ph) = find_ph(&od, 0) {
                let (n2, s2) = walk_names(ph.parent().unwrap());
                assert!(!n2.contains(&ph.file_name().unwrap().to_string_lossy().to_string()), "云占位符进了扫描结果: {}", ph.display());
                assert!(s2 >= 1, "云占位符未计数留痕: {}", ph.display());
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// M6 验收①：一层分析的**总量守恒**。四个口径必须对得上同一个数：
    /// summary 的总量 = 各时间桶之和 = 各扩展名之和 = 顶层文件 + 各一级子目录递归之和。
    /// 对不上就意味着"分析器告诉用户的空间分布"是编的 —— 这条用临时目录造已知尺寸的文件钉住。
    #[test]
    fn 分析器时间聚合与总量守恒() {
        use std::io::Write;
        let day: u64 = 86_400_000;
        // B-01 ③ 口径（native-scanner 侧）：沙箱自带 Drop 守卫，
        // 断言失败 / panic / 早退都会把目录带走，不在盘上留垃圾。
        let root = sandbox(&format!("analyze-keep-{}", std::process::id()));
        fs::create_dir_all(root.join("sub")).unwrap();
        let now = now_millis();
        // (相对名, 字节数, 距今多少天)
        let plan = [("a.txt", 100u64, 0u64), ("b.bin", 200, 40), ("sub/c.txt", 300, 200)];
        for (name, size, age_days) in plan {
            let p = root.join(name);
            let mut f = fs::File::create(&p).unwrap();
            f.write_all(&vec![b'x'; size as usize]).unwrap();
            drop(f);
            let mtime = std::time::UNIX_EPOCH
                + std::time::Duration::from_millis(now.saturating_sub(age_days * day));
            fs::File::options().append(true).open(&p).unwrap().set_modified(mtime).unwrap();
        }

        #[derive(Default)]
        struct Cap(Mutex<Vec<String>>);
        impl Sink for Cap {
            fn item(&self, _p: &Path, line: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let sink = Cap::default();
        analyze(&[root.to_string_lossy().to_string()], &sink);
        let lines = sink.0.lock().unwrap_or_else(|e| e.into_inner()).clone();

        let field = |line: &str, key: &str| -> Option<String> {
            let pat = format!("\"{key}\":\"");
            let i = line.find(&pat)? + pat.len();
            let j = i + line[i..].find('"')?;
            Some(line[i..j].to_string())
        };
        let num = |line: &str, key: &str| -> Option<u64> {
            let pat = format!("\"{key}\":");
            let i = line.find(&pat)? + pat.len();
            let digits: String = line[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        };

        let summary = lines.iter().find(|l| field(l, "kind").as_deref() == Some("summary"))
            .expect("必须有 summary 行");
        let total = num(summary, "size").expect("summary 带 size");
        assert_eq!(total, 600, "三个文件合计 600 字节");

        let sum_by = |kind: &str| -> u64 {
            lines.iter()
                .filter(|l| field(l, "kind").as_deref() == Some(kind))
                .filter_map(|l| num(l, "size"))
                .sum()
        };
        assert_eq!(sum_by("time"), total, "各时间桶相加必须等于总量");
        assert_eq!(sum_by("ext"), total, "各扩展名相加必须等于总量");
        // 顶层自有文件（100+200）+ 一级子目录递归（300）= 总量
        assert_eq!(sum_by("dir"), 300, "kind=dir 只发一级子目录的递归体积");

        // 分桶归位：40 天 → 九十天以内，200 天 → 一年内，刚改 → 七天内
        let bucket = |label: &str| -> u64 {
            lines.iter()
                .find(|l| field(l, "kind").as_deref() == Some("time") && field(l, "label").as_deref() == Some(label))
                .and_then(|l| num(l, "size"))
                .unwrap_or(u64::MAX)
        };
        assert_eq!(bucket("七天内"), 100);
        assert_eq!(bucket("九十天以内"), 200);
        assert_eq!(bucket("一年内"), 300);
        assert_eq!(bucket("更早"), 0);
        assert_eq!(bucket("时间未知"), 0);
        // 6 桶必须全发（渲染层按下标取标签，缺行就会错位）
        assert_eq!(
            lines.iter().filter(|l| field(l, "kind").as_deref() == Some("time")).count(),
            TIME_BUCKETS
        );
    }

    /// 心跳用例的记录型 sink：把每一行 `scanned` 的**数值**留档（断言要点名到达的值与
    /// 条数，只数调用次数不算正向对照），`item` 行一并留着与分析器自报的 `fileCount` 对账。
    #[derive(Default)]
    struct BeatSink {
        scanned: Mutex<Vec<u64>>,
        items: Mutex<Vec<String>>,
    }

    impl BeatSink {
        fn values(&self) -> Vec<u64> {
            self.scanned.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
        fn lines(&self) -> Vec<String> {
            self.items.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
        /// `@@ITEM@@{"kind":"summary",…,"fileCount":"12"}` 里取一个**字符串形态**的 extra 字段
        /// （`item()` 的 extra 一律带引号，见文件顶部那个拼装函数）。
        fn summary_extra(&self, key: &str) -> Option<String> {
            let pat_kind = "\"kind\":\"summary\"".to_string();
            let pat = format!("\"{key}\":\"");
            self.lines()
                .iter()
                .find(|l| l.contains(&pat_kind))
                .and_then(|l| {
                    let i = l.find(&pat)? + pat.len();
                    let j = i + l[i..].find('"')?;
                    Some(l[i..j].to_string())
                })
        }
    }

    impl Sink for BeatSink {
        fn item(&self, _path: &Path, line: &str) {
            self.items.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
        }
        fn progress(&self, _n: u64) {}
        fn scanned(&self, n: u64) {
            self.scanned.lock().unwrap_or_else(|e| e.into_inner()).push(n);
        }
        fn warn(&self, _msg: &str) {}
    }

    /// 沙箱造文件：`(相对目录, 个数)`，返回**造出的文件总数**（心跳计数的对账基准）。
    fn seed_beat_tree(root: &Path, plan: &[(&str, usize)]) -> u64 {
        let mut made = 0u64;
        for (dir, n) in plan {
            let d = if dir.is_empty() { root.to_path_buf() } else { root.join(dir) };
            fs::create_dir_all(&d).expect("建沙箱目录");
            for i in 0..*n {
                fs::write(d.join(format!("f{i}.bin")), b"x").expect("写沙箱文件");
                made += 1;
            }
        }
        made
    }

    /// P2-J（v3 §5.6 确证缺陷）的正向对照：磁盘分析器必须**按目录**把「已枚举 N」送到
    /// `scanned`，而不是全程零中间进度、只在末尾 `progress(100)`。
    ///
    /// 判红的对象是「结算点在哪 + 数值对不对」，不是「没报错」：
    ///   · 旧形态 analyze 一次都不发 scanned ⇒ 第一条断言直接红（0 < 3）；
    ///   · 结算点若退化成「整任务一次」，一次 fetch_add 只跨一个阈值 ⇒ 只发得出 1 行，仍红；
    ///   · 阈值口径的另一半（没跨阈值一行都不许发）单独一段钉住，防「每个文件发一行」的事件风暴。
    /// 阈值注入见 [`ScanBeat::with_every`]（生产构造恒为 `HEARTBEAT_EVERY`）。
    #[test]
    fn 心跳_磁盘分析器按目录结算且数值逐条递增() {
        let _sb = sandbox(&format!("beat-analyze-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        // 12 个文件分 4 个目录（根层 2 + s1 3 + s1/n1 4 + s2 3）；阈值 2 ⇒ 逐目录结算必跨 ≥4 次
        let made = seed_beat_tree(
            &root,
            &[("", 2), ("s1", 3), ("s1/n1", 4), ("s2", 3)],
        );
        assert_eq!(made, 12);

        let sink = BeatSink::default();
        let beat = ScanBeat::with_every(&sink, 2);
        analyze_beating(&[root.to_string_lossy().to_string()], &sink, &beat);

        let got = sink.values();
        assert!(
            got.len() >= 3,
            "磁盘分析器只发出 {} 行心跳（结算点没按目录走；旧形态是 0 行）: {got:?}",
            got.len()
        );
        // 各子树的 du 在 rayon 里并行，fetch_add 的**到达顺序**由调度决定 ⇒ 不断言递增，
        // 但每一行报的都是「那一刻的累计量」⇒ 数值必须互不相同、且落在 (0, 总数] 内。
        assert!(
            got.iter().all(|v| *v > 0 && *v <= made),
            "心跳数值越界（0 < N ≤ 枚举总数）: {got:?}"
        );
        let mut uniq = got.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), got.len(), "同一累计数被报了两次（计数与结算不同源）: {got:?}");
        assert_eq!(beat.total(), made, "心跳累计必须等于枚举到的文件数（不多计、不漏计）");
        assert_eq!(
            got.iter().max().copied(),
            Some(made),
            "最后一次结算必须把总数结清（收尾留零头就是漏计）: {got:?}"
        );
        // 两套账合一账：心跳那个数必须就是分析器自报的 fileCount（渲染层吃的就是这个）
        assert_eq!(
            sink.summary_extra("fileCount").and_then(|v| v.parse::<u64>().ok()),
            Some(made),
            "心跳计数与 summary 的 fileCount 不是同一个数"
        );

        // 反面对照：阈值大到够不着 ⇒ 一行都不许发（结算点搬家不许变成事件风暴）
        let sink2 = BeatSink::default();
        let beat2 = ScanBeat::with_every(&sink2, u64::MAX / 2);
        analyze_beating(&[root.to_string_lossy().to_string()], &sink2, &beat2);
        assert!(sink2.values().is_empty(), "未跨阈值却发出了心跳: {:?}", sink2.values());
        assert_eq!(beat2.total(), made, "不发心跳不等于不计数（上限/留痕仍要用这个数）");

        let _ = fs::remove_dir_all(&root);
    }

    /// P2-J：`appdata` 的 du 通道（`child_dir_sizes` → `dir_size`）按目录结算心跳。
    /// 这条链在类型上就只收 `&ScanBeat`（不是 Option）—— appdata 是唯一用户，
    /// 留 Option 等于再留一条「忘了接」的路径（§5.6 的确证缺陷就是这么来的）。
    #[test]
    fn 心跳_应用数据du通道按目录结算() {
        let _sb = sandbox(&format!("beat-appdata-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        // 3 个一级子目录各 3 个文件（du 只走子目录，根层文件不归 child_dir_sizes 计）
        let made = seed_beat_tree(&root, &[("c1", 3), ("c2", 3), ("c3", 3)]);
        assert_eq!(made, 9);

        let sink = BeatSink::default();
        let beat = ScanBeat::with_every(&sink, 2);
        let mut out: Vec<(PathBuf, u64)> = Vec::new();
        child_dir_sizes(&root, &mut out, &beat);

        let got = sink.values();
        assert!(
            got.len() >= 2,
            "appdata 的 du 通道只发出 {} 行心跳（旧形态全程 0 行）: {got:?}",
            got.len()
        );
        assert_eq!(beat.total(), made, "du 通道的心跳计数必须等于枚举到的文件数");
        assert_eq!(got.iter().max().copied(), Some(made), "总数必须结清: {got:?}");
        assert_eq!(out.len(), 3, "三个一级子目录都要有体积结果: {out:?}");

        // `dir_size(.., None)` 形态必须一字不发（与 `delete` 的 `every=0` 关闭同一语义）：
        // 删除阶段发「已枚举 N 个文件」是把扫描语义用在错误的时刻。
        let sink2 = BeatSink::default();
        let beat2 = ScanBeat::with_every(&sink2, 1);
        assert_eq!(dir_size(&root, None), 9, "None 形态的体积结果与接心跳时同值");
        assert!(sink2.values().is_empty(), "None 调用点却发出了心跳");
        assert_eq!(dir_size(&root, Some(&beat2)), 9);
        // 串行单线程 ⇒ 顺序确定；阈值 1、三个有文件的目录各结算一次（根层零文件不发）
        assert_eq!(sink2.values(), vec![3u64, 6, 9], "按目录结算的行数与数值都由阈值决定");

        let _ = fs::remove_dir_all(&root);
    }

    /// P2-J（v3 §5.6）：`bigfiles` 的结算点从「整任务一次」搬到「每目录一次」。
    /// 旧形态一个任务只 `fetch_add` 一次，而一次 fetch_add 无论跨多少个阈值只发得出
    /// 1 行 ⇒ 单任务 5e5 文件整段只反馈 1 次。本用例阈值 2、五个目录：
    /// 新形态 ≥4 行，旧形态恒 1 行 —— 判红面是行数，不是「有没有报错」。
    #[test]
    fn 心跳_大文件按目录结算而非整任务一次() {
        let _sb = sandbox(&format!("beat-bigfiles-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        // 根层 1 + 四个子目录各 2 = 9 个文件；min_size=0 ⇒ 全部计入（心跳不看体积门槛）
        let made = seed_beat_tree(&root, &[("", 1), ("d1", 2), ("d2", 2), ("d3", 2), ("d4", 2)]);
        assert_eq!(made, 9);

        let sink = BeatSink::default();
        let beat = ScanBeat::with_every(&sink, 2);
        let heap = topk_in(&root, true, 200, 0, &beat, &BigfilesTrace::default());

        let got = sink.values();
        assert!(
            got.len() >= 4,
            "大文件扫描只发出 {} 行心跳（结算点又回到整任务一次了：旧形态恒 1 行）: {got:?}",
            got.len()
        );
        for w in got.windows(2) {
            assert!(w[1] > w[0], "心跳数值必须逐条严格递增: {got:?}");
        }
        assert_eq!(beat.total(), made, "按目录结算的总数必须等于枚举文件数（不重不漏）");
        // 刻意不断言堆非空：Top-K 的入选面还过 `created_in_current_year` 这道门槛
        //（取不到创建时间的文件系统上一律不入选，与本机相关）；本用例只钉结算点搬家，
        // 搬家没动候选判定 —— 堆里至多也就是少收，行数才是这条的判据。
        assert!(heap.len() <= made as usize, "Top-K 收进了比枚举总数更多的条目");

        let _ = fs::remove_dir_all(&root);
    }

    /// P2-J 的真机探针（§1.6②：判据走真实磁盘 ⇒ 不能只靠沙箱/注入阈值）。
    ///
    /// 沙箱用例证明「结算点接上了」，这一条证明的是**生产阈值 HEARTBEAT_EVERY 下真的喂得到
    /// UI**：对真实目录跑 `analyze` / `appdata` / `bigfiles`，旧形态分别是 0 行 / 0 行 /
    /// 每任务 1 行。缺样本（本机目录不足一个阈值）就 SKIP 并明说，不假绿。
    #[test]
    #[ignore = "真机：对真实 AppData 全量 du，分钟级耗时且产物随机器变化，发布前人工 --ignored 跑"]
    fn 真机_生产阈值下分析与appdata发出心跳() {
        let Some(local) = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
        else {
            println!("SKIP：本机没有 LOCALAPPDATA，本节未校验");
            return;
        };
        let local_str = local.to_string_lossy().to_string();

        // ① analyze：枚举量从它自报的 fileCount 取（渲染层吃的就是这个数）
        let sink = BeatSink::default();
        analyze(&[local_str.clone()], &sink);
        let counted = sink
            .summary_extra("fileCount")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let events = sink.values();
        println!(
            "现算：analyze({local_str}) 枚举 {counted} 个文件 ⇒ 发出 {} 行心跳，末行 N={:?}",
            events.len(),
            events.last()
        );
        if counted >= HEARTBEAT_EVERY {
            assert!(!events.is_empty(), "枚举量已过一个阈值却一行心跳都没有（§5.6 确证缺陷复发）");
            if counted >= HEARTBEAT_EVERY * 2 {
                assert!(events.len() >= 2, "枚举量过了两个阈值却只发 1 行: {events:?}");
            }
        } else {
            println!("SKIP：本机目录不足一个阈值（{counted}），analyze 本节未校验");
        }

        // ② appdata：child_dir_sizes → dir_size 那条 du 链（旧形态全程 0 行）
        let sink2 = BeatSink::default();
        appdata(0, &sink2);
        let events2 = sink2.values();
        println!(
            "现算：appdata(0) 发出 {} 行心跳，末行 N={:?}",
            events2.len(),
            events2.last()
        );
        assert!(
            !events2.is_empty(),
            "appdata 全程零心跳（§5.6 确证缺陷复发）—— 真实 AppData 不可能不足 8192 个文件"
        );
        assert!(
            events2.last().copied().unwrap_or(0) >= HEARTBEAT_EVERY,
            "首/末心跳的计数口径异常: {events2:?}"
        );

        // ③ bigfiles：留证对比「事件数 vs 任务数」（旧形态事件数恒 ≤ 任务数）
        let tasks = canonical(&local_str)
            .map(|p| expand_tasks(&p, 2, &BigfilesTrace::default()).len())
            .unwrap_or(0);
        let sink3 = BeatSink::default();
        bigfiles(&[local_str], 200, 300 * 1024 * 1024, &sink3);
        let events3 = sink3.values();
        println!("现算：bigfiles 任务数 {tasks} ⇒ 发出 {} 行心跳（按目录结算后应可远超任务数）", events3.len());
        assert!(!events3.is_empty(), "bigfiles 一行心跳都没发出（ScanBeat 没接进 topk_in）");
    }

    /// N1b-L01 口径钉桩：`dir_size` 报的是**逻辑大小**（名义长度累加），硬链接按路径
    /// 各计一次。这条不是「数对不对」，而是「口径是哪一种」——口径一改，本条立刻红，
    /// 逼改动方同步 `dir_size` 的声明与 `sizes` / `appdata` / `delete` 三处输出说明。
    /// 判红自证：把累加改成按 FileId 去重（或改用实际占用的分配量），整树的 2× 变 1×。
    #[test]
    fn dir_size_口径是逻辑大小_硬链接按路径各计一次() {
        let _sb = sandbox(&format!("dirsize-l01-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        let one = root.join("one");
        let two = root.join("two");
        fs::create_dir_all(&one).unwrap();
        fs::create_dir_all(&two).unwrap();
        let f = one.join("a.bin");
        fs::write(&f, vec![b'x'; 4096]).expect("写沙箱文件");
        fs::hard_link(&f, two.join("a.bin")).expect(
            "口径用例需要能建硬链接的临时盘（NTFS）；样本造不出来即无法判定口径，不许回绿",
        );
        // 单条路径的目录各计一份（排除「按条目数乘常数」这类假象）
        assert_eq!(dir_size(&one, None), 4096, "一条路径只计一份");
        assert_eq!(dir_size(&two, None), 4096, "硬链接的另一端同样只计自己这一份");
        // 同一份数据经两条路径出现在同一棵树里 ⇒ 逻辑大小口径累加两份
        assert_eq!(
            dir_size(&root, None),
            8192,
            "逻辑大小口径：硬链接不做 FileId 去重，按路径各计一次"
        );
    }

    /// N1b-L02 **接线面**：三处「空树/空文件」判定都必须在**文件**分支的大小判定之前
    /// 判重解析点，且命中即按「有内容」处理（不产候选 / 判非空）。
    ///
    /// 为什么只能钉接线：文件型重解析点（云占位符、去重/WOF 条目）无法在 CI 里合成
    /// （要 FSCTL_SET_REPARSE_POINT 或云同步 API），行为面见
    /// `重解析点判据按属性位命中非符号链接的联接点`（同一属性位判据）。
    /// 判红自证：删掉任一处 `if is_reparse(&ent)` / `if is_reparse_target(...)` 块，
    /// 对应段的顺序断言即红（判据消失或被挪到大小判定之后都红）。
    #[test]
    fn 三处空树判定的文件分支都先判重解析点() {
        let prod = include_str!("scan.rs").split("\nmod tests {").next().unwrap_or("");
        // 取「head 之后、tail 之前」那一段（显式生命周期：返回的是 prod 的切片）
        fn seg<'a>(prod: &'a str, head: &str, tail: &str) -> &'a str {
            prod.split(head)
                .nth(1)
                .and_then(|s| s.split(tail).next())
                .unwrap_or("")
        }
        let pos = |h: &str, n: &str| -> Option<usize> { h.find(n) };
        // 本用例自己的源码也是门禁语料（§4.1 假阳性②）：判据 needle 必须动态拼，
        // 否则这一行的字面量会被 check-scan-rule-diff 当成「未留痕的跳过站点」。
        let rep_ent = format!("if {}(&ent) {{", "is_reparse");

        // ① empty() 根层文件分支
        let root_files = seg(prod, "pub fn empty(", "\nfn emit_empty_items");
        assert!(!root_files.is_empty(), "语料段取空了（empty 的边界变了，本用例已失明）");
        let fb1 = pos(root_files, "Ok(t) if t.is_file() =>").expect("empty 的文件分支不见了");
        let in_file1 = &root_files[fb1..];
        let (rep, size) = (
            pos(in_file1, rep_ent.as_str()),
            pos(in_file1, "let keep = match ent.metadata()"),
        );
        assert!(
            matches!((rep, size), (Some(r), Some(s)) if r < s),
            "empty 根层文件分支必须在大小判定前拦住文件型 reparse"
        );
        assert!(
            root_files.contains("acc.note_reparse_skip();"),
            "empty 侧的跳过必须留痕（R1-2）"
        );

        // ② collect_empty_fast 文件分支
        let collect = seg(prod, "fn collect_empty_fast(", "\npub fn prune_tree_effectively_empty");
        assert!(!collect.is_empty(), "语料段取空了（collect_empty_fast 的边界变了）");
        let fb2 = pos(collect, "Ok(t) if t.is_file() =>").expect("collect_empty_fast 的文件分支不见了");
        let in_file2 = &collect[fb2..];
        let (rep2, md2) = (
            pos(in_file2, rep_ent.as_str()),
            pos(in_file2, "if let Ok(m) = ent.metadata()"),
        );
        assert!(
            matches!((rep2, md2), (Some(r), Some(m)) if r < m),
            "collect_empty_fast 必须在文件分支内、大小判定之前拦住文件型 reparse"
        );

        // ③ prune_tree_empty_at 文件分支（删除侧复检）
        let prune = seg(prod, "fn prune_tree_empty_at(", "\npub fn appdata");
        assert!(!prune.is_empty(), "语料段取空了（prune_tree_empty_at 的边界变了）");
        let fb3 = pos(prune, "else if t.is_file() {").expect("prune_tree_empty_at 的文件分支不见了");
        let in_file3 = &prune[fb3..];
        let (rep3, md3) = (
            pos(in_file3, "if is_reparse_target(&ent.path()) {"),
            pos(in_file3, "match ent.metadata()"),
        );
        assert!(
            matches!((rep3, md3), (Some(r), Some(m)) if r < m),
            "prune_tree_empty_at 必须在文件分支内、大小判定之前拦住文件型 reparse"
        );
    }

    /// N1b-L02 **判据面**：重解析点靠属性位判定，不靠 `file_type()`。用 `mklink /J`
    /// 造联接点（不需要管理员）——它既不是符号链接、又能被 `is_reparse` 命中；
    /// 文件型重解析点与它同一属性位，因此同一判据就能覆盖。
    /// 判红自证：把 `is_reparse` 改回 `file_type().is_symlink()`，第二条断言红。
    #[cfg(windows)]
    #[test]
    fn 重解析点判据按属性位命中非符号链接的联接点() {
        use std::process::Command;
        let _sb = sandbox(&format!("reparse-attr-{}", std::process::id()));
        let base = _sb.path().to_path_buf();
        let target = base.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(base.join("plain")).unwrap();
        fs::write(base.join("f.bin"), b"x").unwrap();
        let link = base.join("link");
        // X1-L01：带超时 + 杀整树（夹具命令挂住时不得拖死整轮验收）。
        let mut mk = Command::new("cmd");
        mk.arg("/C").arg("mklink").arg("/J").arg(&link).arg(&target);
        let made = crate::testcmd::run_test_cmd(&mut mk, std::time::Duration::from_secs(10))
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !made {
            eprintln!("SKIP：本环境建不出 junction（受限），判据面未校验");
            return;
        }
        let entries: Vec<fs::DirEntry> = fs::read_dir(&base).unwrap().flatten().collect();
        let link_ent = entries
            .iter()
            .find(|e| e.file_name().to_string_lossy() == "link")
            .expect("联接点条目应出现在枚举结果里");
        // 本仓工具链/系统组合上 `is_symlink()` 可能把 junction 也报成 symlink；
        // 那意味着「只判 symlink」在这台机器上不可复现盲区，本腿按未取证记录，不硬判红。
        if link_ent.file_type().unwrap().is_symlink() {
            println!("SKIP：本工具链把 junction 报成 symlink，旧口径盲区未取证");
        }
        // 判据本体经函数指针取用：`is_reparse(` 的字面调用形态会被
        // check-scan-rule-diff 当成生产侧跳过站点（本文件是它唯一的语料）。
        let judge: fn(&fs::DirEntry) -> bool = is_reparse;
        assert!(judge(link_ent), "属性位判据必须命中联接点");
        for e in &entries {
            let n = e.file_name().to_string_lossy().to_string();
            if n == "link" {
                continue;
            }
            assert!(!judge(e), "普通条目 {n} 被误判成重解析点");
        }
    }

    /// C-5 分析器：扩展名聚合键口径。大写归小写、无扩展名/超长归「(其他)」。
    #[test]
    fn analyze_ext_key_normalizes() {
        assert_eq!(analyze_ext_key("Photo.PNG"), ".png");
        assert_eq!(analyze_ext_key("archive.tar.gz"), ".gz");
        assert_eq!(analyze_ext_key("Makefile"), "(其他)");
        assert_eq!(analyze_ext_key("a.verylongextensionname"), "(其他)");
        assert_eq!(analyze_ext_key(".gitignore"), ".gitignore");
    }

    /// P1-6E④：读不成 UTF-8 的名字必须有归宿，不许静默不进类型排行。
    /// 判红自证：把 `analyze_ext_key_os` 的 `None` 支改成返回空串并在 `ext_note` 里
    /// 跳过空键（等价于旧写法的 `if let Some(..)`），第一条断言即红。
    #[test]
    #[cfg(windows)]
    fn 非unicode名进独立桶而不是丢字节() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        // 0xD800 是前导代理项却没有后继 ⇒ to_str() 必为 None（与 lossy 探针同一份样本形态）
        let weird = OsString::from_wide(&[0xD800, 'x' as u16, '.' as u16, 't' as u16, 'x' as u16]);
        assert_eq!(weird.to_str(), None, "样本必须真的是读不出 UTF-8 的名字");
        assert_eq!(analyze_ext_key_os(weird.as_os_str()), EXT_LOSSY_KEY, "读不出的名字要进独立桶");
        // 可读出的名字必须走原来那份键规则，不许被新门面顺手改写
        assert_eq!(analyze_ext_key_os(std::ffi::OsStr::new("Photo.PNG")), ".png");
        assert_eq!(analyze_ext_key_os(std::ffi::OsStr::new("Makefile")), "(其他)");
    }

    /// P1-6E④ 的**消费面**（N1b-L03：接线判据必须是真实消费，不是源码文本）：
    /// 真跑一层 `analyze`，断言「无扩展名的 Makefile」与「名字读不出 UTF-8 的条目」
    /// 都长成了 kind=ext 行，且字节数与 summary 同源。
    /// 判红自证：把入桶点改回「`to_str()` 取不到就整个跳过」的旧写法，独立桶那一行
    /// 直接消失（`None` ≠ `Some(5)`），本条红。
    #[test]
    #[cfg(windows)]
    fn 分析器入桶_无扩展名与读不出的名字都进排行() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        let _sb = sandbox(&format!("ext-bucket-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        fs::write(root.join("Makefile"), vec![b'm'; 7]).unwrap();
        // 0xD800 是前导代理项却没有后继 ⇒ to_str() 必为 None（字节级拷贝留下的名字）
        let weird = root.join(OsString::from_wide(&[0xD800, 'w' as u16]));
        fs::write(&weird, vec![b'w'; 5]).expect("非良构 UTF-16 的名字应可在临时盘落盘");
        let sink = BeatSink::default();
        analyze(&[root.to_string_lossy().to_string()], &sink);
        let lines = sink.lines();
        let field = |line: &str, key: &str| -> Option<String> {
            let pat = format!("\"{key}\":\"");
            let i = line.find(&pat)? + pat.len();
            let j = i + line[i..].find('"')?;
            Some(line[i..j].to_string())
        };
        let num = |line: &str, key: &str| -> Option<u64> {
            let pat = format!("\"{key}\":");
            let i = line.find(&pat)? + pat.len();
            let digits: String = line[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        };
        let ext_size = |key: &str| -> Option<u64> {
            lines
                .iter()
                .find(|l| {
                    field(l, "kind").as_deref() == Some("ext")
                        && field(l, "ext").as_deref() == Some(key)
                })
                .and_then(|l| num(l, "size"))
        };
        assert_eq!(ext_size("(其他)"), Some(7), "无扩展名的 Makefile 必须进「(其他)」桶");
        assert_eq!(
            ext_size(EXT_LOSSY_KEY),
            Some(5),
            "名字读不出 UTF-8 的条目必须进独立桶，不许被静默跳过"
        );
        let summary = lines
            .iter()
            .find(|l| field(l, "kind").as_deref() == Some("summary"))
            .expect("必须有 summary 行");
        assert_eq!(num(summary, "size"), Some(12), "两笔字节都要进总量（入桶与总量同源）");
    }

    /// P1-6E②③ 的**消费面**（N1b-L03）：不数源码里的 `note_qualified()`，真跑一场
    /// bigfiles，用收尾那句「够格 N 个、另有 M 个未列出」反证「每条候选只记一次账」。
    /// 判红自证：把 `trace.note_qualified()` 从过滤分支里挪走/删掉，告警里的 3 变 6 或
    /// 整句消失；把 `push_topk` 的 cap 判断改错，items 也变。
    #[test]
    fn 大文件够格总数在真实扫描里每条只记一次() {
        let _sb = sandbox(&format!("bigfiles-qualified-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        for (name, size) in [("a.bin", 10usize), ("b.bin", 20), ("c.bin", 30)] {
            fs::write(root.join(name), vec![b'x'; size]).unwrap();
        }
        let sink = TraceProbeSink::default();
        bigfiles(&[root.to_string_lossy().to_string()], 1, 1, &sink);
        assert_eq!(sink.items(), 1, "cap=1 只留最大的那一个");
        let warns = sink.warns();
        assert_eq!(warns.len(), 1, "少发就必须且只必须说一句：{warns:?}");
        assert!(
            warns[0].contains("共 3 个") && warns[0].contains("另有 2 个未列出"),
            "够格总数必须每条候选记一次（重复记会变 6，漏记则没有这句）：{warns:?}"
        );
        assert_eq!(sink.truncated_calls(), 1, "有少发就必须标受限");
        // 剩下的那一半只能钉形态：`rd.flatten()` 与「逐 Result 判定」只在**条目读失败**
        // 时分叉，而 CI 造不出条目级 IO 失败（要 ACL 或拔盘）。数字口径已由上面真跑覆盖。
        let prod = include_str!("scan.rs").split("\nmod tests {").next().unwrap_or("");
        let seg = prod
            .split("fn expand_tasks")
            .nth(1)
            .and_then(|s| s.split("\npub fn bigfiles").next())
            .unwrap_or("");
        assert!(!seg.is_empty(), "语料段取空了（expand_tasks/bigfiles 的相对位置变了，本用例已失明）");
        // 只看代码行：本文件解释「为什么不用 flatten」的注释里带着这个词（§4.1 假阳性②）。
        let code: Vec<&str> = seg.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        assert!(
            !code.join("\n").contains("rd.flatten()"),
            "bigfiles 链上又出现 `rd.flatten()`：条目错误会被折成循环正常结束"
        );
    }

    /// P1-6E③ 的账怎么算：Top-K 是**置换**语义，够格数与实发数的差才是「少报了几个」。
    /// 按「被挤出」计数会把 `1,2,3,4,5 取前 2` 算成 0 个丢失（每次都是新条目赢），
    /// 于是界面显示「共 2 个大文件」而实际有 5 个。
    /// 判红自证：把 `unlisted` 改成用 `dropped` 计数（或 `saturating_sub` 换成裸减），本条红。
    #[test]
    fn 大文件少发的条数按够格总数现算() {
        let t = BigfilesTrace::default();
        assert_eq!(t.unlisted(0), 0, "一条都没够格 ⇒ 没有少发，不得谎报受限");
        for i in 1..=5u64 {
            for _ in 0..i {
                t.note_qualified();
            }
        }
        assert_eq!(t.unlisted(2), 13, "够格 15 条、实发 2 条 ⇒ 少发 13");
        assert_eq!(t.unlisted(99), 0, "实发不可能多于够格，差值必须夹到 0");
        let (lines, limited) = t.finish_lines(2);
        assert!(limited, "有少发就必须标受限（调用方据此发 truncated）");
        assert_eq!(lines.len(), 1, "干净场景只有那一句：{lines:?}");
        assert!(lines[0].contains("15 个") && lines[0].contains("另有 13 个未列出"), "数字要能对上账：{lines:?}");

        // 条目/目录读失败各加一句，且不影响「受限」判定
        let t2 = BigfilesTrace::default();
        t2.note_entry_error();
        t2.note_dir_unreadable();
        let (lines2, limited2) = t2.finish_lines(7);
        assert!(!limited2, "没有少发就不算受限");
        assert_eq!(lines2.len(), 2, "两类留痕各一句：{lines2:?}");
        assert!(lines2[0].contains("1 个条目读不到") && lines2[1].contains("1 个目录读不到"));
    }

    /// P1-6E②③：bigfiles 的四种收场必须互不相同 —— 「扫完了没有大文件」「只给前 N 个」
    /// 「根读不到」「一个根都没给」，旧实现后两种只留一条静默链（连 `progress(100)` 都不发）。
    /// 判红自证：删掉收尾的 `sink.truncated()` ⇒ 第二段红；删掉空根早退分支的
    /// `progress(sink, 100)` ⇒ 第四段红；把 `dir_errors` 那句 warn 去掉 ⇒ 第三段红。
    #[test]
    fn 大文件扫描三态留痕与终值信号() {
        let _sb = sandbox(&format!("bigfiles-trace-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        fs::create_dir_all(&root).unwrap();
        // 5 个够格文件（min_size=1、创建时间就是现在 ⇒ 必过今年门槛）
        for i in 1..=5u64 {
            fs::write(root.join(format!("f{i}.bin")), vec![b'x'; i as usize * 8]).unwrap();
        }
        let dir = root.to_string_lossy().to_string();

        // ① 成功态：cap 足够大 ⇒ 无 warn、无 truncated、5 条实发 + 终值 progress
        let ok = TraceProbeSink::default();
        bigfiles(&[dir.clone()], 200, 1, &ok);
        assert_eq!(ok.items(), 5, "5 个够格文件应全部列出");
        assert_eq!(ok.truncated_calls(), 0, "没少发就不许标受限");
        assert!(ok.warns().is_empty(), "成功态不该有话：{:?}", ok.warns());
        assert_eq!(ok.progress(), Some(100), "终值进度必须发");

        // ② 部分失败态：cap=2 ⇒ 少发 3 个，必须 truncated + 点名数字
        let part = TraceProbeSink::default();
        bigfiles(&[dir.clone()], 2, 1, &part);
        assert_eq!(part.items(), 2, "只留最大的 2 个");
        assert_eq!(part.truncated_calls(), 1, "受限必须翻成 truncated 回执");
        assert!(
            part.warns().iter().any(|w| w.contains("另有 3 个未列出")),
            "告警要给出少发数字：{:?}",
            part.warns()
        );

        // ③ 读不到态：根不存在 ⇒ 0 条，但必须点名「目录读不到」并有终值，
        //    不能与「这个根确实没有大文件」同形
        let bad = TraceProbeSink::default();
        bigfiles(&[root.join("no-such-dir").to_string_lossy().to_string()], 200, 1, &bad);
        assert_eq!(bad.items(), 0);
        assert!(
            bad.warns().iter().any(|w| w.contains("个目录读不到")),
            "根读不到必须留痕，否则与「确实没有大文件」同形：{:?}",
            bad.warns()
        );
        assert_eq!(bad.progress(), Some(100), "读不到也要发终值进度，调用方才知道这一场结束了");

        // ④ 空输入态：一个根都没给 ⇒ 早退分支同样必须留痕 + 发终值（旧写法直接 return）
        let none = TraceProbeSink::default();
        bigfiles(&[], 200, 1, &none);
        assert_eq!(none.items(), 0);
        assert_eq!(none.warns().len(), 1, "空根要留 exactly 一句：{:?}", none.warns());
        assert!(none.warns()[0].contains("没有收到任何扫描根"), "要说清是「没给根」：{:?}", none.warns());
        assert_eq!(none.progress(), Some(100), "早退分支缺终值进度 ⇒ 调用方永远等在「扫描中」");

        let _ = fs::remove_dir_all(&root);
    }

    /// 只记录「回执元数据」的探针 sink：条目数、warn 文本、truncated 次数、末次进度。
    #[derive(Default)]
    pub(crate) struct TraceProbeSink {
        n_items: AtomicU64,
        warns: Mutex<Vec<String>>,
        trunc: AtomicU64,
        progress_calls: AtomicU64,
        last_progress: AtomicU64,
    }
    impl Sink for TraceProbeSink {
        fn item(&self, _p: &Path, _line: &str) {
            self.n_items.fetch_add(1, Ordering::Relaxed);
        }
        fn progress(&self, n: u64) {
            self.progress_calls.fetch_add(1, Ordering::Relaxed);
            self.last_progress.store(n, Ordering::Relaxed);
        }
        fn scanned(&self, _n: u64) {}
        fn warn(&self, msg: &str) {
            self.warns.lock().unwrap_or_else(|e| e.into_inner()).push(msg.to_string());
        }
        fn truncated(&self) {
            self.trunc.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl TraceProbeSink {
        pub(crate) fn items(&self) -> u64 { self.n_items.load(Ordering::Relaxed) }
        pub(crate) fn warns(&self) -> Vec<String> {
            self.warns.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
        fn truncated_calls(&self) -> u64 { self.trunc.load(Ordering::Relaxed) }
        /// 末次进度取值；`None` = 这一场**根本没发过**终值信号（与「发了但没到 100」是两件事）
        fn progress(&self) -> Option<u64> {
            if self.progress_calls.load(Ordering::Relaxed) == 0 {
                return None;
            }
            Some(self.last_progress.load(Ordering::Relaxed))
        }
    }


    /// M6 时间维度：边界必须说清「正好 7 天」落在哪一桶，且取不到 mtime 要单独成桶
    /// ——否则「各桶相加 = 总量」这条不变量会在时间读取失败的文件上漏字节。
    #[test]
    fn 时间桶边界与未知时间单独成桶() {
        const DAY: u64 = 86_400_000;
        let now = 1_700_000_000_000u64;
        assert_eq!(analyze_time_bucket(Some(now), now), 0, "刚改过 = 七天内");
        assert_eq!(analyze_time_bucket(Some(now - 7 * DAY), now), 0, "正好 7 天算七天内");
        assert_eq!(analyze_time_bucket(Some(now - 7 * DAY - 1), now), 1, "超出 7 天一天进下一桶");
        assert_eq!(analyze_time_bucket(Some(now - 30 * DAY), now), 1);
        assert_eq!(analyze_time_bucket(Some(now - 90 * DAY), now), 2);
        assert_eq!(analyze_time_bucket(Some(now - 365 * DAY), now), 3);
        assert_eq!(analyze_time_bucket(Some(now - 366 * DAY), now), 4, "更早");
        // mtime 在未来 / 时钟回拨 ⇒ 按"刚改过"，绝不给负数（saturating_sub）
        assert_eq!(analyze_time_bucket(Some(now + 9 * DAY), now), 0);
        assert_eq!(analyze_time_bucket(None, now), TIME_BUCKETS - 1, "取不到 mtime 单独成桶");
        assert_eq!(TIME_BUCKET_LABELS.len(), TIME_BUCKETS, "标签表与桶数必须一一对应");
    }

    /// 记录型 Sink：数调用次数；`watch` 带着 `ScanCtx` 的同一份 Arc，
    /// 用来在回调发生的那一刻探一次 `files` 锁的状态（v2-M3 的断言点）。
    struct RecSink {
        ctx: Arc<ScanCtx>,
        items: AtomicUsize,
        warns: AtomicUsize,
        scanned: AtomicUsize,
        truncated: AtomicBool,
        /// 回调总次数 与 「回调进来看见 files 锁空闲」的次数：两者相等才证明 v2-M3 成立
        probes: AtomicUsize,
        lock_free_in_callback: AtomicUsize,
    }

    impl RecSink {
        fn new(ctx: Arc<ScanCtx>) -> Self {
            Self {
                ctx,
                items: AtomicUsize::new(0),
                warns: AtomicUsize::new(0),
                scanned: AtomicUsize::new(0),
                truncated: AtomicBool::new(false),
                probes: AtomicUsize::new(0),
                lock_free_in_callback: AtomicUsize::new(0),
            }
        }
        fn probe(&self) {
            self.probes.fetch_add(1, Ordering::Relaxed);
            if self.ctx.try_lock_files_free() {
                self.lock_free_in_callback.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    impl Sink for RecSink {
        fn item(&self, _path: &Path, _line: &str) {
            self.probe();
            self.items.fetch_add(1, Ordering::Relaxed);
        }
        fn progress(&self, _n: u64) {
            self.probe();
        }
        fn scanned(&self, _n: u64) {
            self.probe();
            self.scanned.fetch_add(1, Ordering::Relaxed);
        }
        fn warn(&self, _msg: &str) {
            self.probe();
            self.warns.fetch_add(1, Ordering::Relaxed);
        }
        fn truncated(&self) {
            self.probe();
            self.truncated.store(true, Ordering::Relaxed);
        }
    }

    fn f(p: &str, sz: u64) -> ScannedFile {
        // mtime 固定 None：这几个用例只钉「入桶/上限/回调位置」，不钉排序（排序见
        // `枚举mtime与stat同值且重复组输出逐字节一致`）
        (PathBuf::from(p), sz, None)
    }

    /// 审查 v2-M1：多根必须**累积**。原实现在 `walk()` 里各建一个 Vec 并整体赋值交回，
    /// 于是「下载/桌面/文档/图片」四个根只剩最后一个 —— 前三个根的重复永远查不出来，
    /// 却仍走满进度条报 `success:true`（把「没扫」伪装成「没有」）。
    #[test]
    fn scan_ctx_accumulates_entries_from_every_root() {
        let ctx = Arc::new(ScanCtx::new());
        let sink = RecSink::new(Arc::clone(&ctx));
        for root in ["a/1.txt", "b/2.txt", "c/3.txt", "d/4.txt"] {
            ctx.add_batch(vec![f(root, 10)], &sink); // 一根一批
        }
        let all = ctx.finish(&sink);
        assert_eq!(all.len(), 4, "四个根都要留下结果");
        for root in ["a/1.txt", "b/2.txt", "c/3.txt", "d/4.txt"] {
            assert!(
                all.iter().any(|(p, _, _)| p == Path::new(root)),
                "根 {root} 的结果被后续根覆盖了"
            );
        }
        assert!(!sink.truncated.load(Ordering::Relaxed), "没到上限就不该报截断");
        assert_eq!(sink.warns.load(Ordering::Relaxed), 0);
    }

    /// 审查 v2-M2：上限是「一次扫描」的全局口径。per-root 上限在修好 M1 之后
    /// 会把内存预算变成 根数 × 上限，所以多根共用同一个计数器才是对的。
    /// 同时钉住「只告警一次 + 置位后不再收」，避免刷屏把真实故障淹掉。
    #[test]
    fn scan_ctx_cap_is_global_and_warns_once() {
        let ctx = Arc::new(ScanCtx::with_cap(5));
        let sink = RecSink::new(Arc::clone(&ctx));
        assert_eq!(ctx.add_batch(vec![f("r1/a", 1), f("r1/b", 2)], &sink), 2);
        assert_eq!(ctx.add_batch(vec![f("r2/a", 1), f("r2/b", 2)], &sink), 2);
        // 第三根：只剩 1 个名额，另两条必须被丢掉并置位 truncated
        assert_eq!(
            ctx.add_batch(vec![f("r3/a", 1), f("r3/b", 2)], &sink),
            1,
            "超出全局上限的部分不该被收下"
        );
        let all = ctx.finish(&sink);
        assert_eq!(all.len(), 5, "驻留条目数必须等于全局上限");
        assert!(sink.truncated.load(Ordering::Relaxed), "上限满后要显式报截断");
        assert_eq!(sink.warns.load(Ordering::Relaxed), 1, "截断只告警一次");
        // 置位后 continued 深入已无意义：stopped 是真的
        assert!(ctx.stopped());
    }

    /// 审查 v2-M3：`Sink` 回调不得留在 `files` 临界区里。
    /// Tauri 侧的 `scanned`/`warn` 内部要拿窗口锁并 `emit`：留在锁内 ⇒ rayon 各线程
    /// 在 `files` 上等一次跨线程 IPC（并行被串回去），且 emit 里任何 panic 会把 `files`
    /// 判中毒、整次扫描失败。这里让 sink 在每次回调里探测锁是否为空闲。
    #[test]
    fn scan_ctx_callbacks_run_outside_the_files_lock() {
        let ctx = Arc::new(ScanCtx::with_cap(3));
        let sink = RecSink::new(Arc::clone(&ctx));
        // 一批正常入桶 + 一批触顶（触顶才会 warn）
        ctx.add_batch(vec![f("a", 1), f("b", 2)], &sink);
        ctx.add_batch(vec![f("c", 3), f("d", 4)], &sink);
        assert!(sink.warns.load(Ordering::Relaxed) > 0, "触顶要告警（才谈得上回调位置）");
        assert!(
            sink.probes.load(Ordering::Relaxed) > 0,
            "确有回调发生（HEARTBEAT_EVERY 之下的批次不产生 scanned 回调，故这里看 probes）"
        );
        assert_eq!(
            sink.probes.load(Ordering::Relaxed),
            sink.lock_free_in_callback.load(Ordering::Relaxed),
            "有回调发生在 files 锁内（v2-M3 回归）"
        );

        // 再单独走一遍**心跳**回调路径（`bump_scanned` 只在跨过 HEARTBEAT_EVERY 时才 emit）：
        // 报告点名的正是这条 —— 它在锁内被调用过。
        let ctx2 = Arc::new(ScanCtx::with_cap(HEARTBEAT_EVERY as usize * 4));
        let sink2 = RecSink::new(Arc::clone(&ctx2));
        let batch: Vec<ScannedFile> =
            (0..HEARTBEAT_EVERY as usize).map(|i| f(&format!("x{i}"), 1)).collect();
        ctx2.add_batch(batch, &sink2);
        assert_eq!(sink2.scanned.load(Ordering::Relaxed), 1, "跨过心跳阈值要 emit 一次");
        assert_eq!(
            sink2.probes.load(Ordering::Relaxed),
            sink2.lock_free_in_callback.load(Ordering::Relaxed),
            "心跳回调落在 files 锁内（v2-M3 回归）"
        );
    }

    /// 锁中毒不许 panic（审查 v2-L11 在扫描侧的那一处）：中毒后要照取结果，
    /// 而不是把整次扫描判死 —— 结果本该部分可用。
    #[test]
    fn scan_ctx_survives_poisoned_lock() {
        let ctx = Arc::new(ScanCtx::with_cap(10));
        let sink = RecSink::new(Arc::clone(&ctx));
        ctx.add_batch(vec![f("a", 1)], &sink);
        {
            // 在别的线程里 panic 一次，把 Mutex 判中毒（正是 emit 里炸掉的等价形态）
            let doomed = Arc::clone(&ctx);
            let h = std::thread::spawn(move || {
                let _g = doomed.files.lock().unwrap_or_else(|e| e.into_inner());
                panic!("模拟 emit 内部 panic");
            });
            assert!(h.join().is_err());
        }
        // 中毒之后照样收条目、照样取结果，不 panic
        assert_eq!(ctx.add_batch(vec![f("b", 2)], &sink), 1);
        let all = ctx.finish(&sink);
        assert_eq!(all.len(), 2, "锁中毒不该丢掉已有结果");
    }

    /// 审查 v2-M2：空目录折叠去掉「父也在集合里」的条目，nested = 被连带删掉的子空目录数。
    /// 这里同时和**旧口径**（对每个目录全表 `starts_with`）逐条对拍，保证只是把
    /// O(n²) 换成「向上找代表 + 路径压缩」，语义一字未动。
    #[test]
    fn fold_empty_dirs_matches_legacy_semantics() {
        let dirs: Vec<PathBuf> = [
            r"C:\a",
            r"C:\a\b",
            r"C:\a\b\c",
            r"C:\a\d",
            r"C:\ee",
            r"C:\a2", // 名字前缀相似但不是子孙 —— 旧实现用 starts_with(路径) 而非字符串前缀
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        let folded = fold_empty_dirs(&dirs);
        let legacy: Vec<(PathBuf, usize)> = {
            let set: HashSet<PathBuf> = dirs.iter().cloned().collect();
            dirs.iter()
                .filter(|d| !d.parent().map(|p| set.contains(p)).unwrap_or(false))
                .map(|d| (d.clone(), dirs.iter().filter(|x| *x != d && x.starts_with(d)).count()))
                .collect()
        };
        assert_eq!(folded.len(), 3, "只剩最外层：C:\\a、C:\\ee、C:\\a2");
        assert_eq!(
            folded.into_iter().collect::<HashSet<_>>(),
            legacy.into_iter().collect::<HashSet<_>>(),
            "折叠结果与旧口径不一致"
        );
        let nested_of = |t: &str| -> usize {
            let want = PathBuf::from(t);
            *fold_empty_dirs(&dirs)
                .iter()
                .find(|(p, _)| p == &want)
                .map(|(_, n)| n)
                .unwrap()
        };
        assert_eq!(nested_of(r"C:\a"), 3, "a 下连带 b、b\\c、d 三个空目录");
        assert_eq!(nested_of(r"C:\ee"), 0);
        assert_eq!(nested_of(r"C:\a2"), 0);
    }

    /// 折叠的另一个口径细节：孤儿子孙（父目录因不可读/被忽略而没进集合）自己成为代表。
    /// 旧实现靠 `starts_with` 全表扫描也会这样，钉住别在改写时漂掉。
    #[test]
    fn fold_empty_dirs_keeps_orphans_as_their_own_representative() {
        let dirs: Vec<PathBuf> = [r"C:\x\y\z", r"C:\x\y"].iter().map(PathBuf::from).collect();
        let folded = fold_empty_dirs(&dirs);
        assert_eq!(folded.len(), 1, "只有最外层 C:\\x\\y 出结果");
        assert_eq!(folded[0].0, PathBuf::from(r"C:\x\y"));
        assert_eq!(folded[0].1, 1);
    }

    /// 删除侧复检（P1：折叠父目录预检恒跳的修复）：`prune_tree_effectively_empty`
    /// 必须放行「只有空子目录」的折叠父目录，并把任何一种实际内容判成非空。
    /// 两条方向都要点名抓手（正向放行 + 反向拦截），否则「恒 false」也能骗过一条断言。
    #[test]
    fn prune_tree_effectively_empty_allows_only_empty_trees() {
        let _g = empty_list_guard();
        let _sb = sandbox(&format!("prune-empty-{}", std::process::id()));
        let base = _sb.path().to_path_buf();
        fs::create_dir_all(base.join("a")).unwrap();
        fs::create_dir_all(base.join("b").join("c")).unwrap();
        // 只有空子目录 ⇒ 整体为空（折叠父目录的正常形态，必须放行）
        assert!(
            prune_tree_effectively_empty(&base),
            "只有空子目录的折叠父目录被判非空 = 默认勾选的删除仍会恒跳",
        );
        // 放一个非空文件 ⇒ 立刻判非空
        fs::write(base.join("b").join("notempty.txt"), b"x").unwrap();
        assert!(!prune_tree_effectively_empty(&base), "任何文件都该阻止判空");
        fs::remove_file(base.join("b").join("notempty.txt")).unwrap();
        // 新增的「太新」0 字节文件也阻止判空（与扫描侧同一条时效判据）
        fs::write(base.join("fresh-empty.txt"), b"").unwrap();
        assert!(
            !prune_tree_effectively_empty(&base),
            "刚创建的 0 字节文件不算空（创建不满 14 天），必须阻止判空",
        );
        let _ = fs::remove_dir_all(&base);
    }

    /// 审查 v2-M2：`empty` 链的上限同样是全局口径，并且要接 `truncated`
    /// （原实现既不设上限也不报截断，一次「空文件夹」扫描可无界驻留 PathBuf）。
    #[test]
    fn empty_accum_caps_globally_and_reports_truncation() {
        let ctx = Arc::new(ScanCtx::with_cap(4));
        let sink = RecSink::new(ctx);
        let acc = EmptyAccum::with_cap(3);
        assert!(acc.room(&sink));
        assert!(acc.room(&sink));
        assert!(acc.room(&sink));
        assert!(!acc.room(&sink), "到上限后不再收条目");
        assert!(acc.stopped(), "满了要置位 truncated");
        assert!(!acc.room(&sink), "已截断后直接拒绝，不再刷告警");
        assert_eq!(sink.warns.load(Ordering::Relaxed), 1, "截断只告警一次");
    }

    /// 2026-09-28 五轮拍板：空文件/空目录只收创建满 14 天的条目（EMPTY_MIN_AGE，
    /// 3 天 → 7 天 → 30 天 → 14 天）。
    /// 在用应用常用 0 字节标记文件（.lock/.sentinel）表达「活着」，全是刚建的；
    /// 全量算成可删候选就是「Trim 扫出 10 万项、HiBit 同场景只报 4454 项」的根因。
    /// 「空文件夹」= 树内只含（满 14 天的）0 字节文件与空子目录；太新的空目录/
    /// 0 字节文件都要阻断父目录折叠（老父不能连带删掉刚建的新条目）。
    #[cfg(windows)]
    #[test]
    fn empty_scan_only_reports_items_created_before_min_age() {
        let _g = empty_list_guard();
        struct CollectSink(std::sync::Mutex<Vec<String>>);
        impl Sink for CollectSink {
            fn item(&self, p: &Path, _line: &str) {
                self.0
                    .lock()
                    .unwrap()
                    .push(p.to_string_lossy().to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }

        // 根不能放 %TEMP%（在 %USERPROFILE% 子树内，会被六轮拍板的用户目录排除滤掉）；
        // 用 CARGO_MANIFEST_DIR/target 下（仓库工作区，userprofile 之外）。
        // B-01 ③：清理改由 Drop 守卫兜底 —— 断言失败 / panic / 早退都会带走目录。
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("test-empty-age-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _clean = Clean(base.clone());
        fs::create_dir_all(base.join("has_old_file")).unwrap();
        fs::create_dir_all(base.join("has_fresh_file")).unwrap();
        fs::create_dir_all(base.join("old_empty_dir")).unwrap();
        fs::create_dir_all(base.join("old_nest").join("fresh_sub")).unwrap();
        fs::write(base.join("has_old_file").join("stale.txt"), b"").unwrap();
        fs::write(base.join("has_fresh_file").join("marker.lock"), b"").unwrap();
        // 锚点：15 天前（> 14 天下限）。八轮口径要求「本年内创建」，1 月 1-14 日运行时
        // 15 天前落在去年——此时所有条目都该被过滤（规则本身正确），断言自适应。
        set_creation_time_days_ago(&base.join("has_old_file").join("stale.txt"), 15);
        set_creation_time_days_ago(&base.join("has_old_file"), 15);
        set_creation_time_days_ago(&base.join("old_empty_dir"), 15);
        set_creation_time_days_ago(&base.join("old_nest"), 15);
        let now_days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            / 86_400;
        let expect_results = civil_year(now_days) == civil_year(now_days - 15);

        let sink = CollectSink(std::sync::Mutex::new(Vec::new()));
        empty(&[base.to_string_lossy().to_string()], &sink);
        let got = sink.0.into_inner().unwrap();

        if !expect_results {
            // 一月上旬运行：15 天前落去年，「今年内」过滤应清空全部候选
            assert!(got.is_empty(), "跨年窗口内不应有任何候选: {got:?}");
            let _ = fs::remove_dir_all(&base);
            return;
        }

        let files: Vec<&String> = got.iter().filter(|s| s.ends_with(".txt")).collect();
        assert_eq!(files.len(), 1, "只应报 1 个空文件（创建满 14 天的）：{got:?}");
        assert!(files[0].contains("stale.txt"));
        assert!(
            !got.iter().any(|s| s.contains("marker.lock")),
            "创建不满 14 天的 0 字节标记文件不得进候选"
        );
        // 五轮口径：has_old_file 树内只有（满 14 天的）stale.txt → 也算空目录
        assert!(
            got.iter().any(|s| s.ends_with("old_empty_dir")),
            "创建满 14 天的空目录应报出：{got:?}"
        );
        assert!(
            got.iter().any(|s| s.ends_with("has_old_file")),
            "树内只含满龄 0 字节文件的目录应判为空目录：{got:?}"
        );
        assert!(
            !got.iter().any(|s| s.contains("fresh_sub")),
            "太新空目录自身不得报出"
        );
        assert!(
            !got.iter().any(|s| s.ends_with("old_nest")),
            "太新空目录应阻断父目录折叠（old_nest 不算可删空目录）"
        );
        assert!(
            !got.iter().any(|s| s.ends_with("has_fresh_file")),
            "树内含太新 0 字节标记的目录不得判空（活跃标记保护）"
        );
    }

    /// N1b-M10（P1-06）+ N1b-M11（P1-07）回归钉。三场景必须挤在**一个**用例里：
    /// DATA_ROOTS 是进程级 OnceLock（set_data_roots 只认首次调用，同约束见 util.rs
    /// data_roots_tests 的注释），拆开会让场景间读到彼此的名单状态。配置根对经
    /// util::sandbox 守卫建点（check-test-sandbox 门禁口径），tag 刻意取 "roots-test"
    /// 使沙箱与 data_roots_tests 的根对**同一路径** —— 全量并行跑时谁先 set 都指向
    /// 同一对路径，两边的路径断言互不破坏；名单操作点一律取 `list_file_path` 给出的
    /// 落点，不假设根是谁注入的。极端并行情形（本用例写损坏名单与
    /// data_roots_tests 的写名单窗口重叠）实际不可达：对方用例全程毫秒级，本用例
    /// 首次扫描前已过数十毫秒。
    ///
    /// 判红自证：
    ///   · 摘掉 load_empty_ignore 的 NotFound 分支 ⇒ 场景①的「不告警 + 有候选」红
    ///     （empty() 整轮早退，N1b-M10）；
    ///   · 摘掉根层分支的 created_in_current_year ⇒ 场景①的「400 天前根层文件不进
    ///     候选」红（N1b-M11）；
    ///   · 场景②钉损坏名单的 fail-closed 语义与如实文案（N1b-L08）。
    #[test]
    fn empty_ignore缺失按空名单损坏则显式终止根层年份闸齐平() {
        let _g = empty_list_guard();
        struct Collect {
            items: Mutex<Vec<String>>,
            progress: Mutex<Vec<u64>>,
            warns: Mutex<Vec<String>>,
        }
        impl Sink for Collect {
            fn item(&self, p: &Path, _line: &str) {
                self.items.lock().unwrap().push(p.to_string_lossy().to_string());
            }
            fn progress(&self, n: u64) {
                self.progress.lock().unwrap().push(n);
            }
            fn scanned(&self, _n: u64) {}
            fn warn(&self, m: &str) {
                self.warns.lock().unwrap().push(m.to_string());
            }
        }

        // 配置根对（名单落点）：建点走 util::sandbox 守卫（check-test-sandbox 门禁
        // 禁止 temp_dir() 下手拼 trim- 建点）。tag 刻意取 "roots-test"，使沙箱路径与
        // util.rs data_roots_tests 的根对**同一路径**：DATA_ROOTS 是进程级 OnceLock
        //（set_data_roots 只认首次调用），全量并行跑时谁先 set 都指向同一对路径，
        // 两边用例的路径断言互不破坏（tag 换名会让后 set 的一方读到对方的根而判红）。
        // 名单操作点一律取 list_file_path 给出的落点，不假设根是谁注入的。
        let roots = sandbox("roots-test");
        crate::util::set_data_roots(roots.join("cur"), roots.join("old"));
        let land = crate::util::list_file_path("empty-ignore.txt").expect("数据根已注入");
        let _ = fs::remove_file(&land); // 场景①③前置：名单缺失（常态，非故障）

        // 扫描沙箱：CARGO_MANIFEST_DIR/target 下（userprofile 之外），同
        // empty_scan_only_reports_items_created_before_min_age 的姿势，Drop 兜底清理。
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("test-empty-ignore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _clean = Clean(base.clone());
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("root_stale.txt"), b"").unwrap();
        fs::write(base.join("root_ancient.txt"), b"").unwrap();
        fs::write(base.join("sub").join("in_year.txt"), b"").unwrap();
        // 锚点：15 天前（> 14 天下限）与 400 天前（必落往年）。1 月 1-14 日运行时
        // 15 天前落去年 —— 「本年内」闸把 15 天样本也滤掉（规则本身正确），断言自适应。
        set_creation_time_days_ago(&base.join("root_stale.txt"), 15);
        set_creation_time_days_ago(&base.join("root_ancient.txt"), 400);
        set_creation_time_days_ago(&base.join("sub").join("in_year.txt"), 15);
        let now_days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            / 86_400;
        let in_year_window = civil_year(now_days) == civil_year(now_days - 15);

        // —— 场景①③：名单缺失 ⇒ 照常扫描且进度闭合；根层年份闸与三处共用口径齐平 ——
        let s1 = Collect {
            items: Mutex::new(Vec::new()),
            progress: Mutex::new(Vec::new()),
            warns: Mutex::new(Vec::new()),
        };
        empty(&[base.to_string_lossy().to_string()], &s1);
        let items1 = s1.items.into_inner().unwrap();
        let warns1 = s1.warns.into_inner().unwrap();
        assert!(
            s1.progress.into_inner().unwrap().contains(&100),
            "名单缺失是常态而非故障，empty() 必须跑完并闭合进度（N1b-M10）"
        );
        assert!(
            warns1.is_empty(),
            "名单缺失按空名单放行不得告警，否则干净安装每次扫描都报警（N1b-M10）: {warns1:?}"
        );
        if in_year_window {
            assert!(
                items1.iter().any(|s| s.ends_with("root_stale.txt")),
                "满足 14 天+本年的根层 0 字节文件应进候选: {items1:?}"
            );
            assert!(
                items1.iter().any(|s| s.ends_with("in_year.txt")),
                "子目录同口径 0 字节文件应进候选（扫描链路健康对照）: {items1:?}"
            );
        } else {
            assert!(
                items1.is_empty(),
                "跨年窗口内 15 天/400 天样本都该被年份闸滤掉: {items1:?}"
            );
        }
        assert!(
            !items1.iter().any(|s| s.ends_with("root_ancient.txt")),
            "400 天前（必落往年）的根层 0 字节文件不得进候选（N1b-M11）: {items1:?}"
        );

        // —— 场景②：名单损坏（非 NotFound）⇒ 显式终止 + 文案如实 + 零候选 ——
        // 损坏名单残留会毒化同进程后续所有 empty() 用例（fail-closed 整轮早退）：
        // 名单在 roots 沙箱内，Sandbox 的 Drop 在断言失败 / panic 路径同样整树删净。
        fs::create_dir_all(land.parent().unwrap()).unwrap();
        fs::write(&land, [0xFFu8, 0xFE, 0x00]).unwrap();
        let s2 = Collect {
            items: Mutex::new(Vec::new()),
            progress: Mutex::new(Vec::new()),
            warns: Mutex::new(Vec::new()),
        };
        empty(&[base.to_string_lossy().to_string()], &s2);
        let warns2 = s2.warns.into_inner().unwrap();
        assert!(
            s2.progress.into_inner().unwrap().contains(&100),
            "损坏名单必须显式终止并闭合进度，不得静默早退（N1b-M10）"
        );
        assert!(
            warns2.iter().any(|w| w.contains("本轮不执行扫描")),
            "损坏名单的告警必须如实写「本轮不执行扫描」: {warns2:?}"
        );
        assert!(
            !warns2.iter().any(|w| w.contains("停用处理")),
            "旧文案「按名单停用处理」与整轮终止行为相反（N1b-M10）: {warns2:?}"
        );
        assert!(
            s2.items.into_inner().unwrap().is_empty(),
            "fail-closed：损坏名单不得当空名单继续扫（N1b-L08）"
        );
    }

    /// 测试沙箱里写一个文件并把 mtime 钉到 `UNIX_EPOCH + secs`（可选亚秒）。
    /// 用 `File::set_modified`（std 自带，不引测试依赖），与 `duplicates_artifact.rs` 同姿势。
    fn mk_mtime(dir: &Path, name: &str, size: u64, secs: u64, nanos: u32) {
        use std::io::Write;
        let p = dir.join(name);
        let mut f = fs::File::create(&p).expect("建样本失败");
        f.write_all(&vec![b'x'; size as usize]).expect("写样本失败");
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::new(secs, nanos))
            .expect("设 mtime 失败");
    }

    /// 从 `@@ITEM@@` 行里取一个**短 ASCII 字段**（group/role/match/type 都是），
    /// 路径一律用 `Sink::item` 交出的原生真身，不解析行内 lossy 串（审查 v2-M5 口径）。
    fn row_field(line: &str, key: &str) -> String {
        let pat = format!("\"{key}\":\"");
        match line.find(&pat) {
            Some(i) => line[i + pat.len()..]
                .split('"')
                .next()
                .unwrap_or("")
                .to_string(),
            None => String::new(),
        }
    }

    /// 性能修复 P1-①（重复组的 mtime 从「出口逐成员补 stat」换成「枚举期随条目带出」）
    /// 的等价性对拍。**沙箱**：`std::env::temp_dir()` + 进程 id 唯一命名，跑完自删，
    /// 含子目录（sub1/sub2）与 14 个文件，刻意覆盖三种形态：
    ///   · 跨目录、mtime 各不相同的组（排序与入参无关 ⇒ 能和旧判据逐条对拍）；
    ///   · 同目录、mtime **精确并列**的组（并列靠稳定排序 ⇒ 必须仍按入参序）；
    ///   · 同目录、**同一秒内差 100ns** 的组（若键被截断到秒就会翻序 ⇒ 钉住精度）。
    ///
    /// 判据四层，缺一层都算没证到：
    ///   ① 同值前提：同一条目 `ent.metadata().modified()` == `fs::metadata(p).modified()`；
    ///   ② 整表键序：对**同一入参序列**，缓存键序 == 旧的补 stat 键序
    ///      （整表一致 ⇒ 任意子集（= 每个重复组）的相对序也一致）；
    ///   ③ 端到端：`duplicates()` 实跑出来的每个组，其行序 == 用**旧判据**
    ///      `order_group_by_mtime`（补 stat）重放的行序，逐条路径比对；
    ///   ④ 跨次稳定：同一棵树连跑两遍，`@@ITEM@@` 行序列**逐字节**相同
    ///      （并行枚举 + HashMap 分组不得把随机性带进输出）。
    /// 另加正向对照：②的入参里必须真有「同秒不同亚秒」与「精确并列」两对，
    /// 否则 ①② 在只有一种形态时也能绿（本机文件系统把亚秒抹平则如实打印未判定）。
    #[test]
    fn 枚举mtime与stat同值且重复组输出逐字节一致() {
        let _sb = sandbox(&format!("perf-mtime-{}", std::process::id()));
        let base = _sb.path().to_path_buf();
        fs::create_dir_all(base.join("sub1")).expect("建 sub1 失败");
        fs::create_dir_all(base.join("sub2")).expect("建 sub2 失败");
        // 根层：同名不同名都要有，且每个 size 桶恰好只含一对（内容全 'x' ⇒ 同 size 即同内容）
        mk_mtime(&base, "c.dat", 5, 9_000, 0); // 内容组（artifact）
        mk_mtime(&base, "c (1).dat", 5, 10_000, 0);
        mk_mtime(&base, "sub1/a.bin", 8, 1_000, 0); // 同名组
        mk_mtime(&base, "sub2/a.bin", 8, 2_000, 0);
        mk_mtime(&base, "sub1/b.bin", 6, 3_000, 0);
        mk_mtime(&base, "sub2/b.bin", 6, 4_000, 0);
        mk_mtime(&base, "sub1/same.dat", 3, 5_000, 0);
        mk_mtime(&base, "sub2/same.dat", 3, 6_000, 0);
        mk_mtime(&base, "sub1/e.bin", 2, 7_000, 0);
        mk_mtime(&base, "sub2/e.bin", 2, 8_000, 0);
        // 同目录、同一秒、差 100ns（亚秒精度对照）
        mk_mtime(&base, "sub1/p.bin", 4, 11_000, 200);
        mk_mtime(&base, "sub1/p (1).bin", 4, 11_000, 100);
        // 同目录、mtime 精确并列（稳定排序对照）
        mk_mtime(&base, "sub1/tie_a.bin", 9, 12_000, 0);
        mk_mtime(&base, "sub1/tie_b.bin", 9, 12_000, 0);
        // 8.3 短名环境下 temp_dir() 给 ADMINI~1，而扫描器枚举的是长名 ⇒ 拉齐到 canonical 形态。
        // `duplicates` 的入口自己会过 `scan::canonical(根)`（Windows 上得到 `\\?\` 逐字路径），
        // 所以这里对 walk_level 直接用同一个 canonical 值，两侧条目路径才逐字节可比。
        let canon = fs::canonicalize(&base).expect("canonicalize 失败");
        let mut root_arg = canon.to_string_lossy().into_owned();
        if let Some(s) = root_arg.strip_prefix(r"\\?\") {
            root_arg = s.to_string();
        }
        let root = PathBuf::from(&root_arg);

        // ---------- ① 枚举期缓存值与 stat 同值（换来源的全部前提） ----------
        let ctx = ScanCtx::new();
        let null = CapSink::default();
        walk_level(&canon, &ctx, 0, 0, &null);
        let files = ctx.finish(&null);
        assert_eq!(files.len(), 14, "沙箱应有 14 个条目：{files:?}");
        for (p, _sz, mt) in &files {
            let cached = mt.expect("枚举期 mtime 读不到：P1-① 的来源断了");
            let stat = std::fs::metadata(p).and_then(|m| m.modified()).ok();
            assert_eq!(
                Some(cached),
                stat,
                "枚举期缓存 mtime 与出口 stat 不同值：{}",
                p.display()
            );
        }

        // ---------- ② 同一入参序列下，缓存键序 == 旧「补 stat」键序 ----------
        let keys: Vec<Option<std::time::SystemTime>> = files.iter().map(|(_, _, m)| *m).collect();
        let stat_in: Vec<(PathBuf, u64)> =
            files.iter().map(|(p, sz, _)| (p.clone(), *sz)).collect();
        assert_eq!(
            order_by_mtime_keys(&keys),
            order_group_by_mtime(&stat_in),
            "整表键序与旧实现不一致（任意重复组的相对序都会跟着翻）"
        );
        // 手工组：把「mtime 读不到的条目（None）」也塞进去，钉住 None 排最后 + 稳定并列
        let mut hand: Vec<(PathBuf, u64)> = stat_in[..4].to_vec();
        hand.push((canon.join("不存在的文件.bin"), 1));
        let hand_keys: Vec<Option<std::time::SystemTime>> = hand
            .iter()
            .map(|(p, _)| files.iter().find(|(fp, _, _)| fp == p).map(|(_, _, m)| *m).unwrap_or(None))
            .collect();
        let ord_stat = order_group_by_mtime(&hand);
        assert_eq!(order_by_mtime_keys(&hand_keys), ord_stat, "手工组（含 None 条目）键序不一致");
        assert_eq!(
            *ord_stat.last().unwrap(),
            4,
            "读不到 mtime 的条目必须排在最后（旧实现同口径）"
        );

        // 正向对照：沙箱里必须真有「同秒不同亚秒」与「mtime 精确并列」两种形态，
        // 否则上面的键序对拍在只有一种形态时也会绿。
        let m_of = |name: &str| -> Option<std::time::SystemTime> {
            files
                .iter()
                .find(|(p, _, _)| p.file_name().map(|x| x.to_string_lossy() == name).unwrap_or(false))
                .and_then(|(_, _, m)| *m)
        };
        let (p_late, p_early) = (m_of("p.bin"), m_of("p (1).bin"));
        let (tie_a, tie_b) = (m_of("tie_a.bin"), m_of("tie_b.bin"));
        assert!(
            tie_a.is_some() && tie_a == tie_b,
            "并列对照失效：tie_a/tie_b 的 mtime 必须精确相等（稳定排序分支没被走到就说明沙箱白造）"
        );
        match (p_late, p_early) {
            (Some(late), Some(early)) if late != early => {
                // late = 11_000s+200ns、early = 11_000s+100ns ⇒ 同一秒、亚秒不同
                let secs = |t: std::time::SystemTime| {
                    t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
                };
                assert_eq!(secs(late), secs(early), "亚秒对照必须落在同一秒内");
                // 入参刻意「较早者在前」：精确键把较晚者翻到第 0 位；键若只到秒则两者并列、
                // 稳定排序保持入参序。两个结果必须不同 ⇒ 证明键里真的带着亚秒精度，
                // 而不是靠「碰巧同序」蒙过对拍。
                let exact = vec![Some(early), Some(late)];
                let trunc = vec![
                    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs(early))),
                    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs(late))),
                ];
                assert_eq!(order_by_mtime_keys(&exact), vec![1, 0], "精确键：较晚者必须在前");
                assert_eq!(order_by_mtime_keys(&trunc), vec![0, 1], "只到秒则并列 ⇒ 保持入参序");
            }
            _ => println!("ℹ 本机文件系统把亚秒抹平或样本缺失 ⇒ 亚秒维度**未判定**（其余判据不受影响）"),
        }

        // ---------- ③ 端到端：实跑输出序列 == 旧判据重放 ----------
        #[derive(Default)]
        struct RowSink(std::sync::Mutex<Vec<(PathBuf, String)>>);
        impl Sink for RowSink {
            fn item(&self, path: &Path, line: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push((path.to_path_buf(), line.to_string()));
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let s1 = RowSink::default();
        duplicates(&[root.to_string_lossy().to_string()], 1, &s1);
        let rows1 = s1.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let dup: Vec<&(PathBuf, String)> =
            rows1.iter().filter(|(_, l)| row_field(l, "type") == "duplicate").collect();
        assert_eq!(dup.len(), 14, "7 组各 2 条：{dup:?}");

        let mut groups: Vec<(String, Vec<(PathBuf, u64)>)> = Vec::new();
        for (p, l) in &dup {
            let g = row_field(l, "group");
            let sz: u64 = files
                .iter()
                .find(|(fp, _, _)| fp == p)
                .map(|(_, s, _)| *s)
                .unwrap_or_default();
            match groups.iter_mut().find(|(name, _)| *name == g) {
                Some((_, v)) => v.push((p.clone(), sz)),
                None => groups.push((g, vec![(p.clone(), sz)])),
            }
        }
        assert_eq!(groups.len(), 7, "分组数不对：{groups:?}");
        // 旧判据 = `order_group_by_mtime`（出口逐成员补 stat）。组内 mtime 各不相同时
        // 它的结果与入参顺序无关 ⇒ 可以和**实跑行序**逐条对拍：把实跑序当入参喂给旧判据，
        // 返回的置换必须是恒等置换（= 实跑序已经是旧判据要的那条序）。
        // mtime 精确并列的那组靠稳定排序（入参序决定），由 ② 的整表置换对拍覆盖。
        let mut replayed = 0usize;
        for (g, members) in &groups {
            let mts: Vec<Option<std::time::SystemTime>> = members
                .iter()
                .map(|(p, _)| files.iter().find(|(fp, _, _)| fp == p).and_then(|(_, _, m)| *m))
                .collect();
            let distinct = {
                let mut v = mts.iter().flatten().collect::<Vec<_>>();
                v.sort();
                v.dedup();
                v.len() == members.len()
            };
            if !distinct {
                continue;
            }
            assert_eq!(
                order_group_by_mtime(members),
                (0..members.len()).collect::<Vec<_>>(),
                "组 {g} 的实跑行序与旧判据（补 stat）不一致：{members:?}"
            );
            replayed += 1;
        }
        assert!(replayed >= 5, "只有 {replayed} 个组参与了旧判据对拍，覆盖面不足");
        // 行协议字段没多也没少：每组第 0 行 role=kept、第 1 行 role=candidate
        for (g, _) in &groups {
            let roles: Vec<String> = dup
                .iter()
                .filter(|(_, l)| &row_field(l, "group") == g)
                .map(|(_, l)| row_field(l, "role"))
                .collect();
            assert_eq!(
                roles,
                vec!["kept".to_string(), "candidate".to_string()],
                "组 {g} 的 role 序列与行协议不符：{roles:?}"
            );
        }

        // ---------- ④ 跨次运行逐字节相同 ----------
        let s2 = RowSink::default();
        duplicates(&[root.to_string_lossy().to_string()], 1, &s2);
        let rows2 = s2.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let l1: Vec<&String> = rows1.iter().map(|(_, l)| l).collect();
        let l2: Vec<&String> = rows2.iter().map(|(_, l)| l).collect();
        assert_eq!(l1, l2, "同一棵树连跑两遍的 @@ITEM@@ 行序列不逐字节相同");
        let _ = fs::remove_dir_all(&base);
    }

    /// 性能修复 P1-②（emptyfile 的 `created` 字段从「出口再 stat 一次」换成「枚举期
    /// 随条目带出」）的逐字节对拍。
    ///
    /// 沙箱落在 `CARGO_MANIFEST_DIR\target` 下而不是 `%TEMP%`：`empty()` 六轮拍板把
    /// `%USERPROFILE%` 整棵子树排除在候选之外，而 `%TEMP%` 正在里面
    /// （与 `empty_scan_only_reports_items_created_before_min_age` 同一处理）。
    /// 一棵含子目录/多文件的树，**两处被改动的采集口都走到**：
    ///   · 根层 0 字节文件 `loose.log`（`empty()` 根循环那处：只过 14 天时效）；
    ///   · 子目录内 0 字节文件 `pack\stale.bin` + 空目录 `pack\old_empty`
    ///     （`collect_empty_fast` 那处：还要过「本年内」）。
    ///
    /// 判据三条，缺一层都算没证到：
    ///   ① 逐字节：对每一行 emptyfile，用**旧表达式**（`created_tag(p)` = 出口 stat）重放
    ///      一整行，必须与 `empty()` 实跑的那行一字不差（字段名/顺序/取值/结尾）；
    ///   ② 正向对照：实跑行的 created 必须**真有值**且等于该文件此刻的 stat 秒值 ——
    ///      两边都空也算「逐字节相同」，那样等于只证到 None 分支；
    ///   ③ 跨次稳定：同一棵树连跑两遍，行序列逐字节相同（并行采集不得把随机性带进输出）。
    #[cfg(windows)]
    #[test]
    fn 空扫描created字段与stat口径逐字节一致() {
        let _g = empty_list_guard();
        #[derive(Default)]
        struct PairSink(std::sync::Mutex<Vec<(PathBuf, String)>>);
        impl Sink for PairSink {
            fn item(&self, path: &Path, line: &str) {
                self.0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((path.to_path_buf(), line.to_string()));
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        // 只留一行的一次性 sink：把「旧表达式」的产出按原样字节接住，供逐字比对
        #[derive(Default)]
        struct OneLine(std::sync::Mutex<String>);
        impl Sink for OneLine {
            fn item(&self, _path: &Path, line: &str) {
                *self.0.lock().unwrap_or_else(|e| e.into_inner()) = line.to_string();
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }

        // B-01 ③：清理改由 Drop 守卫兜底 —— 断言失败 / panic / 早退都会带走目录。
        // 根仍放在仓库 target 下（%TEMP% 在 %USERPROFILE% 子树内，会被用户目录排除滤掉）。
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("test-empty-created-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _clean = Clean(base.clone());
        fs::create_dir_all(base.join("pack").join("old_empty")).expect("建沙箱失败");
        fs::write(base.join("loose.log"), b"").expect("写根层 0 字节样本失败");
        fs::write(base.join("pack").join("stale.bin"), b"").expect("写子目录 0 字节样本失败");
        // 锚点 15 天前（> EMPTY_MIN_AGE）。八轮「本年内」在一月上旬会把子目录样本滤掉，
        // 而根层样本不受该约束 ⇒ 任何日期跑都至少有一行 emptyfile 可对拍。
        set_creation_time_days_ago(&base, 15);
        for rel in ["loose.log", "pack", "pack\\stale.bin", "pack\\old_empty"] {
            set_creation_time_days_ago(&base.join(rel), 15);
        }

        let sink = PairSink::default();
        empty(&[base.to_string_lossy().to_string()], &sink);
        let got = sink.0.lock().unwrap_or_else(|e| e.into_inner()).clone();

        let files_rows: Vec<&(PathBuf, String)> = got
            .iter()
            .filter(|(_, l)| l.contains("\"type\":\"emptyfile\""))
            .collect();
        assert!(
            !files_rows.is_empty(),
            "没有任何 emptyfile 行可对拍（采集面断了）：{got:?}"
        );
        assert!(
            files_rows
                .iter()
                .any(|(p, _)| p.file_name().map(|n| n == "loose.log").unwrap_or(false)),
            "根层满龄 0 字节文件必须进候选，否则 ① 没覆盖 `empty()` 根循环那处：{got:?}"
        );

        // ①② 逐字节重放 + created 字段真的有值
        let key = "\"created\":\"";
        for (p, line) in &files_rows {
            let one = OneLine::default();
            // 旧表达式：created 由出口的 `created_tag(p)` 现 stat 取
            item(&one, "emptyfile", p, 0, &[created_tag(p)]);
            let legacy = one.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert_eq!(&legacy, line, "emptyfile 行与旧口径不逐字节相同：{}", p.display());
            let at = line.find(key).expect("行里必须有 created 字段");
            let rest = &line[at + key.len()..];
            let val = &rest[..rest.find('"').unwrap_or(rest.len())];
            assert!(!val.is_empty(), "created 是空串 ⇒ 只证到「读不到」分支：{line}");
            let secs = val.parse::<u64>().expect("created 必须是 Unix 秒");
            assert!(
                (fs::metadata(p).and_then(|m| m.created())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(u64::MAX))
                    == secs,
                "created 与该文件此刻的 stat 秒值不同：{line}"
            );
        }

        // ③ 跨次逐字节相同（含 emptyfolder 行）
        let sink2 = PairSink::default();
        empty(&[base.to_string_lossy().to_string()], &sink2);
        let got2 = sink2.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let a: Vec<&String> = got.iter().map(|(_, l)| l).collect();
        let b: Vec<&String> = got2.iter().map(|(_, l)| l).collect();
        assert_eq!(a, b, "同一棵树连跑两遍的行序列不逐字节相同");
    }
}

#[cfg(test)]
mod depth_cap_tests {
    use super::*;
    use crate::scan::tests::TraceProbeSink;
    use std::collections::HashSet;


    #[test]
    fn collect_empty_fast_深度超限判非空且不炸() {
        let _sb = sandbox(&format!("depth-empty-{}", std::process::id()));
        let root = _sb.path().to_path_buf();
        let mut deep = root.clone();
        for i in 0..70 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();

        struct NullSink;
        impl Sink for NullSink {
            fn item(&self, _p: &Path, _l: &str) {}
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let acc = EmptyAccum::new();
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        let empty = collect_empty_fast(
            &root, &HashSet::new(), &mut files, &mut dirs, &acc, &NullSink, 0, None,
        );
        assert!(!empty, "超限链的父目录必须判「非空」，不得被连带删除");
        assert!(dirs.is_empty(), "超限深处的目录不得成为删除候选");
        let _ = fs::remove_dir_all(&root);
    }

    // ==================== E-3 用户目录策略（方向 B，2026-10-07 产品裁定） ====================
    //
    // 缺口（方案 §1.2）：旧实现只在**扫描根的一级子目录**上判 `under_userprofile`。
    // 整盘扫描（根 = `C:\`）时 `C:\Users` 不落在 `%USERPROFILE%` 前缀内 ⇒ 它会进 tops，
    // 下一层递归进 `C:\Users\<me>` 再无人拦 ⇒ 用户目录与 AppData 整棵参与扫描。
    // 方向 B 把判定移到**递归入口**：任何深度命中 `%USERPROFILE%` 都不下钻、不产候选。

    /// 前缀判定的纯函数面：命中/不命中/同前缀不误伤/拿不到用户目录时不排除。
    #[test]
    fn 用户目录前缀判定_按路径组件比较() {
        let up = Some(Path::new(r"C:\Users\Me"));
        // 一级子目录本身不是用户目录 ⇒ 允许下钻（盘符根的真实形态）
        assert!(!under_userprofile(Path::new(r"C:\Users"), up), "C:\\Users 不是用户目录自身");
        // 下一层命中 ⇒ 必须拦住（旧实现就是在这里漏的）
        assert!(under_userprofile(Path::new(r"C:\Users\Me"), up), "用户目录自身必须命中");
        assert!(
            under_userprofile(Path::new(r"C:\Users\Me\AppData\Local\Temp\x"), up),
            "任意深度命中都必须拦住"
        );
        // 同前缀名不得误伤（`Path::starts_with` 按组件比较，不是字符串前缀）
        assert!(
            !under_userprofile(Path::new(r"C:\Users\XY"), Some(Path::new(r"C:\Users\X"))),
            "C:\\Users\\XY 不在 C:\\Users\\X 之下，不得误伤"
        );
        // 拿不到用户目录（canonical 失败 / 变量缺失）时不排除：少删策略，硬禁删面另有 protect
        assert!(!under_userprofile(Path::new(r"C:\Users\Me"), None));
    }

    /// 根本身就是用户目录：子目录与根层文件都必须零产出（tops 层 + 根文件分支）。
    ///
    /// 用真机 `%USERPROFILE%`（不依赖本机专有文件，环境缺失时显式跳过并说明）。
    /// 「递归入口」那一层由 `空扫描_递归入口拦住用户目录子树且父目录不判空` 用合成前缀覆盖 ——
    /// 本用例走的是 `empty()` 的 tops 层，两者合起来才是完整的「整棵排除」。
    #[cfg(windows)]
    #[test]
    fn 空扫描_根本身是用户目录时零候选() {
        let _g = empty_list_guard();
        struct CollectSink(std::sync::Mutex<Vec<String>>);
        impl Sink for CollectSink {
            fn item(&self, p: &Path, _line: &str) {
                self.0.lock().unwrap().push(p.to_string_lossy().to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let Some(up) = std::env::var_os("USERPROFILE") else {
            eprintln!("⚠ 跳过：本环境没有 USERPROFILE，无法验证「根 = 用户目录」形态");
            return;
        };
        let sink = CollectSink(std::sync::Mutex::new(Vec::new()));
        empty(&[PathBuf::from(&up).to_string_lossy().to_string()], &sink);
        let got = sink.0.lock().unwrap();
        assert!(
            got.is_empty(),
            "E-3 方向 B：根 = %USERPROFILE% 时整棵排除，不得有任何候选，实际 {got:?}"
        );
    }

    /// **递归入口**那一层：任何深度命中用户目录前缀都不下钻、不产候选，且父目录不得被判空。
    ///
    /// 用**合成前缀**（测试自建树 + 把它的 `Users\Me` 当作用户目录）而不是真机 profile：
    /// 这样判据落在 `collect_empty_fast` 的递归入口本身，才能与旧实现区分开 ——
    /// 旧实现只在 tops 层判，本用例的深层空树会被报成候选、`dirs` 非空。
    /// 候选还受「创建满 14 天且本年内」约束，故条目要拨老；一月上旬运行时该约束会
    /// 清空全部候选（规则本身正确），此时断言自适应（同 `empty_scan_only_reports_...`）。
    #[cfg(windows)]
    #[test]
    fn 空扫描_递归入口拦住用户目录子树且父目录不判空() {
        struct CollectSink(std::sync::Mutex<Vec<String>>);
        impl Sink for CollectSink {
            fn item(&self, p: &Path, _line: &str) {
                self.0.lock().unwrap().push(p.to_string_lossy().to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let _sb = sandbox(&format!("e3-synth-{}", std::process::id()));
        let base = _sb.path().to_path_buf();
        // 合成「用户目录」= <base>\Users\Me：它下面的空树都不得进候选
        let fake_profile = base.join("Users").join("Me");
        fs::create_dir_all(fake_profile.join("older").join("deep")).unwrap();
        fs::create_dir_all(fake_profile.join("Documents")).unwrap();
        for d in ["older", "older\\deep", "Documents"] {
            set_creation_time_days_ago(&fake_profile.join(d), 15);
        }
        set_creation_time_days_ago(&fake_profile, 15);
        let now_days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            / 86_400;
        let expect_results = civil_year(now_days) == civil_year(now_days - 15);

        let acc = EmptyAccum::new();
        let mut files: Vec<EmptyFile> = Vec::new();
        let mut dirs: Vec<PathBuf> = Vec::new();
        let sink = CollectSink(std::sync::Mutex::new(Vec::new()));
        // 从 <base>\Users 这一层进去（它不在合成前缀内 ⇒ 会被下钻，正是缺口发生的位置）
        let ok = collect_empty_fast(
            &base.join("Users"),
            &HashSet::new(),
            &mut files,
            &mut dirs,
            &acc,
            &sink,
            0,
            Some(&fake_profile),
        );
        assert!(
            !ok,
            "E-3 方向 B：用户目录子树必须按「有内容」处理，父目录不得被判空（旧实现会判空并连带删除整棵）"
        );
        assert!(files.is_empty(), "用户目录子树内不得有文件候选，实际 {files:?}");
        if expect_results {
            assert!(
                dirs.is_empty(),
                "E-3 方向 B：用户目录子树内的空目录不得成为候选（旧实现会整棵报出来），实际 {dirs:?}"
            );
        } else {
            eprintln!("ℹ 一月上旬运行：15 天前落去年，「本年内」约束清空候选，本轮的 dirs 断言自适应跳过");
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// N1b-L06 的**判据本体**：用合成前缀验，与「%TEMP% 是否落在 %USERPROFILE% 之下」
    /// 这套机器布局无关 —— 任何机器都能判，且自带正反对照。
    /// 判红自证：把 `prune_tree_empty_at` 开头的 `under_userprofile` 判断删掉，
    /// 第一条断言红（同一棵空树在「前缀覆盖」与「前缀不覆盖」下就分不出来了）。
    #[cfg(windows)]
    #[test]
    fn 删除侧复检_合成前缀覆盖时判非空_不覆盖时判空() {
        let _sb = sandbox(&format!("e3-synth-prune-{}", std::process::id()));
        let raw = _sb.path().to_path_buf();
        fs::create_dir_all(raw.join("Users").join("Me").join("a").join("b")).unwrap();
        let base = raw.canonicalize().expect("临时目录应可 canonical");
        // 合成「用户目录」= <base>\Users\Me，它自己是那棵空树的根
        let fake = base.join("Users").join("Me");
        assert!(
            !prune_tree_empty_at(&fake, &HashSet::new(), 0, Some(&fake)),
            "E-3 方向 B：复检对用户目录子树必须判「非空」（旧实现只看树里有没有东西 ⇒ true）"
        );
        // 正面对照：前缀不覆盖时，同一棵空树必须判「空」——证明上一条不是恒 false
        let elsewhere = base.join("Users").join("Other");
        assert!(
            prune_tree_empty_at(&fake, &HashSet::new(), 0, Some(&elsewhere)),
            "前缀不覆盖时复检必须按真实内容判空（否则上一条断言毫无区分力）"
        );
    }

    /// 删除侧复检与扫描侧同口径：用户目录子树内的目录一律「非空」。
    ///
    /// 复检这条链**没有**年龄约束（只看树里有没有东西），所以用一棵刚建的空树即可判别：
    /// 拨了 `under_userprofile` 就返回 false（拒删），没拨会返回 true —— 正是「扫描不产
    /// 候选、复检却放行」的缺口形态。
    ///
    /// N1b-L06：前提从「打一行字就 return」改成**硬断言**。本用例的主张（%TEMP% 在
    /// %USERPROFILE% 之下、候选会经过 `userprofile_root_canon()` 这条接线）在前提不成立时
    /// 根本无法验证，而 `return` 会把它报成绿色 —— 那就是把「没验」记成「验过」
    ///（§4.1：SKIP 不计通过）。前提破了就是本用例要改造的信号，必须红得点名。
    #[cfg(windows)]
    #[test]
    fn 删除侧复检_用户目录子树一律判非空() {
        let _g = empty_list_guard();
        // 刻意用 %TEMP%：它在 %USERPROFILE% 之下，整棵都在排除面内。
        // 必须过 canonical 再喂进去 —— 生产上候选来自 `empty()`（根过 `canonical(r)`），
        // 而 %TEMP% 的原始串在本机是 `C:\Users\ADMINI~1\...` 这种**短名**形态，
        // 与 canonical 后的 `%USERPROFILE%` 前缀对不上（形态陷阱，见函数注释）。
        let _sb = sandbox(&format!("e3-prune-{}", std::process::id()));
        let raw = _sb.path().to_path_buf();
        fs::create_dir_all(raw.join("a").join("b")).unwrap();
        let base = raw.canonicalize().expect("临时目录应可 canonical");
        let up = userprofile_root_canon()
            .expect("本用例前提：%USERPROFILE% 必须可解析并 canonical（解析不了就不是「跳过」，是判据未验）");
        assert!(
            base.starts_with(&up),
            "本用例前提不成立：%TEMP%({}) 不在 %USERPROFILE%({}) 之下 —— 此形态下本用例验证不了\
             「复检对用户目录子树判非空」这条接线，必须改造用例而不是回绿",
            base.display(),
            up.display()
        );
        let got = prune_tree_effectively_empty(&base);
        let _ = fs::remove_dir_all(&raw);
        assert!(
            !got,
            "E-3 方向 B：删除侧复检也必须对用户目录子树判「非空」（这会是一棵空树，旧实现返回 true）"
        );
    }

    /// v7.2-C03（N1b-K01 / N1a-K01 同根）破坏自证：share 之后的体必须留在键里。
    /// 旧实现把 body 置空 ⇒ `\\srv\share\dir\creds.env` 归一只剩 `\\srv\share\`，
    /// 与 share 根自身同键，凭据面/保护前缀比对在任何 UNC 目标上失明。
    #[test]
    fn normalize_plain_保留unc_share之后的体() {
        assert_eq!(
            normalize_plain(r"\\SRV\share\Dir\creds.env"),
            r"\\srv\share\dir\creds.env"
        );
        // 保护面语义正向：subtree=\\srv\share\dir 必须罩住其下文件
        assert!(is_protected_path(
            r"\\srv\share\dir\creds.env",
            Some(r#"{"subtree":["\\\\srv\\share\\dir"],"exact":[],"anyDrive":[],"neverNames":[]}"#),
        ));
    }

    /// v7.2-C03（N1b-L04）破坏自证：只有 server 没有 share 的 `\\srv` 保留 UNC 形根，
    /// 不折成相对键 `srv` 与相对路径同键（同一函数三种根形态统一「根 + 剩余体」）。
    #[test]
    fn normalize_plain_server无share不折成相对键() {
        let k = normalize_plain(r"\\SRV");
        assert_eq!(k, r"\\srv\");
        assert_ne!(k, "srv", "server-only 不得与相对路径同键");
    }

    /// v7.2-C03（N1b-K02）破坏自证：era 年岁首 = 3 月 1 日。旧实现缺月序修正，
    /// 「2025-03-01 创建」与「2026-01-15 的当前时刻」同为 era 年 2025 ⇒ 每年
    /// 1–2 月把上一年 3 月起的条目当本年新建送进可删候选。两值必须不等。
    #[test]
    fn civil_year_一二月归日历年() {
        // days_from_civil（Hinnant 反向），测试不引外部 crate
        let d = |y: i64, m: i64, day: i64| -> i64 {
            let y = if m <= 2 { y - 1 } else { y };
            let era = y.div_euclid(400);
            let yoe = y - era * 400;
            let mp = if m > 2 { m - 3 } else { m + 9 };
            let doy = (153 * mp + 2) / 5 + day - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            era * 146_097 + doe - 719_468
        };
        assert_eq!(civil_year(0), 1970, "纪元日");
        assert_eq!(civil_year(d(2024, 2, 29)), 2024, "闰日");
        assert_eq!(civil_year(d(2025, 3, 1)), 2025);
        assert_eq!(civil_year(d(2026, 1, 15)), 2026);
        assert_eq!(civil_year(d(2026, 2, 28)), 2026);
        assert_eq!(civil_year(d(2026, 12, 31)), 2026);
        assert_ne!(
            civil_year(d(2025, 3, 1)),
            civil_year(d(2026, 1, 15)),
            "上一年 3 月起的条目不得与次年 1–2 月同历元（K02 的红形态）"
        );
    }

    /// v7.2-C03（N1b-K03）破坏自证：名单键（展示形态 `C:/...` 正斜杠）与判据键
    ///（canonicalize 的 `\\?\C:\...`）必须同过 lexically_normalize。旧实现名单键
    /// 只 trim+lowercase ⇒ 恒不命中，显式排除静默失效（取证 N1b-U02 实锤形态）。
    #[test]
    fn empty_ignored_名单键与判据键同过词法归一() {
        let mut set = HashSet::new();
        set.insert(lexically_normalize("C:/Users/x/缓存"));
        assert!(
            empty_ignored(&set, Path::new(r"\\?\C:\Users\x\缓存")),
            "正斜杠展示键必须命中 verbatim 判据键"
        );
        assert!(
            !empty_ignored(&set, Path::new(r"\\?\C:\Users\x\其他")),
            "不同目录不得误伤"
        );
    }

    /// v7.2-C03（N1b-M03）破坏自证：注入 `--protect` 但解析失败 ⇒ poison 全拦
    ///（旧实现静默回落内置清单 = 放行面变大）；未注入（CLI 兜底）不 poison。
    #[test]
    fn is_protected_path_注入解析失败_poison全拦() {
        assert!(
            is_protected_path(r"D:\随便\什么\file.tmp", Some("{oops")),
            "注入解析失败必须 fail-closed"
        );
        assert!(
            !is_protected_path(r"D:\随便\什么\file.tmp", None),
            "未注入走内置兜底，合法路径不受影响"
        );
    }

    /// v7.2-C03（N1a-M03）破坏自证：相对路径不做 CWD/盘根展开、fail-closed。
    /// 真机取证（探针场景 C 3/3）主进程对相对路径主拦；旧实现扫描侧无根形态
    /// 不命中任何保护根 ⇒ 放行（主拦扫放）。
    #[test]
    fn is_protected_path_相对路径fail_closed() {
        assert!(is_protected_path(r"Windows\Temp\x.tmp", None), "相对路径");
        assert!(is_protected_path(r"\Users\x\a.txt", None), "盘根相对");
        assert!(
            !is_protected_path(r"D:\some\where\a.txt", None),
            "有根形态不受影响"
        );
    }

    /// v7.2-C03（N1b-M04）破坏自证：父根+子根重叠输入，同一文件只允许枚举一次。
    /// 旧实现零去重：同文件两份进同一体积桶自成「重复组」（candidate 其实是
    /// 唯一副本）。子根故意排在父根前面——去重必须与传参顺序无关。
    #[test]
    fn duplicates_根重叠同一文件只枚举一次() {
        struct DupSink(std::sync::Mutex<Vec<String>>);
        impl Sink for DupSink {
            fn item(&self, _p: &Path, line: &str) {
                self.0.lock().unwrap().push(line.to_string());
            }
            fn progress(&self, _: u64) {}
            fn scanned(&self, _: u64) {}
            fn warn(&self, _: &str) {}
        }
        let _sb = sandbox(&format!("dup-root-{}", std::process::id()));
        let base = _sb.path().to_path_buf();
        fs::create_dir_all(base.join("sub")).unwrap();
        let content = vec![b'x'; 64];
        fs::write(base.join("sub").join("only_one.dat"), &content).unwrap();
        fs::write(base.join("other_two.dat"), &content).unwrap();
        let parent = fs::canonicalize(&base).unwrap().to_string_lossy().to_string();
        let child = fs::canonicalize(base.join("sub"))
            .unwrap()
            .to_string_lossy()
            .to_string();
        let sink = DupSink(std::sync::Mutex::new(Vec::new()));
        duplicates(&[child, parent], 1, &sink);
        let lines = sink.0.into_inner().unwrap();
        let hits = lines
            .iter()
            .filter(|l| l.contains("only_one.dat"))
            .count();
        assert_eq!(
            hits, 1,
            "重叠根下同一文件只允许枚举一次（旧实现 = 2，自成重复组）：{lines:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    /// v7.2 W4（N1b-L02）确定性断言：扩展名 64 桶的**存留集合与排行**只能由排序键
    /// (字节 desc, 键 asc) 决定，与喂入顺序无关。
    /// 造 65 个键、字节值互不相同：
    ///   · 顺序 A = 字节升序（最小的先占坑）；顺序 B = 字节降序（最大的先占坑）。
    /// 旧写法（`len()<64 || contains_key` 直接喂）下 A 留最小的 64 个、B 留最大的 64 个
    /// ⇒ 两侧排行逐字节不同 ⇒ 本用例红；合并前定序后两侧都等于「排序键下的前 64 名」。
    /// 正向点名：命中集合含 `.e65` 而不含 `.e01`，排行 = 字节降序前 16 名。
    #[test]
    fn 扩展名64桶存留只由排序键决定而不随喂入顺序() {
        let rows_asc: Vec<(String, u64)> =
            (1..=65usize).map(|i| (format!(".e{i:02}"), (i as u64) * 100)).collect();
        let mut rows_desc = rows_asc.clone();
        rows_desc.reverse();

        // 一次跑完「入桶 → 排行」，返回可逐字节比对的两段（存留集合 + Top16 序列）
        let run = |rows: &[(String, u64)]| -> (Vec<String>, Vec<String>) {
            let mut exts = std::collections::HashMap::new();
            ext_merge_sorted(&mut exts, rows);
            let mut kept: Vec<String> = exts.keys().cloned().collect();
            kept.sort();
            let ranked: Vec<String> = ext_ranking(exts).into_iter().map(|(n, _)| n).collect();
            (kept, ranked)
        };

        let a = run(&rows_asc);
        let b = run(&rows_desc);
        assert_eq!(a, b, "同一集合两种喂入顺序给出不同桶集/排行 ⇒ 取舍仍押在到达顺序上");
        assert_eq!(a.0.len(), EXT_BUCKET_CAP, "满员后必须恰好留 64 个键");
        assert!(
            !a.0.contains(&".e01".to_string()) && a.0.contains(&".e65".to_string()),
            "被拒的必须是排序键末位（字节最小）的 .e01，留住的必须是 .e65：{:#?}",
            a.0
        );
        assert_eq!(
            a.1,
            (50..=65usize).rev().map(|i| format!(".e{i:02}")).collect::<Vec<_>>(),
            "Top-16 必须是字节降序的前 16 名（点名排序键）"
        );

        // 第二排序键：字节相同 ⇒ 按键名升序（旧写法这里由 HashMap 迭代序决定）
        let tie: Vec<(String, u64)> =
            [".z", ".a", ".m"].iter().map(|k| (k.to_string(), 500u64)).collect();
        let mut tie_rev = tie.clone();
        tie_rev.reverse();
        let mut exts = std::collections::HashMap::new();
        ext_merge_sorted(&mut exts, &tie);
        let mut exts2 = std::collections::HashMap::new();
        ext_merge_sorted(&mut exts2, &tie_rev);
        let ranked = ext_ranking(exts);
        assert_eq!(
            ranked,
            vec![
                (".a".to_string(), 500u64),
                (".m".to_string(), 500u64),
                (".z".to_string(), 500u64)
            ],
            "同字节必须按键名升序给出排行"
        );
        assert_eq!(ext_ranking(exts2), ranked, "第二排序键也不得随喂入顺序变");

        // 已有键恒累加（满员不得把已存在的键挡掉）
        let mut full: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for i in 0..EXT_BUCKET_CAP {
            ext_note(&mut full, format!(".k{i:02}"), 1);
        }
        assert_eq!(full.len(), EXT_BUCKET_CAP);
        ext_note(&mut full, ".k00".to_string(), 9);
        assert_eq!(full.get(".k00").copied(), Some(10), "满员后已有键必须继续累加");
        ext_note(&mut full, ".new".to_string(), 9);
        assert_eq!(full.len(), EXT_BUCKET_CAP, "满员后的新键必须被拒");
    }

    /// v7.2 W4（N1b-M07）破坏自证：文本形态含 U+FFFD（lossy 解码产物）的键**必须判受保护**。
    /// 清单全空 ⇒ 普通路径一律放行，这正是「放行面」的对照基准；
    /// 删掉 is_protected_path 入口那一判 ⇒ 第一条正向断言即红。
    #[test]
    fn is_protected_path_lossy_假键判受保护() {
        let empty_list = r#"{"subtree":[],"exact":[],"anyDrive":[],"neverNames":[]}"#;
        assert!(
            !is_protected_path(r"D:\a\b.txt", Some(empty_list)),
            "对照：空清单不拦普通路径"
        );
        assert!(
            is_protected_path("D:\\a\u{FFFD}b.txt", Some(empty_list)),
            "含 U+FFFD 的假键必须 fail-closed 判受保护（它可能撞上另一个真实路径）"
        );
        assert!(
            !is_protected_path("D:\\报告 🎯.txt", Some(empty_list)),
            "合法 Unicode（含配对代理项）不得被误伤"
        );
    }

    /// v7.2 W4（N1b-M07）真机探针（**只写不跑**，需真实磁盘且允许建怪名文件）：
    /// 名字含孤立代理项的**真实存在**的文件，其 lossy 串不在任何保护根下，
    /// 却必须被判「受保护」（= 删除侧拒绝），证明拦的是「判定不可靠」而不是「清单命中」。
    /// 建不出来（个别环境/文件系统不允许）⇒ 显式 skip 并说明，不许 expect 炸。
    #[cfg(windows)]
    #[test]
    #[ignore = "真机探针：在盘上建含孤立代理项的名字，只读判定后删除"]
    fn lossy_假键在真实盘上判受保护() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        // B-01 ③：清理改由 Drop 守卫兜底 —— 断言失败 / panic / 早退都会带走目录。
        // 根仍放在仓库 target 下（真机探针要落在「真实盘」上，且本机可能不允许写 %TEMP%）。
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("test-m07-lossy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        if fs::create_dir_all(&base).is_err() {
            eprintln!("SKIP：建沙箱目录失败（本机不允许写 target），本探针未取证");
            return;
        }
        let _clean = Clean(base.clone());
        // base\<D800>x.txt：0xD800 是前导代理项却没有后继 ⇒ to_str() 必为 None
        let mut wide: Vec<u16> = base.as_os_str().encode_wide().collect();
        wide.push(b'\\' as u16);
        wide.push(0xD800);
        wide.extend("x.txt".encode_utf16());
        let weird = PathBuf::from(OsString::from_wide(&wide));
        if fs::write(&weird, b"x").is_err() {
            eprintln!("SKIP：本机建不出含孤立代理项的文件名，本探针未取证");
            return;
        }
        let lossy_text = weird.to_string_lossy().to_string();
        assert!(
            crate::util::has_lossy_path(&weird),
            "样本形态不对：该名字必须判 lossy（原生形态解不成 str）"
        );
        assert!(
            crate::util::has_lossy_marker(&lossy_text),
            "lossy 串必须含 U+FFFD，否则探针钉的不是同一条判据：{lossy_text}"
        );
        let empty_list = r#"{"subtree":[],"exact":[],"anyDrive":[],"neverNames":[]}"#;
        assert!(
            is_protected_path(&lossy_text, Some(empty_list)),
            "真实存在、不在任何保护根下的 lossy 名字，必须因「判定不可靠」被拦：{lossy_text}"
        );
        // 反向对照：同目录下普通名字不受这条判据影响
        let normal = base.join("normal.txt");
        if fs::write(&normal, b"x").is_ok() {
            assert!(
                !is_protected_path(&normal.to_string_lossy(), Some(empty_list)),
                "普通路径不得被 lossy 判据误伤"
            );
        }
    }

    /// N1b-M13：短路径根（>260）经 canonical 后应能看见深节点。
    /// 本机前提不成立（Rust std 的短路径已能直接访问深树）⇒ 标 ignore 当真机探针，
    /// 不当快速组的绿；需要未声明 longPathAware 的环境复跑。
    #[test]
    #[ignore = "长路径前提本机不成立：短路径可直接访问深节点，需在受限环境复跑"]
    fn 长路径根经canonical后可见深节点() {
        let sb = crate::util::sandbox("p2e-m13");
        let base = sb.to_string_lossy().to_string();
        let verbatim = format!(r"\\?\{base}");
        let mut deep = verbatim.clone();
        for i in 0..8 {
            deep.push_str(&format!("\\dir{}_{}", i, "x".repeat(30)));
        }
        fs::create_dir_all(&deep).unwrap();
        let f1 = format!("{deep}\\a.bin");
        let f2 = format!("{deep}\\b.bin");
        fs::write(&f1, vec![0u8; 4096]).unwrap();
        fs::write(&f2, vec![0u8; 4096]).unwrap();
        let short_root = base.clone();
        let short_leaf = f1.trim_start_matches(r"\\?\").to_string();
        if fs::metadata(&short_leaf).is_ok() {
            println!("SKIP：本机短路径可直接访问深节点，N1b-M13 的前提未成立（未验证）");
            return;
        }
        struct Collect(std::sync::Mutex<Vec<String>>);
        impl Sink for Collect {
            fn item(&self, _p: &Path, line: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
            }
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let sink = Collect(Default::default());
        analyze(&[short_root], &sink);
        let lines = sink.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let total = lines
            .iter()
            .filter(|l| l.contains("\"kind\":\"summary\""))
            .filter_map(|l| {
                let i = l.find("\"size\":")? + 7;
                let j = i + l[i..].find(|c: char| !c.is_ascii_digit())?;
                l[i..j].parse::<u64>().ok()
            })
            .max()
            .unwrap_or(0);
        assert!(total >= 8192, "短路径根经 canonical 后应看见两个 4096 字节深文件，实得 {total}");
    }

    /// N1b-M03 正面：`walk_level` 必须**边枚举边入桶** —— 批只是减少锁竞争的手段，
    /// 不是把整个目录先攒进本地 `Vec` 的缓冲区（上限在 `add_batch` 内部裁剪，单目录
    /// 无界时裁剪前的驻留量就没有上界）。
    /// 判红自证：删掉循环内的冲刷段（退回「`read_dir` 结束后一次 `add_batch`」）⇒
    /// 入桶次数不符即红；把 `>=` 写成 `>` ⇒ 同批被拆成两段（入桶次数反而减少），同样红。
    #[test]
    fn walk_level_边枚举边入桶_单目录也分批() {
        // 本模块自己的空汇聚器（`CapSink` 属 `mod tests`，兄弟模块拿不到）
        struct NullSink;
        impl Sink for NullSink {
            fn item(&self, _p: &Path, _l: &str) {}
            fn progress(&self, _n: u64) {}
            fn scanned(&self, _n: u64) {}
            fn warn(&self, _m: &str) {}
        }
        let _sb = sandbox(&format!("n1b-m03-{}", std::process::id()));
        let root = _sb.path().join("big");
        fs::create_dir_all(&root).unwrap();
        for i in 0..5 {
            fs::write(root.join(format!("f{i}.txt")), b"x").unwrap();
        }
        let sink = NullSink;

        // 正面：小阈值 ⇒ 同批条目按阈值分成多批入桶
        let ctx = ScanCtx::new();
        walk_level_flush(&root, &ctx, 0, 0, &sink, 2);
        assert_eq!(ctx.add_batch_calls(), 3, "5 条按 2 条一批必须入桶 3 次（整目录一次入桶=旧形态）");
        let files = ctx.finish(&sink);
        assert_eq!(files.len(), 5, "分批不得改变收下的条目集合");

        // 反向对照：阈值大于条目数 ⇒ 只入桶一次（同一条代码路径，证明上面数的不是常量）
        let ctx2 = ScanCtx::new();
        walk_level_flush(&root, &ctx2, 0, 0, &sink, 64);
        assert_eq!(ctx2.add_batch_calls(), 1, "阈值大于条目数时不该拆批");
        assert_eq!(ctx2.finish(&sink).len(), 5, "分批阈值不得影响结果条数");
    }

    /// N1b-M04 正反样本：`rc==0` 不等于「已进回收站」，成功必须由「目标确实不在原位」判。
    /// 真机造不出「rc=0 但目标还在」的回收站形态，所以判据是纯函数、直接喂回执组合。
    /// 判红自证：删掉 `removal_verdict` 里的 `symlink_metadata` 复核 ⇒ 第一条红（假成功）；
    /// 把 rc 判据改成只看 aborted ⇒ 第二、三条红。
    #[cfg(windows)]
    #[test]
    fn 删除回执_只有目标不在原位才算成功() {
        let _sb = sandbox(&format!("n1b-m04-{}", std::process::id()));
        let p = _sb.path().join("still-here.txt");
        fs::write(&p, b"x").unwrap();

        // 反：shell 说成功、目标仍在原位 —— 永久删/根本没删在返回码上就是同形，
        // 这一档必须判失败，不能把「没删」记成「已移除」。
        let e = super::recycle::removal_verdict(p.as_os_str(), 0, 0).expect_err("目标仍在原位时不得报成功");
        assert!(e.contains("仍在原位"), "失败原因必须点名「仍在原位」：{e}");
        // 反：非 0 回执 / 被中止永远不是成功（哪怕目标碰巧已经不在）
        assert!(super::recycle::removal_verdict(p.as_os_str(), 0, 1).is_err(), "rc≠0 必须判失败");

        // 正：rc=0 且目标确实不在原位 ⇒ 成功
        fs::remove_file(&p).unwrap();
        assert!(super::recycle::removal_verdict(p.as_os_str(), 0, 0).is_ok(), "目标已不在原位应判成功");

        // 正（整条链路）：真跑一次回收站原语，原位置必须消失（自建自清，只碰本用例的临时文件）
        let q = _sb.path().join("to-bin.txt");
        fs::write(&q, b"y").unwrap();
        super::recycle::send_to_trash_os(q.as_os_str()).expect("真实回收站原语应成功");
        assert!(fs::symlink_metadata(&q).is_err(), "提交删除后原位置必须消失");
        assert!(fs::symlink_metadata(&q).is_err(), "提交删除后原位置必须消失");
    }
    /// N1b-L04：`dir_size(None)` 只是不发心跳，诊断必须仍走 Sink，不得直写 stderr。
    #[test]
    fn n1b_dir_size_none_uses_sink() {
        let _sb = sandbox(&format!("n1b-l04-sink-{}", std::process::id()));
        // 用**文件**当目录根 ⇒ `read_dir` 必然失败（NotADirectory），
        // 这才是「读不到目录」的样本；空目录读得进去、不会产生诊断。
        let locked = _sb.path().join("not-a-dir");
        fs::write(&locked, b"x").unwrap();
        let sink = TraceProbeSink::default();
        // 不接心跳（None 形态），但诊断必须仍进 Sink。
        dir_size_with_sink(&locked, None, Some(&sink));
        assert!(!sink.warns().is_empty(), "None 形态的诊断必须进 Sink: {:?}", sink.warns());
        assert!(sink.warns()[0].contains("个目录读不到"), "诊断要说清少报: {:?}", sink.warns());
    }

    /// N1b-L05：MB → 字节换算溢出必须显式拒绝，不许 panic / 回绕。
    /// 破坏自证：把 `checked_mul` 换回裸 `*` ⇒ 本用例在 debug 下 panic。
    #[test]
    fn n1b_min_size_overflow_is_rejected() {
        assert_eq!(min_size_bytes(0), Some(0));
        assert_eq!(min_size_bytes(1), Some(1024 * 1024));
        assert_eq!(
            min_size_bytes(u64::MAX),
            None,
            "u64::MAX MB 必须显式拒绝（裸 * 会 debug panic / release 回绕）"
        );
        assert_eq!(
            min_size_bytes(u64::MAX / 1024 / 1024),
            Some((u64::MAX / 1024 / 1024) * 1024 * 1024),
            "不溢出的最大值必须照常换算"
        );
    }
}
