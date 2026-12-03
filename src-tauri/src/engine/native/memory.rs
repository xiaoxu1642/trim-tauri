//! memory:info / memory:processes —— 只读内存与进程采集（早期 PS 脚本 memory_info.ps1 / memory_processes.ps1 已退役）。
//! 输出 JSON 字段与早期 PS 脚本逐字段兼容；纯只读，不写盘、不外呼。


use serde_json::{Value, json};
use super::common::*;
// ==================== memory:info ====================

/// 原生读取物理内存 / 页面文件 / Cache Bytes
///
/// 字段映射（对照早期 PS 时代脚本 memory_info.ps1，已退役）：
/// - total/free/used/load ← GlobalMemoryStatusEx
/// - cache                 ← GetPerformanceInfo.SystemCache * PageSize
/// - pageTotal/pageUsed    ← GetPerformanceInfo.CommitLimit/CommitTotal 减去物理量
pub fn memory_info() -> Result<Value, String> {
    unsafe {
        use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

        let mut ms: MEMORYSTATUSEX = std::mem::zeroed();
        ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        GlobalMemoryStatusEx(&mut ms).map_err(|_| "GlobalMemoryStatusEx 失败".to_string())?;

        let mut pi: PERFORMANCE_INFORMATION = std::mem::zeroed();
        GetPerformanceInfo(&mut pi, std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32)
            .map_err(|_| "GetPerformanceInfo 失败".to_string())?;

        let total = ms.ullTotalPhys;
        let free = ms.ullAvailPhys;
        let used = total.saturating_sub(free);
        let load = ms.dwMemoryLoad as i64;
        let page_size = pi.PageSize as u64;
        let cache = pi.SystemCache as u64 * page_size;
        // 页面文件容量 = 提交上限 − 物理总量（CommitLimit = 物理 + 页面文件上限）
        let page_total = (pi.CommitLimit as u64)
            .saturating_sub(pi.PhysicalTotal as u64)
            * page_size;
        // 页面文件已用 = 提交量 − 物理已用量（commit charge 中不在物理里的部分）。
        // 2026-10-06 用户报告「7.4 GB / 2.9 GB」倒挂：旧式 `CommitTotal − PhysicalAvailable`
        // 把提交口径与物理可用口径直接相减，物理越空闲分子反而越大，数学上可以超出
        // pageTotal；改为减「PhysicalTotal − PhysicalAvailable」（物理已用）后，
        // 分子分母同口径且分子恒 ≤ 分母（commit ≤ limit ⇒ 差式恒 ≤ 容量差）。
        let page_used = (pi.CommitTotal as u64)
            .saturating_sub((pi.PhysicalTotal as u64).saturating_sub(pi.PhysicalAvailable as u64))
            * page_size;

        Ok(json!({
            "total": total,
            "free": free,
            "used": used,
            "load": load,
            "pageTotal": page_total,
            "pageUsed": page_used,
            "cache": cache,
        }))
    }
}

// ==================== memory:processes ====================

/// 进程快照项（对应 PS 输出的字段名：Id / ProcessName / mem / Path）
pub struct NativeProcess {
    pub pid: u32,
    pub name: String,
    pub working_set: u64,
    pub path: String,
}

/// 进程采集的可观察统计（不折叠进成功列表）
pub struct NativeProcessSnapshot {
    pub processes: Vec<NativeProcess>,
    pub errors: Vec<String>,
    pub partial: bool,
}

/// 原生枚举进程列表，按 WorkingSetSize 降序，取前 300
pub fn memory_processes() -> Result<NativeProcessSnapshot, String> {
    unsafe {
        use windows::core::PWSTR;
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Foundation::ERROR_NO_MORE_FILES;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW,
        };

        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|_| "CreateToolhelp32Snapshot 失败".to_string())?;

        let mut entries: Vec<NativeProcess> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut first_succeeded = false;
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if let Err(e) = Process32FirstW(snap, &mut pe) {
            errors.push(format!("Process32FirstW 失败: {e}"));
        } else {
            first_succeeded = true;
            loop {
                let pid = pe.th32ProcessID;
                let name = wide_str(pe.szExeFile.as_ptr());

                let mut working_set = 0u64;
                let mut path = String::new();

                // R5b-M10：32 位进程在 LIMITED 权限下可能拿不到内存计数；
                // 先用 QUERY_INFORMATION|VM_READ，失败再退回 LIMITED（权限不足的进程仍可读路径）。
                let proc = match OpenProcess(
                    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                    false,
                    pid,
                )
                .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)) {
                    Ok(handle) => handle,
                    Err(e) => {
                        errors.push(format!("PID {pid} OpenProcess 失败: {e}"));
                        pe = std::mem::zeroed();
                        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                        if let Err(e) = Process32NextW(snap, &mut pe) {
                            if e.code() != ERROR_NO_MORE_FILES.into() {
                                errors.push(format!("PID {pid} 后进程枚举中断: {e}"));
                            }
                            break;
                        }
                        continue;
                    }
                };
                {
                    let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
                    pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                    match GetProcessMemoryInfo(proc, &mut pmc, pmc.cb) {
                        Ok(()) => {
                            working_set = pmc.WorkingSetSize as u64;
                        }
                        Err(e) => errors.push(format!("PID {pid} GetProcessMemoryInfo 失败: {e}")),
                    }
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    match QueryFullProcessImageNameW(
                        proc,
                        PROCESS_NAME_FORMAT(0),
                        PWSTR(buf.as_mut_ptr()),
                        &mut len,
                    )
                    {
                        Ok(()) => {
                            path = String::from_utf16_lossy(&buf[..len as usize]);
                        }
                        Err(e) => errors
                            .push(format!("PID {pid} QueryFullProcessImageNameW 失败: {e}")),
                    }
                    let _ = CloseHandle(proc);
                }

                entries.push(NativeProcess {
                    pid,
                    name,
                    working_set,
                    path,
                });

                pe = std::mem::zeroed();
                pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if let Err(e) = Process32NextW(snap, &mut pe) {
                    if e.code() != ERROR_NO_MORE_FILES.into() {
                        errors.push(format!("PID {pid} 后进程枚举中断: {e}"));
                    }
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);

        entries.sort_by(|a, b| b.working_set.cmp(&a.working_set));
        let truncated = entries.len() > 300 || errors.len() > 100;
        entries.truncate(300);
        if truncated {
            errors.push("采集结果达到上限，已截断".to_string());
        }
        let partial = !first_succeeded || !errors.is_empty();
        Ok(NativeProcessSnapshot {
            processes: entries,
            errors,
            partial,
        })
    }
}

