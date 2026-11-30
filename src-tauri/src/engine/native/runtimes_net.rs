//! B7 运行库检测/修复 + B8 网络连通性检测/修复。
//!
//! status 两个是只读采集（注册表 + API 枚举），repair 会跑系统命令，一律经 `system_tool`
//! 解析到 System32（v2-F7 红线，禁裸进程名）。


use crate::engine::systembin::system_tool;
use serde_json::{Value, json};
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW};
use super::common::*;
use super::registry::*;
use super::services::*;
// ==================== B7 runtimes_status：运行库检测 ====================

/// 运行库检测（原 PS 时代脚本 runtimes_status.ps1，已退役；S3）
///
/// VC++ 2015-2022 关键 dll 名单 —— **按架构分开**（v5 R-1）。
///
/// `vcruntime140_1.dll` 只随 **x64** 包分发：本机实测「Microsoft Visual C++ 2022 X64
/// Minimum Runtime」的 MSI File 表里有它，而「X86 Minimum Runtime」的 11 条 File 里**没有**
/// （它承载 `__CxxFrameHandler4` 的 64 位表式展开元数据，32 位不走这条路径）。
/// 两侧共用一份名单时，x86 项**永远判 fail**、修复动作在物理上不可能消除它 ⇒
/// 「运行库修复」点了永远不成功，还会回一句「可能被清理工具误删」倒打一耙。
/// 这条判据来自实物 MSI 的 File 表，不是文档推断；改名单前先复跑
/// `contract_tests::vc_dll_名单按架构分开` 的说明。
const VC_DLLS_X64: &[&str] = &["msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll", "concrt140.dll"];
const VC_DLLS_X86: &[&str] = &["msvcp140.dll", "vcruntime140.dll", "concrt140.dll"];

/// 覆盖：VC++ 2015-2022 x64/x86（注册表+dll）、.NET Framework 4.x/3.5、
/// DirectX 9.0c 附属组件、旧版 VC++ 2005-2013 信息级列举。
/// 代理串 → 端点列表（`http=127.0.0.1:7890;socks=...` 逐段拆；无端口保留 None，
/// 不折成 0）。R5b-M20：旧实现只探最后一段的端口，多协议串会漏判。
fn parse_proxy_endpoints(server: &str) -> Vec<(String, Option<u16>)> {
    let mut out = Vec::new();
    for seg in server.split(';') {
        let part = seg.trim();
        if part.is_empty() { continue; }
        let hostport = part.rsplit_once('=').map(|(_, v)| v.trim()).unwrap_or(part);
        if hostport.is_empty() { continue; }
        let hostport = strip_proxy_userinfo(hostport);
        if let Some(rest) = hostport.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                let host = format!("[{}]", &rest[..end]);
                let port = rest[end + 1..].strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                out.push((host, port));
                continue;
            }
        }
        match hostport.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => out.push((h.to_string(), p.parse::<u16>().ok())),
            _ => out.push((hostport.to_string(), None)),
        }
    }
    out
}

/// 代理串的 `scheme://user:pass@host` 与 `user:pass@host` 都只保留 host 段。
/// 该函数是回显、回环判定与监听探测的共同入口，禁止在调用点各写一份。
fn strip_proxy_userinfo(s: &str) -> &str {
    let body = s.rsplit_once("://").map(|(_, tail)| tail).unwrap_or(s);
    body.rsplit_once('@').map(|(_, host)| host).unwrap_or(body)
}

fn proxy_is_loopback(host: &str) -> bool {
    let host = strip_proxy_userinfo(host);
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn proxy_endpoint_text(host: &str, port: Option<u16>) -> String {
    let host = strip_proxy_userinfo(host);
    match port {
        Some(p) => format!("{host}:{p}"),
        None => format!("{host}:端口未知"),
    }
}

fn mask_proxy(s: &str) -> String {
    let body = strip_proxy_userinfo(s);
    let had_userinfo = s.rsplit_once('@').is_some();
    let mask = if body.starts_with(|c: char| c.is_ascii_digit()) {
        let parts: Vec<&str> = body.split('.').collect();
        if parts.len() >= 4 { format!("{}.*.*", parts[0]) } else { body.to_string() }
    } else if let Some(dot) = body.find('.') {
        format!("{}.*", &body[..dot])
    } else {
        body.to_string()
    };
    if had_userinfo { format!("***:***@{mask}") } else { mask }
}

/// PAC（AutoConfigURL）代理状态。
///
/// R5b-L02：`AutoConfigURL` 存在时，代理状态必须如实报告为 PAC，而不是
/// 「用户代理未启用」。返回 `(status, detail, evidence, repair_id)`。
fn pac_proxy_status(
    has_pac: bool,
    pac: &str,
    p_gpo: bool,
    p_enable: bool,
    p_server: &str,
) -> (Option<&'static str>, String, Vec<String>, Option<&'static str>) {
    if !has_pac {
        return (None, String::new(), Vec::new(), None);
    }
    let mut evidence = vec![format!("PAC（自动配置脚本）：{}", mask_proxy(pac))];
    let (status, detail) = if p_gpo {
        ("warn", "代理由组策略下发 PAC（由组织管理），本工具不提供修复入口".to_string())
    } else if p_enable && !p_server.is_empty() {
        evidence.push(format!("用户代理已启用：{}", mask_proxy(p_server)));
        ("warn", "已配置固定代理且启用 PAC，浏览器将同时应用两者".to_string())
    } else {
        ("ok", "检测到 PAC 自动配置脚本，系统代理未启用".to_string())
    };
    let repair = if p_gpo { None } else { Some("reset-pac") };
    (Some(status), detail, evidence, repair)
}

/// 单端点监听判定：Some(true/false) = 有结论；None = 不可判定（无端口 / 非本机 /
/// 双栈探针都不可用）。IPv4 与 IPv6 各探一次，任一在听即算在听。
fn endpoint_listening(host: &str, port: Option<u16>) -> Option<bool> {
    let Some(port) = port else { return None };
    if !proxy_is_loopback(host) { return None; }
    let probe = |addr: &str| -> Option<bool> {
        match std::net::TcpListener::bind((addr, port)) {
            Ok(_) => Some(false),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Some(true),
            Err(_) => None, // 地址族不可用 / 端口不可绑：不据此判定
        }
    };
    let probes = [probe("127.0.0.1"), probe("::1")];
    if probes.iter().any(|p| *p == Some(true)) { Some(true) }
    else if probes.iter().any(|p| p.is_some()) { Some(false) }
    else { None }
}

/// 外网连通性探测（受总 deadline 约束）。
///
/// R5b-L03：`resolve` 与 `connect` 均为可注入闭包（生产路径分别是 `to_socket_addrs`
/// 与 `TcpStream::connect_timeout`）。`resolve` 在独立线程执行，主线程只等剩余预算；
/// 串行探测共享同一个 `deadline`，超时立即收口返回，绝不无限等待黑洞 DNS。
fn probe_external_connectivity(
    resolve: &std::sync::Arc<dyn Fn(&str, u16) -> Option<Vec<std::net::SocketAddr>> + Send + Sync>,
    connect: &std::sync::Arc<dyn Fn(&std::net::SocketAddr, std::time::Duration) -> bool + Send + Sync>,
    deadline: std::time::Instant,
) -> (bool, Vec<String>) {
    use std::sync::mpsc::channel;
    const PER_CONNECT_CAP: std::time::Duration = std::time::Duration::from_millis(2500);
    let mut evidence = Vec::new();
    let mut ok = false;
    for (host, port) in [("223.5.5.5", 443u16), ("www.baidu.com", 443u16)] {
        if ok { break; }
        let now = std::time::Instant::now();
        if now >= deadline { break; }
        let remaining = deadline.saturating_duration_since(now);
        // DNS 解析在独立线程跑，主线程只等 remaining；超时即放弃该端点。
        let (tx, rx) = channel();
        let host_owned = host.to_string();
        let tx_owned = tx.clone();
        let resolve_arc = std::sync::Arc::clone(resolve);
        std::thread::spawn(move || {
            let _ = tx_owned.send(resolve_arc(&host_owned, port));
        });
        drop(tx);
        let addrs = match rx.recv_timeout(remaining) {
            Ok(Some(a)) => a,
            Ok(None) => {
                evidence.push(format!("外网 {host}:{port}：DNS 解析无结果"));
                continue;
            }
            Err(_) => {
                evidence.push(format!("外网 {host}:{port}：DNS 解析超时"));
                continue;
            }
        };
        if addrs.is_empty() {
            evidence.push(format!("外网 {host}:{port}：DNS 解析无结果"));
            continue;
        }
        for addr in addrs {
            if std::time::Instant::now() >= deadline { break; }
            let per_connect = deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(PER_CONNECT_CAP);
            if connect(&addr, per_connect) {
                ok = true;
                evidence.push(format!("外网 {host}:{port}：可达"));
                break;
            }
        }
    }
    if !ok && std::time::Instant::now() < deadline {
        // 兜底：仅验证 DNS 可解析也算一种连通性证据（与旧行为一致）。
        let (tx, rx) = channel();
        let tx_owned = tx.clone();
        let resolve_arc = std::sync::Arc::clone(resolve);
        std::thread::spawn(move || {
            let _ = tx_owned.send(resolve_arc("www.baidu.com", 443));
        });
        drop(tx);
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(Some(_)) => {
                ok = true;
                evidence.push("DNS 解析 www.baidu.com 成功".to_string());
            }
            _ => {
                evidence.push("外网探测不可达（TCP 443 与 DNS 解析均失败）".to_string());
            }
        }
    }
    (ok, evidence)
}

pub fn runtimes_status() -> Result<Value, String> {
    unsafe {
        let mut items: Vec<Value> = Vec::new();

        // ---- VC++ 2015-2022 x64/x86 ----
        // v5 R-2：系统盘不在 C: 时，硬编码路径会让**所有** dll 判缺失 ⇒ VC/DX 集体永久 fail。
        // 与 native/contextmenu.rs、systembin.rs 同口径走 %SystemRoot%，取不到才回落 C:\Windows。
        let sys_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        // v5 R-1：两份名单**必须分开**，判据见 VC_DLLS_X64 / VC_DLLS_X86 的注释。
        for arch in ["x64", "x86"] {
            let vc_dlls: &[&str] = if arch == "x64" { VC_DLLS_X64 } else { VC_DLLS_X86 };
            let (reg_path, dll_dir) = if arch == "x64" {
                (r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64", sys_root.join("System32"))
            } else {
                (r"SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x86", sys_root.join("SysWOW64"))
            };
            let dll_dir = dll_dir.display().to_string();
            let sk = to_wide(reg_path);
            let mut hk = HKEY::default();
            let installed = if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_ok() {
                let inst = reg_read_dword_u32(hk, "Installed").unwrap_or(0) == 1;
                let ver = reg_read_string(hk, "Version").unwrap_or_default();
                let _ = RegCloseKey(hk);
                (inst, ver)
            } else {
                (false, String::new())
            };
            let missing: Vec<&str> = vc_dlls.iter()
                .filter(|d| !std::path::Path::new(&format!("{dll_dir}\\{d}")).exists())
                .copied().collect();
            let (status, detail, evidence, repair) = if installed.0 && missing.is_empty() {
                ("ok", String::new(), vec![format!("注册表：{}", installed.1), format!("关键 dll 齐全（{dll_dir}）")], Value::Null)
            } else if !installed.0 && missing.is_empty() {
                ("ok", String::new(), vec!["注册表项缺失，但关键 dll 齐全".to_string()], Value::Null)
            } else if installed.0 && !missing.is_empty() {
                let mut ev = vec![format!("注册表：{}", installed.1)];
                for m in &missing { ev.push(format!("{dll_dir}\\{m} 缺失")); }
                ("fail", "VC++ 运行库已安装但关键 dll 缺失（可能被清理工具误删）".to_string(), ev,
                    json!({"id": format!("vc-{arch}"), "name": format!("VC++ 2015-2022 {}", arch.to_uppercase())}))
            } else {
                let mut ev = vec!["注册表：未安装".to_string()];
                for m in &missing { ev.push(format!("{dll_dir}\\{m} 缺失")); }
                ("fail", format!("VC++ 2015-2022 {arch} 未安装"), ev,
                    json!({"id": format!("vc-{arch}"), "name": format!("VC++ 2015-2022 {}", arch.to_uppercase())}))
            };
            items.push(json!({
                "id": format!("vc-{arch}"), "status": status, "evidence": evidence,
                "detail": detail, "repair": repair,
            }));
        }

        // ---- .NET Framework 4.x ----
        let release_map: [(u32, &str); 9] = [
            (533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"), (461308, "4.7.1"),
            (460798, "4.7"), (394802, "4.6.2"), (393295, "4.6"), (379893, "4.5.2"), (378389, "4.5"),
        ];
        let ndp_path = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
        let sk = to_wide(ndp_path);
        let mut hk = HKEY::default();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_ok() {
            let install = reg_read_dword_u32(hk, "Install").unwrap_or(0) == 1;
            let release = reg_read_dword_u32(hk, "Release").unwrap_or(0);
            let _ = RegCloseKey(hk);
            if install && release > 0 {
                let mut ver_name = format!("4.x（Release {release}）");
                for (rv, name) in &release_map {
                    if release >= *rv { ver_name = format!("{name}（Release {release}）"); break; }
                }
                let (status, detail, repair) = if release >= 528040 {
                    ("ok", String::new(), Value::Null)
                } else {
                    ("warn", ".NET Framework 低于 4.8，部分新软件可能无法运行".to_string(),
                        json!({"id": "netfx48", "name": ".NET Framework 4.8"}))
                };
                items.push(json!({
                    "id": "netfx4x", "status": status, "evidence": [ver_name],
                    "detail": detail, "repair": repair,
                }));
            } else {
                items.push(json!({
                    "id": "netfx4x", "status": "fail", "evidence": ["注册表：未安装"],
                    "detail": ".NET Framework 4.x 未安装",
                    "repair": {"id": "netfx48", "name": ".NET Framework 4.8"},
                }));
            }
        } else {
            items.push(json!({
                "id": "netfx4x", "status": "fail", "evidence": ["注册表：未安装"],
                "detail": ".NET Framework 4.x 未安装",
                "repair": {"id": "netfx48", "name": ".NET Framework 4.8"},
            }));
        }

        // ---- .NET Framework 3.5 ----
        let ndp35_path = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";
        let sk = to_wide(ndp35_path);
        let mut hk = HKEY::default();
        let net35_installed = if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_ok() {
            let inst = reg_read_dword_u32(hk, "Install").unwrap_or(0) == 1;
            let _ = RegCloseKey(hk);
            inst
        } else { false };
        // 可选功能状态：用注册表判断即可（Get-WindowsOptionalFeature 需要 DISM，从简）
        if net35_installed {
            items.push(json!({
                "id": "netfx35", "status": "ok", "evidence": [".NET Framework 3.5 已启用"],
                "detail": "", "repair": null,
            }));
        } else {
            items.push(json!({
                "id": "netfx35", "status": "warn", "evidence": ["注册表/可选功能：未启用"],
                "detail": ".NET Framework 3.5 未启用（部分老游戏/老软件需要）",
                "repair": {"id": "netfx35", "name": ".NET Framework 3.5（DISM 启用）"},
            }));
        }

        // ---- DirectX 9.0c 附属组件 ----
        let dx9_dlls = ["d3dx9_43.dll", "d3dx9_42.dll", "d3dx11_43.dll", "d3dx10_43.dll",
                        "d3dcompiler_43.dll", "xinput1_3.dll", "xaudio2_7.dll"];
        let mut dx_missing: Vec<&str> = Vec::new();
        // v5 R-2：同 VC++ 段，一律从 %SystemRoot% 派生，不写死 C:\Windows
        let sys32 = sys_root.join("System32");
        let wow64 = sys_root.join("SysWOW64");
        for dll in &dx9_dlls {
            let in64 = sys32.join(dll).exists();
            let in86 = wow64.join(dll).exists();
            if !in64 && !in86 { dx_missing.push(dll); }
        }
        let mut dx_evidence: Vec<String> = Vec::new();
        // RAINZ 对标 B1：DX9 附属组件属**可选遗留组件**（只在跑依赖 DX9 的老游戏/老软件时才需要），
        // 而微软已下架独立安装包 —— 本工具给不出一条能收敛的一键修复。此前判 fail 的后果是
        // 「雷达恒红 + 永久挂一条无法处置的异常」，与 RAINZ 侧同一能力（Jun2010 redist）相比
        // 反而更刺眼（且 RAINZ 只用 `/Q /T:` 解包、从不执行 DXSETUP，等于空转）。
        // 改为 warn：如实表达「缺件，但本机没有自动修复路径」，并给出可行的替代手段。
        // 注意 DX12 系统组件缺失**仍判 fail** —— 那是系统完整性受损，处置路径明确。
        let mut dx_status = "ok";
        let mut dx_detail = String::new();
        if !dx_missing.is_empty() {
            dx_status = "warn";
            dx_detail = "DirectX 9.0c 附属组件缺失：只在运行依赖 DirectX 9 的老游戏/老软件时才会报错。微软已下架独立安装包，本工具不提供一键修复".to_string();
            for m in &dx_missing { dx_evidence.push(format!("{m} 缺失（System32 与 SysWOW64 均未找到）")); }
            dx_evidence.push("补齐方式：安装任意自带 DirectX 9 组件的游戏，或先做系统文件修复（sfc /scannow）".to_string());
        } else {
            dx_evidence.push("DirectX 9.0c 关键附属组件齐全".to_string());
        }
        // DX12 系统组件
        for dll in ["d3d12.dll", "d3d12core.dll"] {
            if !sys32.join(dll).exists() {
                dx_status = "fail";
                dx_evidence.push(format!("System32\\{dll} 缺失（DX12 系统组件，建议系统文件修复）"));
            }
        }
        items.push(json!({
            "id": "dx9", "status": dx_status, "evidence": dx_evidence,
            "detail": dx_detail, "repair": null,
        }));

        // ---- 旧版 VC++ 2005-2013（信息级） ----
        let mut old_vc: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        // A1-M11（v7.2 P1）：注册表打不开不能写「未发现」——那是把「读不到」当成
        // 「不存在」的断言。逐处计数，证据行如实说明无法确认。
        let mut uninst_unreadable = 0usize;
        for uninst_path in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ] {
            let sk = to_wide(uninst_path);
            let mut hk = HKEY::default();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_err() {
                uninst_unreadable += 1;
                continue;
            }
            for sub in reg_enum_subkeys(hk) {
                let sub_path = format!("{uninst_path}\\{sub}");
                let ssk = to_wide(&sub_path);
                let mut shk = HKEY::default();
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(ssk.as_ptr()), Some(0), KEY_READ, &mut shk).is_err() {
                    uninst_unreadable += 1;
                    continue;
                }
                if let Some(dn) = reg_read_string(shk, "DisplayName") {
                    if dn.starts_with("Microsoft Visual C++ 2005") || dn.starts_with("Microsoft Visual C++ 2008")
                        || dn.starts_with("Microsoft Visual C++ 2010") || dn.starts_with("Microsoft Visual C++ 2012")
                        || dn.starts_with("Microsoft Visual C++ 2013") {
                        if dn.contains("Redistributable") { old_vc.insert(dn); }
                    }
                }
                let _ = RegCloseKey(shk);
            }
            let _ = RegCloseKey(hk);
        }
        let old_evidence: Vec<String> = if old_vc.is_empty() {
            if uninst_unreadable > 0 {
                vec![format!(
                    "有 {uninst_unreadable} 处卸载键无法读取，无法确认是否装有旧版 VC++（2005-2013）"
                )]
            } else {
                vec!["未发现旧版 VC++（2005-2013）".to_string()]
            }
        } else {
            let mut v: Vec<String> = old_vc.into_iter().collect();
            if uninst_unreadable > 0 {
                v.push(format!("另有 {uninst_unreadable} 处卸载键无法读取，清单可能不完整"));
            }
            v
        };
        items.push(json!({
            "id": "vc-old", "status": "info", "evidence": old_evidence,
            "detail": "信息级：仅列出已装版本，不判定异常", "repair": null,
        }));

        // ---- summary ----
        let ok = items.iter().filter(|i| i.get("status").and_then(|s| s.as_str()) == Some("ok")).count();
        let warn = items.iter().filter(|i| i.get("status").and_then(|s| s.as_str()) == Some("warn")).count();
        let fail = items.iter().filter(|i| i.get("status").and_then(|s| s.as_str()) == Some("fail")).count();
        Ok(json!({
            "items": items,
            "summary": {"total": items.len(), "ok": ok, "warn": warn, "fail": fail},
        }))
    }
}

/// `IP_ADAPTER_ADDRESSES.OperStatus` 的文案映射（R5b-M03）：数值必须来自 crate 常量，
/// 不抄 RFC 数字——旧实现把 2 写成 Connecting、3 写成 Disconnecting、7 写成
/// MediaDisconnected，三档全错。
pub(super) fn oper_status_text(oper: windows::Win32::NetworkManagement::Ndis::IF_OPER_STATUS) -> &'static str {
    use windows::Win32::NetworkManagement::Ndis::{
        IfOperStatusDormant, IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent,
        IfOperStatusTesting, IfOperStatusUp,
    };
    if oper == IfOperStatusUp { "Up" }
    else if oper == IfOperStatusDown { "Down" }
    else if oper == IfOperStatusTesting { "Testing" }
    else if oper == IfOperStatusDormant { "Dormant" }
    else if oper == IfOperStatusNotPresent { "NotPresent" }
    else if oper == IfOperStatusLowerLayerDown { "LowerLayerDown" }
    else { "Unknown" }
}

/// 读取 WinHTTP 默认代理（A6-M08）：走 WinHTTP API，不再解析 `netsh` 的本地化 stdout。
///
/// 返回 `Some(Some(server))` = 已配置命名代理；`Some(None)` = 明确未配置；
/// `None` = API 读取失败（未知，不得当成「无代理」）。PWSTR 由系统分配，必须 GlobalFree。
fn winhttp_proxy_native() -> Option<Option<String>> {
    use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows::Win32::Networking::WinHttp::{
        WinHttpGetDefaultProxyConfiguration, WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_PROXY_INFO,
    };
    let mut info = WINHTTP_PROXY_INFO::default();
    unsafe {
        WinHttpGetDefaultProxyConfiguration(&mut info).ok()?;
        let proxy = if info.lpszProxy.is_null() {
            None
        } else {
            Some(info.lpszProxy.to_string().unwrap_or_default())
        };
        if !info.lpszProxy.is_null() {
            let _ = GlobalFree(Some(HGLOBAL(info.lpszProxy.0 as _)));
        }
        if !info.lpszProxyBypass.is_null() {
            let _ = GlobalFree(Some(HGLOBAL(info.lpszProxyBypass.0 as _)));
        }
        if info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
            Some(proxy.filter(|s| !s.trim().is_empty()))
        } else {
            Some(None)
        }
    }
}

/// 网络连通性检测（原 PS 时代脚本 netcheck_status.ps1，已退役；S3 简化版）
///
/// 覆盖：网卡枚举、IP 配置、DHCP 服务、DNS 配置、代理设置、连通性探测。
/// 网卡高级属性（Get-NetAdapterAdvancedProperty）暂未实现（S2 完善）。
pub fn netcheck_status() -> Result<Value, String> {
    unsafe {
        use windows::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GetIfEntry2, IP_ADAPTER_ADDRESSES_LH as IP_ADAPTER_ADDRESSES, MIB_IF_ROW2,
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        };
        use windows::Win32::NetworkManagement::Ndis::NET_IF_ADMIN_STATUS_DOWN;
        use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
        use std::net::ToSocketAddrs;

        const AF_UNSPEC: u32 = 0;
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;

        let mut buf_len: u32 = 32 * 1024;
        let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
        let ret = GetAdaptersAddresses(AF_UNSPEC, flags, None, Some(buf.as_mut_ptr() as *mut _), &mut buf_len);
        if ret == 111 {
            buf = vec![0u8; buf_len as usize];
            let ret = GetAdaptersAddresses(AF_UNSPEC, flags, None, Some(buf.as_mut_ptr() as *mut _), &mut buf_len);
            if ret != 0 { return Err(format!("GetAdaptersAddresses 失败 (错误 {ret})")); }
        } else if ret != 0 {
            return Err(format!("GetAdaptersAddresses 失败 (错误 {ret})"));
        }

        #[derive(Clone)]
        struct NicInfo {
            name: String, status: String, speed: String, is_virtual: bool, disabled: bool,
            ipv4: Vec<String>, gateway: Option<String>, dns: Vec<String>,
            dhcp_enabled: bool, if_index: u32,
        }

        let mut nics: Vec<NicInfo> = Vec::new();
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES;
        while !p.is_null() {
            let a = &*p;
            // 过滤回环和隧道
            if a.IfType == 24 || a.IfType == 131 { p = a.Next; continue; }
            let name = wide_str(a.FriendlyName.0);
            // R5b-M03（v7.2 C06）：OperStatus 用 crate 常量对照（旧实现抄数字且抄错档），
            // 管理态另查 GetIfEntry2.AdminStatus ——「被禁用」不是 OperStatus 的取值，
            // 旧实现的 status=="Disabled" 恒空，enable-adapter 整条死路径。
            let oper = a.OperStatus;
            let status = oper_status_text(oper).to_string();
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            row.InterfaceIndex = a.Anonymous1.Anonymous.IfIndex;
            let disabled = GetIfEntry2(&mut row).0 == 0 && row.AdminStatus == NET_IF_ADMIN_STATUS_DOWN;
            let speed_mbps = a.TransmitLinkSpeed / 1_000_000;
            let speed = if speed_mbps >= 1000 {
                format!("{:.0} Gbps", speed_mbps as f64 / 1000.0)
            } else {
                format!("{speed_mbps} Mbps")
            };
            let is_virtual = a.IfType == 53 || a.IfType == 144 || name.contains("Virtual")
                || name.contains("VPN") || name.contains("Hyper-V") || name.contains("VMware")
                || name.contains("VirtualBox");
            let mut ipv4: Vec<String> = Vec::new();
            let mut up = a.FirstUnicastAddress;
            while !up.is_null() {
                let u = &*up;
                let addr = u.Address.lpSockaddr;
                if !addr.is_null() && (*addr).sa_family == AF_INET {
                    let sin = addr as *const SOCKADDR_IN;
                    let ip = (*sin).sin_addr.S_un.S_addr.to_le_bytes();
                    ipv4.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                }
                up = u.Next;
            }
            let mut gateway: Option<String> = None;
            let mut gp = a.FirstGatewayAddress;
            while !gp.is_null() {
                let g = &*gp;
                let addr = g.Address.lpSockaddr;
                if !addr.is_null() && (*addr).sa_family == AF_INET {
                    let sin = addr as *const SOCKADDR_IN;
                    let ip = (*sin).sin_addr.S_un.S_addr.to_le_bytes();
                    gateway = Some(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                    break;
                }
                gp = g.Next;
            }
            let mut dns: Vec<String> = Vec::new();
            let mut dp = a.FirstDnsServerAddress;
            while !dp.is_null() {
                let d = &*dp;
                let addr = d.Address.lpSockaddr;
                if !addr.is_null() && (*addr).sa_family == AF_INET {
                    let sin = addr as *const SOCKADDR_IN;
                    let ip = (*sin).sin_addr.S_un.S_addr.to_le_bytes();
                    dns.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                }
                dp = d.Next;
            }
            nics.push(NicInfo {
                name, status, speed, is_virtual, disabled, ipv4, gateway, dns,
                dhcp_enabled: a.Anonymous2.Flags & 0x04 != 0, // IP_ADAPTER_DHCP_ENABLED
                if_index: a.Anonymous1.Anonymous.IfIndex,
            });
            p = a.Next;
        }

        let physical: Vec<&NicInfo> = nics.iter().filter(|n| !n.is_virtual).collect();
        let up_list: Vec<&&NicInfo> = physical.iter().filter(|n| n.status == "Up").collect();
        let disabled_list: Vec<&&NicInfo> = physical.iter().filter(|n| n.disabled).collect();
        let bad_list: Vec<&&NicInfo> = physical.iter().filter(|n| n.status != "Up").collect();

        let mut items: Vec<Value> = Vec::new();

        // ---- 1. 网卡 ----
        let mut adapter_evidence: Vec<String> = Vec::new();
        for n in &up_list {
            adapter_evidence.push(format!("网卡 {}：Up，{}", n.name, n.speed));
        }
        let (adapter_status, adapter_detail, adapter_repair) = if !up_list.is_empty() {
            if !disabled_list.is_empty() {
                let names: Vec<&str> = disabled_list.iter().map(|n| n.name.as_str()).collect();
                for n in &bad_list { adapter_evidence.push(format!("网卡 {}：{}", n.name, n.status)); }
                ("warn", "存在被禁用的网卡".to_string(), json!({
                    "id": "enable-adapter",
                    "name": names.first().copied().unwrap_or(""),
                    "names": names,
                }))
            } else {
                ("ok", String::new(), Value::Null)
            }
        } else if !bad_list.is_empty() {
            for n in &bad_list { adapter_evidence.push(format!("网卡 {}：{}", n.name, n.status)); }
            if !disabled_list.is_empty() {
                let names: Vec<&str> = disabled_list.iter().map(|n| n.name.as_str()).collect();
                ("fail", "没有可用网卡".to_string(), json!({
                    "id": "enable-adapter",
                    "name": names.first().copied().unwrap_or(""),
                    "names": names,
                }))
            } else {
                ("fail", "没有可用网卡".to_string(), Value::Null)
            }
        } else {
            ("unknown", "未枚举到物理网卡".to_string(), Value::Null)
        };
        items.push(json!({"id": "adapter", "status": adapter_status, "evidence": adapter_evidence, "detail": adapter_detail, "repair": adapter_repair}));

        // ---- 2. IP 配置 ----
        let up_nics: Vec<&NicInfo> = nics.iter().filter(|n| n.status == "Up").collect();
        let mut has_apipa = false;
        let mut has_gateway = false;
        let mut has_valid_ip = false;
        let mut ip_evidence: Vec<String> = Vec::new();
        for n in &up_nics {
            for ip in &n.ipv4 {
                let iface = format!("网卡 {}：{}", n.name, ip);
                if ip.starts_with("169.254.") {
                    has_apipa = true;
                    ip_evidence.push(format!("{iface}（APIPA，未从 DHCP 取到地址）"));
                } else {
                    has_valid_ip = true;
                    ip_evidence.push(iface);
                }
            }
            if let Some(gw) = &n.gateway {
                has_gateway = true;
                ip_evidence.push(format!("默认网关 {gw}（{}）", n.name));
            }
        }
        let (ip_status, ip_detail) = if has_apipa {
            ("fail", "网卡持有 169.254 自动私有地址，DHCP 未取到有效地址".to_string())
        } else if has_valid_ip && has_gateway {
            ("ok", String::new())
        } else if has_valid_ip {
            ("warn", "有 IPv4 地址但没有默认网关（可能为孤立网络或静态配置）".to_string())
        } else {
            ("unknown", "未取到有效 IPv4 配置".to_string())
        };
        items.push(json!({"id": "ipconfig", "status": ip_status, "evidence": ip_evidence, "detail": ip_detail}));

        // ---- 3. DHCP 服务 ----
        let dhcp_in_use = up_nics.iter().any(|n| n.dhcp_enabled);
        let dhcp_svc = service_status_query("Dhcp");
        let (dhcp_status, dhcp_detail, dhcp_repair, dhcp_evidence) = match dhcp_svc {
            ServiceQuery::NotFound => ("warn", "未找到 Dhcp 服务".to_string(), Value::Null, vec!["Dhcp 服务：未找到".to_string()]),
            ServiceQuery::Unknown => ("warn", "Dhcp 服务查询失败（权限或 SCM 异常）".to_string(), Value::Null, vec!["Dhcp 服务：查询失败".to_string()]),
            ServiceQuery::State(state) => {
                // B03（方案 R5e-L04）：裸 4 / 1 换成服务状态常量。
                let state_str = match state {
                    super::services::SVC_RUNNING => "Running",
                    super::services::SVC_STOPPED => "Stopped",
                    _ => "Unknown",
                };
                let ev = format!("Dhcp 服务：{state_str}；DHCP 网卡启用：{dhcp_in_use}");
                if state == super::services::SVC_RUNNING {
                    ("ok", "Dhcp 服务运行正常".to_string(), Value::Null, vec![ev])
                } else if dhcp_in_use {
                    ("fail", "有网卡使用 DHCP（自动获取 IP），但 DHCP 服务未运行".to_string(),
                        json!({"id": "start-dhcp"}), vec![ev])
                } else {
                    ("warn", "当前网卡均使用静态 IP（不依赖 DHCP），DHCP 服务未运行属正常".to_string(),
                        json!({"id": "start-dhcp"}), vec![ev])
                }
            }
        };
        items.push(json!({"id": "dhcp", "status": dhcp_status, "evidence": dhcp_evidence, "detail": dhcp_detail, "repair": dhcp_repair}));

        // ---- 4. DNS ----
        let dns_query = service_status_query("Dnscache");
        let mut dns_evidence: Vec<String> = Vec::new();
        let mut dns_unknown = false;
        let dns_svc = match dns_query {
            ServiceQuery::State(state) => Some(state),
            ServiceQuery::NotFound => None,
            ServiceQuery::Unknown => {
                dns_unknown = true;
                dns_evidence.push("Dnscache 服务：查询失败".to_string());
                None
            }
        };
        if let Some(state) = dns_svc {
            // B03（方案 R5e-L04）：裸 4 / 1 换成服务状态常量。
            let state_str = match state {
                super::services::SVC_RUNNING => "Running",
                super::services::SVC_STOPPED => "Stopped",
                _ => "Unknown",
            };
            dns_evidence.push(format!("Dnscache 服务：{state_str}"));
        }
        let mut has_dns = false;
        for n in &up_nics {
            if !n.dns.is_empty() {
                has_dns = true;
                dns_evidence.push(format!("DNS {}：{}", n.name, n.dns.join(", ")));
            }
        }
        // B03（方案 R5e-L04）：裸 4 换成服务状态常量。
        let dns_svc_stopped = dns_svc.map(|s| s != super::services::SVC_RUNNING).unwrap_or(false);
        let (dns_status, dns_detail, dns_repair) = if dns_unknown {
            ("warn", "DNS Client 服务查询失败，无法确认其运行状态".to_string(), Value::Null)
        } else if dns_svc_stopped || !has_dns {
            if dns_svc_stopped {
                ("fail", "DNS Client 服务未运行".to_string(), json!({"id": "start-dnscache"}))
            } else {
                let active_idx = up_nics.iter().find(|n| n.gateway.is_some())
                    .map(|n| n.if_index)
                    .or_else(|| up_nics.first().map(|n| n.if_index));
                let repair = if let Some(idx) = active_idx {
                    json!({"id": "reset-dns", "interfaceIndex": idx})
                } else { Value::Null };
                ("fail", "所有网卡均未配置 DNS 服务器".to_string(), repair)
            }
        } else {
            ("ok", String::new(), Value::Null)
        };
        items.push(json!({"id": "dns", "status": dns_status, "evidence": dns_evidence, "detail": dns_detail, "repair": dns_repair}));

        // ---- 5. 代理 ----
        let mut proxy_evidence: Vec<String> = Vec::new();
        let mut proxy_status = "unknown";
        let mut proxy_detail = String::new();
        let mut proxy_repair = Value::Null;
        let ie_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let sk = to_wide(ie_path);
        let mut hk = HKEY::default();
        let (p_enable, p_server, p_pac) = if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sk.as_ptr()), Some(0), KEY_READ, &mut hk).is_ok() {
            let enable = reg_read_dword_u32(hk, "ProxyEnable").unwrap_or(0) == 1;
            let server = reg_read_string(hk, "ProxyServer").unwrap_or_default();
            let pac = reg_read_string(hk, "AutoConfigURL").unwrap_or_default();
            let _ = RegCloseKey(hk);
            (enable, server, pac)
        } else { (false, String::new(), String::new()) };
        // 组策略代理
        let gpo_path = r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
        let gsk = to_wide(gpo_path);
        let mut ghk = HKEY::default();
        let p_gpo = if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(gsk.as_ptr()), Some(0), KEY_READ, &mut ghk).is_ok() {
            let g = reg_read_dword_u32(ghk, "ProxyEnable").unwrap_or(0) == 1;
            let _ = RegCloseKey(ghk);
            g
        } else { false };
        // A6-M08：WinHTTP 代理走 WinHTTP API，判据不再依赖 `netsh` 的本地化输出；
        // API 读取失败是「未知」，不能当成「无代理」。
        let winhttp_proxy = winhttp_proxy_native();
        let winhttp_has_proxy = matches!(winhttp_proxy, Some(Some(_)));
        // R5b-L02：PAC（AutoConfigURL）存在时是独立状态——既不等于「用户代理未启用」，
        // 也不等于固定代理。旧实现只读 ProxyEnable/ProxyServer，PAC 存在时落入
        // 「未启用」分支，UI 会给出错误的修复建议。
        let (pac_status, pac_detail, pac_evidence, pac_repair) = pac_proxy_status(
            !p_pac.trim().is_empty(), &p_pac, p_gpo, p_enable, &p_server,
        );
        if let Some(st) = pac_status {
            proxy_status = st;
            proxy_detail = pac_detail;
            proxy_evidence.extend(pac_evidence);
            if let Some(rep) = pac_repair {
                proxy_repair = json!({"id": rep});
            }
        } else if p_gpo {
            proxy_status = "warn";
            proxy_evidence.push("检测到组策略下发的代理（由组织管理）".to_string());
            proxy_detail = "代理由组策略下发，本工具不提供修复入口".to_string();
        } else if p_enable && !p_server.is_empty() {
            proxy_evidence.push(format!("用户代理已启用：{}", mask_proxy(&p_server)));
            // R5b-M20：逐段探测全部端点（含 IPv6）；无端口/不可判定一律不给修复入口
            let endpoints = parse_proxy_endpoints(&p_server);
            let mut any_listening = false;
            let mut any_unknown = false;
            let is_loopback = endpoints.iter().any(|(h, _)| proxy_is_loopback(h));
            for (h, port) in &endpoints {
                match endpoint_listening(h, *port) {
                    Some(true) => any_listening = true,
                    Some(false) => {}
                    None => any_unknown = true,
                }
            }
            let ep_text = endpoints
                .iter()
                .map(|(h, p)| proxy_endpoint_text(h, *p))
                .collect::<Vec<_>>()
                .join("、");
            proxy_evidence.push(format!(
                "代理端点：{}（{}）",
                ep_text,
                if any_listening { "有监听" } else if any_unknown { "未判定" } else { "无监听" }
            ));
            if is_loopback && !any_listening {
                if any_unknown || endpoints.is_empty() {
                    proxy_status = "ok";
                    proxy_detail = "代理指向本机，但端口无法确认是否在监听（未判定，不提供修复入口）".to_string();
                } else {
                    proxy_status = "warn";
                    proxy_detail = "代理指向本机但无进程监听该端口（残留代理，典型「能连但打不开网页」根因）".to_string();
                    proxy_repair = json!({"id": "disable-user-proxy"});
                }
            } else {
                proxy_status = "ok";
                proxy_detail = "检测到用户自配代理（属合法配置，不做改动）".to_string();
            }
        } else {
            proxy_evidence.push("用户代理（WinINET）：未启用".to_string());
        }
        if let Some(Some(server)) = &winhttp_proxy {
            proxy_evidence.push(format!("系统代理（WinHTTP）：{}", mask_proxy(server)));
        }
        if winhttp_proxy.is_none() {
            proxy_evidence.push("系统代理（WinHTTP）：读取失败，未判定".to_string());
        }
        // R5b-L07：组策略下发时代理由组织管理，重置入口会被策略写回（假修复），
        // 也不能用 WinHTTP 文案覆盖「由组织管理」的说明。层信息仍在 evidence 里。
        if winhttp_has_proxy && !p_gpo {
            if proxy_status == "ok" { proxy_status = "warn"; }
            proxy_detail = "WinHTTP 层配置了代理，可能影响系统服务联网".to_string();
            proxy_repair = json!({"id": "reset-winhttp"});
        }
        if proxy_status == "unknown" {
            proxy_status = "ok";
            if proxy_detail.is_empty() { proxy_detail = "未检测到代理".to_string(); }
        }
        items.push(json!({"id": "proxy", "status": proxy_status, "evidence": proxy_evidence, "detail": proxy_detail, "repair": proxy_repair}));

        // ---- 6. 连通性 ----
        let mut net_evidence: Vec<String> = Vec::new();
        let gw_ip = up_nics.iter().find_map(|n| n.gateway.clone());
        let mut gw_ok = false;
        if let Some(gw) = &gw_ip {
            // TCP 探测网关 445/80（ICMP 可能被防火墙拦截）
            for port in [445u16, 80] {
                if let Ok(stream) = std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::new(gw.parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::new(0,0,0,0))), port),
                    std::time::Duration::from_millis(2500))
                {
                    gw_ok = true;
                    net_evidence.push(format!("网关 {gw}：TCP {port} 可达"));
                    drop(stream);
                    break;
                }
            }
            if !gw_ok { net_evidence.push(format!("网关 {gw}：不可达")); }
        } else {
            net_evidence.push("无默认网关，跳过网关探测".to_string());
        }
        // R5b-L03：外网探测必须受**总 deadline** 约束。旧实现每个 connect 各自 2.5s 超时，
        // 但 `to_socket_addrs` 是同步阻塞、没有超时（黑洞 DNS 可挂十几秒），且多个端点
        // 串行累加。这里给整段探测 8s 总预算：DNS 解析在独立线程跑、主线程用
        // `recv_timeout` 等剩余预算，串行探测共享同一 deadline，任何一环超时立即收口。
        const PROBE_TOTAL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);
        let deadline = std::time::Instant::now() + PROBE_TOTAL_DEADLINE;
        let resolve: std::sync::Arc<dyn Fn(&str, u16) -> Option<Vec<std::net::SocketAddr>> + Send + Sync> =
            std::sync::Arc::new(|h, p| (h, p).to_socket_addrs().ok().map(|i| i.collect()));
        let connect: std::sync::Arc<dyn Fn(&std::net::SocketAddr, std::time::Duration) -> bool + Send + Sync> =
            std::sync::Arc::new(|addr, timeout| std::net::TcpStream::connect_timeout(addr, timeout).is_ok());
        let (net_ok, probe_evidence) = probe_external_connectivity(&resolve, &connect, deadline);
        net_evidence.extend(probe_evidence);
        let (net_status, net_detail) = if gw_ok && net_ok {
            ("ok", String::new())
        } else if gw_ok {
            ("warn", "网关可达但外网不通（出口/运营商问题，本机无修复项）".to_string())
        } else {
            ("fail", "网关不可达（本地链路问题）".to_string())
        };
        items.push(json!({"id": "connectivity", "status": net_status, "evidence": net_evidence, "detail": net_detail}));

        // nicProps：从简实现，physical 为空数组，virtual 列出虚拟网卡
        let virtual_nics: Vec<Value> = nics.iter().filter(|n| n.is_virtual).map(|n| json!({
            "name": n.name, "status": n.status, "writable": false,
        })).collect();
        let nic_props = json!({
            "physical": [], "virtual": virtual_nics, "writableOnly": true,
        });

        Ok(json!({
            "items": items,
            "nicProps": nic_props,
            // R5b-M05：与同域其它时间戳同口径（SystemTime Debug 形态不是 ISO，前端无法可靠展示）。
            "collectedAt": crate::engine::delete_manifest::iso_now(),
        }))
    }
}

// ==================== B7 runtimes_repair：运行库修复 ====================

/// 运行库修复（对应 runtimes_repair_*.ps1，S3）
///
/// 静默执行安装包或 dism.exe，检查退出码。
/// 返回 (success, message)。
/// 退出码 0/3010/1638 视为成功。
/// 装包 / DISM 的超时上限（v5 R-3）。
///
/// 旧写法是裸 `.output()`：msiexec 撞上「另一个安装正在进行」挂住、或 DISM 卡在源下载时，
/// 这条 IPC **永不返回** —— 前端按钮卡在「安装中…」，运行库页整块失去响应。
/// 上游 Electron 轨带 `timeout: 600000`（`runtimes-scripts.js` 按动作 300/300/600s），
/// 迁移时被丢掉。这里取最宽的一档 600s：DISM 启用 NetFx3 可能要走 Windows Update。
pub const REDIST_INSTALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

pub fn runtimes_repair(action_id: &str, installer_path: Option<&str>) -> Result<(bool, String), String> {
    let (program, args): (&str, Vec<&str>) = match action_id {
        "vc-x64" | "vc-x86" => {
            let path = installer_path.ok_or("缺少安装包路径")?;
            (path, vec!["/install", "/quiet", "/norestart"])
        }
        "netfx48" => {
            let path = installer_path.ok_or("缺少安装包路径")?;
            (path, vec!["/q", "/norestart"])
        }
        "netfx35" => {
            ("dism.exe", vec!["/Online", "/Enable-Feature", "/FeatureName:NetFx3", "/All", "/NoRestart"])
        }
        _ => return Err(format!("未知的修复动作: {action_id}")),
    };

    crate::engine::log::write_log("info", &format!("运行库修复开始: {action_id}"));
    // v6-K01（P0-2）：系统工具与外部安装包**拆两个入口**——dism.exe 走 system_tool
    // 硬钉（解析到 System32，防搜索顺序劫持）；安装包绝对路径走 explicit_tool_path
    // （裸名会落 CreateProcess 搜索顺序：exe 目录 → 父 CWD → System32，便携版/提权
    // 实例的前两位可写）。旧写法两者共用 system_tool，靠「安装包不在 PINNED 原样
    // 放行」侥幸正确——拆开后类型系统保证安装包不再可能裸名穿透。
    let exe = if action_id == "netfx35" {
        crate::engine::systembin::system_tool(program)?
    } else {
        crate::engine::systembin::explicit_tool_path(program)?
    };
    let out = crate::engine::systembin::quiet_cmd_timeout(
        exe,
        &args,
        REDIST_INSTALL_TIMEOUT,
    )
    .map_err(|e| format!("执行安装程序失败: {e}"))?;

    let code = out.status.code().unwrap_or(-1);
    let (success, message) = match code {
        0 => (true, "安装成功".into()),
        3010 => (true, "安装成功，需重启电脑后完全生效".into()),
        1638 => (true, "已安装相同或更新版本，无需重复安装".into()),
        _ => (false, format!("安装失败，退出码 {code}")),
    };

    if success {
        crate::engine::log::write_log("info", &format!("运行库修复完成: {action_id} ({message})"));
    } else {
        let stderr = crate::engine::systembin::decode_native_output(&out.stderr).chars().take(200).collect::<String>();
        crate::engine::log::write_log("warn", &format!("运行库修复失败: {action_id} exit={code} {stderr}"));
    }

    Ok((success, message))
}
// ==================== B8 netcheck_repair：网络修复 ====================

/// 网络检测修复（对应 netcheck_repair_*.ps1，S3）
///
/// 6 个修复动作：enable-adapter / reset-dns / start-dhcp / start-dnscache /
/// disable-user-proxy / reset-winhttp。
/// 返回 {ok, message}。
pub fn netcheck_repair(action_id: &str, repair: &Value) -> Result<Value, String> {
    match action_id {
        "enable-adapter" => {
            // R5b-M03：逐张下发。旧实现把多张网卡名 join(",") 塞进单个 name 参数，
            // `netsh interface set interface name=a,b` 必失败。
            let mut names: Vec<String> = repair
                .get("names")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            if names.is_empty() {
                if let Some(s) = repair.get("name").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    names.push(s.to_string());
                }
            }
            if names.is_empty() {
                return Ok(json!({"ok": false, "message": "缺少网卡名"}));
            }
            let exe = system_tool("netsh")?;
            let mut failed: Vec<String> = Vec::new();
            for name in &names {
                let out = crate::engine::systembin::quiet_cmd_timeout(
                    &exe,
                    &["interface", "set", "interface", &format!("name={name}"), "admin=enabled"],
                    crate::engine::systembin::NETSH_TIMEOUT,
                )
                .map_err(|e| format!("netsh 执行失败（{name}）: {e}"))?;
                if !out.status.success() {
                    failed.push(name.clone());
                }
            }
            if failed.is_empty() {
                Ok(json!({"ok": true, "message": format!("已启用 {} 张网卡", names.len())}))
            } else {
                Ok(json!({"ok": false, "message": format!("以下网卡启用失败：{}", failed.join("、"))}))
            }
        }
        "reset-dns" => {
            // 优先用接口名，没有则用索引
            let name = repair.get("name").and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    repair.get("interfaceIndex")
                        .and_then(|v| v.as_i64())
                        .map(|i| i.to_string())
                        .unwrap_or_default()
                });
            if name.is_empty() {
                return Ok(json!({"ok": false, "message": "缺少接口标识"}));
            }
            let out = crate::engine::systembin::quiet_cmd_timeout(
                system_tool("netsh")?,
                &["interface", "ipv4", "set", "dnsservers", &format!("name={name}"), "source=dhcp"],
                crate::engine::systembin::NETSH_TIMEOUT,
            )
            .map_err(|e| format!("netsh 执行失败: {e}"))?;
            if out.status.success() {
                Ok(json!({"ok": true, "message": "DNS 已重置为自动获取"}))
            } else {
                Ok(json!({"ok": false, "message": "DNS 重置失败"}))
            }
        }
        "start-dhcp" => {
            let out = crate::engine::systembin::quiet_cmd_timeout(
                system_tool("sc")?,
                &["start", "Dhcp"],
                crate::engine::systembin::SC_CMD_TIMEOUT,
            )
            .map_err(|e| format!("sc 执行失败: {e}"))?;
            if out.status.success() {
                Ok(json!({"ok": true, "message": "DHCP 服务已启动"}))
            } else {
                Ok(json!({"ok": false, "message": "DHCP 服务启动失败"}))
            }
        }
        "start-dnscache" => {
            let out = crate::engine::systembin::quiet_cmd_timeout(
                system_tool("sc")?,
                &["start", "Dnscache"],
                crate::engine::systembin::SC_CMD_TIMEOUT,
            )
            .map_err(|e| format!("sc 执行失败: {e}"))?;
            if out.status.success() {
                Ok(json!({"ok": true, "message": "DNS 缓存服务已启动"}))
            } else {
                Ok(json!({"ok": false, "message": "DNS 缓存服务启动失败"}))
            }
        }
        "disable-user-proxy" => {
            unsafe {
                let key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
                let sk = to_wide(key);
                let mut hk = HKEY::default();
                if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sk.as_ptr()), Some(0), KEY_WRITE, &mut hk).is_err() {
                    return Ok(json!({"ok": false, "message": "无法打开代理设置键"}));
                }
                let nm = to_wide("ProxyEnable");
                let val = 0u32;
                let r = RegSetValueExW(hk, PCWSTR(nm.as_ptr()), Some(0), REG_DWORD, Some(&val.to_le_bytes()));
                let _ = RegCloseKey(hk);
                if r.is_ok() {
                    Ok(json!({"ok": true, "message": "用户代理已禁用"}))
                } else {
                    Ok(json!({"ok": false, "message": "禁用用户代理失败"}))
                }
            }
        }
        "reset-winhttp" => {
            let out = crate::engine::systembin::quiet_cmd_timeout(
                system_tool("netsh")?,
                &["winhttp", "reset", "proxy"],
                crate::engine::systembin::NETSH_TIMEOUT,
            )
            .map_err(|e| format!("netsh 执行失败: {e}"))?;
            if out.status.success() {
                Ok(json!({"ok": true, "message": "WinHTTP 代理已重置"}))
            } else {
                Ok(json!({"ok": false, "message": "WinHTTP 代理重置失败"}))
            }
        }
        "reset-pac" => {
            // R5b-L02：删除 AutoConfigURL 即清除 PAC 自动配置脚本。残留 PAC 会导致
            // 「代理未启用但流量仍被劫持」，必须给独立修复入口。
            unsafe {
                let key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
                let sk = to_wide(key);
                let mut hk = HKEY::default();
                if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sk.as_ptr()), Some(0), KEY_WRITE, &mut hk).is_err() {
                    return Ok(json!({"ok": false, "message": "无法打开代理设置键"}));
                }
                let nm = to_wide("AutoConfigURL");
                let r = RegDeleteValueW(hk, PCWSTR(nm.as_ptr()));
                let _ = RegCloseKey(hk);
                if r.is_ok() {
                    Ok(json!({"ok": true, "message": "PAC 自动配置脚本已清除"}))
                } else {
                    Ok(json!({"ok": false, "message": "PAC 清除失败（值不存在或权限不足）"}))
                }
            }
        }
        _ => Err(format!("未知的修复动作: {action_id}")),
    }
}

// ==================== 判据自检 ====================

#[cfg(test)]
mod tests {
    use super::*;

    /// R5b-M03：网卡状态文案按 crate 常量映射（旧数字表三档全错）。
    #[test]
    fn oper_status_映射按_crate_常量() {
        use windows::Win32::NetworkManagement::Ndis::{
            IfOperStatusDormant, IfOperStatusDown, IfOperStatusLowerLayerDown,
            IfOperStatusNotPresent, IfOperStatusTesting, IfOperStatusUnknown, IfOperStatusUp,
            IF_OPER_STATUS,
        };
        assert_eq!(oper_status_text(IfOperStatusUp), "Up");
        assert_eq!(oper_status_text(IfOperStatusDown), "Down");
        assert_eq!(oper_status_text(IfOperStatusTesting), "Testing");
        assert_eq!(oper_status_text(IfOperStatusDormant), "Dormant");
        assert_eq!(oper_status_text(IfOperStatusNotPresent), "NotPresent");
        assert_eq!(oper_status_text(IfOperStatusLowerLayerDown), "LowerLayerDown");
        assert_eq!(oper_status_text(IfOperStatusUnknown), "Unknown");
        assert_eq!(oper_status_text(IF_OPER_STATUS(0)), "Unknown");
    }

    /// A6-M08：WinHTTP 判据必须走 API，不得回到本地化 stdout。
    /// 用 concat! 拼锚点，避免本测试源码里的字面量自命中。
    #[test]
    fn winhttp_代理判据不依赖本地化输出() {
        let src = include_str!("runtimes_net.rs");
        let call = concat!("let winhttp_proxy = winhttp_proxy_", "native();");
        assert!(src.contains(call), "netcheck_status 必须调用 winhttp_proxy_native()");
        let old_fn = concat!("winhttp_proxy_", "configured");
        assert!(!src.contains(old_fn), "不得恢复按本地化 stdout 的旧判据");
        let netsh = concat!("\"winhttp\", \"show\", ", "\"proxy\"");
        assert!(!src.contains(netsh), "不得再依赖 netsh winhttp show proxy 的文案");
    }

    /// v5 R-1：x86 名单里不得出现 `vcruntime140_1.dll`。
    ///
    /// 这条断言钉的是「运行库修复永不成功」那个缺陷的根：判据来自本机实物 MSI 的 File 表
    /// （X64 Minimum Runtime 有该文件，X86 Minimum Runtime 的 11 条 File 里没有）。
    /// 谁把两份名单合并回一份，这个用例立刻红 —— 而不是等用户再点一次「一键修复」。
    /// 反向也要钉：三件共有项在任一侧缺席都是真漏判（少了 dll 检查 = 检测形同虚设）。
    #[test]
    fn vc_dll_名单按架构分开() {
        assert!(
            VC_DLLS_X64.contains(&"vcruntime140_1.dll"),
            "x64 名单少了 EH4 展开元数据载体，会漏判真缺失"
        );
        assert!(
            !VC_DLLS_X86.contains(&"vcruntime140_1.dll"),
            "x86 名单混入 x64 独有 dll ⇒ 该项永远判 fail 且修复动作不可收敛"
        );
        for d in ["msvcp140.dll", "vcruntime140.dll", "concrt140.dll"] {
            assert!(VC_DLLS_X64.contains(&d), "x64 名单缺 {d}");
            assert!(VC_DLLS_X86.contains(&d), "x86 名单缺 {d}");
        }
    }

    /// R5b-M20：多协议串逐段拆、IPv6 与无端口保留「未判定」。
    /// 判红自证：把解析换回 `rsplit(':').next()` ⇒ 多协议断言红。
    #[test]
    fn 代理端点解析逐段且保留未判定() {
        let eps = parse_proxy_endpoints("http=127.0.0.1:7890;socks=127.0.0.1:7891");
        assert_eq!(eps.len(), 2, "{eps:?}");
        assert!(eps.iter().any(|(h, p)| h == "127.0.0.1" && *p == Some(7890)), "{eps:?}");
        assert!(eps.iter().any(|(h, p)| h == "127.0.0.1" && *p == Some(7891)), "{eps:?}");
        assert_eq!(
            parse_proxy_endpoints("127.0.0.1"),
            vec![("127.0.0.1".to_string(), None)],
            "无端口必须保留未判定，不能折成 0"
        );
        assert_eq!(
            parse_proxy_endpoints("http=[::1]:7890"),
            vec![("[::1]".to_string(), Some(7890))]
        );
        assert!(endpoint_listening("127.0.0.1", None).is_none());
        assert!(endpoint_listening("example.com", Some(7890)).is_none());
    }

    /// R5b-M01：userinfo 只能参与连接字符串解析，绝不能进入 evidence；剥离后
    /// 127.0.0.1/localhost 仍必须被识别为本机残留代理候选。
    /// 判红自证：把 `proxy_endpoint_text` 改回直接拼 `host`，第一条脱敏断言红；
    /// 去掉回环判定的剥离，第二条红。
    #[test]
    fn 代理凭据不进入回执且脱敏后仍识别回环() {
        let eps = parse_proxy_endpoints(
            "http=user:secret@127.0.0.1:8080;socks=alice:pw@localhost:7890",
        );
        let shown = eps.iter()
            .map(|(h, p)| proxy_endpoint_text(h, *p))
            .collect::<Vec<_>>()
            .join("、");
        assert!(!shown.contains("user") && !shown.contains("secret") && !shown.contains('@'), "{shown}");
        assert!(!shown.contains("alice") && !shown.contains("pw@"), "{shown}");
        assert_eq!(proxy_endpoint_text("user:secret@127.0.0.1", Some(8080)), "127.0.0.1:8080");
        assert_eq!(proxy_endpoint_text("alice:pw@localhost", None), "localhost:端口未知");
        assert_eq!(
            parse_proxy_endpoints("user:secret@127.0.0.1"),
            vec![("127.0.0.1".to_string(), None)],
            "无端口的 userinfo 也不能让 host 被冒号误拆"
        );
        assert!(proxy_is_loopback(&eps[0].0), "剥 userinfo 后应识别 127.0.0.1：{:?}", eps[0]);
        assert!(proxy_is_loopback(&eps[1].0), "剥 userinfo 后应识别 localhost：{:?}", eps[1]);
        let masked = mask_proxy("http://user:secret@127.0.0.1:8080");
        assert!(!masked.contains("user") && !masked.contains("secret"), "{masked}");
        assert!(masked.starts_with("***:***@"), "带 userinfo 的回显必须显式掩码：{masked}");
    }

    /// R5b-L02：存在 AutoConfigURL（PAC）时，状态不得是「用户代理未启用」。
    /// 判红自证：删掉 `pac_proxy_status` 的 PAC 分支（has_pac 恒返回 None）⇒ 本条红。
    #[test]
    fn r5b_pac_autoconfig_is_reported() {
        let (status, detail, evidence, repair) = pac_proxy_status(
            true,
            "http://127.0.0.1:8080/proxy.pac",
            false,
            false,
            "",
        );
        assert_eq!(status, Some("ok"), "纯 PAC 应判 ok：{detail}");
        assert!(detail.contains("PAC"), "detail 必须点名 PAC：{detail}");
        assert!(evidence.iter().any(|e| e.contains("PAC")), "{evidence:?}");
        assert_eq!(repair, Some("reset-pac"), "必须提供 PAC 修复入口");

        // 无 PAC 时不得误报 PAC。
        let (status, _, evidence, repair) = pac_proxy_status(false, "", false, false, "");
        assert_eq!(status, None);
        assert!(evidence.is_empty());
        assert_eq!(repair, None);

        // PAC + 固定代理：必须两者都点名，不能只报其一。
        let (status, detail, evidence, _) = pac_proxy_status(
            true,
            "http://127.0.0.1:8080/proxy.pac",
            false,
            true,
            "127.0.0.1:7890",
        );
        assert_eq!(status, Some("warn"));
        assert!(detail.contains("固定代理"), "{detail}");
        assert!(evidence.iter().any(|e| e.contains("用户代理已启用")), "{evidence:?}");

        // 组策略 PAC：不得提供修复入口（会被策略写回）。
        let (_, detail, _, repair) = pac_proxy_status(
            true,
            "http://pac.corp/proxy.pac",
            true,
            false,
            "",
        );
        assert!(detail.contains("组策略"), "{detail}");
        assert_eq!(repair, None, "组策略 PAC 不得提供重置入口");
    }

    /// R5b-L03：黑洞 DNS（解析永不返回）时，探测必须在总 deadline 内收口。
    /// 判红自证：去掉 `recv_timeout`（直接 join 解析线程）⇒ 测试挂起超过 deadline 红。
    #[test]
    fn r5b_probe_respects_total_deadline() {
        use std::time::{Duration, Instant};
        // 黑洞 DNS：永远不返回。探测必须受 8s 总 deadline 约束。
        let blackhole: std::sync::Arc<dyn Fn(&str, u16) -> Option<Vec<std::net::SocketAddr>> + Send + Sync> =
            std::sync::Arc::new(|_: &str, _: u16| -> Option<Vec<std::net::SocketAddr>> {
            std::thread::sleep(Duration::from_secs(60));
            None
        });
        let never_connect: std::sync::Arc<dyn Fn(&std::net::SocketAddr, Duration) -> bool + Send + Sync> =
            std::sync::Arc::new(|_: &std::net::SocketAddr, _: Duration| -> bool { false });
        let deadline = Instant::now() + Duration::from_secs(8);
        let start = Instant::now();
        let (ok, evidence) = probe_external_connectivity(&blackhole, &never_connect, deadline);
        let elapsed = start.elapsed();
        assert!(
            elapsed <= Duration::from_secs(10),
            "黑洞 DNS 必须在总 deadline 附近收口，实际耗时 {elapsed:?}"
        );
        assert!(!ok);
        assert!(
            evidence.iter().any(|e| e.contains("超时")),
            "必须如实报告 DNS 超时：{evidence:?}"
        );
    }

    /// R5b-L03 正向对照：快速失败与快速成功都必须尊重总 deadline。
    #[test]
    fn r5b_probe_positive_control() {
        use std::time::{Duration, Instant};
        // 解析立即成功、连接立即失败 → 走完全部端点后返回 false。
        let fast_resolve: std::sync::Arc<dyn Fn(&str, u16) -> Option<Vec<std::net::SocketAddr>> + Send + Sync> =
            std::sync::Arc::new(|h: &str, _p: u16| -> Option<Vec<std::net::SocketAddr>> {
            if h == "223.5.5.5" {
                Some(vec!["223.5.5.5:443".parse().unwrap()])
            } else if h == "www.baidu.com" {
                Some(vec!["127.0.0.1:443".parse().unwrap()])
            } else {
                None
            }
        });
        let never_connect: std::sync::Arc<dyn Fn(&std::net::SocketAddr, Duration) -> bool + Send + Sync> =
            std::sync::Arc::new(|_: &std::net::SocketAddr, _: Duration| -> bool { false });
        let deadline = Instant::now() + Duration::from_secs(8);
        // 快速失败场景：所有 TCP 连接失败 + 兜底 DNS 也失败 → ok=false，并报告不可达。
        let fail_resolve: std::sync::Arc<dyn Fn(&str, u16) -> Option<Vec<std::net::SocketAddr>> + Send + Sync> =
            std::sync::Arc::new(|_: &str, _: u16| -> Option<Vec<std::net::SocketAddr>> { None });
        let (ok, evidence) = probe_external_connectivity(&fail_resolve, &never_connect, deadline);
        assert!(!ok, "TCP 全失败且 DNS 全失败必须判不可达");
        assert!(evidence.iter().any(|e| e.contains("不可达")), "{evidence:?}");

        // 解析成功 + 连接成功 → 立即返回 true。
        let always_connect: std::sync::Arc<dyn Fn(&std::net::SocketAddr, Duration) -> bool + Send + Sync> =
            std::sync::Arc::new(|_: &std::net::SocketAddr, _: Duration| -> bool { true });
        let (ok, _) = probe_external_connectivity(&fast_resolve, &always_connect, deadline);
        assert!(ok);
    }
}
