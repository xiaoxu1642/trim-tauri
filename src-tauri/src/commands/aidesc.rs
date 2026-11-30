//! aidesc 域（C 批）：aidesc:get
//!
//! 对照 main.js 5072-5124（aidesc:get）、4468-4568（callModelDescription /
//! callOpenAICompat / callBaiduWebSummary）、4712-4757（缓存键与百度日调用计数）。
//!
//! 本文件同时承载 **C 批 AI 传输层**：`models:save`（保存即校验）与 `models:test`
//! 复用这里的 `call_model_text`，避免两处各写一份 HTTP。
//!
//! # 传输实现（不新增 crate）
//!
//! Electron 用主进程 `fetch`；Rust 侧无 HTTP 客户端依赖，改用 **Windows 原生 WinHTTP**
//! （`windows` crate 已有依赖，仅新增特性 `Win32_Networking_WinHttp`），逐条对齐 fetch 语义：
//! POST JSON、`Authorization: Bearer`、2xx 视为 ok、超时中止（WinHttpSetTimeouts +
//! AbortController 同口径的「超时即视为失败」）、失败分支返回空（调用方按「未获得有效响应」处理）。
//! TLS 由 WinHTTP（系统 schannel）承担；代理走系统自动代理（`AUTOMATIC_PROXY`，
//! 与 Chromium 读系统代理一致）。响应体上限 1MB（异常端点不拖垮内存）。
//!
//! **重定向一律不自动跟随**（审查 v2-M7）：本链带 `Authorization: Bearer <明文密钥>`，
//! 交给 WinHTTP 自己跳的话，「公网端点 302 → 127.0.0.1」这一跳会先把凭据送到本机服务、
//! 事后复检只能拦住读回响应。现由 `post_json` 逐跳走，每跳先过 `resolve_redirect`
//! （非私有 + 同主机 + 不降级）才发下一跳。
//!
//! # 键序
//!
//! 请求体键序照抄 JS 对象字面量（`messages` → `stream` → `instruction` → `model`）；
//! `serde_json` 已开 `preserve_order`，与 Node 的 JSON.stringify 输出一致。
//!
//! 需要加入 lib.rs `generate_handler!` 的完整行：
//!   commands::aidesc::aidesc_get,

use std::path::PathBuf;

use serde_json::{json, Value};
use tauri::WebviewWindow;

use crate::engine::native::to_wide;
use crate::engine::paths::exceeds_char_len;
use crate::engine::{guard, log};
use crate::security;

use super::settings::{
    self, clamp_timeout, js_string, js_truthy, model_display_name, models_config, scope_engines,
    scope_meta, GLOBAL_ENGINE_KEY,
};

/// 缓存有效期 7 天（JS：7 * 24 * 60 * 60 * 1000）
const AI_CACHE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// 百度千帆日调用上限（超过即拒绝，不降级到别的模型）
const BAIDU_DAILY_LIMIT: i64 = 100;
// R1d-M04：两份域内台账的读-改-写各自串行（与 STARTUP_LEDGER_LOCK 同口径）。
static BAIDU_USAGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static AI_CACHE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// 百度千帆连通性/简介调用的固定人设指令（callModelText 侧）
const BAIDU_TEXT_INSTRUCTION: &str = "请严格按用户要求回答，不要输出思考过程。";
/// 响应体读取上限（防异常端点）
const MAX_BODY_BYTES: usize = 1024 * 1024;

// ==================== MD5（缓存键口径，与 JS crypto.createHash('md5') 同值） ====================
//
// 不引 md5 crate（不新增依赖）：这是纯确定性算法，自实现可对拍（见文件末尾 #[cfg(test)]）。
// 保留与 Electron 完全相同的散列，迁移后的缓存键不会漂移（命中/失效行为一致）。

fn md5_hex(input: &str) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.as_bytes().to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            *slot = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let x = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(x.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = String::with_capacity(32);
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// `aiCacheKey`：MD5(菜单名称 | 厂商名称 | 引擎)
fn ai_cache_key(name: &str, company: &str, engine: &str) -> String {
    md5_hex(&format!("{name}|{company}|{engine}"))
}

// ==================== WinHTTP 传输 ====================

struct HttpResult {
    status: u16,
    body: String,
}

/// WinHTTP 句柄 RAII（任一提前返回都不泄漏句柄）
struct WinHttpHandle(*mut std::ffi::c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
        }
    }
}

/// v7.2 `R1d-L08`：header 名/值的控制字符判据（CR / LF / NUL 任一命中即拦）。
/// 抽成纯函数是为了能在不建 WinHTTP 会话的单测里判红——`post_json` 那条出口本身
/// 要联网，「没报错」证明不了闸在位。
fn header_value_blocked(s: &str) -> bool {
    s.contains(['\r', '\n', '\0'])
}

/// POST JSON（同步阻塞；调用方负责放到 spawn_blocking 里跑）
///
/// 重定向由本函数**逐跳自己走**（审查 v2-M7，理由见下面 `WINHTTP_OPTION_REDIRECT_POLICY_NEVER`）：
/// WinHTTP 默认策略是跟随，而本链带着 `Authorization: Bearer <明文密钥>` —— 交给它自动跟，
/// 「公网端点 302 → `http://127.0.0.1:<port>/`」这一跳会在凭据**已经发出去之后**才被发现。
fn post_json(
    url: &str,
    headers: &[(String, String)],
    body: &str,
    timeout_ms: u64,
) -> Result<HttpResult, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::*;

    let target = settings::parse_http_url(url).ok_or_else(|| format!("接口地址无效: {url}"))?;
    if target.host.is_empty() {
        return Err(format!("接口地址缺少主机名: {url}"));
    }
    // K1：入口按私有地址口径拒一次。端点由用户在设置页自填，`models:save` 虽也校验，
    // 但本函数还被 `models:test`/`aidesc:get` 直接复用；少一处复检，被注入的渲染层就能
    // 借这里的 `Authorization: Bearer <明文密钥>` 打到本机回环服务并读回响应。
    if settings::is_private_api_url(url) {
        return Err("接口地址指向本机或内网，已按安全策略拒绝".into());
    }
    // 审查 v2-U2（v3 拍板收紧）：凭据正是从这条链路以 `Authorization: Bearer` 发出的，
    // 明文 http 等于把密钥交出去 ⇒ 只认 https。拦截发生在**凭据发出之前**（见下方 header 拼装）。
    if let Some(reason) = settings::is_insecure_api_scheme(url) {
        return Err(reason.into());
    }
    // 整条跳转链必须留在首发主机上：闸门按「最初那个用户填的端点」判，
    // 不按「上一跳」判 —— 后者会让 A→B→A 这种两跳把主机限制绕过去。
    let origin_host = target.host.clone();
    // 版本号取编译期常量：写死字面量就成了第 4 处需要手工同步的版本源
    let agent = to_wide(&format!("Trim/{}", env!("CARGO_PKG_VERSION")));
    // v7.2 `R1d-L08`：拼头之前逐条过控制字符闸。
    // 下面用 `\r\n` 把 header 段串成 WinHTTP 的 `WinHttpAddRequestHeaders` 文本，
    // 值里只要含 CR/LF（或 NUL）就能凭空多出一条头、或截断头部把后续内容当请求体——
    // 那些值来自设置页存的模型名/密钥（`models:save` 落配才可达，可达性低，但不是零）。
    // 闸放在 `post_json` 这个**唯一拼头出口**，两条调用链（OpenAI 兼容 / 百度）共用一份判据。
    for (k, v) in headers {
        if header_value_blocked(k) || header_value_blocked(v) {
            return Err(format!("请求头 {k} 含换行或空字符，已拒绝发送"));
        }
    }
    let header_text: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    let header_wide: Vec<u16> = header_text.encode_utf16().collect();
    let timeout = timeout_ms.min(120_000) as i32;

    unsafe {
        let session = WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHTTP 会话创建失败".into());
        }
        let _session = WinHttpHandle(session);
        // 超时与 fetch 的 AbortController 同口径：到点即失败（解析/连接各留 10s/15s 头寸）
        let _ = WinHttpSetTimeouts(session, 10_000, 15_000, timeout, timeout);
        // 审查 v2-M7（v1 K1 的第二半）：**关掉自动跟随**。
        // 旧实现在 `WinHttpReceiveResponse` 之后才 `query_final_url` + 复检，而那时跳转链
        // 已经跑完、`Authorization` 已经随跨主机跳转重发 —— 事后复检只拦得住"读回响应"，
        // 拦不住"本机服务已经收到明文密钥"。所以修法是**不让通道自己跳**，每跳先判后发。
        // 这里刻意不再叠一层事后复检（两层判据必然漂移，且第一层已经足够）。
        // 设不上就 fail-closed：宁可不发凭据，也不在「策略未知」的情况下把密钥交出去。
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_le_bytes();
        WinHttpSetOption(
            Some(session as *const std::ffi::c_void),
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(&policy),
        )
        .map_err(|_| "无法关闭自动重定向，已拒绝发出凭据".to_string())?;

        let mut current = target;
        // 跳数封顶：同主机 + 非私有仍可能配一个自指的 Location 形成死循环
        for hop in 0..=MAX_REDIRECT_HOPS {
            let host = to_wide(&current.host);
            let object = to_wide(&current.path);
            let connect = WinHttpConnect(session, PCWSTR(host.as_ptr()), current.port, 0);
            if connect.is_null() {
                return Err(format!("WinHTTP 连接失败: {}", current.host));
            }
            let _connect = WinHttpHandle(connect);
            let flags = if current.secure {
                WINHTTP_FLAG_SECURE
            } else {
                WINHTTP_OPEN_REQUEST_FLAGS(0)
            };
            let request = WinHttpOpenRequest(
                connect,
                windows::core::w!("POST"),
                PCWSTR(object.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                flags,
            );
            if request.is_null() {
                return Err("WinHTTP 请求创建失败".into());
            }
            // 句柄随本轮作用域释放（声明顺序保证 request 先于 connect 关）；
            // 不这样做会在同一 session 下堆起一堆连接句柄。
            let _request = WinHttpHandle(request);
            let headers_slice: Option<&[u16]> = if header_wide.is_empty() {
                None
            } else {
                Some(&header_wide)
            };
            // 每一跳都原样带上了 Authorization（同主机前提下才可接受，判据在 resolve_redirect）
            let sent = WinHttpSendRequest(
                request,
                headers_slice,
                Some(body.as_ptr() as *const std::ffi::c_void),
                body.len() as u32,
                body.len() as u32,
                0,
            )
            .and_then(|_| WinHttpReceiveResponse(request, std::ptr::null_mut()));
            let stepped = sent.map_err(|e| format!("HTTP 请求失败: {e}")).and_then(|_| {
                let status = query_status(request);
                if (300..400).contains(&status) {
                    match query_location(request) {
                        Some(loc) => Ok(Hop::Redirect(loc)),
                        // 拿不到（超长 / 缺失）即不可判定 ⇒ fail-closed，不猜目的地
                        None => Err("接口返回重定向但无法读取 Location，已拒绝".to_string()),
                    }
                } else {
                    Ok(Hop::Done(HttpResult {
                        status: status as u16,
                        body: read_body(request),
                    }))
                }
            });
            match stepped? {
                Hop::Done(res) => return Ok(res),
                Hop::Redirect(location) => {
                    if hop == MAX_REDIRECT_HOPS {
                        return Err(format!("接口重定向超过 {MAX_REDIRECT_HOPS} 跳，已拒绝"));
                    }
                    current = resolve_redirect(&current, &origin_host, &location)?;
                }
            }
        }
        Err("接口重定向链未能收敛，已拒绝".into())
    }
}

/// 一跳的结果：拿到响应体，或者拿到一个**尚未校验**的 Location 原文。
enum Hop {
    Done(HttpResult),
    Redirect(String),
}

/// 本链只跟随「同主机 + 非私有」的跳转；跳数封顶见调用方。
const MAX_REDIRECT_HOPS: usize = 3;

/// 校验并补全一跳目标（审查 v2-M7 的**唯一**闸门，纯函数以便断言）。
///
/// 三条判据按顺序，任一不过即 `Err`：
/// 1. `Location` 能解析成 http(s) 绝对址（相对写法按 RFC 9110 以当前请求为基补全）；
/// 2. 补全后的地址不是私有/环回/链路本地（`is_private_api_url`，fail-closed 同口径）；
/// 3. 主机与**首发端点**逐字相同（跨主机的 302 是把凭据递给另一个服务的最短路径）；
///    并且不得从 https 降级到 http —— 带着 Bearer 的降级等于把密钥改成明文过网。
fn resolve_redirect(
    base: &settings::ParsedUrl,
    origin_host: &str,
    location: &str,
) -> Result<settings::ParsedUrl, String> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err("接口重定向缺少 Location，已拒绝".into());
    }
    let joined = absolute_url(base, loc);
    if settings::is_private_api_url(&joined) {
        // 这条判据同时吃掉「非 http(s) 协议」（is_private_api_url 的 fail-safe 口径）
        return Err(format!("接口重定向终点不合规（本机/内网/协议非法），已拒绝: {joined}"));
    }
    let next = settings::parse_http_url(&joined)
        .ok_or_else(|| format!("接口重定向终点无法解析: {joined}"))?;
    if next.host.is_empty() {
        return Err(format!("接口重定向终点缺少主机名: {joined}"));
    }
    if next.host != origin_host {
        return Err(format!(
            "接口重定向跨主机（{origin_host} → {}），已拒绝",
            next.host
        ));
    }
    if base.secure && !next.secure {
        return Err("接口重定向把 https 降级为 http，携带的密钥会明文上网，已拒绝".into());
    }
    Ok(next)
}

/// `Location` → 绝对址。支持 `//host/path`（继承协议）、`/abs`、`rel`（相对当前路径的目录）
/// 与 `scheme://...`（原样，交由 `parse_http_url` 判协议合法性）。
fn absolute_url(base: &settings::ParsedUrl, loc: &str) -> String {
    if loc.starts_with("//") {
        return format!("{}:{loc}", base.scheme);
    }
    if loc.contains("://") {
        return loc.to_string();
    }
    let rest = if loc.starts_with('/') {
        loc.to_string()
    } else {
        // 相对当前「目录」：去掉基址最后一段（与浏览器同源算法一致）
        let dir = match base.path.rfind('/') {
            Some(i) => &base.path[..i + 1],
            None => "/",
        };
        format!("{dir}{loc}")
    };
    // `rest` 必然以 `/` 开头（上面两个分支都保证），拼成绝对址即可
    format!("{}{rest}", origin_of(base))
}

/// `scheme://host[:port]`（默认端口省略，避免把 `:443` 写进字面量后又被判成非默认端口）
fn origin_of(base: &settings::ParsedUrl) -> String {
    let host = if base.bracketed {
        format!("[{}]", base.host)
    } else {
        base.host.clone()
    };
    let default_port: u16 = if base.secure { 443 } else { 80 };
    if base.port == default_port {
        format!("{}://{host}", base.scheme)
    } else {
        format!("{}://{host}:{}", base.scheme, base.port)
    }
}

/// 状态码（读失败按 0 处理：调用方随后拿不到 2xx，等价于失败）
unsafe fn query_status(request: *mut std::ffi::c_void) -> u32 {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::*;
    let mut status: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    let _ = WinHttpQueryHeaders(
        request,
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        PCWSTR::null(),
        Some(&mut status as *mut u32 as *mut std::ffi::c_void),
        &mut len,
        std::ptr::null_mut(),
    );
    status
}

/// 读单个响应头。上限 4096 字节；放不下即返回 None（调用方 fail-closed，不去猜半个值）
unsafe fn query_header(request: *mut std::ffi::c_void, name: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::*;
    const BUF_U16: usize = 2048;
    let name_w = to_wide(name);
    let mut buf = vec![0u16; BUF_U16];
    let mut len = (BUF_U16 * 2) as u32;
    WinHttpQueryHeaders(
        request,
        WINHTTP_QUERY_CUSTOM,
        PCWSTR(name_w.as_ptr()),
        Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
        &mut len,
        std::ptr::null_mut(),
    )
    .ok()?;
    let taken = ((len as usize / 2).min(BUF_U16)).min(buf.len());
    let text = String::from_utf16_lossy(&buf[..taken]);
    let text = text.trim_end_matches('\0').trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

unsafe fn query_location(request: *mut std::ffi::c_void) -> Option<String> {
    query_header(request, "Location")
}

/// 读响应体，上限 `MAX_BODY_BYTES`（异常端点不拖垮内存）
unsafe fn read_body(request: *mut std::ffi::c_void) -> String {
    use windows::Win32::Networking::WinHttp::WinHttpReadData;
    let mut bytes: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        let mut read: u32 = 0;
        if WinHttpReadData(
            request,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            buf.len() as u32,
            &mut read,
        )
        .is_err()
        {
            break;
        }
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..read as usize]);
        if bytes.len() >= MAX_BODY_BYTES {
            break;
        }
    }
    String::from_utf8_lossy(&bytes).to_string()
}


/// fetch 的 `resp.ok`（2xx）
fn is_ok_status(status: u16) -> bool {
    (200..300).contains(&status)
}

/// 审查 L-12（2026-10-03）：错误体回显进日志前，把本次请求的密钥原文替换成掩码。
/// 正常端点不会回显密钥，但「错误体里 echo 请求头/请求体」的调试型端点存在——
/// 诊断价值（状态码 + 错误 message）保留，密钥落本地日志的面关死（SECRET_MASK
/// 掩码即视为未修改，与 settings/models 出口同口径）。错误体可能回显的 prompt
/// 内容维持现状：本地日志不外发，且既有日志内容（扫描路径、卸载清单）敏感级相当。
fn mask_secret_in(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, crate::security::SECRET_MASK)
    }
}

/// 响应体进日志的**唯一出口**（B3-1）：先整串掩码，**再**截预览长度。
///
/// 顺序为什么不能反：`resp.body.chars().take(N)` 先截再掩时，密钥若跨第 N 个字符，
/// 掩码器看到的只是**半截密钥** ⇒ 匹配不上 ⇒ 半截密钥原样落进本地日志。200 字符的
/// 预览窗对「错误体 echo 请求头」的调试型端点完全不够用，那个头就压在边界附近。
///
/// 也不能只在调用点各写一次 `mask_secret_in(...)` 再 `.take()`：全仓已经这样写错过两次
/// （两个服务商分支各一处），说明这不是笔误而是**默认顺序**会写反。收成一个函数后，
/// 「掩码在前」成了唯一写法，新增服务商分支照抄就是对的。
fn body_preview(body: &str, secret: &str, cap: usize) -> String {
    mask_secret_in(body, secret).chars().take(cap).collect()
}

// ==================== AI 调用链 ====================

/// `callOpenAICompat`：OpenAI 兼容 chat/completions（秘塔 / 知乎直答 / 自定义模型共用）
///
/// `key` 用于按服务商补**专有请求头**：知乎直答要求 `X-Request-Timestamp`（秒级 Unix
/// 时间戳），缺了会被拒。上游 Electron 版有这个分支（`main.js` 的 `extraHeaders`），
/// Tauri 迁移时**漏了**——表现是「配置已保存，但模型未返回内容」：地址、密钥、模型名
/// 全对，只有这一个头缺席，而错误在 `post_json` 的 `None` 里被吞成静默失败。
fn call_openai_compat(
    key: &str,
    url: &str,
    api_key: &str,
    model: &str,
    prompt: &str,
    timeout_ms: u64,
) -> Option<String> {
    let mut headers: Vec<(String, String)> = vec![("Content-Type".into(), "application/json".into())];
    if !api_key.is_empty() {
        headers.push(("Authorization".into(), format!("Bearer {api_key}")));
    }
    // 知乎直答：Access Secret 走 Bearer 鉴权，且必须带秒级时间戳头（官方 API 文档）
    if key == "zhihu" {
        headers.push((
            "X-Request-Timestamp".into(),
            unix_seconds().to_string(),
        ));
    }
    let body = json!({
        "model": model,
        "stream": false,
        "messages": [{ "role": "user", "content": prompt }],
    })
    .to_string();
    let resp = match post_json(url, &headers, &body, timeout_ms) {
        Ok(r) => r,
        Err(e) => {
            log::write_log("error", &format!("[{key}] 模型请求异常: {e}"));
            return None;
        }
    };
    if !is_ok_status(resp.status) {
        // 失败必须**可诊断**：只回 None 的话，界面上永远只有「未返回内容」这一句，
        // 用户无从判断是地址、密钥、模型名还是缺头（这正是本次知乎直答的排查成本）。
        log::write_log(
            "warn",
            &format!(
                "[{key}] 模型返回 {}: {}",
                resp.status,
                body_preview(&resp.body, api_key, 200)
            ),
        );
        return None;
    }
    let data: Value = match serde_json::from_str(resp.body.trim()) {
        Ok(v) => v,
        Err(e) => {
            log::write_log("warn", &format!("[{key}] 模型响应不是合法 JSON: {e}"));
            return None;
        }
    };
    // 知乎直答的错误体是 `{ "error": { "message", "code" } }`（HTTP 200 也可能带错误），
    // 先把它捞出来 —— 否则「model_not_found」这类明确原因会被当成空回复丢掉。
    if let Some(err) = data.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("(无 message)");
        let code = err.get("code").and_then(|v| v.as_str()).unwrap_or("-");
        // 审查 L-18（2026-10-03 L4）：200 状态错误体与非 2xx 同口径过掩码——
        // 「错误体 echo 请求头」的调试型端点在 200 分支同样可能回显密钥
        let msg = mask_secret_in(msg, api_key);
        log::write_log("warn", &format!("[{key}] 模型返回错误体: code={code} message={msg}"));
        return None;
    }
    // 思考档位（zhida-thinking-1p5）会把分析过程放在 `reasoning_content`，
    // 最终答案在 `content`；两者都可能缺失，缺一即视为无有效回复。
    let content = data
        .get("choices")
        .and_then(|v| v.get(0))
        .and_then(|v| v.get("message"))
        .and_then(|v| v.get("content"))
        .map(js_string)?;
    let content = content.trim().to_string();
    if content.is_empty() {
        log::write_log(
            "warn",
            &format!(
                "[{key}] 模型返回了空 content（choices 结构存在但无正文，可能是仅返回了思考过程）"
            ),
        );
        None
    } else {
        Some(content)
    }
}

/// 秒级 Unix 时间戳（知乎直答 `X-Request-Timestamp` 用）。
///
/// 不用 `now_ms()/1000`：`now_ms` 本身就是毫秒时间戳，除法得到的是**浮点**，
/// 序列化成 `1788….123` 这种形状，服务端很可能按整数解析后判非法。
fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `callBaiduWebSummary`：百度千帆·智能搜索生成高性能版（v2 ai_search/web_summary）
fn call_baidu_web_summary(
    url: &str,
    key: &str,
    model: Option<&str>,
    instruction: Option<&str>,
    query: &str,
    timeout_ms: u64,
) -> Option<String> {
    let target = if url.trim().is_empty() {
        settings::DEFAULT_BAIDU_URL
    } else {
        url.trim()
    };
    let mut headers: Vec<(String, String)> = vec![("Content-Type".into(), "application/json".into())];
    if !key.is_empty() {
        headers.push(("Authorization".into(), format!("Bearer {key}")));
    }
    let mut body = json!({
        "messages": [{ "role": "user", "content": query }],
        "stream": false,
    });
    if let Some(instruction) = instruction.filter(|v| !v.is_empty()) {
        body["instruction"] = json!(instruction);
    }
    if let Some(model) = model.map(|m| m.trim()).filter(|m| !m.is_empty()) {
        body["model"] = json!(model);
    }
    let resp = match post_json(target, &headers, &body.to_string(), timeout_ms) {
        Ok(r) => r,
        Err(e) => {
            log::write_log("error", &format!("百度千帆高性能版调用异常: {e}"));
            return None;
        }
    };
    if !is_ok_status(resp.status) {
        log::write_log(
            "warn",
            &format!(
                "百度千帆高性能版返回 {}: {}",
                resp.status,
                body_preview(&resp.body, key, 200)
            ),
        );
        return None;
    }
    let data: Value = serde_json::from_str(resp.body.trim()).ok()?;
    // 多路径解析：优先 OpenAI 兼容 choices；再尝试 result/answer/text；最后兜底
    if let Some(content) = data
        .get("choices")
        .and_then(|v| v.get(0))
        .and_then(|v| v.get("message"))
        .and_then(|v| v.get("content"))
        .map(js_string)
    {
        let content = content.trim().to_string();
        if !content.is_empty() {
            return Some(content);
        }
    }
    for name in ["result", "answer", "content", "text", "summary", "reply", "output"] {
        if let Some(v) = data.get(name).and_then(|v| v.as_str()) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// `callModelText`：连通性确认消息（models:save / models:test 共用）
pub(crate) fn call_model_text(key: &str, cfg: &Value, message: &str) -> Option<String> {
    let url = cfg.get("apiUrl").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let api_key = cfg.get("apiKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let model = cfg.get("model").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let timeout_ms = clamp_timeout(cfg.get("timeout"), 30) as u64 * 1000;
    if key == "baidu_pro" {
        return call_baidu_web_summary(
            &url,
            &api_key,
            Some(&model),
            Some(BAIDU_TEXT_INSTRUCTION),
            message,
            timeout_ms,
        );
    }
    call_openai_compat(key, &url, &api_key, &model, message, timeout_ms)
}

/// 残留条目的「可外发明细」——**字段白名单**，不是「有什么发什么」。
///
/// 用户 2026-10-05 裁定外发范围含 reg/文件路径，但白名单之外的键（用户名、机器名、
/// 卷序列号、`%APPDATA%` 完整用户目录、平台清单整表）一律不进 prompt：
/// 渲染层传什么都拦在这里按字段筛，判据只有这一处（§5.16）。
/// 只接受字符串值，非字符串（数组/对象/数字）当没给 —— 免得整张表被塞进一句 prompt。
fn residue_detail_line(v: &Value) -> String {
    const ALLOW: [&str; 3] = ["target", "kind", "class"];
    let Some(map) = v.as_object() else { return String::new(); };
    let bits: Vec<String> = ALLOW
        .iter()
        .filter_map(|k| map.get(*k).and_then(|x| x.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    // 单条上限：注册表路径再长也不该把整段预算吃光（超限截断，不留半截键名误导模型）。
    // v7.2 `R1d-L05`：长度按字符数计，走 `engine::paths::exceeds_char_len` 唯一口径。
    let line = bits.join(" · ");
    if exceeds_char_len(&line, 400) {
        let cut: String = line.chars().take(400).collect();
        format!("{cut}…")
    } else {
        line
    }
}

/// `buildPrompt`：模板含 {menu}/{company} 占位符则替换，否则追加菜单名与厂商名
fn build_prompt(template: &str, name: &str, company: &str, detail: &str) -> String {
    let p = if template.is_empty() {
        settings::AI_DEFAULT_PROMPT
    } else {
        template
    };
    let base = if p.contains("{menu}") || p.contains("{company}") {
        p.replace("{menu}", name).replace("{company}", company)
    } else {
        format!("{p}\n菜单名称：{name}，所属软件：{company}")
    };
    // detail 只在非空时追加：其余 scope 一个字节都不变（缓存键与既有 prompt 都保持原样）
    if detail.is_empty() {
        base
    } else {
        format!("{base}\n涉及对象：{detail}")
    }
}

/// `callModelDescription`：按模型种类分发（百度走 AI 搜索摘要，其余走 OpenAI 兼容）
fn call_model_description(
    key: &str,
    cfg: &Value,
    name: &str,
    company: &str,
    detail: &str,
    scope_prompt: &str,
) -> Option<String> {
    let cfg_prompt = cfg
        .get("prompt")
        .map(js_string)
        .unwrap_or_default()
        .trim()
        .to_string();
    let prompt = build_prompt(
        if cfg_prompt.is_empty() { scope_prompt } else { &cfg_prompt },
        name,
        company,
        detail,
    );
    let url = cfg.get("apiUrl").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let api_key = cfg.get("apiKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let model = cfg.get("model").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let timeout_ms = clamp_timeout(cfg.get("timeout"), 30) as u64 * 1000;
    if key == "baidu_pro" {
        let query = if detail.is_empty() {
            format!("名称：{name}，所属：{company}")
        } else {
            format!("名称：{name}，所属：{company}，涉及对象：{detail}")
        };
        return call_baidu_web_summary(&url, &api_key, None, Some(&prompt), &query, timeout_ms);
    }
    call_openai_compat(key, &url, &api_key, &model, &prompt, timeout_ms)
}

// ==================== 缓存与百度日调用计数 ====================

fn ai_cache_file() -> PathBuf {
    settings::ai_cache_dir().join("menuDescriptions.json")
}

fn baidu_usage_file() -> PathBuf {
    settings::ai_cache_dir().join("baiduDailyUsage.json")
}

/// `loadAiCache`（损坏只当空缓存，与 JS 的 try/catch 同语义）
fn load_ai_cache() -> Value {
    match std::fs::read_to_string(ai_cache_file()) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(v) if v.is_object() => v,
            _ => json!({}),
        },
        Err(_) => json!({}),
    }
}

/// `saveAiCache`（失败仅记日志，不阻塞返回简介）
///
/// 写之前先淘汰（审查 v2-L13）：TTL 原来只在**读取**分支判过一次，写入侧把整表原样落盘
/// ⇒ 再也不被查询的条目永久留在文件里，「缓存 7 天」只对还会被读到的键成立。
fn save_ai_cache(cache: &Value) {
    let (pruned, removed) = prune_ai_cache(cache, crate::engine::now_ms(), AI_CACHE_TTL_MS);
    if removed > 0 {
        log::write_log("info", &format!("简介缓存已淘汰 {removed} 条过期/畸形项"));
    }
    if let Err(e) = security::atomic_write_json(&ai_cache_file(), &pruned) {
        log::write_log("error", &format!("写入简介缓存失败: {e}"));
    }
}

/// 单条缓存写入：重新读盘后合并，再落盘（R1d-M04：避免拿调用开始时的旧快照覆盖并发写入）。
fn save_ai_cache_entry(key: String, entry: Value) {
    let _guard = AI_CACHE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cur = load_ai_cache();
    if let Some(map) = cur.as_object_mut() {
        map.insert(key, entry);
    }
    save_ai_cache(&cur);
}

/// 缓存淘汰（纯函数，便于断言）：交出剔掉过期与畸形条目后的表，以及剔掉了几条。
/// 畸形（非对象条目、`timestamp` 非数）一并清掉 —— 这类件本就不该存在，
/// 留着只会一直长，且读取分支永远把它们当 miss（等于纯垃圾）。
fn prune_ai_cache(cache: &Value, now_ms: i64, ttl_ms: i64) -> (Value, usize) {
    let Some(map) = cache.as_object() else {
        return (json!({}), 0);
    };
    let mut out = serde_json::Map::new();
    let mut removed = 0usize;
    for (key, entry) in map {
        let fresh = entry
            .get("timestamp")
            .map(settings::js_number)
            .filter(|n| n.is_finite())
            .map(|ts| now_ms - (ts as i64) < ttl_ms)
            .unwrap_or(false);
        if fresh {
            out.insert(key.clone(), entry.clone());
        } else {
            removed += 1;
        }
    }
    (Value::Object(out), removed)
}

/// `todayKey`：本地日期（与 engine::log 同一本地口径，杜绝 UTC 漂移）
fn today_key() -> String {
    log::local_date_str(std::time::SystemTime::now())
}

/// 读百度日限额文件（A1-M10，v7.2 P1）：读失败/损坏必须 `Err`，不能回 `count:0`——
/// 那等于把当日额度静默重置，随后继续外呼。
fn load_baidu_usage() -> Result<Value, String> {
    match std::fs::read_to_string(baidu_usage_file()) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(v) if v.is_object() => Ok(v),
            _ => Err("百度日限额文件损坏（不是对象），本次不重置额度".to_string()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(json!({ "date": today_key(), "count": 0 }))
        }
        Err(e) => Err(format!("百度日限额文件读取失败（{e}），本次不重置额度")),
    }
}

fn save_baidu_usage(u: &Value) -> Result<(), String> {
    security::atomic_write_json(&baidu_usage_file(), u)
        .map_err(|e| format!("百度日限额写入失败: {e}"))
}

/// 限额计数归一（R1d-L03）：缺字段 / 非数 / 非有限 / 负数都判「不可判定 ⇒ Err」。
/// 旧写法 `.unwrap_or(0.0)` 把「可解析但缺 count」的坏文件读成 0 —— 当日额度被静默
/// 清零后继续外呼，与 `load_baidu_usage` 的「损坏不得重置额度」自述相反。
fn baidu_count_of(u: &Value) -> Result<i64, String> {
    u.get("count")
        // `js_number(null)` 按 `Number(null)` 口径给 0——那不是「计数为 0」，是缺值
        .filter(|v| !v.is_null())
        .map(settings::js_number)
        .filter(|n| n.is_finite() && *n >= 0.0)
        .map(|n| n as i64)
        .ok_or_else(|| "百度日限额文件缺少可解析的 count，本次不重置额度".to_string())
}

/// 读限额 → 判上限 → 自增 → 落盘，全程同一把锁（R1d-M04：旧实现分两次调用，
/// 两个并发请求可能都读到 99 而各写 100）。
fn try_increment_baidu_daily_count() -> Result<bool, String> {
    let _guard = BAIDU_USAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut u = load_baidu_usage()?;
    let today = today_key();
    if u.get("date").and_then(|v| v.as_str()) != Some(today.as_str()) {
        u["date"] = json!(today);
        u["count"] = json!(0);
    }
    let count = baidu_count_of(&u)?;
    if count >= BAIDU_DAILY_LIMIT {
        return Ok(false);
    }
    u["count"] = json!(count + 1);
    save_baidu_usage(&u)?;
    Ok(true)
}

#[cfg(test)]
mod baidu_count_tests {
    use super::baidu_count_of;
    use serde_json::json;

    /// R1d-L03：坏 count 必须拒（宁可不外呼，也不能把额度静默归零）。
    /// 判红自证：把 `baidu_count_of` 换回 `.unwrap_or(0.0)` ⇒ 后四条断言红。
    #[test]
    fn 缺count不得读成零额度() {
        assert_eq!(baidu_count_of(&json!({ "count": 7 })).unwrap(), 7);
        assert_eq!(baidu_count_of(&json!({ "count": "8" })).unwrap(), 8);
        assert!(baidu_count_of(&json!({ "count": 0 })).is_ok());
        assert!(baidu_count_of(&json!({})).is_err(), "缺 count 必须拒");
        assert!(baidu_count_of(&json!({ "count": "昨天" })).is_err(), "非数必须拒");
        assert!(baidu_count_of(&json!({ "count": -1 })).is_err(), "负数必须拒");
        assert!(baidu_count_of(&json!({ "count": null })).is_err(), "null 必须拒");
    }
}

// ==================== 命令 ====================

/// aidesc:get — 获取条目联网简介（按全局模型；缓存 7 天；百度日限额 100）
///
/// `detail` 只服务 `scope="residue"`：残留条目的落点（reg 路径 / 文件路径）。
/// 进 prompt 前一律过 `residue_detail_line` 的**字段白名单**；其它 scope 即便传了
/// 也按空处理 —— 免得别处的调用形状悄悄变味、把外发面越铺越宽。
#[tauri::command]
pub async fn aidesc_get<R: tauri::Runtime>(
    window: WebviewWindow<R>,
    name: Option<String>,
    company: Option<String>,
    force: Option<bool>,
    scope: Option<String>,
    detail: Option<Value>,
) -> Result<Value, String> {
    guard::guard_readonly(&window)?;
    let menu_name = name.unwrap_or_default().trim().to_string();
    let vendor = company.unwrap_or_default().trim().to_string();
    if menu_name.is_empty() {
        return Ok(json!({ "success": false, "state": "failed", "message": "缺少名称" }));
    }
    // 模块隔离：未传 scope 时按右键管理处理，保证旧调用不报错
    let scope_key = scope.unwrap_or_default();
    let scope_key = if settings::AI_SCOPES.contains(&scope_key.as_str()) {
        scope_key
    } else {
        "contextmenu".to_string()
    };
    let (scope_label, scope_prompt) = scope_meta(&scope_key);
    let force = force.unwrap_or(false);
    // 白名单筛一遍再进 prompt；非 residue 一律当空串（既有 scope 的字节完全不变）
    let detail_line = if scope_key == "residue" {
        detail.as_ref().map(residue_detail_line).unwrap_or_default()
    } else {
        String::new()
    };

    let result = tauri::async_runtime::spawn_blocking(move || -> Value {
        let models = models_config();
        // 统筹全局：所有模块统一使用「大模型管理」中设置的生效模型
        let engine_key = scope_engines()
            .get(GLOBAL_ENGINE_KEY)
            .and_then(|v| v.as_str())
            .unwrap_or("metaso")
            .to_string();
        let cfg = models.get(&engine_key).cloned().unwrap_or_else(|| json!({}));
        let model = cfg.get("model").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cache = load_ai_cache();
        // 带明细的条目必须按明细分键：同一个服务名在不同机器上落点不同，
        // 共用一条缓存会把「A 机器的解释」端给 B 路径。键里只放明细的摘要，
        // 不把本机路径写进缓存文件（缓存件是明文 JSON，落在 appdata）。
        let engine_tag = format!("global:{engine_key}:{model}");
        let cache_key = if detail_line.is_empty() {
            ai_cache_key(&menu_name, &vendor, &engine_tag)
        } else {
            ai_cache_key(&menu_name, &vendor, &format!("{engine_tag}|{}", md5_hex(&detail_line)))
        };

        if !force {
            if let Some(hit) = cache.get(&cache_key) {
                let desc = hit.get("desc").and_then(|v| v.as_str()).unwrap_or("");
                let ts = hit
                    .get("timestamp")
                    .map(settings::js_number)
                    .filter(|n| n.is_finite())
                    .unwrap_or(0.0) as i64;
                if !desc.is_empty() && (crate::engine::now_ms() - ts) < AI_CACHE_TTL_MS {
                    let source = hit
                        .get("source")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| model_display_name(&engine_key, Some(&cfg)));
                    return json!({
                        "success": true,
                        "state": "configured",
                        "data": { "desc": desc, "source": source, "cached": true }
                    });
                }
            }
        }

        // 该模块所选模型未启用 → 提示前往「设置 - 大模型管理」开启，不静默切换
        if !js_truthy(cfg.get("enabled")) {
            return json!({
                "success": false,
                "state": "disabled",
                "message": "disabled",
                "data": { "model": model_display_name(&engine_key, Some(&cfg)) }
            });
        }
        let is_baidu = engine_key == "baidu_pro";
        if !is_baidu && cfg.get("apiUrl").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() {
            return json!({
                "success": false,
                "state": "disabled",
                "message": "该模型尚未填写 API 接口地址，请在「设置 - 大模型管理」中补全"
            });
        }
        // 百度千帆超当日限额时直接返回提示，不降级到其他模型（避免简介来源与选择不一致）
        // A1-M10：限额文件读不到/写不进时也拒绝外呼——不能让「读失败」变成额度重置。
        if is_baidu {
            match try_increment_baidu_daily_count() {
                Ok(true) => {}
                Ok(false) => {
                    log::write_log("warn", &format!("百度千帆今日调用已达 {BAIDU_DAILY_LIMIT} 次上限"));
                    return json!({ "success": false, "state": "failed", "message": "百度千帆今日调用已达上限，请更换模型或明日再试" });
                }
                Err(e) => {
                    log::write_log("warn", &format!("百度千帆日限额状态不可读/不可写，拒绝外呼: {e}"));
                    return json!({ "success": false, "state": "failed", "message": format!("百度千帆日限额无法登记，已拒绝调用：{e}") });
                }
            }
        }

        let desc = call_model_description(&engine_key, &cfg, &menu_name, &vendor, &detail_line, scope_prompt);
        let Some(desc) = desc else {
            log::write_log(
                "warn",
                &format!(
                    "AI 简介获取失败 [{scope_label}/{}]: {menu_name}",
                    model_display_name(&engine_key, Some(&cfg))
                ),
            );
            return json!({ "success": false, "state": "failed", "message": "该条目暂时无法获取简介，请检查模型配置或稍后重试" });
        };

        let source = model_display_name(&engine_key, Some(&cfg));
        save_ai_cache_entry(
            cache_key,
            json!({ "desc": desc, "source": source, "timestamp": crate::engine::now_ms() }),
        );
        log::write_log("info", &format!("AI 简介获取成功 [{scope_label}/{source}]: {menu_name}"));
        json!({ "success": true, "state": "configured", "data": { "desc": desc, "source": source, "cached": false } })
    })
    .await
    .map_err(|e| format!("AI 简介任务异常: {e}"))?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MD5 口径对拍（缓存键必须与 Electron crypto.createHash('md5') 同值）
    #[test]
    fn md5_matches_known_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex("The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    /// 缓存键形状：MD5(名称|厂商|引擎) 32 位十六进制
    #[test]
    fn cache_key_shape() {
        let k = ai_cache_key("解压到当前文件夹", "WinRAR", "global:metaso:fast_thinking");
        assert_eq!(k.len(), 32);
        assert!(k.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // ==================== B3-1：掩码必须先于截断 ====================

    /// 密钥**跨预览边界**时，落盘的预览里不许出现半截密钥。
    ///
    /// 构造：190 字符填充 + 26 字符密钥 + 尾巴 ⇒ 边界（第 200 位）正落在密钥中间。
    /// 旧写法 `.chars().take(200)` 先截再掩 ⇒ 掩码器看到的是 10 字符的半截密钥、匹配不上
    /// ⇒ 那半截密钥原样进日志。现在 `body_preview` 先整串掩再截，掩码完整。
    ///
    /// 判红自证：把 `body_preview` 改回「先 take 再 mask_secret_in」⇒ 本用例两条断言都红。
    #[test]
    fn 密钥跨预览边界时预览里不得出现半截密钥() {
        let key = "sk-ABCDEFGHIJKLMNOPQRSTUVWX";
        let body = format!("{}{key}tail", "x".repeat(190));
        let pv = body_preview(&body, key, 200);
        assert!(
            pv.chars().count() <= 200,
            "预览长度必须仍受 200 上限约束（先把整串掩了不等于放弃长度闸）: {}",
            pv.chars().count()
        );
        assert!(
            !pv.contains("sk-ABCDEFG"),
            "预览里出现了密钥前缀 —— 掩码发生在截断之后: {pv}"
        );
        assert!(pv.contains(crate::security::SECRET_MASK), "密钥必须被替换成掩码: {pv}");
        // 正向对照：边界之外的普通内容照常保留（别为了掩码把预览清空）
        assert!(pv.starts_with("xxxx"), "填充内容应照常在预览里: {pv}");
    }

    /// 空密钥不改变文本（未配置密钥时错误体照原样给诊断价值）。
    #[test]
    fn 空密钥时预览只做截断() {
        let body = "y".repeat(300);
        let pv = body_preview(&body, "", 200);
        assert_eq!(pv.chars().count(), 200);
        assert!(pv.chars().all(|c| c == 'y'));
    }

    /// B3-1（禁形态）：生产段不许再出现「先截后掩」—— 同一行里既 `mask_secret_in(` 又
    /// `.take(` 的，只允许是 `body_preview` 内部那句（掩码在前、截断在后）。
    ///
    /// 判红自证：把任一处调用点写回 `mask_secret_in(&body.chars().take(200)…)` ⇒ 本用例红。
    #[test]
    fn 生产段不许出现先截后掩() {
        let src = include_str!("aidesc.rs");
        let prod = src.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        for line in prod.lines() {
            // 注释里可能同时出现两个词（说明文字），禁的是**代码**形态
            if line.trim_start().starts_with("//") {
                continue;
            }
            if line.contains("mask_secret_in(") && line.contains(".take(") {
                assert!(
                    line.contains("mask_secret_in(body, secret).chars().take("),
                    "先截后掩的形态禁止出现（掩码必须先于截断）：{line}"
                );
            }
        }
        assert_eq!(
            prod.matches("body_preview(").count(),
            3,
            "一个定义 + 两个服务商错误体分支；新增分支也必须走这个出口"
        );
    }

    // ==================== 审查 v2-M7：跳转链不得在凭据发出后才发现违规 ====================

    /// 用「公网 https 端点」当基址；port/path 有意非默认，顺带验证 origin_of 不丢端口。
    fn base() -> settings::ParsedUrl {
        settings::parse_http_url("https://api.example.com:8443/v1/chat")
            .expect("基址必须可解析")
    }

    #[test]
    fn 跳回本机或内网的_location_一律拒() {
        // 这正是 v2-M7 的咬人形态：公网端点 302 → 本机服务，旧实现先把 Bearer 发出去再复检
        for loc in [
            "http://127.0.0.1:9999/",
            "http://localhost:9999/v1",
            "http://[::1]/x",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0177.0.0.1/",          // 八进制归一化后仍是回环
            "http://[2002:7f00:1::]/",     // 6to4 内嵌 127.0.0.1
        ] {
            assert!(
                resolve_redirect(&base(), "api.example.com", loc).is_err(),
                "{loc} 必须被拒"
            );
        }
    }

    #[test]
    fn 跨主机与降级同样被拒() {
        let b = base();
        // 跨主机：把 Authorization 递给另一个服务（绝对址与协议相对写法都要拦）
        assert!(resolve_redirect(&b, "api.example.com", "https://evil.example.org/steal").is_err());
        assert!(resolve_redirect(&b, "api.example.com", "//evil.example.org/steal").is_err());
        // https → http：密钥改成明文过网
        assert!(resolve_redirect(&b, "api.example.com", "http://api.example.com:8443/v1").is_err());
        // 不可判定即 fail-closed：空 Location 与非 http 协议
        for loc in ["", "   ", "ftp://api.example.com/x"] {
            assert!(resolve_redirect(&b, "api.example.com", loc).is_err(), "{loc} 不可跟随");
        }
    }

    #[test]
    fn 同主机的合规跳转必须被接受并补全() {
        // 反向断言：闸门不得把正常的同机跳转一起拒掉（否则换域名/加尾斜杠的端点全废）
        let b = base();
        let next = resolve_redirect(&b, "api.example.com", "https://api.example.com:8443/v2/chat")
            .expect("同主机同协议的绝对址必须放行");
        assert_eq!((next.host.as_str(), next.port, next.path.as_str()), ("api.example.com", 8443, "/v2/chat"));
        // 相对形式按 RFC 9110 以基址为参照补全，补全后同样过全套判据
        let abs = resolve_redirect(&b, "api.example.com", "/v1/completions").unwrap();
        assert_eq!((abs.host.as_str(), abs.port, abs.path.as_str()), ("api.example.com", 8443, "/v1/completions"));
        let rel = resolve_redirect(&b, "api.example.com", "completions").unwrap();
        assert_eq!(rel.path, "/v1/completions");
        let proto = resolve_redirect(&b, "api.example.com", "//api.example.com:8443/v1").unwrap();
        assert_eq!((proto.host.as_str(), proto.secure), ("api.example.com", true));
    }

    #[test]
    fn 默认端口不得被写成字面量后再判成非默认() {
        // origin_of 省略默认端口：`https://host:443` 这种写法不该让跳转目标换端口
        let b = settings::parse_http_url("https://api.example.com/v1/chat").unwrap();
        assert_eq!(origin_of(&b), "https://api.example.com");
        let n = resolve_redirect(&b, "api.example.com", "/v2/chat").unwrap();
        assert_eq!(n.port, 443);
        // IPv6 基址必须带方括号回写，否则 `https://::1:443` 之类的串无从解析
        let v6 = settings::parse_http_url("https://[2606:4700:4700::1111]/v1").unwrap();
        assert_eq!(origin_of(&v6), "https://[2606:4700:4700::1111]");
    }

    // ==================== 知乎直答专有请求头（2026-10-03 修复） ====================

    /// 知乎直答必须携带 `X-Request-Timestamp`（秒级 Unix 时间戳）+ `Authorization: Bearer`。
    ///
    /// 缺陷形态（真实发生过）：地址 / 密钥 / 模型名三者全对，界面仍报
    /// 「配置已保存，但模型未返回内容」—— 唯一原因是这个头在 Electron→Tauri 迁移时
    /// 被漏掉，而 `post_json` 的失败被 `.ok()?` 吞成静默 `None`。
    /// 判红点：把下面的条件改成 `key != "zhihu"` 或删掉整个 if，这条立刻红。
    #[test]
    fn 知乎直答必须带秒级时间戳头() {
        // 全部判据都在**生产段**上匹配。锚点用 `#[cfg(test)]\nmod tests` 而不是裸
        // `#[cfg(test)]` —— 本文件第 55 行的**注释里**就出现了那个裸字面量
        // （「见文件末尾 #[cfg(test)]」），用裸串 split 会在那里就把文件截断，
        // 生产段只剩前 55 行，任何真实定义都搜不到 ⇒ 恒红（本条实际踩过）。
        // 带换行 + `mod tests` 只可能匹配到真正的测试模块声明。
        //
        // 为什么必须切生产段：`include_str!` 读整个文件、含测试模块自身。判据字面量
        // 只要出现在注释或断言里，反向判据会匹配到自己 ⇒ 恒红；正向判据会匹配到
        // 自己的注释 ⇒ 假绿。本仓反复踩这一族（R0-c / M2-B / optimization_state /
        // check-readme 的 GROUP_ORDER）。写判据时别在注释里贴判据原文。
        let src = include_str!("aidesc.rs");
        let prod = src.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        assert!(
            prod.contains(r#"if key == "zhihu""#) && prod.contains(r#""X-Request-Timestamp".into()"#),
            "知乎直答的 X-Request-Timestamp 头丢失 —— 官方 API 文档要求该头必填"
        );
        // 时间戳必须是**秒级整数**：用 now_ms()/1000 会得到浮点（形如 1788….123），
        // 服务端按整数解析即判非法 ⇒ 头在但等于没带。
        assert!(
            prod.contains("duration_since(std::time::UNIX_EPOCH)") && prod.contains("d.as_secs() as i64"),
            "时间戳没有用 as_secs() 取整 —— 秒级头里混进小数会让服务端判非法"
        );
        // 失败必须留痕：`post_json` 的 Err 不得被 `.ok()` 吞掉。
        //
        // 判据**只针对 post_json 的返回值**，不是全文件禁用 `.ok()`：
        // `serde_json::from_str(..).ok()?`（解析响应体）解析失败时确实只能返回 None，
        // 那是正确语义。为此本条第一版写成「全文件不得有 .ok()?」直接恒红 ——
        // **判据比要求更严时，红的不是被测代码而是判据本身**。
        // substring 判据必须与「被禁止的那个具体写法」逐字对齐，不能图省事写宽。
        //
        // 被禁的形态：`post_json(<args>).ok()` —— 一次网络失败被当正常返回。
        assert!(
            !prod.contains("post_json(url, &headers, &body, timeout_ms).ok()"),
            "post_json 的返回值仍被 .ok() 吞掉 —— 用户只能看到「未返回内容」，无从定位原因"
        );
        // 正向：调用点必须走 match（错误分支各自留痕）
        assert!(
            prod.contains("match post_json("),
            "post_json 的调用点没有走 match —— 失败分支要么被吞、要么没日志"
        );
        // 三个失败分支必须各自写了日志
        for needle in ["模型请求异常", "模型返回 {}:", "模型返回错误体"] {
            assert!(prod.contains(needle), "失败分支缺留痕（needle={needle}）—— 无法定位原因");
        }
    }

    // ==================== 审查 v2-L13：简介缓存只判读不淘汰 ====================

    #[test]
    fn 缓存写入前淘汰过期与畸形条目() {
        let now: i64 = 1_760_000_000_000;
        let ttl = 7 * 24 * 60 * 60 * 1000;
        let cache = json!({
            "fresh": { "desc": "d", "timestamp": now - ttl / 2 },
            "expired": { "desc": "d", "timestamp": now - ttl * 2 },
            "边界外一秒": { "desc": "d", "timestamp": now - ttl - 1 },
            "没有timestamp": { "desc": "d" },
            "时间戳不是数": { "desc": "d", "timestamp": "昨天" },
            "条目不是对象": "随便一个字符串",
        });
        let (pruned, removed) = prune_ai_cache(&cache, now, ttl);
        assert_eq!(removed, 5, "除 fresh 之外全部该被淘汰");
        let obj = pruned.as_object().unwrap();
        assert_eq!(obj.len(), 1);
        assert!(obj.contains_key("fresh"));
        // 反向：不得把未过期条目一起清掉（清了就是每次都重新联网要简介）
        let all_fresh = json!({ "a": { "timestamp": now }, "b": { "timestamp": now - ttl + 1 } });
        let (kept, removed) = prune_ai_cache(&all_fresh, now, ttl);
        assert_eq!((removed, kept.as_object().unwrap().len()), (0, 2));
        // 非对象整表：当作空表处理，不 panic
        let (v, removed) = prune_ai_cache(&json!([]), now, ttl);
        assert_eq!((v, removed), (json!({}), 0));
    }

    /// 外发白名单（用户 2026-10-05 裁定「连 reg/文件路径一起发」的**边界**）：
    /// 只有 target/kind/class 三个键能进 prompt，其余一律丢弃。
    /// 断言点名「哪些被丢掉了」（`leaked`），不是只断「没有报错」——后者在
    /// 「函数坏成整表原样输出」时照样绿（§4.1 纪律①）。
    #[test]
    fn residue_detail_line_keeps_only_the_whitelisted_fields() {
        let line = residue_detail_line(&json!({
            "target": r"HKLM\SYSTEM\CurrentControlSet\Services\NeacSafe",
            "kind": "reg_key",
            "class": "dead_landing",
            // 下面这些都在白名单之外：用户名 / 机器名 / 卷号 / 用户目录 / 整张平台表
            "userName": "XIAOXU-SENTINEL",
            "machineName": "PC-SENTINEL",
            "volumeSerial": "1234-ABCD",
            "appdata": "C:\\Users\\XIAOXU-SENTINEL\\AppData\\Roaming\\acme",
            "platforms": ["steam", "epic", "wegame"],
            "confidence": 0.9
        }));
        assert!(
            line.contains("NeacSafe") && line.contains("reg_key") && line.contains("dead_landing"),
            "白名单内字段必须出现在待发串里: {line}"
        );
        let leaked: Vec<&str> = ["XIAOXU-SENTINEL", "PC-SENTINEL", "1234-ABCD", "steam", "0.9"]
            .iter()
            .filter(|needle| line.contains(*needle))
            .copied()
            .collect();
        assert!(leaked.is_empty(), "白名单外字段泄漏进 prompt: {leaked:?}");
        // 正向对照：空对象/非对象都不该造出内容（免得整表原样输出还「通过」上面那条）
        assert_eq!(residue_detail_line(&json!({})), "");
        assert_eq!(residue_detail_line(&json!("整串原样")), "");
        assert_eq!(residue_detail_line(&json!([1, 2, 3])), "");
    }

    #[test]
    fn residue_detail_line_truncates_overlong_targets() {
        let long = format!("{}TAIL-MARKER", "x".repeat(500));
        let line = residue_detail_line(&json!({ "target": long }));
        assert!(line.chars().count() <= 401, "超限没截断: {} 字", line.chars().count());
        assert!(!line.contains("TAIL-MARKER"), "截断后不该留半截内容");
    }

    /// v7.2 `R1d-L08`：拼头前的控制字符闸必须是**双向**判据（名字与值都过），
    /// 且合法头不受影响。反向样本用「值里藏一条伪头」这个真实利用形态：
    /// 攻击面是设置页存的模型名/密钥，含 CR/LF 就能多投一条 `X-Injected` 头。
    /// 判据抽成 `header_value_blocked` 纯函数 ⇒ CR/LF/NUL 三条都判红、普通值放行，
    /// 不必开网络连接也能证伪（把闸摘掉则第二条断言立刻红）。
    #[test]
    fn header_values_with_line_breaks_are_rejected() {
        assert!(!header_value_blocked("sk-Abc123"), "普通密钥不该被闸拦下");
        assert!(!header_value_blocked("Bearer sk-1"), "含空格合法");
        assert!(header_value_blocked("a\r\nX-Injected: 1"), "CRLF 注入必须判红");
        assert!(header_value_blocked("a\nX-Injected: 1"), "裸 LF 同样判红");
        assert!(header_value_blocked("a\rX-Injected: 1"), "裸 CR 同样判红");
        assert!(header_value_blocked("a\0b"), "NUL 截断同样判红");
    }

    /// 每个 AI_SCOPES 成员都必须有 `scope_meta` 的**具名分支**。
    /// 为什么钉这条：`scope_meta` 的 `_ =>` 兜底是「右键管理」，新增 scope 忘了加分支时
    /// 不报错、不 panic，只是**静默按右键管理出简介**（内容错、看起来正常）。
    /// 判据：非 contextmenu 的 scope，label 不得等于兜底 label。
    #[test]
    fn ai_scopes_all_have_named_scope_meta() {
        const FALLBACK_LABEL: &str = "右键管理";
        let mut checked = 0usize;
        for scope in settings::AI_SCOPES {
            let (label, prompt) = settings::scope_meta(scope);
            if *scope != "contextmenu" {
                assert_ne!(
                    label, FALLBACK_LABEL,
                    "AI_SCOPES 里的 {scope} 落到了 scope_meta 的兜底分支——忘了加分支（会静默出右键管理简介）"
                );
                assert!(!prompt.is_empty(), "{scope} 的 prompt 不能为空");
            }
            checked += 1;
        }
        assert_eq!(checked, settings::AI_SCOPES.len(), "遍历没覆盖全部 scope");
        // 正向对照：residue 这一档必须真的在表里（否则上面整组是空跑）
        assert!(settings::AI_SCOPES.contains(&"residue"), "residue 没进 AI_SCOPES");
        assert_eq!(settings::scope_meta("residue").0, "应用卸载残留");
    }
}
