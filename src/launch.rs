//! 启动游戏（自研原生链）
//!
//! 链路：建启动标记 → 挂起创建游戏 → 注入 `login.dll` → 恢复线程 → 等游戏退出。
//!
//! 不套 `login_old.exe` / `quiet.dll` 那层厂商外壳：我们自己直启游戏本体，
//! 只借 `login.dll` 的账密对话框 + 本地中继（由游戏在挂起态被注入后接管）。
//!
//! 关于补丁：无壳客户端（`TW13032701.bin` 的脱壳重建版）已经把厂商登录器那两处
//! 运行期补丁（`0x4D5AF2` / `0x4E4320`）烘进镜像，落盘字节就是 `90 E9`。
//! 所以这里的补丁只在遇到**未脱壳**的原始 bin 时才会命中；命中不到就直接跳过，
//! 不算错误。

use std::path::Path;

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::path::Path;

    #[repr(C)]
    struct STARTUPINFOW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct PROCESS_INFORMATION {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
        fn ReadProcessMemory(p: *mut c_void, addr: *const c_void, buf: *mut c_void, n: usize, got: *mut usize) -> i32;
        fn WriteProcessMemory(p: *mut c_void, addr: *mut c_void, buf: *const c_void, n: usize, written: *mut usize) -> i32;
        fn VirtualProtectEx(p: *mut c_void, addr: *mut c_void, n: usize, newp: u32, old: *mut u32) -> i32;
        fn Sleep(ms: u32);
        fn CreateFileMappingW(h: *mut c_void, sa: *mut c_void, prot: u32,
                              hi: u32, lo: u32, name: *const u16) -> *mut c_void;
        fn MapViewOfFile(h: *mut c_void, access: u32, hi: u32, lo: u32, n: usize) -> *mut c_void;
        fn CreateProcessW(
            app: *const u16,
            cmdline: *mut u16,
            sa: *mut c_void,
            ta: *mut c_void,
            inherit: i32,
            flags: u32,
            env: *mut c_void,
            cwd: *const u16,
            si: *const STARTUPINFOW,
            pi: *mut PROCESS_INFORMATION,
        ) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn VirtualAllocEx(h: *mut c_void, addr: *mut c_void, size: usize, typ: u32, prot: u32) -> *mut c_void;
        fn CreateRemoteThread(h: *mut c_void, sa: *mut c_void, stack: usize,
                               start: unsafe extern "system" fn(*mut c_void) -> u32,
                               param: *mut c_void, flags: u32, tid: *mut u32) -> *mut c_void;
        fn ResumeThread(h: *mut c_void) -> u32;
        fn GetExitCodeThread(h: *mut c_void, code: *mut u32) -> i32;
        fn GetModuleHandleA(n: *const u8) -> *mut c_void;
        fn GetProcAddress(h: *mut c_void, n: *const u8) -> *mut c_void;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 厂商登录器给游戏打的两处运行期补丁：(地址, 期望原字节, 替换字节)。
    ///
    /// - `0x4D5AF2` `0F 85 → 90 E9`：跳过 RunTime Expired
    /// - `0x4E4320` `0F 8D → 90 E9`：跳过运行期校验
    ///
    /// **仅对未脱壳的原始 bin 有意义**。脱壳重建版落盘已是 `90 E9`，
    /// 这里读到的字节对不上 `want`，自然跳过。
    const PATCHES: [(usize, &[u8], &[u8]); 2] = [
        (0x004D_5AF2, &[0x0F, 0x85], &[0x90, 0xE9]),
        (0x004E_4320, &[0x0F, 0x8D], &[0x90, 0xE9]),
    ];

    use std::sync::Mutex;
    static EXTRA: Mutex<Vec<(usize, Vec<u8>, Vec<u8>)>> = Mutex::new(Vec::new());

    pub fn set_extra(list: Vec<(usize, Vec<u8>, Vec<u8>)>) {
        if let Ok(mut g) = EXTRA.lock() {
            *g = list;
        }
    }

    /// 尝试打一处补丁；打中返回 true。
    unsafe fn try_patch(proc: *mut c_void, va: usize, want: &[u8], repl: &[u8]) -> bool {
        let mut buf = [0u8; 8];
        let mut got = 0usize;
        let ok = ReadProcessMemory(
            proc, va as *const c_void, buf.as_mut_ptr() as *mut c_void,
            want.len(), &mut got,
        );
        if ok == 0 || got != want.len() || &buf[..want.len()] != want {
            return false;
        }
        let mut old = 0u32;
        let _ = VirtualProtectEx(proc, va as *mut c_void, repl.len(), 0x40, &mut old);
        let mut written = 0usize;
        let _ = WriteProcessMemory(
            proc, va as *mut c_void, repl.as_ptr() as *const c_void,
            repl.len(), &mut written,
        );
        let _ = VirtualProtectEx(proc, va as *mut c_void, repl.len(), old, &mut old);
        true
    }

    /// 等代码页就绪后打补丁；壳会重写代码页，所以限时轮询。
    /// 返回打中的处数（0 = 都不需要打，多见于脱壳重建版）。
    unsafe fn apply_runtime_patch(proc: *mut c_void) -> usize {
        let mut done = [false; PATCHES.len()];
        let mut hit = 0usize;
        for _ in 0..800 {
            let mut all = true;
            for (i, (va, want, repl)) in PATCHES.iter().enumerate() {
                if done[i] { continue; }
                all = false;
                if try_patch(proc, *va, want, repl) {
                    done[i] = true;
                    hit += 1;
                }
            }
            if all { break; }
            Sleep(5);
        }
        // 额外补丁（配置驱动）
        if let Ok(g) = EXTRA.lock() {
            for (va, want, repl) in g.iter() {
                for _ in 0..200 {
                    if try_patch(proc, *va, want, repl) { break; }
                    Sleep(5);
                }
            }
        }
        hit
    }

    /// 挂起状态下把 DLL 注入游戏（厂商登录器的核心动作）。
    ///
    /// 返回模块基址；0 表示 DllMain 返回了 FALSE 或加载失败。
    unsafe fn inject_dll(proc: *mut c_void, client: &Path, file: &str) -> u32 {
        let dll = client.join(file);
        if !dll.is_file() { return 0; }
        let mut pb: Vec<u16> = dll.as_os_str().to_string_lossy().encode_utf16().collect();
        pb.push(0);
        let mem = VirtualAllocEx(proc, std::ptr::null_mut(), 4096, 0x3000, 0x04);
        if mem.is_null() { return 0; }
        let mut w = 0usize;
        let nbytes = pb.len() * 2;
        if WriteProcessMemory(proc, mem, pb.as_ptr() as *const c_void, nbytes, &mut w) == 0 {
            return 0;
        }
        let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        let load = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr());
        if load.is_null() { return 0; }
        let f: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(load);
        let th = CreateRemoteThread(proc, std::ptr::null_mut(), 0, f, mem, 0, std::ptr::null_mut());
        if th.is_null() { return 0; }
        WaitForSingleObject(th, 10000);
        // LoadLibraryW 的返回值 = 模块基址；0 = 失败（DllMain 返回了 FALSE）
        let mut code: u32 = 0;
        GetExitCodeThread(th, &mut code);
        CloseHandle(th);
        code
    }

    /// 创建 "tcuhwmyi" 共享内存（厂商结构实证，2026-10-19 用原始 4 区包抓到）：
    ///   +0x08 u32 = 1
    ///   +0x0C u32 = 会话值（厂商样本 C4 45 C6 F5，语义未知，照抄一个固定值）
    ///   +0x14 UTF-16 = "<游戏名>.pak"  例 "TW13032701.pak"
    /// 写全 0 会让 login.dll 走降级路径（连壳内默认地址），必须按此结构写。
    unsafe fn create_launcher_marker(pak_stem: &str) {
        let mut name: Vec<u16> = "tcuhwmyi".encode_utf16().collect();
        name.push(0);
        let h = CreateFileMappingW(
            -1isize as *mut c_void,
            std::ptr::null_mut(),
            0x04,
            0,
            4096,
            name.as_ptr(),
        );
        if h.is_null() { return; }
        let p = MapViewOfFile(h, 0x000F001F, 0, 0, 4096);
        if p.is_null() { return; }
        let base = p as *mut u8;
        std::ptr::write_bytes(base, 0, 128);
        *(base.add(0x08) as *mut u32) = 1;
        *(base.add(0x0C) as *mut u32) = 0xF5C6_45C4;
        let pak: Vec<u16> = format!("{}.pak", pak_stem).encode_utf16().collect();
        for (i, c) in pak.iter().enumerate() {
            if 0x14 + i * 2 + 2 > 128 { break; }
            *(base.add(0x14 + i * 2) as *mut u16) = *c;
        }
    }

    /// 直启游戏本体。启动器自身已提权，子进程继承管理员令牌。
    /// 不能用 ShellExecute("runas")——`.bin` 没有文件关联，会报"没有应用程序与该文件有关联"。
    pub fn run(client: &Path, exe_name: &str, args: &str) -> Result<(), String> {
        // 必须在启动游戏之前建好标记，游戏启动时会检查
        let stem = std::path::Path::new(exe_name)
            .file_stem()
            .map(|v| v.to_string_lossy().to_string())
            .unwrap_or_else(|| "TW13032701".into());
        unsafe { create_launcher_marker(&stem); }

        let exe = client.join(exe_name);
        if !exe.is_file() {
            return Err(format!("找不到游戏程序: {}", exe.display()));
        }
        let app = wide(&exe.to_string_lossy());
        let mut cmd = wide(&format!("\"{}\" {}", exe.display(), args));
        let cwd = wide(&client.to_string_lossy());
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lp_reserved: std::ptr::null_mut(),
            lp_desktop: std::ptr::null_mut(),
            lp_title: std::ptr::null_mut(),
            dw_x: 0,
            dw_y: 0,
            dw_x_size: 0,
            dw_y_size: 0,
            dw_x_count_chars: 0,
            dw_y_count_chars: 0,
            dw_fill_attribute: 0,
            dw_flags: 0,
            w_show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: std::ptr::null_mut(),
            h_std_input: std::ptr::null_mut(),
            h_std_output: std::ptr::null_mut(),
            h_std_error: std::ptr::null_mut(),
        };
        let mut pi = PROCESS_INFORMATION {
            h_process: std::ptr::null_mut(),
            h_thread: std::ptr::null_mut(),
            dw_process_id: 0,
            dw_thread_id: 0,
        };
        unsafe {
            let flags: u32 = 0x00000004; // 挂起创建，注入完再恢复
            let ok = CreateProcessW(
                app.as_ptr(),
                cmd.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                flags,
                std::ptr::null_mut(),
                cwd.as_ptr(),
                &si,
                &mut pi,
            );
            if ok == 0 {
                let e = std::io::Error::last_os_error();
                return Err(format!(
                    "启动失败（{}）cmd={}",
                    e,
                    String::from_utf16_lossy(&cmd[..cmd.len() - 1])
                ));
            }
            // ★ 在游戏跑任何代码之前，把 login.dll（登录 UI 库）注入进去
            let base = inject_dll(pi.h_process, client, "login.dll");
            ResumeThread(pi.h_thread);

            // 脱壳重建版已内置补丁，这里通常打不中（返回 0），属正常
            apply_runtime_patch(pi.h_process);

            WaitForSingleObject(pi.h_process, 0xFFFF_FFFF);
            CloseHandle(pi.h_thread);
            CloseHandle(pi.h_process);

            if base == 0 {
                return Err("login.dll 注入失败（游戏会停在启动画面，无法登录）".into());
            }
        }
        Ok(())
    }
}

/// 运行时注入的额外补丁（配置驱动）
pub fn set_extra_patches(list: Vec<(usize, Vec<u8>, Vec<u8>)>) {
    #[cfg(windows)]
    {
        imp::set_extra(list);
    }
    #[cfg(not(windows))]
    {
        let _ = list;
    }
}

/// 带任意参数启动
pub fn launch_game_with_args(client: &Path, exe_name: &str, args: &str) -> Result<(), String> {
    #[cfg(windows)]
    { imp::run(client, exe_name, args) }
    #[cfg(not(windows))]
    { let _ = (client, exe_name, args); Err("仅支持 Windows".into()) }
}

pub fn launch_game(client: &Path, exe_name: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::run(client, exe_name, "")
    }
    #[cfg(not(windows))]
    {
        let _ = (client, exe_name);
        Err("仅支持 Windows".into())
    }
}

/// 直接拉起游戏主程序（带服务器 IP 十进制整数参数）。
/// 允许配置里填域名：先解析成 IPv4，再转十进制。
pub fn launch_game_with_ip(client: &Path, exe_name: &str, ip: &str) -> Result<(), String> {
    let resolved = resolve_ipv4(ip)?;
    let arg = ip_to_int(&resolved).ok_or_else(|| format!("IP 格式非法: {}", ip))?;
    #[cfg(windows)]
    {
        imp::run(client, exe_name, &arg.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (client, exe_name);
        Err("仅支持 Windows".into())
    }
}

/// IPv4 -> 十进制整数（与登录器一致：a*16777216 + b*65536 + c*256 + d）
pub fn ip_to_int(ip: &str) -> Option<u32> {
    let parts: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 || parts.iter().any(|v| *v > 255) {
        return None;
    }
    Some(parts[0] * 16_777_216 + parts[1] * 65_536 + parts[2] * 256 + parts[3])
}

/// 把配置里的地址解析成 IPv4 字符串：本身就是点分 IP 就原样返回，否则走 DNS。
///
/// 这样 `launcher.json` 的 `servers[].ip` 既能填 `1.2.3.4`，也能填域名 / DDNS 主机名。
pub fn resolve_ipv4(host: &str) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("地址为空".into());
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(host.to_string());
    }
    use std::net::ToSocketAddrs;
    let addrs = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("解析 {} 失败: {}", host, e))?;
    for a in addrs {
        if let std::net::SocketAddr::V4(v4) = a {
            return Ok(v4.ip().to_string());
        }
    }
    Err(format!("{} 没有可用的 IPv4 地址", host))
}

#[cfg(test)]
mod tests {
    use super::ip_to_int;

    #[test]
    fn resolve_ipv4_accepts_ip_and_hostname() {
        use super::resolve_ipv4;
        assert_eq!(resolve_ipv4("124.222.172.24").unwrap(), "124.222.172.24");
        assert_eq!(resolve_ipv4(" 127.0.0.1 ").unwrap(), "127.0.0.1");
        assert_eq!(resolve_ipv4("localhost").unwrap(), "127.0.0.1");
        assert!(resolve_ipv4("").is_err());
        assert!(resolve_ipv4("   ").is_err());
    }

    #[test]
    fn ip_int_matches_launcher() {
        // 审计日志里实测：登录器传的是 2130706433 = 127.0.0.1
        assert_eq!(ip_to_int("127.0.0.1"), Some(2_130_706_433));
        assert_eq!(ip_to_int("124.222.172.24"), Some(2_094_967_832));
        assert_eq!(ip_to_int("1.2.3.4"), Some(16_909_060));
        assert_eq!(ip_to_int("256.1.1.1"), None);
        assert_eq!(ip_to_int("abc"), None);
    }
}
