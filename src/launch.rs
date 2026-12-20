//! 启动游戏（自研原生链）
//!
//! 链路：建启动标记 tcuhwmyi → 挂起创建游戏 → 恢复主线程 → 等游戏进入登录前阶段
//!      → 劫持游戏主线程执行 `LoadLibraryW(login.dll)` 并还原现场 → 等游戏退出。
//!
//! 不套 `login_old.exe` / `quiet.dll` 那层厂商外壳：我们自己直启游戏本体，
//! 只借 `login.dll` 的账密对话框 + 本地中继。
//!
//! 两处必须照厂商来的细节（2026-12-20 对照实验定位，详见 docs/03_启动与登录链.md）：
//!
//! 1. **标记 `tcuhwmyi` 的布局**：`login.dll` 在初始化里读这份共享内存。只有厂商
//!    `login_old.exe` 写的那几个字段（`+0x14=0x30`、`+0x21C=1`、`+0x220=1`、
//!    `+0x228="http://"`、`+0x3E8=1`）在位时，它才会装 `WH_KEYBOARD` 钩子；
//!    旧版自研布局（`+0x08=1` / `+0x0C=0xF5C645C4` / `+0x14="TW13032701.pak"`）
//!    会让它走降级路径——**钩子根本不装**，进游戏按 Home 呼不出 LinHelperZ。
//!
//! 2. **注入必须让 `login.dll` 的 DllMain 跑在游戏主线程上**：它在初始化里
//!    `SetWindowsHookExW(WH_KEYBOARD, login.dll!0xB860, hmod, GetCurrentThreadId())`，
//!    钩子挂的是「执行 DllMain 的那个线程」。原来用 `CreateRemoteThread(LoadLibraryW)`
//!    注入，DllMain 跑在临时远程线程上：钩子句柄虽然写进了 `[login.dll+0x6B9B4]`，
//!    但远程线程随 LoadLibraryW 返回立刻退出，钩子等于废了（Home 仍然没反应）。
//!    所以改成：等游戏跑起来后，把**游戏主线程**挂起 → 校验 EIP 已在游戏镜像内
//!    （在 ntdll 里动手会撞 loader/堆锁，实测直接崩）→ 改写 EIP/ESP 让它执行一段
//!    shellcode（`LoadLibraryW(login.dll)` 后还原寄存器、ESP、EIP 跳回原处）。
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

    /// x86 `CONTEXT`（716 字节）。字段顺序与偏移必须和 Win32 头完全一致。
    #[repr(C)]
    struct CONTEXT {
        context_flags: u32,
        dr0: u32,
        dr1: u32,
        dr2: u32,
        dr3: u32,
        dr6: u32,
        dr7: u32,
        float_save: [u32; 28],
        seg_gs: u32,
        seg_fs: u32,
        seg_es: u32,
        seg_ds: u32,
        edi: u32,
        esi: u32,
        ebx: u32,
        edx: u32,
        ecx: u32,
        eax: u32,
        ebp: u32,
        eip: u32,
        seg_cs: u32,
        eflags: u32,
        esp: u32,
        seg_ss: u32,
        extended_registers: [u32; 128],
    }

    const CONTEXT_FULL: u32 = 0x0001_0007;

    #[repr(C)]
    struct MODULEENTRY32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glblcnt_usage: u32,
        proccnt_usage: u32,
        mod_base_addr: *mut u8,
        mod_base_size: u32,
        h_module: *mut c_void,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[repr(C)]
    struct PROCESSENTRY32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
    const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, typ: u32) -> i32;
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
        fn ResumeThread(h: *mut c_void) -> u32;
        fn SuspendThread(h: *mut c_void) -> u32;
        fn GetThreadContext(h: *mut c_void, ctx: *mut CONTEXT) -> i32;
        fn SetThreadContext(h: *mut c_void, ctx: *const CONTEXT) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Module32FirstW(snap: *mut c_void, me: *mut MODULEENTRY32W) -> i32;
        fn Module32NextW(snap: *mut c_void, me: *mut MODULEENTRY32W) -> i32;
        fn Process32FirstW(snap: *mut c_void, pe: *mut PROCESSENTRY32W) -> i32;
        fn Process32NextW(snap: *mut c_void, pe: *mut PROCESSENTRY32W) -> i32;
        fn GetModuleHandleA(n: *const u8) -> *mut c_void;
        fn GetProcAddress(h: *mut c_void, n: *const u8) -> *mut c_void;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 统计当前已运行的客户端实例数（按 exe 名，大小写无关）
    unsafe fn count_running_clients(exe_name: &str) -> usize {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == (-1isize as *mut c_void) {
            return 0;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dw_size = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut n = 0usize;
        let mut ok = Process32FirstW(snap, &mut pe);
        while ok != 0 {
            let len = pe.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(pe.sz_exe_file.len());
            let name = String::from_utf16_lossy(&pe.sz_exe_file[..len]);
            if name.eq_ignore_ascii_case(exe_name) {
                n += 1;
            }
            ok = Process32NextW(snap, &mut pe);
        }
        CloseHandle(snap);
        n
    }

    /// 中文提示框（自研登录器：双开上限等）
    unsafe fn msg_cn(text: &str, caption: &str) {
        let t = wide(text);
        let c = wide(caption);
        MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), 0x0000_0040);
    }

    /// 把游戏内置英文报错文案热替换为 GBK 中文（挂起态下写 .data 静态字符串，字节数与原串等长槽位）
    ///  0x715D20: "The Lineage Client was overloaded?." → "客户端同时开启数量已达上限!"
    ///  0x715D44: "The Lineage Client was overloaded#." → "最多只能同时开启2个客户端!"
    ///  0x7176DC: "Error"                              → "提示"
    unsafe fn localize_guest_messages(proc: *mut c_void) {
        const CNT_LIMIT: &[u8] = &[
            0xbf, 0xcd, 0xbb, 0xa7, 0xb6, 0xcb, 0xcd, 0xac, 0xca, 0xb1, 0xbf, 0xaa, 0xc6, 0xf4,
            0xca, 0xfd, 0xc1, 0xbf, 0xd2, 0xd1, 0xb4, 0xef, 0xc9, 0xcf, 0xcf, 0xde, 0x21,
        ];
        const OVERLOAD: &[u8] = &[
            0xd7, 0xee, 0xb6, 0xe0, 0xd6, 0xbb, 0xc4, 0xdc, 0xcd, 0xac, 0xca, 0xb1, 0xbf, 0xaa,
            0xc6, 0xf4, 0x32, 0xb8, 0xf6, 0xbf, 0xcd, 0xbb, 0xa7, 0xb6, 0xcb, 0x21,
        ];
        const CAPTION: &[u8] = &[0xcc, 0xe1, 0xca, 0xbe, 0x00];
        let mut b1 = [0u8; 35];
        b1[..CNT_LIMIT.len()].copy_from_slice(CNT_LIMIT);
        let mut b2 = [0u8; 35];
        b2[..OVERLOAD.len()].copy_from_slice(OVERLOAD);
        // 这些文案在 .text 段（只读代码页），必须先 VirtualProtectEx 放开写权限
        unsafe fn put(proc: *mut c_void, va: usize, data: &[u8]) {
            let mut old = 0u32;
            let _ = VirtualProtectEx(proc, va as *mut c_void, data.len(), 0x40, &mut old);
            let mut n = 0usize;
            let _ = WriteProcessMemory(proc, va as *mut c_void, data.as_ptr() as *const c_void, data.len(), &mut n);
            let _ = VirtualProtectEx(proc, va as *mut c_void, data.len(), old, &mut old);
        }
        put(proc, 0x0071_5D20, &b1);
        put(proc, 0x0071_5D44, &b2);
        put(proc, 0x0071_76DC, CAPTION);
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

    /// 读目标进程一个 u32。
    unsafe fn read_u32(proc: *mut c_void, va: usize) -> Option<u32> {
        let mut v = 0u32;
        let mut got = 0usize;
        if ReadProcessMemory(proc, va as *const c_void, &mut v as *mut u32 as *mut c_void, 4, &mut got) != 0
            && got == 4
        {
            Some(v)
        } else {
            None
        }
    }

    /// 读游戏镜像 PE 头，返回 `[代码起点, 基址+SizeOfImage)`；读不到时给保守默认值。
    unsafe fn image_bounds(proc: *mut c_void) -> (u32, u32) {
        const BASE: usize = 0x0040_0000;
        let mut hdr = [0u8; 0x200];
        let mut got = 0usize;
        let ok = ReadProcessMemory(proc, BASE as *const c_void, hdr.as_mut_ptr() as *mut c_void, hdr.len(), &mut got) != 0
            && got == hdr.len();
        if ok && &hdr[..2] == b"MZ" {
            let e = u32::from_le_bytes([hdr[0x3c], hdr[0x3d], hdr[0x3e], hdr[0x3f]]) as usize;
            if e + 0x58 <= hdr.len() && &hdr[e..e + 4] == b"PE\0\0" {
                let opt = e + 24;
                let soi = u32::from_le_bytes([hdr[opt + 0x38], hdr[opt + 0x39], hdr[opt + 0x3a], hdr[opt + 0x3b]]);
                if soi >= 0x10_0000 {
                    return (0x0040_1000, 0x0040_0000 + soi);
                }
            }
        }
        (0x0040_1000, 0x008C_0000)
    }

    /// 等 login.dll 出现在目标进程模块表里，返回基址（超时返回 0）。
    unsafe fn wait_module(pid: u32, name: &str, timeout_ms: u32) -> u32 {
        let want: Vec<u16> = name.encode_utf16().collect();
        let mut waited = 0u32;
        loop {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap as isize != -1 && !snap.is_null() {
                let mut me: MODULEENTRY32W = std::mem::zeroed();
                me.dw_size = std::mem::size_of::<MODULEENTRY32W>() as u32;
                let mut ok = Module32FirstW(snap, &mut me) != 0;
                while ok {
                    let end = me.sz_module.iter().position(|&c| c == 0).unwrap_or(256).min(256);
                    let hit = end == want.len()
                        && me.sz_module[..end]
                            .iter()
                            .zip(want.iter())
                            .all(|(&a, &b)| a == b || (a | 0x20) == (b | 0x20));
                    if hit {
                        let base = me.mod_base_addr as usize as u32;
                        CloseHandle(snap);
                        return base;
                    }
                    ok = Module32NextW(snap, &mut me) != 0;
                }
                CloseHandle(snap);
            }
            if waited >= timeout_ms { return 0; }
            Sleep(25);
            waited += 25;
        }
    }

    /// 在目标进程写一段 shellcode：`pushfd; pushad; push path; mov eax,LoadLibraryW;
    /// call eax; popad; popfd; mov esp,orig_esp; jmp orig_eip`。
    /// 返回入口地址；None = 分配/写入失败。
    unsafe fn write_loader_shellcode(
        proc: *mut c_void,
        load_library_w: usize,
        path: &[u16],
        orig_eip: u32,
        orig_esp: u32,
    ) -> Option<u32> {
        let mem = VirtualAllocEx(proc, std::ptr::null_mut(), 0x2000, 0x3000, 0x40);
        if mem.is_null() { return None; }
        let base = mem as usize as u32;
        let path_va = base + 0x800;
        let mut sc: Vec<u8> = Vec::with_capacity(64);
        sc.push(0x9c);
        sc.push(0x60);                                                 // pushfd; pushad
        sc.push(0x68);
        sc.extend_from_slice(&path_va.to_le_bytes());                  // push path_va
        sc.push(0xb8);
        sc.extend_from_slice(&(load_library_w as u32).to_le_bytes());  // mov eax, LoadLibraryW
        sc.extend_from_slice(&[0xff, 0xd0]);                           // call eax（stdcall，被调方清参）
        sc.push(0x61);
        sc.push(0x9d);                                                 // popad; popfd
        sc.push(0xbc);
        sc.extend_from_slice(&orig_esp.to_le_bytes());                 // mov esp, orig_esp
        sc.push(0xe9);
        let after_jmp = base.wrapping_add(sc.len() as u32).wrapping_add(4);
        sc.extend_from_slice(&orig_eip.wrapping_sub(after_jmp).to_le_bytes()); // jmp orig_eip

        let mut buf = sc.clone();
        buf.resize(0x800, 0);
        let mut n = 0usize;
        if WriteProcessMemory(proc, base as *mut c_void, buf.as_ptr() as *const c_void, buf.len(), &mut n) == 0
            || n != buf.len()
        {
            return None;
        }
        let mut n2 = 0usize;
        if WriteProcessMemory(
            proc, path_va as *mut c_void, path.as_ptr() as *const c_void, path.len() * 2, &mut n2,
        ) == 0
            || n2 != path.len() * 2
        {
            return None;
        }
        Some(base)
    }

    /// 等游戏进入登录前阶段，再劫持**游戏主线程**加载 `login.dll`。
    ///
    /// 返回 login.dll 基址；0 = 没等到安全时机 / 加载失败。
    unsafe fn inject_on_main_thread(
        proc: *mut c_void,
        thread: *mut c_void,
        pid: u32,
        client: &Path,
        file: &str,
    ) -> u32 {
        let dll = client.join(file);
        if !dll.is_file() { return 0; }
        let mut path: Vec<u16> = dll.as_os_str().to_string_lossy().encode_utf16().collect();
        path.push(0);
        let load_library_w = {
            let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
            if k32.is_null() { return 0; }
            GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()) as usize
        };
        if load_library_w == 0 { return 0; }

        // 1) 等游戏走过启动/自检阶段，进入登录前状态（[0x7AB4C4] ∈ 7..=9）。
        //    超时也往下试（EIP 校验兜底），只是成功率低。
        let mut waited = 0u32;
        while waited < 30_000 {
            if let Some(st) = read_u32(proc, 0x007A_B4C4) {
                if (7..=9).contains(&st) { break; }
            }
            Sleep(25);
            waited += 25;
        }
        let (lo, hi) = image_bounds(proc);

        // 2) 挂起主线程 → EIP 在游戏镜像内才改写；不在就恢复、15ms 后重试。
        for _ in 0..600 {
            if SuspendThread(thread) == u32::MAX {
                Sleep(15);
                continue;
            }
            let mut ctx: CONTEXT = std::mem::zeroed();
            ctx.context_flags = CONTEXT_FULL;
            let got_ctx = GetThreadContext(thread, &mut ctx) != 0;
            if got_ctx && ctx.eip >= lo && ctx.eip < hi {
                let orig_eip = ctx.eip;
                let orig_esp = ctx.esp;
                if let Some(stub) = write_loader_shellcode(proc, load_library_w, &path, orig_eip, orig_esp) {
                    ctx.eip = stub;
                    ctx.esp = orig_esp.wrapping_sub(0x800);
                    let set_ok = SetThreadContext(thread, &ctx) != 0;
                    ResumeThread(thread);
                    if set_ok {
                        let base = wait_module(pid, "login.dll", 8000);
                        if base != 0 { return base; }
                    }
                    return 0;
                }
            }
            ResumeThread(thread);
            Sleep(15);
        }
        0
    }

    /// 创建 "tcuhwmyi" 共享内存启动标记（厂商 login_old.exe 实测布局，2026-12-20 抓取）：
    ///   +0x14  u32 = 0x30
    ///   +0x21C u32 = 1
    ///   +0x220 u32 = 1
    ///   +0x228 UTF-16 = "http://"（7 字符 + NUL）
    ///   +0x3E8 u32 = 1
    ///
    /// login.dll 初始化时读这份映射：只有这样写它才装 WH_KEYBOARD 钩子（LinHelperZ 的
    /// Home 热键）。旧版自研布局（+0x08=1 / +0x0C=0xF5C645C4 / +0x14="<游戏名>.pak"，
    /// 来自另一份 2026-10-19 样本）会让 login.dll 走降级路径，**连钩子都不装**。
    unsafe fn create_launcher_marker() {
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
        std::ptr::write_bytes(base, 0, 4096);
        *(base.add(0x14) as *mut u32) = 0x30;
        *(base.add(0x21C) as *mut u32) = 1;
        *(base.add(0x220) as *mut u32) = 1;
        for (i, c) in "http://".encode_utf16().enumerate() {
            *(base.add(0x228 + i * 2) as *mut u16) = c;
        }
        *(base.add(0x3E8) as *mut u32) = 1;
    }

    /// 直启游戏本体。启动器自身已提权，子进程继承管理员令牌。
    /// 不能用 ShellExecute("runas")——`.bin` 没有文件关联，会报"没有应用程序与该文件有关联"。
    pub fn run(client: &Path, exe_name: &str, args: &str) -> Result<(), String> {
        // 必须在启动游戏之前建好标记，游戏启动时会检查
        unsafe { create_launcher_marker(); }

        let exe = client.join(exe_name);
        if !exe.is_file() {
            return Err(format!("找不到游戏程序: {}", exe.display()));
        }
        // 双开上限：最多同时运行 2 个客户端（超出弹中文提示并退出，不拉起游戏）
        const MAX_CLIENTS: usize = 2;
        let running = unsafe { count_running_clients(exe_name) };
        if running >= MAX_CLIENTS {
            unsafe { msg_cn("最多只能同时开启 2 个客户端，请先关闭其中一个后再试。", "龙潭天堂"); }
            return Err(format!("已达到双开上限（已运行 {} 个客户端）", running));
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
            let flags: u32 = 0x00000004; // 挂起创建，设好环境后再恢复主线程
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
            // ★ 双开支持（上限 2 已由上面的进程计数把关）：
            //   游戏本体单实例检查在 0x4D53B5（CreateMutexA("Lin040FF937") 已存在时弹英文 overloaded 并退出），
            //   挂起态把该 je 改成 jmp（74 14 → EB 14），让第二、第三个进程都能过互斥体检查；
            //   同时把游戏内置的英文错误文案热替换为中文（兜底，不走启动器也显示中文）。
            let _ = try_patch(pi.h_process, 0x004D_53B5, &[0x74, 0x14], &[0xEB, 0x14]);
            localize_guest_messages(pi.h_process);
            ResumeThread(pi.h_thread);

            // 脱壳重建版已内置补丁，这里通常打不中（空转约 4s），属正常；
            // 放后台线程，别耽误下面主线程劫持的时机。
            let proc_ref = pi.h_process as usize;
            std::thread::spawn(move || {
                apply_runtime_patch(proc_ref as *mut c_void);
            });

            // ★ 等游戏进入登录前阶段后，劫持主线程加载 login.dll（见文件头说明）
            let base = inject_on_main_thread(
                pi.h_process,
                pi.h_thread,
                pi.dw_process_id,
                client,
                "login.dll",
            );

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
        let _ = (client, exe_name, arg);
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
