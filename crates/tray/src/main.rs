#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! The tray owns no collector, database, or rendering engine. It only opens
//! the adjacent unprivileged UI on demand and exits independently.
use std::{
    cell::RefCell,
    io,
    path::PathBuf,
    process::{Child, Command},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT,
        WPARAM,
    },
    System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
    UI::{Shell::*, WindowsAndMessaging::*},
};
const CALLBACK: u32 = WM_APP + 8;
const KEY_SELECT: u32 = NIN_SELECT | 1;
const OPEN: u32 = 1;
const EXIT: u32 = 2;
const OPEN_COMPAT: u32 = 3;
const ID: u32 = 1;
const RETRY: usize = 1;
thread_local! {
    static STATE:RefCell<Option<Tray>>=const {RefCell::new(None)};
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
struct Mutex(HANDLE);
impl Drop for Mutex {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Tray {
    hwnd: HWND,
    icon: HICON,
    restart: u32,
    target: PathBuf,
    child: Option<Child>,
    added: bool,
}
impl Tray {
    fn data(&self) -> NOTIFYICONDATAW {
        let mut n = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage: CALLBACK,
            hIcon: self.icon,
            ..Default::default()
        };
        let text = wide("fluorite | Open network monitor");
        n.szTip[..text.len()].copy_from_slice(&text);
        n
    }
    fn add(&mut self) {
        let mut n = self.data();
        self.added = unsafe { Shell_NotifyIconW(NIM_ADD, &n) } != 0;
        if self.added {
            n.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            unsafe {
                Shell_NotifyIconW(NIM_SETVERSION, &n);
                KillTimer(self.hwnd, RETRY);
            }
        } else {
            unsafe {
                SetTimer(self.hwnd, RETRY, 5000, None);
            }
        }
    }
    fn open(&mut self, compatibility: bool) -> io::Result<()> {
        if let Some(child) = &mut self.child
            && child.try_wait()?.is_none()
        {
            unsafe {
                EnumWindows(Some(activate_child), child.id() as LPARAM);
            }
            return Ok(());
        }
        let mut command = Command::new(&self.target);
        command.current_dir(
            self.target
                .parent()
                .ok_or_else(|| io::Error::other("Missing UI directory"))?,
        );
        if compatibility {
            command.arg("--dx12");
        }
        self.child = Some(command.spawn()?);
        Ok(())
    }
    fn menu(&mut self) -> u32 {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return 0;
            }
            let open = wide("Open fluorite");
            let compat = wide("Open in compatibility mode");
            let exit = wide("Exit tray (keep monitoring)");
            AppendMenuW(menu, MF_STRING, OPEN as usize, open.as_ptr());
            AppendMenuW(menu, MF_STRING, OPEN_COMPAT as usize, compat.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
            AppendMenuW(menu, MF_STRING, EXIT as usize, exit.as_ptr());
            SetForegroundWindow(self.hwnd);
            let mut p = POINT::default();
            GetCursorPos(&mut p);
            let selection = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                p.x,
                p.y,
                0,
                self.hwnd,
                ptr::null(),
            );
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
            selection as u32
        }
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            if self.added {
                Shell_NotifyIconW(NIM_DELETE, &self.data());
            }
            if !self.icon.is_null() {
                DestroyIcon(self.icon);
            }
        }
    }
}
unsafe extern "system" fn activate_child(hwnd: HWND, pid: LPARAM) -> i32 {
    let mut owner = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut owner);
    }
    if owner == pid as u32 && unsafe { IsWindowVisible(hwnd) } != 0 {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        0
    } else {
        1
    }
}
fn show_error(hwnd: HWND, e: &io::Error) {
    let title = wide("fluorite");
    let text = wide(&format!("Unable to open fluorite: {e}"));
    unsafe {
        MessageBoxW(hwnd, text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}
unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // Context menus run nested message loops. Never hold a RefCell mutable
    // borrow across re-entrant dispatch without using try_borrow_mut.
    if msg == WM_DESTROY {
        STATE.with(|s| {
            if let Ok(mut s) = s.try_borrow_mut() {
                s.take();
            }
        });
        unsafe {
            PostQuitMessage(0);
        }
        return 0;
    }
    let mut close = false;
    let mut error = None;
    let handled = STATE.with(|s| {
        let Ok(mut s) = s.try_borrow_mut() else {
            return false;
        };
        let Some(t) = s.as_mut() else {
            return false;
        };
        if (t.restart != 0 && msg == t.restart) || (msg == WM_TIMER && w == RETRY) {
            t.add();
            return true;
        }
        if msg == CALLBACK {
            let event = (l as u32) & 0xffff;
            let action = match event {
                NIN_SELECT | KEY_SELECT | WM_LBUTTONDBLCLK => OPEN,
                WM_CONTEXTMENU | WM_RBUTTONUP => t.menu(),
                _ => 0,
            };
            match action {
                OPEN | OPEN_COMPAT => {
                    if let Err(e) = t.open(action == OPEN_COMPAT) {
                        error = Some(e);
                    }
                }
                EXIT => close = true,
                _ => {}
            }
            return true;
        }
        false
    });
    if let Some(e) = error {
        show_error(hwnd, &e);
    }
    if close {
        unsafe {
            DestroyWindow(hwnd);
        }
    }
    if handled {
        0
    } else {
        unsafe { DefWindowProcW(hwnd, msg, w, l) }
    }
}
fn icon_pixels() -> ([u8; 128], [u8; 4096]) {
    // 32x32 monochrome mask and BGRA crystal facets; no external library or
    // bitmap asset. Outside the crystal: transparent. Windows scales it.
    let mut mask = [255u8; 128];
    let mut color = [0u8; 4096];
    for y in 0usize..32 {
        for x in 0usize..32 {
            let dx = x.abs_diff(15);
            let dy = y.abs_diff(15);
            if dx * 15 + dy * 12 > 180 {
                continue;
            }
            let i = (y * 32 + x) * 4;
            let rgb = if x < 15 && y < 15 {
                [192, 159, 255]
            } else if x >= 15 && y < 15 {
                [124, 225, 208]
            } else if x < 15 {
                [115, 93, 201]
            } else {
                [91, 157, 187]
            };
            color[i..i + 4].copy_from_slice(&[rgb[2], rgb[1], rgb[0], 255]);
            mask[y * 4 + x / 8] &= !(1 << (7 - x % 8));
        }
    }
    (mask, color)
}
fn run() -> io::Result<()> {
    let name = wide("Local\\fluorite-tray-v1");
    let mutex = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    if mutex.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = Mutex(mutex);
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return Ok(());
    }
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    if instance.is_null() {
        return Err(io::Error::last_os_error());
    }
    let target = std::env::current_exe()?.with_file_name("fluorite-ui.exe");
    let class = wide("fluorite-tray-window-v1");
    let window = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance,
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    if unsafe { RegisterClassW(&window) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Hidden top-level window receives Explorer's TaskbarCreated broadcast.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let (mask, color) = icon_pixels();
    let icon = unsafe { CreateIcon(instance, 32, 32, 1, 32, mask.as_ptr(), color.as_ptr()) };
    if icon.is_null() {
        unsafe {
            DestroyWindow(hwnd);
        }
        return Err(io::Error::last_os_error());
    }
    let restart = unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) };
    STATE.with(|s| {
        let mut t = Tray {
            hwnd,
            icon,
            restart,
            target,
            child: None,
            added: false,
        };
        t.add();
        *s.borrow_mut() = Some(t);
    });
    let mut message = MSG::default();
    loop {
        let n = unsafe { GetMessageW(&mut message, ptr::null_mut(), 0, 0) };
        if n == 0 {
            break;
        }
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn icon_has_transparent_corners_and_opaque_facets() {
        let (mask, color) = super::icon_pixels();
        assert_eq!(mask[0], 255);
        assert_eq!(color[3], 0);
        assert_eq!(color[(15 * 32 + 15) * 4 + 3], 255);
        assert!(mask.iter().any(|x| *x != 255));
    }
}
