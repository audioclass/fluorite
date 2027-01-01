#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! The tray owns no collector, database, or rendering engine. It opens the
//! adjacent unprivileged UI on demand. A bounded worker reads Ask to Connect
//! notification summaries and opens a separate compact prompt for new requests.
use fluorite_ipc::ask::{self, Mode, Status};
use std::{
    cell::RefCell,
    io,
    path::PathBuf,
    process::{Child, Command},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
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
const OPEN_ASK: u32 = 4;
const ID: u32 = 1;
const RETRY: usize = 1;
const ASK_TIMER: usize = 2;
const ASK_REPLY: u32 = WM_APP + 9;
const ASK_ACTIVE_POLL_MS: u32 = 1200;
const ASK_IDLE_POLL_MS: u32 = 5000;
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
// The notification token changes only when a distinct application was newly
// admitted to the request queue. A dismissed prompt stays dismissed across
// repeated attempts and transient broker outages. A new request opens it
// once; the tray menu offers an explicit way to revisit pending requests.
#[derive(Default)]
struct NoticeState {
    seen: Option<[u8; 16]>,
    pending: u16,
}
impl NoticeState {
    fn observe(&mut self, status: &Status, prompt_running: bool) -> bool {
        self.pending = status.pending_count;
        match status.mode {
            Mode::Off => {
                self.seen = None;
                false
            }
            Mode::Unavailable => false,
            Mode::Active if status.pending_count > 0 && status.notification != [0; 16] => {
                let changed = self.seen != Some(status.notification);
                self.seen = Some(status.notification);
                changed && !prompt_running
            }
            Mode::Active => false,
        }
    }
}

struct AskPoller {
    tx: SyncSender<()>,
    rx: Receiver<io::Result<Status>>,
    in_flight: bool,
    closing: Arc<AtomicBool>,
}
impl AskPoller {
    fn new(hwnd: HWND) -> Self {
        let (tx, jobs) = mpsc::sync_channel(1);
        let (out, rx) = mpsc::sync_channel(1);
        let closing = Arc::new(AtomicBool::new(false));
        let worker_closing = Arc::clone(&closing);
        let window = hwnd as usize;
        std::thread::spawn(move || {
            while jobs.recv().is_ok() && !worker_closing.load(Ordering::Acquire) {
                let status = ask::status();
                if out.send(status).is_err() || worker_closing.load(Ordering::Acquire) {
                    break;
                }
                unsafe {
                    PostMessageW(window as HWND, ASK_REPLY, 0, 0);
                }
            }
        });
        Self {
            tx,
            rx,
            in_flight: false,
            closing,
        }
    }
    fn request(&mut self) {
        if !self.in_flight {
            self.in_flight = self.tx.try_send(()).is_ok();
        }
    }
    fn reply(&mut self) -> Option<io::Result<Status>> {
        let result = self.rx.try_recv().ok();
        if result.is_some() {
            self.in_flight = false;
        }
        result
    }
}
impl Drop for AskPoller {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::Release);
    }
}

struct Tray {
    hwnd: HWND,
    icon: HICON,
    restart: u32,
    target: PathBuf,
    child: Option<Child>,
    ask_child: Option<Child>,
    ask_poller: AskPoller,
    notice: NoticeState,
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
        let text = if self.notice.pending == 0 {
            wide("fluorite | Open network monitor")
        } else {
            wide(&format!(
                "fluorite | {} pending connection requests",
                self.notice.pending
            ))
        };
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
    fn ask_running(&mut self) -> bool {
        self.ask_child
            .as_mut()
            .is_some_and(|child| match child.try_wait() {
                Ok(Some(_)) => false,
                _ => true, // uncertain process state is not permission to duplicate it
            })
    }
    fn open_ask(&mut self, manual: bool) -> io::Result<()> {
        if self.ask_running() {
            if manual && let Some(child) = &self.ask_child {
                unsafe {
                    EnumWindows(Some(activate_child), child.id() as LPARAM);
                }
            }
            return Ok(());
        }
        let mut command = Command::new(&self.target);
        command.current_dir(
            self.target
                .parent()
                .ok_or_else(|| io::Error::other("Missing UI directory"))?,
        );
        command.arg("--ask-prompt");
        self.ask_child = Some(command.spawn()?);
        Ok(())
    }
    fn finish_ask_poll(&mut self) {
        if let Some(result) = self.ask_poller.reply() {
            let old_pending = self.notice.pending;
            let cadence = match result {
                Ok(status) => {
                    let running = self.ask_running();
                    if self.notice.observe(&status, running) {
                        // Never create recurring error popups. A failed launch
                        // is available from the explicit tray menu.
                        let _ = self.open_ask(false);
                    }
                    if status.mode == Mode::Active {
                        ASK_ACTIVE_POLL_MS
                    } else {
                        ASK_IDLE_POLL_MS
                    }
                }
                Err(_) => {
                    self.notice.pending = 0;
                    ASK_IDLE_POLL_MS
                }
            };
            unsafe {
                if old_pending != self.notice.pending && self.added {
                    Shell_NotifyIconW(NIM_MODIFY, &self.data());
                }
                SetTimer(self.hwnd, ASK_TIMER, cadence, None);
            }
        }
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
            let ask = if self.notice.pending == 0 {
                wide("Connection requests…")
            } else {
                wide(&format!("Connection requests ({})…", self.notice.pending))
            };
            AppendMenuW(menu, MF_STRING, OPEN as usize, open.as_ptr());
            AppendMenuW(menu, MF_STRING, OPEN_COMPAT as usize, compat.as_ptr());
            AppendMenuW(menu, MF_STRING, OPEN_ASK as usize, ask.as_ptr());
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
            KillTimer(self.hwnd, ASK_TIMER);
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
        if msg == WM_TIMER && w == ASK_TIMER {
            t.ask_poller.request();
            // Recover a dropped PostMessage without queuing another request.
            t.finish_ask_poll();
            return true;
        }
        if msg == ASK_REPLY {
            t.finish_ask_poll();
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
                OPEN_ASK => {
                    if let Err(e) = t.open_ask(true) {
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
            ask_child: None,
            ask_poller: AskPoller::new(hwnd),
            notice: NoticeState::default(),
            added: false,
        };
        t.add();
        t.ask_poller.request();
        unsafe {
            SetTimer(hwnd, ASK_TIMER, ASK_ACTIVE_POLL_MS, None);
        }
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

    fn status(mode: super::Mode, count: u16, token: u8) -> super::Status {
        super::Status {
            mode,
            pending_count: count,
            notification: [token; 16],
            overflowed: false,
        }
    }

    #[test]
    fn dismissed_prompt_stays_dismissed_until_distinct_admission() {
        use super::{Mode, NoticeState};
        let mut state = NoticeState::default();
        assert!(state.observe(&status(Mode::Active, 1, 7), false));
        assert!(!state.observe(&status(Mode::Active, 1, 7), false));
        assert!(!state.observe(&status(Mode::Unavailable, 0, 0), false));
        assert!(!state.observe(&status(Mode::Active, 1, 7), false));
        // New arrivals are presented by an already-open popup, not another window.
        assert!(!state.observe(&status(Mode::Active, 2, 8), true));
        assert!(!state.observe(&status(Mode::Active, 2, 8), false));
        // Resolution or empty queues do not trigger automatic opening.
        assert!(!state.observe(&status(Mode::Active, 0, 8), false));
        assert!(state.observe(&status(Mode::Active, 1, 9), false));
    }

    #[test]
    fn mode_off_does_not_prompt_and_resets_notification() {
        use super::{Mode, NoticeState};
        let mut state = NoticeState::default();
        assert!(state.observe(&status(Mode::Active, 1, 7), false));
        assert!(!state.observe(&status(Mode::Off, 0, 0), false));
        assert!(state.observe(&status(Mode::Active, 1, 7), false));
    }
}
