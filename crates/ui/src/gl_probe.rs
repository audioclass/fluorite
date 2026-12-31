//! Capability probe runs only in the foreground UI process, never the tray.
//! Use a tiny hidden legacy WGL context to establish the actual driver version
//! before creating egui's one event loop. The context/window are destroyed.
use std::ptr;
use windows_sys::Win32::{
    Foundation::HWND,
    Graphics::{
        Gdi::{GetDC, HDC, ReleaseDC},
        OpenGL::*,
    },
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};
fn version_supported(s: &str) -> bool {
    // Drivers may append vendor strings. Only the leading numeric OpenGL
    // version counts, not unrelated numbers in the vendor text.
    s.split(|c: char| c == '.' || c.is_ascii_whitespace())
        .next()
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|major| major >= 2)
}
pub fn available() -> bool {
    struct Probe {
        hwnd: HWND,
        dc: HDC,
        context: HGLRC,
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            unsafe {
                if !self.context.is_null() {
                    wglMakeCurrent(ptr::null_mut(), ptr::null_mut());
                    wglDeleteContext(self.context);
                }
                if !self.dc.is_null() {
                    ReleaseDC(self.hwnd, self.dc);
                }
                if !self.hwnd.is_null() {
                    DestroyWindow(self.hwnd);
                }
            }
        }
    }
    let h = unsafe { GetModuleHandleW(ptr::null()) };
    if h.is_null() {
        return false;
    }
    let class: Vec<u16> = "fluorite-opengl-capability"
        .encode_utf16()
        .chain([0])
        .collect();
    let w = WNDCLASSW {
        style: CS_OWNDC,
        lpfnWndProc: Some(DefWindowProcW),
        hInstance: h,
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    if unsafe { RegisterClassW(&w) } == 0 {
        return false;
    }
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            ptr::null(),
            WS_POPUP,
            0,
            0,
            32,
            32,
            ptr::null_mut(),
            ptr::null_mut(),
            h,
            ptr::null(),
        )
    };
    let mut p = Probe {
        hwnd,
        dc: ptr::null_mut(),
        context: ptr::null_mut(),
    };
    if hwnd.is_null() {
        return false;
    }
    p.dc = unsafe { GetDC(hwnd) };
    if p.dc.is_null() {
        return false;
    }
    let desc = PIXELFORMATDESCRIPTOR {
        nSize: std::mem::size_of::<PIXELFORMATDESCRIPTOR>() as u16,
        nVersion: 1,
        dwFlags: PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
        iPixelType: PFD_TYPE_RGBA,
        cColorBits: 24,
        cDepthBits: 24,
        ..Default::default()
    };
    let format = unsafe { ChoosePixelFormat(p.dc, &desc) };
    if format == 0 || unsafe { SetPixelFormat(p.dc, format, &desc) } == 0 {
        return false;
    }
    p.context = unsafe { wglCreateContext(p.dc) };
    if p.context.is_null() || unsafe { wglMakeCurrent(p.dc, p.context) } == 0 {
        return false;
    }
    let bytes = unsafe { glGetString(GL_VERSION) };
    if bytes.is_null() {
        return false;
    }
    let version = unsafe { std::ffi::CStr::from_ptr(bytes.cast()) }.to_string_lossy();
    version_supported(&version)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_leading_native_gl_version_counts() {
        assert!(!version_supported("1.1.0 GDI Generic 2026"));
        assert!(version_supported("2.0"));
        assert!(version_supported("4.6.0 NVIDIA"));
        assert!(!version_supported("unknown 4.6"));
    }
}
