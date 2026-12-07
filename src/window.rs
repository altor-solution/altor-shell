//! Native window chrome. Windows: the window has no system frame, so the title bar drags it, edge strips resize it and
//! its own buttons minimise, maximise and close it. macOS: the system title bar stays but is transparent with the
//! content drawn under it, and the traffic lights are moved to the middle of the taller title strip.

use slint::ComponentHandle;
use slint::winit_030::WinitWindowAccessor;
use slint::winit_030::winit::window::{ResizeDirection, WindowAttributes};

use crate::App;

/// Starts a system window move; call on a left press on the title strip's background.
pub fn drag(ui: &App) {
    ui.window().with_winit_window(|w| {
        let _ = w.drag_window();
    });
}

/// Starts a system resize from an edge: 0 west, 1 east, 2 north, 3 south, 4 north-west, 5 north-east, 6 south-west,
/// 7 south-east.
pub fn resize(ui: &App, dir: i32) {
    let d = match dir {
        0 => ResizeDirection::West,
        1 => ResizeDirection::East,
        2 => ResizeDirection::North,
        3 => ResizeDirection::South,
        4 => ResizeDirection::NorthWest,
        5 => ResizeDirection::NorthEast,
        6 => ResizeDirection::SouthWest,
        _ => ResizeDirection::SouthEast,
    };
    ui.window().with_winit_window(|w| {
        let _ = w.drag_resize_window(d);
    });
}

pub fn toggle_maximize(ui: &App) {
    let win = ui.window();
    win.set_maximized(!win.is_maximized());
}

pub fn minimize(ui: &App) {
    ui.window().set_minimized(true);
}

pub fn close(ui: &App) {
    let _ = ui.hide();
}

/// True when Windows' "Animation effects" switch is off. Other systems keep the animations on.
#[cfg(windows)]
pub fn system_reduced_motion() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::SystemParametersInfoW;
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    let mut on: i32 = 1;
    // SAFETY: the out pointer is a live i32; the size argument is unused for this query.
    let ok = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
    ok != 0 && on == 0
}

#[cfg(not(windows))]
pub fn system_reduced_motion() -> bool {
    false
}

/// True when a hardware adapter can make the D3D12 device (feature level 11_0) Skia's GPU surface needs. Without one
/// Slint would fall to the Basic Render Driver (WARP) only after the window is up; the caller picks the software
/// surface up front instead.
#[cfg(windows)]
pub fn has_gpu() -> bool {
    use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
    use windows::Win32::Graphics::Direct3D12::{D3D12CreateDevice, ID3D12Device};
    use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, IDXGIFactory1};

    // SAFETY: plain COM calls on interfaces this function owns; a null device pointer only asks whether creation would succeed.
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else { return false };
        (0..).map_while(|i| factory.EnumAdapters1(i).ok()).any(|a| {
            let hw = a.GetDesc1().is_ok_and(|d| d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 == 0);
            hw && D3D12CreateDevice(&a, D3D_FEATURE_LEVEL_11_0, std::ptr::null_mut::<Option<ID3D12Device>>()).is_ok()
        })
    }
}

#[cfg(not(windows))]
pub fn has_gpu() -> bool {
    true
}

/// Window attributes before the window is created. macOS: transparent title bar, content under it, no title text, and
/// Option typing Alt (or accented characters when `option_as_alt` is off); everything else is left as Slint set it.
#[cfg_attr(not(target_os = "macos"), allow(unused_variables, reason = "only macOS has the Option key setting"))]
pub fn attributes(attrs: WindowAttributes, option_as_alt: bool) -> WindowAttributes {
    #[cfg(target_os = "macos")]
    {
        use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
        attrs
            .with_titlebar_transparent(true)
            .with_fullsize_content_view(true)
            .with_title_hidden(true)
            .with_option_as_alt(option_alt(option_as_alt))
    }
    #[cfg(not(target_os = "macos"))]
    attrs
}

#[cfg(target_os = "macos")]
fn option_alt(on: bool) -> slint::winit_030::winit::platform::macos::OptionAsAlt {
    use slint::winit_030::winit::platform::macos::OptionAsAlt;
    if on { OptionAsAlt::Both } else { OptionAsAlt::None }
}

/// Applies the "Use Option as Alt" setting to the open window.
#[cfg(target_os = "macos")]
pub fn set_option_as_alt(ui: &App, on: bool) {
    use slint::winit_030::winit::platform::macos::WindowExtMacOS;
    ui.window().with_winit_window(|w| w.set_option_as_alt(option_alt(on)));
}

/// Height of the app's title strip in points (`Theme.titlebar-height`).
#[cfg(target_os = "macos")]
const TITLEBAR_HEIGHT: f64 = 40.0;

/// Centres the traffic lights vertically in the title strip. AppKit lays the buttons out again on resize and when
/// fullscreen ends, so call this after every resize. Left alone in fullscreen, where the system owns the title bar.
///
/// Not verified on a Mac yet. If the buttons end up misplaced, dropping the call keeps them at the system position,
/// which the title bar's left inset already clears.
#[cfg(target_os = "macos")]
pub fn place_traffic_lights(window: &slint::Window) {
    use objc2_app_kit::{NSView, NSWindowButton};
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    window.with_winit_window(|w| {
        if w.fullscreen().is_some() {
            return;
        }
        let Ok(handle) = w.window_handle() else { return };
        let RawWindowHandle::AppKit(h) = handle.as_raw() else { return };
        // SAFETY: the handle is the live window's content view; winit only runs this on the main thread.
        let view: &NSView = unsafe { h.ns_view.cast::<NSView>().as_ref() };
        let Some(ns_window) = view.window() else { return };
        let Some(close) = ns_window.standardWindowButton(NSWindowButton::NSWindowCloseButton) else { return };
        // button -> title bar view -> title bar container view, which spans the window's top edge.
        // SAFETY: plain view-hierarchy reads on the main thread.
        let Some(container) = (unsafe { close.superview().and_then(|v| v.superview()) }) else { return };
        let mut frame = container.frame();
        frame.size.height = TITLEBAR_HEIGHT;
        frame.origin.y = ns_window.frame().size.height - TITLEBAR_HEIGHT;
        // SAFETY: resizing an AppKit view on the main thread.
        unsafe { container.setFrame(frame) };
        let y = (TITLEBAR_HEIGHT - close.frame().size.height) / 2.0;
        for kind in [NSWindowButton::NSWindowCloseButton, NSWindowButton::NSWindowMiniaturizeButton, NSWindowButton::NSWindowZoomButton] {
            if let Some(button) = ns_window.standardWindowButton(kind) {
                let mut origin = button.frame().origin;
                origin.y = y;
                // SAFETY: moving an AppKit view on the main thread.
                unsafe { button.setFrameOrigin(origin) };
            }
        }
    });
}
