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

/// Window attributes before the window is created. macOS: transparent title bar, content under it, no title text;
/// everything else is left as Slint set it.
pub fn attributes(attrs: WindowAttributes) -> WindowAttributes {
    #[cfg(target_os = "macos")]
    {
        use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
        attrs.with_titlebar_transparent(true).with_fullsize_content_view(true).with_title_hidden(true)
    }
    #[cfg(not(target_os = "macos"))]
    attrs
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
