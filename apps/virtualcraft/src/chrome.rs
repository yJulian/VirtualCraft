//! Window chrome drawn by the app itself: the window has no system title
//! bar, so title, menu, window buttons, dragging and resizing live here and
//! match the rest of the UI.

use eframe::egui::{self, Color32, CursorIcon, Pos2, Rect, ResizeDirection, Sense, Stroke, Vec2, ViewportCommand};

pub const TITLE_BAR_HEIGHT: f32 = 38.0;
const BUTTON_WIDTH: f32 = 46.0;
const RESIZE_BORDER: f32 = 5.0;

/// Colors shared by chrome and theme.
pub struct Palette;

impl Palette {
    pub const BG: Color32 = Color32::from_rgb(0x1B, 0x1D, 0x22);
    pub const PANEL: Color32 = Color32::from_rgb(0x22, 0x25, 0x2B);
    pub const TITLE: Color32 = Color32::from_rgb(0x17, 0x19, 0x1D);
    pub const BORDER: Color32 = Color32::from_rgb(0x34, 0x38, 0x40);
    pub const ACCENT: Color32 = Color32::from_rgb(0x4C, 0x8D, 0xF6);
    pub const TEXT: Color32 = Color32::from_rgb(0xDD, 0xE1, 0xE8);
    pub const CLOSE: Color32 = Color32::from_rgb(0xC4, 0x2B, 0x1C);
    pub const DANGER: Color32 = Color32::from_rgb(0xC8, 0x45, 0x3C);
    pub const WEAK: Color32 = Color32::from_gray(140);
}

/// The accent-colored button for the main action of a view or dialog.
pub fn primary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(text).strong().color(Color32::WHITE)).fill(Palette::ACCENT)
}

/// The accent button for the main action, glowing on hover: a soft accent
/// halo around it and a lighter fill, both faded in and out.
pub fn glow_button(ui: &mut egui::Ui, text: &str, min_size: Vec2) -> egui::Response {
    // Hover of the previous frame drives the fade (the fill is chosen before
    // the button exists).
    let id = ui.next_auto_id();
    let hovered = ui.ctx().read_response(id).is_some_and(|r| r.hovered() && r.enabled());
    let t = ui.ctx().animate_bool_with_time(id.with("glow"), hovered, 0.18);
    // A slot below the button for the halo, filled once its rect is known.
    // Its clip reaches past the surrounding panel, so the halo is not cut
    // off (`with_clip_rect` would only narrow the clip).
    let mut halo_painter = ui.painter().clone();
    halo_painter.set_clip_rect(ui.clip_rect().expand(32.0));
    let halo = halo_painter.add(egui::Shape::Noop);
    let fill = Palette::ACCENT.lerp_to_gamma(Color32::WHITE, 0.14 * t);
    let button = egui::Button::new(egui::RichText::new(text).strong().color(Color32::WHITE)).fill(fill).min_size(min_size);
    let resp = ui.add(button);
    if t > 0.0 {
        let shadow = egui::epaint::Shadow {
            offset: [0, 0],
            blur: (20.0 * t) as u8,
            spread: (1.0 * t) as u8,
            color: Palette::ACCENT.gamma_multiply(0.6 * t),
        };
        let radius = ui.visuals().widgets.inactive.corner_radius;
        halo_painter.set(halo, shadow.as_shape(resp.rect, radius));
    }
    resp
}

/// A button of a toggle group (chips, segmented choices). egui's own
/// `Button::selected` draws the selected one with square corners, so the
/// selected look is built here with the theme's rounding.
pub fn toggle_button(text: impl Into<String>, selected: bool) -> egui::Button<'static> {
    let text = egui::RichText::new(text.into());
    if selected {
        egui::Button::new(text.color(Color32::WHITE))
            .fill(Palette::ACCENT.gamma_multiply(0.55))
            .stroke(Stroke::new(1.0_f32, Palette::ACCENT))
    } else {
        egui::Button::new(text)
    }
}

/// A red button for destructive actions.
pub fn danger_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(text).strong().color(Color32::WHITE)).fill(Palette::DANGER)
}

/// A rounded card with the faint background.
pub fn card_frame(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(1.0_f32, Palette::BORDER))
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(16, 12))
}

/// Dark theme with rounded widgets and the accent color.
pub fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size.y = 26.0;
    // Scroll bars float over the content: a faint hairline at rest that widens
    // (animated) when the pointer comes near, in the text color at low opacity.
    style.spacing.scroll = egui::style::ScrollStyle {
        floating: true,
        bar_width: 8.0,
        floating_width: 3.0,
        floating_allocated_width: 0.0,
        handle_min_length: 28.0,
        bar_inner_margin: 3.0,
        bar_outer_margin: 2.0,
        foreground_color: true,
        dormant_background_opacity: 0.0,
        active_background_opacity: 0.05,
        interact_background_opacity: 0.08,
        dormant_handle_opacity: 0.12,
        active_handle_opacity: 0.28,
        interact_handle_opacity: 0.45,
    };
    // Slightly slower fades, so the bar eases in and out instead of popping.
    style.animation_time = 0.18;
    let v = &mut style.visuals;
    *v = egui::Visuals::dark();
    v.panel_fill = Palette::PANEL;
    v.window_fill = Palette::PANEL;
    v.extreme_bg_color = Palette::BG;
    v.faint_bg_color = Color32::from_rgb(0x27, 0x2A, 0x31);
    v.window_stroke = Stroke::new(1.0_f32, Palette::BORDER);
    v.window_corner_radius = 10.0.into();
    v.menu_corner_radius = 8.0.into();
    v.selection.bg_fill = Palette::ACCENT.gamma_multiply(0.55);
    v.selection.stroke = Stroke::new(1.0_f32, Palette::ACCENT);
    v.hyperlink_color = Palette::ACCENT;
    v.override_text_color = Some(Palette::TEXT);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = 6.0.into();
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Palette::BORDER);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x2C, 0x30, 0x37);
    v.widgets.inactive.bg_fill = Color32::from_rgb(0x2C, 0x30, 0x37);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x36, 0x3B, 0x44);
    v.widgets.hovered.bg_fill = Color32::from_rgb(0x36, 0x3B, 0x44);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Palette::ACCENT.gamma_multiply(0.6));
    v.widgets.active.weak_bg_fill = Palette::ACCENT.gamma_multiply(0.7);
    v.widgets.active.bg_fill = Palette::ACCENT.gamma_multiply(0.7);
    ctx.set_style(style);
}

fn is_maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

/// The title bar: `left` follows logo and title (menus), `right` sits next
/// to the window buttons (status). Empty space drags the window,
/// double-click toggles maximize.
pub fn title_bar(
    ctx: &egui::Context,
    title: &str,
    left: impl FnOnce(&mut egui::Ui),
    right: impl FnOnce(&mut egui::Ui),
) {
    egui::TopBottomPanel::top("title-bar")
        .exact_height(TITLE_BAR_HEIGHT)
        .frame(egui::Frame::new().fill(Palette::TITLE).inner_margin(egui::Margin { left: 10, right: 0, top: 0, bottom: 0 }))
        .show_separator_line(false)
        .show(ctx, |ui| {
            let bar = ui.max_rect();
            // Drag area first, so widgets added later win the hit test.
            let drag = ui.interact(bar, egui::Id::new("title-drag"), Sense::click_and_drag());
            if drag.double_clicked() {
                let max = is_maximized(ctx);
                ctx.send_viewport_cmd(ViewportCommand::Maximized(!max));
            } else if drag.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(ViewportCommand::StartDrag);
            }

            ui.horizontal_centered(|ui| {
                logo(ui, 20.0);
                ui.label(egui::RichText::new(title).strong().size(14.0));
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    window_buttons(ui, ctx);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.add_space(8.0);
                    right(ui);
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), left);
                });
            });
        });
}

/// VirtualCraft mark: a cube outline in the accent color.
pub fn logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.45;
    let top = c + Vec2::new(0.0, -r);
    let bottom = c + Vec2::new(0.0, r);
    let ul = c + Vec2::new(-r * 0.87, -r * 0.5);
    let ur = c + Vec2::new(r * 0.87, -r * 0.5);
    let ll = c + Vec2::new(-r * 0.87, r * 0.5);
    let lr = c + Vec2::new(r * 0.87, r * 0.5);
    p.add(egui::Shape::convex_polygon(vec![top, ur, c, ul], Palette::ACCENT, Stroke::NONE));
    p.add(egui::Shape::convex_polygon(vec![ul, c, bottom, ll], Palette::ACCENT.gamma_multiply(0.7), Stroke::NONE));
    p.add(egui::Shape::convex_polygon(vec![c, ur, lr, bottom], Palette::ACCENT.gamma_multiply(0.45), Stroke::NONE));
}

#[derive(Clone, Copy)]
enum WindowButton {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn window_buttons(ui: &mut egui::Ui, ctx: &egui::Context) {
    // right to left
    if chrome_button(ui, WindowButton::Close).clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }
    let max = is_maximized(ctx);
    let kind = if max { WindowButton::Restore } else { WindowButton::Maximize };
    if chrome_button(ui, kind).clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!max));
    }
    if chrome_button(ui, WindowButton::Minimize).clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
    }
}

fn chrome_button(ui: &mut egui::Ui, kind: WindowButton) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(BUTTON_WIDTH, TITLE_BAR_HEIGHT), Sense::click());
    let hovered = resp.hovered();
    let pressed = resp.is_pointer_button_down_on();
    let p = ui.painter();
    if hovered {
        let fill = match kind {
            WindowButton::Close if pressed => Palette::CLOSE.gamma_multiply(0.8),
            WindowButton::Close => Palette::CLOSE,
            _ if pressed => Color32::from_white_alpha(18),
            _ => Color32::from_white_alpha(28),
        };
        p.rect_filled(rect, 0.0, fill);
    }
    let color = if hovered && matches!(kind, WindowButton::Close) { Color32::WHITE } else { Palette::TEXT };
    let stroke = Stroke::new(1.0_f32, color);
    let c = rect.center();
    let s = 5.0;
    match kind {
        WindowButton::Minimize => {
            p.line_segment([c + Vec2::new(-s, 0.5), c + Vec2::new(s, 0.5)], stroke);
        }
        WindowButton::Maximize => {
            p.rect_stroke(Rect::from_center_size(c, Vec2::splat(2.0 * s)), 1.0, stroke, egui::StrokeKind::Inside);
        }
        WindowButton::Restore => {
            let back = Rect::from_center_size(c + Vec2::new(1.5, -1.5), Vec2::splat(2.0 * s - 2.0));
            let front = Rect::from_center_size(c + Vec2::new(-1.0, 1.0), Vec2::splat(2.0 * s - 2.0));
            p.rect_stroke(back, 1.0, stroke, egui::StrokeKind::Inside);
            p.rect_filled(front, 1.0, if hovered { Color32::from_rgb(0x2B, 0x2D, 0x31) } else { Palette::TITLE });
            p.rect_stroke(front, 1.0, stroke, egui::StrokeKind::Inside);
        }
        WindowButton::Close => {
            p.line_segment([c + Vec2::new(-s, -s), c + Vec2::new(s, s)], stroke);
            p.line_segment([c + Vec2::new(-s, s), c + Vec2::new(s, -s)], stroke);
        }
    }
    resp
}

/// Thin border around the window and invisible resize handles on its edges
/// (call last, so the handles sit on top of everything else).
pub fn frame_and_resize(ctx: &egui::Context) {
    if is_maximized(ctx) || ctx.input(|i| i.viewport().fullscreen.unwrap_or(false)) {
        return;
    }
    let screen = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("window-border")));
    painter.rect_stroke(screen, 0.0, Stroke::new(1.0_f32, Palette::BORDER), egui::StrokeKind::Inside);

    let b = RESIZE_BORDER;
    let corner = b * 3.0;
    let (min, max) = (screen.min, screen.max);
    let zones = [
        (Rect::from_min_max(min, Pos2::new(min.x + corner, min.y + b)), ResizeDirection::NorthWest, CursorIcon::ResizeNwSe),
        (Rect::from_min_max(min, Pos2::new(min.x + b, min.y + corner)), ResizeDirection::NorthWest, CursorIcon::ResizeNwSe),
        (Rect::from_min_max(Pos2::new(max.x - corner, min.y), Pos2::new(max.x, min.y + b)), ResizeDirection::NorthEast, CursorIcon::ResizeNeSw),
        (Rect::from_min_max(Pos2::new(max.x - b, min.y), Pos2::new(max.x, min.y + corner)), ResizeDirection::NorthEast, CursorIcon::ResizeNeSw),
        (Rect::from_min_max(Pos2::new(min.x, max.y - b), Pos2::new(min.x + corner, max.y)), ResizeDirection::SouthWest, CursorIcon::ResizeNeSw),
        (Rect::from_min_max(Pos2::new(min.x, max.y - corner), Pos2::new(min.x + b, max.y)), ResizeDirection::SouthWest, CursorIcon::ResizeNeSw),
        (Rect::from_min_max(Pos2::new(max.x - corner, max.y - b), max), ResizeDirection::SouthEast, CursorIcon::ResizeNwSe),
        (Rect::from_min_max(Pos2::new(max.x - b, max.y - corner), max), ResizeDirection::SouthEast, CursorIcon::ResizeNwSe),
        (Rect::from_min_max(min, Pos2::new(max.x, min.y + b)), ResizeDirection::North, CursorIcon::ResizeVertical),
        (Rect::from_min_max(Pos2::new(min.x, max.y - b), max), ResizeDirection::South, CursorIcon::ResizeVertical),
        (Rect::from_min_max(min, Pos2::new(min.x + b, max.y)), ResizeDirection::West, CursorIcon::ResizeHorizontal),
        (Rect::from_min_max(Pos2::new(max.x - b, min.y), max), ResizeDirection::East, CursorIcon::ResizeHorizontal),
    ];
    egui::Area::new(egui::Id::new("resize-handles"))
        .order(egui::Order::Foreground)
        .fixed_pos(min)
        .interactable(true)
        .show(ctx, |ui| {
            // Zones are listed corners first; the last registered widget wins
            // the hit test, so register them in reverse.
            for (i, &(rect, dir, cursor)) in zones.iter().enumerate().rev() {
                let resp = ui.interact(rect, egui::Id::new(("resize", i)), Sense::drag());
                if resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
                }
                if resp.dragged() {
                    ctx.set_cursor_icon(cursor);
                }
            }
            if let Some(pos) = ctx.pointer_hover_pos() {
                if let Some(&(_, _, cursor)) = zones.iter().find(|z| z.0.contains(pos)) {
                    ctx.set_cursor_icon(cursor);
                }
            }
        });
}

/// Windows 11: ask DWM for rounded corners and the drop shadow, which
/// undecorated windows otherwise lose.
#[cfg(windows)]
pub fn native_window_style(cc: &eframe::CreationContext<'_>) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    #[repr(C)]
    struct Margins {
        left: i32,
        right: i32,
        top: i32,
        bottom: i32,
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(hwnd: isize, attr: u32, value: *const std::ffi::c_void, size: u32) -> i32;
        fn DwmExtendFrameIntoClientArea(hwnd: isize, margins: *const Margins) -> i32;
    }
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    let Ok(handle) = cc.window_handle() else { return };
    let RawWindowHandle::Win32(h) = handle.as_raw() else { return };
    let hwnd = h.hwnd.get();
    let pref = DWMWCP_ROUND;
    let margins = Margins { left: 0, right: 0, top: 1, bottom: 0 };
    // SAFETY: valid window handle of this process; pointers to locals.
    unsafe {
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &pref as *const u32 as *const _, 4);
        DwmExtendFrameIntoClientArea(hwnd, &margins);
    }
}

#[cfg(not(windows))]
pub fn native_window_style(_cc: &eframe::CreationContext<'_>) {}
