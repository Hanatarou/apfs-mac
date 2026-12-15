//! Status shapes shared by every list, pill and bar: a status is always
//! three signals at once — a color, a shape and a word (the word is the
//! text next to the shape). No bitmap is embedded; the shapes are a few GDI
//! calls drawn four times larger and scaled down, which smooths them.
use crate::theme::{self, Gfx, Pal};
use windows_sys::Win32::Foundation::{POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// Circle with a check: the operation or the state is fine.
    Ok,
    /// Triangle with an exclamation: look at it (a warning).
    Warn,
    /// Diamond with an exclamation: an error, or a destructive action.
    Err,
    /// Padlock: read-only.
    Locked,
    /// Clock: a background job is running.
    Busy,
    /// Hollow circle with a dot: information, nothing to do.
    Info,
}

const GREEN: u32 = 0x0F6B3A;
const AMBER: u32 = 0x7A4B00;
const RED: u32 = 0xA4262C;
const BLUE: u32 = 0x005FB8;
const GRAY: u32 = 0x505050;
// The same five on a dark background.
const GREEN_D: u32 = 0x6CCB8F;
const AMBER_D: u32 = 0xF2B34A;
const RED_D: u32 = 0xFF8A8F;
const BLUE_D: u32 = 0x60CDFF;
const GRAY_D: u32 = 0xB4B4B4;

/// RGB (0xRRGGBB) to the COLORREF of GDI (0x00BBGGRR).
/// The color of a shape as 0xRRGGBB, for the theme in use.
pub fn color_rgb(sh: Shape) -> u32 {
    if theme::dark() {
        return match sh {
            Shape::Ok => GREEN_D,
            Shape::Warn => AMBER_D,
            Shape::Err => RED_D,
            Shape::Locked => BLUE_D,
            Shape::Busy | Shape::Info => GRAY_D,
        };
    }
    match sh {
        Shape::Ok => GREEN,
        Shape::Warn => AMBER,
        Shape::Err => RED,
        Shape::Locked => BLUE,
        Shape::Busy | Shape::Info => GRAY,
    }
}

pub fn color(sh: Shape) -> u32 {
    theme::rgb(color_rgb(sh))
}

/// One polyline, drawn with a solid pen of `w` pixels.
fn stroke(dc: HDC, colorref: u32, w: i32, pts: &[(i32, i32)]) {
    if pts.len() < 2 {
        return;
    }
    unsafe {
        let pen = CreatePen(0, w.max(1), colorref); // PS_SOLID
        let old = SelectObject(dc, pen);
        let mut prev = pts[0];
        for p in &pts[1..] {
            MoveToEx(dc, prev.0, prev.1, std::ptr::null_mut());
            LineTo(dc, p.0, p.1);
            prev = *p;
        }
        SelectObject(dc, old);
        DeleteObject(pen);
    }
}

/// One filled polygon.
fn fill_poly(dc: HDC, colorref: u32, pts: &[(i32, i32)]) {
    unsafe {
        let brush = CreateSolidBrush(colorref);
        let old = SelectObject(dc, brush);
        let mut v: Vec<POINT> = pts.iter().map(|p| POINT { x: p.0, y: p.1 }).collect();
        Polygon(dc, v.as_mut_ptr(), v.len() as i32);
        SelectObject(dc, old);
        DeleteObject(brush);
    }
}

/// One filled rounded rectangle (plain GDI RoundRect, radius in grid units).
fn fill_rrect(dc: HDC, colorref: u32, l: i32, t: i32, r: i32, b: i32, rad: i32) {
    unsafe {
        let brush = CreateSolidBrush(colorref);
        let pen = CreatePen(0, 1, colorref);
        let ob = SelectObject(dc, brush);
        let op = SelectObject(dc, pen);
        RoundRect(dc, l, t, r, b, rad * 2, rad * 2);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        DeleteObject(brush);
        DeleteObject(pen);
    }
}

/// One circle outline (Ellipse with the current brush replaced by null).
fn circle_outline(dc: HDC, colorref: u32, w: i32, l: i32, t: i32, r: i32, b: i32) {
    unsafe {
        let pen = CreatePen(0, w.max(1), colorref);
        let op = SelectObject(dc, pen);
        let null = GetStockObject(5); // NULL_BRUSH
        let ob = SelectObject(dc, null);
        Ellipse(dc, l, t, r, b);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        DeleteObject(pen);
    }
}

/// A status pill ending at `right`, centered on `cy`: tinted background,
/// shape and word. Returns its width.
pub fn badge(dc: HDC, g: &Gfx, pal: &Pal, sh: Shape, text: &str, right: i32, cy: i32) -> i32 {
    let f = theme::shared();
    let icon = theme::s(14);
    let wd = theme::measure(dc, text, f.semi, None).0 + icon + theme::s(24);
    let r = RECT {
        left: right - wd,
        top: cy - theme::s(11),
        right,
        bottom: cy + theme::s(11),
    };
    let (bg, fg) = pal.tone(sh);
    g.round(&r, theme::s(11), Some(bg), pal.hc.then_some(pal.line));
    shape(dc, sh, r.left + theme::s(8), cy - icon / 2, icon);
    let tr = RECT {
        left: r.left + theme::s(8) + icon + theme::s(6),
        top: r.top,
        right: r.right,
        bottom: r.bottom,
    };
    theme::text(dc, text, &tr, f.semi, fg, 0);
    wd
}

/// Draws a status shape in a square of `sz` pixels with its top-left corner
/// at (x, y).
pub fn shape(dc: HDC, sh: Shape, x: i32, y: i32, sz: i32) {
    let big = sz * 4;
    unsafe {
        let mem = CreateCompatibleDC(dc);
        let bmp = CreateCompatibleBitmap(dc, big, big);
        let old = SelectObject(mem, bmp);
        // What is behind the shape, enlarged, so the edges blend with it.
        SetStretchBltMode(mem, 3 /* COLORONCOLOR */);
        StretchBlt(mem, 0, 0, big, big, dc, x, y, sz, sz, SRCCOPY);
        paint_shape(mem, sh, 0, 0, big);
        SetStretchBltMode(dc, 4 /* HALFTONE */);
        SetBrushOrgEx(dc, 0, 0, std::ptr::null_mut());
        StretchBlt(dc, x, y, sz, sz, mem, 0, 0, big, big, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
    }
}

/// The shape itself, with plain GDI.
fn paint_shape(dc: HDC, sh: Shape, x: i32, y: i32, sz: i32) {
    let c = color(sh);
    let white: u32 = if theme::dark() {
        0x0014_1414
    } else {
        0x00FF_FFFF
    };
    let lw = (sz / 9).max(1);
    let (cx, cy) = (x + sz / 2, y + sz / 2);
    let u = |n: i32| n * sz / 16; // 16-unit grid
    match sh {
        Shape::Ok => {
            fill_circle_gdi(dc, c, x, y, x + sz, y + sz);
            stroke(
                dc,
                white,
                lw,
                &[
                    (x + u(4), y + u(8)),
                    (x + u(7), y + u(11)),
                    (x + u(12), y + u(5)),
                ],
            );
        }
        Shape::Warn => {
            fill_poly(
                dc,
                c,
                &[
                    (cx, y + u(1)),
                    (x + sz - u(1), y + sz - u(2)),
                    (x + u(1), y + sz - u(2)),
                ],
            );
            stroke(dc, white, lw.max(sz / 8), &[(cx, y + u(6)), (cx, y + u(9))]);
            stroke(
                dc,
                white,
                lw.max(sz / 8),
                &[(cx, y + u(11)), (cx, y + u(12))],
            );
        }
        Shape::Err => {
            fill_poly(dc, c, &[(cx, y), (x + sz, cy), (cx, y + sz), (x, cy)]);
            stroke(dc, white, lw.max(sz / 8), &[(cx, y + u(4)), (cx, y + u(8))]);
            stroke(
                dc,
                white,
                lw.max(sz / 8),
                &[(cx, y + u(10)), (cx, y + u(11))],
            );
        }
        Shape::Locked => {
            // Shackle: an arc over the body (GDI Arc goes counter-clockwise
            // from (x1,y1) to (x2,y2) inside the ellipse box).
            unsafe {
                let pen = CreatePen(0, (lw + 1).max(1), c);
                let op = SelectObject(dc, pen);
                Arc(
                    dc,
                    x + u(4),
                    y + u(1),
                    x + u(12),
                    y + u(9),
                    x + u(12),
                    y + u(6),
                    x + u(4),
                    y + u(6),
                );
                SelectObject(dc, op);
                DeleteObject(pen);
            }
            stroke(dc, c, lw + 1, &[(x + u(4), y + u(6)), (x + u(4), y + u(8))]);
            stroke(
                dc,
                c,
                lw + 1,
                &[(x + u(12), y + u(6)), (x + u(12), y + u(8))],
            );
            fill_rrect(dc, c, x + u(2), y + u(7), x + u(14), y + u(15), 2);
            stroke(dc, white, lw, &[(cx, y + u(10)), (cx, y + u(12))]);
        }
        Shape::Busy => {
            circle_outline(dc, c, lw + 1, x + 1, y + 1, x + sz - 1, y + sz - 1);
            stroke(dc, c, lw, &[(cx, cy), (cx, y + u(4))]);
            stroke(dc, c, lw, &[(cx, cy), (x + u(11), cy + u(2))]);
        }
        Shape::Info => {
            circle_outline(dc, c, lw, x + 1, y + 1, x + sz - 1, y + sz - 1);
            stroke(dc, c, lw.max(sz / 8), &[(cx, y + u(4)), (cx, y + u(5))]);
            stroke(dc, c, lw, &[(cx, y + u(7)), (cx, y + u(11))]);
        }
    }
}

/// One filled circle (plain GDI).
fn fill_circle_gdi(dc: HDC, colorref: u32, l: i32, t: i32, r: i32, b: i32) {
    unsafe {
        let brush = CreateSolidBrush(colorref);
        let pen = CreatePen(0, 1, colorref);
        let ob = SelectObject(dc, brush);
        let op = SelectObject(dc, pen);
        Ellipse(dc, l, t, r, b);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        DeleteObject(brush);
        DeleteObject(pen);
    }
}
