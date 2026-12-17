use std::collections::HashMap;
use std::ffi::c_void;

use windows::Win32::Foundation::{HANDLE, HWND, TRUE};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, RGBQUAD,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, HICON, ICONINFO,
};

use crate::types::AppStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ColorBgra {
    b: u8,
    g: u8,
    r: u8,
    a: u8,
}

impl ColorBgra {
    const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { b, g, r, a }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum VisualKey {
    Checking,
    Home { code: [char; 2] },
    Protected { code: [char; 2], ipv6_leak: bool },
    Offline,
}

impl VisualKey {
    fn from_status(status: &AppStatus) -> Self {
        match status {
            AppStatus::Checking => Self::Checking,
            AppStatus::Home(res) => Self::Home {
                code: sanitize_badge_chars(&res.country),
            },
            AppStatus::Protected(res) => Self::Protected {
                code: sanitize_badge_chars(&res.country),
                ipv6_leak: res.ipv6_leak.is_some(),
            },
            AppStatus::Offline { .. } => Self::Offline,
        }
    }

    fn badge_chars(&self) -> [char; 2] {
        match self {
            Self::Checking => ['.', '.'],
            Self::Home { code } | Self::Protected { code, .. } => *code,
            Self::Offline => ['!', '!'],
        }
    }

    fn palette(&self) -> (ColorBgra, ColorBgra) {
        match self {
            // Bright red fill + darker red border
            Self::Home { .. } => (
                ColorBgra::rgba(228, 42, 42, 255),
                ColorBgra::rgba(162, 24, 24, 255),
            ),
            // Vivid green fill + darker green border
            Self::Protected { .. } => (
                ColorBgra::rgba(30, 175, 74, 255),
                ColorBgra::rgba(18, 122, 48, 255),
            ),
            // Neutral gray fill + darker gray border
            Self::Checking => (
                ColorBgra::rgba(110, 115, 125, 255),
                ColorBgra::rgba(76, 80, 88, 255),
            ),
            // Dark crimson fill + deeper crimson border
            Self::Offline => (
                ColorBgra::rgba(120, 20, 25, 255),
                ColorBgra::rgba(80, 12, 16, 255),
            ),
        }
    }

    fn has_ipv6_leak(&self) -> bool {
        matches!(self, Self::Protected { ipv6_leak: true, .. })
    }
}

fn sanitize_badge_chars(raw: &str) -> [char; 2] {
    let mut out = ['?', '?'];
    for (idx, ch) in raw.trim().chars().take(2).enumerate() {
        let up = ch.to_ascii_uppercase();
        out[idx] = if up.is_ascii_uppercase() || matches!(up, '.' | '!' | '?') {
            up
        } else {
            '?'
        };
    }
    out
}

/// Returns a 5x7 bitmap glyph where bits 4..=0 represent columns left-to-right.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110],
        'E' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111],
        'H' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' => [0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        '.' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100],
        '!' => [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100],
        _ => [0b01110, 0b10001, 0b00001, 0b00110, 0b00100, 0b00000, 0b00100],
    }
}

fn glyph_scale_for_size(size_px: i32) -> i32 {
    if size_px < 24 {
        1
    } else if size_px < 48 {
        2
    } else {
        3
    }
}

/// Renders a top-down 32-bit BGRA pixel buffer (`[B, G, R, A]` per pixel) for `size_px x size_px`.
fn render_badge_bgra(visual: &VisualKey, size_px: i32) -> Vec<u8> {
    let size = size_px.clamp(16, 64);
    let usize_s = size as usize;
    let mut buf = vec![0u8; usize_s * usize_s * 4];

    let (fill, border) = visual.palette();
    let white = ColorBgra::rgba(255, 255, 255, 255);
    let transparent = ColorBgra::rgba(0, 0, 0, 0);

    let radius: i32 = if size < 24 {
        2
    } else if size < 48 {
        3
    } else {
        5
    };
    let border_px: i32 = if size < 40 { 1 } else { 2 };
    let outer_r2 = radius * radius;
    let inner_r = radius - border_px;
    let inner_r2 = inner_r * inner_r;
    let inner_min = radius;
    let inner_max = size - 1 - radius;

    let set_pixel = |buf: &mut [u8], x: i32, y: i32, c: ColorBgra| {
        if x < 0 || y < 0 || x >= size || y >= size {
            return;
        }
        let idx = ((y as usize) * usize_s + (x as usize)) * 4;
        buf[idx] = c.b;
        buf[idx + 1] = c.g;
        buf[idx + 2] = c.r;
        buf[idx + 3] = c.a;
    };

    for y in 0..size {
        let dy = if y < inner_min {
            inner_min - y
        } else if y > inner_max {
            y - inner_max
        } else {
            0
        };
        for x in 0..size {
            let dx = if x < inner_min {
                inner_min - x
            } else if x > inner_max {
                x - inner_max
            } else {
                0
            };
            let d2 = dx * dx + dy * dy;
            let color = if d2 > outer_r2 {
                transparent
            } else if d2 > inner_r2 {
                border
            } else {
                fill
            };
            set_pixel(&mut buf, x, y, color);
        }
    }

    // Optional subtle IPv6 leak warning indicator in top-right interior.
    if visual.has_ipv6_leak() {
        let scale = glyph_scale_for_size(size);
        let pip_size = scale + 1;
        let pip_color = ColorBgra::rgba(255, 200, 40, 255);
        let start_x = size - border_px - radius - pip_size;
        let start_y = border_px + 1;
        for py in start_y..(start_y + pip_size) {
            for px in start_x..(start_x + pip_size) {
                set_pixel(&mut buf, px, py, pip_color);
            }
        }
    }

    let scale = glyph_scale_for_size(size);
    let chars = visual.badge_chars();
    let total_w = 11 * scale; // 5 + 1 gap + 5
    let total_h = 7 * scale;
    let origin_x = (size - total_w) / 2;
    let origin_y = (size - total_h) / 2;

    for (char_idx, ch) in chars.iter().enumerate() {
        let rows = glyph_5x7(*ch);
        let char_x = origin_x + (char_idx as i32) * (6 * scale);
        for (row_idx, row_bits) in rows.iter().enumerate() {
            for col in 0..5 {
                if (row_bits >> (4 - col)) & 1 != 0 {
                    let bx = char_x + col * scale;
                    let by = origin_y + (row_idx as i32) * scale;
                    for sy in 0..scale {
                        for sx in 0..scale {
                            set_pixel(&mut buf, bx + sx, by + sy, white);
                        }
                    }
                }
            }
        }
    }

    buf
}

struct ScreenDcGuard(HDC);

impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = ReleaseDC(HWND::default(), self.0);
            }
        }
    }
}

struct BitmapGuard(HBITMAP);

impl Drop for BitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0 .0));
            }
        }
    }
}

fn create_hicon_from_bgra(pixels: &[u8], size_px: i32) -> Result<HICON, String> {
    let hdc = unsafe { GetDC(HWND::default()) };
    if hdc.is_invalid() {
        return Err("GetDC(HWND::default()) failed".to_string());
    }
    let _dc_guard = ScreenDcGuard(hdc);

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size_px,
            biHeight: -size_px, // negative height => top-down 32-bit BGRA DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD::default()],
    };

    let mut bits_ptr: *mut c_void = std::ptr::null_mut();
    let hbm_color = unsafe {
        CreateDIBSection(
            hdc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            HANDLE::default(),
            0,
        )
        .map_err(|e| format!("CreateDIBSection failed: {e}"))?
    };
    let color_guard = BitmapGuard(hbm_color);

    if bits_ptr.is_null() {
        return Err("CreateDIBSection returned null pixel pointer".to_string());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits_ptr as *mut u8, pixels.len());
    }

    // 1bpp mask scanlines are padded to 16-bit WORD boundaries; zeroed for alpha-channel icons.
    let mask_stride = (size_px as usize).div_ceil(16) * 2;
    let mask_bytes = vec![0u8; mask_stride * (size_px as usize)];
    let hbm_mask =
        unsafe { CreateBitmap(size_px, size_px, 1, 1, Some(mask_bytes.as_ptr() as *const c_void)) };
    if hbm_mask.is_invalid() {
        return Err("CreateBitmap mask failed".to_string());
    }
    let mask_guard = BitmapGuard(hbm_mask);

    let icon_info = ICONINFO {
        fIcon: TRUE,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_guard.0,
        hbmColor: color_guard.0,
    };

    let icon = unsafe {
        CreateIconIndirect(&icon_info).map_err(|e| format!("CreateIconIndirect failed: {e}"))?
    };

    // Explicitly drop both GDI bitmaps immediately after CreateIconIndirect.
    drop(mask_guard);
    drop(color_guard);

    if icon.is_invalid() {
        return Err("CreateIconIndirect returned invalid HICON".to_string());
    }
    Ok(icon)
}

pub struct IconCache {
    cache: HashMap<(VisualKey, i32), HICON>,
}

impl IconCache {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn get_or_create(&mut self, status: &AppStatus, size_px: i32) -> Result<HICON, String> {
        let clamped_size = size_px.clamp(16, 64);
        let key = (VisualKey::from_status(status), clamped_size);
        if let Some(&existing) = self.cache.get(&key) {
            return Ok(existing);
        }

        let pixels = render_badge_bgra(&key.0, clamped_size);
        let icon = create_hicon_from_bgra(&pixels, clamped_size)?;
        self.cache.insert(key, icon);
        Ok(icon)
    }
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for IconCache {
    fn drop(&mut self) {
        for (_, hicon) in self.cache.drain() {
            if !hicon.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(hicon);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ProbeResult;

    fn sample_probe(country: &str) -> ProbeResult {
        ProbeResult {
            ip: "198.51.100.42".to_string(),
            country: country.to_string(),
            org: Some("Example ISP".to_string()),
            latency_ms: 45,
            endpoint: "https://ifconfig.co/json".to_string(),
            updated_hms: "12:00:00".to_string(),
            ipv6_leak: None,
        }
    }

    fn pixel_at(buf: &[u8], size: i32, x: i32, y: i32) -> [u8; 4] {
        let idx = ((y as usize) * (size as usize) + (x as usize)) * 4;
        [buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]]
    }

    #[test]
    fn bgra_colors_for_all_four_states() {
        let size = 32;
        // (2, 8) is well inside the 1px border (0..1) and above the centered 14px text (9..23).
        let probe_x = 16;
        let probe_y = 4;

        let home_buf = render_badge_bgra(&VisualKey::from_status(&AppStatus::Home(sample_probe("RU"))), size);
        let home_px = pixel_at(&home_buf, size, probe_x, probe_y); // [B, G, R, A]
        assert_eq!(home_px[3], 255);
        assert!((220..=235).contains(&home_px[2]), "Home R={}", home_px[2]);
        assert!((35..=50).contains(&home_px[1]), "Home G={}", home_px[1]);
        assert!((35..=50).contains(&home_px[0]), "Home B={}", home_px[0]);
        assert!(home_px[2] > home_px[1] && home_px[2] > home_px[0]);

        let prot_buf = render_badge_bgra(
            &VisualKey::from_status(&AppStatus::Protected(sample_probe("NL"))),
            size,
        );
        let prot_px = pixel_at(&prot_buf, size, probe_x, probe_y);
        assert_eq!(prot_px[3], 255);
        assert!((25..=40).contains(&prot_px[2]), "Protected R={}", prot_px[2]);
        assert!((165..=185).contains(&prot_px[1]), "Protected G={}", prot_px[1]);
        assert!((65..=85).contains(&prot_px[0]), "Protected B={}", prot_px[0]);
        assert!(prot_px[1] > prot_px[2] && prot_px[1] > prot_px[0]);

        let chk_buf = render_badge_bgra(&VisualKey::from_status(&AppStatus::Checking), size);
        let chk_px = pixel_at(&chk_buf, size, probe_x, probe_y);
        assert_eq!(chk_px, [125, 115, 110, 255]); // [B, G, R, A]

        let off_buf = render_badge_bgra(
            &VisualKey::from_status(&AppStatus::Offline {
                last_error: "timeout".to_string(),
                updated_hms: "12:00:00".to_string(),
            }),
            size,
        );
        let off_px = pixel_at(&off_buf, size, probe_x, probe_y);
        assert_eq!(off_px, [25, 20, 120, 255]); // [B, G, R, A]
        assert!(off_px[2] > off_px[1] && off_px[2] > off_px[0]);

        // Transparent outer corner and darker top border
        assert_eq!(pixel_at(&home_buf, size, 0, 0), [0, 0, 0, 0]);
        let border_px = pixel_at(&home_buf, size, 16, 0);
        assert_eq!(border_px[3], 255);
        assert!(border_px[2] < home_px[2]);

        // White text pixel present in the center region
        let has_white = home_buf.as_chunks::<4>().0.contains(&[255, 255, 255, 255]);
        assert!(has_white);
    }

    #[test]
    fn glyph_coverage_all_required_chars() {
        let mut chars: Vec<char> = ('A'..='Z').collect();
        chars.extend(['.', '!', '?']);
        for ch in chars {
            let rows = glyph_5x7(ch);
            assert!(
                rows.iter().any(|&r| r != 0),
                "Glyph for '{ch}' must not be empty"
            );
            for &row in &rows {
                assert!(row <= 0b11111, "Glyph '{ch}' exceeded 5-bit width");
            }

            let buf = render_badge_bgra(&VisualKey::Home { code: [ch, ch] }, 16);
            let white_count = buf
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|p| **p == [255, 255, 255, 255])
                .count();
            assert!(white_count >= 4, "Glyph '{ch}' rendered too few white pixels: {white_count}");
        }
    }

    #[test]
    fn safe_sizing_16_to_64_and_icon_cache_reuse() {
        for size in 16..=64 {
            let buf = render_badge_bgra(&VisualKey::Home { code: ['R', 'U'] }, size);
            assert_eq!(buf.len(), (size as usize) * (size as usize) * 4);
            let has_white = buf.as_chunks::<4>().0.contains(&[255, 255, 255, 255]);
            assert!(has_white, "No text pixels rendered at size {size}");
        }

        let mut cache = IconCache::new();
        let h1 = cache
            .get_or_create(&AppStatus::Home(sample_probe("RU")), 16)
            .expect("create 16px icon");
        let h1_cached = cache
            .get_or_create(&AppStatus::Home(sample_probe("RU")), 8)
            .expect("clamped 8->16px icon should hit cache");
        assert_eq!(h1, h1_cached);

        let h2 = cache
            .get_or_create(&AppStatus::Protected(sample_probe("NL")), 32)
            .expect("create 32px icon");
        assert_ne!(h1, h2);

        let h3 = cache
            .get_or_create(&AppStatus::Checking, 128)
            .expect("clamped 128->64px icon");
        assert!(!h3.is_invalid());
    }
}
