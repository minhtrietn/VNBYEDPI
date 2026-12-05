//! Nhúng biểu tượng VNBYEDPI (nền tròn đỏ thẫm + sao vàng 5 cánh, đa kích thước 16/32/48/256)
//! trực tiếp vào tài nguyên PE của file .exe mà không cần crate ngoài.
//! - Trên MSVC (GitHub Actions / Visual Studio): link trực tiếp file `.res`.
//! - Trên GNU / llvm-mingw: chuyển `.res` sang `.o` bằng `windres` rồi link.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn star_vertices(cx: f32, cy: f32, outer_r: f32) -> [(f32, f32); 10] {
    let inner_r = outer_r * 0.381_966;
    let mut pts = [(0.0f32, 0.0f32); 10];
    for (k, pt) in pts.iter_mut().enumerate() {
        let a = -std::f32::consts::FRAC_PI_2 + (k as f32) * std::f32::consts::PI / 5.0;
        let r = if k % 2 == 0 { outer_r } else { inner_r };
        *pt = (cx + r * a.cos(), cy + r * a.sin());
    }
    pts
}

fn in_polygon(px: f32, py: f32, poly: &[(f32, f32); 10]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Vẽ biểu tượng tròn cờ đỏ sao vàng (sao vàng phẳng hoàn toàn, không chi tiết bên trong), khử răng cưa 4×4.
fn render_icon_rgba(n: u32) -> Vec<u8> {
    let mut rgba = vec![0u8; (n * n * 4) as usize];
    let c = n as f32 * 0.5;
    let rad = c - (n as f32 * 0.03).max(0.75);
    let rim = (n as f32 * 0.04).max(1.0);
    let star = star_vertices(0.0, rad * 0.03, rad * 0.66);
    for y in 0..n {
        for x in 0..n {
            let mut acc = [0.0f32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let dx = x as f32 + (sx as f32 + 0.5) * 0.25 - c;
                    let dy = y as f32 + (sy as f32 + 0.5) * 0.25 - c;
                    let d = (dx * dx + dy * dy).sqrt();
                    if d <= rad {
                        let t = ((dy / rad) * 0.5 + 0.5).clamp(0.0, 1.0);
                        let col = if in_polygon(dx, dy, &star) {
                            [255.0, 221.0, 0.0] // sao vàng phẳng, không chi tiết bên trong
                        } else if d > rad - rim {
                            [160.0, 22.0, 26.0]
                        } else {
                            [228.0 - 38.0 * t, 42.0 - 16.0 * t, 40.0 - 14.0 * t]
                        };
                        acc[0] += col[0];
                        acc[1] += col[1];
                        acc[2] += col[2];
                        acc[3] += 255.0;
                    }
                }
            }
            let i = ((y * n + x) * 4) as usize;
            let a = acc[3] / 16.0;
            if a > 0.5 {
                let w = acc[3] / 255.0;
                rgba[i] = (acc[0] / w).round().clamp(0.0, 255.0) as u8;
                rgba[i + 1] = (acc[1] / w).round().clamp(0.0, 255.0) as u8;
                rgba[i + 2] = (acc[2] / w).round().clamp(0.0, 255.0) as u8;
                rgba[i + 3] = a.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    rgba
}

/// Đóng gói 1 ảnh icon thành định dạng DIB (BITMAPINFOHEADER + XOR BGRA lộn ngược + AND mask).
fn build_icon_dib(n: u32) -> Vec<u8> {
    let rgba = render_icon_rgba(n);
    let mask_stride = ((n + 31) / 32) * 4;
    let xor_size = n * n * 4;
    let mask_size = mask_stride * n;
    let mut out = Vec::with_capacity((40 + xor_size + mask_size) as usize);

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(n as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&((n * 2) as i32).to_le_bytes()); // biHeight = 2*h (XOR + AND)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
    out.extend_from_slice(&(xor_size + mask_size).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&[0u8; 16]); // XPels, YPels, ClrUsed, ClrImportant

    // XOR pixels (bottom-up, BGRA)
    for y in (0..n).rev() {
        for x in 0..n {
            let i = ((y * n + x) * 4) as usize;
            out.push(rgba[i + 2]);
            out.push(rgba[i + 1]);
            out.push(rgba[i]);
            out.push(rgba[i + 3]);
        }
    }

    // AND mask (bottom-up, 1 bit/pixel, 1 = trong suốt)
    for y in (0..n).rev() {
        let mut row = vec![0u8; mask_stride as usize];
        for x in 0..n {
            let a = rgba[((y * n + x) * 4 + 3) as usize];
            if a == 0 {
                row[(x / 8) as usize] |= 0x80 >> (x % 8);
            }
        }
        out.extend_from_slice(&row);
    }
    out
}

fn push_res_entry(res: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    res.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataSize
    res.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&res_type.to_le_bytes()); // Type (numeric)
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&res_id.to_le_bytes()); // Name (numeric)
    res.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    res.extend_from_slice(&0x1030u16.to_le_bytes()); // MemoryFlags (MOVEABLE | PURE | DISCARDABLE)
    res.extend_from_slice(&0x0409u16.to_le_bytes()); // LanguageId (en-US)
    res.extend_from_slice(&0u32.to_le_bytes()); // Version
    res.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    res.extend_from_slice(data);
    while res.len() % 4 != 0 {
        res.push(0);
    }
}

/// Tạo file tài nguyên Win32 `.res` chứa RT_ICON (3) và RT_GROUP_ICON (14).
fn build_win32_res(sizes: &[u32]) -> Vec<u8> {
    let mut res = Vec::new();
    // Header rỗng 32 byte bắt buộc đầu file .res
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    res.extend_from_slice(&[0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00]);
    res.extend_from_slice(&[0u8; 16]);

    let mut group = Vec::with_capacity(6 + sizes.len() * 14);
    group.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    group.extend_from_slice(&1u16.to_le_bytes()); // idType = ICON
    group.extend_from_slice(&(sizes.len() as u16).to_le_bytes()); // idCount

    for (idx, &sz) in sizes.iter().enumerate() {
        let id = (idx + 1) as u16;
        let dib = build_icon_dib(sz);
        push_res_entry(&mut res, 3, id, &dib); // RT_ICON = 3

        let b_dim = if sz >= 256 { 0u8 } else { sz as u8 };
        group.push(b_dim); // bWidth
        group.push(b_dim); // bHeight
        group.push(0); // bColorCount
        group.push(0); // bReserved
        group.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        group.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        group.extend_from_slice(&(dib.len() as u32).to_le_bytes()); // dwBytesInRes
        group.extend_from_slice(&id.to_le_bytes()); // nId
    }
    push_res_entry(&mut res, 14, 1, &group); // RT_GROUP_ICON = 14
    res
}

fn find_windres() -> Option<PathBuf> {
    let local = Path::new("third_party/llvm-mingw-20261202-ucrt-x86_64/bin/x86_64-w64-mingw32-windres.exe");
    if local.exists() {
        return Some(local.to_path_buf());
    }
    for name in ["x86_64-w64-mingw32-windres", "llvm-windres", "windres"] {
        if Command::new(name).arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
            return Some(PathBuf::from(name));
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("vnbyedpi_icon.res");
    let res_bytes = build_win32_res(&[16, 32, 48, 256]);
    fs::write(&res_path, res_bytes).expect("write icon .res");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        // MSVC link.exe nhận trực tiếp file .res
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    } else if let Some(windres) = find_windres() {
        let obj_path = out_dir.join("vnbyedpi_icon.o");
        let status = Command::new(&windres)
            .args(["--input-format=res", "--output-format=coff"])
            .arg(&res_path)
            .arg(&obj_path)
            .status()
            .expect("run windres");
        assert!(status.success(), "windres failed");
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
    } else {
        println!("cargo:warning=Khong tim thay windres de nhung icon vao .exe");
    }
}
