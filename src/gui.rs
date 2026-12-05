//! Giao diện VNBYEDPI (egui) chạy trong tiến trình con (`--gui`).
//! Chủ đề nền tối Obsidian kết hợp Đỏ thẫm & Vàng sao (VN + ByeDPI), dễ nhìn và tối ưu bố cục.
//! Khi bấm X để thu gọn xuống khay, tiến trình này thoát hẳn → trả 100% RAM/GPU cho hệ thống.

use crate::config::{presets, Config, CUSTOM_INDEX, DOH_SERVERS, URLS_DISCORD, URLS_STEAM, URLS_STEAM_DISCORD};
use crate::engine::strategy_name;
use crate::ipc::{Client, Req, Snapshot};
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId, RichText, Rounding, Stroke, TextStyle};
use std::sync::Arc;
use std::time::{Duration, Instant};

// Bảng màu Obsidian Dark + Đỏ thẫm VN + Vàng sao ấm (dịu mắt, tương phản rõ)
const BG: Color32 = Color32::from_rgb(17, 19, 24);
const SURFACE: Color32 = Color32::from_rgb(23, 25, 33);
const CARD: Color32 = Color32::from_rgb(28, 31, 41);
const CARD_BORDER: Color32 = Color32::from_rgb(44, 48, 64);
const INPUT_BG: Color32 = Color32::from_rgb(15, 17, 22);

const CRIMSON: Color32 = Color32::from_rgb(214, 38, 42);
const CRIMSON_BRIGHT: Color32 = Color32::from_rgb(239, 68, 68);
const CRIMSON_SOFT: Color32 = Color32::from_rgb(54, 24, 29);
const CRIMSON_BORDER: Color32 = Color32::from_rgb(122, 34, 40);
const CRIMSON_TEXT: Color32 = Color32::from_rgb(252, 165, 165);

const GOLD: Color32 = Color32::from_rgb(245, 196, 81);
const GOLD_SOFT: Color32 = Color32::from_rgb(46, 38, 22);
const GOLD_BORDER: Color32 = Color32::from_rgb(112, 88, 38);

const GREEN: Color32 = Color32::from_rgb(52, 211, 153);
const GREEN_SOFT: Color32 = Color32::from_rgb(19, 44, 34);
const GREEN_BORDER: Color32 = Color32::from_rgb(32, 92, 66);

const TEXT: Color32 = Color32::from_rgb(243, 244, 246);
const MUTED: Color32 = Color32::from_rgb(156, 163, 175);
const DIM: Color32 = Color32::from_rgb(112, 120, 134);

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Home,
    Test,
    Hosts,
    Advanced,
    Log,
}

struct App {
    ipc: Client,
    cfg: Config,
    saved: Config,
    last_preset: usize,
    snap: Snapshot,
    logs: Vec<String>,
    startup: bool,
    tab: Tab,
    last_poll: Instant,
    exited_clean: bool,
    logo: egui::TextureHandle,
}

fn setup_style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    for (name, file) in [("segoe", "segoeui.ttf"), ("segoe_b", "segoeuib.ttf")] {
        let path = format!("C:\\Windows\\Fonts\\{file}");
        if let Ok(bytes) = std::fs::read(&path) {
            fonts.font_data.insert(name.to_owned(), FontData::from_owned(bytes));
        }
    }
    if fonts.font_data.contains_key("segoe") {
        // Bỏ font Ubuntu-Light thừa ở mọi family khi đã có Segoe UI của Windows để tiết kiệm RAM
        fonts.font_data.remove("Ubuntu-Light");
        for list in fonts.families.values_mut() {
            list.retain(|n| n != "Ubuntu-Light");
        }
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".to_owned());
        fonts.families.entry(FontFamily::Monospace).or_default().push("segoe".to_owned());
    }
    if fonts.font_data.contains_key("segoe_b") {
        let mut bold_fam = vec!["segoe_b".to_owned(), "segoe".to_owned()];
        for fb in ["NotoEmoji-Regular", "emoji-icon-font"] {
            if fonts.font_data.contains_key(fb) {
                bold_fam.push(fb.to_owned());
            }
        }
        fonts.families.insert(FontFamily::Name("bold".into()), bold_fam);
    } else {
        let p = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
        fonts.families.insert(FontFamily::Name("bold".into()), p);
    }
    ctx.set_fonts(fonts);

    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = BG;
    v.extreme_bg_color = INPUT_BG;
    v.faint_bg_color = Color32::from_rgb(24, 27, 36);
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = CRIMSON_SOFT;
    v.selection.stroke = Stroke::new(1.0_f32, CRIMSON);
    v.hyperlink_color = GOLD;

    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, CARD_BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, MUTED);
    v.widgets.noninteractive.rounding = Rounding::same(7.0);

    v.widgets.inactive.bg_fill = Color32::from_rgb(35, 39, 52);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(35, 39, 52);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(56, 62, 82));
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.inactive.rounding = Rounding::same(7.0);

    v.widgets.hovered.bg_fill = Color32::from_rgb(46, 51, 68);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(46, 51, 68);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, CRIMSON_BORDER);
    v.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);
    v.widgets.hovered.rounding = Rounding::same(7.0);

    v.widgets.active.bg_fill = CRIMSON_SOFT;
    v.widgets.active.weak_bg_fill = CRIMSON_SOFT;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, CRIMSON);
    v.widgets.active.fg_stroke = Stroke::new(1.4_f32, Color32::WHITE);
    v.widgets.active.rounding = Rounding::same(7.0);

    v.widgets.open.bg_fill = Color32::from_rgb(38, 42, 56);
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, CRIMSON);
    v.widgets.open.rounding = Rounding::same(7.0);
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 7.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 24.0;
        s.text_styles.insert(TextStyle::Body, FontId::proportional(14.5));
        s.text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
        s.text_styles.insert(TextStyle::Small, FontId::proportional(12.5));
        s.text_styles.insert(TextStyle::Heading, FontId::new(20.0, FontFamily::Name("bold".into())));
        s.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.5));
    });
}

fn bold(t: &str, size: f32) -> RichText {
    RichText::new(t).font(FontId::new(size, FontFamily::Name("bold".into())))
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .rounding(Rounding::same(11.0))
        .inner_margin(egui::Margin::symmetric(15.0, 13.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn banner<R>(ui: &mut egui::Ui, fill: Color32, border: Color32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(9.0))
        .inner_margin(egui::Margin::symmetric(13.0, 9.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn stat_tile(ui: &mut egui::Ui, title: &str, value: &str, value_color: Color32, sub: &str) {
    egui::Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).color(MUTED).size(12.0));
            ui.add_space(2.0);
            ui.label(bold(value, 20.0).color(value_color));
            ui.label(RichText::new(sub).color(DIM).size(11.5));
        });
}

fn section_title(ui: &mut egui::Ui, title: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(3.5, 16.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, Rounding::same(2.0), CRIMSON);
        ui.label(bold(title, 15.5).color(TEXT));
    });
}

fn hint(ui: &mut egui::Ui, text: &str) {
    egui::Frame::none()
        .inner_margin(egui::Margin { left: 22.0, right: 0.0, top: 0.0, bottom: 2.0 })
        .show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(text).color(DIM).size(12.0)).wrap());
        });
}

/// Tạo texture cờ đỏ sao vàng phẳng sắc nét (không đường ghép tam giác bên trong sao).
fn load_flag_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let n = 128usize;
    let rgba = crate::tray::icon_rgba(n as u32, true);
    let img = egui::ColorImage::from_rgba_unmultiplied([n, n], &rgba);
    ctx.load_texture("vnbyedpi_flag", img, egui::TextureOptions::LINEAR)
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        crate::trace("App::new");
        setup_style(&cc.egui_ctx);
        crate::trace("style ok");

        let hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            match cc.window_handle().map(|h| h.as_raw()) {
                Ok(RawWindowHandle::Win32(w)) => w.hwnd.get(),
                _ => 0,
            }
        };
        let ipc = Client::new();
        let mut snap = ipc.call(&Req::Hello { hwnd }).unwrap_or_default();
        let cfg = snap.cfg.take().unwrap_or_else(Config::load);
        let logs = snap.logs.take().unwrap_or_default();
        let startup = crate::sys::is_startup_enabled();

        let logo = load_flag_texture(&cc.egui_ctx);
        let last_preset = if cfg.preset < CUSTOM_INDEX { cfg.preset } else { 2 };
        App {
            saved: cfg.clone(),
            cfg,
            last_preset,
            ipc,
            snap,
            logs,
            startup,
            tab: Tab::Home,
            last_poll: Instant::now(),
            exited_clean: false,
            logo,
        }
    }

    fn apply_snap(&mut self, mut s: Snapshot) {
        if let Some(l) = s.logs.take() {
            self.logs = l;
        }
        self.snap = s;
        self.last_poll = Instant::now();
    }

    fn call(&mut self, req: Req) -> bool {
        if let Some(s) = self.ipc.call(&req) {
            self.apply_snap(s);
            true
        } else {
            false
        }
    }

    fn sync_config(&mut self) {
        if self.cfg != self.saved {
            let c = self.cfg.clone();
            self.saved = c.clone();
            let _ = self.call(Req::SaveConfig(c));
        }
    }

    fn start(&mut self) {
        let c = self.cfg.clone();
        self.saved = c.clone();
        let _ = self.call(Req::Start(c));
    }

    fn stop(&mut self) {
        let _ = self.call(Req::Stop);
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        let running = self.snap.running;
        let testing = self.snap.test.running;
        ui.horizontal(|ui| {
            ui.add(egui::Image::new((self.logo.id(), egui::vec2(38.0, 38.0))));
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(bold("VN", 22.0).color(CRIMSON_BRIGHT));
                    ui.label(bold("BYEDPI", 22.0).color(Color32::WHITE));
                    ui.add_space(8.0);
                    egui::Frame::none()
                        .fill(Color32::from_rgb(34, 38, 50))
                        .rounding(Rounding::same(5.0))
                        .inner_margin(egui::Margin::symmetric(6.0, 1.5))
                        .show(ui, |ui| {
                            ui.label(RichText::new("v1.2").color(MUTED).size(11.0));
                        });
                });
                ui.label(RichText::new("Vượt chặn DPI cho Windows").color(MUTED).size(13.0));
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let btn = if running {
                    egui::Button::new(bold("TẮT", 15.5).color(CRIMSON_TEXT))
                        .fill(CRIMSON_SOFT)
                        .stroke(Stroke::new(1.2_f32, CRIMSON))
                        .rounding(Rounding::same(9.0))
                } else {
                    egui::Button::new(bold("BẬT", 16.0).color(Color32::WHITE))
                        .fill(CRIMSON)
                        .stroke(Stroke::new(1.0_f32, CRIMSON_BRIGHT))
                        .rounding(Rounding::same(9.0))
                };
                if ui.add_enabled(!testing, btn.min_size(egui::vec2(104.0, 40.0))).clicked() {
                    if running {
                        self.stop();
                    } else {
                        self.start();
                    }
                }

                ui.add_space(10.0);
                let (pill_bg, pill_bd, dot_col, label) = if running {
                    (GREEN_SOFT, GREEN_BORDER, GREEN, "Đang bật")
                } else {
                    (Color32::from_rgb(31, 34, 45), CARD_BORDER, DIM, "Đang tắt")
                };
                egui::Frame::none()
                    .fill(pill_bg)
                    .stroke(Stroke::new(1.0_f32, pill_bd))
                    .rounding(Rounding::same(16.0))
                    .inner_margin(egui::Margin::symmetric(12.0, 6.0))
                    .show(ui, |ui| {
                        // Trong layout right_to_left, thêm chữ trước rồi chấm tròn → hiển thị "● Đang tắt" gọn sát chữ
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(RichText::new(label).color(if running { GREEN } else { MUTED }).size(13.0));
                            ui.label(RichText::new("●").color(dot_col).size(11.0));
                        });
                    });
            });
        });
    }

    fn nav_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for (t, name) in [
                (Tab::Home, "Tổng quan"),
                (Tab::Test, "Dò tự động"),
                (Tab::Hosts, "Trang web"),
                (Tab::Advanced, "Nâng cao"),
                (Tab::Log, "Nhật ký"),
            ] {
                let sel = self.tab == t;
                let btn = if sel {
                    egui::Button::new(bold(name, 14.0).color(Color32::WHITE))
                        .fill(CRIMSON_SOFT)
                        .stroke(Stroke::new(1.0_f32, CRIMSON))
                        .rounding(Rounding::same(8.0))
                } else {
                    egui::Button::new(RichText::new(name).color(MUTED).size(14.0))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE)
                        .rounding(Rounding::same(8.0))
                };
                if ui.add(btn.min_size(egui::vec2(0.0, 30.0))).clicked() {
                    self.tab = t;
                    let seq = self.snap.log_seq;
                    let _ = self.call(Req::Status { since_log: seq });
                }
            }
        });
    }

    fn pending_apply_banner(&mut self, ui: &mut egui::Ui) {
        if self.snap.running && self.snap.applied.as_ref() != Some(&self.cfg) {
            banner(ui, GOLD_SOFT, GOLD_BORDER, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Bạn vừa thay đổi cài đặt — bấm để áp dụng ngay.").color(GOLD));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn = egui::Button::new(bold("Áp dụng ngay", 13.5).color(Color32::WHITE))
                            .fill(CRIMSON)
                            .rounding(Rounding::same(7.0));
                        if ui.add(btn).clicked() {
                            self.start();
                        }
                    });
                });
            });
            ui.add_space(4.0);
        }
    }

    fn home(&mut self, ui: &mut egui::Ui) {
        let running = self.snap.running;
        if let Some(e) = &self.snap.error {
            banner(ui, CRIMSON_SOFT, CRIMSON_BORDER, |ui| {
                ui.label(RichText::new(format!("⚠  {e}")).color(CRIMSON_TEXT));
            });
            ui.add_space(4.0);
        }
        self.pending_apply_banner(ui);

        // Hàng 4 ô thống kê cân đối
        let [tls, http, dns_ok, dns_cached, dns_fail, quic, rst] = self.snap.stats;
        let up = self.snap.uptime_secs;
        let up_txt = format!("{:02}:{:02}:{:02}", up / 3600, (up / 60) % 60, up % 60);
        let dns_sub = if dns_fail > 0 {
            format!("{dns_cached} từ cache · {dns_fail} lỗi")
        } else {
            format!("{dns_cached} từ bộ nhớ đệm")
        };
        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                "THỜI GIAN BẬT",
                &up_txt,
                if running { GREEN } else { MUTED },
                if running { "đang hoạt động" } else { "chưa bật" },
            );
            stat_tile(&mut cols[1], "HTTPS ĐÃ MỞ", &tls.to_string(), TEXT, "kết nối đã xử lý");
            stat_tile(&mut cols[2], "DNS AN TOÀN", &dns_ok.to_string(), TEXT, &dns_sub);
            stat_tile(
                &mut cols[3],
                "HTTP / QUIC / RST",
                &format!("{http} / {quic} / {rst}"),
                TEXT,
                "cổng 80 · HTTP3 · RST giả",
            );
        });

        ui.add_space(4.0);

        // Thẻ chọn chế độ vượt chặn
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Chế độ vượt chặn");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let find_btn = egui::Button::new(RichText::new("★ Dò chế độ tự động →").color(GOLD).size(13.0))
                        .fill(GOLD_SOFT)
                        .stroke(Stroke::new(1.0_f32, GOLD_BORDER))
                        .rounding(Rounding::same(7.0));
                    if ui.add(find_btn).clicked() {
                        self.tab = Tab::Test;
                    }
                });
            });
            ui.add_space(2.0);
            let ps = presets();
            egui::ComboBox::new("preset", "")
                .width(420.0)
                .selected_text(strategy_name(&self.cfg))
                .show_ui(ui, |ui| {
                    for (i, p) in ps.iter().enumerate() {
                        ui.selectable_value(&mut self.cfg.preset, i, p.name);
                    }
                    ui.selectable_value(&mut self.cfg.preset, CUSTOM_INDEX, "7. Tự thiết lập (Nâng cao)");
                });
            let desc = if self.cfg.preset >= CUSTOM_INDEX {
                "Đang dùng các thông số chi tiết ở mục Nâng cao."
            } else {
                ps.get(self.cfg.preset).map(|p| p.desc).unwrap_or("")
            };
            ui.label(RichText::new(desc).color(MUTED).size(13.5));
        });

        ui.add_space(4.0);

        // Hai thẻ cài đặt song song: Mạng & DNS | Ứng dụng & Hệ thống
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.set_min_height(206.0);
                section_title(ui, "Mạng & DNS");
                ui.add_space(2.0);
                ui.checkbox(&mut self.cfg.dns_enabled, "Mã hóa DNS (DoH)");
                ui.add_enabled_ui(self.cfg.dns_enabled, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(20.0);
                        ui.label(RichText::new("Máy chủ:").color(MUTED).size(13.5));
                        egui::ComboBox::new("doh", "")
                            .width(195.0)
                            .selected_text(DOH_SERVERS[self.cfg.dns_server.min(DOH_SERVERS.len() - 1)].name)
                            .show_ui(ui, |ui| {
                                for (i, s) in DOH_SERVERS.iter().enumerate() {
                                    ui.selectable_value(&mut self.cfg.dns_server, i, s.name);
                                }
                            });
                    });
                });
                ui.checkbox(&mut self.cfg.http_enabled, "Hỗ trợ web HTTP thường (cổng 80)");
                ui.checkbox(&mut self.cfg.quic_block, "Chặn QUIC / HTTP3");
                hint(ui, "Bật nếu trình duyệt vẫn bị chặn");
                ui.checkbox(&mut self.cfg.only_listed, "Chỉ áp dụng cho danh sách \"Trang web\"");
            });

            card(&mut cols[1], |ui| {
                ui.set_min_height(206.0);
                section_title(ui, "Ứng dụng & Hệ thống");
                ui.add_space(2.0);
                ui.checkbox(&mut self.cfg.close_to_tray, "Bấm X để thu gọn xuống khay hệ thống");

                let mut st_en = self.startup;
                if ui.checkbox(&mut st_en, "Khởi động cùng Windows").changed() {
                    match crate::sys::set_startup(st_en) {
                        Ok(()) => {
                            self.startup = st_en;
                            let _ = self.call(Req::SetError(None));
                            let _ = self.call(Req::Log(if st_en {
                                "Đã bật khởi động cùng Windows (Task Scheduler).".into()
                            } else {
                                "Đã tắt khởi động cùng Windows.".into()
                            }));
                        }
                        Err(e) => {
                            let _ = self.call(Req::SetError(Some(e)));
                        }
                    }
                }
            });
        });
    }

    fn test_tab(&mut self, ui: &mut egui::Ui) {
        let t = self.snap.test.clone();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Tự tìm chế độ phù hợp với mạng của bạn");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_enabled_ui(!t.running, |ui| {
                        if ui.button("Steam + Discord").clicked() {
                            self.cfg.test_urls = URLS_STEAM_DISCORD.into();
                        }
                        if ui.button("Discord").clicked() {
                            self.cfg.test_urls = URLS_DISCORD.into();
                        }
                        if ui.button("Steam").clicked() {
                            self.cfg.test_urls = URLS_STEAM.into();
                        }
                    });
                });
            });
            ui.label(
                RichText::new(
                    "VNBYEDPI sẽ thử song song từng chế độ với các trang bên dưới (khoảng 15–30 giây) rồi chọn chế độ mở nhanh và ổn định nhất.",
                )
                .color(MUTED)
                .size(13.0),
            );
            ui.add_space(2.0);
            ui.add_enabled(
                !t.running,
                egui::TextEdit::multiline(&mut self.cfg.test_urls)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .code_editor(),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let run_btn = egui::Button::new(bold("Bắt đầu dò tự động", 14.0).color(Color32::WHITE))
                    .fill(CRIMSON)
                    .rounding(Rounding::same(8.0));
                if ui.add_enabled(!t.running, run_btn.min_size(egui::vec2(175.0, 34.0))).clicked() {
                    let c = self.cfg.clone();
                    self.saved = c.clone();
                    let _ = self.call(Req::StartTest(c));
                }
                if t.running {
                    let stop_btn = egui::Button::new(bold("Dừng", 13.5).color(CRIMSON_TEXT))
                        .fill(CRIMSON_SOFT)
                        .stroke(Stroke::new(1.0_f32, CRIMSON))
                        .rounding(Rounding::same(8.0));
                    if ui.add(stop_btn.min_size(egui::vec2(72.0, 34.0))).clicked() {
                        let _ = self.call(Req::StopTest);
                    }
                    ui.spinner();
                }
                ui.label(RichText::new(&t.progress).color(GOLD).size(13.5));
            });
        });

        if !t.results.is_empty() {
            ui.add_space(4.0);
            card(ui, |ui| {
                section_title(ui, "Kết quả kiểm tra");
                ui.add_space(4.0);
                egui::Grid::new("results").num_columns(4).striped(true).spacing([18.0, 7.0]).show(ui, |ui| {
                    ui.label(bold("Chế độ", 13.0).color(MUTED));
                    ui.label(bold("Mở được", 13.0).color(MUTED));
                    ui.label(bold("Tốc độ", 13.0).color(MUTED));
                    ui.label(bold("Ghi chú", 13.0).color(MUTED));
                    ui.end_row();
                    for r in &t.results {
                        let good = r.ok == r.total && r.total > 0;
                        let col = if good { GREEN } else if r.ok > 0 { GOLD } else { CRIMSON_TEXT };
                        let is_best = r.preset.is_some() && r.preset == t.best;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&r.name).color(if is_best { Color32::WHITE } else { TEXT }));
                            if is_best {
                                ui.label(bold("★ Đề xuất", 12.0).color(GOLD));
                            }
                        });
                        ui.label(bold(&format!("{}/{}", r.ok, r.total), 13.5).color(col));
                        ui.label(if r.ok > 0 { format!("{} ms", r.avg_ms) } else { "–".into() });
                        ui.label(RichText::new(&r.note).color(MUTED).size(12.5));
                        ui.end_row();
                    }
                });
                if let Some(base) = t.results.first() {
                    if base.preset.is_none() && base.ok == base.total && base.total > 0 {
                        ui.add_space(4.0);
                        ui.label(RichText::new("Mạng hiện không chặn các trang này (mạng gốc đã mở được).").color(GREEN).size(13.0));
                    }
                }
                if t.finished {
                    if let Some(b) = t.best {
                        ui.add_space(6.0);
                        let apply_btn = egui::Button::new(bold(&format!("Áp dụng \"{}\" và BẬT ngay", presets()[b].name), 14.0).color(Color32::WHITE))
                            .fill(CRIMSON)
                            .rounding(Rounding::same(8.0));
                        if ui.add(apply_btn.min_size(egui::vec2(0.0, 34.0))).clicked() {
                            self.cfg.preset = b;
                            self.start();
                            self.tab = Tab::Home;
                        }
                    }
                }
            });
        }
    }

    fn hosts(&mut self, ui: &mut egui::Ui) {
        self.pending_apply_banner(ui);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                let mode_btn = |ui: &mut egui::Ui, active: bool, label: &str| {
                    let b = if active {
                        egui::Button::new(bold(label, 13.5).color(Color32::WHITE))
                            .fill(CRIMSON_SOFT)
                            .stroke(Stroke::new(1.0_f32, CRIMSON))
                            .rounding(Rounding::same(8.0))
                    } else {
                        egui::Button::new(RichText::new(label).color(MUTED).size(13.5))
                            .fill(Color32::from_rgb(31, 35, 47))
                            .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                            .rounding(Rounding::same(8.0))
                    };
                    ui.add(b.min_size(egui::vec2(0.0, 30.0))).clicked()
                };
                if mode_btn(ui, !self.cfg.only_listed, "Mọi trang (trừ ngoại lệ)") {
                    self.cfg.only_listed = false;
                }
                if mode_btn(ui, self.cfg.only_listed, "Chỉ danh sách riêng") {
                    self.cfg.only_listed = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.cfg.only_listed {
                        ui.label(RichText::new(format!("{} trang", self.cfg.host_count())).color(MUTED).size(13.0));
                        if ui.button("Khôi phục mặc định (Steam, Discord)").clicked() {
                            self.cfg.hostlist = crate::config::DEFAULT_HOSTS.into();
                        }
                    } else {
                        ui.label(RichText::new(format!("{} ngoại lệ", self.cfg.exclude_count())).color(MUTED).size(13.0));
                        if ui.button("Khôi phục mặc định (Ngân hàng, .gov.vn)").clicked() {
                            self.cfg.exclude_list = crate::config::DEFAULT_EXCLUDES.into();
                        }
                    }
                });
            });
            ui.add_space(4.0);
            let help = if self.cfg.only_listed {
                "Chỉ vượt chặn cho các tên miền dưới đây (mỗi dòng 1 địa chỉ, tự khớp tên miền con, # là ghi chú)."
            } else {
                "Bỏ qua không can thiệp vào các tên miền dưới đây để tránh lỗi ngân hàng, cổng dịch vụ công hoặc trang nội bộ (# là ghi chú)."
            };
            ui.label(RichText::new(help).color(MUTED).size(12.5));
            let target_list = if self.cfg.only_listed {
                &mut self.cfg.hostlist
            } else {
                &mut self.cfg.exclude_list
            };
            egui::ScrollArea::vertical().max_height((ui.available_height() - 8.0).max(200.0)).show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(target_list)
                        .desired_width(f32::INFINITY)
                        .desired_rows(15)
                        .code_editor(),
                );
            });
        });
    }

    fn advanced(&mut self, ui: &mut egui::Ui) {
        self.pending_apply_banner(ui);
        if self.cfg.preset < CUSTOM_INDEX {
            self.last_preset = self.cfg.preset;
        }
        card(ui, |ui| {
            ui.horizontal(|ui| {
                if self.cfg.preset >= CUSTOM_INDEX {
                    ui.label(bold("● Đang bật chế độ Tự thiết lập", 14.0).color(GREEN));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Tắt (về chế độ có sẵn)").clicked() {
                            self.cfg.preset = self.last_preset.min(presets().len() - 1);
                        }
                        if ui.button("Khôi phục mặc định").clicked() {
                            self.cfg.custom = crate::config::Strategy::default();
                        }
                    });
                } else {
                    ui.label(RichText::new(format!("Đang dùng: {}", strategy_name(&self.cfg))).color(MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let use_btn = egui::Button::new(bold("Bật Tự thiết lập", 13.5).color(Color32::WHITE))
                            .fill(CRIMSON)
                            .rounding(Rounding::same(7.0));
                        if ui.add(use_btn).clicked() {
                            self.cfg.preset = CUSTOM_INDEX;
                        }
                        if ui.button("Chép từ chế độ hiện tại").clicked() {
                            self.cfg.custom = self.cfg.strategy();
                        }
                    });
                }
            });
        });

        ui.add_space(4.0);
        let c = &mut self.cfg.custom;
        ui.columns(2, |cols| {
            // Cột trái: TLS + HTTP
            cols[0].vertical(|ui| {
                card(ui, |ui| {
                    section_title(ui, "Chia gói HTTPS (TLS)");
                    ui.add_space(4.0);
                    ui.label(RichText::new("Chia tại vị trí byte (0 = tắt):").color(MUTED).size(13.0));
                    ui.spacing_mut().slider_width = (ui.available_width() - 62.0).max(120.0);
                    ui.add(egui::Slider::new(&mut c.split_first, 0..=40));
                    ui.add_space(2.0);
                    ui.checkbox(&mut c.split_sni, "Chia ngay giữa tên miền (SNI)");
                    ui.add_enabled_ui(c.split_sni, |ui| {
                        ui.label(RichText::new("Số nhát chia trong SNI:").color(MUTED).size(13.0));
                        ui.add(egui::Slider::new(&mut c.sni_cuts, 1..=4));
                    });
                    ui.checkbox(&mut c.disorder, "Đảo ngược thứ tự mảnh gửi (disorder)");
                    ui.checkbox(&mut c.anti_rst, "Chặn gói ngắt kết nối giả từ nhà mạng (Anti-RST)");
                });

                ui.add_space(6.0);
                card(ui, |ui| {
                    section_title(ui, "Web HTTP thường (cổng 80)");
                    ui.add_space(2.0);
                    ui.checkbox(&mut c.http_host_case, "Đổi chữ hoa/thường \"Host:\" → \"hoSt:\"");
                    ui.checkbox(&mut c.http_remove_space, "Bỏ dấu cách sau \"Host:\"");
                    ui.checkbox(&mut c.http_split, "Chia nhỏ gói tại dòng Host");
                });
            });

            // Cột phải: Gói mồi
            card(&mut cols[1], |ui| {
                ui.set_min_height(340.0);
                section_title(ui, "Gói mồi đánh lừa bộ lọc (Fake)");
                ui.add_space(4.0);
                ui.checkbox(&mut c.fake, "Gửi gói mồi giả trước gói thật");
                ui.add_enabled_ui(c.fake, |ui| {
                    ui.spacing_mut().slider_width = (ui.available_width() - 62.0).max(120.0);
                    ui.label(RichText::new("Số gói mồi:").color(MUTED).size(13.0));
                    ui.add(egui::Slider::new(&mut c.fake_count, 1..=5));

                    ui.checkbox(&mut c.auto_ttl, "Tự động tính TTL theo máy chủ (Auto-TTL)");
                    if c.auto_ttl {
                        ui.label(RichText::new("Độ lệch Auto-TTL (trừ trước máy chủ):").color(MUTED).size(13.0));
                        ui.add(egui::Slider::new(&mut c.auto_ttl_delta, 1..=5));
                    } else {
                        ui.label(RichText::new("Tầm sống TTL thủ công (0 = mặc định):").color(MUTED).size(13.0));
                        ui.add(egui::Slider::new(&mut c.fake_ttl, 0..=20));
                    }

                    ui.add_space(2.0);
                    ui.checkbox(&mut c.fake_md5sig, "Gắn chữ ký TCP MD5 (vượt router lọc checksum)");
                    ui.checkbox(&mut c.fake_badack, "Sai số xác nhận TCP (BadAck)");
                    ui.checkbox(&mut c.fake_badsum, "Sai mã kiểm tra (Checksum)");
                    ui.checkbox(&mut c.fake_badseq, "Sai số thứ tự TCP (BadSeq)");
                    ui.add_space(2.0);
                    ui.label(RichText::new("Tên miền ngụy trang:").color(MUTED).size(13.0));
                    ui.add(egui::TextEdit::singleline(&mut c.fake_sni).desired_width(f32::INFINITY));
                    if !c.fake_badsum && !c.fake_badseq && !c.fake_badack && !c.fake_md5sig && !c.auto_ttl && c.fake_ttl == 0 {
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("Cần ít nhất 1 cơ chế tránh máy chủ thật — app sẽ tự bật BadSeq.")
                                .color(GOLD)
                                .size(12.0),
                        );
                    }
                });
            });
        });
    }

    fn log_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            section_title(ui, "Nhật ký hoạt động");
            ui.label(RichText::new(format!("({} dòng)", self.logs.len())).color(DIM).size(13.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Xóa nhật ký").clicked() {
                    let _ = self.call(Req::ClearLog);
                }
                if ui.button("Sao chép tất cả").clicked() {
                    let text = self.logs.join("\n");
                    ui.output_mut(|o| o.copied_text = text);
                }
            });
        });
        ui.add_space(4.0);
        egui::Frame::none()
            .fill(INPUT_BG)
            .stroke(Stroke::new(1.0_f32, CARD_BORDER))
            .rounding(Rounding::same(10.0))
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(RichText::new("Chưa có nhật ký nào.").color(DIM));
                        } else {
                            for line in &self.logs {
                                let col = if line.contains("LỖI:") {
                                    CRIMSON_TEXT
                                } else if line.contains("Đã bật") || line.contains("Hoàn tất!") {
                                    GREEN
                                } else {
                                    TEXT
                                };
                                ui.label(RichText::new(line).monospace().color(col));
                            }
                        }
                    });
            });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if crate::trace_enabled() {
            crate::trace("frame");
        }
        let poll_interval = if self.snap.test.running {
            Duration::from_millis(220)
        } else if self.snap.running {
            Duration::from_millis(850)
        } else {
            Duration::from_millis(150)
        };
        if self.last_poll.elapsed() >= poll_interval {
            let seq = self.snap.log_seq;
            if !self.call(Req::Status { since_log: seq }) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.exited_clean {
            self.exited_clean = true;
            self.sync_config();
            if self.cfg.close_to_tray {
                let _ = self.call(Req::CloseToTrayHint);
            } else {
                let _ = self.call(Req::Quit);
            }
        }

        egui::TopBottomPanel::top("top")
            .frame(
                egui::Frame::none()
                    .fill(SURFACE)
                    .inner_margin(egui::Margin::symmetric(18.0, 12.0)),
            )
            .show(ctx, |ui| {
                self.header(ui);
                ui.add_space(10.0);
                // Đường kẻ ngăn mảnh giữa tiêu đề và thanh tab
                let (sep, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
                ui.painter().rect_filled(sep, 0.0, CARD_BORDER);
                ui.add_space(8.0);
                self.nav_bar(ui);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::symmetric(18.0, 14.0)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                    Tab::Home => self.home(ui),
                    Tab::Test => self.test_tab(ui),
                    Tab::Hosts => self.hosts(ui),
                    Tab::Advanced => self.advanced(ui),
                    Tab::Log => self.log_tab(ui),
                });
            });

        self.sync_config();

        // Khi thu nhỏ xuống thanh tác vụ → ngừng vẽ lại hoàn toàn (0% CPU/GPU)
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        if !minimized {
            if self.snap.test.running {
                ctx.request_repaint_after(Duration::from_millis(250));
            } else if self.snap.running && matches!(self.tab, Tab::Home | Tab::Log) {
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.sync_config();
    }
}

fn icon() -> egui::IconData {
    let n = 64u32;
    egui::IconData { rgba: crate::tray::icon_rgba(n, true), width: n, height: n }
}

pub fn run() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("VNBYEDPI")
            .with_inner_size([840.0, 652.0])
            .with_min_inner_size([720.0, 560.0])
            .with_icon(Arc::new(icon())),
        ..Default::default()
    };
    eframe::run_native("VNBYEDPI", options, Box::new(|cc| Ok(Box::new(App::new(cc))))).map_err(|e| e.to_string())
}
