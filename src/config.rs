//! Cấu hình + các chiến lược (preset) vượt DPI.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Strategy {
    /// Cắt gói ClientHello tại byte cố định (0 = tắt)
    pub split_first: usize,
    /// Cắt ngay trong tên miền SNI
    pub split_sni: bool,
    /// Số nhát cắt trong SNI (1..4)
    pub sni_cuts: u8,
    /// Gửi các mảnh theo thứ tự ngược (disorder)
    pub disorder: bool,
    /// Gửi gói mồi (fake) trước gói thật
    pub fake: bool,
    pub fake_count: u8,
    /// TTL của gói mồi (0 = giữ nguyên)
    pub fake_ttl: u8,
    pub fake_badsum: bool,
    pub fake_badseq: bool,
    pub fake_sni: String,
    /// HTTP: đổi "Host:" thành "hoSt:"
    pub http_host_case: bool,
    /// HTTP: bỏ dấu cách sau "Host:"
    pub http_remove_space: bool,
    /// HTTP: cắt gói tại header Host
    pub http_split: bool,
}

impl Default for Strategy {
    fn default() -> Self {
        Strategy {
            split_first: 1,
            split_sni: true,
            sni_cuts: 1,
            disorder: true,
            fake: true,
            fake_count: 1,
            fake_ttl: 0,
            fake_badsum: true,
            fake_badseq: true,
            fake_sni: "www.w3.org".into(),
            http_host_case: true,
            http_remove_space: true,
            http_split: true,
        }
    }
}

pub struct Preset {
    pub name: &'static str,
    pub desc: &'static str,
    pub s: Strategy,
}

pub fn presets() -> &'static [Preset] {
    static PRESETS: OnceLock<Vec<Preset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        let base = Strategy::default();
        vec![
            Preset {
                name: "1. Cơ bản – Nhẹ nhất",
                desc: "Chỉ chia nhỏ yêu cầu kết nối giữa tên miền. Nhẹ nhất, hợp khi nhà mạng chặn đơn giản.",
                s: Strategy { split_first: 0, disorder: false, fake: false, ..base.clone() },
            },
            Preset {
                name: "2. Tiêu chuẩn – Chia & đảo gói",
                desc: "Chia tại byte 1 và giữa tên miền rồi gửi ngược thứ tự (kiểu AdGuard). Ổn định, ít lỗi trang.",
                s: Strategy { fake: false, ..base.clone() },
            },
            Preset {
                name: "3. Khuyên dùng – Mồi + chia gói ★",
                desc: "Gửi gói mồi đánh lừa bộ lọc nhà mạng rồi chia-đảo gói thật. Hiệu quả với hầu hết mạng VN (Viettel, VNPT, FPT).",
                s: base.clone(),
            },
            Preset {
                name: "4. Mồi tầm ngắn (TTL thấp)",
                desc: "Gói mồi tự hủy ngay sau bộ lọc nhà mạng, không tới máy chủ đích. Dùng khi chế độ 3 chưa vào được.",
                s: Strategy { fake_ttl: 5, fake_badsum: false, fake_badseq: false, ..base.clone() },
            },
            Preset {
                name: "5. Tối đa – Vượt chặn gắt",
                desc: "Gửi 2 gói mồi kết hợp chia nhiều mảnh và đảo thứ tự. Dùng khi các chế độ khác vẫn bị chặn.",
                s: Strategy { fake_count: 2, fake_ttl: 6, sni_cuts: 3, ..base.clone() },
            },
        ]
    })
}

pub const CUSTOM_INDEX: usize = 5;

pub struct DohServer {
    pub name: &'static str,
    pub host: &'static str,
    pub path: &'static str,
    pub ips: &'static [&'static str],
}

pub const DOH_SERVERS: &[DohServer] = &[
    DohServer { name: "Cloudflare (1.1.1.1)", host: "cloudflare-dns.com", path: "/dns-query", ips: &["1.1.1.1", "1.0.0.1"] },
    DohServer { name: "Google (8.8.8.8)", host: "dns.google", path: "/dns-query", ips: &["8.8.8.8", "8.8.4.4"] },
    DohServer { name: "NextDNS", host: "dns.nextdns.io", path: "/dns-query", ips: &["45.90.28.0", "45.90.30.0"] },
    DohServer { name: "AdGuard DNS", host: "dns.adguard-dns.com", path: "/dns-query", ips: &["94.140.14.14", "94.140.15.15"] },
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub preset: usize,
    pub custom: Strategy,
    pub dns_enabled: bool,
    pub dns_server: usize,
    pub http_enabled: bool,
    pub quic_block: bool,
    pub only_listed: bool,
    pub hostlist: String,
    pub test_urls: String,
    /// Bấm X → ẩn xuống khay hệ thống thay vì thoát
    pub close_to_tray: bool,
}

pub const DEFAULT_HOSTS: &str = "steampowered.com
steamcommunity.com
steamstatic.com
steamcontent.com
steamserver.net
steamusercontent.com
steamgames.com
steam-chat.com
steamcdn-a.akamaihd.net
valvesoftware.com
s.team
discord.com
discord.gg
discordapp.com
discordapp.net
discord.media
";

impl Default for Config {
    fn default() -> Self {
        Config {
            preset: 2,
            custom: Strategy::default(),
            dns_enabled: true,
            dns_server: 0,
            http_enabled: true,
            quic_block: false,
            only_listed: false,
            hostlist: DEFAULT_HOSTS.into(),
            test_urls: "https://store.steampowered.com/\nhttps://steamcommunity.com/\nhttps://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/".into(),
            close_to_tray: true,
        }
    }
}

impl Config {
    fn dir() -> PathBuf {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
    }
    fn path() -> PathBuf {
        Self::dir().join("vnbyedpi.json")
    }
    pub fn load() -> Config {
        let p = Self::path();
        std::fs::read_to_string(&p)
            .or_else(|_| std::fs::read_to_string(Self::dir().join("xuyendpi.json")))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    pub fn save(&self) {
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(Self::path(), s);
        }
    }
    pub fn strategy(&self) -> Strategy {
        if self.preset >= CUSTOM_INDEX {
            self.custom.clone()
        } else {
            presets().get(self.preset).map(|p| p.s.clone()).unwrap_or_default()
        }
    }
    pub fn hosts(&self) -> Vec<String> {
        self.hostlist
            .lines()
            .map(|l| l.trim().trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }
    /// Đếm số tên miền hợp lệ mà không cấp phát bộ nhớ (dùng cho giao diện).
    pub fn host_count(&self) -> usize {
        self.hostlist
            .lines()
            .map(|l| l.trim().trim_start_matches("*.").trim_start_matches('.'))
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .count()
    }
}
