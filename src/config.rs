//! Cấu hình + các chế độ (preset) vượt DPI, máy chủ DoH, danh sách trang áp dụng và ngoại lệ.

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
    /// Tự động tính TTL gói mồi dựa trên số hop từ gói SYN+ACK của máy chủ đích (kiểu zapret autottl)
    pub auto_ttl: bool,
    /// Số hop trừ lùi cho Auto-TTL (mặc định 2, khoảng 1..=5)
    pub auto_ttl_delta: u8,
    /// TTL thủ công của gói mồi khi tắt Auto-TTL (0 = giữ nguyên)
    pub fake_ttl: u8,
    /// Gắn tùy chọn TCP MD5 Signature (RFC 2385) – vượt router lọc checksum, máy chủ đích tự bỏ qua
    pub fake_md5sig: bool,
    /// Làm sai số xác nhận TCP (badack) – giữ seq hợp lệ cho DPI đọc, máy chủ đích bỏ qua
    pub fake_badack: bool,
    pub fake_badsum: bool,
    pub fake_badseq: bool,
    pub fake_sni: String,
    /// Chặn gói RST giả do DPI nhà mạng bơm vào (khi TTL lệch hẳn so với SYN+ACK của máy chủ)
    pub anti_rst: bool,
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
            auto_ttl: true,
            auto_ttl_delta: 2,
            fake_ttl: 0,
            fake_md5sig: false,
            fake_badack: true,
            fake_badsum: false,
            fake_badseq: false,
            fake_sni: "www.w3.org".into(),
            anti_rst: true,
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
                desc: "Chỉ chia nhỏ yêu cầu kết nối giữa tên miền. Ít can thiệp nhất, hợp khi nhà mạng chặn nhẹ.",
                s: Strategy {
                    split_first: 0,
                    disorder: false,
                    fake: false,
                    auto_ttl: false,
                    fake_badack: false,
                    anti_rst: false,
                    ..base.clone()
                },
            },
            Preset {
                name: "2. Tiêu chuẩn – Chia & đảo gói",
                desc: "Chia tại byte 1 và giữa tên miền rồi gửi ngược thứ tự kèm chống gói ngắt giả (Anti-RST).",
                s: Strategy {
                    fake: false,
                    auto_ttl: false,
                    fake_badack: false,
                    anti_rst: true,
                    ..base.clone()
                },
            },
            Preset {
                name: "3. Khuyên dùng – Auto-TTL + Mồi + Chia gói ★",
                desc: "Tự đo số bước mạng tới từng máy chủ để chỉnh TTL gói mồi + BadAck + Anti-RST. Ổn định cho cả CDN gần lẫn máy chủ quốc tế.",
                s: base.clone(),
            },
            Preset {
                name: "4. Xuyên router – Mồi MD5 + Chia gói",
                desc: "Dùng chữ ký TCP MD5 (RFC 2385) kèm chia-đảo gói và Anti-RST. Dùng khi modem/router chặn gói sai checksum hoặc làm lệch TTL.",
                s: Strategy {
                    auto_ttl: false,
                    fake_ttl: 0,
                    fake_badack: false,
                    fake_md5sig: true,
                    anti_rst: true,
                    ..base.clone()
                },
            },
            Preset {
                name: "5. Mồi cổ điển – Sai checksum/seq + Chia gói",
                desc: "Gửi gói mồi sai checksum + sai số thứ tự TCP rồi chia-đảo gói thật (kiểu GoodbyeDPI cổ điển).",
                s: Strategy {
                    auto_ttl: false,
                    fake_ttl: 0,
                    fake_badack: false,
                    fake_md5sig: false,
                    fake_badsum: true,
                    fake_badseq: true,
                    anti_rst: true,
                    ..base.clone()
                },
            },
            Preset {
                name: "6. Tối đa – Đa mồi + Chia sâu + Chống ngắt",
                desc: "2 gói mồi kết hợp Auto-TTL + MD5 + BadSeq, chia 3 nhát trong SNI, đảo thứ tự và Anti-RST. Dùng khi các chế độ khác đều bị chặn.",
                s: Strategy {
                    fake_count: 2,
                    auto_ttl: true,
                    auto_ttl_delta: 2,
                    fake_md5sig: true,
                    fake_badseq: true,
                    fake_badack: false,
                    sni_cuts: 3,
                    anti_rst: true,
                    ..base.clone()
                },
            },
        ]
    })
}

pub const CUSTOM_INDEX: usize = 6;

pub struct DohServer {
    pub name: &'static str,
    pub host: &'static str,
    pub path: &'static str,
    pub ips: &'static [&'static str],
}

pub const DOH_SERVERS: &[DohServer] = &[
    DohServer { name: "Cloudflare (1.1.1.1)", host: "cloudflare-dns.com", path: "/dns-query", ips: &["1.1.1.1", "1.0.0.1"] },
    DohServer { name: "Google (8.8.8.8)", host: "dns.google", path: "/dns-query", ips: &["8.8.8.8", "8.8.4.4"] },
    DohServer { name: "AdGuard DNS", host: "dns.adguard-dns.com", path: "/dns-query", ips: &["94.140.14.14", "94.140.15.15"] },
    DohServer { name: "Quad9 (9.9.9.9)", host: "dns.quad9.net", path: "/dns-query", ips: &["9.9.9.9", "149.112.112.112"] },
    DohServer { name: "NextDNS", host: "dns.nextdns.io", path: "/dns-query", ips: &["45.90.28.0", "45.90.30.0"] },
    DohServer { name: "OpenDNS", host: "doh.opendns.com", path: "/dns-query", ips: &["208.67.222.222", "208.67.220.220"] },
];

pub const URLS_STEAM: &str = "https://store.steampowered.com/\nhttps://steamcommunity.com/\nhttps://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/";
pub const URLS_DISCORD: &str = "https://discord.com/\nhttps://gateway.discord.gg/\nhttps://cdn.discordapp.com/";
pub const URLS_STEAM_DISCORD: &str = "https://store.steampowered.com/\nhttps://steamcommunity.com/\nhttps://discord.com/\nhttps://cdn.discordapp.com/";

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
    /// Danh sách ngoại lệ: không can thiệp gói tin khi `only_listed == false` (ngân hàng, cổng dịch vụ công...).
    pub exclude_list: String,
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

pub const DEFAULT_EXCLUDES: &str = "# Cổng dịch vụ công & giáo dục VN
gov.vn
edu.vn
# Ngân hàng & ví điện tử VN (tránh tường lửa ngân hàng kén gói tin)
vietcombank.com.vn
techcombank.com.vn
mbbank.com.vn
acb.com.vn
bidv.com.vn
vietinbank.vn
vpbank.com.vn
tpb.vn
sacombank.com.vn
vib.com.vn
hdbank.com.vn
ocb.com.vn
zalopay.vn
momo.vn
vnpay.vn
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
            exclude_list: DEFAULT_EXCLUDES.into(),
            test_urls: URLS_STEAM.into(),
            close_to_tray: true,
        }
    }
}

fn parse_domain_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn count_domain_list(text: &str) -> usize {
    text.lines()
        .map(|l| l.trim().trim_start_matches("*.").trim_start_matches('.'))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count()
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
        parse_domain_list(&self.hostlist)
    }
    pub fn host_count(&self) -> usize {
        count_domain_list(&self.hostlist)
    }
    pub fn excludes(&self) -> Vec<String> {
        parse_domain_list(&self.exclude_list)
    }
    pub fn exclude_count(&self) -> usize {
        count_domain_list(&self.exclude_list)
    }
}
