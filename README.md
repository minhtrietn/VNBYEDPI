# VNBYEDPI

Phần mềm vượt chặn DPI không cần VPN cho **Windows** (Rust + egui + WinDivert) và **Android** (Kotlin, không cần root).

![preview](https://github.com/minhtrietn/VNBYEDPI/blob/main/dist/preview.png)

## Tải về
Vào trang [**Releases**](../../releases/latest):
- **Windows**: tải `VNBYEDPI-windows-x64.zip` → giải nén ra một thư mục (đã có sẵn `VNBYEDPI.exe`, `WinDivert.dll`, `WinDivert64.sys`).
- **Android** (8.0+ / không cần root): tải `VNBYEDPI-android.apk` → cài đặt trực tiếp trên điện thoại.

> Windows Defender hay báo WinDivert là "HackTool" (GoodbyeDPI / zapret cũng bị). Thêm thư mục giải nén vào
> *Windows Security → Virus & threat protection → Manage settings → Exclusions* trước khi giải nén.

## Cách dùng nhanh
1. Thư mục cần có: `VNBYEDPI.exe`, `WinDivert.dll`, `WinDivert64.sys`.
   Nếu thiếu 2 file WinDivert: chuột phải `tai_windivert.ps1` → *Run with PowerShell*.
2. Chạy `VNBYEDPI.exe` (sẽ hỏi quyền Admin – bắt buộc để xử lý gói tin mạng).
3. Vào mục **Dò tự động** → chọn nhóm trang (*Steam*, *Discord*...) → bấm *Bắt đầu dò tự động* → bấm *Áp dụng ... và BẬT ngay*.
   Hoặc chọn thẳng **3. Khuyên dùng – Auto-TTL + Mồi + Chia gói ★** rồi bấm **BẬT**.
4. Tắt GoodbyeDPI / zapret / AdGuard DPI nếu đang chạy (không chạy song song).

## Chạy ngầm & khởi động cùng Windows
- **Khởi động cùng Windows**: bật ô *"Khởi động cùng Windows"* ở mục **Tổng quan**. Phần mềm đăng ký tác vụ trong Windows Task Scheduler chạy quyền Admin không hỏi lại UAC mỗi lần bật máy, khởi chạy ngầm thẳng dưới khay hệ thống và tự bật.
- **Đóng cửa sổ để chạy ngầm**: bấm **X** để ẩn vào khay hệ thống (góc phải thanh tác vụ); tiến trình giao diện thoát hẳn và tiến trình nền tiếp tục hoạt động. Biểu tượng tròn **đỏ sao vàng** = đang bật, **xám sao bạc** = đang tắt.
- **Bấm trái** vào icon khay → mở lại cửa sổ.
- **Bấm phải** vào icon khay → menu: *Mở VNBYEDPI* · *Bật/Tắt* · *Thoát*.
- Mở lại `VNBYEDPI.exe` khi đang chạy ngầm sẽ hiện lại cửa sổ cũ (không mở thêm bản thứ hai, không hỏi lại UAC).
- Tham số dòng lệnh: `VNBYEDPI.exe --startup` (hoặc `--minimized`) để chạy ngầm thẳng dưới khay.

## Các kỹ thuật vượt chặn & ổn định (v1.2)
| Kỹ thuật | Tác dụng |
|---|---|
| **Auto-TTL** (kiểu zapret) | Tự đo số bước mạng từ gói `SYN+ACK` của từng máy chủ để chỉnh TTL gói mồi — không làm hỏng CDN gần trong nước |
| **Gói mồi TCP MD5Sig / BadAck / BadSum / BadSeq** | Đánh lừa bộ lọc DPI kể cả khi modem/router lọc sai checksum; máy chủ đích tự bỏ qua gói mồi |
| **Chống ngắt kết nối giả (Anti-RST)** | Chặn gói `RST` giả mạo do DPI nhà mạng bơm vào khi phát hiện TTL lệch hẳn so với máy chủ thật |
| **Chia gói SNI & đảo thứ tự mảnh (disorder)** | Cắt ClientHello tại byte đầu + giữa tên miền SNI và gửi ngược thứ tự |
| **Mã hóa DNS (DoH) có tự chuyển dự phòng** | Hỗ trợ 6 máy chủ (Cloudflare, Google, AdGuard, Quad9, NextDNS, OpenDNS), tự bỏ qua tên miền LAN/nội bộ (`.local`, `.lan`, router, máy in) và tự chuyển máy chủ dự phòng khi máy chủ chính chậm/lỗi |
| **Danh sách ngoại lệ mặc định** | Tự bỏ qua `.gov.vn`, `.edu.vn`, ngân hàng & ví điện tử VN để không bị lỗi tường lửa ngân hàng |
| **Chặn QUIC Initial chọn lọc** | Chỉ chặn gói khởi tạo QUIC/HTTP3 (≥1200 byte) để ép trình duyệt về TCP mà không đụng UDP:443 của game/voice |
| **Tự phục hồi & xử lý thức dậy sau ngủ** | Tự mở lại bộ lọc WinDivert khi driver mạng gián đoạn và tự làm mới DNS khi mở máy từ chế độ Sleep |

## Xử lý lỗi
- **Thiếu WinDivert / bị antivirus xóa**: thêm thư mục chứa app vào Exclusions của Windows Security rồi chạy lại `tai_windivert.ps1`.
- **Mã 1275 / 577**: driver bị chặn (thường do antivirus, hoặc tắt *Memory Integrity* nếu gặp).
- **Mã 654**: đang chạy GoodbyeDPI/zapret bản WinDivert khác → tắt chúng, khởi động lại máy.
- Vẫn không vào được: chạy **Dò tự động** để thử chế độ 4 (MD5Sig), 5 hoặc 6; bật *Chặn QUIC / HTTP3* hoặc đổi máy chủ DNS.

## Bản Android (`android/`)
- **Không cần root**: chạy qua **VPN cục bộ** (`VpnService`, xử lý trực tiếp trên máy, không qua máy chủ ngoài) hoặc **Proxy SOCKS5** (`127.0.0.1:1080`) khi muốn giữ nguyên khe VPN hệ thống.
- **Kỹ thuật vượt chặn & tự thích ứng cho Wi-Fi / 4G / 5G**: Chia khung bản ghi TLS (`TLS Record Split` cắt giữa SNI, gom đủ ClientHello dài Post-Quantum > 1380B), chia gói TCP kèm Window Scale (RFC 7323) & tự gửi lại gói mất, đảo thứ tự mảnh (`Disorder`), chèn byte khẩn cấp `OOB`, gói mồi TTL thấp (`sendfile` trên Android 10+), chỉnh header HTTP cổng 80, chặn QUIC Initial chọn lọc, mã hóa DNS (DoH) 6 máy chủ tự vượt lỗi DNSSEC + bỏ qua mạng LAN, và **tự thích ứng trong suốt** khi gặp máy chủ/WAF từ chối tách khung.
- **Chọn từng ứng dụng (Split Tunneling)**: loại trừ sẵn nhóm ứng dụng kén VPN (ngân hàng, ví điện tử, VNeID, app truyện/game...) kèm nút chọn nhanh 1 chạm, hoặc chỉ áp dụng riêng cho Steam / Discord / trình duyệt.
- **Dò tự động song song**: thử cả 6 chế độ trên mạng Wi-Fi / 4G hiện tại rồi đề xuất chế độ nhanh & ổn định nhất.
- **Tiện ích hệ thống**: Ô bật/tắt nhanh trên thanh thông báo (Quick Settings Tile), nút **Tắt** ngay trên thông báo, tự làm mới DNS khi đổi Wi-Fi ↔ 4G/5G, tự bật khi khởi động lại máy.

## Build từ mã nguồn
**Windows:**
```
cargo build --release
```
File ra: `target/release/vnbyedpi.exe`. Đặt cạnh `WinDivert.dll` + `WinDivert64.sys` (chạy `dist/tai_windivert.ps1`).

**Android** (JDK 21 + Android SDK):
```
cd android
./gradlew assembleRelease
```
File ra: `android/app/build/outputs/apk/release/app-release.apk`.

## Giấy phép
Mã nguồn VNBYEDPI: [MIT](LICENSE). WinDivert (tải riêng / đóng gói trong bản Release) thuộc [basil00/WinDivert](https://github.com/basil00/WinDivert), giấy phép LGPLv3 / GPLv2.
