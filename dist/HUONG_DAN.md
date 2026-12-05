# VNBYEDPI

Phần mềm vượt chặn DPI cho Windows viết bằng Rust (egui + WinDivert), không cần VPN.

## Tải về
Vào trang [**Releases**](../../releases/latest) → tải `VNBYEDPI-windows-x64.zip` → giải nén ra một thư mục.
Gói đã có sẵn `VNBYEDPI.exe`, `WinDivert.dll`, `WinDivert64.sys`.

> Windows Defender hay báo WinDivert là "HackTool" (GoodbyeDPI cũng bị). Thêm thư mục giải nén vào
> *Windows Security → Virus & threat protection → Manage settings → Exclusions* trước khi giải nén.

## Cách dùng nhanh
1. Thư mục cần có: `VNBYEDPI.exe`, `WinDivert.dll`, `WinDivert64.sys`.
   Nếu thiếu 2 file WinDivert: chuột phải `tai_windivert.ps1` → *Run with PowerShell*.
2. Chạy `VNBYEDPI.exe` (sẽ hỏi quyền Admin – bắt buộc để xử lý gói tin mạng).
3. Vào mục **Dò tự động** → *Bắt đầu dò tự động* → bấm *Áp dụng ... và BẬT ngay*.
   Hoặc chọn thẳng **3. Khuyên dùng – Mồi + chia gói ★** rồi bấm **BẬT**.
4. Tắt GoodbyeDPI / zapret / AdGuard DPI nếu đang chạy (không chạy song song).

## Chạy ngầm & khởi động cùng Windows
- **Khởi động cùng Windows**: bật ô *"Khởi động cùng Windows"* ở mục **Tổng quan**. Phần mềm đăng ký tác vụ trong Windows Task Scheduler chạy quyền Admin **không hỏi lại UAC** mỗi lần bật máy, khởi chạy ngầm thẳng dưới khay hệ thống và tự bật bảo vệ.
- **Đóng cửa sổ để chạy ngầm**: bấm **X** để ẩn vào khay hệ thống (góc phải thanh tác vụ); tiến trình giao diện thoát hẳn và tiến trình nền tiếp tục hoạt động. Biểu tượng tròn **đỏ sao vàng** = đang bảo vệ, **xám sao bạc** = đang tắt.
- **Bấm trái** vào icon khay → mở lại cửa sổ.
- **Bấm phải** vào icon khay → menu: *Mở VNBYEDPI* · *Bật/Tắt bảo vệ* (trực tiếp không cần mở cửa sổ) · *Thoát*.
- Mở lại `VNBYEDPI.exe` khi đang chạy ngầm sẽ hiện lại cửa sổ cũ (không mở thêm bản thứ hai, không hỏi lại UAC).
- Windows 11 hay ẩn icon mới trong mũi tên **^**; kéo icon ra thanh tác vụ để tiện bấm.
- Tham số dòng lệnh: `VNBYEDPI.exe --startup` (hoặc `--minimized`) để chạy ngầm thẳng dưới khay.

## Vì sao không tăng ping khi chơi game
Bộ lọc WinDivert chỉ chuyển lên phần mềm đúng **gói mở kết nối**: TLS ClientHello, dòng đầu request HTTP và truy vấn DNS.
Mọi gói khác (dữ liệu tải, UDP của game, voice...) đi thẳng trong kernel, không qua phần mềm, không qua máy chủ trung gian → ping giữ nguyên như mạng gốc.

## Các kỹ thuật dùng
| Kỹ thuật | Tác dụng |
|---|---|
| Mã hóa DNS (DoH – Cloudflare/Google/NextDNS/AdGuard) | Chống nhà mạng VN chặn Steam/web bằng **đầu độc DNS** |
| Chia gói ClientHello tại byte đầu & giữa tên miền (SNI) | Bộ lọc DPI không ghép được tên miền |
| Đảo ngược thứ tự mảnh (disorder) | Bộ lọc DPI không ghép lại mảnh lệch thứ tự |
| Gói mồi (Fake ClientHello) sai checksum / sai seq / TTL thấp | Đánh lừa bộ lọc cho qua kết nối; máy chủ thật tự bỏ gói mồi |
| HTTP: `Host`→`hoSt`, bỏ dấu cách, chia header | Vượt chặn trên web HTTP thường (cổng 80) |
| Chặn QUIC / HTTP3 (tùy chọn) | Ép trình duyệt dùng TCP để áp dụng các kỹ thuật trên |

## Xử lý lỗi
- **Thiếu WinDivert / bị antivirus xóa**: WinDivert là driver mã nguồn mở có chữ ký số (GoodbyeDPI cũng dùng), nhưng Defender hay báo là "HackTool". Hãy thêm thư mục chứa app vào Exclusions rồi chạy lại `tai_windivert.ps1`.
- **Mã 1275 / 577**: driver bị chặn (thường do antivirus, hoặc tắt *Memory Integrity* nếu gặp).
- **Mã 654**: đang chạy GoodbyeDPI/zapret bản WinDivert khác → tắt chúng, khởi động lại máy.
- Vẫn không vào được: thử chế độ 4 hoặc 5, bật *Chặn QUIC / HTTP3*, đổi máy chủ DNS, hoặc chỉnh TTL ở mục **Nâng cao** (thử 3–8).

## Build từ mã nguồn
Cách đơn giản nhất (toolchain MSVC mặc định của Rust trên Windows):
```
cargo build --release
```
File ra: `target/release/vnbyedpi.exe`. Đặt cạnh `WinDivert.dll` + `WinDivert64.sys` (chạy `dist/tai_windivert.ps1`).

Mỗi lần push lên `main`, GitHub Actions tự build (xem tab *Actions*). Push tag `v*` (vd. `v1.1.0`) sẽ tự tạo bản Release kèm `VNBYEDPI-windows-x64.zip`.

## Giấy phép
Mã nguồn VNBYEDPI: [MIT](LICENSE). WinDivert (tải riêng / đóng gói trong bản Release) thuộc [basil00/WinDivert](https://github.com/basil00/WinDivert), giấy phép LGPLv3 / GPLv2.
