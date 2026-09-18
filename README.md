# SecPipe

SecPipe là dashboard DevSecOps cho nhóm phát triển: quét SAST (Bandit, Semgrep), SCA (OSV-Scanner), DAST Baseline (OWASP ZAP), theo dõi finding và gửi thông báo Telegram.

## 1. Yêu cầu

- Windows + PowerShell
- Python 3.10 trở lên
- Git
- Docker Desktop (bắt buộc nếu dùng DAST/ZAP)
- OSV-Scanner (bắt buộc nếu muốn scan SCA thật)

Kiểm tra nhanh:

```powershell
python --version
git --version
docker --version
osv-scanner --version
```

Bandit và Semgrep được cài bằng `requirements.txt`.

## 2. Cài đặt và chạy dashboard

Mở PowerShell trong thư mục dự án:

```powershell
cd C:\Users\Admin\Downloads\TLCN\secpipe

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Tạo secret key cho phiên chạy hiện tại:

```powershell
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
python app.py
```

Mở trình duyệt tại <http://127.0.0.1:5000>.

> `FLASK_SECRET_KEY` cần ổn định khi deploy thật. Không commit giá trị này vào source code.

## 2.1 Trợ lý Gemini AI (tùy chọn)

SecPipe có thể dùng Gemini để giải thích một finding hoặc trò chuyện về các finding gần đây của **một project**. AI chỉ nhận metadata, snippet được giới hạn độ dài và lịch sử chat ngắn; không gửi toàn bộ repository.

1. Tạo API key tại [Google AI Studio](https://aistudio.google.com/app/apikey).
2. Mở file `.env` (tạo từ `.env.example` nếu chưa có) và điền:

```env
GEMINI_API_KEY=khong-dan-api-key-len-github
GEMINI_MODEL=gemini-2.5-flash
```

3. Cài lại dependency rồi khởi động lại app:

```powershell
python -m pip install -r requirements.txt
python app.py
```

Owner hoặc Member mở **Trợ lý AI** ở menu project để chat, hoặc vào chi tiết finding và bấm **Phân tích bằng Gemini**. Không dán token, mật khẩu hoặc dữ liệu nhạy cảm vào chat. Kết quả AI là gợi ý để developer kiểm tra lại, không tự động sửa code hay thay thế kết luận từ scanner.

## 3. Tài khoản demo

Khi `app.db` chưa tồn tại, SecPipe tự tạo dữ liệu demo.

| Vai trò | Email | Mật khẩu |
|---|---|---|
| Owner | `ddung@student.edu.vn` | `demo1234` |
| Viewer | `gvhd@school.edu.vn` | `demo1234` |

Xoá `app.db` nếu muốn tạo lại hoàn toàn dữ liệu demo:

```powershell
Remove-Item -LiteralPath .\app.db
python app.py
```

## 4. Đăng ký và OTP email

Tài khoản mới phải xác nhận OTP gồm 6 số trước khi đăng nhập. Để gửi email thật, cấu hình SMTP trước khi chạy app:

```powershell
$env:SMTP_HOST = "smtp.gmail.com"
$env:SMTP_PORT = "587"
$env:SMTP_USERNAME = "your-email@gmail.com"
$env:SMTP_PASSWORD = "your-app-password"
$env:SMTP_FROM = "your-email@gmail.com"
```

Với Gmail, dùng **App Password**, không dùng mật khẩu Gmail thông thường. Nếu chưa cấu hình SMTP, dashboard vẫn chạy nhưng đăng ký mới không thể hoàn tất OTP.

## 5. Telegram (tùy chọn)

Telegram không ảnh hưởng dashboard hoặc scan; nó chỉ gửi thông báo kết quả scan.

```powershell
$env:TELEGRAM_BOT_TOKEN = "token-moi-tu-BotFather"
$env:TELEGRAM_CHAT_ID = "chat-id-cua-ban"
```

Để lấy chat ID: mở bot, nhấn `/start`, sau đó chạy:

```powershell
Invoke-RestMethod "https://api.telegram.org/bot$env:TELEGRAM_BOT_TOKEN/getUpdates" |
  ConvertTo-Json -Depth 8
```

Lấy giá trị `message.chat.id`. Không đưa token bot vào source code, ảnh chụp màn hình hoặc commit.

## 6. Quét SAST và SCA

Project phải có `repo_url` GitHub hợp lệ. Với database demo mới, hãy đổi `repo_url` trong `seed_demo_data()` của `app.py` thành repository bạn sở hữu, sau đó xoá `app.db` để seed lại.

Từ dashboard, Owner hoặc Member bấm **Quét ngay**. Lần quét được đưa vào background job nên trang trả về ngay; dashboard tự làm mới mỗi 5 giây, hiển thị `queued`/`running` và tiến độ từng tool. Pipeline sẽ:

1. Clone repo tạm thời.
2. Chạy Bandit, Semgrep, OSV-Scanner.
3. Lưu finding, code snippet, trạng thái từng tool và lịch sử scan.

Nếu một tool lỗi/chưa cài, scan được đánh dấu `partial` hoặc `failed`; SecPipe không dùng scan lỗi để kết luận finding cũ đã được fix.

## 7. DAST với OWASP ZAP

DAST quét một ứng dụng **đang chạy**, không quét URL GitHub repository.

### Target Render/staging (khuyến nghị demo)

1. Deploy project của bạn lên Render hoặc một môi trường staging.
2. Vào dashboard Owner → **DAST · OWASP ZAP**.
3. Nhập URL, ví dụ:

```text
https://my-project.onrender.com
```

4. Tick **Bật DAST** và **Có quyền quét**.
5. Lưu cấu hình, sau đó bấm **Quét ngay**.

### Target localhost

Nếu app target chạy trên máy Windows và ZAP chạy trong Docker, không dùng trực tiếp `127.0.0.1` bên trong container. SecPipe tự chuyển localhost sang `host.docker.internal`.

Chạy Flask target với host mở cho Docker:

```powershell
$env:FLASK_HOST = "0.0.0.0"
python app.py
```

Trong DAST Target URL, nhập ví dụ:

```text
http://localhost:5000
```

SecPipe dùng **Baseline/passive scan** làm mặc định. Profile này phù hợp với Render/staging vì chỉ quan sát cấu hình và response.

### Active Scan (chỉ target được ủy quyền)

Owner có thể chọn `Active · Authorized` trong khung DAST. Active Scan dùng ZAP Full Scan và Ajax Spider, có thể gửi payload kiểm thử để phát hiện lỗi như XSS/SQLi nên có thể tìm thấy finding High trên ứng dụng lab như OWASP Juice Shop.

Chỉ bật profile này khi bạn sở hữu target hoặc có ủy quyền rõ ràng. Giao diện và backend đều yêu cầu xác nhận riêng trước khi lưu. Active Scan giới hạn spider 2 phút, active phase 5 phút và tối đa 12 phút toàn bộ job; giữ Baseline cho target công khai/Render nếu chưa có quyền kiểm thử chủ động.

Lần đầu chạy Docker sẽ tải image `zaproxy/zap-stable`, có thể mất vài phút.

## 8. Team và phân quyền

- Owner: cấu hình DAST, thêm thành viên, đổi role, chạy scan.
- Member: xem finding và chạy scan.
- Viewer: chỉ xem.

Owner vào **Team & phân quyền**, nhập email của người đã đăng ký/xác nhận OTP và chọn role.

## 9. Báo cáo và biểu đồ

Mở **Báo cáo & biểu đồ** trong sidebar của một project để xem dữ liệu từ lần quét `completed` hoặc `partial` mới nhất:

- Phân bố Critical/High/Medium/Low;
- Trạng thái xử lý finding;
- Finding theo Bandit, Semgrep, OSV-Scanner, ZAP;
- Xu hướng tối đa 8 lần quét có kết quả.

Nút **Tải báo cáo PDF** tạo file PDF tiếng Việt trực tiếp. Nút **Tải .md** xuất Markdown để chỉnh sửa thêm trong VS Code. PDF dùng font Unicode mặc định của Windows; nếu deploy máy khác, cấu hình đường dẫn font qua `SECPIPE_PDF_FONT_PATH`. Báo cáo không thay thế penetration test thủ công.

## 10. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| `Không clone được repo` | Kiểm tra repo URL, quyền truy cập, GitHub token/private repo. |
| Scan `partial` | Xem log/ScanToolRun; cài tool còn thiếu hoặc kiểm tra Docker. |
| ZAP không tạo JSON report | Mở Docker Desktop, kiểm tra target đang chạy và URL hợp lệ. |
| Telegram `chat not found` | Nhấn `/start` với bot và lấy lại đúng chat ID. |
| Không nhận OTP | Kiểm tra SMTP variables và App Password. |
| Giao diện chưa đổi | Restart app và nhấn `Ctrl + F5` trong trình duyệt. |

## 11. Tài liệu dự án

Kế hoạch 3 tháng, kiến trúc, backlog và yêu cầu chất lượng: [SECPIPE_PROJECT_CONTEXT.md](SECPIPE_PROJECT_CONTEXT.md).

Hướng dẫn dành cho người dùng cuối, gồm thông tin cần chuẩn bị trước khi quét: [HUONG_DAN_SU_DUNG.md](HUONG_DAN_SU_DUNG.md).
