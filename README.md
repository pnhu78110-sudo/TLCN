# SentriAI

SentriAI là trợ lý AI hỗ trợ nhóm phát triển quét SAST (Bandit, Semgrep), SCA (OSV-Scanner), DAST (OWASP ZAP), theo dõi finding và gợi ý hướng khắc phục lỗ hổng bảo mật.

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

### Chạy production an toàn

Trên môi trường HTTPS công khai, đặt các biến sau trước khi khởi động. `SENTRIAI_ENV=production` sẽ từ chối khởi động nếu `FLASK_SECRET_KEY` còn trống, quá ngắn hoặc dùng placeholder mẫu; cookie phiên cũng tự bật cờ `Secure`.

```env
SENTRIAI_ENV=production
FLASK_SECRET_KEY=<chuỗi-ngẫu-nhiên-tối-thiểu-32-ký-tự>
SECRETS_ENCRYPTION_KEY=<khóa-riêng-ổn-định-để-mã-hóa-credential>
FLASK_COOKIE_SECURE=1
DAST_ALLOW_PRIVATE_TARGETS=0
SENTRIAI_MAX_REQUEST_BYTES=2097152
```

Không đặt các biến này ở chế độ production nếu app còn chạy HTTP thuần trên `localhost`: cookie `Secure` sẽ không được trình duyệt gửi lại. DAST local/lab giữ `DAST_ALLOW_PRIVATE_TARGETS=1`; production chỉ nên cho quét target public đã được ủy quyền.

### HTTPS production với Caddy

Không đặt certificate vào Flask. Chạy SentriAI bằng Waitress ở loopback, sau đó để Caddy cấp/renew certificate và reverse proxy HTTPS. Đổi hostname trong `deployment/Caddyfile.example`, trỏ DNS của domain về server và mở các cổng 80/443.

```env
SENTRIAI_ENV=production
FLASK_SECRET_KEY=<chuỗi-ngẫu-nhiên-ổn-định-tối-thiểu-32-ký-tự>
SECRETS_ENCRYPTION_KEY=<khóa-mã-hóa-ổn-định>
FLASK_COOKIE_SECURE=1
SENTRIAI_TRUST_PROXY_HOPS=1
SECPIPE_PUBLIC_URL=https://sentriai.example.com
FLASK_HOST=127.0.0.1
FLASK_DEBUG=0
```

```powershell
.\.venv\Scripts\waitress-serve.exe --host=127.0.0.1 --port=5000 wsgi:app
caddy run --config .\deployment\Caddyfile
```

`SENTRIAI_TRUST_PROXY_HOPS=1` chỉ dùng khi đúng một Caddy/reverse proxy đứng trước SentriAI. Giá trị mặc định là `0`, nên local HTTP và các luồng DAST/XAMPP không tin header proxy từ client. Không chạy `python app.py` cho deployment production; Flask debug server chỉ phù hợp phát triển.

## 2.1 Trợ lý Gemini AI (tùy chọn)

SentriAI có thể dùng Gemini để giải thích một finding hoặc trò chuyện về các finding gần đây của **một project**. AI chỉ nhận metadata, snippet được giới hạn độ dài và lịch sử chat ngắn; không gửi toàn bộ repository.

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

Owner hoặc Member mở **Trợ lý AI** ở menu project để chat, hoặc vào chi tiết finding để chọn **Khắc phục nhanh** hay **Khắc phục chi tiết**. Gemini chỉ nhận evidence đã giới hạn và redaction được chạy lại ngay trước khi gọi provider; citation phải trỏ tới evidence SentriAI đã cấp. Mọi lần gọi Gemini thật (chat, hỏi finding, khắc phục) dùng cùng giới hạn 12 lần/giờ theo user/project mặc định; có thể đặt `SENTRIAI_AI_HOURLY_LIMIT` từ 1–100. Câu trả lời trùng evidence/model/prompt version có thể được tái dùng sau khi kiểm tra citation lại và không tốn thêm quota. Không dán token, mật khẩu hoặc dữ liệu nhạy cảm vào chat. Kết quả AI là gợi ý để developer kiểm tra lại, không tự động sửa code hay thay thế kết luận từ scanner.

## 3. Tài khoản demo

Khi `app.db` chưa tồn tại, SentriAI tự tạo dữ liệu demo.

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

## 5. Quét SAST và SCA

Project phải có `repo_url` GitHub hợp lệ. Với database demo mới, hãy đổi `repo_url` trong `seed_demo_data()` của `app.py` thành repository bạn sở hữu, sau đó xoá `app.db` để seed lại.

Từ dashboard, Owner hoặc Member bấm **Quét ngay**. Lần quét được đưa vào background job nên trang trả về ngay; dashboard tự làm mới mỗi 5 giây, hiển thị `queued`/`running` và tiến độ từng tool. Pipeline sẽ:

1. Clone repo tạm thời.
2. Chạy Bandit, Semgrep, OSV-Scanner.
3. Lưu finding, code snippet, trạng thái từng tool và lịch sử scan.

Nếu một tool lỗi/chưa cài, scan được đánh dấu `partial` hoặc `failed`; SentriAI không dùng scan lỗi để kết luận finding cũ đã được fix.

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
5. Lưu cấu hình, bấm **Kiểm tra sẵn sàng DAST** để kiểm tra Docker/ZAP và kết nối từ container mà không tạo lịch sử quét thất bại.
6. Khi kết quả hợp lệ, bấm **Quét ngay**.

### Target localhost

Nếu app target chạy trên máy Windows và ZAP chạy trong Docker, không dùng trực tiếp `127.0.0.1` bên trong container. SentriAI tự chuyển localhost sang `host.docker.internal`.

Chạy Flask target với host mở cho Docker:

```powershell
$env:FLASK_HOST = "0.0.0.0"
python app.py
```

Trong DAST Target URL, nhập ví dụ:

```text
http://localhost:5000
```

SentriAI dùng **Baseline/passive scan** làm mặc định. Profile này phù hợp với Render/staging vì chỉ quan sát cấu hình và response.

### Active Scan (chỉ target được ủy quyền)

Owner có thể chọn `Active · Authorized` trong khung DAST. Active Scan dùng ZAP Full Scan và Ajax Spider khi phù hợp, có thể gửi payload kiểm thử để phát hiện lỗi như XSS/SQLi nên có thể tìm thấy finding High trên ứng dụng lab như OWASP Juice Shop.

Chỉ bật profile này khi bạn sở hữu target hoặc có ủy quyền rõ ràng. Giao diện và backend đều yêu cầu xác nhận riêng trước khi lưu. Ngân sách Active Scan được chọn theo profile Nhanh/Cân bằng/Chuyên sâu; thời gian tổng còn gồm khởi động ZAP, khám phá, xác thực và xuất báo cáo. Giữ Baseline cho target công khai/Render nếu chưa có quyền kiểm thử chủ động.

SentriAI mặc định dùng image ZAP đã ghim `ghcr.io/zaproxy/zaproxy:2.16.1`, thay vì tag `stable`, để môi trường demo ít thay đổi giữa các lần quét. Có thể chủ động đổi sang bản đã kiểm chứng hoặc digest bất biến qua biến môi trường `ZAP_DOCKER_IMAGE`; không nên đổi image ngay trong lúc đối chiếu kết quả demo.

Trước khi demo Active Scan, hãy reset **database test của chính ứng dụng target** bằng lệnh do repository target cung cấp (ví dụ seed/migrate hoặc `docker compose` của target), rồi dùng cùng dữ liệu test cho các lượt so sánh. SentriAI không tự xóa hay reset database của target vì không thể an toàn với mọi dự án.

## 8. Team và phân quyền

- Owner: cấu hình DAST, thêm thành viên, đổi role, chạy scan.
- Member: xem finding và chạy scan.
- Viewer: chỉ xem.

Owner vào **Team & phân quyền**, nhập email của người đã đăng ký/xác nhận OTP và chọn role.

## 9. Báo cáo

Mở **Báo cáo** trong sidebar của một project để xem dữ liệu từ Code Scan mới nhất cùng với DAST mới nhất của từng profile (Baseline và Active nếu có):

- Phân bố Critical/High/Medium/Low;
- Trạng thái xử lý finding;
- Finding theo Bandit, Semgrep, OSV-Scanner, ZAP;
- Lịch sử tối đa 8 lượt quét có kết quả, tách rõ Code Scan, `DAST · BASELINE` và `DAST · ACTIVE`, số rủi ro nhóm và evidence thô từng lượt.

Nút **Tải báo cáo PDF** tạo file PDF tiếng Việt trực tiếp. Nút **Tải .md** xuất Markdown để chỉnh sửa thêm trong VS Code. PDF dùng font Unicode mặc định của Windows; nếu deploy máy khác, cấu hình đường dẫn font qua `SECPIPE_PDF_FONT_PATH`. Báo cáo không thay thế penetration test thủ công.

## 10. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| `Không clone được repo` | Kiểm tra repo URL, quyền truy cập, GitHub token/private repo. |
| Scan `partial` | Xem log/ScanToolRun; cài tool còn thiếu hoặc kiểm tra Docker. |
| ZAP không tạo JSON report | Mở Docker Desktop, kiểm tra target đang chạy và URL hợp lệ. |
| Không nhận OTP | Kiểm tra SMTP variables và App Password. |
| Giao diện chưa đổi | Restart app và nhấn `Ctrl + F5` trong trình duyệt. |

## 11. Tài liệu dự án

Kế hoạch 3 tháng, kiến trúc, backlog và yêu cầu chất lượng: [SECPIPE_PROJECT_CONTEXT.md](SECPIPE_PROJECT_CONTEXT.md).

Hướng dẫn dành cho người dùng cuối, gồm thông tin cần chuẩn bị trước khi quét: [HUONG_DAN_SU_DUNG.md](HUONG_DAN_SU_DUNG.md).
