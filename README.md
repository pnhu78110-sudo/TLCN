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
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Tạo secret key cho phiên chạy hiện tại:

```powershell
$env:FLASK_SECRET_KEY = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
.\.venv\Scripts\python.exe app.py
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

Khi `SENTRIAI_ENV=production`, bộ giới hạn truy cập dùng tệp SQLite riêng bên cạnh database ứng dụng; các tiến trình trên cùng máy phải dùng chung tệp này. Khi database chính không phải SQLite, đặt `SENTRIAI_RATE_LIMIT_DB` tới tệp SQLite dùng chung trên máy. Cơ chế này chưa đồng bộ giữa nhiều máy chủ; triển khai nhiều máy cần một kho giới hạn dùng chung như Redis. Không đưa tệp giới hạn truy cập vào bản nộp.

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

SentriAI có thể dùng Gemini để giải thích một finding hoặc trò chuyện về kết quả của **một project**. Owner chọn chính sách chia sẻ tại cấu hình dự án: tối thiểu (mặc định), chi tiết hoặc tắt Gemini.

Chế độ tối thiểu gửi các mã scanner, mức độ và thông tin thuộc danh sách cho phép; tên gói chỉ được gửi khi quản trị viên cấu hình `SENTRIAI_AI_PUBLIC_PACKAGES`. Chế độ chi tiết cho phép xem lại, xóa hoặc che ngữ cảnh đã lọc trước khi xác nhận gửi. Preview tồn tại tối đa 10 phút và mỗi xác nhận chỉ dùng một lần. Bộ lọc không thể bảo đảm nhận diện mọi bí mật; chỉ dùng dữ liệu thử nghiệm hoặc dữ liệu đã được phép chia sẻ và kiểm tra nội dung trước khi gửi.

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

Để chạy thử với một cơ sở dữ liệu SQLite riêng, đặt các biến sau trong cửa sổ PowerShell:

```powershell
$env:SENTRIAI_ENV = "development"
$env:SENTRIAI_ENV = "development"
$env:SECPIPE_SEED_DEMO = "1"
$env:SECPIPE_DATABASE_URL = "sqlite:///demo.db"
.\.venv\Scripts\python.exe app.py
```

SentriAI tạo dữ liệu minh họa khi cơ sở dữ liệu demo chưa có tài khoản, nhóm hoặc dự án. Các phát hiện được tạo sẵn để xem giao diện, không phải kết quả quét thực tế. Các tài khoản mẫu chỉ dùng cục bộ.

| Vai trò | Email | Mật khẩu |
|---|---|---|
| Owner | `ddung@student.edu.vn` | `demo1234` |
| Member | `member@example.test` | `demo1234` |
| Viewer | `gvhd@school.edu.vn` | `demo1234` |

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

Project phải có `repo_url` GitHub hợp lệ. Chọn kho mã nguồn được phép kiểm tra trong phần cấu hình dự án trước khi quét.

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

Baseline kiểm tra các tài nguyên công khai của ứng dụng, không sử dụng tài khoản kiểm thử và không thực hiện tấn công chủ động. Nên sử dụng trên môi trường kiểm thử.

Nếu dự án cũ lưu Baseline có tài khoản, hãy lưu lại cấu hình công khai và kiểm tra điều kiện quét. Dữ liệu lịch sử vẫn được giữ nguyên. Chỉ Active hỗ trợ tài khoản kiểm thử.

### Active Scan (chỉ target được ủy quyền)

Owner có thể chọn `Active · Authorized` trong khung DAST. Active Scan dùng ZAP Full Scan và Ajax Spider khi phù hợp, có thể gửi payload kiểm thử để phát hiện lỗi như XSS/SQLi nên có thể tìm thấy finding High trên ứng dụng lab như OWASP Juice Shop.

Chỉ bật profile này khi bạn sở hữu target hoặc có ủy quyền rõ ràng. Giao diện và backend đều yêu cầu xác nhận riêng trước khi lưu. Bước Active có ba mức Nhanh (1 phút), Tiêu chuẩn (4 phút, mặc định) và Chuyên sâu (20 phút). Tổng thời gian còn gồm khởi động ZAP, khám phá, xác thực và xuất báo cáo. Giữ Baseline cho target công khai/Render nếu chưa có quyền kiểm thử chủ động.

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

Bấm **Tải báo cáo** rồi chọn PDF, Markdown (.md) hoặc Word (.docx). PDF dùng font Unicode mặc định của Windows; nếu deploy máy khác, cấu hình đường dẫn font qua `SECPIPE_PDF_FONT_PATH`. Báo cáo không thay thế penetration test thủ công.

## 10. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| `Không clone được repo` | Kiểm tra repo URL, quyền truy cập, GitHub token/private repo. |
| Scan `partial` | Xem log/ScanToolRun; cài tool còn thiếu hoặc kiểm tra Docker. |
| ZAP không tạo JSON report | Mở Docker Desktop, kiểm tra target đang chạy và URL hợp lệ. |
| Không nhận OTP | Kiểm tra SMTP variables và App Password. |
| Giao diện chưa đổi | Restart app và nhấn `Ctrl + F5` trong trình duyệt. |

## 11. Tài liệu dự án

Hướng dẫn dành cho người dùng cuối, gồm thông tin cần chuẩn bị trước khi quét: [HUONG_DAN_SU_DUNG.md](HUONG_DAN_SU_DUNG.md).
[Hướng dẫn triển khai HTTPS](deployment/README_HTTPS.md).

## Kết quả quét và thời gian tác vụ

Trong lịch sử, chọn một lượt để xem **Tổng quan**, **Finding** hoặc **Chi tiết kỹ thuật**. Ba mức Nhanh, Tiêu chuẩn và Chuyên sâu giới hạn riêng bước Active ở 1, 4 và 20 phút. Tổng thời gian còn gồm chuẩn bị, khám phá, dừng công cụ và lưu kết quả. Các giới hạn an toàn của công cụ vẫn áp dụng cho mọi lượt. Xem [hướng dẫn sử dụng](HUONG_DAN_SU_DUNG.md).
