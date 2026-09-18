# Hướng dẫn sử dụng SecPipe

Tài liệu này dành cho người dùng SecPipe: cần chuẩn bị thông tin gì để tạo project, quét source code, quét ứng dụng web và dùng trợ lý AI.

## 1. Trước khi tạo project

### Phạm vi hỗ trợ

SecPipe mạnh nhất với **Python web** và **JavaScript/TypeScript web**. Các ngôn ngữ Semgrep hỗ trợ khác được quét theo rule có sẵn nhưng ở mức best-effort. DAST áp dụng cho web/API qua HTTP/HTTPS, không phụ thuộc ngôn ngữ backend.

Hệ thống tập trung vào pattern code không an toàn, dependency có CVE/advisory và cấu hình web không an toàn; không thay thế pentest thủ công, không cam kết phát hiện zero-day hoặc lỗi logic nghiệp vụ/phân quyền phức tạp.

Chuẩn bị tối thiểu:

| Thông tin | Bắt buộc? | Dùng để làm gì? |
|---|---:|---|
| Tên project | Có | Phân biệt các dự án trong dashboard. |
| Link Git repository | Có | Clone source code để chạy SAST/SCA. |
| Tên team | Có khi tạo project mới | Quản lý thành viên và quyền trong SecPipe. |
| GitHub token | Chỉ repo private | Cho phép SecPipe clone repository private. Cấu hình bằng `GITHUB_TOKEN` trong `.env`; không dán token vào source code hay chat AI. |
| URL ứng dụng đang chạy | Chỉ khi dùng DAST | ZAP quét website/API qua HTTP/HTTPS. |
| Quyền quét target | Có khi dùng DAST | Xác nhận bạn sở hữu hoặc được ủy quyền kiểm thử. |

Ví dụ link Git hợp lệ:

```text
https://github.com/username/my-project.git
https://github.com/username/my-project
git@github.com:username/my-project.git
```

> Link Git repository dùng cho **Code Scan**. Không dán link repository vào ô DAST Target URL.

## 2. Tạo project và Code Scan (SAST/SCA)

1. Đăng nhập bằng Owner.
2. Chọn **+ Tạo project**.
3. Điền tên project, Git repository URL và tên team.
4. Bấm **Quét ngay**.

Code Scan clone repository tạm thời và chạy:

| Công cụ | Mục đích |
|---|---|
| Bandit | SAST cho Python. |
| Semgrep | SAST đa ngôn ngữ/rule-based, phù hợp backend, frontend và nhiều loại source code. |
| OSV-Scanner | Tìm dependency có CVE/lỗ hổng đã biết từ manifest hoặc lockfile. |

### Code Scan quét được gì?

- Source code trong Git repository: backend, frontend, API, thư viện, CLI hoặc service, nếu ngôn ngữ/rule được tool hỗ trợ.
- Dependency như Python, Node.js, Java… khi repository có file manifest/lockfile phù hợp.
- Semgrep hỗ trợ nhiều ngôn ngữ; Bandit chỉ bổ sung chuyên sâu cho Python.

### Code Scan không quét được gì?

- Code chỉ nằm trên máy nhưng chưa được đưa vào Git repository URL.
- Repository private nếu không có quyền clone/token hợp lệ.
- Lỗi chỉ xuất hiện khi ứng dụng đang chạy như HTTP header thiếu, cookie thiếu `Secure`, cấu hình CORS runtime — các lỗi này thuộc DAST.

### Repository lớn

Repository nhiều file vẫn có thể quét, nhưng mất thời gian hơn và có thể timeout nếu quá lớn. Hệ thống đánh dấu `partial` hoặc `failed` khi tool không hoàn tất; không dùng lần quét lỗi để kết luận finding cũ đã được fix.

## 3. DAST (quét ứng dụng web/API đang chạy)

DAST cần **URL ứng dụng đang chạy**, không dùng link GitHub.

Ví dụ:

```text
http://localhost:3000
http://localhost:5000
https://my-app.onrender.com
https://staging.example.com
```

### Cách cấu hình

1. Đăng nhập Owner và mở project.
2. Trong khung **DAST · OWASP ZAP**, nhập DAST Target URL.
3. Chọn profile:
   - **Baseline · Passive:** nên dùng cho demo nhanh, Render/staging hoặc target công khai được phép quét.
   - **Active · Authorized:** chỉ dùng cho môi trường lab/test được cấp quyền rõ ràng; có thể gửi payload kiểm thử.
4. Tick **Bật DAST** và **Có quyền quét**.
5. Nếu chọn Active, tick thêm xác nhận về payload.
6. Bấm **Lưu DAST**, rồi bấm **Quét DAST riêng**.

Kết quả DAST được lưu riêng với Code Scan. Một lần quét ZAP có 50 finding sẽ không làm finding SAST/SCA tăng từ 13 lên 50.

### Localhost và Docker

Khi ZAP chạy trong Docker trên Windows, hãy nhập `http://localhost:PORT`. SecPipe tự đổi nội bộ sang `host.docker.internal` để container ZAP truy cập được ứng dụng.

### Giới hạn hiện tại của DAST

- Chỉ quét app web/API qua HTTP/HTTPS.
- Chưa hỗ trợ authenticated DAST. Nghĩa là ZAP hiện chỉ thấy phần ứng dụng không cần đăng nhập.
- Không chạy Active Scan lên website/người dùng/dữ liệu production nếu chưa được ủy quyền bằng văn bản.

## 4. Xem finding và cập nhật trạng thái

Trong **Lỗi phát hiện**, chọn đúng luồng:

- **Code Scan · SAST/SCA:** finding từ Bandit, Semgrep, OSV-Scanner.
- **DAST · ZAP:** finding từ OWASP ZAP.

Mở một finding để xem severity, công cụ, file/dòng code hoặc URL ảnh hưởng, code snippet (nếu có) và lịch sử trạng thái.

| Role | Quyền chính |
|---|---|
| Owner | Cấu hình DAST, chạy DAST, quản lý team, đổi mọi trạng thái finding. |
| Member | Chạy Code Scan, xem finding, nhận finding ở trạng thái `in_progress`. |
| Viewer | Chỉ xem dashboard, finding và báo cáo. |

## 5. Trợ lý Gemini AI

Owner/Member có thể:

- Mở một finding và bấm **Phân tích bằng Gemini**.
- Vào **Trợ lý AI** để hỏi về các finding gần đây của project.

Để dùng, quản trị viên cần cấu hình trong `.env`:

```env
GEMINI_API_KEY=your-api-key
GEMINI_MODEL=gemini-2.5-flash
```

Không gửi token GitHub, Telegram token, mật khẩu, private key hay dữ liệu khách hàng vào chat. AI đưa gợi ý; developer phải review và test lại trước khi sửa code.

## 6. Báo cáo

Mở **Báo cáo & biểu đồ** và chọn **Code Scan** hoặc **DAST**. Mỗi báo cáo chỉ lấy dữ liệu từ các lần quét cùng loại.

- **Tải PDF:** dùng để trình bày/nộp báo cáo.
- **Tải .md:** dùng để chỉnh sửa thêm trong VS Code.

## 7. Checklist trước khi bấm quét

### Code Scan

- [ ] Link Git repository đúng và clone được.
- [ ] Repository private đã có `GITHUB_TOKEN`/quyền truy cập nếu cần.
- [ ] Không commit secret vào repository.
- [ ] Đã xác định đây là Code Scan, không phải URL web đang chạy.

### DAST

- [ ] Target URL là `http://` hoặc `https://` và đang mở được trên trình duyệt.
- [ ] Bạn sở hữu target hoặc có quyền quét rõ ràng.
- [ ] Chọn Baseline nếu không chắc về tác động.
- [ ] Chỉ chọn Active cho môi trường lab/test/staging được phép.
- [ ] Đã hiểu DAST chưa quét được khu vực yêu cầu đăng nhập.
