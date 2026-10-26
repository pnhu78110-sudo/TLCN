# Hướng dẫn sử dụng SentriAI

Tài liệu này dành cho người dùng SentriAI: cần chuẩn bị thông tin gì để tạo project, quét source code, quét ứng dụng web và dùng trợ lý AI.

## 1. Trước khi tạo project

### Phạm vi hỗ trợ

SentriAI mạnh nhất với **Python web** và **JavaScript/TypeScript web**. Các ngôn ngữ Semgrep hỗ trợ khác được quét theo rule có sẵn nhưng ở mức best-effort. DAST áp dụng cho web/API qua HTTP/HTTPS, không phụ thuộc ngôn ngữ backend.

Hệ thống tập trung vào pattern code không an toàn, dependency có CVE/advisory và cấu hình web không an toàn; không thay thế pentest thủ công, không cam kết phát hiện zero-day hoặc lỗi logic nghiệp vụ/phân quyền phức tạp.

Chuẩn bị tối thiểu:

| Thông tin | Bắt buộc? | Dùng để làm gì? |
|---|---:|---|
| Tên project | Có | Phân biệt các dự án trong dashboard. |
| Link Git repository | Có | Clone source code để chạy SAST/SCA. |
| Tên team | Có khi tạo project mới | Quản lý thành viên và quyền trong SentriAI. |
| GitHub token | Chỉ repo private | Dùng `GITHUB_TOKEN` trong `.env`, hoặc Owner lưu PAT riêng trong Cấu hình dự án. PAT riêng được mã hóa trước khi lưu DB; không dán token vào source code hay chat AI. |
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

Owner vào **Cấu hình dự án → Code Scan Scope** để giới hạn Bandit/Semgrep vào thư mục source cần thiết, ví dụ `server`, `api` hoặc `client/src`. Mặc định hệ thống loại trừ `node_modules`, `dist`, `build`, `.git`, `coverage`, `.venv`, `venv`. Các đường dẫn phải nằm trong repository; không chấp nhận `../` hoặc đường dẫn ổ đĩa. OSV-Scanner vẫn đọc manifest/lockfile toàn repo để không bỏ sót dependency có CVE.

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

Luồng tự động không dùng đăng nhập trình duyệt có thể chạy spider thường và bổ sung Client Spider khi phát hiện dấu hiệu ứng dụng hiện đại. Khi chọn đăng nhập trình duyệt, luồng này dùng AJAX Spider với cấu hình hạn chế thao tác như trình bày bên dưới. Active có ngân sách 2/4/8 phút cho giai đoạn kiểm thử; khởi động, khám phá và xuất báo cáo làm tổng thời gian dài hơn.

Để kết quả demo có thể đối chiếu, SentriAI mặc định chạy `ghcr.io/zaproxy/zaproxy:2.16.1` thay vì tag `stable`. Giữ nguyên image, cấu hình và database test đã reset giữa các lượt so sánh. Hệ thống không tự reset database của ứng dụng target; hãy dùng lệnh seed/migrate do chính repository target cung cấp.

### Localhost và Docker

Khi ZAP chạy trong Docker trên Windows, hãy nhập `http://localhost:PORT`. SentriAI tự đổi nội bộ sang `host.docker.internal` để container ZAP truy cập được ứng dụng.

### DAST có đăng nhập bằng test account

SentriAI hỗ trợ **Form POST**, **API JSON/JWT**, và đăng nhập trình duyệt ở mức thử nghiệm. Trong DAST configuration, bật “Dùng test account”, nhập Login URL/API, test account và URL GET kiểm tra. Không cần thêm credentials DAST vào `.env`: Owner nhập test account trực tiếp trong **Dashboard → DAST có đăng nhập**; SentriAI mã hóa credentials trước khi lưu database và không hiển thị lại mật khẩu.

Khi quét, hệ thống sinh ZAP Context tạm thời, dùng test account và xóa file context sau khi kết thúc. Không dùng account thật/production.

### Frontend và backend khác cổng

Nếu được phép quét cả hai, nhập target frontend và chọn **thêm một origin backend được phép quét**. Ví dụ: target `http://host.docker.internal:5173`, origin bổ sung `http://host.docker.internal:5001`; tick xác nhận riêng cho origin bổ sung. Origin chỉ gồm giao thức, hostname và cổng, không kèm đường dẫn. Khi chọn Active, origin bổ sung cũng có thể nhận payload kiểm thử. Không tự thêm domain mà ứng dụng gọi đến.

Để thử đăng nhập SPA, chọn đăng nhập trình duyệt, nhập URL trang login frontend và URL GET được bảo vệ thuộc target hoặc origin bổ sung. URL kiểm tra cần trả 401/403 khi chưa đăng nhập và 200 sau đăng nhập. Header `Authorization` được giới hạn vào origin của URL kiểm tra; ứng dụng cần cùng header trên cả hai origin có thể không tương thích. Kiểm tra này không chứng minh phiên luôn hợp lệ trong toàn bộ quá trình, cũng không chứng minh mọi endpoint đều được khám phá. Hiện origin bổ sung chưa hỗ trợ Form POST/API JSON-JWT; OAuth/SSO, CAPTCHA và MFA không được bảo đảm tự động.

Với đăng nhập trình duyệt và hai origin, Active phát lại request đã khám phá nhưng không ép ZAP áp cùng phiên đăng nhập lên mọi origin; do đó không khẳng định toàn bộ request Active có xác thực. Nếu ứng dụng dùng cookie hoặc cơ chế phiên đặc biệt, cần kiểm tra riêng và không suy luận từ số lượng finding.

Một số ứng dụng gắn URL API vào frontend lúc build; đổi hostname ở phía ZAP không tự đổi cấu hình frontend hoặc CORS. Đảm bảo trình duyệt trong Docker truy cập được cả hai địa chỉ. Chỉ dùng test account và dữ liệu thử nghiệm; Client Spider có thể tương tác với trang và Active Scan có thể thay đổi dữ liệu. Lọc một số đường dẫn không phải cơ chế bảo đảm an toàn.

Luồng tự động dùng đăng nhập trình duyệt sử dụng AJAX Spider với cấu hình chỉ nhấp thẻ liên kết, không tự nhấp nút hay nhập form để khám phá. Việc đăng nhập vẫn cần thao tác form. Hệ thống kiểm tra add-on AJAX Spider trước khi chạy và từ chối nếu không có; một số ZAP image mới không còn cài sẵn add-on này. Kể cả như vậy, chỉ mở trang hay theo liên kết vẫn có thể gây thay đổi dữ liệu tùy ứng dụng, nên phải dùng môi trường test.

Ở các lần quét tự động mới, SentriAI có thể hiển thị method và đường dẫn rút gọn quan sát từ request trước Active. Dữ liệu này không chứng minh Active đã quét hay request đã xác thực; so sánh hai lần cũng không chứng minh finding được sửa. Query, header và body không được đưa vào thống kê, một số giá trị đường dẫn được ẩn; vẫn cần tránh sử dụng bí mật hoặc dữ liệu thật trong URL. ZAP xuất HAR tạm trong thư mục của lượt quét để tạo thống kê và xóa cùng thư mục tạm khi kết thúc; HAR có thể chứa dữ liệu nhạy cảm nên bảo vệ quyền truy cập máy và thư mục tạm. Nếu file quá lớn hoặc không xuất được, thống kê method sẽ không có thay vì coi là không có request.

### Giới hạn hiện tại của DAST

- Chỉ quét app web/API qua HTTP/HTTPS.
- Chọn **Form POST** cho website truyền thống có form `email/password`.
- Chọn **API JSON / JWT** khi muốn ZAP dùng token với API đã cấu hình: điền Login API URL, JSON key user/password, Token JSON path và header. Lấy được token không chứng minh Client Spider đã đăng nhập vào SPA. Ví dụ Juice Shop: Login API URL `http://localhost:3000/rest/user/login`, user key `email`, password key `password`, Token JSON path `authentication.token`, Header `Authorization`, Prefix `Bearer `.
- Không hỗ trợ OAuth, SSO, CAPTCHA, MFA/OTP hoặc form đăng nhập nhiều bước. Dùng test account/staging, không dùng tài khoản cá nhân hay production.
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

Khi Owner giao hoặc giao lại finding cho Owner/Member khác, người nhận nhận được **Thông báo** trong sidebar. Bấm **Mở finding** để đánh dấu đã đọc và đi thẳng đến finding được giao.

## 5. Trợ lý Gemini AI

Owner/Member có thể:

- Mở một finding và xem **Hướng dẫn có căn cứ từ scanner**. Phần này là quy tắc xác định theo tool/rule/CVE hoặc alert ZAP, có liên kết tài liệu tham chiếu; nó không phải nội dung AI tự tạo.
- Bấm **Phân tích bằng Gemini** để nhận phần diễn giải theo evidence, mức độ tin cậy, tác động, cách triage an toàn, hướng sửa, checklist test lại và trường hợp false positive. Gemini bị giới hạn vào gói evidence do SentriAI tạo: metadata scanner, code snippet/raw alert và tài liệu chính thức của rule/tool.
- Hỏi tiếp ngay tại finding; câu trả lời sẽ được đưa vào lịch sử chat riêng của người dùng trong đúng project đó.
- Dưới câu trả lời có mục **Căn cứ đã cấp cho Gemini**: xem được đúng evidence và tài liệu AI đã được phép dùng. Câu trả lời phải trích dẫn `[E1]`, `[E2]`, `[E3]`; SentriAI kiểm tra citation có trỏ đến nguồn tồn tại hay không.
- Khi phân tích lại, hệ thống lưu lịch sử câu trả lời; trang finding hiển thị 8 phiên bản mới nhất để không mất câu trả lời cũ.

Để dùng, quản trị viên cần cấu hình trong `.env`:

```env
GEMINI_API_KEY=your-api-key
GEMINI_MODEL=gemini-2.5-flash
```

SentriAI tự rút gọn context và che các mẫu token, Bearer/JWT, URI MongoDB và private key phổ biến trước khi gửi. Citation hợp lệ chứng minh AI đang tham chiếu evidence được cấp, không phải chứng minh tuyệt đối mọi suy luận của mô hình. Không dán token GitHub, mật khẩu, private key hay dữ liệu khách hàng vào chat. AI đưa gợi ý; developer phải review và test lại trước khi sửa code.

## 6. Báo cáo

Mở **Báo cáo & biểu đồ** để xem báo cáo tổng hợp: Code Scan mới nhất cùng với DAST mới nhất của từng profile (Baseline và Active nếu có). Biểu đồ xu hướng thể hiện security posture tổng hợp sau mỗi scan event; nhãn `ZAP-B` là Baseline, `ZAP-A` là Active.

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
- [ ] Nếu cần khu vực sau login: chỉ dùng test account và form login POST chuẩn.
