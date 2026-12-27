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

Hệ thống hướng tới repository vừa phải. Thời gian tối đa cho mỗi công cụ lần lượt là Bandit 10 phút, Semgrep 15 phút và OSV-Scanner 10 phút; công cụ kết thúc sớm sẽ trả kết quả ngay. Nếu một công cụ hết thời gian, kết quả của các công cụ khác vẫn được giữ. Thời gian dài hơn không bảo đảm mọi file đều được công cụ hỗ trợ hoặc phân tích thành công.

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

### Khi repository có push mới (GitHub webhook)

Webhook chỉ **ghi nhận** commit mới ở nhánh mặc định; không tự quét Code Scan và không tự chạy DAST. Sau khi GitHub gửi push có chữ ký hợp lệ, dashboard hiển thị commit cùng các file thêm/sửa/xóa. Owner hoặc Member có thể sửa/bổ sung phạm vi, rồi chọn một trong hai:

- **Quét phần thay đổi:** Bandit/Semgrep chỉ quét các file/thư mục đã xác nhận tại đúng commit đó. OSV-Scanner vẫn kiểm tra dependency manifest của toàn commit. Kết quả này chỉ dùng để triage thay đổi, không được dùng để kết luận file ngoài phạm vi đã hết lỗi.
- **Quét toàn bộ commit:** Code Scan toàn repository tại đúng commit nhận từ GitHub. Đây là lượt dùng cho số liệu toàn project, đối chiếu finding, route từ source và dẫn đường DAST.

DAST vẫn phải được Owner bấm riêng sau khi phiên bản tương ứng đã chạy trên môi trường test/staging và bước kiểm tra sẵn sàng thành công.

Sau khi một lượt Code Scan hoàn tất, mở **Chi tiết lượt quét** hoặc chọn **Báo cáo lượt này** trong lịch sử để xuất PDF, Markdown hoặc Word cho đúng lượt đó. Với **Quét phần thay đổi**, báo cáo chỉ chứa finding của phạm vi đã xác nhận trong commit mới; không trộn finding Code Scan toàn project hoặc DAST của lượt khác.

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
   - **Baseline:** Baseline kiểm tra các tài nguyên công khai của ứng dụng, không sử dụng tài khoản kiểm thử và không thực hiện tấn công chủ động. Nên sử dụng trên môi trường kiểm thử.
   - **Active · Authorized:** chỉ dùng cho môi trường lab/test được cấp quyền rõ ràng; có thể gửi payload kiểm thử.
4. Tick **Bật DAST** và **Có quyền quét**.
5. Nếu chọn Active, tick thêm xác nhận về payload.
6. Bấm **Lưu DAST**, rồi bấm **Quét DAST riêng**.

Kết quả DAST được lưu riêng với Code Scan. Một lần quét ZAP có 50 finding sẽ không làm finding SAST/SCA tăng từ 13 lên 50.

Cảnh báo ZAP `10116` (ZAP is Out of Date) phản ánh phiên bản công cụ quét, nên không được tính là finding của ứng dụng. Cảnh báo vẫn được giữ trong dữ liệu lượt quét và có thể xem tại **Chi tiết kỹ thuật → Thông báo công cụ quét**; số alert thô của ZAP vẫn bao gồm dữ liệu nguồn này.

Luồng tự động chọn cách khám phá theo đặc điểm ứng dụng. Mức **Nhanh** giới hạn bước Active ở 1 phút, **Tiêu chuẩn** ở 4 phút và **Chuyên sâu** ở 20 phút. Mặc định là Tiêu chuẩn. Cả lượt còn có thời gian chuẩn bị, xác thực, khám phá và lưu kết quả.

Dự án lưu preset 2 phút cũ dùng Tiêu chuẩn 4 phút cho lượt mới. Lịch sử vẫn hiển thị đúng preset của mỗi lượt. Để xác minh finding của Active 2 phút, lượt Tiêu chuẩn phải hoàn tất cùng phạm vi và ngữ cảnh, có ngân sách Active lưu trong snapshot ít nhất bằng lượt gốc và đủ bằng chứng tại vị trí liên quan.

Route do Baseline, Code Scan hoặc bước khám phá ghi nhận được tổng hợp theo dự án và target, đồng thời loại bản trùng. Với các chế độ Active ngắn, ZAP kiểm thử danh sách route đủ điều kiện đã chọn trước lượt quét; crawler vẫn khám phá và route mới được xét cho lượt sau. Khi chưa có route được chọn, lượt ngắn chỉ khám phá. Chế độ chuyên sâu có thể kiểm thử lại toàn phạm vi. Tiến độ Active tách theo ngữ cảnh tài khoản; URL chỉ xuất hiện trong request kiểm thử được giữ riêng, không tự đưa vào danh sách route. Một request Active khớp route không chứng minh mọi rule đã hoàn tất.

Khi các bản ghi của cùng một lượt thực sự trùng định danh, hệ thống chọn bản có mức độ cao nhất khớp dữ liệu gốc của scanner; các vị trí riêng biệt vẫn được giữ theo định danh của chúng. Hạn xử lý trong phần giao việc do Owner đặt, không tự tạo hạn SLA theo mức độ.

Với lượt Active tự động, dữ liệu khám phá được xuất trước khi hệ thống mở các URL đã chọn để chuẩn bị kiểm thử. Bản xuất vẫn có thể chứa request đăng nhập hoặc OpenAPI, nên không coi mọi URL là do crawler tạo ra. Lượt Active cũ thiếu dấu xác nhận tách nguồn được giữ trong lịch sử và cần đối chiếu trước khi dùng làm route mới.

Khi Code Scan nhận thấy dấu hiệu OpenAPI/Swagger, DAST tự thử tìm tài liệu JSON tại một số đường dẫn thông dụng trong target và origin bổ sung đã được ủy quyền. Tài liệu hợp lệ có thể bổ sung route cho quá trình khám phá; nguồn và origin được lưu để đối chiếu. Không tìm thấy tài liệu ở các địa chỉ này không chứng minh ứng dụng không có tài liệu API; route được khai báo cũng chưa chứng minh ZAP đã kiểm thử. Không cần nhập URL tài liệu API trong cấu hình DAST.

Để kết quả demo có thể đối chiếu, SentriAI mặc định chạy `ghcr.io/zaproxy/zaproxy:2.16.1` thay vì tag `stable`. Giữ nguyên image, cấu hình và database test đã reset giữa các lượt so sánh. Hệ thống không tự reset database của ứng dụng target; hãy dùng lệnh seed/migrate do chính repository target cung cấp.

### Kiểm tra sẵn sàng trước khi tạo lượt quét

Sau khi lưu cấu hình, Owner dùng **Kiểm tra sẵn sàng DAST**. Thao tác này không tạo `ScanRun`: nó kiểm tra Docker Linux Engine, image ZAP đã ghim và việc container ZAP có kết nối được target/origin đã khai báo không. Kết quả `404` nghĩa là server sống nhưng đường dẫn `/` không tồn tại; `401/403` nghĩa là endpoint sống nhưng cần đăng nhập; còn “không kết nối được” thường là ứng dụng/cổng/mạng Docker chưa đúng. Chỉ bắt đầu quét khi kiểm tra hợp lệ.

### Localhost và Docker

Khi ZAP chạy trong Docker trên Windows, hãy nhập `http://localhost:PORT`. SentriAI tự đổi nội bộ sang `host.docker.internal` để container ZAP truy cập được ứng dụng.

### Active có đăng nhập bằng tài khoản kiểm thử

Khi chọn Baseline, các trường đăng nhập được ẩn và vô hiệu hóa. Nếu cấu hình cũ từng bật tài khoản, hãy xác nhận quyền, lưu lại Baseline và kiểm tra điều kiện quét. Hệ thống không chuyển sang Active khi gặp lỗi.

Chỉ với Active, bật **Sử dụng tài khoản kiểm thử** rồi chỉ nhập **Login URL**, **URL GET kiểm tra đăng nhập**, email/username và mật khẩu test. SentriAI tự đọc form HTML cùng phạm vi để nhận field tài khoản/mật khẩu/CSRF/submit flag; nếu không phải form, hệ thống dùng dấu hiệu URL, Code Scan và OpenAPI/Swagger JSON cùng phạm vi để chọn API JSON/JWT, OAuth token hoặc đăng nhập trình duyệt. Không cần thêm credential vào `.env`: Owner nhập test account trực tiếp trong Dashboard; SentriAI mã hóa khi lưu và không hiển thị lại mật khẩu.

URL kiểm tra phiên phải là trang chỉ đọc yêu cầu đăng nhập. Nếu trang công khai trả HTTP 200, SentriAI giữ trạng thái chưa xác minh kể cả khi lời chào, menu hoặc nội dung thay đổi. Với Baseline, các trang có dấu hiệu tạo, sửa, xóa dữ liệu, đăng xuất hoặc đổi mật khẩu bị loại khỏi gợi ý. Nếu dự án đã lưu một URL như vậy, hãy thay bằng trang chỉ đọc phù hợp hoặc bỏ chọn tài khoản kiểm thử để quét công khai.

Khi quét, hệ thống sinh ZAP Context tạm thời, dùng test account và xóa file context sau khi kết thúc. Không dùng account thật/production.

### Frontend và backend khác cổng

Nếu được phép quét cả hai, nhập target frontend và chọn **thêm một origin backend được phép quét**. Ví dụ: target `http://host.docker.internal:5173`, origin bổ sung `http://host.docker.internal:5001`; tick xác nhận riêng cho origin bổ sung. Origin chỉ gồm giao thức, hostname và cổng, không kèm đường dẫn. Khi chọn Active, origin bổ sung cũng có thể nhận payload kiểm thử. Không tự thêm domain mà ứng dụng gọi đến.

Với SPA, chỉ nhập URL trang login frontend và URL GET được bảo vệ thuộc target hoặc origin bổ sung. URL kiểm tra cần trả 401/403 khi chưa đăng nhập và 200 sau đăng nhập. Header `Authorization` được giới hạn vào origin của URL kiểm tra; ứng dụng cần cùng header trên cả hai origin có thể không tương thích. Kiểm tra này không chứng minh phiên luôn hợp lệ trong toàn bộ quá trình, cũng không chứng minh mọi endpoint đều được khám phá. OAuth/SSO, CAPTCHA và MFA không được bảo đảm tự động.

Với đăng nhập trình duyệt và hai origin, Active phát lại request đã khám phá nhưng không ép ZAP áp cùng phiên đăng nhập lên mọi origin; do đó không khẳng định toàn bộ request Active có xác thực. Nếu ứng dụng dùng cookie hoặc cơ chế phiên đặc biệt, cần kiểm tra riêng và không suy luận từ số lượng finding.

Một số ứng dụng gắn URL API vào frontend lúc build; đổi hostname ở phía ZAP không tự đổi cấu hình frontend hoặc CORS. Đảm bảo trình duyệt trong Docker truy cập được cả hai địa chỉ. Chỉ dùng test account và dữ liệu thử nghiệm; Client Spider có thể tương tác với trang và Active Scan có thể thay đổi dữ liệu. Lọc một số đường dẫn không phải cơ chế bảo đảm an toàn.

Luồng tự động dùng đăng nhập trình duyệt sử dụng AJAX Spider với cấu hình chỉ nhấp thẻ liên kết, không tự nhấp nút hay nhập form để khám phá. Việc đăng nhập vẫn cần thao tác form. Hệ thống kiểm tra add-on AJAX Spider trước khi chạy và từ chối nếu không có; một số ZAP image mới không còn cài sẵn add-on này. Kể cả như vậy, chỉ mở trang hay theo liên kết vẫn có thể gây thay đổi dữ liệu tùy ứng dụng, nên phải dùng môi trường test.

Ở các lần quét tự động mới, SentriAI có thể hiển thị method và đường dẫn rút gọn quan sát từ request trước Active. Dữ liệu này không chứng minh Active đã quét hay request đã xác thực; so sánh hai lần cũng không chứng minh finding được sửa. Query, header và body không được đưa vào thống kê, một số giá trị đường dẫn được ẩn; vẫn cần tránh sử dụng bí mật hoặc dữ liệu thật trong URL. ZAP xuất HAR tạm trong thư mục của lượt quét để tạo thống kê và xóa cùng thư mục tạm khi kết thúc; HAR có thể chứa dữ liệu nhạy cảm nên bảo vệ quyền truy cập máy và thư mục tạm. Nếu file quá lớn hoặc không xuất được, thống kê method sẽ không có thay vì coi là không có request.

### Giới hạn hiện tại của DAST

- Chỉ quét app web/API qua HTTP/HTTPS.
- Cơ chế đăng nhập được tự nhận diện từ form HTML, URL, metadata Code Scan và OpenAPI/Swagger JSON cùng phạm vi. Khi không đủ bằng chứng, hệ thống dùng flow trình duyệt hoặc dừng ở kiểm tra sẵn sàng thay vì yêu cầu người dùng đoán field kỹ thuật.
- OpenAPI/Swagger chỉ là nguồn gợi ý field/token API, không chứng minh endpoint đăng nhập hoạt động. Nếu API dùng schema/reflection riêng không thể đọc, kiểm tra sẵn sàng sẽ báo không xác minh được đăng nhập thay vì tự bịa token path.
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
- Bấm **Khắc phục nhanh** để nhận danh sách việc ưu tiên, hoặc **Khắc phục chi tiết** để nhận diễn giải evidence, tác động, cách triage an toàn, hướng sửa/checklist test lại và false positive. Gemini bị giới hạn vào gói evidence do SentriAI tạo: metadata scanner, code snippet/raw alert và tài liệu chính thức của rule/tool.
- Hỏi tiếp ngay tại finding; câu trả lời sẽ được đưa vào lịch sử chat riêng của người dùng trong đúng project đó.
- Owner chọn chế độ chia sẻ AI trong cấu hình dự án. Mặc định **tối thiểu** chỉ cho gửi các mã scanner và mức độ trong danh sách cho phép; **chi tiết** cho phép xem, xóa hoặc che ngữ cảnh đã lọc; **tắt** ngăn gọi Gemini. Bấm **Xem lại**, kiểm tra nội dung rồi xác nhận gửi. Bản duyệt hết hạn sau 10 phút, chỉ dùng một lần; nếu bằng chứng, quyền hoặc chính sách thay đổi thì phải xem trước lại. Câu trả lời tạo tại máy từ manifest hoặc metadata công khai không gọi Gemini.
- Dưới câu trả lời có mục **Căn cứ và citation** để xem evidence đã gửi. Câu trả lời phải có ít nhất một citation `[E...]`; SentriAI kiểm tra mã trích dẫn có trong gói bằng chứng, không tự xác nhận ý nghĩa của từng câu.
- Khi phân tích lại, hệ thống lưu lịch sử câu trả lời; trang finding hiển thị 8 phiên bản mới nhất để không mất câu trả lời cũ.

Để dùng, quản trị viên cần cấu hình trong `.env`:

```env
GEMINI_API_KEY=your-api-key
GEMINI_MODEL=gemini-2.5-flash
```

SentriAI tự rút gọn context và che token, Bearer/JWT, password/secret có hoặc không có dấu nháy, JSON secret, GitHub/Google/AWS/Slack key, URI có credential và private key phổ biến trước khi gửi. Có một lớp redaction cuối cùng ngay trước lời gọi Gemini. Kết quả khắc phục có evidence trùng khớp, cùng model và prompt version được tái dùng sau khi kiểm tra citation lại để giảm quota; lỗi quota không tự retry. Citation hợp lệ chỉ chứng minh AI đang tham chiếu evidence được cấp, không chứng minh tuyệt đối mọi suy luận của mô hình. Không dán token GitHub, mật khẩu, private key hay dữ liệu khách hàng vào chat. AI đưa gợi ý; developer phải review và test lại trước khi sửa code.

Bộ lọc không thể xác định mọi chuỗi bí mật hoặc dữ liệu nội bộ. Không bật chế độ chi tiết cho dữ liệu mật khi chưa có phương án bảo vệ phù hợp. Chức năng xem trước và khóa chính sách hiện dùng bộ nhớ của một tiến trình, vì vậy bản demo chạy một tiến trình; triển khai nhiều tiến trình cần cơ chế lưu và đồng bộ dùng chung.

## 6. Báo cáo

Mở **Báo cáo** để xem Code Scan mới nhất cùng với DAST mới nhất của từng profile (Baseline và Active nếu có). Các biểu đồ hỗ trợ đọc nhanh theo mức độ, trạng thái và công cụ. Bảng **Lịch sử lượt quét** hiển thị từng lượt thật, tách rõ `Code Scan`, `DAST · BASELINE`, `DAST · ACTIVE`, số rủi ro nhóm và evidence thô; không suy diễn các luồng độc lập thành một biểu đồ xu hướng duy nhất. Nếu cần báo cáo riêng cho code vừa push, dùng **Báo cáo lượt này** tại chính lượt quét phần thay đổi; file xuất sẽ giữ đúng phạm vi đó.

Bấm **Tải báo cáo** rồi chọn **PDF**, **Markdown (.md)** hoặc **Word (.docx)**.

## 7. Quản lý lịch sử lượt quét

Trong **Chi tiết lượt quét** hoặc bảng lịch sử, hệ thống có ba thao tác khác nhau. Chỉ Owner được xóa lịch sử; Member có thể yêu cầu dừng hoặc hủy theo quyền của project.

| Thao tác | Dữ liệu được giữ | Ảnh hưởng đến dashboard, so sánh và DAST sau đó |
|---|---|---|
| **Dừng** | Giữ dữ liệu công cụ đã hoàn thành trước thời điểm dừng. Lượt có thể ở trạng thái `stopped`. | Không dùng lượt thiếu kết quả để kết luận finding cũ đã hết. Nếu có evidence hợp lệ, lịch sử vẫn xem được như một lượt chưa hoàn tất. |
| **Hủy** | Giữ một dòng lịch sử kiểm toán, nhưng finding và kết quả đang chờ của lượt bị loại bỏ. | Không đưa vào dashboard, báo cáo, đối chiếu hay endpoint inventory. |
| **Xóa một lượt** | Xóa vĩnh viễn lượt quét, finding và trạng thái tool phụ thuộc lượt đó. | Dashboard và so sánh tự dùng các lượt tương thích còn lại. Endpoint inventory được dựng lại từ lịch sử còn lại: URL/route chỉ có ở lượt đã xóa sẽ không được dùng làm seed DAST nữa. |
| **Xóa toàn bộ lịch sử** | Xóa tất cả lượt quét và finding của project. | Xóa cả endpoint inventory dẫn đường vì không còn evidence scan để tái tạo. Lượt quét mới bắt đầu một lịch sử so sánh mới. |

Khi xóa lượt Full Code Scan mới nhất, route tĩnh dẫn đường DAST sẽ quay về Full Code Scan còn lại gần nhất cùng repository generation; nếu không còn lượt phù hợp thì không dùng route code cũ. Khi xóa lượt DAST, chỉ dữ liệu khám phá của các lượt DAST còn lại có cùng target hiện tại mới được giữ làm seed. Token, cookie, query, header và request body không nằm trong inventory này.

So sánh finding luôn được tính lại từ dữ liệu còn tồn tại: Code Scan chỉ so Full Scan cùng repository generation; DAST chỉ so lượt cùng profile và cấu hình target tương thích. Nếu xóa làm còn dưới hai lượt phù hợp, giao diện hiển thị chưa có lượt để đối chiếu. DAST không thấy lại alert không tự chứng minh finding đã được sửa.

Số thứ tự `Run #` là nhãn hiển thị theo từng project, khác ID database. Khi xóa `Run #2`, lượt mới có thể dùng lại nhãn `#2`; finding, audit log và các liên kết nội bộ vẫn dùng ID riêng nên không bị gán nhầm sang lượt mới.

## 8. Checklist trước khi bấm quét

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
- [ ] Chỉ sử dụng tài khoản kiểm thử trong Active trên môi trường đã được cấp quyền.

## Xem kết quả và theo dõi tác vụ

Ở lịch sử, mở số lượt để xem **Tổng quan**. **Finding** cho phép lọc và chuyển trang. **Chi tiết kỹ thuật** chứa dữ liệu từng công cụ. Với DAST, phần khám phá, cảnh báo và bằng chứng Active được trình bày riêng. Với Code Scan, phạm vi của lượt quét thay đổi có thể hẹp hơn lượt toàn bộ.

Khi DAST đã sẵn sàng, bấm **Bắt đầu quét DAST**. Đồng hồ bắt đầu khi tiến trình nhận việc. Thời gian chờ trong hàng đợi được tính riêng. Các lượt cũ vẫn hiển thị mốc dừng đã lưu nếu có.

Khi tác vụ dừng sớm, chỉ dữ liệu đã nhận được mới có thể hiển thị. Kết quả một phần không đủ để xác minh khắc phục. Nếu hệ thống chưa xác nhận công cụ đã dừng, hãy kiểm tra trạng thái tiến trình trước khi chạy lại.

**Dừng** giữ những phát hiện có bằng chứng hợp lệ đã nhận. **Hủy** bỏ kết quả đang xử lý và giữ lại lượt trong lịch sử. Khi hết thời gian chờ của công cụ, SentriAI chỉ tiếp nhận báo cáo đã ghi hợp lệ nếu xác nhận được tiến trình đã dừng và lượt quét không đòi hỏi xác minh phiên đăng nhập cuối lượt. Báo cáo lỗi hoặc thiếu không được tính là kết quả sạch.

Nếu một lượt dở dang ghi nhận lại cùng phát hiện trong cùng ngữ cảnh, kết quả sạch cũ không còn đủ để xác minh. Người phụ trách sửa mã và thực hiện lượt kiểm tra phù hợp trước khi Owner xác minh.
