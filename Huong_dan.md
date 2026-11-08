
> **Đề tài:** Xây dựng trợ lý AI hỗ trợ phân tích và khắc phục lỗ hổng bảo mật phần mềm.
>
> **Tên hệ thống:** SentriAI — Trợ lý AI hỗ trợ phân tích và khắc phục lỗ hổng bảo mật, tích hợp quét SAST, SCA, DAST.

## 1. Phần có thể trình bày 

Hiện nay nhiều nhóm phát triển chỉ phát hiện lỗi bảo mật ở giai đoạn cuối, hoặc phải xem kết quả từ nhiều công cụ rời rạc. SentriAI giải quyết phần này bằng cách cho người dùng tạo project từ Git repository, chạy các công cụ quét bảo mật trong cùng một pipeline, tập hợp kết quả vào Dashboard, theo dõi lịch sử scan và phân quyền thành viên theo team.

Hệ thống hiện kết hợp:

- **SAST:** Bandit và Semgrep để kiểm tra lỗi trong source code.
- **SCA:** OSV-Scanner để phát hiện dependency có CVE/lỗ hổng đã biết.
- **DAST:** OWASP ZAP để quét ứng dụng đang chạy, hỗ trợ cả localhost và URL staging/Render.
- **Workflow:** lịch sử scan, trạng thái từng tool, so sánh finding giữa các lần scan, phân quyền Owner/Member/Viewer và thông báo nội bộ.

Điểm hướng tới của đề tài là không chỉ “báo lỗi”, mà cung cấp ngữ cảnh như file, dòng code, URL bị ảnh hưởng, mức độ rủi ro và sau đó dùng LLM để giải thích nguyên nhân, đề xuất cách sửa và hỗ trợ hội thoại với developer.

## 2. Vấn đề và mục tiêu nghiên cứu

### Vấn đề

1. Kết quả SAST, dependency scan và DAST thường nằm ở các công cụ khác nhau.
2. Developer mất thời gian triage: lỗi nào quan trọng, nằm ở đâu, có phải false positive hay không, sửa thế nào.
3. DAST cần được kiểm soát vì Active Scan có thể gửi payload và gây tác động lên target.
4. LLM có khả năng giải thích code nhưng không nên tự động được tin như một “máy sửa lỗi”; cần giữ evidence từ scanner và người dùng phê duyệt.

### Mục tiêu

- Xây dựng dashboard tập trung kết quả bảo mật cho một team.
- Quét được repository thật và ứng dụng web đang chạy.
- Chuẩn hóa finding từ nhiều tool về một cấu trúc chung.
- Hỗ trợ lifecycle: new / in progress / fixed / ignored.
- Tạo nền tảng dữ liệu an toàn để tích hợp LLM phân tích và gợi ý remediation.

## 3. Những phần đã hoàn thành

| Nhóm chức năng | Trạng thái hiện tại |
|---|---|
| Đăng ký, đăng nhập | Có đăng ký, OTP xác nhận email, quên/đặt lại mật khẩu bằng OTP. |
| Team & RBAC | Có Owner / Member / Viewer; Owner thêm, đổi quyền, xóa thành viên hoặc chuyển Owner. Member chỉ nhận xử lý finding; Owner xác nhận fixed/ignored. Có audit log cho thay đổi team/project/DAST. |
| Project | Tạo project, chọn/tạo team, cấu hình repository và chuyển giữa các project. |
| SAST | Clone Git repository tạm thời, chạy Bandit và Semgrep, lưu file/dòng/rule/snippet. |
| SCA | Chạy OSV-Scanner trên dependency/lockfile và quy đổi mức độ theo CVSS. |
| Code Scan (SAST/SCA) | Nút Quét ngay chỉ chạy Bandit, Semgrep, OSV-Scanner; finding và diff được cập nhật theo các lần Code Scan. |
| DAST Baseline | ZAP passive scan trên localhost hoặc URL staging/Render, chạy bằng nút Quét DAST riêng; finding/lịch sử không gộp với Code Scan. Hỗ trợ form-login POST bằng test account qua ZAP Context tạm thời. |
| DAST Active | ZAP Full Scan + Ajax Spider, chỉ Owner cấu hình và chạy riêng; bắt buộc xác nhận quyền quét và xác nhận việc gửi payload. Có giới hạn thời gian để tránh job chạy vô hạn. |
| Background job | Local dùng thread nền; production có thể bật Celery + Redis qua cấu hình môi trường. Dashboard hiển thị queued/running/completed/partial/failed và trạng thái từng tool. |
| Báo cáo | Có trang báo cáo theo project: severity, trạng thái xử lý, finding theo tool, lịch sử tối đa 8 lượt quét thực tế và xuất PDF/Markdown. |
| Quản lý kết quả | Lưu lịch sử, xóa một lần quét/xóa lịch sử, hiển thị theo giờ Việt Nam, tránh dùng scan lỗi để kết luận lỗi cũ đã fix. |
| Thông báo | Thông báo nội bộ theo project khi giao finding; không gửi dữ liệu scan ra nền tảng bên thứ ba. |
| LLM / Gemini | Owner/Member có thể xem guidance xác định từ scanner, yêu cầu Gemini phân tích từng finding và chat theo project; Gemini bị giới hạn vào evidence do hệ thống tạo, phải trích dẫn nguồn E1–E3 và UI hiển thị nguồn đã cấp/citation hợp lệ. |

## 4. Kiến trúc hiện tại

```text
Người dùng / Team
       │
       ▼
 Flask Dashboard + Flask-Login + RBAC
       │
       ├── Project / Repository ── Git clone tạm thời
       │                              │
       │                              ├── Bandit + Semgrep  (SAST)
       │                              ├── OSV-Scanner       (SCA)
       │                              └── OWASP ZAP Docker  (DAST)
       │                                         │
       ▼                                         ▼
 SQLite: ScanRun, ScanToolRun, Finding, lịch sử trạng thái
       │
       ├── Dashboard / detail file-dòng-code / severity
       ├── Báo cáo Markdown/PDF + lịch sử lượt quét
       ├── Thông báo nội bộ theo project
       └── Gemini: giải thích finding, đề xuất fix, chat assistant
```

### Luồng một lần scan

1. Owner hoặc Member nhấn **Quét ngay**.
2. SentriAI tạo `ScanRun` trạng thái `queued`, trả giao diện ngay và chạy worker nền.
3. Code Scan worker clone repo rồi chạy Bandit, Semgrep, OSV-Scanner; DAST worker chỉ dùng target URL và chạy ZAP, không phụ thuộc clone repository.
4. Mỗi tool có `ScanToolRun` riêng: `running`, `completed` hoặc `failed`.
5. Finding được chuẩn hóa và lưu với fingerprint ổn định để so sánh lần scan tiếp theo.
6. Nếu một tool lỗi, toàn scan là `partial`/`failed`, không được dùng làm mốc để nói finding cũ đã được sửa.

## 5. DAST: điểm cần nhấn mạnh khi báo cáo

SentriAI quét **URL của ứng dụng đang chạy**, không quét URL GitHub. Có hai profile:

| Profile | Mục đích | Khi dùng |
|---|---|---|
| Baseline / Passive | Quan sát header, cookie, response, JavaScript và lỗi cấu hình; ít tác động. | Demo nhanh, Render/staging. |
| Active / Authorized | Spider và gửi payload kiểm thử để tìm thêm XSS, SQLi… | Chỉ Juice Shop, môi trường lab hoặc target đã được ủy quyền. |

- `localhost` được đổi thành `host.docker.internal` để ZAP trong Docker quét được ứng dụng đang chạy trên Windows.
- OWASP Juice Shop là ứng dụng được cố ý tạo lỗ hổng, phù hợp để kiểm thử scanner và frontend JavaScript/REST API. Không dùng Active Scan lên website bất kỳ. [OWASP Juice Shop](https://devguide.owasp.org/en/07-training-education/01-vulnerable-apps/01-juice-shop/)
- ZAP dùng mức rủi ro cao nhất là **High**. SentriAI không tự đổi High thành Critical để tránh làm sai kết quả scanner.

### 5.1 Phạm vi đề tài cần trình bày

> “SentriAI tập trung phát hiện và hỗ trợ khắc phục các lỗ hổng phổ biến có thể quan sát từ source code, dependency và ứng dụng web đang chạy; không cam kết phát hiện toàn bộ lỗ hổng bảo mật.”

| Trọng tâm | Phạm vi cụ thể |
|---|---|
| Mạnh nhất | Python web project: Bandit + Semgrep + OSV-Scanner; Flask/FastAPI/Django. |
| Mạnh | JavaScript/TypeScript web project: Semgrep + OSV-Scanner; Node.js/Express/React/Vue. |
| Mở rộng/best-effort | Java, Go, PHP, Ruby, C#, C/C++, Rust, Kotlin và IaC theo rule Semgrep có sẵn; chưa có bộ đánh giá riêng từng ngôn ngữ. |
| DAST | Mọi web app/API có URL HTTP/HTTPS, không phụ thuộc backend viết bằng ngôn ngữ nào. |

Nhóm lỗi trong phạm vi: code injection pattern, hardcoded secret, API/hàm nguy hiểm, weak cryptography, insecure deserialization, path traversal pattern, framework configuration không an toàn; dependency có CVE/advisory; và web misconfiguration như header/cookie/CORS. Active DAST có thể phát hiện thêm một số alert XSS/SQLi/path traversal nếu target được cấp quyền.

Ngoài phạm vi: zero-day, mọi biến thể CVE, pentest thủ công hoàn chỉnh, lỗi logic nghiệp vụ/phân quyền phức tạp, mobile native, desktop, firmware và cloud/network chuyên sâu. DAST có test account nhưng không cam kết tự động hóa OAuth/SSO, CAPTCHA, MFA/OTP, đăng nhập nhiều bước hoặc duy trì phiên trên mọi ứng dụng.

## 6. Kịch bản demo nên dùng với giảng viên

### Chuẩn bị trước khi vào báo cáo

1. Mở Docker Desktop, chạy Juice Shop ở `http://localhost:3000`.
2. Chạy Active DAST trước buổi báo cáo một lần và chờ hoàn tất để giữ sẵn finding High trong lịch sử.
3. Chuẩn bị một repository có dependency cũ hoặc code mẫu có lỗi để SAST/SCA có finding rõ ràng.
4. Không để GitHub token, SMTP password hoặc Gemini API key xuất hiện trên màn hình.

### Demo trực tiếp (5–7 phút)

1. **Mở Dashboard:** giới thiệu project, số finding theo severity và project switcher.
2. **Mở Team & phân quyền:** giải thích Owner cấu hình/thêm-xóa thành viên/xác nhận finding; Member chạy scan và nhận xử lý; Viewer chỉ xem.
3. **Mở một finding:** chỉ file, dòng code, rule/tool, code snippet và lịch sử trạng thái.
4. **Mở DAST configuration:** cho thấy target `http://localhost:3000`, Baseline và Active Authorized, cùng hai lớp xác nhận an toàn.
5. **Bấm Quét ngay:** cho thấy trang không bị treo; trạng thái Background Scan và các tool tự cập nhật mỗi 5 giây.
6. **Mở lịch sử Active Scan đã hoàn tất:** trình bày finding `zap` mức High/Medium và URL ảnh hưởng.
7. **Kết luận:** scanner tạo evidence; Gemini diễn giải evidence và đề xuất fix, không thay scanner làm quyết định duy nhất.

### Câu nói ngắn khi demo Active DAST

> “Active Scan có thể gửi payload kiểm thử nên em chỉ chạy trên OWASP Juice Shop ở localhost. Với hệ thống thật hoặc Render, mặc định em dùng Baseline scan và chỉ bật Active khi có quyền kiểm thử rõ ràng.”

## 7. Điểm mới/giá trị của đề tài

SentriAI không cố tự phát minh lại Bandit, Semgrep hay ZAP. Giá trị của đề tài nằm ở lớp **điều phối và trợ lý cho developer**:

- Gom SAST + SCA + DAST vào một luồng thống nhất.
- Biến output rời rạc thành finding có severity, vị trí, raw evidence, snippet, lịch sử và trạng thái.
- Đưa scan dài vào background để người dùng không phải chờ ở trình duyệt.
- Gắn kiểm soát quyền và consent vào DAST Active.
- Gemini nhận ngữ cảnh tối thiểu: rule, file, dòng, code snippet/evidence được rút gọn; thay vì gửi toàn bộ repository không kiểm soát.

## 8. Hạn chế cần nói thẳng và kế hoạch hoàn thiện

| Hạn chế hiện tại | Hướng hoàn thiện |
|---|---|
| Celery/Redis cần được vận hành riêng khi deploy; thread vẫn là mặc định cho local demo. | Cấu hình `SCAN_WORKER_MODE=celery`, Redis và chạy Celery worker; giai đoạn sau thêm cancel/retry thực sự. |
| Authenticated DAST tự nhận diện Form POST, API JSON/JWT/OAuth token hoặc browser-login từ bằng chứng cùng phạm vi, nhưng OAuth/SSO hoàn chỉnh, CAPTCHA, MFA và luồng nhiều bước chưa có; verify thành công không chứng minh phiên sống suốt lượt quét. | Mở rộng automation plan riêng theo project: dấu hiệu login thành công, route allowlist và test account riêng. Không dùng tài khoản production. |
| Gemini phụ thuộc API key, phản hồi có thể sai hoặc thiếu ngữ cảnh. | Đã dùng grounded prompt, evidence snapshot, kiểm tra citation, redaction trước khi gửi và cache theo evidence; developer vẫn review và quét/test lại sau sửa. |
| CSRF token, rate limit in-memory và audit log đã có; rate limit cần Redis khi chạy nhiều web instance. | Dùng Flask-Limiter/Redis, CSP và audit log mở rộng cho mọi loại hành động. |
| SQLite phù hợp demo/local. | Chuyển PostgreSQL khi deploy multi-user. |
| Citation hợp lệ không tự chứng minh mọi suy luận của LLM đều đúng. | Bổ sung mapping rule → CWE/OWASP/NVD và có thể test lại fix bằng scanner/test suite khi cần chứng minh remediation. |

## 9. Dự án và nghiên cứu liên quan

### Dự án/công cụ tham khảo

1. **OWASP ZAP:** công cụ quét bảo mật web mã nguồn mở, có Baseline và Full/Active Scan qua Docker. SentriAI dùng ZAP như DAST engine và bổ sung RBAC, lịch sử scan, pipeline chung. [ZAP Documentation](https://www.zaproxy.org/docs/) · [ZAP Full Scan](https://www.zaproxy.org/docs/docker/full-scan/)
2. **OWASP Juice Shop:** web app cố ý có lỗ hổng để đào tạo và đánh giá scanner; dùng làm testbed DAST được kiểm soát. [OWASP Juice Shop](https://devguide.owasp.org/en/07-training-education/01-vulnerable-apps/01-juice-shop/)
3. **Semgrep:** static analysis theo rule, phù hợp phát hiện pattern bảo mật sớm trên source code. SentriAI dùng Semgrep Community CLI làm một SAST engine. [Semgrep Community Edition](https://semgrep.dev/products/community-edition/)
4. **Google OSV / OSV-Scanner:** cơ sở dữ liệu và scanner cho lỗ hổng dependency, lockfile, SBOM và source tree. SentriAI dùng để bổ sung SCA. [OSV FAQ](https://google.github.io/osv.dev/faq/) · [OSV-Scanner source scan](https://github.com/google/osv-scanner/blob/main/docs/scan-source.md)
5. **GitHub CodeQL:** ví dụ chuẩn về code scanning tích hợp workflow/alert trong nền tảng phát triển. SentriAI có phạm vi nhỏ hơn nhưng kết hợp thêm DAST, SCA, team workspace và định hướng LLM remediation. [GitHub CodeQL](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning)

### Nghiên cứu trong nước

1. **Lê Trần Gia Lạc, Nguyễn Cao Cường, Ngô Đức Hoàng Sơn, Phạm Văn Hậu & Phan Thế Duy (2024)** — *An Empirical Study on the Impact of Graph Representations for Code Vulnerability Detection Using Graph Learning*, MAPR 2024, IEEE. Bài nghiên cứu của nhóm tác giả thuộc UIT so sánh các biểu diễn đồ thị mã nguồn như AST, CFG, DFG, PDG và CPG cho bài toán phát hiện lỗ hổng. Điểm liên hệ với SentriAI: AI cần được cấp đúng ngữ cảnh mã nguồn và quan hệ dữ liệu/control flow, không nên chỉ xem code như văn bản thuần túy. [DOI](https://doi.org/10.1109/MAPR63514.2024.10660979) · [Thông tin từ UIT](https://www.uit.edu.vn/bai-viet/chuc-mung-sinh-vien-lop-toan-thong-tin-khoa-2022-co-bai-bao-khoa-hoc-duoc-dang-tai-hoi-nghi-quoc-te-mapr-2024)
2. **Nguyễn Cao Cường (2024)** — đề tài NCKH sinh viên: *Phân tích mã nguồn có thông tin ngữ nghĩa cho phát hiện lỗ hổng bảo mật mã nguồn phần mềm bằng phương pháp tích hợp mô hình ngôn ngữ tiền huấn luyện với học đồ thị*, UIT. Đây là **đề tài NCKH trong nước, không phải bài báo đã xác minh xuất bản**; có thể dùng để cho thấy hướng kết hợp mô hình ngôn ngữ và graph learning đang được nghiên cứu tại Việt Nam. [Kết quả NCKH-SV UIT](https://khcn.uit.edu.vn/sites/default/files/k01.nckh-sv-xetduyet-oct2024-dot2_-_kq.pdf)
3. **Cục An toàn thông tin (2022)** — *Khung phát triển phần mềm an toàn, phiên bản 1.0.* Đây không phải bài báo nghiên cứu nhưng là tài liệu bối cảnh trong nước hữu ích để giải thích tính ứng dụng: phát hiện và khắc phục lỗ hổng cần được đặt trong quy trình phát triển phần mềm, thay vì chỉ quét khi đã phát hành. [Văn bản giới thiệu khung](https://thuvienphapluat.vn/cong-van/Cong-nghe-thong-tin/Cong-van-166-CATTT-ATHTTT-2022-khung-phat-trien-phan-mem-an-toan-phien-ban-1-515757.aspx)

### Nghiên cứu quốc tế

1. **Zhou, Cao, Sun & Lo (2024)** — *Large Language Model for Vulnerability Detection and Repair: Literature Review and the Road Ahead.* Tổng quan có hệ thống về việc dùng LLM cho phát hiện và sửa lỗ hổng; phù hợp để lý giải vì sao đề tài chọn hướng AI hỗ trợ developer. [arXiv](https://arxiv.org/abs/2404.02525)
2. **Zhou, Zhang & Lo (2024)** — *Large Language Model for Vulnerability Detection: Emerging Results and Future Directions.* Nghiên cứu so sánh hiệu quả LLM trong vulnerability detection, nhấn mạnh tiềm năng nhưng cũng cần đánh giá cẩn trọng. [arXiv](https://arxiv.org/abs/2401.15468)
3. **Zibaeirad & Vieira (2024)** — *VulnLLMEval: A Framework for Evaluating Large Language Models in Software Vulnerability Detection and Patching.* Đưa ra benchmark đánh giá LLM trên lỗ hổng thực tế và chỉ ra LLM có thể đơn giản hóa patch quá mức. Đây là cơ sở để SentriAI giữ human review thay vì tự động áp dụng bản vá. [arXiv](https://arxiv.org/abs/2409.10756)
4. **Mathews et al. (2024)** — *LLbezpeky: Leveraging Large Language Models for Vulnerability Detection.* Minh họa workflow AI hỗ trợ nhận diện và xử lý lỗ hổng, đồng thời nêu thách thức false positive/false negative. [arXiv](https://arxiv.org/abs/2401.01269)

## 10. Câu hỏi giảng viên có thể hỏi

### “AI nằm ở đâu nếu hiện tại em đã dùng scanner?”

Scanner là lớp tạo evidence có tính xác định: rule, CVE, URL, file và dòng code. AI là lớp hỗ trợ triage/remediation: diễn giải theo ngữ cảnh, đề xuất fix, sinh checklist test lại và hỗ trợ hỏi đáp. AI không thay scanner và không tự merge code.

### “Tại sao cần cả SAST, SCA và DAST?”

Ba lớp có điểm mù khác nhau: SAST nhìn code; SCA nhìn dependency/CVE đã biết; DAST nhìn ứng dụng lúc chạy và cấu hình HTTP. Kết hợp chúng giúp coverage tốt hơn một tool đơn lẻ.

### “Active Scan có an toàn không?”

Không luôn an toàn. Nó có thể gửi payload và làm thay đổi dữ liệu/ảnh hưởng hiệu năng. Vì vậy hệ thống chỉ cho Owner cấu hình, bắt buộc xác nhận quyền quét và xác nhận riêng về tác động. Demo chỉ dùng Juice Shop localhost.

### “Điểm khác biệt với GitHub CodeQL/Semgrep/ZAP là gì?”

Đó là các security engine. SentriAI là lớp orchestration/assistant cho nhóm học tập hoặc team nhỏ: gom nhiều engine, quản lý project/team, lịch sử, background scan, DAST consent và định hướng AI remediation trong cùng một giao diện.

## 11. Dự án tham khảo tương đồng 

| Dự án | Phần tương đồng với SentriAI | Điều có thể tham khảo |
|---|---|---|
| **OWASP DefectDojo** | Gom finding từ nhiều tool, triage, deduplicate, metrics, báo cáo, phân quyền và tích hợp CI/CD. | Đây là nguồn gần nhất cho phần quản lý vòng đời finding. DefectDojo ở quy mô doanh nghiệp và import được rất nhiều scanner; SentriAI nhỏ gọn hơn, tự chạy pipeline Bandit/Semgrep/OSV/ZAP và hướng tới AI giải thích cho developer. [Tài liệu chính thức](https://docs.defectdojo.com/) |
| **GitLab Application Security** | Kết hợp SAST, dependency scanning, DAST, pipeline và vulnerability dashboard. | Tham khảo cách gắn security scan vào project/CI pipeline, lưu report và hiển thị security posture. SentriAI độc lập với GitLab, dùng Git repository + Dashboard Flask cho nhóm nhỏ/demo. [GitLab Detect](https://docs.gitlab.com/user/application_security/detect/) · [GitLab DAST](https://docs.gitlab.com/user/application_security/dast/) |
| **OWASP secureCodeBox** | Điều phối nhiều security scanner và tự động hóa continuous scan. | secureCodeBox chạy Kubernetes jobs ở quy mô lớn. SentriAI hiện dùng background thread để phù hợp local; tương lai thay bằng Celery/RQ + Redis là hướng gần với kiến trúc này. [OWASP secureCodeBox](https://owasp.org/www-project-securecodebox/) |
| **OWASP Dependency-Track** | Quản lý rủi ro dependency/SBOM và vulnerability của component. | SentriAI hiện dùng OSV-Scanner trực tiếp trên repository/lockfile. Đây là nguồn cho bước nâng cấp: import CycloneDX/SPDX SBOM, policy và theo dõi dependency lifecycle. [OWASP Developer Guide](https://owasp.org/www-project-developer-guide/assets/exports/OWASP_Developer_Guide.pdf) |
| **OWASP Juice Shop** | Không phải nền tảng quản lý lỗ hổng, mà là ứng dụng cố ý có lỗi để kiểm thử DAST. | Dùng làm testbed có kiểm soát cho ZAP Active Scan; không quét website công khai khi chưa có quyền. [OWASP Juice Shop](https://devguide.owasp.org/en/07-training-education/01-vulnerable-apps/01-juice-shop/) |

> **Cách trình bày:** “SentriAI tham khảo mô hình quản lý finding của DefectDojo, pipeline security của GitLab và orchestration scanner của secureCodeBox. Em thu nhỏ phạm vi để làm chắc luồng end-to-end và bổ sung định hướng AI hỗ trợ developer đọc, ưu tiên và sửa finding.”

## 12. Nguồn các công cụ và tiêu chí chấm mức độ lỗi

### 12.1. Nguồn công cụ quốc tế

| Công cụ trong SentriAI | Nguồn/chủ quản | Vai trò trong dự án | Tài liệu tham khảo |
|---|---|---|---|
| **Bandit** | Open-source Python security linter | SAST cho mã Python | [Bandit Documentation](https://bandit.readthedocs.io/en/latest/man/bandit.html) |
| **Semgrep Community Edition** | Semgrep | SAST theo rule, hỗ trợ nhiều ngôn ngữ | [Semgrep CE](https://semgrep.dev/products/community-edition/) |
| **OSV-Scanner** | Google OSV / OpenSSF OSV Schema | SCA: đối chiếu dependency/lockfile với advisory đã biết | [OSV Introduction](https://google.github.io/osv.dev/) · [OSV-Scanner output](https://google.github.io/osv-scanner-v1/output/) |
| **OWASP ZAP** | OWASP / cộng đồng ZAP | DAST cho ứng dụng web đang chạy | [ZAP Alerts](https://www.zaproxy.org/docs/desktop/start/features/alerts/) · [ZAP Full Scan](https://www.zaproxy.org/docs/docker/full-scan/) |
| **CVSS v3.1** | FIRST | Chuẩn điểm số severity 0.0–10.0, dùng cho CVE của dependency | [FIRST CVSS v3.1](https://www.first.org/cvss/v3-1/specification-document) |

### 12.2. Nguồn trong nước liên quan đến việc áp dụng

Các scanner trên là công cụ mã nguồn mở/quốc tế; SentriAI không sử dụng một scanner có xuất xứ Việt Nam. Tuy nhiên, phần áp dụng tại Việt Nam có thể tham khảo:

1. **Cục An toàn thông tin (2022), Khung phát triển phần mềm an toàn v1.0:** định hướng phát hiện và khắc phục lỗ hổng ngay trong quá trình phát triển phần mềm. [Nguồn tham khảo](https://thuvienphapluat.vn/cong-van/Cong-nghe-thong-tin/Cong-van-166-CATTT-ATHTTT-2022-khung-phat-trien-phan-mem-an-toan-phien-ban-1-515757.aspx)
2. **Lê Trần Gia Lạc và cộng sự, UIT, MAPR 2024:** nghiên cứu graph representation cho phát hiện lỗ hổng mã nguồn; là nguồn trong nước gần với hướng AI/code vulnerability detection của đề tài. [DOI](https://doi.org/10.1109/MAPR63514.2024.10660979)

### 12.3. SentriAI đang quy đổi severity như thế nào

SentriAI **không để LLM tự chấm mức độ lỗi**. Hệ thống lấy severity từ security engine, rồi quy đổi về một thang chung `low / medium / high / critical` để hiển thị và so sánh giữa các tool.

| Nguồn finding | Dữ liệu đầu vào để chấm | Quy tắc đang dùng trong SentriAI | Ý nghĩa cần trình bày |
|---|---|---|---|
| **Bandit** | `issue_severity` và `issue_confidence` do rule Bandit trả về | LOW → Low; MEDIUM → Medium; HIGH → High | Severity là mức tác hại tiềm năng của pattern code; confidence là độ tin cậy finding là đúng. Bản hiện tại hiển thị severity, chưa dùng confidence để hạ/nâng điểm. |
| **Semgrep** | `extra.severity` trong rule | ERROR → High; WARNING → Medium; INFO → Low | Mức độ do tác giả rule định nghĩa theo loại pattern; không phải CVSS. Khi dùng thực tế cần review rule và false positive. |
| **OSV-Scanner** | CVSS score trong advisory/CVE của package phiên bản đang dùng | 9.0–10.0 → Critical; 7.0–8.9 → High; 4.0–6.9 → Medium; dưới 4.0 → Low | Đây là cách quy đổi theo thang CVSS v3.1 chuẩn: Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0. |
| **OWASP ZAP** | `riskcode` của alert, sinh từ passive/active rule | 3 → High; 2 → Medium; 1 → Low; 0 → Informational (không phải finding Low) | ZAP chỉ có Informational, Low, Medium, High; không có Critical. Bản hiện tại lấy risk của ZAP, chưa dùng confidence để thay đổi severity. |

Nguồn để đối chiếu khi trình bày: [Bandit JSON formatter](https://bandit.readthedocs.io/en/latest/formatters/json.html) nêu `issue_severity` và `issue_confidence`; [Semgrep rule syntax](https://semgrep.dev/docs/writing-rules/rule-syntax) nêu trường `severity`; [OSV-Scanner output](https://google.github.io/osv-scanner/output/) và [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document) là căn cứ cho điểm CVSS; [ZAP Alerts](https://www.zaproxy.org/docs/desktop/ui/alerts/) mô tả risk/confidence alert. SentriAI chỉ quy đổi, lưu raw output và tái tính kiểm tra trước khi tổng hợp; không để HTML hay LLM tự bịa severity.

### 12.4. Tiêu chí thật sự tạo nên một lỗi “nguy hiểm”

- **Khả năng khai thác:** có thể tấn công từ mạng không, cần quyền đăng nhập không, có cần thao tác đặc biệt không.
- **Tác động CIA:** mức ảnh hưởng tới *Confidentiality* (lộ dữ liệu), *Integrity* (sửa/xóa dữ liệu) và *Availability* (gián đoạn dịch vụ).
- **Phạm vi ảnh hưởng:** một file, một tài khoản, toàn bộ hệ thống hay hệ thống khác.
- **Bằng chứng:** scanner có URL, request/response, payload, file, dòng code hoặc CVE/version cụ thể hay chỉ là pattern nghi ngờ.
- **Ngữ cảnh tổ chức:** ứng dụng có public Internet không, dữ liệu có nhạy cảm không, có biện pháp giảm thiểu không.

> **Lưu ý khi báo cáo:** CVSS chủ yếu đo **severity nội tại**, không phải toàn bộ “risk” của tổ chức. Để ưu tiên xử lý thật, cần kết hợp CVSS/severity của tool với exposure, asset quan trọng, confidence và khả năng khai thác. [FIRST CVSS User Guide](https://www.first.org/cvss/v3-1/user-guide)

### 12.5. Câu trả lời ngắn khi giảng viên hỏi

> “Hệ thống không tự đoán lỗi High hay Critical. Với code, SentriAI dùng severity do Bandit/Semgrep rule trả về; với dependency, em dùng CVSS của advisory qua OSV; với ứng dụng đang chạy, em dùng risk level do OWASP ZAP trả về. Sau đó em chuẩn hóa về một thang chung để quản lý trên Dashboard. AI sau này chỉ giải thích và đề xuất sửa, không tự thay đổi severity của scanner.”

---

## Kết luận 

**SentriAI là nền tảng DevSecOps tập trung kết quả SAST, SCA và DAST, đồng thời xây nền dữ liệu có kiểm soát để trợ lý AI giúp developer hiểu và khắc phục lỗ hổng thay vì chỉ nhận một danh sách cảnh báo.**
