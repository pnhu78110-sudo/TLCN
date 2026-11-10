# SentriAI — Project Context & 3-Month Development Plan

> **Mục đích của tài liệu này:** Đây là nguồn bối cảnh chính cho mọi AI hoặc thành viên phát triển dự án. Đọc tài liệu này trước khi đề xuất, sửa mã hay mở rộng chức năng. Không ghi token, mật khẩu, chat ID, webhook secret hoặc dữ liệu nhạy cảm vào tài liệu, source code hay commit.

## 1. Tổng quan đề tài

**Tên hệ thống:** *SentriAI — Trợ lý AI hỗ trợ phân tích và khắc phục lỗ hổng bảo mật.*

SentriAI là ứng dụng web giúp một nhóm phát triển kết nối repository, quét bảo mật, theo dõi vòng đời các lỗ hổng, nhận cảnh báo và nhận giải thích/gợi ý sửa lỗi. Mục tiêu không phải xây dựng SIEM, GitHub hay một chatbot bảo mật tổng quát; mục tiêu là làm chắc một pipeline bảo mật mã nguồn có thể demo end-to-end.

**Thời gian thực hiện:** 3 tháng, toàn thời gian.

**Định hướng giá trị:**

1. Phát hiện lỗ hổng từ nhiều lớp: source code, dependency và ứng dụng đang chạy.
2. Giúp team xử lý finding thay vì chỉ hiển thị danh sách cảnh báo.
3. Có phân quyền, audit log và trạng thái vận hành đủ tin cậy để dùng trong demo/thí nghiệm.
4. Dùng LLM như trợ lý triage có kiểm soát, không thay thế scanner hoặc chuyên gia bảo mật.

## 2. Phạm vi kỹ thuật

| Nhóm | Công nghệ/phạm vi hiện tại |
|---|---|
| Backend | Python, Flask, SQLAlchemy |
| Database hiện tại | SQLite cho development/demo; thiết kế cần cho phép chuyển PostgreSQL khi deploy |
| Authentication | Flask-Login, password hash bằng Werkzeug |
| SAST | Bandit và Semgrep |
| SCA | OSV-Scanner cho dependency vulnerability |
| DAST | OWASP ZAP Baseline/passive mặc định; Active/Full Scan chỉ khi Owner xác nhận quyền và tác động |
| Source control integration | GitHub webhook có HMAC SHA-256; ghi nhận thay đổi rồi chờ người dùng xác nhận phạm vi quét |
| Notification | Thông báo nội bộ theo project |
| AI (Gemini, tùy chọn) | Giải thích và khắc phục nhanh/chi tiết có căn cứ evidence; redaction trước khi gửi, citation gate, quota-safe error và cache theo evidence |

## 3. Chức năng đã có

### 3.1 Tài khoản, phân quyền và truy cập dữ liệu

- Đăng nhập/đăng xuất.
- Role hiện có: `owner`, `member`, `viewer`.
- Kiểm tra quyền ở backend cho từng project; chặn truy cập finding thuộc project khác (IDOR/BOLA).
- Viewer chỉ xem; Owner/Member có thể chạy scan. Owner quản lý phân công, hạn giao việc, xác minh hoặc bỏ qua finding; Member chỉ nhận finding được giao, yêu cầu giao lại và gửi kết quả để xác minh.

### 3.2 Project, scan và finding

- Schema cho User, Team, TeamMember, Project, ScanRun, Finding và FindingStatusLog.
- Trang tổng quan: số lượng finding theo severity và lịch sử scan.
- Danh sách finding theo severity; trang chi tiết có code snippet, rule, tool, lịch sử trạng thái và phần giải thích AI nếu có.
- Workflow finding: `new` (chưa phân công) → `assigned` (chờ nhận việc) → `in_progress` → `pending_verification` → `fixed` (Owner đã xác minh). `fixed` bắt buộc có lượt quét mới hoàn tất, cùng phạm vi/cấu hình phù hợp và không còn evidence cùng fingerprint; nếu scanner vẫn thấy fingerprint, hệ thống trả về `in_progress`. Member có thể `decline` để trả về `new` hoặc `reassignment_requested`; Owner có thể yêu cầu bổ sung bằng chứng, giao lại, hoặc `ignored` kèm lý do.
- Tách hạn giao việc do Owner đặt (`assignment_due_at`) khỏi hạn SLA theo severity (`due_at`); giao lại không tự làm mới SLA.
- Có logic diff giữa hai scan gần nhất: finding `new`, `unchanged`, `fixed`.

### 3.3 Pipeline scanner

- Clone repository tạm thời rồi dọn dẹp sau scan.
- Chạy Bandit, Semgrep và OSV-Scanner.
- Chuẩn hoá finding từ các tool về cấu trúc chung: tool, severity, title, file path, line number, rule ID, raw output.
- Đọc code snippet quanh dòng bị cảnh báo.
- Có nút quét thủ công.
- GitHub webhook có xác thực `X-Hub-Signature-256`; nhận `push` ở nhánh mặc định, lưu danh sách file thêm/sửa/xóa và chờ Owner/Member chọn quét toàn commit hoặc chỉ phần thay đổi. Webhook không tự chạy Code Scan hay DAST.

### 3.4 Thông báo nội bộ

- Thông báo nội bộ cho các mốc cần hành động: giao/giao lại, nhận hoặc từ chối, yêu cầu giao lại, gửi xác minh và quyết định của Owner.
- Không gửi tên project hoặc dữ liệu finding sang nền tảng bên thứ ba.
- Lịch sử scan và trạng thái lỗi được xem trực tiếp trên Dashboard.

## 4. Các vấn đề kỹ thuật phải sửa trước khi mở rộng

Các mục trong phần này là nền tảng. Không nên thêm nhiều UI/feature mới trước khi xử lý chúng.

### P0 — Độ đúng và an toàn

1. **Fingerprint finding phải ổn định.**
   - Đã dùng fingerprint deterministic từ các trường scanner đã chuẩn hóa, không dùng Python `hash()`.
   - Khi evidence hoặc cấu hình scanner thay đổi, việc finding xuất hiện/không xuất hiện vẫn cần được đọc cùng trạng thái scan; không suy diễn “đã sửa” chỉ từ một lượt không thấy lại.

2. **Không được coi scanner lỗi là scan rỗng.**
   - Nếu Bandit/Semgrep/OSV-Scanner chưa cài, timeout hoặc trả lỗi, hệ thống hiện có thể trả list rỗng.
   - Điều này có thể làm diff báo sai mọi finding cũ đã `fixed`.
   - Cần thêm trạng thái `success`, `failed`, `partial` cho ScanRun và trạng thái riêng từng tool. Chỉ chạy diff/đánh dấu fixed khi scan đầy đủ, đáng tin cậy.

3. **Không để ScanRun thất bại thành dữ liệu hợp lệ.**
   - Nếu tool lỗi sau khi ScanRun được tạo, cần rollback/xoá run chưa hoàn tất hoặc đánh dấu `failed`, kèm lý do lỗi.

4. **Quản lý secrets.**
   - Không hardcode token, password, webhook secret hoặc API key.
   - Đưa `SECRET_KEY`, GitHub credential, LLM key vào environment variable hoặc secret manager.
   - Revoke/regenerate mọi token đã từng bị lộ trong console, source code hoặc chat.

5. **Production safety.**
   - Không chạy Flask với `debug=True` khi deploy.
   - `SECRET_KEY` phải ổn định qua restart, không sinh mới mỗi lần chạy.
   - Bổ sung CSRF protection cho toàn bộ form POST.
   - Cấu hình cookie secure/HttpOnly/SameSite phù hợp môi trường production.
   - Khi đặt sau Caddy/reverse proxy, chỉ tin `X-Forwarded-*` nếu đã khai báo đúng `SENTRIAI_TRUST_PROXY_HOPS`.

### P1 — Độ tin cậy vận hành

1. Code Scan chạy nền không nên chạy bằng daemon thread trong process web; dùng job queue/worker. Webhook chỉ ghi nhận thay đổi và chờ người dùng xác nhận.
2. Lưu và deduplicate `X-GitHub-Delivery` để tránh tạo yêu cầu xác nhận lặp khi GitHub redeliver webhook.
3. Quét đúng commit trong payload, không chỉ clone branch mới nhất vì push liên tiếp có thể gây lệch commit.
4. Mở rộng trung tâm thông báo nội bộ khi job scan hoàn tất, không phụ thuộc người dùng có mở overview hay không.
5. Thêm log có cấu trúc và trang theo dõi trạng thái job/tool scan.

## 5. Chức năng kế hoạch

### 5.1 Team, account và RBAC

Mục tiêu: biến dashboard một người dùng thành ứng dụng làm việc nhóm an toàn.

**Chức năng cần có:**

- Đăng ký tài khoản, đăng nhập, đăng xuất.
- Đổi mật khẩu; reset password qua email là mở rộng nếu còn thời gian.
- Owner tạo Team, project và mời thành viên qua invitation token có expiry.
- Trang Team: liệt kê thành viên, role, ngày tham gia; mời, đổi role, xoá thành viên.
- Phân quyền theo project, không chỉ theo team.
- Audit log: đăng nhập thất bại/thành công, mời thành viên, đổi role, thay đổi cấu hình project, chạy scan, đổi trạng thái finding.

**Role đề xuất:**

| Role | Quyền chính |
|---|---|
| Owner | Quản lý team, member, project, integration, policy và scan |
| Maintainer | Cấu hình scan, chạy scan, triage finding |
| Developer | Xem finding, cập nhật trạng thái và remediation note |
| Viewer | Chỉ xem dashboard, finding và report |

> Quyền push source code là quyền của GitHub. SentriAI chỉ quản lý quyền trong SentriAI. Nếu muốn đồng bộ quyền push GitHub, làm bằng GitHub App/API như một phần mở rộng riêng, không phải core scope.

### 5.2 Phạm vi lỗ hổng, ngôn ngữ và giới hạn

SentriAI **không đặt mục tiêu phát hiện toàn bộ lỗ hổng bảo mật**. Phạm vi của đề tài là hỗ trợ developer phát hiện, tổng hợp, triage và gợi ý khắc phục các nhóm lỗ hổng phổ biến có evidence từ scanner.

| Lớp kiểm tra | Nhóm lỗ hổng trong phạm vi | Công cụ/evidence |
|---|---|---|
| SAST | Injection pattern (SQL/command), hardcoded secret, dùng API/hàm nguy hiểm, weak cryptography, deserialization không an toàn, path traversal pattern, cấu hình framework/debug không an toàn | Bandit, Semgrep rule ID, file, dòng, snippet |
| SCA | Dependency/package có CVE/advisory đã biết và phiên bản ảnh hưởng | OSV-Scanner, CVE/OSV ID, manifest/lockfile |
| DAST Baseline | HTTP security header, cookie flag, CORS/configuration, thông tin lộ qua response, JavaScript/browser security issue | OWASP ZAP alert, URL, risk level, evidence |
| DAST Active (được ủy quyền) | Một số lỗi web/API ZAP có rule kiểm thử, ví dụ injection/XSS/path traversal khi target và route được ZAP khám phá | OWASP ZAP active rule và URL bị ảnh hưởng |

**Ngôn ngữ ưu tiên/được kiểm thử chính:**

1. **Python** — mức hỗ trợ mạnh nhất: Bandit chuyên cho Python, Semgrep và OSV-Scanner; phù hợp Flask/FastAPI/Django.
2. **JavaScript/TypeScript** — Semgrep và OSV-Scanner khi repo có `package.json`/lockfile; phù hợp Node.js, Express, React/Vue frontend.
3. **Các ngôn ngữ Semgrep hỗ trợ** như Java, Go, PHP, Ruby, C#, C/C++, Rust, Kotlin, Terraform/YAML/Dockerfile — hỗ trợ best-effort theo rule sẵn có; chưa có tool chuyên sâu và bộ test đánh giá riêng trong SentriAI.
4. **DAST không phụ thuộc ngôn ngữ backend**, nhưng chỉ áp dụng cho web application/API đang chạy qua HTTP/HTTPS.

**Các giới hạn phải nêu rõ:**

- Không cam kết phát hiện zero-day, mọi CVE hoặc mọi biến thể lỗ hổng.
- Không thay thế manual penetration test, code review hoặc threat modeling.
- Chưa phát hiện đáng tin cậy lỗi logic nghiệp vụ/phân quyền phức tạp (ví dụ bypass quy trình thanh toán, sai điều kiện giảm giá).
- DAST tự chọn Form POST, API JSON/JWT/OAuth token hoặc đăng nhập trình duyệt từ form HTML, URL, metadata Code Scan và OpenAPI/Swagger JSON cùng phạm vi. Chỉ coi khu vực sau login đã được kiểm tra khi bước verify thành công; OAuth/SSO hoàn chỉnh, CAPTCHA, MFA, luồng nhiều bước và việc duy trì phiên xuyên suốt không được bảo đảm tự động.
- Không tập trung vào mobile native, desktop, firmware, network/cloud/Kubernetes chuyên sâu.

**Trọng tâm mạnh nhất của hệ thống:** Python web project và JavaScript/TypeScript web project có source trong Git repository, dependency manifest/lockfile rõ ràng và ứng dụng web/API có URL test/staging để quét ZAP. Giá trị chính là kết hợp evidence SAST + SCA + DAST, quản lý finding theo từng loại scan và dùng Gemini hỗ trợ triage/remediation; không phải tự phát minh scanner mới.

### 5.3 DAST với OWASP ZAP

Mục tiêu: bổ sung kiểm tra ứng dụng đang chạy để bù cho điểm mù của SAST/SCA.

**Hai target được hỗ trợ trong thiết kế:** người dùng có thể nhập localhost khi phát triển hoặc URL staging/Render khi demo. Khi ZAP chạy trong Docker, `localhost`/`127.0.0.1` được chuyển nội bộ thành `host.docker.internal`; URL public HTTPS được giữ nguyên. Chỉ owner được cấu hình target và phải xác nhận quyền quét.

**Giai đoạn 1 — phải hoàn thành:**

- Thêm `dast_target_url`, `dast_enabled`, `dast_scan_profile` vào Project.
- Chỉ cho phép target staging/local được owner cấu hình và validate host allowlist.
- Chạy OWASP ZAP Baseline/passive scan.
- Chuẩn hoá alert ZAP thành Finding: alert name, risk/severity, URL, parameter, CWE/WASC, evidence, solution, raw output.
- Hiển thị tool = `zap`, endpoint/URL bị ảnh hưởng và remediation trên dashboard.

**Trạng thái triển khai:** Code Scan (SAST/SCA) và DAST là hai `ScanRun` riêng với `scan_scope = code` hoặc `dast`. Nút Quét ngay chỉ chạy Bandit/Semgrep/OSV-Scanner; Owner dùng nút Quét DAST riêng cho ZAP. Mỗi scope có baseline/diff, finding và lịch sử riêng, nên kết quả ZAP không làm thay đổi tổng finding hoặc trạng thái fixed của Code Scan. `Baseline` chạy passive scan; `Active · Authorized` dùng spider phù hợp (và AJAX Spider khi phù hợp) cùng ngân sách kiểm thử Nhanh/Cân bằng/Chuyên sâu, chỉ được lưu sau hai xác nhận: quyền quét target và hiểu rằng payload kiểm thử sẽ được gửi. Cả hai profile mặc định chạy qua `ghcr.io/zaproxy/zaproxy:2.16.1` (có thể override bằng `ZAP_DOCKER_IMAGE` sau khi kiểm chứng), tự chuyển localhost sang `host.docker.internal`, ghi alert JSON thành finding `zap` và ghi trạng thái tool vào `scan_tool_runs`. Endpoint inventory hiển thị riêng route ZAP đã quan sát, route chỉ có từ Code Scan/OpenAPI chưa quan sát, và route cần request mẫu/thao tác nghiệp vụ; không khẳng định Active Scan bao phủ mọi tham số.

**Giai đoạn 2 — chỉ làm khi giai đoạn 1 ổn định:**

- Full/active scan chỉ khi Owner khởi chạy thủ công, có cảnh báo về phạm vi và rủi ro.
- **Authenticated DAST theo từng project:** người dùng chỉ nhập URL login, URL GET verify và test account; hệ thống tự nhận diện Form POST, API JSON/JWT/OAuth token hoặc browser-login bằng bằng chứng cùng phạm vi. Credential được mã hóa khi lưu. Không hỗ trợ/không cam kết OAuth/SSO hoàn chỉnh, CAPTCHA, MFA/OTP, đăng nhập nhiều bước hoặc mọi cơ chế cookie/token riêng của ứng dụng.
- Policy scan, thời lượng timeout, allowlist route và rate limit.

> Chỉ quét ứng dụng/môi trường do team sở hữu hoặc được cấp phép rõ ràng. Không chạy active scan vào production mặc định.

### 5.4 LLM triage và remediation assistant

Mục tiêu: giúp developer hiểu và xử lý finding nhanh hơn; LLM không thay thế scanner hoặc quyết định bảo mật cuối cùng.

**Input tối thiểu cho LLM:**

- Tool, rule ID, CWE/CVE, severity, title.
- Code snippet giới hạn quanh line lỗi.
- Metadata/raw evidence cần thiết từ scanner.
- Hướng dẫn remediation của tool/CVE nếu có.

**Output có cấu trúc:**

- Giải thích bằng tiếng Việt.
- Tác động/rủi ro.
- Cách fix theo từng bước.
- Ví dụ code sửa nếu ngữ cảnh đủ.
- Confidence, assumptions và giới hạn.

**Yêu cầu an toàn/cost:**

- Redact secret, token, password, private key và PII trước khi gửi LLM.
- Không gửi toàn bộ repository.
- Cache remediation theo fingerprint + evidence đã redaction + prompt version + model version; chỉ tái dùng câu trả lời đã qua citation gate và kiểm tra lại citation trước khi hiển thị.
- Lưu metadata để truy vết, nhưng không lưu API key.
- Người dùng review/approve mọi đề xuất; không tự sửa hay tự push code.
- Có budget/rate limit và trạng thái lỗi provider.

**Đánh giá cho báo cáo:** tạo bộ 20–30 finding có nhãn; chấm độ đúng kỹ thuật, mức hữu ích của remediation, thời gian phản hồi và tỷ lệ câu trả lời thiếu ngữ cảnh/hallucination.

### 5.5 Giới hạn kỹ thuật và hướng phát triển

- `app.py` vẫn là composition root của Flask; phần xác thực, quét, DAST, phân tích repository, dịch vụ AI/báo cáo và routes đã được tách theo các package riêng. Hướng phát triển là tiếp tục giữ phụ thuộc một chiều, chỉ tách thêm khi có ranh giới trách nhiệm rõ ràng.
- Database app hiện khởi tạo schema bằng SQLAlchemy `create_all` và migration nội bộ. Khi triển khai dài hạn/multi-user cần chuyển sang migration có version (ví dụ Alembic), có quy trình backup và rollback.
- Citation gate chỉ kiểm tra citation trỏ tới evidence được cấp; không chứng minh toàn bộ suy luận hay bản vá của LLM là đúng. Developer vẫn phải review và quét/test lại sau khi sửa.
- Endpoint inventory đo route ZAP đã quan sát, route từ Code Scan/OpenAPI chưa quan sát, và route cần dữ liệu mẫu. Nó không đo 100% coverage, cũng không thay thế kiểm thử nghiệp vụ hoặc pentest thủ công.

### 5.6 Lifecycle, policy và report

- Thay `ignored` bằng hoặc bổ sung `risk_accepted`: bắt buộc lý do, owner phê duyệt và expiry date; hết hạn thì mở lại.
- Thêm remediation note và assignee cho finding.
- Security policy: fail/pending nếu có Critical mới, hoặc High mới vượt ngưỡng.
- Trend: finding theo severity qua từng scan, số new/fixed, thời gian xử lý trung bình, false-positive/risk-accepted rate.
- Export CSV/PDF report theo project, khoảng thời gian và severity.
- Có thể bổ sung SARIF export/import hoặc GitHub Check/Status khi core đã ổn định.

## 6. Thiết kế dữ liệu đề xuất

Giữ schema hiện có và bổ sung dần:

- `projects`: `dast_target_url`, `dast_enabled`, `dast_scan_profile`, `allowed_target_hosts`, scan policy fields.
- `scan_runs`: `status`, `started_at`, `finished_at`, `error_message`, `github_delivery_id`, `commit_ref`.
- `scan_tool_runs`: `scan_run_id`, `tool`, `status`, `started_at`, `finished_at`, `finding_count`, `error_message`, `log_excerpt`.
- `project_members`: nếu cần role khác nhau giữa các project trong cùng một team.
- `invitations`: `team_id`, email, role, token hash, `expires_at`, accepted/revoked state.
- `audit_logs`: actor, action, entity type/id, metadata an toàn, timestamp.
- `finding_assignments` hoặc fields `assignee_id`, `remediation_note`, `risk_acceptance_expires_at`.
- `llm_explanations`: finding fingerprint, prompt version, model, redacted input hash, output, status, latency/cost metadata.

## 7. Quality bar / Definition of Done

Một feature được coi là hoàn tất khi có:

- Backend authorization ở route/service, không chỉ ẩn nút trên UI.
- Input validation, error state và audit/log phù hợp.
- Test cho happy path và permission/error path.
- Không hardcode secret; cập nhật `.env.example` nếu thêm cấu hình.
- Migration schema thay vì phụ thuộc `create_all()` khi có dữ liệu thật.
- Tài liệu ngắn trong README hoặc tài liệu này.

**Test tối thiểu cần có:**

- Unit test fingerprint/diff, bao gồm restart process và scanner failed/partial.
- Test RBAC/IDOR/CSRF cho các route thay đổi dữ liệu.
- Test webhook signature, duplicate delivery, danh sách file thay đổi và quét đúng commit sau xác nhận.
- Test parser/normalizer cho Bandit, Semgrep, OSV-Scanner và ZAP bằng fixture JSON.
- Test LLM bằng mock, không gọi API thật.
- Smoke test end-to-end cho create team → invite → scan → finding → triage → report.

## 8. Lộ trình 12 tuần

| Tuần | Mục tiêu | Deliverable |
|---|---|---|
| 1–2 | Sửa nền tảng pipeline | Stable fingerprint, scan/tool status, migration, tests diff/pipeline, secret config |
| 3–4 | Account + Team/RBAC | Registration, invitation, team page, project role, audit log |
| 5–6 | DAST core | ZAP Baseline, target validation, ZAP normalizer, dashboard result |
| 7 | Vận hành và lifecycle | Queue/job status, thông báo nội bộ, risk acceptance, trend/policy |
| 8–9 | LLM assistant | Redaction, structured prompt/output, cache, UI, evaluation dataset |
| 10 | Tích hợp và report | PDF/CSV, GitHub reliability, CI status hoặc SARIF nếu còn thời gian |
| 11 | Hardening | Security review theo OWASP ASVS, tests end-to-end, performance/error handling |
| 12 | Hoàn thiện đồ án | Demo script, screenshots, số liệu đánh giá, báo cáo, buffer sửa lỗi |

## 9. Ưu tiên khi phải cắt scope

**Bắt buộc để dự án hoàn chỉnh:**

1. Pipeline đúng và không báo false fixed khi tool lỗi.
2. Team/RBAC/invitation/audit log cơ bản.
3. ZAP Baseline DAST + chuẩn hoá kết quả.
4. LLM giải thích finding có redaction/cache/evaluation tối thiểu.
5. README, `.env.example`, tests và demo end-to-end.

**Làm nếu còn thời gian:**

- Full authenticated ZAP scan.
- GitHub App và đồng bộ collaborator/push permission.
- GitHub Checks/SARIF.
- PDF report đẹp, dashboard trend nâng cao.
- Reset password/email verification/MFA.

**Không nên đưa vào core scope:**

- Tự động sửa và tự push code do LLM tạo.
- Active scan production mặc định.
- Xây dựng SIEM, SOC, vulnerability database hoặc Git hosting riêng.

## 10. Quy tắc cho AI khi làm việc với repository

1. Đọc tài liệu này và code liên quan trước khi sửa.
2. Ưu tiên sửa P0/P1 trước feature mới.
3. Không tự ý chạy DAST active scan hoặc gọi API ngoài với secret thật.
4. Không log token, URL chứa credential, source code nhạy cảm hoặc raw LLM prompt có secret.
5. Khi thêm route POST, thêm CSRF và backend authorization.
6. Khi thêm scanner, thêm parser fixture, status/error handling và test false-fixed.
7. Không coi UI ẩn nút là authorization; luôn kiểm tra quyền ở backend.
8. Mọi đề xuất LLM phải được xem là advisory và do người dùng phê duyệt.

## 11. Tài liệu tham chiếu

- OWASP Application Security Verification Standard (ASVS): https://owasp.org/www-project-application-security-verification-standard/
- GitHub webhook best practices: https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks
- GitHub webhook signature validation: https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
- OWASP ZAP: https://www.zaproxy.org/
