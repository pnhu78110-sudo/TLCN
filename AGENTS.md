# SentriAI — Hướng dẫn cho Codex/agent

## Mục tiêu dự án

SentriAI là dashboard DevSecOps cho repository/web application: SAST/SCA (Bandit, Semgrep, OSV-Scanner), DAST OWASP ZAP, quản lý finding, AI Gemini có evidence, báo cáo, team/RBAC và GitHub webhook.

Trả lời người dùng bằng tiếng Việt rõ ràng, ưu tiên kết quả trước bước làm. Không tự bịa finding, thống kê, route, cấu hình runtime hoặc kết quả scanner.

## Cấu trúc hiện tại

- `app.py`: composition root Flask, DB, bảo mật chung, điều phối scan và đăng ký routes.
- `core/`: auth/RBAC, migration nhẹ, secrets và security headers/rate limit.
- `scanning/`: clone, SAST/SCA, ZAP pipeline, evidence, diff, inventory và worker.
- `dast/`: config, Docker/ZAP readiness, preflight, form/auth detection, endpoint inventory/coverage.
- `repository/`: đọc source/README/manifest, route/architecture/runtime analysis, GitHub push payload.
- `services/`: Gemini, SMTP, reporting.
- `routes/`: controller HTTP theo feature.
- `templates/`, `static/`: Jinja và hành vi UI.
- `tests/`: regression test.

## Quy tắc dữ liệu bắt buộc

1. Dashboard, report và AI chỉ dùng finding còn có raw evidence hợp lệ; không tạo số liệu ở JavaScript/UI.
2. `changed` Code Scan chỉ để triage phạm vi hẹp; không cập nhật diff/new-fixed toàn repo, route catalog hay số liệu chuẩn.
3. Global Code Scan diff chỉ so full scan cùng `repository_generation`.
4. DAST chỉ tổng hợp các lượt có target snapshot khớp target hiện tại. Lịch sử target cũ vẫn xem theo từng run, không trộn vào dashboard/report hiện tại.
5. DAST có thể gộp raw ZAP alert lặp theo semantic key; raw alert phải còn truy vết được.
6. Tool không hỗ trợ ngôn ngữ/file phải là `not_applicable`; một tool lỗi không làm mất kết quả tool khác.
7. Không log/hiển thị token, password, cookie, request body nhạy cảm hoặc secret. `.env`, `app.db`, `.venv`, `.gh_cli` không được commit.

## Quy tắc an toàn DAST

- Chỉ quét target được người dùng xác nhận có quyền kiểm thử.
- Không tự mở rộng scope, chạy Active Scan, Docker/XAMPP, migration hoặc lệnh của repo đích nếu chưa được yêu cầu/xác nhận phù hợp.
- DAST authenticated cần verify URL: anonymous trả 401/403/redirect, sau login trả 200.
- CAPTCHA/MFA/SSO là giới hạn cần báo rõ; không tự giải hay vượt CAPTCHA/MFA.
- Docker/ZAP readiness là read-only và không tạo lượt scan thất bại giả.

## Quy tắc thay đổi mã

- Giữ route mỏng: HTTP/quyền ở `routes/`, logic ở `core/`, `scanning/`, `dast/`, `repository/` hoặc `services/`.
- Thêm field database: cập nhật `models.py`, `core/db_migrations.py` và test migration/flow.
- Thêm scanner/finding: có raw output, quy tắc severity, fingerprint/evidence và regression test.
- Không tách/refactor lớn chỉ vì thẩm mỹ khi chưa có test bảo vệ hành vi.
- Không dùng `git reset --hard`, không xóa dữ liệu/scan history ngoài yêu cầu rõ ràng. Chỉ commit/push khi người dùng yêu cầu.

## Kiểm tra trước khi bàn giao

```powershell
python -m pytest -q
python -m compileall -q app.py wsgi.py core dast repository routes scanning services
python -m pip check
```

Lần kiểm tra đầy đủ gần nhất (15/11/2026): `311 passed, 29 skipped` trong 17,39 giây. Các test skip cần Docker/ZAP hoặc live environment; không coi skip là pass live DAST.

## Tài liệu và tài nguyên ngoài source tree

Lab, báo cáo Word và tài liệu dài đã được tách ra ngoài repo để chuẩn bị nộp:

- `..\report TLCN\TAI_LIEU_TONG_QUAN_VA_LUONG_XU_LY.md`
- `..\report TLCN\TAI_LIEU_GIAI_THICH_MA_NGUON.md`
- `..\report TLCN\theodoitiendo\LO_TRINH_NANG_CAP_DO_AN_TOT_NGHIEP.md`
- `..\Labs_kiem_thu_SentriAI\ecommerce-api`

Chỉ đọc các tài nguyên này khi người dùng cần giải thích lịch sử, báo cáo hoặc kế hoạch đồ án 10 tín chỉ. Chúng không thuộc runtime/test của SentriAI và không được đưa lại vào Git repository.

## Quy tắc báo cáo Word của người dùng

- Báo cáo nằm ngoài repository. Khi người dùng yêu cầu chỉnh Word, chỉ giữ một file chính trừ khi họ yêu cầu rõ bản backup.
- Bìa chính, bìa lót, phiếu nhận xét của giảng viên hướng dẫn, phiếu nhận xét của giảng viên phản biện và đề cương phải giữ theo mẫu khoa.
- Dùng Times New Roman, màu đen, cỡ 13; tiêu đề có thể in đậm nhưng không dùng màu trang trí.
- Số trang bắt đầu từ trang “Danh mục từ viết tắt”. Mục lục phải là mục lục Word tự động, không dùng field XML tự tạo.
- Danh mục từ viết tắt không đặt caption hay số hiệu bảng. Mọi sơ đồ đã chèn và mọi ảnh UI dự kiến người dùng quay/chèn đều phải có caption/tên tệp tại đúng mục và xuất hiện trong Danh mục hình ảnh; mọi bảng có caption phải xuất hiện trong Danh mục bảng.
- Văn phong báo cáo phải tự nhiên, tránh câu phủ định khuôn mẫu, đoạn lặp ý và giọng hướng dẫn người làm. Số liệu thực nghiệm chỉ dùng dữ liệu evidence thật; với ảnh chưa có, ghi tên tệp ảnh cần bổ sung thay vì để khung ảnh trống.

### Skill bắt buộc: viết và biên tập báo cáo kỹ thuật tự nhiên

- Tài liệu gốc: `..\Hướng dẫn viết luận văn phong tự nhiên.md.pdf`. Trước khi viết mới hoặc sửa đáng kể báo cáo, phải đọc toàn bộ file này nếu còn tồn tại. Nếu không đọc được hoặc không xác định được yêu cầu mẫu khoa, báo rõ phần chưa xác minh; không tự đoán quy cách Word hay nội dung học thuật.
- Mục tiêu là chuyển lý thuyết, kỹ thuật và thực nghiệm thành văn bản tiếng Việt mạch lạc, có dấu ấn người trực tiếp triển khai; giảm câu mẫu máy móc và tránh trùng lặp. Không thay đổi kiến trúc kỹ thuật, tên thành phần hay số liệu evidence chỉ để câu văn “mượt” hơn.

#### Điều cấm khi viết

1. Không lạm dụng cấu trúc phủ định đối xứng như “X không đồng nghĩa với Y” hoặc “X không thay thế Y”. Một thông điệp cảnh báo chỉ xuất hiện tối đa hai lần trong toàn báo cáo.
2. Không viết hai phiên bản của cùng một ý. Mỗi tiểu mục đi theo một mạch: vấn đề → cách xử lý → kết quả/giới hạn; gộp và cắt các câu nhắc lại.
3. Không dùng giọng hướng dẫn người làm như “nên chuẩn bị”, “cần ghi nhận trước khi nộp”, “sinh viên điền” hoặc “gợi ý ảnh cần chèn”. Viết ở thể mô tả khách quan, ví dụ “Hệ thống được triển khai...” hoặc “Quá trình kiểm thử ghi nhận...”.
4. Không chép nguyên định nghĩa giáo trình. Với CIA, SAST, SCA, DAST, Secure SDLC và khái niệm nền tảng khác, diễn đạt theo bài toán SentriAI, gắn với thành phần thực tế và có trích dẫn.
5. Tránh các mở đoạn sáo rỗng: “Trong bối cảnh hiện nay”, “Tóm lại”, “Bên cạnh đó”, “Không thể phủ nhận rằng”, “Đóng vai trò then chốt”.

#### Cách tạo văn phong tự nhiên

1. Thay đổi nhịp câu: đan xen câu ngắn chốt ý với câu dài giải thích nguyên nhân–kết quả; không để ba đoạn liền có cùng khuôn mở đầu hoặc nhịp câu.
2. Ưu tiên chi tiết kiểm chứng được: tên hàm, bảng dữ liệu, HTTP status, lỗi triển khai, thời lượng scan, tên scanner hoặc tình huống Windows/Docker đã gặp. Chỉ dùng số liệu có evidence.
3. Nêu rõ đánh đổi thiết kế. Ví dụ SQLite được chọn cho prototype để giảm độ phức tạp triển khai và chấp nhận giới hạn concurrency; không mô tả hệ thống như sản phẩm hoàn hảo.
4. Chỉ giữ tiếng Anh cho tên công nghệ, chuẩn, giao thức hoặc thực thể code như `ScanRun`, Bandit, webhook, payload, endpoint. Dùng động từ/tính từ tiếng Việt cho phần còn lại.

#### Quy trình biên tập mỗi tiểu mục

1. Lọc trùng: đọc toàn tiểu mục, gộp ý gần nhau và cắt câu rườm rà.
2. Chuyển thì/ngôi kể: biến lời nhắc thành mô tả kỹ thuật về việc đã làm.
3. Bổ sung chi tiết: kiểm tra tên thành phần, input/output, trade-off và số liệu thực tế. Nếu thiếu evidence, ghi đúng nhãn `[BỔ SUNG SỐ LIỆU/VÍ DỤ THỰC TẾ TẠI ĐÂY]`, không bịa.
4. Rà trích dẫn: mọi khái niệm hoặc dữ kiện ngoài phải có `[n]` khớp với một danh sách tài liệu tham khảo duy nhất, đánh số liên tục.

#### Quy tắc riêng của báo cáo SentriAI

1. Chương cơ sở chỉ trình bày nền tảng/thiết kế. Số finding, CVE/advisory, CVSS, severity, thời lượng scan, số test, so sánh Baseline/Active và sự cố cụ thể thuộc chương thực nghiệm.
2. Mọi số liệu, ảnh giao diện và kết quả phải truy về evidence thật. Với ảnh chưa có, ghi tên tệp ảnh cần quay/chèn tại đúng vị trí; không dùng khung trống, số liệu mẫu hoặc suy diễn từ UI.
3. Trích dẫn đặt trong thân bài tại câu dùng nguồn. Không giữ nguồn không được trích hoặc dùng cùng số tham khảo cho hai nguồn khác nhau.
4. Giữ bìa, bìa lót, hai phiếu nhận xét và đề cương theo mẫu khoa. Dùng Times New Roman 13, chữ đen; mục lục, danh mục hình và danh mục bảng là field Word tự động có số trang từ “Danh mục từ viết tắt”.
5. Caption hình/bảng theo đúng thứ tự xuất hiện. Đổi số tại thân bài trước rồi cập nhật mục lục/danh mục; danh mục từ viết tắt không dùng caption bảng.
6. Không ghi token, password, cookie, request body nhạy cảm hoặc log dài vào báo cáo/ảnh. Raw output chỉ trích trường cần chứng minh và phải che dữ liệu nhạy cảm.
7. Không thay toàn bộ `.docx` hoặc tự dựng lại mục lục chỉ để sửa một đoạn. Sau thay đổi lớn, kiểm tra Word mở được, bìa, section break, số trang, mục lục, danh mục hình/bảng và caption còn đúng.

## Bài học triển khai và các lỗi cần tránh lặp lại

### Dữ liệu, scan và thống kê

- Không làm dashboard, report, AI hay JavaScript hiển thị finding/số liệu tự tính không có raw evidence. Khi có chênh raw alert và finding sau gộp, giải thích bằng semantic key/fingerprint và giữ khả năng truy vết raw alert.
- Không gọi số request/URL/route là “độ phủ” hoặc “đã Active Scan” nếu dữ liệu chỉ là discovery. Phân biệt rõ URL, request, endpoint và route code; chỉ dùng từng loại cho đúng mục đích.
- Baseline và Active là hai profile khác nhau. Bảng so sánh chỉ dùng run tương thích cùng target snapshot/repository generation và phải hiển thị phép tính rõ: số trùng, chỉ Baseline, chỉ Active; không biến kết quả đó thành new/fixed.
- Full Code Scan mới được dùng để cập nhật diff toàn repo, route catalog và chỉ số chuẩn. Changed Scan chỉ đọc các path push đã được người dùng xác nhận; report changed phải ghi đúng phạm vi hẹp.
- Khi run bị stop, cancelled hoặc xóa, chỉ dựng inventory/diff từ các run completed còn phù hợp. Nếu không còn dữ liệu phù hợp, scan tiếp theo vẫn phải discovery riêng; không tạo lịch sử giả.
- DAST bắt buộc có consent, scope và readiness. Không chạy Docker/XAMPP/migration/source target thay người dùng; Docker readiness chỉ kiểm tra read-only. CAPTCHA, MFA và SSO phải nêu là giới hạn, không tự vượt qua.

### Giao diện và luồng người dùng

- Giữ giao diện ngắn, ưu tiên số liệu/hành động cần thiết. Không lặp cùng một bảng giải thích ở dashboard, finding và report; thông tin chi tiết đặt ở trang detail hoặc expandable section.
- Tự nhận diện DAST chỉ là gợi ý dựa trên Code Scan, HTML form, manifest hoặc URL. Luôn giữ đường nhập/cấu hình thủ công khi nhận diện thiếu hoặc sai; không ẩn fallback chỉ vì một project demo nhận diện đúng.
- UI không được khẳng định finding đã sửa chỉ vì scan mới không thấy lại. Trạng thái `fixed` chỉ đổi khi rescan tương thích và Owner xác minh.
- Workflow team phải tách Owner, Member, Viewer; giao việc có hạn do Owner chọn và SLA là policy theo severity, không tự reset khi giao lại. Từ chối/giao lại phải lưu lý do và thông báo người liên quan.

### Chất lượng mã và bàn giao

- Chỉ nói “đã xong/đã kiểm tra” sau khi chạy đúng test liên quan; khi sửa logic chung phải chạy đủ `pytest`, `compileall` và `pip check` theo checklist trên. Báo đúng kết quả thực tế, kể cả skip.
- Không sửa cứng theo một repo, port, framework hoặc URL demo. Runtime/DAST phải đọc manifest, README, Docker/compose, form hoặc source để gợi ý; nếu không đủ dữ liệu phải nói rõ giới hạn.
- Không thêm comment dài giải thích lại cả luồng vào code. Comment chỉ dành cho quyết định kỹ thuật không hiển nhiên; kiến thức dài đặt trong tài liệu Markdown.
- Không làm sạch, xóa report/lab/database, commit hoặc push ngoài yêu cầu rõ ràng của người dùng. Trước khi dọn bản nộp, liệt kê chính xác file sẽ bỏ và giữ source, test, README, `.env.example`, migration/config mẫu.
- `AGENTS.md` là hướng dẫn cho Codex/agent, không tham gia runtime và không chứa secret. Giữ file này trong lúc phát triển để bảo toàn ngữ cảnh; khi tạo gói nộp source cuối cùng có thể loại nó khỏi archive/repository sau khi README và tài liệu người dùng đã đủ độc lập.
