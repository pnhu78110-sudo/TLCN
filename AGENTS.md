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

Lần kiểm tra đầy đủ gần nhất (10/11/2026): `284 passed, 29 skipped`. Các test skip cần Docker/ZAP hoặc live environment; không coi skip là pass live DAST.

## Tài liệu và tài nguyên ngoài source tree

Lab, báo cáo Word và tài liệu dài đã được tách ra ngoài repo để chuẩn bị nộp:

- `..\Tai_lieu_SentriAI\TAI_LIEU_TONG_QUAN_VA_LUONG_XU_LY.md`
- `..\Tai_lieu_SentriAI\TAI_LIEU_GIAI_THICH_MA_NGUON.md`
- `..\Tai_lieu_SentriAI\theodoitiendo\LO_TRINH_NANG_CAP_DO_AN_TOT_NGHIEP.md`
- `..\Labs_kiem_thu_SentriAI\ecommerce-api`

Chỉ đọc các tài nguyên này khi người dùng cần giải thích lịch sử, báo cáo hoặc kế hoạch đồ án 10 tín chỉ. Chúng không thuộc runtime/test của SentriAI và không được đưa lại vào Git repository.
