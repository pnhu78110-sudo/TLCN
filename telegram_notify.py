
import os
from html import escape

import requests

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}


def send_telegram_message(text: str, chat_id: str = None, bot_token: str = None) -> bool:
    """Gửi 1 tin nhắn Telegram. Trả về True nếu gửi thành công, False nếu lỗi
    hoặc chưa cấu hình token/chat_id (không raise exception - không muốn 1
    lỗi Telegram làm sập cả luồng quét chính)."""
    token = bot_token or TELEGRAM_BOT_TOKEN
    chat = chat_id or TELEGRAM_CHAT_ID

    if not token or not chat:
        print("[telegram_notify] Chưa cấu hình TELEGRAM_BOT_TOKEN / "
              "TELEGRAM_CHAT_ID (biến môi trường) -> bỏ qua gửi thông báo.")
        return False

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        resp = requests.post(
            url,
            data={"chat_id": chat, "text": text, "parse_mode": "HTML"},
            timeout=10,
        )
        resp.raise_for_status()
        return True
    except requests.RequestException as e:
        print(f"[telegram_notify] Lỗi gửi Telegram: {e}")
        if e.response is not None:
            print(f"[telegram_notify] Chi tiết từ Telegram: {e.response.text}")
        return False


def _format_new(finding) -> str:
    icon = SEVERITY_ICON.get(finding.severity, "⚪")
    loc = str(finding.file_path or "-")
    if finding.line_number:
        loc += f":{finding.line_number}"
    severity = escape(str(finding.severity).upper())
    title = escape(str(finding.title))
    tool = escape(str(finding.tool))
    return f"{icon} <b>{severity}</b> — {title}\n<code>{escape(loc)}</code> ({tool})"


def _format_fixed(finding) -> str:
    loc = str(finding.file_path or "-")
    if finding.line_number:
        loc += f":{finding.line_number}"
    return f"✅ {escape(str(finding.title))}\n<code>{escape(loc)}</code>"


# Mức severity nào được liệt kê chi tiết trong tin nhắn - tránh spam khi có
# nhiều finding Medium/Low, chỉ Critical/High mới đáng báo động ngay lập tức
DETAILED_SEVERITIES = {"critical", "high"}


def notify_diff_result(project_name: str, diff: dict, chat_id: str = None, bot_token: str = None) -> bool:
    """
    diff: dict trả về từ diff_logic.diff_latest_two_runs() hoặc
          apply_diff_to_status(), có key "new" và "fixed" (list Finding).

    Nguyên tắc phân tầng (tránh "alert fatigue" - báo quá nhiều khiến người
    dùng lờ đi thông báo):
      - Finding MỚI mức Critical/High -> liệt kê chi tiết, cần xử lý ngay
      - Finding MỚI mức Medium/Low    -> chỉ đếm số lượng, không liệt kê
      - Finding ĐÃ FIX                -> luôn liệt kê (tin vui, nên biết)
      - KHÔNG có gì thay đổi          -> vẫn gửi 1 dòng NGẮN xác nhận đã quét
        xong (không phải im lặng hoàn toàn) - vì người dùng vừa push code,
        cần biết pipeline đã thực sự chạy và không có gì đáng lo, chứ không
        phải đoán "chưa chạy hay chạy rồi mà im re".

    Luôn gửi đúng 1 tin nhắn mỗi lần gọi (không bao giờ gửi 0 tin), chỉ khác
    nhau về ĐỘ CHI TIẾT tuỳ có finding hay không - vẫn tránh spam vì mỗi lần
    quét chỉ có đúng 1 thông báo, không lặp lại.
    """
    new_findings = diff.get("new", [])
    fixed_findings = diff.get("fixed", [])
    safe_project_name = escape(str(project_name))

    # Không có gì thay đổi -> gửi 1 dòng ngắn xác nhận, KHÔNG liệt kê gì thêm
    if not new_findings and not fixed_findings:
        text = f"✅ <b>{safe_project_name}</b> — đã quét xong, không có thay đổi nào."
        return send_telegram_message(text, chat_id=chat_id, bot_token=bot_token)

    urgent_new = [f for f in new_findings if f.severity in DETAILED_SEVERITIES]
    minor_new = [f for f in new_findings if f.severity not in DETAILED_SEVERITIES]

    lines = [f"📋 <b>{safe_project_name}</b> — cập nhật sau lần quét mới"]

    MAX_ITEMS = 10  # giới hạn số dòng hiển thị chi tiết, tránh tin nhắn quá dài

    if urgent_new:
        lines.append(f"\n🆕 <b>{len(urgent_new)} lỗi mới cần chú ý ngay</b>:")
        for f in urgent_new[:MAX_ITEMS]:
            lines.append(_format_new(f))
        if len(urgent_new) > MAX_ITEMS:
            lines.append(f"… và {len(urgent_new) - MAX_ITEMS} lỗi nữa")

    if minor_new:
        # Không liệt kê chi tiết Medium/Low - chỉ đếm, xem chi tiết trong dashboard
        lines.append(f"\nℹ️ {len(minor_new)} lỗi mức thấp hơn (Medium/Low) — xem trong dashboard")

    if fixed_findings:
        lines.append(f"\n✅ <b>{len(fixed_findings)} lỗi đã fix</b>:")
        for f in fixed_findings[:MAX_ITEMS]:
            lines.append(_format_fixed(f))
        if len(fixed_findings) > MAX_ITEMS:
            lines.append(f"… và {len(fixed_findings) - MAX_ITEMS} lỗi khác")

    text = "\n".join(lines)
    return send_telegram_message(text, chat_id=chat_id, bot_token=bot_token)


def notify_scan_failure(project_name: str, error_message: str, chat_id: str = None, bot_token: str = None) -> bool:
    """
    Báo khi CHÍNH HỆ THỐNG gặp sự cố lúc quét (tool crash, không clone được
    repo, timeout...) - khác với finding (lỗi trong code người dùng).
    Đây là tín hiệu vận hành (operational alert), cần báo ngay vì nếu im
    lặng, người dùng tưởng "không có lỗi" trong khi thực ra là quét thất bại.
    """
    text = (
        f"⚠️ <b>{escape(str(project_name))}</b> — lần quét thất bại\n"
        f"<code>{escape(str(error_message))}</code>\n"
        f"Kiểm tra lại cấu hình repo/token hoặc log hệ thống."
    )
    return send_telegram_message(text, chat_id=chat_id, bot_token=bot_token)


# ---------------------------------------------------------------------------
# Demo/test - KHÔNG gọi Telegram thật, chỉ giả lập để kiểm tra logic đúng
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    from unittest.mock import patch, MagicMock

    class FakeFinding:
        def __init__(self, title, severity, file_path, line_number, tool):
            self.title = title
            self.severity = severity
            self.file_path = file_path
            self.line_number = line_number
            self.tool = tool

    fake_diff = {
        "new": [
            FakeFinding("SQL Injection qua tham số truy vấn", "critical",
                        "routes/orders.py", 88, "semgrep"),
            FakeFinding("requests==2.19.1 dính CVE-2018-18074", "high",
                        "requirements.txt", None, "osv-scanner"),
            FakeFinding("Thiếu header CSP", "medium",
                        "app.py", None, "zap"),
            FakeFinding("Biến không dùng tới", "low",
                        "utils.py", 5, "semgrep"),
        ],
        "fixed": [
            FakeFinding("Hardcoded database credential", "high",
                        "config/db.py", 14, "bandit"),
        ],
    }

    with patch("telegram_notify.requests.post") as mock_post:
        mock_post.return_value = MagicMock(status_code=200)
        mock_post.return_value.raise_for_status = lambda: None

        import telegram_notify as tn
        tn.TELEGRAM_BOT_TOKEN = "fake-token-for-test"
        tn.TELEGRAM_CHAT_ID = "fake-chat-id"

        result = tn.notify_diff_result("ecommerce-api", fake_diff)

        print("Gửi thành công (giả lập):", result)
        print("\n--- Nội dung tin nhắn sẽ gửi ---")
        sent_text = mock_post.call_args.kwargs["data"]["text"]
        print(sent_text)
