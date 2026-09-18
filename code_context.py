import os
def extract_snippet(repo_root: str, relative_file_path: str, line_number: int | None,
                     context_lines: int = 2) -> str | None:
    """
    Đọc vài dòng code quanh line_number trong file, trả về string đã đánh
    số dòng, dạng giống hệt cột code_snippet đang lưu trong Finding.

    repo_root         : thư mục gốc repo đã clone, ví dụ "/tmp/scan_abc123"
    relative_file_path: đường dẫn tương đối tool trả về, ví dụ "routes/orders.py"
    line_number        : dòng lỗi (1-indexed, đúng chuẩn hầu hết tool báo)
    context_lines      : số dòng lấy thêm phía trước/sau dòng lỗi

    Trả về None nếu không có line_number (ví dụ lỗi CVE trong requirements.txt
    không có dòng cụ thể) hoặc không đọc được file (đường dẫn sai, file đã bị
    xoá, lỗi encoding...).
    """
    if not relative_file_path:
        return None

    # Chặn path traversal - không cho file_path từ tool "thoát" ra ngoài repo_root
    # bằng ../../ (phòng trường hợp tool bug hoặc dữ liệu bị chỉnh sửa)
    full_path = os.path.normpath(os.path.join(repo_root, relative_file_path))
    if not full_path.startswith(os.path.normpath(repo_root)):
        return None

    if not os.path.isfile(full_path):
        return None

    try:
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
    except OSError:
        return None

    if not line_number or line_number < 1 or line_number > len(all_lines):
        # Không có dòng cụ thể (ví dụ lỗi ở cấp file/dependency) ->
        # vẫn có thể trả vài dòng đầu file cho có ngữ cảnh, hoặc trả None
        return None

    start = max(0, line_number - 1 - context_lines)
    end = min(len(all_lines), line_number + context_lines)

    snippet_lines = []
    for i in range(start, end):
        real_line_no = i + 1  # chuyển về 1-indexed để khớp line_number
        text = all_lines[i].rstrip("\n")
        snippet_lines.append(f"{real_line_no}  {text}")

    return "\n".join(snippet_lines)


# ---------------------------------------------------------------------------
# Demo nhanh
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import tempfile

    # Giả lập 1 repo đã clone về, có file routes/orders.py chứa lỗi SQL injection
    with tempfile.TemporaryDirectory() as repo_root:
        os.makedirs(os.path.join(repo_root, "routes"))
        fake_file = os.path.join(repo_root, "routes", "orders.py")
        with open(fake_file, "w", encoding="utf-8") as f:
            f.write(
                "from flask import request\n"
                "\n"
                "@app.route('/orders')\n"
                "def get_order():\n"
                "    query = \"SELECT * FROM orders WHERE id = \"\n"
                "    order_id = request.args.get('order_id')\n"
                "    query = query + order_id\n"
                "    cursor.execute(query)\n"
                "    return cursor.fetchall()\n"
            )

        # Giả sử Semgrep báo lỗi ở file "routes/orders.py", dòng 7
        snippet = extract_snippet(repo_root, "routes/orders.py", line_number=7)
        print("=== SNIPPET ĐỌC ĐƯỢC TỪ FILE THẬT ===")
        print(snippet)

        # Test trường hợp không có line_number (lỗi CVE trong dependency)
        snippet_none = extract_snippet(repo_root, "requirements.txt", line_number=None)
        print("\n=== KHÔNG CÓ LINE_NUMBER ===")
        print(snippet_none)

        # Test path traversal bị chặn
        blocked = extract_snippet(repo_root, "../../../etc/passwd", line_number=1)
        print("\n=== PATH TRAVERSAL BỊ CHẶN ===")
        print(blocked)