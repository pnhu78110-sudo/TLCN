"""Format advisory runtime setup steps from repository manifests."""

import re


def _windows_powershell_command(command: str, kind: str) -> str:
    """Avoid the common Windows PowerShell ``npm.ps1`` execution-policy trap.

    The web UI explicitly labels generated blocks as PowerShell.  Calling the
    ``.cmd`` shim remains the same Node package-manager command but bypasses a
    locally disabled PowerShell script policy. Other runtime commands are
    returned untouched because their executable form is already explicit.
    """
    if kind != "node" or not isinstance(command, str):
        return command
    return re.sub(r"(?m)^(npm|pnpm|yarn)(?=\s)", r"\1.cmd", command)


def _repository_folder_from_clone_url(clone_url: str) -> str:
    """Return a safe default checkout folder for a canonical Git clone URL."""
    candidate = (clone_url or "").strip().rstrip("/").rsplit("/", 1)[-1]
    if candidate.casefold().endswith(".git"):
        candidate = candidate[:-4]
    return candidate if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", candidate) else ""


def render_runtime_setup_answer(readiness: dict, clone_url: str = "") -> str:
    """Render a deterministic, copyable answer from Code Scan evidence.

    This avoids wasting a Gemini request or letting a model omit commands when
    the static scanner already has an exact, bounded answer. It intentionally
    never exposes environment-file contents, credentials, tokens, or an
    invented target URL.
    """
    methods = readiness.get("methods") if isinstance(readiness, dict) else []
    if not isinstance(methods, list) or not methods:
        notices = readiness.get("notices") if isinstance(readiness, dict) else []
        detail = next((str(item) for item in notices if item), "Chưa có dữ liệu runtime từ Code Scan.")
        return (
            "## Chưa có lệnh chạy đủ căn cứ\n\n"
            f"{detail}\n\n"
            "Hãy chạy **Code Scan** cho repository này hoặc cung cấp link GitHub công khai. "
            "SentriAI không tự bịa lệnh, URL, `.env`, database hay tài khoản test."
        )

    lines = [
        "## Lệnh chạy được xác minh từ manifest đã quét",
        "",
        "Các lệnh dưới đây được tạo từ file cấu hình tĩnh của repository; SentriAI không tự chạy chúng.",
    ]
    if clone_url:
        lines.extend([
            "", "### Nếu chưa clone repository", "```powershell",
            f"git clone {clone_url}", "```",
            "Sau đó mở PowerShell tại thư mục repository vừa clone trước khi chạy các lệnh bên dưới.",
        ])
    templates = readiness.get("environment_templates") if isinstance(readiness, dict) else []
    if isinstance(templates, list) and templates:
        template = next((str(item) for item in templates if isinstance(item, str) and item), "")
        if template:
            lines.extend([
                "", "### File môi trường", f"Nguồn: `{template}`. Chỉ chạy nếu repository chưa có `.env`.",
                "```powershell", f"Copy-Item '{template}' .env", "```",
                "Mở `.env` và điền giá trị test theo tài liệu/cấu hình của repo. SentriAI không đọc hay ghi secret.",
            ])
            environment = readiness.get("environment_requirements") if isinstance(readiness, dict) else {}
            blank = environment.get("blank") if isinstance(environment, dict) else []
            keys = environment.get("keys") if isinstance(environment, dict) else []
            if isinstance(blank, list) and blank:
                lines.append("Các biến đang để trống trong file mẫu: `" + "`, `".join(
                    str(item) for item in blank if isinstance(item, str)
                ) + "`. Cần điền giá trị test trước khi chạy.")
            if any(isinstance(method, dict) and method.get("kind") == "docker_compose" for method in methods):
                if isinstance(keys, list) and "ALLOWED_HOSTS" in keys:
                    lines.append("DAST qua Docker có thể dùng host khác `localhost`; hãy kiểm tra `ALLOWED_HOSTS`/host allow-list trước khi preflight.")
    for method in methods:
        if not isinstance(method, dict):
            continue
        label = str(method.get("label") or "Runtime")
        source = str(method.get("source") or "manifest")
        kind = str(method.get("kind") or "")
        lines.extend(["", f"### {label}", f"Nguồn: `{source}`"])
        setup_command = method.get("setup_command")
        if isinstance(setup_command, str) and setup_command:
            lines.extend(["Cài dependency (PowerShell):", "```powershell",
                          _windows_powershell_command(setup_command, kind), "```"])
        command = method.get("command")
        if isinstance(command, str) and command:
            lines.extend(["Chạy ứng dụng (PowerShell):", "```powershell",
                          _windows_powershell_command(command, kind), "```"])
        note = method.get("note")
        if isinstance(note, str) and note:
            lines.append(f"Lưu ý: {note}")

    post_start = readiness.get("post_start_commands") if isinstance(readiness, dict) else []
    if isinstance(post_start, list) and post_start:
        lines.extend(["", "### Bước sau khi service đã chạy"])
        for item in post_start:
            if not isinstance(item, dict) or not item.get("command"):
                continue
            lines.extend([
                f"{item.get('label') or 'Lệnh chuẩn bị'} (nguồn: `{item.get('source') or 'manifest'}`):",
                "```powershell", str(item["command"]), "```",
            ])

    # PHP paths remain manual unless a known clone folder applies.
    is_php_apache = any(
        isinstance(method, dict) and method.get("kind") == "php_apache"
        for method in methods
    )
    repository_folder = _repository_folder_from_clone_url(clone_url)
    if is_php_apache and repository_folder:
        lines.extend([
            "", "### URL dự kiến nếu dùng XAMPP mặc định",
            f"Chỉ khi project nằm tại `C:\\xampp\\htdocs\\{repository_folder}` và Apache đang chạy, hãy mở:",
            f"- `http://localhost/{repository_folder}/`",
            "Nếu dùng VirtualHost, tên thư mục khác, hoặc entry `public/`, hãy dùng URL thực tế trên trình duyệt thay thế.",
        ])

    requirements = readiness.get("requirements")
    if isinstance(requirements, list) and requirements:
        lines.extend(["", "### Cần tự xác nhận"])
        lines.extend(f"- {item}" for item in requirements if item)
    candidates = readiness.get("runtime_candidates")
    if isinstance(candidates, list) and candidates:
        lines.extend([
            "", "### URL dự kiến sau khi chạy",
            "Chỉ mở các URL này sau khi lệnh trên chạy thành công. Chúng được suy ra từ manifest/source; "
            "nếu terminal báo cổng khác thì dùng URL thực tế ở terminal.",
        ])
        lines.extend(f"- `{item.get('url')}` — {item.get('source', 'source tĩnh')}"
                     for item in candidates if isinstance(item, dict) and item.get("url"))
    lines.extend([
        "",
        "Chỉ nhập Target sau khi app chạy. DAST sẽ preflight lại từ ZAP; URL suy ra từ source không phải bằng chứng app đang hoạt động.",
    ])
    return "\n".join(lines)
