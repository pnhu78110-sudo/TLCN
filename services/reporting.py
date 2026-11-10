"""Build evidence-backed project reports."""

import json
import os
from datetime import datetime, timezone

from models import Project, ScanRun
from dast.dast_config import matches_current_dast_target
from scanning.severity_evidence import severity_evidence


class ReportService:
    """Report logic with explicit dependencies from the Flask layer."""

    def __init__(
        self,
        *,
        assign_project_scan_numbers,
        evidence_backed_findings,
        summary_representatives,
        is_empty_stopped_result,
        severity_order,
        format_vietnam_time,
        finding_status_label,
    ):
        self.assign_project_scan_numbers = assign_project_scan_numbers
        self.evidence_backed_findings = evidence_backed_findings
        self.summary_representatives = summary_representatives
        self.is_empty_stopped_result = is_empty_stopped_result
        self.severity_order = severity_order
        self.format_vietnam_time = format_vietnam_time
        self.finding_status_label = finding_status_label

    def build_data(self, db_session, project_id, scan_scope: str = "code",
                   scan_run_id: int | None = None):
        """Build presentation-safe metrics for the consolidated view or one run."""
        if scan_scope not in {"code", "dast", "all"}:
            raise ValueError("Invalid report scope")
        project = db_session.get(Project, project_id)
        if not project:
            raise ValueError("Project not found")
        self.assign_project_scan_numbers(db_session, project_id)
        runs_query = db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.repository_generation == project.repository_generation,
            ScanRun.status.in_(["completed", "partial", "stopped"]),
        )
        selected_run = None
        if scan_run_id is not None:
            selected_run = runs_query.filter(ScanRun.id == scan_run_id).first()
            if not selected_run:
                raise ValueError("Scan run không tồn tại hoặc chưa có dữ liệu để xuất báo cáo")
            # A per-run report must use only this exact run, including a narrow
            # changed-file scan. It must never silently add global DAST/code data.
            usable_runs = [selected_run]
        else:
            if scan_scope != "all":
                runs_query = runs_query.filter(ScanRun.scan_scope == scan_scope)
                if scan_scope == "code":
                    runs_query = runs_query.filter(ScanRun.scan_mode == "full")
            usable_runs = runs_query.order_by(ScanRun.created_at.desc()).all()

        if selected_run:
            latest_code_run = selected_run if selected_run.scan_scope == "code" else None
            latest_dast_runs = [selected_run] if selected_run.scan_scope == "dast" else []
            latest_dast_run = latest_dast_runs[0] if latest_dast_runs else None
            latest_results_run = selected_run
            all_latest_findings = list(selected_run.findings)
        else:
            latest_code_run = next(
                (run for run in usable_runs
                 if run.scan_scope == "code" and run.scan_mode == "full"
                 and not self.is_empty_stopped_result(run)),
                None,
            )
            latest_dast_by_profile = {}
            for run in usable_runs:
                if (run.scan_scope == "dast"
                        and matches_current_dast_target(run, project.dast_target_url)
                        and not self.is_empty_stopped_result(run)):
                    latest_dast_by_profile.setdefault(run.scan_profile or "legacy", run)
            latest_dast_runs = [
                latest_dast_by_profile[profile]
                for profile in ("baseline", "active", "legacy")
                if profile in latest_dast_by_profile
            ]
            latest_dast_run = latest_dast_runs[0] if latest_dast_runs else None
            if scan_scope == "all":
                latest_results_run = max(
                    (run for run in [latest_code_run, *latest_dast_runs] if run),
                    key=lambda run: run.created_at,
                    default=None,
                )
                all_latest_findings = list(latest_code_run.findings if latest_code_run else []) + [
                    finding for run in latest_dast_runs for finding in run.findings
                ]
            else:
                latest_results_run = next(
                    (run for run in usable_runs if not self.is_empty_stopped_result(run)),
                    usable_runs[0] if usable_runs else None,
                )
                all_latest_findings = list(latest_results_run.findings) if latest_results_run else []

        evidence_findings = self.evidence_backed_findings(all_latest_findings)
        latest_findings = self.summary_representatives(evidence_findings)
        severity_counts = {key: 0 for key in (
            "critical", "high", "medium", "low", "unknown", "informational"
        )}
        status_counts = {key: 0 for key in (
            "new", "assigned", "in_progress", "reassignment_requested",
            "pending_verification", "fixed", "ignored",
        )}
        tool_counts = {}
        for finding in latest_findings:
            if finding.severity in severity_counts:
                severity_counts[finding.severity] += 1
            if finding.status in status_counts:
                status_counts[finding.status] += 1
            tool_counts[finding.tool] = tool_counts.get(finding.tool, 0) + 1

        all_runs = (db_session.query(ScanRun).filter_by(
            project_id=project_id, repository_generation=project.repository_generation,
        ).order_by(ScanRun.created_at.desc()).all())
        report_runs = [item for item in [latest_code_run, *latest_dast_runs] if item]
        evidence_count_by_run = {
            run.id: len(self.evidence_backed_findings(run.findings)) for run in report_runs
        }
        finding_count_by_run = {
            run.id: (
                len(self.summary_representatives(self.evidence_backed_findings(run.findings)))
                if run.scan_scope == "dast" else evidence_count_by_run[run.id]
            )
            for run in report_runs
        }
        recent_runs = ([selected_run] if selected_run else [
            run for run in all_runs if run.status in {"completed", "partial", "stopped"}
        ][:8])
        recent_run_counts = {}
        recent_run_evidence_counts = {}
        for run in recent_runs:
            evidence = self.evidence_backed_findings(run.findings)
            recent_run_evidence_counts[run.id] = len(evidence)
            recent_run_counts[run.id] = (
                len(self.summary_representatives(evidence))
                if run.scan_scope == "dast" else len(evidence)
            )
        report_notice = self.selected_run_notice(selected_run)
        return {
            "report_mode": "selected_run" if selected_run else "consolidated",
            "selected_run": selected_run,
            "is_incremental": bool(
                selected_run and selected_run.scan_scope == "code"
                and selected_run.scan_mode == "changed"
            ),
            "report_notice": report_notice,
            "latest_run": latest_results_run,
            "latest_code_run": latest_code_run,
            "latest_dast_run": latest_dast_run,
            "latest_dast_runs": latest_dast_runs,
            "finding_count_by_run": finding_count_by_run,
            "evidence_count_by_run": evidence_count_by_run,
            "latest_findings": sorted(
                latest_findings, key=lambda finding: self.severity_order.get(finding.severity, 9)
            ),
            "severity_counts": severity_counts,
            "status_counts": status_counts,
            "tool_counts": dict(sorted(tool_counts.items(), key=lambda item: (-item[1], item[0]))),
            "all_runs": all_runs,
            "recent_runs": recent_runs,
            "recent_run_counts": recent_run_counts,
            "recent_run_evidence_counts": recent_run_evidence_counts,
            "total_findings": len(latest_findings),
            "deduplicated_dast_evidence_count": len(evidence_findings) - len(latest_findings),
            "unverified_finding_count": len(all_latest_findings) - len(evidence_findings),
            "open_high_count": sum(
                1 for finding in latest_findings
                if finding.severity in {"critical", "high"}
                and finding.status not in {"fixed", "ignored"}
            ),
        }

    @staticmethod
    def selected_run_notice(selected_run) -> str:
        """State the boundary of a per-run report without overstating coverage."""
        if not selected_run:
            return ""
        if selected_run.scan_scope == "code" and selected_run.scan_mode == "changed":
            paths = [line.strip() for line in (selected_run.code_scan_include_paths or "").splitlines()
                     if line.strip()]
            displayed = ", ".join(paths[:15])
            if len(paths) > 15:
                displayed += f" và {len(paths) - 15} mục khác"
            scope = f" Phạm vi đã xác nhận: {displayed}." if displayed else ""
            return (
                "Báo cáo này chỉ chứa finding được quan sát trong phần mã thay đổi của lượt quét đã chọn, "
                "không kết luận các file ngoài phạm vi là an toàn hoặc finding toàn dự án đã được khắc phục."
                + scope
            )
        if selected_run.scan_scope == "code":
            return "Báo cáo này chỉ dùng kết quả Code Scan của đúng commit/lượt quét đã chọn."
        return "Báo cáo này chỉ dùng evidence DAST của đúng lượt quét đã chọn."

    def source_descriptions(self, data: dict) -> list[str]:
        """Describe report sources and their completion state."""
        sources = []
        selected_run = data.get("selected_run")
        if selected_run:
            if selected_run.scan_scope == "code":
                mode = "phần thay đổi" if selected_run.scan_mode == "changed" else "toàn bộ commit"
                sources.append(
                    f"Code Scan {mode} · Lượt #{selected_run.display_number} · "
                    f"{self.format_vietnam_time(selected_run.created_at)} · Trạng thái: {selected_run.status}"
                )
            else:
                profile = "DAST cũ" if selected_run.scan_profile == "legacy" else f"DAST {selected_run.scan_profile.capitalize()}"
                sources.append(
                    f"{profile} · Lượt #{selected_run.display_number} · "
                    f"{self.format_vietnam_time(selected_run.created_at)} · Trạng thái: {selected_run.status}"
                )
            return sources
        code_run = data.get("latest_code_run")
        if code_run:
            sources.append(
                f"Code Scan · Lượt #{code_run.display_number} · "
                f"{self.format_vietnam_time(code_run.created_at)} · Trạng thái: {code_run.status}"
            )
        for run in data.get("latest_dast_runs", []):
            profile = "DAST cũ" if run.scan_profile == "legacy" else f"DAST {run.scan_profile.capitalize()}"
            sources.append(
                f"{profile} · Lượt #{run.display_number} · "
                f"{self.format_vietnam_time(run.created_at)} · Trạng thái: {run.status}"
            )
        return sources

    def markdown(self, project, data):
        """Create the portable Markdown report."""
        generated_at = self.format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M")
        severity = data["severity_counts"]
        status = data["status_counts"]
        report_title = "Báo cáo an toàn bảo mật"
        if data.get("is_incremental"):
            report_title = "Báo cáo Code Scan phần thay đổi"
        elif data.get("selected_run"):
            report_title = "Báo cáo theo lượt quét"
        source_label = ("evidence của đúng lượt quét đã chọn"
                        if data.get("selected_run") else
                        "kết quả có evidence gần nhất của từng luồng quét độc lập")
        lines = [
            f"# {report_title} — {project.name}", "",
            f"- Thời điểm xuất: {generated_at} (GMT+7)",
            f"- Repository: {project.repo_url}",
            f"- Nguồn số liệu: {source_label}.",
            "", "## 1. Nguồn số liệu", "",
        ]
        sources = self.source_descriptions(data)
        lines.extend(f"- {source}" for source in sources)
        if not sources:
            lines.append("- Chưa có lần quét hoàn tất.")
        if data.get("report_notice"):
            lines.append(f"- Phạm vi báo cáo: {data['report_notice']}")
        if data.get("unverified_finding_count"):
            lines.append(
                f"- Đã loại {data['unverified_finding_count']} bản ghi thiếu raw output scanner hoặc "
                "có mức lưu không khớp dữ liệu gốc; không tính vào báo cáo."
            )
        if data.get("deduplicated_dast_evidence_count"):
            lines.append(
                f"- Đã gộp {data['deduplicated_dast_evidence_count']} evidence DAST lặp cùng fingerprint "
                "giữa Baseline/Active hoặc cùng cấu hình HTTP/header trên nhiều URL; evidence gốc vẫn giữ "
                "trong lịch sử, nhưng mỗi rủi ro chỉ tính một lần trong tổng hợp."
            )
        lines.extend([
            "", "## 2. Tóm tắt rủi ro", "",
            f"- Tổng finding của các nguồn dữ liệu ở trên: **{data['total_findings']}**",
            f"- Critical: **{severity['critical']}** | High: **{severity['high']}** | Medium: **{severity['medium']}** | Low: **{severity['low']}**",
            f"- Thông tin (Informational, không phải Low): **{severity.get('informational', 0)}**",
            f"- Chưa xác định mức độ: **{severity.get('unknown', 0)}**",
            f"- Finding cần ưu tiên (Critical + High): **{data['open_high_count']}**",
            f"- Trạng thái xử lý: Chưa phân công {status['new']}, Chờ nhận {status['assigned']}, Đang xử lý {status['in_progress']}, Yêu cầu giao lại {status['reassignment_requested']}, Chờ xác minh {status['pending_verification']}, Đã xác minh sửa {status['fixed']}, Bỏ qua có lý do {status['ignored']}.",
            "", "## 3. Kết quả theo công cụ", "", "| Công cụ | Số finding |", "|---|---:|",
        ])
        lines.extend(f"| {tool} | {count} |" for tool, count in data["tool_counts"].items())
        if not data["tool_counts"]:
            lines.append("| Chưa có dữ liệu | 0 |")
        code_run = data.get("latest_code_run")
        try:
            coverage = json.loads(code_run.code_coverage_json) if code_run and code_run.code_coverage_json else None
        except (TypeError, ValueError):
            coverage = None
        if isinstance(coverage, dict):
            lines.extend([
                "", "### Kiểm kê file", "",
                f"- Số file được kiểm kê: {coverage.get('total', 0)}. Danh sách có thể bị giới hạn; kiểm kê không đồng nghĩa file đã được quét.",
            ])
            for tool, groups in coverage.get("counts", {}).items():
                lines.append(f"- {tool}: " + "; ".join(f"{label}: {count}" for label, count in groups.items()))
            lines.append("- OSV chỉ ghi nhận nguồn có finding; chưa xác định không đồng nghĩa an toàn.")
        lines.extend([
            "", "## 4. Danh sách finding của các nguồn dữ liệu", "",
            "| Mức độ | Công cụ | Finding | Vị trí | Trạng thái xử lý | Mức gốc / confidence | CWE nguồn | Căn cứ |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for finding in data["latest_findings"]:
            location = finding.file_path or "-"
            if finding.line_number:
                location += f":{finding.line_number}"
            evidence = severity_evidence(finding)
            safe_title = finding.title.replace("|", "\\|").replace("\n", " ")
            reason = evidence["reason"].replace("|", "\\|").replace("\n", " ")
            if evidence["vectors"]:
                reason += " Vector tham khảo từ nguồn (chưa xác định vector của điểm tối đa): " + "; ".join(evidence["vectors"]).replace("|", "\\|").replace("\n", " ")
            original = str(evidence["original"]).replace("|", "\\|").replace("\n", " ")
            confidence = str(evidence["confidence"] or "-").replace("|", "\\|").replace("\n", " ")
            cwe = str(evidence["cwe"] or "-").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {finding.severity} | {finding.tool} | {safe_title} | {location} | "
                f"{self.finding_status_label(finding.status)} | {original} / {confidence} | {cwe} | {reason} |"
            )
        if not data["latest_findings"]:
            lines.append("| - | - | Chưa có lần quét hoàn tất | - | - | - | - | - |")
        lines.extend([
            "", "## 5. Khuyến nghị xử lý", "",
            "1. Ưu tiên triage và khắc phục các finding Critical/High; xác minh evidence trước khi kết luận exploitable.",
            "2. Sau khi sửa, chạy lại scanner tương ứng để xác nhận finding không còn xuất hiện.",
            "3. Dùng Gemini trong SentriAI để tham khảo nguyên nhân/cách sửa; developer vẫn phải review code và test lại.",
            "4. Với DAST Active Scan, chỉ chạy trên target được sở hữu hoặc được ủy quyền rõ ràng.",
            "", "## 6. Giới hạn báo cáo", "",
            "Chỉ finding có raw output scanner hợp lệ và mức độ tái tính khớp với dữ liệu đó mới được tổng hợp. Việc đối chiếu này kiểm soát tính nhất quán dữ liệu trong SentriAI, không phải chữ ký mật mã xác nhận binary scanner hay bằng chứng khai thác.",
            "", "Báo cáo tổng hợp output của công cụ quét tại thời điểm chạy, không thay thế penetration test hay đánh giá bảo mật thủ công.",
        ])
        return "\n".join(lines) + "\n"

    def pdf(self, project, data):
        """Create the Unicode PDF report."""
        try:
            from io import BytesIO
            from xml.sax.saxutils import escape
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_CENTER
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        except ImportError as error:
            raise RuntimeError("Thiếu thư viện reportlab. Hãy chạy: python -m pip install -r requirements.txt") from error

        font_candidates = [
            os.environ.get("SECPIPE_PDF_FONT_PATH"), r"C:\\Windows\\Fonts\\arial.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        ]
        font_path = next((path for path in font_candidates if path and os.path.isfile(path)), None)
        if not font_path:
            raise RuntimeError(
                "Không tìm được font Unicode để tạo PDF tiếng Việt. Trên Windows hãy đặt "
                "SECPIPE_PDF_FONT_PATH=C:\\Windows\\Fonts\\arial.ttf rồi khởi động lại app."
            )
        font_name = "SecPipeUnicode"
        try:
            pdfmetrics.registerFont(TTFont(font_name, font_path))
        except Exception as error:
            raise RuntimeError(f"Không thể nạp font PDF Unicode: {error}") from error

        output = BytesIO()
        document = SimpleDocTemplate(
            output, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm,
            topMargin=15 * mm, bottomMargin=15 * mm, title=f"SentriAI - {project.name}",
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle("SecPipeTitle", parent=styles["Title"], fontName=font_name,
                                     fontSize=19, leading=24, textColor=colors.HexColor("#12233f"), spaceAfter=7)
        subtitle_style = ParagraphStyle("SecPipeSubtitle", parent=styles["Normal"], fontName=font_name,
                                        fontSize=9, leading=13, textColor=colors.HexColor("#53657d"), spaceAfter=12)
        heading_style = ParagraphStyle("SecPipeHeading", parent=styles["Heading2"], fontName=font_name,
                                       fontSize=13, leading=17, textColor=colors.HexColor("#12233f"), spaceBefore=10, spaceAfter=6)
        normal_style = ParagraphStyle("SecPipeNormal", parent=styles["Normal"], fontName=font_name, fontSize=9, leading=13)
        small_style = ParagraphStyle("SecPipeSmall", parent=normal_style, fontSize=7.7, leading=10)
        header_style = ParagraphStyle("SecPipeHeader", parent=small_style, alignment=TA_CENTER, textColor=colors.white)
        severity = data["severity_counts"]
        status = data["status_counts"]
        generated_at = self.format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M")
        report_title = "Báo cáo Code Scan phần thay đổi" if data.get("is_incremental") else (
            "Báo cáo theo lượt quét" if data.get("selected_run") else "Báo cáo an toàn bảo mật"
        )
        source_label = ("evidence của đúng lượt quét đã chọn"
                        if data.get("selected_run") else
                        "kết quả có evidence gần nhất của từng luồng quét độc lập")
        story = [
            Paragraph(f"{report_title} — {escape(project.name)}", title_style),
            Paragraph(
                f"Xuất lúc: {generated_at} (GMT+7)<br/>Repository: {escape(project.repo_url)}<br/>"
                f"Nguồn số liệu: {source_label}.",
                subtitle_style,
            ),
            Paragraph("1. Nguồn số liệu", heading_style),
        ]
        source_rows = [[Paragraph(escape(source), normal_style)] for source in self.source_descriptions(data)]
        if data.get("unverified_finding_count"):
            source_rows.append([Paragraph(
                f"Đã loại {data['unverified_finding_count']} bản ghi thiếu raw output scanner hoặc có mức lưu không khớp dữ liệu gốc; không tính vào báo cáo.", normal_style)])
        if data.get("deduplicated_dast_evidence_count"):
            source_rows.append([Paragraph(
                f"Đã gộp {data['deduplicated_dast_evidence_count']} evidence DAST lặp giữa profile hoặc cùng cấu hình HTTP/header trên nhiều URL; mỗi rủi ro chỉ tính một lần trong tổng hợp.", normal_style)])
        if data.get("report_notice"):
            source_rows.append([Paragraph(
                "Phạm vi báo cáo: " + escape(data["report_notice"]), normal_style)])
        if not source_rows:
            source_rows = [[Paragraph("Chưa có lần quét hoàn tất.", normal_style)]]
        source_table = Table(source_rows, colWidths=[170 * mm], hAlign="LEFT")
        source_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font_name), ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f5f8fc")),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#bfd0e3")),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.extend([source_table, Paragraph("2. Tóm tắt rủi ro", heading_style)])
        summary = [
            [Paragraph("Tổng finding", header_style), Paragraph("Critical", header_style), Paragraph("High", header_style), Paragraph("Medium", header_style), Paragraph("Low", header_style)],
            [str(data["total_findings"]), str(severity["critical"]), str(severity["high"]), str(severity["medium"]), str(severity["low"])],
        ]
        summary_table = Table(summary, colWidths=[35 * mm] * 5, hAlign="LEFT")
        summary_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font_name), ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18325b")),
            ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#12233f")), ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#edf3fb")),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#bfd0e3")), ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.extend([summary_table, Spacer(1, 8), Paragraph(
            f"Thông tin (Informational, không phải Low): {severity.get('informational', 0)}; chưa xác định mức độ: {severity.get('unknown', 0)}", normal_style),
            Spacer(1, 8), Paragraph(
            f"Finding cần ưu tiên triage (Critical + High): <b>{data['open_high_count']}</b><br/>Trạng thái xử lý: Chưa phân công {status['new']} · Chờ nhận {status['assigned']} · Đang xử lý {status['in_progress']} · Yêu cầu giao lại {status['reassignment_requested']} · Chờ xác minh {status['pending_verification']} · Đã xác minh sửa {status['fixed']} · Bỏ qua có lý do {status['ignored']}.", normal_style),
            Paragraph("3. Kết quả theo công cụ", heading_style)])
        tools = [[Paragraph("Công cụ", header_style), Paragraph("Số finding", header_style)]]
        tools.extend([[Paragraph(escape(tool), normal_style), str(count)] for tool, count in data["tool_counts"].items()])
        if len(tools) == 1:
            tools.append([Paragraph("Chưa có dữ liệu", normal_style), "0"])
        tools_table = Table(tools, colWidths=[95 * mm, 40 * mm], hAlign="LEFT")
        tools_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font_name), ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18325b")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (1, 0), (1, -1), "CENTER"), ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#bfd0e3")),
            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([tools_table, Paragraph("4. Finding của các nguồn dữ liệu", heading_style)])
        findings = [[Paragraph("Mức độ", header_style), Paragraph("Công cụ", header_style), Paragraph("Finding", header_style), Paragraph("Vị trí", header_style), Paragraph("Trạng thái xử lý", header_style)]]
        for finding in data["latest_findings"]:
            evidence = severity_evidence(finding)
            location = escape(finding.file_path or "-")
            if finding.line_number:
                location += f":{finding.line_number}"
            details = escape(finding.title) + "<br/><br/>Mức gốc: " + escape(str(evidence["original"]))
            details += "<br/>CWE nguồn: " + escape(str(evidence["cwe"] or "-"))
            details += "<br/>Căn cứ: " + escape(evidence["reason"])
            if evidence["vectors"]:
                details += "<br/>Vector tham khảo, chưa đối chiếu điểm tối đa: " + escape("; ".join(evidence["vectors"]))
            findings.append([
                Paragraph(escape(finding.severity.title()), small_style), Paragraph(escape(finding.tool), small_style),
                Paragraph(details, small_style), Paragraph(location, small_style),
                Paragraph(escape(self.finding_status_label(finding.status)), small_style),
            ])
        if len(findings) == 1:
            findings.append([Paragraph("-", small_style), Paragraph("-", small_style), Paragraph("Chưa có lần quét hoàn tất", small_style), Paragraph("-", small_style), Paragraph("-", small_style)])
        finding_table = Table(findings, colWidths=[20 * mm, 23 * mm, 73 * mm, 35 * mm, 25 * mm], repeatRows=1)
        finding_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font_name), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18325b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), .3, colors.HexColor("#bfd0e3")), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.extend([finding_table, Paragraph("5. Khuyến nghị", heading_style), Paragraph(
            "1. Ưu tiên Critical/High và xác minh evidence trước khi kết luận. 2. Chạy lại scanner sau khi sửa. 3. Gemini chỉ là gợi ý; developer phải review và test lại. 4. Active DAST chỉ dùng cho target được ủy quyền.", normal_style),
            Spacer(1, 8), Paragraph("Chỉ finding có raw output scanner hợp lệ và mức độ tái tính khớp với dữ liệu đó mới được tổng hợp. Đối chiếu này kiểm soát tính nhất quán dữ liệu trong SentriAI, không phải bằng chứng khai thác.", subtitle_style),
            Paragraph("Lưu ý: Báo cáo tổng hợp output scanner tại thời điểm chạy, không thay thế penetration test hoặc đánh giá thủ công.", subtitle_style)])
        document.build(story)
        return output.getvalue()
