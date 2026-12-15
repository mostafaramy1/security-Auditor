import re
from datetime import datetime
from fpdf import FPDF


def _clean_text(text) -> str:
    if text is None:
        return ""
    cleaned = re.sub(r"[\r\n\t]+", " ", str(text))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


def _safe_multi_cell(pdf: FPDF, h: float, text: str):
    pdf.set_x(pdf.l_margin)
    width = max(pdf.epw, 40.0)
    pdf.multi_cell(width, h, _clean_text(text), wrapmode="CHAR")


def generate_pdf_report(url, findings, score, grade, filename="security_report.pdf"):
    pdf = FPDF()
    pdf.add_page()

    # رأس التقرير (Header)
    pdf.set_fill_color(30, 58, 138)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Arial", "B", 15)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 14, "Web Security Configuration Audit Report", ln=True, align="C", fill=True)
    pdf.ln(5)

    # ملخص التقييم (Executive Summary)
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Arial", "B", 11)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, _clean_text(f"Target URL: {url}"), ln=True)

    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)

    if score >= 70:
        pdf.set_text_color(22, 163, 74)
    else:
        pdf.set_text_color(220, 38, 38)

    pdf.set_font("Arial", "B", 13)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 10, _clean_text(f"Overall Security Score: {score}% (Grade: {grade})"), ln=True)
    pdf.ln(4)

    # تفاصيل الفحص (Detailed Findings)
    for item in findings:
        status = str(item.get("status", "Info"))
        severity = str(item.get("severity", "Info"))
        check_name = str(item.get("check", "Check"))

        if status == "Pass":
            pdf.set_text_color(22, 163, 74)
        elif severity == "High":
            pdf.set_text_color(220, 38, 38)
        elif severity == "Medium":
            pdf.set_text_color(217, 119, 6)
        else:
            pdf.set_text_color(37, 99, 235)

        pdf.set_font("Arial", "B", 11)
        _safe_multi_cell(pdf, 6, f"[{status.upper()}] {check_name} (Severity: {severity})")

        pdf.set_text_color(50, 50, 50)
        pdf.set_font("Arial", "", 10)

        _safe_multi_cell(pdf, 5, f"Description: {item.get('description', '')}")
        _safe_multi_cell(pdf, 5, f"Remediation: {item.get('remediation', '')}")
        pdf.ln(3)

    pdf.output(filename)
    return filename