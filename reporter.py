from fpdf import FPDF
from datetime import datetime

def generate_pdf_report(url, findings, score, grade, filename="security_report.pdf"):
    pdf = FPDF()
    pdf.add_page()
    
    pdf.set_fill_color(30, 58, 138)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Arial", "B", 16)                   #line(new line)     center
    pdf.cell(0, 14, "Web Security Configuration Audit Report", ln=True, align="C", fill=True)
    pdf.ln(5)  #line
    
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Arial", "B", 11)
    pdf.cell(0, 8, f"Target URL: {url}", ln=True)
    pdf.cell(0, 8, f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
    
    if score >= 70:
        pdf.set_text_color(22, 163, 74) # green
    else:
        pdf.set_text_color(220, 38, 38) # red
    pdf.set_font("Arial", "B", 13)
    pdf.cell(0, 10, f"Overall Security Score: {score}% (Grade: {grade})", ln=True)
    pdf.ln(4)

    for item in findings:
        if item["status"] == "Pass":
            pdf.set_text_color(22, 163, 74) # green
        elif item["severity"] == "High":
            pdf.set_text_color(220, 38, 38) # red
        elif item["severity"] == "Medium":
            pdf.set_text_color(217, 119, 6) # orange
        else:
            pdf.set_text_color(37, 99, 235) # blue

        pdf.set_font("Arial", "B", 11)
        status_text = f"[{item['status'].upper()}] {item['check']} (Severity: {item['severity']})"
        pdf.cell(0, 7, status_text, ln=True)
        
        pdf.set_text_color(50, 50, 50)
        pdf.set_font("Arial", "", 10)
        pdf.multi_cell(0, 5, f"Description: {item['description']}")
        pdf.multi_cell(0, 5, f"Remediation: {item['remediation']}")
        pdf.ln(3)

    pdf.output(filename)
    return filename