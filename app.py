import streamlit as st
from scanner import audit_website
from reporter import generate_pdf_report

st.set_page_config(page_title="Web Security Auditor", page_icon="🛡️")

st.title("🛡️ Web Security Configuration Auditor")
st.write("An automated tool to audit website security headers, detect info disclosure, and generate PDF reports.")

# إنشاء مربع إدخال نصي لاستقبال رابط الموقع
target_url = st.text_input("Enter Target URL (e.g., https://example.com):")

#save when rerun
if "report_data" not in st.session_state:
    st.session_state.report_data = None

if st.button("Start Audit"):
    if target_url:
        with st.spinner("Scanning server security configurations..."):
            # save result in memory
            st.session_state.report_data = audit_website(target_url)
    else:
        st.error("Please enter a valid URL first.")
#if result saved in memory
if st.session_state.report_data:
    report_data = st.session_state.report_data
    
    if report_data["error"]:
        st.error(report_data["error"])
    else:
        st.success(f"Audit completed successfully for: {report_data['url']}")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric(
                label="Security Score",
                value=f"{report_data['score']}%",
                delta=f"Grade: {report_data['grade']}"
            )
            
        #hr
        st.divider()
        
        for item in report_data["findings"]:
            if item["status"] == "Pass":
                st.info(f"✅ **{item['check']}** - {item['description']}")
            else:
                st.warning(
                    f"⚠️ **{item['check']}** (Severity: {item['severity']})\n\n"
                    f"**Issue:** {item['description']}\n\n"
                    f"**Remediation:** {item['remediation']}"
                )
        
        if st.button("⚙️ Prepare PDF Report"):
            pdf_file = generate_pdf_report(
                report_data["url"],
                report_data["findings"],
                report_data["score"],
                report_data["grade"]
            )                #read binary
            with open(pdf_file, "rb") as f:
                st.download_button(
                    label="📄 Click Here to Download PDF",
                    data=f,
                    file_name="security_audit_report.pdf",
                    mime="application/pdf"
                )