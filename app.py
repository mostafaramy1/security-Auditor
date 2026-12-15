import streamlit as st
from scanner import audit_website
from reporter import generate_pdf_report
from crypto_utils import encrypt_audit_report, decrypt_audit_report

st.set_page_config(page_title="Web Security Auditor", page_icon="🛡️")

st.title("🛡️ Web Security Configuration Auditor")
st.write("An automated tool to audit website security headers, detect info disclosure, and secure reports using DES encryption.")

tab1, tab2 = st.tabs(["🔍 Web Security Auditor", "🔐 Decrypt Audit Report (DES)"])

# ==================== TAB 1: الفحص + تشفير التقرير ====================
with tab1:
    target_url = st.text_input("Enter Target URL (e.g., https://example.com):")

    if "report_data" not in st.session_state:
        st.session_state.report_data = None

    if st.button("Start Audit"):
        if target_url:
            with st.spinner("Scanning server security configurations..."):
                st.session_state.report_data = audit_website(target_url)
        else:
            st.error("Please enter a valid URL first.")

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
            with col2:
                passed_count = sum(1 for item in report_data["findings"] if item["status"] == "Pass")
                failed_count = sum(1 for item in report_data["findings"] if item["status"] == "Fail")
                st.bar_chart({"Passed": passed_count, "Failed": failed_count}, height=150)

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

            st.divider()
            
            # --- قسم تصدير التقرير (PDF عادي أو مشفر بـ DES) ---
            export_col1, export_col2 = st.columns(2)
            
            with export_col1:
                st.subheader("📄 Standard PDF Report")
                if st.button("Prepare PDF Report"):
                    pdf_file = generate_pdf_report(
                        report_data["url"],
                        report_data["findings"],
                        report_data["score"],
                        report_data["grade"]
                    )
                    with open(pdf_file, "rb") as f:
                        st.download_button(
                            label="⬇️ Click Here to Download PDF",
                            data=f,
                            file_name="security_audit_report.pdf",
                            mime="application/pdf"
                        )

            with export_col2:
                st.subheader("🔒 Encrypt Report (DES)")
                des_key = st.text_input("Enter 8-char Secret Key:", max_chars=8, type="password", key="enc_key")
                if st.button("Encrypt Findings with DES"):
                    if len(des_key) != 8:
                        st.error("Key must be exactly 8 characters (64-bit) for DES!")
                    else:
                        encrypted_str = encrypt_audit_report(report_data, des_key)
                        st.success("Report encrypted using DES (CBC Mode)!")
                        st.download_button(
                            label="⬇️ Download Encrypted Report (.enc)",
                            data=encrypted_str,
                            file_name="encrypted_audit_report.enc",
                            mime="text/plain"
                        )

# ==================== TAB 2: فك تشفير التقرير ====================
with tab2:
    st.subheader("🔓 Decrypt Saved Audit Report (DES)")
    st.write("Upload an encrypted `.enc` audit file and enter the 8-character DES secret key to view the original findings.")

    uploaded_file = st.file_uploader("Upload Encrypted Report (.enc):", type=["enc", "txt"])
    dec_key = st.text_input("Enter 8-char Secret Key:", max_chars=8, type="password", key="dec_key")

    if st.button("Decrypt Report"):
        if not uploaded_file:
            st.warning("Please upload the encrypted `.enc` file first.")
        elif len(dec_key) != 8:
            st.error("Key must be exactly 8 characters for DES!")
        else:
            encrypted_content = uploaded_file.read().decode("utf-8")
            decrypted_data, err = decrypt_audit_report(encrypted_content, dec_key)

            if err:
                st.error(err)
            else:
                st.success(f"Report Decrypted Successfully! Target URL: {decrypted_data['url']}")
                st.metric("Security Score", f"{decrypted_data['score']}%", f"Grade: {decrypted_data['grade']}")
                
                for item in decrypted_data["findings"]:
                    if item["status"] == "Pass":
                        st.info(f"✅ **{item['check']}** - {item['description']}")
                    else:
                        st.warning(f"⚠️ **{item['check']}** ({item['severity']}) - {item['description']}")