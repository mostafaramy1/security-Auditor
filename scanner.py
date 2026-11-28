import requests

def audit_website(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    results = []
    
    if url.startswith("https://"):
        results.append({
            "check": "HTTPS Encryption",
            "status": "Pass",
            "severity": "Info",
            "description": "The website uses encrypted HTTPS protocol.",
            "remediation": "No action required."
        })
    else:
        results.append({
            "check": "HTTPS Encryption",
            "status": "Fail",
            "severity": "High",
            "description": "The website runs on unencrypted HTTP, exposing data to interception.",
            "remediation": "Enable SSL/TLS certificate and enforce HTTPS redirection."
        })

    try:
        response = requests.get(url, timeout=10)
        
        headers = response.headers

        security_headers = {
            "Strict-Transport-Security": {
                "severity": "Medium",
                "desc": "Protects against protocol downgrade attacks and cookie hijacking.",
                "fix": "Add Strict-Transport-Security header in server configuration."
            },
            "Content-Security-Policy": {
                "severity": "High",
                "desc": "Prevents execution of malicious scripts and mitigates XSS attacks.",
                "fix": "Define trusted content sources using Content-Security-Policy header."
            },
            "X-Frame-Options": {
                "severity": "Medium",
                "desc": "Prevents the site from being embedded in iframes (Clickjacking protection).",
                "fix": "Set X-Frame-Options header to DENY or SAMEORIGIN."
            },
            "X-Content-Type-Options": {
                "severity": "Low",
                "desc": "Prevents browsers from MIME-sniffing a response away from the declared content-type.",
                "fix": "Set X-Content-Type-Options header to nosniff."
            }
        }

        for header, info in security_headers.items():
            if header in headers:
                results.append({
                    "check": f"Header: {header}",
                    "status": "Pass",
                    "severity": "Info",
                    "description": f"Header found with value: ({headers[header]}).",
                    "remediation": "Configured properly."
                })
            else:
                results.append({
                    "check": f"Header: {header}",
                    "status": "Fail",
                    "severity": info["severity"],
                    "description": f"Missing security header. {info['desc']}",
                    "remediation": info["fix"]
                })

        info_headers = ["Server", "X-Powered-By"]
        
        for i_header in info_headers:
            if i_header in headers:
                results.append({
                    "check": f"Info Disclosure: {i_header}",
                    "status": "Fail",
                    "severity": "Low",
                    "description": f"Server exposes version/technology info: ({headers[i_header]}). Attackers can use this to find known exploits.",
                    "remediation": f"Hide or remove the '{i_header}' header in server configuration."
                })
            else:
                results.append({
                    "check": f"Info Disclosure: {i_header}",
                    "status": "Pass",
                    "severity": "Info",
                    "description": f"The '{i_header}' header is hidden.",
                    "remediation": "Configured properly."
                })

        total_checks = len(results)
        passed_checks = 0
        for item in results:
            if item["status"] == "Pass":
                passed_checks += 1
        score = int((passed_checks / total_checks) * 100)

        if score >= 85:
            grade = "A"
        elif score >= 70:
            grade = "B"
        elif score >= 50:
            grade = "C"
        else:
            grade = "F"

        return {
            "url": url,
            "findings": results,
            "score": score,
            "grade": grade,
            "error": None
        }

    except requests.exceptions.RequestException as e:
        return {"url": url, "findings": [], "score": 0, "grade": "F", "error": f"Connection failed: {str(e)}"}