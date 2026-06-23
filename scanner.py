
import re

def scan_code(content):

    findings = []

    rules = [

        (
            r"os\.system",
            "HIGH",
            "Command Injection Risk",
            "OWASP A03:2021 - Injection"
        ),

        (
            r"eval\(",
            "HIGH",
            "Unsafe Code Execution",
            "OWASP A03:2021 - Injection"
        ),

        (
            r"password\s*=",
            "HIGH",
            "Hardcoded Password",
            "OWASP A07:2021 - Identification and Authentication Failures"
        ),

        (
            r"createStatement\(",
            "HIGH",
            "Possible SQL Injection",
            "OWASP A03:2021 - Injection"
        ),

        (
            r"Runtime\.getRuntime\(\)\.exec",
            "HIGH",
            "Dangerous Command Execution",
            "OWASP A03:2021 - Injection"
        ),

        (
            r"<input",
            "LOW",
            "Input Validation Required",
            "OWASP A04:2021 - Insecure Design"
        ),

        (
            r"md5\(",
            "MEDIUM",
            "Weak Cryptographic Algorithm",
            "OWASP A02:2021 - Cryptographic Failures"
        ),

        (
            r"api_key\s*=",
            "HIGH",
            "Hardcoded API Key",
            "OWASP A07:2021 - Identification and Authentication Failures"
        )
    ]

    high = 0
    medium = 0
    low = 0

    for pattern, severity, message, owasp in rules:

        if re.search(
            pattern,
            content,
            re.IGNORECASE
        ):

            findings.append({

                "severity":
                severity,

                "message":
                message,

                "owasp":
                owasp

            })

            if severity == "HIGH":

                high += 1

            elif severity == "MEDIUM":

                medium += 1

            else:

                low += 1

    risk_score = min(
        100,
        (high * 30) +
        (medium * 15) +
        (low * 5)
    )

    if risk_score >= 90:

        risk_level = "CRITICAL"
        security_grade = "F"

    elif risk_score >= 70:

        risk_level = "HIGH"
        security_grade = "D"

    elif risk_score >= 50:

        risk_level = "MEDIUM"
        security_grade = "C"

    elif risk_score >= 30:

        risk_level = "LOW"
        security_grade = "B"

    else:

        risk_level = "SAFE"
        security_grade = "A"

    return {

        "files_scanned": 1,

        "high": high,

        "medium": medium,

        "low": low,

        "risk_score": risk_score,

        "risk_level": risk_level,

        "security_grade": security_grade,

        "findings": findings

    }