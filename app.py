
import os
import zipfile

from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_file
)

from werkzeug.utils import (
    secure_filename
)

from scanner import scan_code

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer
)

from reportlab.lib.styles import (
    getSampleStyleSheet
)

LAST_REPORT = None


def create_pdf_report(results):

    report_path = "security_report.pdf"

    doc = SimpleDocTemplate(
        report_path
    )

    styles = getSampleStyleSheet()

    content = []

    content.append(
        Paragraph(
            "SecureScan Pro Security Report",
            styles["Title"]
        )
    )

    content.append(
        Spacer(1, 12)
    )

    content.append(
        Paragraph(
            f"Files Scanned: {results['files_scanned']}",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Risk Level: {results['risk_level']}",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            f"Security Grade: {results['security_grade']}",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Risk Score: {results['risk_score']}",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"High Findings: {results['high']}",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Medium Findings: {results['medium']}",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Low Findings: {results['low']}",
            styles["Normal"]
        )
    )

    content.append(
        Spacer(1, 20)
    )

    content.append(
        Paragraph(
            "Security Findings",
            styles["Heading2"]
        )
    )

    for item in results["findings"]:

        content.append(
            Paragraph(
                f"{item['severity']} - "
                f"{item['message']} - "
                f"{item['owasp']}",
                styles["Normal"]
            )
        )

    doc.build(content)

    return report_path


def calculate_results(
    total_high,
    total_medium,
    total_low,
    all_findings,
    files_scanned
):

    risk_score = min(
        100,
        (total_high * 30)
        +
        (total_medium * 15)
        +
        (total_low * 5)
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

        "files_scanned":
        files_scanned,

        "high":
        total_high,

        "medium":
        total_medium,

        "low":
        total_low,

        "risk_score":
        risk_score,

        "risk_level":
        risk_level,

        "security_grade":
        security_grade,

        "findings":
        all_findings
    }


def create_app():

    app = Flask(__name__)

    app.config[
        "MAX_CONTENT_LENGTH"
    ] = 50 * 1024 * 1024

    app.config[
        "UPLOAD_FOLDER"
    ] = "uploads"

    app.config[
        "EXTRACT_FOLDER"
    ] = "extracted_projects"

    os.makedirs(
        app.config["UPLOAD_FOLDER"],
        exist_ok=True
    )

    os.makedirs(
        app.config["EXTRACT_FOLDER"],
        exist_ok=True
    )

    @app.route("/")
    def index():

        return render_template(
            "index.html"
        )

    @app.route(
        "/api/upload",
        methods=["POST"]
    )
    def upload_file():

        global LAST_REPORT

        files = request.files.getlist(
            "file"
        )

        if not files:

            return jsonify(
                {
                    "error":
                    "No files uploaded"
                }
            ), 400

        total_high = 0
        total_medium = 0
        total_low = 0

        all_findings = []

        files_scanned = 0

        supported_extensions = (
            ".py",
            ".js",
            ".java",
            ".html"
        )

        for file in files:

            if file.filename == "":
                continue

            filename = secure_filename(
                file.filename
            )

            filepath = os.path.join(
                app.config[
                    "UPLOAD_FOLDER"
                ],
                filename
            )

            file.save(
                filepath
            )

            # ZIP Upload
            if filename.lower().endswith(
                ".zip"
            ):

                extract_path = os.path.join(
                    app.config[
                        "EXTRACT_FOLDER"
                    ],
                    filename.replace(
                        ".zip",
                        ""
                    )
                )

                os.makedirs(
                    extract_path,
                    exist_ok=True
                )

                with zipfile.ZipFile(
                    filepath,
                    "r"
                ) as zip_ref:

                    zip_ref.extractall(
                        extract_path
                    )

                for root, dirs, files_in_zip in os.walk(
                    extract_path
                ):

                    for zip_file in files_in_zip:

                        if not zip_file.lower().endswith(
                            supported_extensions
                        ):
                            continue

                        full_path = os.path.join(
                            root,
                            zip_file
                        )

                        try:

                            with open(
                                full_path,
                                "r",
                                encoding="utf-8",
                                errors="ignore"
                            ) as f:

                                content = f.read()

                            result = scan_code(
                                content
                            )

                            files_scanned += 1

                            total_high += result[
                                "high"
                            ]

                            total_medium += result[
                                "medium"
                            ]

                            total_low += result[
                                "low"
                            ]

                            all_findings.extend(
                                result[
                                    "findings"
                                ]
                            )

                        except Exception:

                            pass

            else:

                try:

                    with open(
                        filepath,
                        "r",
                        encoding="utf-8",
                        errors="ignore"
                    ) as f:

                        content = f.read()

                    result = scan_code(
                        content
                    )

                    files_scanned += 1

                    total_high += result[
                        "high"
                    ]

                    total_medium += result[
                        "medium"
                    ]

                    total_low += result[
                        "low"
                    ]

                    all_findings.extend(
                        result[
                            "findings"
                        ]
                    )

                except Exception:

                    pass

        results = calculate_results(
            total_high,
            total_medium,
            total_low,
            all_findings,
            files_scanned
        )

        LAST_REPORT = create_pdf_report(
            results
        )

        return jsonify(
            {
                "message":
                "Scan Completed",

                "results":
                results
            }
        )

    @app.route(
        "/download-report"
    )
    def download_report():

        global LAST_REPORT

        if (
            LAST_REPORT is None
            or
            not os.path.exists(
                LAST_REPORT
            )
        ):

            return (
                "No report generated yet",
                404
            )

        return send_file(
            LAST_REPORT,
            as_attachment=True
        )

    return app


app = create_app()

if __name__ == "__main__":

    app.run(
        debug=True,
        use_reloader=False
    )