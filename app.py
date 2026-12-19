from flask import Flask, render_template, request, jsonify, make_response
from werkzeug.utils import secure_filename
import pandas as pd
import json
from collections import defaultdict
from io import BytesIO
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, PageBreak, KeepTogether
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

TIMESTAMP_FIELDS = ["timestamp", "time", "datetime", "date", "event_time", "created_at", "logged_at"]
EVENT_FIELDS = ["event", "activity", "action", "description", "message", "type"]
USER_FIELDS = ["user", "username", "account"]
IP_FIELDS = ["ip", "ip_address"]
DEVICE_FIELDS = ["device", "device_id"]


def find_field(record, fields):
    for key in record:
        if str(key).lower().strip() in fields:
            return key
    return None


def read_file(file):
    ext = secure_filename(file.filename).rsplit(".", 1)[-1].lower()

    if ext == "csv":
        return pd.read_csv(file).fillna("").to_dict(orient="records")

    if ext == "json":
        data = json.load(file)

        if isinstance(data, list):
            return data

        if isinstance(data, dict):
            for key in ["events", "logs", "records"]:
                if isinstance(data.get(key), list):
                    return data[key]

            return [data]

    raise ValueError("Unsupported file format")


def analyze_events(events):
    groups = defaultdict(list)
    correlations = []
    anomalies = []

    for event in events:
        if event["user"] != "Unknown":
            groups[("User", event["user"].lower())].append(event)

        if event["ip"] != "Unknown":
            groups[("IP Address", event["ip"])].append(event)

        name = event["event"].lower()

        if "failed login" in name or "login failed" in name:
            anomalies.append({
                **event,
                "severity": "Medium",
                "reason": "Failed login attempt detected."
            })

        elif any(word in name for word in [
            "password reset", "privilege change",
            "account deleted", "permission changed"
        ]):
            anomalies.append({
                **event,
                "severity": "Review",
                "reason": "Sensitive account activity requires verification."
            })

    for (kind, value), records in groups.items():
        if len(records) >= 2:
            sources = sorted(set(record["source"] for record in records))

            correlations.append({
                "type": kind,
                "value": value,
                "count": len(records),
                "sources": sources,
                "cross_source": len(sources) > 1
            })

    failed_groups = defaultdict(list)

    for event in events:
        if "failed login" in event["event"].lower():
            key = event["user"] if event["user"] != "Unknown" else event["ip"]
            failed_groups[key].append(event)

    for key, records in failed_groups.items():
        if len(records) >= 2:
            times = sorted(pd.Timestamp(x["timestamp"]) for x in records)

            if (times[-1] - times[0]).total_seconds() <= 600:
                anomalies.append({
                    "event": "Repeated failed login pattern",
                    "user": key,
                    "ip": "See original events",
                    "source": "Multiple records",
                    "row": "-",
                    "timestamp": times[0].isoformat(),
                    "severity": "High",
                    "reason": f"{len(records)} failed login attempts within 10 minutes."
                })

    return correlations, anomalies


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/upload", methods=["POST"])
def upload_logs():
    files = request.files.getlist("files")

    if not files or not files[0].filename:
        return jsonify({"error": "Please select files."}), 400

    events = []
    invalid = []
    errors = []

    for file in files:
        filename = secure_filename(file.filename)

        if "." not in filename or filename.rsplit(".", 1)[-1].lower() not in {"csv", "json"}:
            errors.append(f"{filename}: Unsupported file format.")
            continue

        try:
            records = read_file(file)

            for index, record in enumerate(records, start=1):
                if not isinstance(record, dict):
                    continue

                time_field = find_field(record, TIMESTAMP_FIELDS)

                if not time_field:
                    invalid.append({
                        "source": filename,
                        "row": index,
                        "reason": "Timestamp field not found."
                    })
                    continue

                timestamp = pd.to_datetime(
                    record.get(time_field), utc=True, errors="coerce"
                )

                if pd.isna(timestamp):
                    invalid.append({
                        "source": filename,
                        "row": index,
                        "reason": "Invalid timestamp format."
                    })
                    continue

                event_field = find_field(record, EVENT_FIELDS)
                user_field = find_field(record, USER_FIELDS)
                ip_field = find_field(record, IP_FIELDS)
                device_field = find_field(record, DEVICE_FIELDS)

                events.append({
                    "timestamp": timestamp.isoformat(),
                    "event": str(record.get(event_field, "Event recorded")) if event_field else "Event recorded",
                    "user": str(record.get(user_field, "Unknown")) if user_field else "Unknown",
                    "ip": str(record.get(ip_field, "Unknown")) if ip_field else "Unknown",
                    "device": str(record.get(device_field, "Unknown")) if device_field else "Unknown",
                    "source": filename,
                    "row": index,
                    "original": record
                })

        except Exception as error:
            errors.append(f"{filename}: {str(error)}")

    events.sort(key=lambda item: item["timestamp"])
    correlations, anomalies = analyze_events(events)

    return jsonify({
        "events": events,
        "invalid": invalid,
        "correlations": correlations,
        "anomalies": anomalies,
        "errors": errors,
        "total": len(events) + len(invalid),
        "valid_count": len(events),
        "invalid_count": len(invalid)
    })


# ==============================================
# PDF REPORT GENERATION
# ==============================================

@app.route("/api/export-pdf", methods=["POST"])
def export_pdf():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid report data."}), 400

    events = data.get("events", [])
    invalid = data.get("invalid", [])
    correlations = data.get("correlations", [])
    anomalies = data.get("anomalies", [])
    errors = data.get("errors", [])
    source_count = data.get("source_count", 0)

    if not all(isinstance(x, list) for x in [
        events, invalid, correlations, anomalies, errors
    ]):
        return jsonify({"error": "Invalid report data structure."}), 400

    if not events and not invalid:
        return jsonify({"error": "No investigation data available."}), 400

    if len(events) > 20000 or len(invalid) > 20000:
        return jsonify({"error": "Report exceeds the supported record limit."}), 413

    def safe(value):
        if value is None:
            return "-"
        return escape(str(value))

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="TRACE-X Investigation Report",
        author="TRACE-X Digital Forensics"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontSize=23,
        leading=29,
        textColor=colors.HexColor("#123B4A"),
        alignment=TA_CENTER,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#087E83"),
        fontSize=13,
        leading=17,
        spaceBefore=15,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="SmallCell",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        wordWrap="CJK"
    ))

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#64748B"),
        fontSize=9,
        spaceAfter=18
    ))

    story = []

    story.append(Spacer(1, 15 * mm))
    story.append(Paragraph("TRACE-X", styles["ReportTitle"]))
    story.append(Paragraph(
        "DIGITAL FORENSIC INVESTIGATION REPORT",
        styles["ReportSubtitle"]
    ))

    story.append(Paragraph(
        "Investigation Overview",
        styles["SectionHeading"]
    ))

    generated = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC")

    summary = [
        ["REPORT INFORMATION", "VALUE"],
        ["Generated on", generated],
        ["Source files", str(source_count)],
        ["Total records", str(len(events) + len(invalid))],
        ["Valid timestamps", str(len(events))],
        ["Invalid records", str(len(invalid))],
        ["Event correlations", str(len(correlations))],
        ["Anomaly findings", str(len(anomalies))]
    ]

    table = Table(summary, colWidths=[65 * mm, 100 * mm], repeatRows=1)

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B4A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#EAF3F5")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5E1E5")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(table)

    # Timeline
    story.append(Paragraph(
        "1. Reconstructed Event Timeline",
        styles["SectionHeading"]
    ))

    timeline_data = [["Timestamp (UTC)", "Event", "User", "IP", "Source / Row"]]

    for item in events:
        timeline_data.append([
            Paragraph(safe(item.get("timestamp")), styles["SmallCell"]),
            Paragraph(safe(item.get("event")), styles["SmallCell"]),
            Paragraph(safe(item.get("user")), styles["SmallCell"]),
            Paragraph(safe(item.get("ip")), styles["SmallCell"]),
            Paragraph(
                safe(item.get("source")) + " / " + safe(item.get("row")),
                styles["SmallCell"]
            )
        ])

    if not events:
        timeline_data.append(["No valid events found.", "", "", "", ""])

    timeline_table = Table(
        timeline_data,
        colWidths=[35 * mm, 43 * mm, 25 * mm, 27 * mm, 35 * mm],
        repeatRows=1
    )

    timeline_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B4A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5E1E5")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(timeline_table)

    # Correlations
    story.append(Paragraph(
        "2. Cross-Source Event Correlations",
        styles["SectionHeading"]
    ))

    correlation_data = [["Entity Type", "Value", "Occurrences", "Sources", "Cross-source"]]

    for item in correlations:
        correlation_data.append([
            Paragraph(safe(item.get("type")), styles["SmallCell"]),
            Paragraph(safe(item.get("value")), styles["SmallCell"]),
            str(item.get("count", 0)),
            Paragraph(safe(", ".join(map(str, item.get("sources", [])))), styles["SmallCell"]),
            "Yes" if item.get("cross_source") else "No"
        ])

    if not correlations:
        correlation_data.append(["No correlations found.", "", "", "", ""])

    corr_table = Table(
        correlation_data,
        colWidths=[25 * mm, 35 * mm, 22 * mm, 65 * mm, 18 * mm],
        repeatRows=1
    )

    corr_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B4A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5E1E5")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(corr_table)

    # Anomalies
    story.append(Paragraph(
        "3. Anomaly Detection Findings",
        styles["SectionHeading"]
    ))

    for index, item in enumerate(anomalies, start=1):
        story.append(KeepTogether([
            Paragraph(
                f"<b>Finding {index}: {safe(item.get('event'))}</b>",
                styles["Normal"]
            ),
            Paragraph(
                "Severity: " + safe(item.get("severity")),
                styles["Normal"]
            ),
            Paragraph(
                "User: " + safe(item.get("user")) +
                " | IP: " + safe(item.get("ip")),
                styles["Normal"]
            ),
            Paragraph(
                "Reason: " + safe(item.get("reason")),
                styles["Normal"]
            ),
            Paragraph(
                "Source: " + safe(item.get("source")) +
                " | Row: " + safe(item.get("row")),
                styles["Normal"]
            ),
            Spacer(1, 5)
        ]))

    if not anomalies:
        story.append(Paragraph(
            "No rule-based anomalies were detected.",
            styles["Normal"]
        ))

    # Evidence
    story.append(Paragraph(
        "4. Evidence Record References",
        styles["SectionHeading"]
    ))

    evidence_data = [["Source File", "Original Row", "Timestamp", "Event"]]

    for item in events:
        evidence_data.append([
            Paragraph(safe(item.get("source")), styles["SmallCell"]),
            safe(item.get("row")),
            Paragraph(safe(item.get("timestamp")), styles["SmallCell"]),
            Paragraph(safe(item.get("event")), styles["SmallCell"])
        ])

    if not events:
        evidence_data.append(["No evidence records.", "", "", ""])

    evidence_table = Table(
        evidence_data,
        colWidths=[42 * mm, 20 * mm, 50 * mm, 53 * mm],
        repeatRows=1
    )

    evidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B4A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5E1E5")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(evidence_table)

    # Data quality
    story.append(Paragraph(
        "5. Data Quality Findings",
        styles["SectionHeading"]
    ))

    quality_data = [["Source File", "Row", "Reason"]]

    for item in invalid:
        quality_data.append([
            Paragraph(safe(item.get("source")), styles["SmallCell"]),
            safe(item.get("row")),
            Paragraph(safe(item.get("reason")), styles["SmallCell"])
        ])

    for error in errors:
        quality_data.append([
            "File processing",
            "-",
            Paragraph(safe(error), styles["SmallCell"])
        ])

    if not invalid and not errors:
        quality_data.append(["-", "-", "No data quality errors reported."])

    quality_table = Table(
        quality_data,
        colWidths=[48 * mm, 20 * mm, 97 * mm],
        repeatRows=1
    )

    quality_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B4A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5E1E5")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(quality_table)

    story.append(Spacer(1, 12))
    story.append(Paragraph(
        "<b>Important:</b> This report contains automated, "
        "rule-based findings from the supplied records. "
        "Anomaly flags are indicators for human review, "
        "not proof of wrongdoing.",
        styles["Normal"]
    ))

    def add_footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.drawString(16 * mm, 10 * mm, "TRACE-X | Digital Forensics")
        canvas.drawRightString(
            A4[0] - 16 * mm,
            10 * mm,
            f"Page {document.page}"
        )
        canvas.restoreState()

    doc.build(
        story,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )

    buffer.seek(0)

    response = make_response(buffer.getvalue())
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = (
        'attachment; filename="TRACE-X-Investigation-Report.pdf"'
    )

    return response


@app.errorhandler(413)
def too_large(error):
    return jsonify({"error": "Maximum upload size is 10 MB."}), 413


if __name__ == "__main__":
    app.run(debug=True)
