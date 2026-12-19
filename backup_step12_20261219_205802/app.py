from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename
import pandas as pd
import json
from collections import defaultdict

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

        elif any(word in name for word in ["password reset", "privilege change", "account deleted", "permission changed"]):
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

@app.errorhandler(413)
def too_large(error):
    return jsonify({"error": "Maximum upload size is 10 MB."}), 413

if __name__ == "__main__":
    app.run(debug=True)
