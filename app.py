# app.py
import os
import json
import sqlite3
from datetime import datetime
from flask import Flask, request, render_template, jsonify, Response
import io, csv

from detection import analyze
from risk import compute_score

DB = "logs.db"
app = Flask(__name__, static_folder="static", template_folder="templates")

def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY,
            ts TEXT,
            snippet TEXT,
            score INTEGER,
            findings TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def save_log(snippet, score, findings):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("INSERT INTO scans (ts, snippet, score, findings) VALUES (?, ?, ?, ?)",
              (datetime.utcnow().isoformat(), snippet[:200], int(score), json.dumps(findings)))
    conn.commit()
    conn.close()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan_text", methods=["POST"])
def scan_text():
    import traceback
    try:
        print("DEBUG: received request")                       # top of function
        # read incoming JSON/form data
        data = request.get_json(silent=True) or request.form or {}
        print("DEBUG: raw request data:", data)

        # make sure text is extracted safely
        if isinstance(data, dict):
            text = data.get("text", "")
        else:
            # request.form case: it's an ImmutableMultiDict - convert to dict then get
            try:
                text = data.get("text", "")
            except Exception:
                text = ""

        print("DEBUG: text =", repr(text))

        # run detection
        findings = analyze(text)
        print("DEBUG: findings (len={}) =".format(len(findings)), findings)

        # compute score, but protect against exceptions
        try:
            score_info = compute_score(findings)
            print("DEBUG: score_info =", score_info)
        except Exception as e:
            print("ERROR: compute_score raised:", e)
            traceback.print_exc()
            score_info = {"score": 100, "deduction": 0, "breakdown": []}

        # save and respond
        try:
            save_log(text, score_info.get("score", 100), findings)
        except Exception as e:
            print("ERROR: save_log raised:", e)
            traceback.print_exc()

        return jsonify({
            "score": score_info.get("score", 100),
            "deduction": score_info.get("deduction", 0),
            "breakdown": score_info.get("breakdown", []),
            "findings": findings
        })
    except Exception as e:
        # top-level catch so we always see the error in the terminal
        print("ERROR: unhandled exception in /api/scan_text:", e)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500
        
@app.route("/api/export_csv", methods=["POST"])
def export_csv():
    data = request.get_json() or {}
    text = data.get("text", "")
    findings = analyze(text)
    score_info = compute_score(findings)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["type", "match", "masked", "context", "weight"])
    for f in findings:
        w = next((b["weight"] for b in score_info["breakdown"] if b["match"] == f["match"] and b["type"] == f["type"]), "")
        writer.writerow([f["type"], f["match"], f.get("masked",""), f.get("context",""), w])

    csv_data = output.getvalue()
    output.close()

    resp = Response(csv_data, mimetype="text/csv")
    resp.headers["Content-Disposition"] = "attachment; filename=scan_report.csv"
    return resp

@app.route("/api/logs", methods=["GET"])
def get_logs():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT id, ts, snippet, score, findings FROM scans ORDER BY id DESC LIMIT 100")
    rows = c.fetchall()
    conn.close()
    logs = []
    for r in rows:
        logs.append({"id": r[0], "ts": r[1], "snippet": r[2], "score": r[3], "findings": json.loads(r[4])})
    return jsonify({"logs": logs})

if __name__ == "__main__":
    app.run(debug=True)

import logging
logging.basicConfig(level=logging.DEBUG)

@app.errorhandler(Exception)
def handle_error(e):
    import traceback
    traceback.print_exc()  # 👈 Prints the error to the terminal
    return {"error": str(e)}, 500