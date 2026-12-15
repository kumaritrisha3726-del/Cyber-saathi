"""Flask web server and SQLite scan history API for Cyber Saathi."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import Flask, jsonify, render_template, request

from detector import analyze_submission

app = Flask(__name__)


def get_db_path() -> str:
    return os.environ.get(
        "CYBER_SAATHI_DB_PATH",
        os.path.join(app.root_path, "scans.db"),
    )


def _connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the scans history table if it does not already exist."""
    with _connect_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                input_type TEXT NOT NULL,
                preview TEXT NOT NULL,
                url TEXT NOT NULL,
                message TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                scam_tactic TEXT NOT NULL,
                red_flags_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _build_preview(url: str, message: str) -> str:
    source = url or message
    collapsed = " ".join(source.split())
    if len(collapsed) <= 72:
        return collapsed
    return f"{collapsed[:69]}..."


def _save_scan(
    input_type: str,
    url: str,
    message: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).isoformat()
    preview = _build_preview(url, message)
    red_flags_json = json.dumps(result["red_flags"])

    with _connect_db() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                created_at, input_type, preview, url, message,
                risk_score, risk_level, scam_tactic, red_flags_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                result["input_type"],
                preview,
                url,
                message,
                result["risk_score"],
                result["risk_level"],
                result["scam_tactic"],
                red_flags_json,
            ),
        )
        conn.commit()
        scan_id = cursor.lastrowid

    return {
        "id": scan_id,
        "created_at": created_at,
        "preview": preview,
    }


@app.route("/")
def index() -> str:
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    init_db()
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid request format. Please send JSON data."}), 400

    input_type = str(payload.get("input_type", "both") or "both").strip().lower()
    if input_type not in {"url", "message", "both"}:
        input_type = "both"

    url = str(payload.get("url", "") or "").strip()
    message = str(payload.get("message", "") or "").strip()

    if input_type == "url" and not url:
        return jsonify({"error": "Please paste a website link to check."}), 400
    if input_type == "message" and not message:
        return jsonify({"error": "Please paste a message to check."}), 400
    if input_type == "both" and not url and not message:
        return jsonify({"error": "Please paste a website link or a message to check."}), 400

    result = analyze_submission(input_type=input_type, url=url, message=message)
    saved = _save_scan(input_type=input_type, url=url, message=message, result=result)

    response_data = {**result, **saved}
    return jsonify(response_data), 200


@app.route("/api/history", methods=["GET"])
def api_history():
    init_db()
    with _connect_db() as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, input_type, preview, risk_score, risk_level, scam_tactic, red_flags_json
            FROM scans
            ORDER BY id DESC
            LIMIT 20
            """
        ).fetchall()

    history = [
        {
            "id": row["id"],
            "created_at": row["created_at"],
            "input_type": row["input_type"],
            "preview": row["preview"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "scam_tactic": row["scam_tactic"],
            "red_flags": json.loads(row["red_flags_json"]),
        }
        for row in rows
    ]
    return jsonify({"history": history}), 200


init_db()

if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 5000))
    app.run(host=host, port=port, debug=False)
