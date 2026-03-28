"""Flask application entry point for PhishGuard X."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from analyzer import analyze_email_threat
from constants import CATEGORY_DEFINITIONS, SAMPLE_LIBRARY


app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


def empty_form_data() -> dict[str, str]:
    return {
        "sender_display_name": "",
        "sender_email_address": "",
        "email_subject": "",
        "email_body": "",
        "urls_text": "",
        "displayed_link_text": "",
        "actual_destination_url": "",
        "raw_headers": "",
    }


@app.get("/")
def index():
    return render_template(
        "index.html",
        sample_library=SAMPLE_LIBRARY,
        category_definitions=CATEGORY_DEFINITIONS,
        form_data=empty_form_data(),
        error=None,
    )


@app.post("/analyze")
def analyze():
    payload = {
        "sender_display_name": request.form.get("sender_display_name", ""),
        "sender_email_address": request.form.get("sender_email_address", ""),
        "email_subject": request.form.get("email_subject", ""),
        "email_body": request.form.get("email_body", ""),
        "urls_text": request.form.get("urls_text", ""),
        "displayed_link_text": request.form.get("displayed_link_text", ""),
        "actual_destination_url": request.form.get("actual_destination_url", ""),
        "raw_headers": request.form.get("raw_headers", ""),
    }
    try:
        analysis_result = analyze_email_threat(payload)
    except ValueError as exc:
        return render_template(
            "index.html",
            sample_library=SAMPLE_LIBRARY,
            category_definitions=CATEGORY_DEFINITIONS,
            form_data=payload,
            error=str(exc),
        ), 400
    return render_template(
        "result.html",
        analysis=analysis_result,
        sample_library=SAMPLE_LIBRARY,
        category_definitions=CATEGORY_DEFINITIONS,
    )


@app.post("/api/analyze")
def analyze_api():
    payload = request.get_json(silent=True) or {}
    try:
        analysis_result = analyze_email_threat(payload)
        return jsonify(analysis_result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "PhishGuard X"})


@app.errorhandler(404)
def handle_not_found(_error):
    return render_template(
        "index.html",
        sample_library=SAMPLE_LIBRARY,
        category_definitions=CATEGORY_DEFINITIONS,
        form_data=empty_form_data(),
        error="The requested page was not found.",
    ), 404


@app.errorhandler(500)
def handle_server_error(_error):
    return render_template(
        "index.html",
        sample_library=SAMPLE_LIBRARY,
        category_definitions=CATEGORY_DEFINITIONS,
        form_data=empty_form_data(),
        error="An unexpected server error occurred during analysis.",
    ), 500


if __name__ == "__main__":
    app.run(debug=True)
