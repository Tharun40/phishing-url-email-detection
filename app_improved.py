"""Improved Flask app for phishing URL and email detection."""

from datetime import datetime
import os
import re
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request


app = Flask(__name__)
app.config["DEBUG"] = False
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-before-deploy")


@app.after_request
def add_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"
    return response


def validate_url_format(url):
    if not url or not url.strip():
        return False, "URL field is empty. Please enter a URL to check."
    if len(url) > 2048:
        return False, "URL is too long (max 2048 characters)."

    url_pattern = re.compile(
        r"^(https?://)"
        r"([a-zA-Z0-9.-]+)"
        r"(:[0-9]{1,5})?"
        r"(/.*)?$"
    )
    if not url_pattern.match(url):
        return False, "Invalid URL format. URL must start with http:// or https:// (e.g., https://example.com)"

    parsed = urlparse(url)
    if not parsed.scheme:
        return False, "URL must include http:// or https://"
    if not parsed.netloc:
        return False, "URL must include a valid domain name (e.g., example.com)"

    return True, None


def validate_email_text(text):
    if not text or not text.strip():
        return False, "Email content field is empty. Please enter email text to check."
    if len(text.strip()) < 10:
        return False, "Email content is too short. Please enter at least 10 characters for analysis."
    if len(text) > 50000:
        return False, "Email content is too long (max 50000 characters)."

    return True, None


def detect_phishing_url(url):
    if len(url) > 75:
        return "PHISHING"
    if "@" in url:
        return "PHISHING"
    if not url.startswith("https"):
        return "PHISHING"

    ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    if re.search(ip_pattern, url):
        return "PHISHING"
    return "SAFE"


def detect_phishing_email(text):
    text_lower = text.lower()
    suspicious_words = ["urgent", "verify", "click", "account locked"]
    for word in suspicious_words:
        if word in text_lower:
            return "PHISHING"

    url_pattern = r"http[s]?://[^\s]+"
    urls_found = re.findall(url_pattern, text)
    for url in urls_found:
        url_lower = url.lower()
        ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        if re.search(ip_pattern, url):
            return "PHISHING"

        suspicious_url_words = ["login", "verify", "account", "secure", "update"]
        if any(word in url_lower for word in suspicious_url_words):
            return "PHISHING"

        url_shorteners = ["bit.ly", "tinyurl", "goo.gl", "t.co"]
        if any(shortener in url_lower for shortener in url_shorteners):
            return "PHISHING"

    return "SAFE"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/check-url", methods=["POST"])
def check_url():
    try:
        data = request.get_json(silent=True) or request.form.to_dict()
        url = data.get("url", "").strip()
        if not url:
            return jsonify({"error": "Missing URL parameter. Please provide a URL to check."}), 400

        is_valid, error_message = validate_url_format(url)
        if not is_valid:
            return jsonify({"error": error_message}), 400

        result = detect_phishing_url(url)
        return jsonify({"result": result, "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
    except Exception:
        return jsonify({"error": "Server Error: Unable to process request."}), 500


@app.route("/api/check-email", methods=["POST"])
def check_email():
    try:
        data = request.get_json(silent=True) or request.form.to_dict()
        email_text = data.get("email_text", "").strip()
        if not email_text:
            return jsonify({"error": "Missing email_text parameter. Please provide email content to check."}), 400

        is_valid, error_message = validate_email_text(email_text)
        if not is_valid:
            return jsonify({"error": error_message}), 400

        result = detect_phishing_email(email_text)
        return jsonify({"result": result, "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
    except Exception:
        return jsonify({"error": "Server Error: Unable to process request."}), 500


@app.route("/api/check", methods=["POST"])
def check_combined():
    try:
        data = request.get_json(silent=True) or request.form.to_dict()
        url = data.get("url", "").strip()
        email_text = data.get("email", "").strip()
        if not url and not email_text:
            return jsonify({"error": "No input provided. Please enter either a URL or email content to analyze."}), 400

        result = {
            "overall_result": "SAFE",
            "overall_confidence": 0,
            "all_reasons": [],
            "checked_type": None,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        if url:
            is_valid, error_message = validate_url_format(url)
            if not is_valid:
                return jsonify({"error": error_message}), 400

            url_result = detect_phishing_url(url)
            result["overall_result"] = url_result
            result["checked_type"] = "URL"
            if url_result == "PHISHING":
                result["overall_confidence"] = 85
                result["all_reasons"] = [
                    "URL failed one or more security checks",
                    "Check: Length > 75 characters",
                    "Check: Contains @ symbol",
                    "Check: Does not start with https",
                    "Check: Contains IP address",
                ]
            else:
                result["overall_confidence"] = 15
                result["all_reasons"] = ["URL passed all security checks"]
        else:
            is_valid, error_message = validate_email_text(email_text)
            if not is_valid:
                return jsonify({"error": error_message}), 400

            email_result = detect_phishing_email(email_text)
            result["overall_result"] = email_result
            result["checked_type"] = "EMAIL"
            if email_result == "PHISHING":
                result["overall_confidence"] = 85
                result["all_reasons"] = [
                    "Email contains suspicious patterns",
                    "Check: Suspicious words (urgent, verify, click, account locked)",
                    "Check: Suspicious links or IP addresses",
                    "Check: URL shorteners or malicious URLs",
                ]
            else:
                result["overall_confidence"] = 15
                result["all_reasons"] = ["Email appears to be legitimate"]

        return jsonify(result)
    except Exception:
        return jsonify({"error": "Server Error: Unable to process your request. Please try again."}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)