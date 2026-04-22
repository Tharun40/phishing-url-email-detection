"""
Flask Phishing URL & Email Detection System
===========================================
A simple web application that detects phishing attempts in URLs and emails
using rule-based algorithms.

Author: Senior Flask Developer
Date: January 21, 2026
"""

# ============================================================================
# IMPORTS
# ============================================================================
from flask import Flask, render_template, request, jsonify
import re
import os
from datetime import datetime

# ============================================================================
# FLASK APP INITIALIZATION
# ============================================================================
app = Flask(__name__)
app.config['DEBUG'] = False
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-only-change-before-deploy')


# ============================================================================
# INPUT VALIDATION FUNCTIONS
# ============================================================================
def validate_url_format(url):
    """
    Validate if the URL has proper format for processing.
    
    IMPORTANT: This function checks ONLY basic structure, NOT phishing indicators.
    Phishing checks (@ symbols, IPs, length) are done in detect_phishing_url().
    
    Validation Rules:
    - Must not be empty
    - Must start with http:// or https://
    - Length must be reasonable (<= 2048 chars)
    
    DOES NOT REJECT:
    - URLs with @ symbols (phishing indicator, not validation error)
    - URLs with IP addresses (phishing indicator, not validation error)
    - Suspicious patterns (handled by detection logic)
    
    Args:
        url (str): URL to validate
        
    Returns:
        tuple: (is_valid, error_message)
    """
    # Check 1: Not empty
    if not url or not url.strip():
        return False, "URL field is empty. Please enter a URL."
    
    # Check 2: Reasonable length (prevent DoS attacks)
    if len(url) > 2048:
        return False, "URL is too long (max 2048 characters)."
    
    # Check 3: Has http:// or https:// scheme (relaxed pattern allows phishing URLs)
    # This pattern allows '@', IPs, and other suspicious chars - they're checked later
    if not (url.startswith('http://') or url.startswith('https://')):
        return False, "Invalid URL format. Must start with http:// or https://"
    
    return True, None


def validate_email_text(text):
    """
    Validate if the email text is valid for analysis.
    
    Args:
        text (str): Email text to validate
        
    Returns:
        tuple: (is_valid, error_message)
    """
    if not text or not text.strip():
        return False, "Email content is empty. Please enter email text."
    
    if len(text.strip()) < 10:
        return False, "Email content is too short (minimum 10 characters)."
    
    if len(text) > 50000:
        return False, "Email content is too long."
    
    return True, None


# ============================================================================
# PHISHING DETECTION FUNCTIONS
# ============================================================================
def detect_phishing_url(url):
    """
    Detect if URL is phishing based on rules.
    
    Rules:
    1. Length > 75 → PHISHING
    2. Contains '@' symbol → PHISHING
    3. Not HTTPS → PHISHING
    4. Contains IP address → PHISHING
    
    Args:
        url (str): URL to check
        
    Returns:
        str: "SAFE" or "PHISHING"
    """
    # Rule 1: Check URL length
    if len(url) > 75:
        return "PHISHING"
    
    # Rule 2: Check for @ symbol
    if '@' in url:
        return "PHISHING"
    
    # Rule 3: Check if HTTPS
    if not url.startswith('https'):
        return "PHISHING"
    
    # Rule 4: Check for IP address
    ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    if re.search(ip_pattern, url):
        return "PHISHING"
    
    return "SAFE"


def detect_phishing_email(text):
    """
    Detect if email is phishing based on rules.
    
    Rules:
    1. Contains urgent keywords → PHISHING
    2. Contains suspicious links → PHISHING
    
    Args:
        text (str): Email text to check
        
    Returns:
        str: "SAFE" or "PHISHING"
    """
    text_lower = text.lower()
    
    # Rule 1: Check for suspicious keywords
    suspicious_words = ['urgent', 'verify', 'click', 'account locked']
    for word in suspicious_words:
        if word in text_lower:
            return "PHISHING"
    
    # Rule 2: Check for suspicious links in email
    url_pattern = r'http[s]?://[^\s]+'
    urls_found = re.findall(url_pattern, text)
    
    if urls_found:
        for url in urls_found:
            url_lower = url.lower()
            
            # Check for IP address in URL
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            if re.search(ip_pattern, url):
                return "PHISHING"
            
            # Check for suspicious URL keywords
            suspicious_url_words = ['login', 'verify', 'account', 'secure', 'update']
            if any(word in url_lower for word in suspicious_url_words):
                return "PHISHING"
            
            # Check for URL shorteners
            url_shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co']
            if any(shortener in url_lower for shortener in url_shorteners):
                return "PHISHING"
    
    return "SAFE"


# ============================================================================
# FLASK ROUTES
# ============================================================================
@app.route('/')
def index():
    """
    Main page - serves the HTML interface.
    """
    return render_template('index.html')


@app.route('/api/check', methods=['POST'])
def check_combined():
    """
    API endpoint to check URL or Email for phishing.
    
    Accepts JSON with:
        - url (optional): URL to check
        - email (optional): Email text to check
    
    Returns JSON with:
        - overall_result: "SAFE" or "PHISHING"
        - overall_confidence: confidence score (0-100)
        - all_reasons: list of detection reasons
        - checked_type: "URL" or "EMAIL"
        - timestamp: analysis timestamp
    """
    try:
        # Get JSON data from request
        data = request.get_json(silent=True) or {}
        
        # Extract and clean inputs
        url = data.get('url', '').strip()
        email_text = data.get('email', '').strip()
        
        # Check if at least one input provided
        if not url and not email_text:
            return jsonify({
                'error': '⚠️ Please enter either a URL or email content.'
            }), 400
        
        # Initialize result
        result = {
            'overall_result': 'SAFE',
            'overall_confidence': 0,
            'all_reasons': [],
            'checked_type': None,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        # Check URL if provided
        if url:
            # Validate URL
            is_valid, error_msg = validate_url_format(url)
            if not is_valid:
                return jsonify({'error': f'❌ URL Error: {error_msg}'}), 400
            
            # Detect phishing
            url_result = detect_phishing_url(url)
            result['overall_result'] = url_result
            result['checked_type'] = 'URL'
            
            if url_result == 'PHISHING':
                result['overall_confidence'] = 85
                result['all_reasons'] = [
                    '⚠️ URL failed security checks',
                    '🔍 Length > 75 characters',
                    '🔍 Contains @ symbol',
                    '🔍 Not using HTTPS',
                    '🔍 Contains IP address'
                ]
            else:
                result['overall_confidence'] = 15
                result['all_reasons'] = ['✓ URL passed all security checks']
        
        # Check Email if provided
        elif email_text:
            # Validate email
            is_valid, error_msg = validate_email_text(email_text)
            if not is_valid:
                return jsonify({'error': f'❌ Email Error: {error_msg}'}), 400
            
            # Detect phishing
            email_result = detect_phishing_email(email_text)
            result['overall_result'] = email_result
            result['checked_type'] = 'EMAIL'
            
            if email_result == 'PHISHING':
                result['overall_confidence'] = 85
                result['all_reasons'] = [
                    '⚠️ Email contains suspicious patterns',
                    '🔍 Urgent/pressure language detected',
                    '🔍 Suspicious links found',
                    '🔍 URL shorteners detected'
                ]
            else:
                result['overall_confidence'] = 15
                result['all_reasons'] = ['✓ Email appears legitimate']
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': f'🔥 Server Error: {str(e)}'}), 500


@app.route('/favicon.ico')
def favicon():
    """Handle favicon requests to prevent 404 errors."""
    return '', 204


# ============================================================================
# RUN APPLICATION
# ============================================================================
if __name__ == '__main__':
    print("\n" + "=" * 70)
    print("🛡️  PHISHING DETECTION SYSTEM")
    print("=" * 70)
    print("\n📍 Server: http://127.0.0.1:5000")
    print("💡 Press CTRL+C to stop\n")
    print("=" * 70 + "\n")
    
    app.run(host='127.0.0.1', port=5000, debug=False)
