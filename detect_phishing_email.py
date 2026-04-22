"""
Phishing Email Detection Function
==================================
Simple rule-based function to detect phishing emails.

Author: Senior Python Developer
Date: January 21, 2026
"""

import re


def detect_phishing_email(text):
    """
    Detects phishing emails based on simple rule-based checks.
    
    Rules:
    1. Contains suspicious words (urgent, verify, click, account locked) → PHISHING
    2. Contains suspicious links → PHISHING
    3. Otherwise → SAFE
    
    Args:
        text (str): The email text content to check
        
    Returns:
        str: Either "PHISHING" or "SAFE"
    """
    
    # Convert text to lowercase for case-insensitive matching
    text_lower = text.lower()
    
    # Rule 1: Check for suspicious keywords
    suspicious_words = ['urgent', 'verify', 'click', 'account locked']
    
    for word in suspicious_words:
        if word in text_lower:
            return "PHISHING"
    
    # Rule 2: Check for suspicious links
    # Look for URLs in the email (http:// or https://)
    url_pattern = r'http[s]?://[^\s]+'
    urls_found = re.findall(url_pattern, text)
    
    if urls_found:
        # If any URLs are found, check for suspicious characteristics
        for url in urls_found:
            url_lower = url.lower()
            
            # Check for IP address in URL
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            if re.search(ip_pattern, url):
                return "PHISHING"
            
            # Check for suspicious keywords in URL
            suspicious_url_words = ['login', 'verify', 'account', 'secure', 'update']
            if any(word in url_lower for word in suspicious_url_words):
                return "PHISHING"
            
            # Check for URL shorteners
            url_shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co']
            if any(shortener in url_lower for shortener in url_shorteners):
                return "PHISHING"
    
    # If no phishing rules match, email is SAFE
    return "SAFE"


# Test the function
if __name__ == "__main__":
    # Test cases
    test_emails = [
        "Hello, this is a normal email. Have a great day!",  # SAFE
        "URGENT: Your account will be suspended. Click here now!",  # PHISHING (urgent, click)
        "Please verify your account immediately.",  # PHISHING (verify)
        "Your account has been locked. Contact support.",  # PHISHING (account locked)
        "Check out this link: https://192.168.1.1/login",  # PHISHING (IP address)
        "Visit our website: https://www.example.com/blog",  # SAFE
        "Shortened link: https://bit.ly/abc123",  # PHISHING (URL shortener)
        "Update your info: https://login.suspicious.com",  # PHISHING (suspicious URL)
    ]
    
    print("=" * 70)
    print("PHISHING EMAIL DETECTION - TEST RESULTS")
    print("=" * 70)
    
    for i, email in enumerate(test_emails, 1):
        result = detect_phishing_email(email)
        print(f"\nTest {i}:")
        print(f"Email: {email[:60]}{'...' if len(email) > 60 else ''}")
        print(f"Result: {result}")
    
    print("\n" + "=" * 70)
