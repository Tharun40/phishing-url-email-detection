"""
Phishing URL Detection Function
================================
Simple rule-based function to detect phishing URLs.

Author: Senior Python Developer
Date: January 21, 2026
"""

import re


def detect_phishing_url(url):
    """
    Detects phishing URLs based on simple rule-based checks.
    
    Rules:
    1. Length > 75 characters → PHISHING
    2. Contains '@' symbol → PHISHING
    3. Does not start with https → PHISHING
    4. Contains IP address → PHISHING
    5. Otherwise → SAFE
    
    Args:
        url (str): The URL to check
        
    Returns:
        str: Either "PHISHING" or "SAFE"
    """
    
    # Rule 1: Check if URL length is greater than 75
    if len(url) > 75:
        return "PHISHING"
    
    # Rule 2: Check if URL contains '@' symbol
    if '@' in url:
        return "PHISHING"
    
    # Rule 3: Check if URL starts with https
    if not url.startswith('https'):
        return "PHISHING"
    
    # Rule 4: Check if URL contains IP address
    # IP address pattern: xxx.xxx.xxx.xxx
    ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    if re.search(ip_pattern, url):
        return "PHISHING"
    
    # If none of the phishing rules match, URL is SAFE
    return "SAFE"


# Test the function
if __name__ == "__main__":
    # Test cases
    test_urls = [
        "https://www.google.com",  # SAFE
        "http://www.google.com",   # PHISHING (not https)
        "https://www.very-long-suspicious-url-that-is-definitely-longer-than-seventy-five-characters.com",  # PHISHING (length)
        "https://user@malicious.com",  # PHISHING (@ symbol)
        "https://192.168.1.1/login",  # PHISHING (IP address)
        "https://example.com",  # SAFE
    ]
    
    print("=" * 60)
    print("PHISHING URL DETECTION - TEST RESULTS")
    print("=" * 60)
    
    for url in test_urls:
        result = detect_phishing_url(url)
        print(f"\nURL: {url}")
        print(f"Result: {result}")
    
    print("\n" + "=" * 60)
