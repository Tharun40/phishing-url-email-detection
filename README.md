# 🛡️ Phishing URL & Email Detection System

A Flask-based web application that detects phishing attempts in URLs and emails using rule-based algorithms.

## 📋 Table of Contents
- [Features](#features)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Security Features](#security-features)
- [Detection Rules](#detection-rules)
- [Testing](#testing)
- [Production Deployment](#production-deployment)
- [Future Improvements](#future-improvements)

## ✨ Features

- **URL Phishing Detection**: Analyzes URLs for common phishing indicators
- **Email Phishing Detection**: Scans email content for suspicious patterns
- **Real-time Analysis**: Instant results with confidence scoring
- **Modern UI**: Responsive dark-themed cybersecurity interface
- **Input Validation**: Comprehensive validation and sanitization
- **Security Headers**: Protection against common web vulnerabilities

## 📁 Project Structure

```
Phishing URL/
├── app.py                  # Main Flask application
├── app_improved.py         # Alternative Flask app with API-focused routes
├── detect_phishing_url.py  # Standalone URL detector
├── detect_phishing_email.py # Standalone email detector
├── templates/
│   └── index.html          # Frontend interface
├── static/
│   └── css/
│       └── style.css       # Cybersecurity-themed styling
├── requirements.txt        # Python dependencies
├── .gitignore              # Git ignore rules
├── .env.example            # Example environment file
├── test_inputs.txt         # Test cases for validation
└── README.md               # This file
```

## 🚀 Installation

### Prerequisites
- Python 3.7 or higher
- pip (Python package manager)

### Steps

1. **Clone or download the project**
   ```bash
   cd "d:\projects\Phishing URL"
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Verify files are present**
   - app.py (or app_improved.py)
   - templates/index.html
   - static/css/style.css

## 💻 Usage

### Running the Application

1. **Start the Flask server**
   ```bash
   python app.py
   ```
   
   Or use the improved version:
   ```bash
   python app_improved.py
   ```

2. **Open your browser**
   Navigate to: `http://127.0.0.1:5000`

3. **Test the system**
   - Enter a URL in the URL field OR
   - Paste email content in the email textarea
   - Click "Analyze for Phishing"
   - View results (SAFE in green, PHISHING in red)

### Using Test Inputs

See `test_inputs.txt` for pre-made test cases:
- 3 Safe URLs
- 3 Phishing URLs
- 2 Safe Emails
- 2 Phishing Emails

## 🔒 Security Features

### Implemented Security Measures

1. **Input Validation**
   - URL format validation
   - Length restrictions (prevents DoS)
   - Empty input checks
   - Whitespace trimming

2. **Security Headers**
   - `X-Frame-Options: DENY` (prevents clickjacking)
   - `X-Content-Type-Options: nosniff` (prevents MIME sniffing)
   - `X-XSS-Protection: 1; mode=block` (XSS protection)
   - `Content-Security-Policy` (restricts resource loading)

3. **Request Limiting**
   - Maximum request size: 1MB
   - Maximum URL length: 2048 characters
   - Maximum email length: 50KB

4. **Error Handling**
   - User-friendly error messages
   - No sensitive data in error responses
   - Graceful exception handling

## 📊 Detection Rules

### URL Phishing Detection

| Rule | Description | Indicator |
|------|-------------|-----------|
| Length > 75 | Phishing URLs are often very long | PHISHING |
| Contains '@' | Used to obfuscate real destination | PHISHING |
| No HTTPS | Legitimate sites use HTTPS | PHISHING |
| IP Address | Uses IP instead of domain name | PHISHING |

### Email Phishing Detection

| Rule | Description | Indicator |
|------|-------------|-----------|
| Urgent keywords | "urgent", "verify", "click", "account locked" | PHISHING |
| IP in URLs | Email contains URLs with IP addresses | PHISHING |
| URL shorteners | bit.ly, tinyurl, goo.gl, t.co | PHISHING |
| Suspicious URLs | URLs with "login", "verify", "account", etc. | PHISHING |

## 🧪 Testing
### Manual Testing

Use the test inputs from `test_inputs.txt`:

**Safe URL Example:**
```
https://www.google.com
```
Expected Result: ✅ SAFE

**Phishing URL Example:**
```
http://192.168.1.100/secure/login
```
Expected Result: ❌ PHISHING

**Safe Email Example:**
```
Hello Team, I hope this message finds you well...
```
Expected Result: ✅ SAFE

**Phishing Email Example:**
```
URGENT: Click here to verify your account immediately!
```
Expected Result: ❌ PHISHING

### Automated Testing

Create `test_app.py`:
```python
import unittest
from app_improved import detect_phishing_url, detect_phishing_email

class TestPhishingDetection(unittest.TestCase):
    def test_safe_url(self):
        result = detect_phishing_url("https://www.google.com")
        self.assertEqual(result, "SAFE")
    
    def test_phishing_url(self):
        result = detect_phishing_url("http://192.168.1.1/login")
        self.assertEqual(result, "PHISHING")

if __name__ == '__main__':
    unittest.main()
```

Run tests:
```bash
python test_app.py
```

## 🚀 Production Deployment

### ⚠️ IMPORTANT: Do Not Use Flask Development Server in Production

### Production Checklist

- [ ] **Set `DEBUG = False`** in app.py
- [ ] **Use environment variables** for secrets
- [ ] **Deploy with production WSGI server**
- [ ] **Enable HTTPS/SSL**
- [ ] **Implement rate limiting**
- [ ] **Set up logging and monitoring**
- [ ] **Use reverse proxy** (nginx/Apache)
- [ ] **Regular security audits**

### Recommended Production Setup

#### Using Gunicorn (Recommended)

1. Install Gunicorn:
   ```bash
   pip install gunicorn
   ```

2. Run application:
   ```bash
   gunicorn -w 4 -b 0.0.0.0:5000 app:app
   ```

#### Using uWSGI

1. Install uWSGI:
   ```bash
   pip install uwsgi
   ```

2. Run application:
   ```bash
   uwsgi --http :5000 --wsgi-file app.py --callable app
   ```

#### Nginx Configuration Example

```nginx
server {
    listen 80;
    server_name yourdomain.com;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### Environment Variables

Create a local `.env` file if you want to override defaults:
```
SECRET_KEY=your-random-secret-key-here
```

The repository includes `.env.example` as a template.

## 🔧 Configuration

### app.py Configuration Options

```python
# Debug mode disabled by default
app.config['DEBUG'] = False

# Request size limit
app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024  # 1MB

# Secret key (override with the SECRET_KEY environment variable)
app.config['SECRET_KEY'] = 'dev-only-change-before-deploy'
```

### Detection Tuning

Adjust thresholds in detection functions:

```python
# In detect_phishing_url()
URL_LENGTH_THRESHOLD = 75  # Adjust as needed

# In validate_email_text()
MIN_EMAIL_LENGTH = 10      # Minimum characters
MAX_EMAIL_LENGTH = 50000   # Maximum characters
```

## 📈 Future Improvements

### Short-term Enhancements

- [ ] Add machine learning model integration
- [ ] Implement database for logging results
- [ ] Add API rate limiting
- [ ] Create admin dashboard
- [ ] Export results to PDF/CSV

### Long-term Goals

- [ ] Multi-language support
- [ ] Real-time threat intelligence integration
- [ ] Browser extension
- [ ] Mobile application
- [ ] Email header analysis
- [ ] Domain reputation checking
- [ ] SSL certificate validation

## 🐛 Troubleshooting

### Common Issues

**Issue: "Address already in use"**
```bash
# Solution: Change port or kill existing process
python app.py --port 5001
```

**Issue: "index.html not found"**
```bash
# Solution: Ensure templates/index.html exists and app.py is using the templates folder
ls -la templates/index.html
```

**Issue: "Module 'flask' not found"**
```bash
# Solution: Install Flask
pip install flask
```

## 📝 Code Style & Best Practices

### Python Code Standards
- PEP 8 compliant
- Comprehensive docstrings
- Type hints (where appropriate)
- Descriptive variable names
- Modular function design

### Security Best Practices
- Input validation on all endpoints
- Error messages don't leak sensitive data
- Security headers on all responses
- HTTPS recommended for production
- Regular dependency updates

## 📄 License

This project is for educational purposes. Use at your own risk.

## 👥 Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Create a Pull Request

## 📞 Support

For issues or questions:
- Check `test_inputs.txt` for examples
- Review error messages carefully
- Ensure all files are in the same directory
- Verify Flask is installed: `pip show flask`

## 🎓 Learning Resources

- [Flask Documentation](https://flask.palletsprojects.com/)
- [OWASP Web Security](https://owasp.org/)
- [Python Security Best Practices](https://python.readthedocs.io/en/stable/library/security_warnings.html)

---

**Version:** 1.0  
**Last Updated:** January 21, 2026  
**Author:** Senior Flask Developer
