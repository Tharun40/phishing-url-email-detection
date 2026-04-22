import unittest

from app import app, detect_phishing_email, detect_phishing_url


class TestPhishingDetection(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_safe_url(self):
        self.assertEqual(detect_phishing_url('https://www.google.com'), 'SAFE')

    def test_phishing_url(self):
        self.assertEqual(detect_phishing_url('http://192.168.1.1/login'), 'PHISHING')

    def test_safe_email(self):
        self.assertEqual(
            detect_phishing_email('Hello team, please review the attached agenda.'),
            'SAFE',
        )

    def test_phishing_email(self):
        self.assertEqual(
            detect_phishing_email('URGENT: Click here to verify your account immediately!'),
            'PHISHING',
        )

    def test_combined_api_url(self):
        response = self.client.post(
            '/api/check',
            json={'url': 'https://www.google.com', 'email': ''},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload['overall_result'], 'SAFE')


if __name__ == '__main__':
    unittest.main()