import unittest
from server import app, API_KEY

class TestAOUN(unittest.TestCase):
    def setUp(self):
        self.c = app.test_client()
        self.h = {'X-API-Key': API_KEY}
    def test_home(self):
        self.assertEqual(self.c.get('/').status_code, 200)
    def test_benign(self):
        self.assertEqual(self.c.get('/?q=hello+world').status_code, 200)
    def test_health_needs_key(self):
        self.assertEqual(self.c.get('/health').status_code, 401)
    def test_health_ok(self):
        r = self.c.get('/health', headers=self.h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()['status'], 'ok')
    def test_sqli_blocked(self):
        self.assertEqual(self.c.get("/health?q=' OR 1=1--", headers=self.h).status_code, 403)
    def test_xss_blocked(self):
        self.assertEqual(self.c.get('/health?q=<script>alert(1)</script>', headers=self.h).status_code, 403)

    def test_rate_limit(self):
        c = app.test_client()
        codes = [c.get('/', environ_base={'REMOTE_ADDR': '1.2.3.4'}).status_code for _ in range(15)]
        self.assertIn(429, codes)

    def test_stats(self):
        self.assertEqual(self.c.get('/stats').status_code, 401)
        r = self.c.get('/stats', headers=self.h)
        self.assertEqual(r.status_code, 200)
        self.assertIn('blocked', r.get_json())

    def test_classification(self):
        from attack_library import detect_attack
        self.assertEqual(detect_attack("' OR 1=1--")['category'], 'SQL Injection')
        self.assertTrue(detect_attack('hacked by me')['blocked'])
        self.assertFalse(detect_attack('hello world')['blocked'])

if __name__ == '__main__':
    unittest.main(verbosity=2)
