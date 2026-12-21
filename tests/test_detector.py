import unittest
from detector import analyze_url,run_lab
class DetectorTests(unittest.TestCase):
 def test_lab_cases(self):
  r=run_lab();self.assertEqual(r['passed'],r['total'])
 def test_reject_non_http(self):
  with self.assertRaises(ValueError):analyze_url('file:///etc/passwd')
 def test_safe_example(self):self.assertEqual(analyze_url('https://example.test/help')['level'],'low')
 def test_ip_http(self):self.assertEqual(analyze_url('http://192.0.2.10/account/login')['level'],'high')
if __name__=='__main__':unittest.main()
