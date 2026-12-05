
import unittest

from scripts.auth_log_detector import PATTERNS


class TestAuthDetector(unittest.TestCase):

    def test_login_failure(self):
        line = "login[978]: FAILED LOGIN (1)"
        self.assertRegex(line, PATTERNS["login"])

    def test_sudo_failure(self):
        line = "sudo[1365]: pam_unix(sudo:auth): authentication failure"
        self.assertRegex(line, PATTERNS["sudo"])

    def test_su_failure(self):
        line = "su[1794]: pam_unix(su:auth): authentication failure"
        self.assertRegex(line, PATTERNS["su"])

    def test_successful_login_not_detected(self):
        line = "sshd[1054]: Accepted password for labuser"

        for pattern in PATTERNS.values():
            self.assertNotRegex(line, pattern)


if __name__ == "__main__":
    unittest.main()

