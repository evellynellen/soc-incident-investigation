import unittest

from scripts.auth_log_detector import SAMPLE_LOG, analyze, detect_alerts, parse_line


def ssh(time, result="Failed", ip="192.0.2.10"):
    return parse_line(
        f"2026-12-10T{time}-03:00 lab-vm sshd[1]: "
        f"{result} password for lab-user from {ip} port 5000 ssh2"
    )


def rules(events):
    return [alert["rule"] for alert in detect_alerts(events)]


class TestParser(unittest.TestCase):

    def test_ssh_failure_fields(self):
        event = ssh("14:00:00")
        self.assertEqual(
            (event["service"], event["result"], event["user"], event["ip"]),
            ("ssh", "failure", "lab-user", "192.0.2.10"),
        )

    def test_invalid_user(self):
        event = parse_line("Dec 10 14:00:00 lab-vm sshd[1]: Failed password for "
                           "invalid user admin from 192.0.2.20 port 1 ssh2")
        self.assertEqual(event["user"], "admin")

    def test_sudo_without_pid(self):
        event = parse_line("2026-12-10T14:00:00.123456-03:00 lab-vm sudo: "
                           "pam_unix(sudo:auth): authentication failure; user=lab-user")
        self.assertEqual((event["service"], event["user"]), ("sudo", "lab-user"))

    def test_su_login_shell(self):
        event = parse_line("Dec 10 14:00:00 lab-vm su[1]: "
                           "pam_unix(su-l:auth): authentication failure; user=root")
        self.assertEqual(event["service"], "su")

    def test_login_is_not_counted_twice(self):
        head = "Dec 10 14:00:00 lab-vm login[1]: "
        lines = [head + "pam_unix(login:auth): authentication failure; user=lab-user",
                 head + "FAILED LOGIN (1) on '/dev/tty1' FOR 'lab-user', Authentication failure"]
        self.assertEqual(len([line for line in lines if parse_line(line)]), 1)

    def test_unrelated_line_is_ignored(self):
        self.assertIsNone(parse_line("Dec 10 14:00:00 lab-vm cron[1]: session opened"))


class TestRules(unittest.TestCase):

    def test_below_threshold(self):
        self.assertEqual(rules([ssh(f"14:0{i}:00") for i in range(4)]), [])

    def test_brute_force_alerts_once(self):
        self.assertEqual(rules([ssh(f"14:00:0{i}") for i in range(8)]), ["SSH_BRUTE_FORCE"])

    def test_failures_outside_window(self):
        self.assertEqual(rules([ssh(f"14:{i:02d}:00") for i in (0, 10, 20, 30, 40)]), [])

    def test_different_ips_are_not_summed(self):
        self.assertEqual(rules([ssh(f"14:00:0{i}", ip=f"192.0.2.{i}") for i in range(6)]), [])

    def test_success_after_brute_force(self):
        events = [ssh(f"14:00:0{i}") for i in range(5)] + [ssh("14:01:00", "Accepted")]
        self.assertEqual(rules(events), ["SSH_BRUTE_FORCE", "SSH_SUCCESS_AFTER_BRUTE_FORCE"])

    def test_sample_log(self):
        events, alerts = analyze(SAMPLE_LOG)
        self.assertEqual(len(events), 9)
        self.assertEqual([a["severity"] for a in alerts], ["MÉDIA", "ALTA"])


if __name__ == "__main__":
    unittest.main()
