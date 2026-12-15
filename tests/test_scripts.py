"""Testes locais dos scripts (não precisam de Wazuh nem FortiGate).

    python3 -m unittest discover -s tests -v
"""
import importlib.machinery
import importlib.util
import ipaddress
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


slack = load("custom_slack", ROOT / "wazuh-manager/integrations/custom-slack")
ar = load("fgt_quarantine", ROOT / "wazuh-manager/active-response/fortigate-quarantine.py")


class SanitizeTest(unittest.TestCase):
    def test_query_string(self):
        out = slack.sanitize("/login.php?user=admin&password=SuperSecret123!&token=abc")
        self.assertNotIn("SuperSecret123!", out)
        self.assertNotIn("token=abc", out)
        self.assertIn("user=admin", out)

    def test_json_body(self):
        out = slack.sanitize('{"senha": "123456", "nome": "x"}')
        self.assertNotIn("123456", out)

    def test_bearer_and_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
        self.assertNotIn(jwt, slack.sanitize(f"Authorization: Bearer {jwt}"))
        self.assertNotIn(jwt, slack.sanitize(f"/api?x={jwt}"))

    def test_cpf_cnpj_email(self):
        out = slack.sanitize("123.456.789-09 12.345.678/0001-90 fulano@exemplo.com.br")
        self.assertNotIn("123.456.789-09", out)
        self.assertNotIn("12.345.678/0001-90", out)
        self.assertNotIn("fulano", out)
        self.assertIn("exemplo.com.br", out)

    def test_truncate(self):
        self.assertLessEqual(len(slack.sanitize("a" * 5000)), slack.MAX_FIELD + 1)

    def test_description_is_sanitized(self):
        alert = {"rule": {"id": "100561", "level": 15,
                          "description": "RCE em /x?cmd=id&password=abc"},
                 "data": {"srcip": "192.168.10.100"}}
        payload = slack.build_payload(alert)
        self.assertNotIn("password=abc", payload["attachments"][0]["text"])


class AllowlistTest(unittest.TestCase):
    conf = {"ALLOWLIST": "192.168.20.0/24, 10.0.0.1/32"}

    def test_protected(self):
        for ip in ("127.0.0.1", "192.168.20.200", "10.0.0.1", "0.0.0.0"):
            self.assertTrue(ar.is_protected(ipaddress.ip_address(ip), self.conf), ip)

    def test_not_protected(self):
        self.assertFalse(ar.is_protected(ipaddress.ip_address("192.168.10.100"), self.conf))


class FakeFgt:
    def __init__(self, syslog):
        self.syslog = syslog

    def call(self, method, path, payload=None, query=""):
        if path.endswith("log.syslogd/setting"):
            return {"results": self.syslog}
        return {"results": []}


class HealthcheckTest(unittest.TestCase):
    def test_ok(self):
        ar.healthcheck(FakeFgt({"status": "enable", "server": "192.168.20.200"}), "g", "192.168.20.200")

    def test_wrong_server(self):
        with self.assertRaises(RuntimeError):
            ar.healthcheck(FakeFgt({"status": "enable", "server": "192.0.2.9"}), "g", "192.168.20.200")

    def test_disabled(self):
        with self.assertRaises(RuntimeError):
            ar.healthcheck(FakeFgt({"status": "disable", "server": "192.168.20.200"}), "g", "192.168.20.200")


class ExpiryTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ar.expiry_from_comment("Wazuh active response expira=1797343532"), 1797343532)

    def test_missing(self):
        self.assertIsNone(ar.expiry_from_comment("criado manualmente"))
        self.assertIsNone(ar.expiry_from_comment(None))


if __name__ == "__main__":
    unittest.main()
