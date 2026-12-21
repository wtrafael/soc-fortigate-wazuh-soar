"""Testes locais dos scripts (não precisam de Wazuh nem FortiGate).

    python3 -m unittest discover -s tests -v
"""
import importlib.machinery
import importlib.util
import ipaddress
import pathlib
import tempfile
import os
import re
import json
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


class AbuseIpdbTest(unittest.TestCase):
    sample = {"abuseConfidenceScore": 100, "totalReports": 845, "countryCode": "NL", "isp": "Exemplo Hosting"}

    def test_private_not_queried(self):
        called = []
        rep = slack.abuseipdb_reputation("192.168.10.100", "k", fetch=lambda ip: called.append(ip))
        self.assertIsNone(rep)
        self.assertEqual(called, [])

    def test_without_key(self):
        self.assertIsNone(slack.abuseipdb_reputation("8.8.8.8", None, fetch=lambda ip: self.sample))

    def test_cache(self):
        calls = []

        def fetch(ip):
            calls.append(ip)
            return self.sample

        with tempfile.TemporaryDirectory() as d:
            cache = f"{d}/cache.json"
            first = slack.abuseipdb_reputation("8.8.8.8", "k", cache_path=cache, fetch=fetch)
            second = slack.abuseipdb_reputation("8.8.8.8", "k", cache_path=cache, fetch=fetch)
        self.assertEqual(first, second)
        self.assertIn("score 100/100", first)
        self.assertEqual(len(calls), 1)

    def test_failure_does_not_block(self):
        def fetch(ip):
            raise TimeoutError()

        with tempfile.TemporaryDirectory() as d:
            rep = slack.abuseipdb_reputation("8.8.8.8", "k", cache_path=f"{d}/c.json", fetch=fetch)
        self.assertEqual(rep, "indisponível")

    def test_field_in_payload(self):
        alert = {"rule": {"id": "100515", "level": 12, "description": "x"}, "data": {"srcip": "8.8.8.8"}}
        fields = slack.build_payload(alert, "score 100/100")["attachments"][0]["fields"]
        self.assertIn("Reputação (AbuseIPDB)", [f["title"] for f in fields])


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

    def test_tls_required(self):
        plain = {"status": "enable", "server": "192.168.20.200", "mode": "udp", "enc-algorithm": "disable"}
        tls = {"status": "enable", "server": "192.168.20.200", "mode": "reliable", "enc-algorithm": "high"}
        ar.healthcheck(FakeFgt(plain), "g", "192.168.20.200")  # sem exigir TLS, passa
        ar.healthcheck(FakeFgt(tls), "g", "192.168.20.200", require_tls=True)
        with self.assertRaises(RuntimeError):
            ar.healthcheck(FakeFgt(plain), "g", "192.168.20.200", require_tls=True)

    def test_disabled(self):
        with self.assertRaises(RuntimeError):
            ar.healthcheck(FakeFgt({"status": "disable", "server": "192.168.20.200"}), "g", "192.168.20.200")


class ProgressiveTest(unittest.TestCase):
    tiers = [300, 3600, 86400]

    def test_ttl(self):
        self.assertEqual(ar.ttl_for(1, self.tiers), 300)
        self.assertEqual(ar.ttl_for(2, self.tiers), 3600)
        self.assertEqual(ar.ttl_for(7, self.tiers), 86400)

    def test_parse_tiers_fallback(self):
        self.assertEqual(ar.parse_tiers({"TIERS": "", "TTL": "300"}), [300])
        self.assertEqual(ar.parse_tiers({"TIERS": "300,3600", "TTL": "300"}), [300, 3600])

    def test_window(self):
        with tempfile.TemporaryDirectory() as d:
            f = f"{d}/sub/offenses.json"
            self.assertEqual(ar.record_offense(f, "192.0.2.1", 100, now=1000), 1)
            self.assertEqual(ar.record_offense(f, "192.0.2.1", 100, now=1050), 2)
            # a primeira saiu da janela
            self.assertEqual(ar.record_offense(f, "192.0.2.1", 100, now=1120), 2)
            # outro IP não interfere
            self.assertEqual(ar.record_offense(f, "192.0.2.2", 100, now=1120), 1)

    def test_fmt(self):
        self.assertEqual(ar.fmt_duration(300), "5min")
        self.assertEqual(ar.fmt_duration(86400), "24h")


class CtiTest(unittest.TestCase):
    def net(self, cidr):
        return ipaddress.ip_network(cidr)

    def test_cdb_keys_octet_boundaries(self):
        self.assertEqual(ar.cdb_keys(self.net("8.8.8.8/32")), ["8.8.8.8"])
        self.assertEqual(ar.cdb_keys(self.net("8.8.8.0/24")), ["8.8.8."])
        self.assertEqual(ar.cdb_keys(self.net("8.8.0.0/16")), ["8.8."])

    def test_cdb_keys_expands_without_widening(self):
        keys = ar.cdb_keys(self.net("1.10.16.0/20"))
        self.assertEqual(len(keys), 16)
        self.assertEqual(keys[0], "1.10.16.")
        self.assertEqual(keys[-1], "1.10.31.")
        self.assertEqual(len(ar.cdb_keys(self.net("8.8.8.0/30"))), 4)

    def test_cdb_keys_rejects_huge(self):
        self.assertEqual(ar.cdb_keys(self.net("4.0.0.0/6")), [])

    def test_parse_spamhaus(self):
        text = '{"cidr":"1.10.16.0/20","sblid":"SBL1"}\n{"type":"metadata","timestamp":1}\n'
        self.assertEqual(ar.parse_feed(text, "spamhaus"), [(self.net("1.10.16.0/20"), "SBL1")])

    def test_parse_text(self):
        text = "# comentario\n8.8.8.8\nlixo\n9.9.9.0/24 ; ref\n"
        nets = [n for n, _ in ar.parse_feed(text, "text")]
        self.assertEqual(nets, [self.net("8.8.8.8/32"), self.net("9.9.9.0/24")])

    def test_filters(self):
        feeds = {"x": [(self.net("10.0.0.0/8"), ""), (self.net("192.0.2.1/32"), ""),
                       (self.net("8.8.8.8/32"), ""), (self.net("9.9.9.9/32"), "")]}
        entries = ar.build_cti_entries(feeds, [self.net("9.9.9.0/24")])
        self.assertEqual(entries, {"8.8.8.8": "x"})


class FakeMisp:
    def __init__(self, pages=None, error=None, sighting=None):
        self.pages = pages or []
        self.error = error
        self.sighting = sighting if sighting is not None else {"Sighting": {"id": "1"}}
        self.calls = []

    def call(self, method, path, payload=None, timeout=60):
        self.calls.append((method, path, payload))
        if self.error:
            raise self.error
        if path == "/attributes/restSearch":
            page = payload["page"]
            attrs = self.pages[page - 1] if page <= len(self.pages) else []
            return {"response": {"Attribute": attrs}}
        return self.sighting


class MispTest(unittest.TestCase):
    def test_query(self):
        q = ar.misp_query(30, 2)
        self.assertEqual(q["timestamp"], "30d")
        self.assertEqual(q["returnFormat"], "json")
        self.assertEqual(q["to_ids"], 1)
        self.assertEqual(q["page"], 2)
        self.assertNotIn("timestamp", ar.misp_query(0, 1))

    def test_nets_ignore_invalid(self):
        nets = ar.misp_nets([{"value": "203.0.113.7"}, {"value": "lixo"}, {"value": ""}])
        self.assertEqual([str(n) for n, _ in nets], ["203.0.113.7/32"])

    def test_pagination(self):
        size = ar.MISP_PAGE_SIZE
        full = [{"value": "8.8.8.8"}] * size
        misp = FakeMisp([full, [{"value": "1.1.1.1"}]])
        nets = ar.fetch_misp(misp, 30, 10)
        self.assertEqual(len(nets), size + 1)
        self.assertEqual(len(misp.calls), 2)  # página incompleta encerra sem pedir a 3ª

    def test_page_limit(self):
        full = [{"value": "8.8.8.8"}] * ar.MISP_PAGE_SIZE
        with self.assertRaises(RuntimeError):
            ar.fetch_misp(FakeMisp([full, full, full]), 30, 2)

    def test_private_filtered_in_cdb(self):
        nets = ar.misp_nets([{"value": "10.0.0.5"}, {"value": "198.51.100.9"},
                             {"value": "2001:db8::1"}, {"value": "1.2.3.4"}])
        entries = ar.build_cti_entries({"misp": nets}, [])
        self.assertEqual(entries, {"1.2.3.4": "misp"})

    def test_sighting_ok(self):
        misp = FakeMisp()
        self.assertTrue(ar.misp_sighting(misp, ipaddress.ip_address("1.2.3.4"), "100515"))
        self.assertEqual(misp.calls[0][2]["value"], "1.2.3.4")

    def test_sighting_unknown_ip_http_200(self):
        # Resposta real do MISP 3.0 para um IP que não está em nenhum indicador
        misp = FakeMisp(sighting={"message": "Could not add the Sighting. Reason: "
                                             "No valid attributes found that match the criteria."})
        self.assertFalse(ar.misp_sighting(misp, "192.0.2.122", "100515"))

    def test_sighting_unexpected_response(self):
        with self.assertRaises(RuntimeError):
            ar.misp_sighting(FakeMisp(sighting={"message": "Algo diferente"}), "1.2.3.4", "100515")

    def test_sighting_unknown_ip(self):
        err = ar.MispError(403, "No valid attributes found that match the criteria.")
        self.assertFalse(ar.misp_sighting(FakeMisp(error=err), "1.2.3.4", "100515"))

    def test_sighting_auth_error_raises(self):
        err = ar.MispError(403, "Authentication failed.")
        with self.assertRaises(ar.MispError):
            ar.misp_sighting(FakeMisp(error=err), "1.2.3.4", "100515")


class ExpiryTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ar.expiry_from_comment("Wazuh active response expira=1797343532"), 1797343532)

    def test_missing(self):
        self.assertIsNone(ar.expiry_from_comment("criado manualmente"))
        self.assertIsNone(ar.expiry_from_comment(None))



def _carregar_patch():
    spec = importlib.util.spec_from_file_location(
        "patch_fgt", os.path.join(os.path.dirname(__file__), "..", "wazuh-manager", "decoders", "patch-fortigate-decoder.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PatchDecoderTest(unittest.TestCase):
    AMOSTRA = """
<decoder name="fortigate-firewall-v5">
  <parent>fortigate-firewall-v5</parent>
  <regex>user="(\\.*)"|user=(\\.*)\\s|user=(\\.*)$</regex>
  <order>user</order>
</decoder>
<decoder name="fortigate-firewall-v6">
  <parent>fortigate-firewall-v6</parent>
  <regex>user="(\\.*)"|user=(\\.*)\\s|user=(\\.*)$</regex>
  <order>dstuser</order>
</decoder>
<decoder name="fortigate-firewall-v6">
  <parent>fortigate-firewall-v6</parent>
  <regex>srcip="(\\.*)"|srcip=(\\.*)\\s|srcip=(\\.*)$</regex>
  <order>srcip</order>
</decoder>
"""

    def test_user_vira_campo_dinamico(self):
        novo, _, n_user = _carregar_patch().patch(self.AMOSTRA)
        self.assertEqual(n_user, 2)
        self.assertNotIn("<order>user</order>", novo)
        self.assertNotIn("<order>dstuser</order>", novo)
        self.assertEqual(novo.count("<order>fgt_user</order>"), 2)

    def test_srcip_ancorado(self):
        novo, n_anc, _ = _carregar_patch().patch(self.AMOSTRA)
        self.assertEqual(n_anc, 1)
        self.assertIn('<regex>\\ssrcip="(\\.*)"|\\ssrcip=(\\.*)\\s|\\ssrcip=(\\.*)$</regex>', novo)

class CoberturaAttackTest(unittest.TestCase):
    def test_tecnicas_das_regras_estao_no_mapa(self):
        raiz = os.path.join(os.path.dirname(__file__), "..")
        regras = open(os.path.join(raiz, "wazuh-manager", "rules", "local_rules.xml"), encoding="utf-8").read()
        declaradas = set(re.findall(r"<id>(T[\d.]+)</id>", regras))
        camada = json.load(open(os.path.join(raiz, "docs", "attack-navigator-layer.json"), encoding="utf-8"))
        no_mapa = {t["techniqueID"] for t in camada["techniques"] if t.get("score", 0) > 0}
        self.assertTrue(declaradas)
        self.assertEqual(declaradas - no_mapa, set(), "técnicas nas regras que faltam no mapa de cobertura")

class PainelDashboardTest(unittest.TestCase):
    def test_ndjson_valido_e_referencias_resolvidas(self):
        raiz = os.path.join(os.path.dirname(__file__), "..")
        caminho = os.path.join(raiz, "wazuh-manager", "dashboards", "soc-dashboard.ndjson")
        objs = [json.loads(l) for l in open(caminho, encoding="utf-8") if l.strip()]
        ids = {(o["type"], o["id"]) for o in objs}
        for o in objs:
            for campo in ("visState", "panelsJSON"):
                if campo in o["attributes"]:
                    json.loads(o["attributes"][campo])
            for r in o.get("references", []):
                if r["type"] != "index-pattern":
                    self.assertIn((r["type"], r["id"]), ids, o["id"])
        self.assertIn(("dashboard", "soc-fortigate-wazuh"), ids)


if __name__ == "__main__":
    unittest.main()
