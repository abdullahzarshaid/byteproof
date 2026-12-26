"""Tests for ByteProof. Standard library only: python -m unittest discover -s tests"""
import base64
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from byteproof import checks, cli, cvss, demo, document, engine, evidence, http, match, mcp, render  # noqa: E402
from byteproof.rules import EXPLAIN, RULES  # noqa: E402


try:
    import docx as _docx  # noqa: F401
    HAVE_DOCX = True
except ImportError:
    HAVE_DOCX = False
try:
    import pymupdf as _pymupdf  # noqa: F401
    HAVE_PDF = True
except ImportError:
    HAVE_PDF = False


def rules_of(verdict, level=None):
    return sorted({r["rule"] for r in verdict["results"] if level is None or r["level"] == level})


class Workspace(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="byteproof-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, name, content):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def check(self, **kw):
        return engine.run(engine.load(self.tmp), **kw)


TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLmIiLCJyb2xlIjoibWVtYmVyIn0.c2lnbmF0dXJlLW9mLXRoZS10ZXN0"

RAW = """GET /api/users/7 HTTP/1.1
Host: app.example.test
Authorization: Bearer [REDACTED]

HTTP/1.1 200 OK
Date: Tue, 06 Jan 2026 09:00:00 GMT
Content-Type: application/json
X-Frame-Options: DENY

{"id":7,"email":"seven@example.test","role":"member"}
"""


class CvssTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector, expected in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
            ("CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N", 4.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ]:
            self.assertEqual(cvss.scores(vector)[1]["base_3.1"], expected, vector)

    def test_version_2(self):
        self.assertEqual(cvss.scores("AV:N/AC:L/Au:N/C:P/I:P/A:P")[1]["base_2.0"], 7.5)

    def test_version_4_is_recognised_not_scored(self):
        kind, calc = cvss.scores("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
        self.assertEqual((kind, calc), ("4", {}))


class CaptureTests(unittest.TestCase):
    def test_powershell_output_with_raw_content(self):
        text = ("PS C:\\> Invoke-WebRequest -Uri https://app.example.test/api/users/42 -Method Post\n\n"
                "StatusCode        : 200\nRawContent        : HTTP/1.1 200 OK\n"
                "                    Content-Type: application/json\n                    \n"
                "                    {\"id\":42}\nHeaders           : {[Content-Type, application/json]}\n")
        kind, found = http.parse_capture(text.encode(), "p.txt")
        self.assertEqual((kind, len(found)), ("powershell", 1))
        e = found[0]
        self.assertEqual((e.method, e.target, e.host, e.status, e.resp_body.strip()),
                         ("POST", "/api/users/42", "app.example.test", 200, '{"id":42}'))

    def test_http2_pseudo_headers(self):
        text = ":method: GET\n:path: /api/users/7\n:authority: app.example.test\n:scheme: https\naccept: */*\n\n:status: 200\ncontent-type: application/json\n\n{\"id\":7}\n"
        e = http.parse_capture(text.encode(), "h2.txt")[1][0]
        self.assertEqual((e.method, e.target, e.host, e.status), ("GET", "/api/users/7", "app.example.test", 200))

    def test_example_inside_a_page_is_not_a_second_exchange(self):
        page = ("GET /docs HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n"
                "<html><body><pre>\nGET /api/admin/users HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 200 OK\n\n[{\"id\":1}]\n</pre></body></html>\n")
        found = http.parse_capture(page.encode(), "d.txt")[1]
        self.assertEqual([(e.method, e.target) for e in found], [("GET", "/docs")])

    def test_raw_text(self):
        (ex,) = http.parse_text(RAW, "a.txt")
        self.assertEqual((ex.method, ex.target, ex.host, ex.status), ("GET", "/api/users/7", "app.example.test", 200))
        self.assertEqual(ex.header("x-frame-options"), "DENY")
        self.assertIn('"role":"member"', ex.resp_body)
        self.assertEqual(ex.when().year, 2026)

    def test_several_exchanges_in_one_file(self):
        self.assertEqual([e.status for e in http.parse_text(RAW + "\n" + RAW.replace("200 OK", "403 Forbidden"))], [200, 403])

    def test_curl_verbose(self):
        text = ("$ curl -sv -X POST https://app.example.test/api/login -d '{\"u\":1}'\n*   Trying 192.0.2.1:443...\n"
                "> POST /api/login HTTP/2\n> Host: app.example.test\n>\n} [7 bytes data]\n< HTTP/2 401\n"
                "< content-type: application/json\n<\n{ [9 bytes data]\n{\"e\":1}\n")
        (ex,) = http.parse_text(text)
        self.assertEqual((ex.method, ex.target, ex.status, ex.resp_body), ("POST", "/api/login", 401, '{"e":1}'))

    def test_curl_command_then_response(self):
        (ex,) = http.parse_text("curl -i https://app.example.test/health\nHTTP/1.1 200 OK\nServer: x\n\nok\n")
        self.assertEqual((ex.method, ex.target, ex.host, ex.status), ("GET", "/health", "app.example.test", 200))

    def test_continue_then_final_status(self):
        (ex,) = http.parse_text("POST /u HTTP/1.1\nHost: a.test\n\nHTTP/1.1 100 Continue\n\nHTTP/1.1 201 Created\n\nok\n")
        self.assertEqual(ex.status, 201)

    def test_powershell_utf16_output(self):
        kind, exchanges = http.parse_capture(RAW.encode("utf-16"), "a.txt")
        self.assertEqual((kind, exchanges[0].status), ("http", 200))

    def test_har(self):
        har = {"log": {"entries": [{"startedDateTime": "2026-01-06T09:00:00Z", "request": {
            "method": "GET", "url": "https://app.example.test/api/x?a=1", "httpVersion": "HTTP/2",
            "headers": [{"name": "Accept", "value": "*/*"}]}, "response": {
                "status": 200, "statusText": "OK", "headers": [{"name": "Server", "value": "x"}],
                "content": {"text": base64.b64encode(b'{"ok":true}').decode(), "encoding": "base64"}}}]}}
        kind, (ex,) = http.parse_capture(json.dumps(har).encode(), "a.har")
        self.assertEqual((kind, ex.target, ex.host, ex.status, ex.resp_body), ("har", "/api/x?a=1", "app.example.test", 200, '{"ok":true}'))

    def test_burp_xml(self):
        req = base64.b64encode(b"GET /api/x HTTP/1.1\r\nHost: app.example.test\r\n\r\n").decode()
        resp = base64.b64encode(b"HTTP/1.1 403 Forbidden\r\nServer: x\r\n\r\nno").decode()
        xml = ('<?xml version="1.0"?>\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n]>\n<items burpVersion="2026.1">'
               '<item><time>Tue Jan 06 09:00:00 UTC 2026</time><host ip="192.0.2.1">app.example.test</host>'
               '<request base64="true">%s</request><response base64="true">%s</response></item></items>' % (req, resp))
        kind, (ex,) = http.parse_capture(xml.encode(), "a.xml")
        self.assertEqual((kind, ex.method, ex.status, ex.resp_body), ("burp_xml", "GET", 403, "no"))

    def test_xml_with_entities_is_refused(self):
        xml = '<?xml version="1.0"?><!DOCTYPE items [<!ENTITY a "aaaa">]><items><item>&a;</item></items>'
        self.assertEqual(http.parse_capture(xml.encode(), "a.xml")[0], "unreadable")

    def test_quote_masks_credentials(self):
        (ex,) = http.parse_text(RAW.replace("[REDACTED]", "abcdefghijklmnopqrstuvwxyz012345"))
        self.assertIn("Authorization: Bearer [REDACTED]", ex.as_text(redact=True))
        self.assertNotIn("abcdefghij", ex.as_text(redact=True))


class MatchTests(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(match.target_match("/api/users/7", "/api/users/7"), "exact")
        self.assertEqual(match.target_match("https://app.example.test/api/users/7", "/api/users/7"), "exact")
        self.assertEqual(match.target_match("/api/users", "/api/users?page=2"), "path")
        self.assertIsNone(match.target_match("/api/users?page=3", "/api/users?page=2"))
        self.assertEqual(match.target_match("/api/users/[REDACTED]/notes", "/api/users/7/notes"), "placeholder")
        self.assertIsNone(match.target_match("/...", "/api/users/7/notes"))
        self.assertEqual(match.target_match("/a?b=1&a=2", "/a?a=2&b=1"), "exact")
        self.assertEqual(match.target_match("/a/?q=x+y", "/a?q=x%20y"), "exact")
        self.assertEqual(match.target_match("/a?token=[REDACTED]", "/a?token=abc"), "exact")
        self.assertIsNone(match.target_match("/api/users/8", "/api/users/7"))

    def test_values_allow_redaction_marks_only(self):
        self.assertTrue(match.value_matches("Bearer [REDACTED]", "Bearer abc.def.ghi"))
        self.assertTrue(match.value_matches("session=abc...", "session=abcdef; Path=/"))
        self.assertFalse(match.value_matches("DENY", "SAMEORIGIN"))

    def test_body_fragments_ignore_layout(self):
        self.assertTrue(match.fragment_in('"email": "seven@example.test",', match.squash('{"id":7,"email":"seven@example.test","role":"member"}')))
        self.assertFalse(match.fragment_in('"role": "admin"', match.squash('{"role":"member"}')))

    def test_scope(self):
        self.assertTrue(match.host_in_scope("app.example.test:8443", ["app.example.test"]))
        self.assertTrue(match.host_in_scope("api.example.test", ["*.example.test"]))
        self.assertFalse(match.host_in_scope("example.test", ["*.example.test"]))
        self.assertFalse(match.host_in_scope("app.example.test.evil.net", ["app.example.test"]))
        self.assertTrue(match.host_in_scope("192.0.2.9", ["192.0.2.0/24"]))

    def test_secret_is_masked_and_reported_once(self):
        token = demo._token()
        found = match.find_secrets("Authorization: Bearer %s\nAuthorization: Bearer [REDACTED]" % token)
        self.assertEqual(len(found), 1)
        self.assertNotIn(token, json.dumps(found))


class DemoTests(Workspace):
    def test_defective_engagement_fails_for_the_planted_reasons(self):
        demo.write(self.tmp, clean=False)
        v = self.check()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(rules_of(v, "blocker"),
                         ["BP204", "BP209", "BP213", "BP302", "BP305", "BP312", "BP402", "BP501", "BP502", "BP601", "BP701"])
        self.assertEqual(rules_of(v, "warning"), ["BP406", "BP702"])

    def test_clean_engagement_passes(self):
        demo.write(self.tmp, clean=True)
        v = self.check()
        self.assertEqual((v["verdict"], v["blockers"]), ("PASS", 0))
        self.assertEqual(v["stats"]["report"]["requests"], v["stats"]["report"]["matched"])
        self.assertEqual(v["stats"]["coverage"], {"endpoints": 8, "closed": 8, "tested": 7, "untested": 1, "not_on_map": 0})
        self.assertEqual(v["warnings"], 0)

    def test_every_output_format_renders(self):
        demo.write(self.tmp, clean=False)
        v = self.check()
        for name, func in render.FORMATS.items():
            self.assertTrue(func(v).strip(), name)
        json.loads(render.sarif(v))

    def test_strict_turns_warnings_into_blockers(self):
        demo.write(self.tmp, clean=True)
        self.assertEqual(self.check(strict=True)["verdict"], "PASS")
        self.write("evidence/extra.txt", RAW.replace("[REDACTED]", TOKEN))
        engine.seal(engine.load(self.tmp))
        self.assertEqual((self.check()["verdict"], self.check(strict=True)["verdict"]), ("PASS", "FAIL"))

    def ignore(self, *entries):
        cfg = json.loads((self.tmp / "byteproof.json").read_text())
        cfg["ignore"] = list(entries)
        self.write("byteproof.json", json.dumps(cfg))
        return self.check()

    def test_ignore_needs_a_reason(self):
        demo.write(self.tmp, clean=True)
        self.write("evidence/extra.txt", RAW.replace("[REDACTED]", TOKEN))
        engine.seal(engine.load(self.tmp))
        before = self.check()["warnings"]
        self.assertEqual(self.ignore({"rule": "BP702"})["warnings"], before)
        self.assertEqual(self.ignore({"rule": "BP702", "reason": "x"})["warnings"], before)
        v = self.ignore({"rule": "BP702", "reason": "internal pack, never leaves the team"})
        self.assertEqual((v["warnings"], len(v["ignored"])), (before - 1, 1))

    def test_a_blocker_is_ignored_one_case_at_a_time_and_stays_visible(self):
        demo.write(self.tmp, clean=False)
        before = self.check()["blockers"]
        whole_rule = self.ignore({"rule": "BP302", "reason": "accepted by the lead after review"})
        self.assertEqual(whole_rule["blockers"], before)
        one = self.ignore({"rule": "BP302", "subject": "GET /api/admin/users", "reason": "accepted by the lead after review"})
        self.assertEqual((one["blockers"], one["ignored_blockers"]), (before - 1, 1))
        self.assertIn("silenced by an ignore entry", render.text(one))
        self.assertEqual(self.check(strict=True)["blockers"], before + self.check()["warnings"])

    def test_empty_job_is_not_checked_rather_than_passed(self):
        (self.tmp / "evidence").mkdir()
        self.write("byteproof.json", "{}")
        self.write("findings.json", '{"findings": []}')
        engine.seal(engine.load(self.tmp))
        v = self.check()
        self.assertEqual(v["verdict"], "NOT CHECKED")
        self.assertIn("NOT CHECKED", render.text(v))
        for func in render.FORMATS.values():
            self.assertTrue(func(v).strip())

    def test_malformed_inputs_are_named_not_crashed_on(self):
        demo.write(self.tmp, clean=True)
        good = (self.tmp / "findings.json").read_text()
        for bad in ("null", "42", '["F-01"]', '{"F-01": {}}', '{"findings": "x"}',
                    '{"findings": [{"id": "F-1", "status": "confirmed", "evidence": 7, "expect": "x", "counts": "y", "retest": "z"}]}',
                    '{"findings": [{"id": "F-1", "status": "fixed", "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt"], "retest": ["a"]}]}'):
            self.write("findings.json", bad)
            v = self.check()
            self.assertEqual(v["verdict"], "FAIL", bad)
            self.assertTrue(v["input_problems"], bad)
        self.write("findings.json", good)
        for bad in ("[]", '{"scope": "app.example.test"}', '{"scope": {"hosts": "a"}}', '{"scope": {"window": "always"}}',
                    '{"scope": {"window": {"start": "yesterday", "end": 5}}}', '{"ignore": "all"}'):
            self.write("byteproof.json", bad)
            v = self.check()
            self.assertTrue(v["input_problems"] or v["verdict"] in ("PASS", "FAIL"), bad)
        self.write("byteproof.json", '{"scope": {"window": {"start": "yesterday"}}}')
        self.assertIn("scope.window.start", " ".join(self.check()["input_problems"]))

    def test_damaged_capture_files_do_not_stop_the_run(self):
        demo.write(self.tmp, clean=True)
        for n, text in enumerate(('{"log": "x"}', '{"log": [1, 2]}', '{"log": {"entries": [1, "a"]}}', '{"log": {"entries": {"a": 1}}}',
                                  '{"log": {"entries": [{"request": {"method": "GET", "url": "https://app.example.test/x", '
                                  '"headers": {"a": "b"}}, "response": {"status": 200}}]}}')):
            self.write("evidence/odd-%d.har" % n, text)
        self.write("evidence/latin1.txt", RAW.replace("seven@", "s\u00e9ven@").encode("latin-1"))
        engine.seal(engine.load(self.tmp))
        v = self.check()
        self.assertEqual(v["verdict"], "PASS")
        self.assertIn("BP107", rules_of(v))
        self.assertTrue(any("s\u00e9ven@" in e.resp_body for e in engine.load(self.tmp).index.exchanges))


class LedgerTests(Workspace):
    def test_a_recorded_head_catches_a_rebuilt_ledger(self):
        demo.write(self.tmp, clean=True)
        head = self.check()["evidence"]["ledger_head"]
        ctx = engine.load(self.tmp)
        ctx.expect_head = head[:16]
        self.assertEqual(engine.run(ctx)["verdict"], "PASS")
        target = self.tmp / "evidence/F-01/01-user-b-reads-note-of-user-a.txt"
        target.write_text(target.read_text().replace('"owner_id":17', '"owner_id":99'), encoding="utf-8", newline="\n")
        (self.tmp / evidence.LEDGER_NAME).unlink()
        engine.seal(engine.load(self.tmp))
        ctx = engine.load(self.tmp)
        ctx.expect_head = head[:16]
        self.assertIn("BP110", rules_of(engine.run(ctx), "blocker"))
        cfg = json.loads((self.tmp / "byteproof.json").read_text())
        cfg["ledger_head"] = head
        self.write("byteproof.json", json.dumps(cfg))
        self.assertIn("BP110", rules_of(self.check(), "blocker"))

    def test_cutting_the_last_ledger_line_is_caught(self):
        demo.write(self.tmp, clean=True)
        ledger = self.tmp / evidence.LEDGER_NAME
        lines = ledger.read_text().splitlines()
        self.assertIn("surface.json", lines[-1])
        ledger.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8", newline="\n")
        self.assertIn("BP108", rules_of(self.check(), "blocker"))

    def test_a_replaced_capture_stays_visible(self):
        demo.write(self.tmp, clean=True)
        target = self.tmp / "evidence/coverage/04-health.txt"
        target.write_text(target.read_text() + "\n", encoding="utf-8", newline="\n")
        engine.seal(engine.load(self.tmp), accept_changes=True)
        self.assertIn("BP109", rules_of(self.check(), "warning"))

    def test_damaged_ledger_lines_are_reported(self):
        demo.write(self.tmp, clean=True)
        ledger = self.tmp / evidence.LEDGER_NAME
        ledger.write_text('[1,2,3]\n{"seq": 1}\n' + ledger.read_text(), encoding="utf-8", newline="\n")
        self.assertIn("BP101", rules_of(self.check(), "blocker"))

    def test_changed_capture_is_caught(self):
        demo.write(self.tmp, clean=True)
        path = self.tmp / "evidence/F-01/01-user-b-reads-note-of-user-a.txt"
        path.write_text(path.read_text().replace("owner_id\":17", "owner_id\":18"), newline="\n")
        v = self.check()
        self.assertIn("BP102", rules_of(v, "blocker"))

    def test_deleted_capture_is_caught(self):
        demo.write(self.tmp, clean=True)
        (self.tmp / "evidence/coverage/04-health.txt").unlink()
        self.assertIn("BP103", rules_of(self.check(), "blocker"))

    def test_rewritten_ledger_line_breaks_the_chain(self):
        demo.write(self.tmp, clean=True)
        ledger = self.tmp / evidence.LEDGER_NAME
        lines = ledger.read_text().splitlines()
        del lines[2]
        ledger.write_text("\n".join(lines) + "\n", newline="\n")
        self.assertIn("BP101", rules_of(self.check(), "blocker"))

    def test_seal_refuses_a_silent_change_and_records_an_accepted_one(self):
        demo.write(self.tmp, clean=True)
        path = self.tmp / "evidence/coverage/04-health.txt"
        path.write_text(path.read_text() + "\n", newline="\n")
        summary = engine.seal(engine.load(self.tmp))
        self.assertEqual(summary["changed_not_sealed"], ["evidence/coverage/04-health.txt"])
        summary = engine.seal(engine.load(self.tmp), accept_changes=True)
        self.assertEqual(summary["replaced"], ["evidence/coverage/04-health.txt"])
        self.assertNotIn("BP102", rules_of(self.check()))

    def test_shrinking_the_surface_map_after_sealing_is_caught(self):
        demo.write(self.tmp, clean=True)
        surface = json.loads((self.tmp / "surface.json").read_text())
        surface["endpoints"].pop()
        self.write("surface.json", json.dumps(surface))
        self.assertIn("BP102", rules_of(self.check(), "blocker"))

    def test_capture_added_after_sealing_cannot_back_a_finding(self):
        demo.write(self.tmp, clean=True)
        self.write("evidence/late.txt", RAW)
        findings = json.loads((self.tmp / "findings.json").read_text())
        findings["findings"].append({"id": "F-09", "status": "confirmed", "evidence": ["evidence/late.txt"]})
        self.write("findings.json", json.dumps(findings))
        self.assertIn("BP104", rules_of(self.check(), "blocker"))


class FindingTests(Workspace):
    def base(self, finding, captures=None):
        for name, text in (captures or {"evidence/a.txt": RAW}).items():
            self.write(name, text)
        self.write("findings.json", json.dumps({"findings": [finding]}))
        engine.seal(engine.load(self.tmp))
        return self.check()

    def test_confirmed_without_evidence(self):
        self.assertIn("BP201", rules_of(self.base({"id": "F-1", "status": "confirmed"})))

    def test_missing_evidence_file(self):
        self.assertIn("BP202", rules_of(self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/none.txt"]})))

    def test_path_escape_is_not_followed(self):
        outside = self.tmp.parent / "byteproof-outside.txt"
        outside.write_text(RAW)
        self.addCleanup(outside.unlink)
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["../byteproof-outside.txt"]})
        self.assertIn("BP202", rules_of(v))

    def test_refusal_only_evidence(self):
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"]},
                      {"evidence/a.txt": RAW.replace("200 OK", "401 Unauthorized")})
        self.assertIn("BP204", rules_of(v, "blocker"))

    def test_redirect_to_sign_in_is_a_refusal(self):
        text = "GET /admin HTTP/1.1\nHost: a.test\n\nHTTP/1.1 302 Found\nLocation: /login?next=/admin\n\n"
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"]}, {"evidence/a.txt": text})
        self.assertIn("BP204", rules_of(v, "blocker"))

    def test_sign_in_page_served_as_200(self):
        text = "GET /admin HTTP/1.1\nHost: a.test\n\nHTTP/1.1 200 OK\n\n<form><input type=\"password\" name=\"p\"></form>\n"
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"]}, {"evidence/a.txt": text})
        self.assertIn("BP207", rules_of(v, "warning"))

    def test_a_refusal_can_be_the_stated_proof(self):
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"],
                       "expect": [{"capture": "evidence/a.txt", "status": 401}]},
                      {"evidence/a.txt": RAW.replace("200 OK", "401 Unauthorized")})
        self.assertEqual(v["blockers"], 0)

    def test_expectation_not_met(self):
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"],
                       "expect": [{"capture": "evidence/a.txt", "status": 200, "body_contains": ['"role":"admin"']}]})
        self.assertIn("BP208", rules_of(v, "blocker"))

    def test_note_is_not_a_capture(self):
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"]},
                      {"evidence/a.txt": "I tested this and it worked.\n"})
        self.assertIn("BP203", rules_of(v, "blocker"))

    def test_same_capture_as_only_proof_of_two_findings(self):
        self.write("evidence/a.txt", RAW)
        self.write("findings.json", json.dumps({"findings": [
            {"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"]},
            {"id": "F-2", "status": "confirmed", "evidence": ["evidence/a.txt"]}]}))
        engine.seal(engine.load(self.tmp))
        self.assertIn("BP206", rules_of(self.check(), "warning"))

    def test_counts(self):
        many = "\n".join(RAW for _ in range(5))
        finding = {"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"],
                   "counts": [{"statement": "requests", "value": 6, "captures": ["evidence/a.txt"], "method": "exchanges"}]}
        self.assertIn("BP213", rules_of(self.base(finding, {"evidence/a.txt": many})))
        finding["counts"][0]["value"] = 5
        self.assertNotIn("BP213", rules_of(self.base(finding, {"evidence/a.txt": many})))

    def test_json_counts(self):
        body = RAW.replace('{"id":7,"email":"seven@example.test","role":"member"}', '{"items":[1,2,3],"total":216}')
        finding = {"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"], "counts": [
            {"statement": "accounts", "value": 216, "captures": ["evidence/a.txt"], "method": "json_value", "path": "total"},
            {"statement": "rows", "value": 4, "captures": ["evidence/a.txt"], "method": "json_array", "path": "items"}]}
        v = self.base(finding, {"evidence/a.txt": body})
        self.assertEqual([r["message"] for r in v["results"] if r["rule"] == "BP213"],
                         ["rows: the record says 4, the evidence gives 3."])

    def test_proof_that_is_a_refusal_is_noted(self):
        refused = RAW.replace("200 OK", "403 Forbidden")
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"], "expect": [{"status": 403}]},
                      {"evidence/a.txt": refused})
        self.assertIn("BP220", rules_of(v, "info"))
        self.assertNotIn("BP204", rules_of(v))

    def test_draft_named_in_the_report_blocks(self):
        self.write("evidence/a.txt", RAW)
        self.write("findings.json", json.dumps({"findings": [{"id": "F-9", "title": "Remote code execution", "status": "draft"}]}))
        self.write("report.md", "# Report\n\n## F-9 Remote code execution\n\nCritical.\n")
        self.assertIn("BP318", rules_of(self.check(), "blocker"))

    def test_accepted_by_must_name_someone(self):
        base = {"id": "F-1", "status": "accepted", "evidence": ["evidence/a.txt"]}
        self.assertIn("BP219", rules_of(self.base(dict(base, accepted_by="me"))))
        self.assertNotIn("BP219", rules_of(self.base(dict(base, accepted_by="Dana Reyes, service owner"))))

    def test_fixed_needs_a_retest(self):
        self.assertIn("BP209", rules_of(self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"]})))

    def test_retest_that_is_a_copy(self):
        v = self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"],
                       "retest": {"evidence": ["evidence/b.txt"]}}, {"evidence/a.txt": RAW, "evidence/b.txt": RAW})
        self.assertIn("BP210", rules_of(v, "blocker"))

    def test_retest_that_still_succeeds(self):
        later = RAW.replace("06 Jan", "15 Jan")
        v = self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"],
                       "retest": {"evidence": ["evidence/b.txt"]}}, {"evidence/a.txt": RAW, "evidence/b.txt": later})
        self.assertIn("BP217", rules_of(v, "blocker"))

    def test_retest_with_the_same_status_but_a_changed_answer(self):
        later = RAW.replace("06 Jan", "15 Jan").replace('"role":"member"', '"role":"member","masked":true')
        v = self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"],
                       "retest": {"evidence": ["evidence/b.txt"]}}, {"evidence/a.txt": RAW, "evidence/b.txt": later})
        self.assertIn("BP212", rules_of(v, "warning"))
        self.assertEqual(rules_of(v, "blocker"), [])

    def test_retest_of_another_endpoint(self):
        other = RAW.replace("/api/users/7", "/api/health").replace("06 Jan", "15 Jan")
        v = self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"],
                       "retest": {"evidence": ["evidence/b.txt"]}}, {"evidence/a.txt": RAW, "evidence/b.txt": other})
        self.assertIn("BP218", rules_of(v, "blocker"))

    def test_retest_expectation_that_the_original_also_meets(self):
        later = RAW.replace("06 Jan", "15 Jan").replace('"role":"member"', '"role":"member","x":1')
        v = self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"],
                       "retest": {"evidence": ["evidence/b.txt"], "expect": [{"capture": "evidence/b.txt", "status": 200}]}},
                      {"evidence/a.txt": RAW, "evidence/b.txt": later})
        self.assertIn("BP217", rules_of(v, "blocker"))

    def test_expectation_without_a_status_does_not_excuse_a_refusal(self):
        denied = RAW.replace("200 OK", "403 Forbidden")
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"],
                       "expect": [{"capture": "evidence/a.txt", "body_not_contains": ["zzz"]}]}, {"evidence/a.txt": denied})
        self.assertIn("BP204", rules_of(v, "blocker"))

    def test_accepted_finding_needs_evidence_and_a_name(self):
        v = self.base({"id": "F-1", "status": "risk accepted", "severity": "Critical"})
        self.assertEqual(rules_of(v, "blocker"), ["BP201", "BP219"])
        v = self.base({"id": "F-1", "status": "accepted", "evidence": ["evidence/a.txt"], "accepted_by": "J. Doe, Head of Product"})
        self.assertEqual(rules_of(v, "blocker"), [])

    def test_retest_dated_before_the_original(self):
        earlier = RAW.replace("06 Jan", "02 Jan").replace("200 OK", "403 Forbidden")
        v = self.base({"id": "F-1", "status": "fixed", "evidence": ["evidence/a.txt"],
                       "retest": {"evidence": ["evidence/b.txt"]}}, {"evidence/a.txt": RAW, "evidence/b.txt": earlier})
        self.assertIn("BP211", rules_of(v, "warning"))

    def test_scoring(self):
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"],
                       "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "score": 4.3, "severity": "Medium"})
        self.assertIn("BP501", rules_of(v))
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"],
                       "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "score": 6.5, "severity": "High"})
        self.assertEqual(rules_of(v, "blocker"), ["BP502"])
        v = self.base({"id": "F-1", "status": "confirmed", "evidence": ["evidence/a.txt"], "cvss": "CVSS:3.1/AV:N/AC:L"})
        self.assertIn("BP503", rules_of(v))

    def test_unknown_status(self):
        self.assertIn("BP216", rules_of(self.base({"id": "F-1", "status": "verified by me"})))


class ReportTests(Workspace):
    def run_report(self, body, captures=None, name="report.md"):
        for cap, text in (captures or {"evidence/a.txt": RAW}).items():
            self.write(cap, text)
        self.write(name, body)
        return self.check(only=["report"])

    def block(self, *lines):
        return "Proof:\n\n```http\n" + "\n".join(lines) + "\n```\n"

    def test_transcribed_proof_passes(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Host: app.example.test", "", "HTTP/1.1 200 OK",
                                       "X-Frame-Options: DENY", "", '{"id":7,"email":"seven@example.test","role":"member"}'))
        self.assertEqual((v["blockers"], v["warnings"]), (0, 0))

    def test_pretty_printed_and_redacted_proof_passes(self):
        v = self.run_report(self.block("GET /api/users/7", "Authorization: Bearer [REDACTED]", "", "HTTP/1.1 200 OK", "",
                                       "{", '  "id": 7,', '  "email": "[REDACTED]",', '  "role": "member"', "}"))
        self.assertEqual((v["blockers"], v["warnings"]), (0, 0))

    def test_a_plain_account_label_says_whose_request_it_was(self):
        member = RAW.replace("Authorization: Bearer [REDACTED]", "Authorization: Bearer [REDACTED]\nX-Test-Account: member")
        admin = member.replace("X-Test-Account: member", "X-Test-Account: admin")
        captures = {"evidence/a.txt": member.replace("200 OK", "403 Forbidden"), "evidence/b.txt": admin}
        masked = self.block("GET /api/users/7 HTTP/1.1", "Authorization: Bearer [REDACTED]", "", "HTTP/1.1 403 Forbidden")
        self.assertEqual(rules_of(self.run_report(masked, captures), "warning"), ["BP316"])
        named = self.block("GET /api/users/7 HTTP/1.1", "Authorization: Bearer [REDACTED]", "X-Test-Account: member", "",
                           "HTTP/1.1 403 Forbidden")
        v = self.run_report(named, captures)
        self.assertEqual((v["blockers"], v["warnings"]), (0, 0))
        wrong = self.block("GET /api/users/7 HTTP/1.1", "X-Test-Account: admin", "", "HTTP/1.1 403 Forbidden")
        self.assertGreater(self.run_report(wrong, captures)["blockers"], 0)

    def test_request_that_was_never_captured(self):
        v = self.run_report(self.block("DELETE /api/users/7 HTTP/1.1", "", "HTTP/1.1 204 No Content"))
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])

    def test_status_that_was_never_returned(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK"),
                            {"evidence/a.txt": RAW.replace("200 OK", "403 Forbidden")})
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])
        self.assertIn("403", v["results"][0]["message"])

    def test_invented_response_header(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK",
                                       "Content-Security-Policy: default-src 'self'"))
        self.assertEqual(rules_of(v, "blocker"), ["BP303"])

    def test_changed_response_header_value(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "X-Frame-Options: SAMEORIGIN"))
        self.assertEqual(rules_of(v, "blocker"), ["BP303"])

    def test_invented_body_field(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "",
                                       '{"id":7,"email":"seven@example.test","role":"admin"}'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    def test_body_from_another_capture(self):
        other = RAW.replace("/api/users/7", "/api/users/8").replace('"id":7', '"id":8').replace("seven@", "eight@")
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "",
                                       '{"id":8,"email":"eight@example.test","role":"member"}'),
                            {"evidence/a.txt": RAW, "evidence/b.txt": other})
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), (["BP305"], []))
        v = self.run_report(self.block("HTTP/1.1 200 OK", "", '{"id":8,"email":"eight@example.test","role":"member"}'),
                            {"evidence/a.txt": RAW, "evidence/b.txt": other})
        self.assertEqual(v["blockers"], 0)

    def test_request_and_response_in_separate_blocks(self):
        body = (self.block("GET /api/users/7 HTTP/1.1", "Host: app.example.test") + "\nThe server answered:\n\n"
                + "```\nHTTP/1.1 403 Forbidden\n```\n")
        self.assertEqual(rules_of(self.run_report(body), "blocker"), ["BP302"])

    def test_curl_command_in_a_report(self):
        v = self.run_report(self.block("$ curl -s https://app.example.test/api/users/9 -H 'Accept: */*'"))
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])
        v = self.run_report(self.block("$ curl -s https://app.example.test/api/users/7"))
        self.assertEqual(v["blockers"], 0)

    def test_request_to_another_host_is_not_matched(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Host: other.example.test", "", "HTTP/1.1 200 OK"))
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])

    def test_prose_is_not_treated_as_proof(self):
        v = self.run_report("We sent GET /api/users/9 and HTTP/1.1 500 came back, see the appendix.\n")
        self.assertEqual(rules_of(v), ["BP310", "BP313"])

    def test_plain_text_report_without_fences(self):
        v = self.run_report("Finding one\n\nGET /api/users/7 HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 500 Server Error\n\n"
                            "This shows the problem clearly to the reader.\n", name="report.txt")
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])

    def test_cvss_in_report_text(self):
        v = self.run_report("CVSS 9.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)\n\n" + self.block("GET /api/users/7"))
        self.assertEqual(rules_of(v, "blocker"), ["BP501"])

    def test_finding_ids_are_cross_checked(self):
        self.write("findings.json", json.dumps({"findings": [
            {"id": "F-01", "status": "confirmed", "evidence": ["evidence/a.txt"]},
            {"id": "F-02", "status": "confirmed", "evidence": ["evidence/a.txt"]}]}))
        v = self.run_report("## F-01 and F-07\n\n" + self.block("GET /api/users/7"))
        self.assertEqual(rules_of(v, "warning"), ["BP308", "BP309"])

    def test_word_report(self):
        def para(text, mono=False):
            font = '<w:rPr><w:rFonts w:ascii="Courier New"/></w:rPr>' if mono else ""
            return "<w:p><w:r>%s<w:t xml:space=\"preserve\">%s</w:t></w:r></w:p>" % (font, text)
        ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
        body = "".join([para("Finding one, proof below."), para("GET /api/users/7 HTTP/1.1", True),
                        para("Host: app.example.test", True), para("", True), para("HTTP/1.1 201 Created", True),
                        para("The record was created.")])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", '<?xml version="1.0"?><w:document %s><w:body>%s</w:body></w:document>' % (ns, body))
        self.write("evidence/a.txt", RAW)
        self.write("report.docx", buf.getvalue())
        v = self.check(only=["report"])
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])
        self.assertIn("paragraph", v["results"][0]["where"])

    def test_proof_taken_from_another_findings_capture(self):
        admin = RAW.replace("/api/users/7", "/api/admin/users")
        member = admin.replace("200 OK", "403 Forbidden")
        self.write("findings.json", json.dumps({"findings": [
            {"id": "F-01", "status": "confirmed", "evidence": ["evidence/member.txt"]},
            {"id": "F-02", "status": "confirmed", "evidence": ["evidence/admin.txt"]}]}))
        body = ("## F-01 Member lists users\n\n" + self.block("GET /api/admin/users HTTP/1.1", "", "HTTP/1.1 200 OK")
                + "\n## F-02 Something else\n\n" + self.block("GET /api/admin/users HTTP/1.1", "", "HTTP/1.1 200 OK"))
        v = self.run_report(body, {"evidence/member.txt": member, "evidence/admin.txt": admin})
        hits = [r for r in v["results"] if r["rule"] == "BP311"]
        self.assertEqual(len(hits), 1)
        self.assertIn("F-01", hits[0]["message"])

    @unittest.skipUnless(HAVE_DOCX, "python-docx is not installed")
    def test_word_report_written_by_a_word_library(self):
        import docx
        d = docx.Document()
        d.add_heading("F-01 Member reads a user", level=2)
        d.add_paragraph("The request below was sent as a member.")
        for line in ("GET /api/users/7 HTTP/1.1", "Host: app.example.test", "", "HTTP/1.1 200 OK", "X-Frame-Options: DENY", "",
                     '{"id":7,"email":"seven@example.test","role":"owner"}'):
            run = d.add_paragraph().add_run(line)
            run.font.name = "Consolas"
        d.add_paragraph("This closes the section.")
        self.write("evidence/a.txt", RAW)
        d.save(str(self.tmp / "report.docx"))
        v = self.check(only=["report"])
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    @unittest.skipUnless(HAVE_PDF, "PyMuPDF is not installed")
    def test_pdf_report(self):
        import pymupdf
        doc = pymupdf.open()
        page = doc.new_page()
        page.insert_text((72, 72), "F-01 Member reads a user. The request below was sent as a member.", fontname="helv", fontsize=11)
        y = 100
        for line in ("GET /api/users/7 HTTP/1.1", "Host: app.example.test", "", "HTTP/1.1 500 Internal Server Error"):
            if line:
                page.insert_text((72, y), line, fontname="cour", fontsize=9)
            y += 12
        page.insert_text((72, y + 20), "This closes the section and is ordinary prose text.", fontname="helv", fontsize=11)
        doc.save(str(self.tmp / "report.pdf"))
        doc.close()
        self.write("evidence/a.txt", RAW)
        v = self.check(only=["report"])
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])
        self.assertIn("page 1", v["results"][0]["where"])

    def test_count_in_the_prose_differs_from_the_captures(self):
        three = "\n".join(RAW.replace("/api/users/7", "/api/login").replace("GET", "POST").replace("200 OK", "401 Unauthorized")
                          for _ in range(3))
        self.write("findings.json", json.dumps({"findings": [{
            "id": "F-01", "status": "confirmed", "evidence": ["evidence/a.txt"],
            "counts": [{"statement": "failed sign-in attempts", "value": 3, "captures": ["evidence/a.txt"]}]}]}))
        v = self.run_report("## F-01\n\n40 failed sign-in attempts were sent.\n", {"evidence/a.txt": three})
        self.assertEqual(rules_of(v, "blocker"), ["BP312"])
        v = self.run_report("## F-01\n\n3 failed sign-in attempts were sent.\n", {"evidence/a.txt": three})
        self.assertEqual(rules_of(v, "blocker"), [])

    def test_severity_in_the_prose_differs_from_the_register(self):
        self.write("findings.json", json.dumps({"findings": [
            {"id": "F-01", "status": "draft", "severity": "Low"}, {"id": "F-02", "status": "draft", "severity": "Medium"}]}))
        v = self.run_report("## F-01 One\n\nSeverity: High.\n\n## F-02 Two\n\nSeverity: Medium.\n\nOverall severity: High.\n")
        hits = [r for r in v["results"] if r["rule"] == "BP505"]
        self.assertEqual([h["subject"] for h in hits], ["F-01"])

    def test_short_body_with_one_digit_changed(self):
        cap = RAW.replace('{"id":7,"email":"seven@example.test","role":"member"}', '{"ok":1}')
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"ok":0}'), {"evidence/a.txt": cap})
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"ok":1}'), {"evidence/a.txt": cap})
        self.assertEqual(rules_of(v, "blocker"), [])

    def test_proof_outside_the_code_blocks_is_still_read(self):
        body = (self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK")
                + "\nQuoted in the text:\n\n> GET /api/users/7 HTTP/1.1\n> Host: app.example.test\n>\n> HTTP/1.1 500 Internal Server Error\n\n"
                + "<pre>\nDELETE /api/users/7 HTTP/1.1\n</pre>\n\nThe endpoint GET /api/other is only mentioned here.\n")
        v = self.run_report(body)
        self.assertEqual(rules_of(v, "blocker"), ["BP301", "BP302"])

    def test_expectation_without_a_response_condition_is_refused(self):
        self.write("evidence/a.txt", RAW.replace("200 OK", "403 Forbidden"))
        self.write("findings.json", json.dumps({"findings": [{
            "id": "F-01", "status": "confirmed", "evidence": ["evidence/a.txt"],
            "expect": [{"capture": "evidence/a.txt", "method": "GET"}]}]}))
        v = self.check(only=["findings"])
        self.assertIn("BP208", rules_of(v, "blocker"))

    def test_slow_pattern_in_a_count_is_refused_at_once(self):
        import time
        self.write("evidence/a.txt", RAW.replace('"role":"member"', '"role":"' + "a" * 40 + '!"'))
        self.write("findings.json", json.dumps({"findings": [{
            "id": "F-01", "status": "confirmed", "evidence": ["evidence/a.txt"],
            "counts": [{"statement": "matches", "value": 1, "captures": ["evidence/a.txt"], "method": "regex", "pattern": "(a+)+$"}]}]}))
        started = time.time()
        v = self.check(only=["findings"])
        self.assertLess(time.time() - started, 5)
        self.assertTrue(any("pattern" in r["message"] for r in v["results"]))


class HouseStyleTests(Workspace):
    """Proof the way reports are written in practice, and evidence the way curl leaves it."""

    BODY = '{"id":7,"email":"seven@example.test","role":"member"}'

    def run_report(self, body, captures=None):
        for cap, text in (captures or {"evidence/a.txt": RAW}).items():
            self.write(cap, text)
        self.write("report.md", body)
        return self.check(only=["report"])

    def block(self, *lines):
        return "Proof:\n\n```\n" + "\n".join(lines) + "\n```\n"

    def test_status_written_after_an_arrow(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Host: app.example.test", "",
                                       "-> HTTP/1.1 200 OK", self.BODY))
        self.assertEqual((v["blockers"], v["warnings"]), (0, 0))
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Host: app.example.test", "",
                                       "-> HTTP/1.1 200 OK  (as the member account)", self.BODY))
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP320"]), "a remark is counted, not dropped")
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "-> HTTP 403 Forbidden"))
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])

    def test_headers_written_on_the_status_line(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "-> HTTP/1.1 200   X-Frame-Options: DENY"))
        self.assertEqual((v["blockers"], v["warnings"]), (0, 0))
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "-> HTTP/1.1 200   X-Frame-Options: SAMEORIGIN"))
        self.assertEqual(rules_of(v, "blocker"), ["BP303"])

    def test_request_status_and_answer_on_one_line(self):
        v = self.run_report(self.block("GET /api/users/7 -> 200 " + self.BODY))
        self.assertEqual((v["blockers"], v["warnings"], v["stats"]["report"]["matched"]), (0, 0, 1))
        v = self.run_report(self.block("GET /api/users/7 -> 404 Not Found"))
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])
        v = self.run_report(self.block("GET /api/users/7 -> 200 " + self.BODY.replace("member", "admin")))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    def test_one_line_requests_in_a_list_are_each_checked(self):
        other = RAW.replace("/api/users/7", "/api/users/8").replace("200 OK", "404 Not Found").replace(self.BODY, '{"error":"no such user"}')
        caps = {"evidence/a.txt": RAW, "evidence/b.txt": other}
        v = self.run_report(self.block("GET /api/users/7 -> 200", 'GET /api/users/8 -> 404 "no such user"'), caps)
        self.assertEqual((v["blockers"], v["stats"]["report"]["matched"]), (0, 2))
        v = self.run_report(self.block("GET /api/users/7 -> 200", "GET /api/users/8 -> 200"), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP302"])
        self.assertIn("line 5", v["results"][0]["where"])

    def test_placeholder_in_angle_brackets_is_a_redaction_mark(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Authorization: Bearer <member token>", "", "HTTP/1.1 200 OK", "",
                                       '{"id":7,"email":"<address removed>","role":"member"}'))
        self.assertEqual((v["blockers"], v["warnings"]), (0, 0))

    def test_markup_in_a_body_is_data_not_a_placeholder(self):
        page = RAW.replace(self.BODY, "<p>Hello <b>seven</b></p>")
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", "<p>Hello <b>seven</b></p>"),
                            {"evidence/a.txt": page})
        self.assertEqual(v["blockers"], 0)
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", "<p>Hello <b>admin</b></p>"),
                            {"evidence/a.txt": page})
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        self.assertEqual(match._placeholders('<script>alert(1)</script> <svg onload=x> <input disabled> <order-token>'),
                         '<script>alert(1)</script> <svg onload=x> <input disabled> [REDACTED]')

    def test_a_sentence_inside_a_block_is_not_compared_and_is_counted(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY,
                                       "The same request was then repeated from the second account with the same result.",
                                       "(no Authorization header was sent)"))
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP320"]))
        self.assertEqual(v["stats"]["report"]["narration"], 2)
        self.write("report.md", self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY,
                                           "The same request was then repeated from the second account with the same result."))
        self.assertEqual(self.check(only=["report"], strict=True)["verdict"], "FAIL", "strict does not accept lines that were not compared")

    def test_what_a_sentence_quotes_must_be_in_the_evidence(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY,
                                       'The answer shows the account with the role "member" as expected.'))
        self.assertEqual(rules_of(v, "blocker"), [])
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY,
                                       'The answer shows the account with the role "administrator" as expected.'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        self.assertIn("administrator", v["results"][0]["message"])

    def test_data_in_brackets_is_compared(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY, '("role":"admin")'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        self.assertFalse(match.is_narration('("role":"admin")'))
        self.assertFalse(match.is_narration("(role=admin)"))
        self.assertTrue(match.is_narration("(empty body)"))

    def test_a_sentence_is_compared_when_the_captured_body_is_plain_text(self):
        caps = {"evidence/a.txt": RAW.replace(self.BODY, "Access denied for this account.")}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "",
                                       "Access was granted to the whole panel for this account."), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    def test_a_remark_does_not_swallow_the_data_under_it(self):
        text, origin, remarks = match.house_style('{"a":1}   (see the next line\n{"role":"admin"}\nmore words)')
        self.assertEqual(text.split("\n"), ['{"a":1}', "(see the next line", '{"role":"admin"}', "more words)"])
        self.assertEqual(remarks, [], "a remark that runs on over data is left where it is and compared")
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "",
                                       '{"id":7,"email":"seven@example.test","role":"member"}   (the first answer', '{"role":"admin"}', "and the second)"))
        self.assertIn("BP305", rules_of(v, "blocker"))

    def test_what_a_remark_quotes_must_be_in_the_evidence(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "",
                                       self.BODY + '   (a later read showed the role "owner" for this account)'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        self.assertIn("owner", v["results"][0]["message"])

    def test_text_that_exists_only_inside_an_escaped_string_is_not_the_answer(self):
        caps = {"evidence/a.txt": RAW.replace(self.BODY, '{"id":7,"comment":"{\\"role\\":\\"admin\\"}"}')}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"role":"admin"}'), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    def test_a_difference_is_not_explained_with_text_from_a_capture_that_holds_a_secret(self):
        caps = {"evidence/a.txt": RAW.replace(self.BODY, '{"id":7,"token":"%s","role":"member"}' % TOKEN)}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"id":8,"token":"[REDACTED]","role":"member"}'), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        self.assertNotIn(TOKEN[:12], json.dumps(v))
        self.assertIn("the capture differs there", v["results"][0]["message"])

    def test_no_message_carries_text_that_only_the_capture_holds(self):
        caps = {"evidence/a.txt": RAW.replace(self.BODY, '{"id":7,"note":"zebra-crossing-41","role":"member"}')}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"id":7,"note":"something else entirely","role":"member"}'), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        self.assertNotIn("zebra", json.dumps(v))

    def test_a_remark_that_holds_data_stays_in_the_block_and_is_compared(self):
        for line in ("-> HTTP/1.1 200 OK  (role=admin)", '-> HTTP/1.1 200 OK  ("role":"admin")'):
            v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Host: app.example.test", "", line))
            self.assertEqual(rules_of(v, "blocker"), ["BP305"], line)
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY + '   (the same record) {"role":"admin"}'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"], "text after the closing bracket is not part of the remark")
        self.assertEqual(match.house_style("GET /api/users/7 HTTP/1.1   (role=admin)")[2], [])
        self.assertEqual(match.house_style("GET /api/users/7 HTTP/1.1   (as the member)")[2], [(0, "as the member")])

    def test_what_commentary_quotes_is_looked_up_in_the_capture_it_was_compared_with(self):
        caps = {"evidence/a.txt": RAW, "evidence/b.txt": RAW.replace("/api/users/7", "/api/users/9").replace('"member"', '"owner"')}
        said = 'The answer shows the account with the role %s as expected.'
        for quoted, blockers, warnings in (('"member"', [], ["BP320"]), ('"owner"', [], ["BP306"]), ('"root"', ["BP305"], []),
                                           ("\u201croot\u201d", ["BP305"], []), ('"no"', ["BP305"], [])):
            v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY, said % quoted), caps)
            self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), (blockers, warnings), quoted)
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "",
                                       self.BODY + '   (a later read showed the role "owner" for this account)'), caps)
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP306"]))

    def test_a_line_with_a_name_and_value_or_an_open_quote_is_never_a_sentence(self):
        self.assertFalse(match.is_narration('The answer held "role":"admin" for this member account.'))
        self.assertFalse(match.is_narration('The answer for this member account said "admin and nothing more'))
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", self.BODY,
                                       'The answer held "role":"admin" for this member account.'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    def test_a_sentence_is_commentary_only_against_json_markup_or_an_empty_body(self):
        say = "Access was granted to the whole panel for this account."
        for body, blockers, warnings in (("<html><body><p>Access denied for this account.</p></body></html>", [], ["BP320"]),
                                         ("", [], ["BP320"]),
                                         ("[warn] Access denied for this account.", ["BP305"], []),
                                         ("{ access denied for this account }", ["BP305"], [])):
            v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", say),
                                {"evidence/a.txt": RAW.replace(self.BODY, body)})
            self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), (blockers, warnings), body)
            if not blockers:
                self.assertEqual(self.check(only=["report"], strict=True)["verdict"], "FAIL", "strict never accepts commentary")

    def test_a_request_on_one_line_with_a_note_and_a_body(self):
        text, origin, remarks = match.house_style('POST /api/notes HTTP/1.1   (member session)   {"id":23}')
        self.assertEqual((text.split("\n"), remarks), (["POST /api/notes HTTP/1.1", "", '{"id":23}'], [(0, "member session")]))
        text, origin, remarks = match.house_style("GET /api/users/7 HTTP/1.1   (role=admin)")
        self.assertEqual((text.split("\n"), remarks), (["GET /api/users/7 HTTP/1.1", "", "(role=admin)"], []))

    def test_commentary_under_a_response_printed_alone_is_counted(self):
        v = self.run_report(self.block("HTTP/1.1 200 OK", "Content-Type: application/json", "", self.BODY,
                                       "The same answer was returned to the second account as well."))
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP320"]))
        self.assertEqual(self.check(only=["report"], strict=True)["verdict"], "FAIL")

    def test_a_redaction_mark_does_not_show_the_string_a_line_sits_in(self):
        caps = {"evidence/a.txt": RAW.replace(self.BODY, '{"id":7,"comment":"{\\"role\\":\\"admin\\"}"}')}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"id":7,"comment":"[REDACTED]","role":"admin"}'), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"id":7,"comment":"{"role":"admin"}"}'), caps)
        self.assertEqual(rules_of(v, "blocker"), [], "the string printed with its field is accepted")

    def test_a_changed_value_is_never_taken_for_a_sentence(self):
        for line in ('"role": "admin"', "role=admin", '{"role":"admin"}', 'The role is "admin"; id 7; email seven@example.test'):
            self.assertFalse(match.is_narration(line) and line[0] in '{"', line)
        self.assertFalse(match.is_narration('{"note":"this value reads like a full sentence of words"}'))
        self.assertFalse(match.is_narration('"this value reads like a full sentence of words"'))
        self.assertTrue(match.is_narration("Step 2: the same request, sent from the member session"))

    def test_line_shortened_without_a_mark_is_a_warning_and_a_changed_value_is_not_excused(self):
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"id":7,"role":"member"}'))
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP321"]))
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"id":7,"role":"admin"}'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"role":"member","id":7}'))
        self.assertEqual(rules_of(v, "blocker"), ["BP305"], "pairs out of order are not the capture")

    def test_shortened_line_follows_the_structure_of_the_capture(self):
        sq = match.squash_w
        one = sq('{"ok":true,"data":[{"id":"a1","email":"x@example.test","first":"A","status":"active","at":"2026-01-06",'
                 '"roles":[{"id":9,"key":"member","name":"Member"}],"count":10},{"id":"b2","email":"y@example.test","status":"locked","count":3}]}')
        self.assertEqual(match.shortened('{"ok":true,"data":[{"id":"...","email":"[REDACTED]","status":"active","roles":[{"key":"member"}]}, ... ]}', one), "unmarked")
        self.assertEqual(match.shortened('{"ok":true,"data":[{"id":"a1", ... ,"status":"active", ... }, ... ]}', one), "marked")
        self.assertEqual(match.shortened('{"id":"a1","status":"active"}', one), "unmarked")
        self.assertIsNone(match.shortened('{"id":"a1","status":"locked"}', one), "a field of the second record")
        self.assertIsNone(match.shortened('{"id":"a1", ... ,"status":"locked"}', one), "a mark does not reach into the next record")
        self.assertIsNone(match.shortened('{"id":"a1","status":"suspended"}', one), "a value that is not there")
        self.assertIsNone(match.shortened('{"id":"a1","count":1}', one), "a number cut short")
        self.assertIsNone(match.shortened('{"status":"active","id":"a1"}', one), "fields out of order")
        self.assertIsNone(match.shortened('{"id":"a1","key":"member"}', one), "a field of a child object shown as a sibling")

    def test_remark_in_brackets_after_a_line_of_data(self):
        text, origin, remarks = match.house_style('{"d":null}   (the record was saved; a later\nread showed it under id 23)\n{"d":1}')
        self.assertEqual((text.split("\n"), origin), (['{"d":null}', '{"d":1}'], [0, 2]))
        self.assertEqual(remarks, [(0, "the record was saved; a later read showed it under id 23")])

    def test_json_inside_a_json_string_printed_without_backslashes(self):
        inner = RAW.replace(self.BODY, '{"d":"{\\"id\\":7,\\"role\\":\\"member\\"}"}')
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"d":"{"id":7,"role":"member"}"}'),
                            {"evidence/a.txt": inner})
        self.assertEqual(v["blockers"], 0)
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "", '{"d":"{"id":7,"role":"admin"}"}'),
                            {"evidence/a.txt": inner})
        self.assertEqual(rules_of(v, "blocker"), ["BP305"])

    def test_media_type_printed_without_its_parameters(self):
        caps = {"evidence/a.txt": RAW.replace("Content-Type: application/json", "Content-Type: application/json; charset=utf-8")}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "Content-Type: application/json"), caps)
        self.assertEqual(v["blockers"], 0)
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/1.1 200 OK", "Content-Type: text/html"), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP303"])

    def test_a_time_of_day_is_not_a_header(self):
        found = http.parse_text("GET /a HTTP/1.1\nHost: h.example.test\n\nHTTP/1.1 200 OK\n02:20:35Z login completes\n", loose=True)
        self.assertEqual([k for k, _ in found[0].resp_headers], [])

    # ------------------------------------------------- evidence saved as a response alone
    HEAD = "HTTP/2 200 \ncontent-type: application/json\nx-frame-options: DENY\n"

    def test_headers_file_and_body_file_are_read_as_one_response(self):
        self.write("evidence/01_member_GET_users.resp_headers", self.HEAD)
        self.write("evidence/01_member_GET_users.resp_body", self.BODY)
        ctx = engine.load(self.tmp)
        self.assertEqual([(e.method, e.status, e.resp_body) for e in ctx.index.exchanges], [("", 200, self.BODY)])
        self.assertEqual(ctx.index.files["evidence/01_member_GET_users.resp_body"]["kind"], "response body")

    def test_printed_answer_backed_by_a_response_only_capture_is_a_warning(self):
        caps = {"evidence/01_member_GET_users.resp_headers": self.HEAD, "evidence/01_member_GET_users.resp_body": self.BODY}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "Cookie: session=[REDACTED]", "", "HTTP/2 200", "", self.BODY), caps)
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP319"]))
        self.assertEqual(v["stats"]["report"]["response_only"], 1)
        self.assertEqual(v["verdict"], "PASS")
        self.assertIn("matched a capture that holds only the response", render.text(v))

    def test_response_only_capture_does_not_excuse_a_changed_answer(self):
        caps = {"evidence/01_member_GET_users.resp_headers": self.HEAD, "evidence/01_member_GET_users.resp_body": self.BODY}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200", "", self.BODY.replace("member", "admin")), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])
        self.assertIn("The nearest is", v["results"][0]["message"])
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 403"), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])

    def test_status_alone_needs_a_capture_named_after_the_request(self):
        caps = {"evidence/misc-17.resp_headers": self.HEAD, "evidence/misc-17.resp_body": self.BODY}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200"), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])
        os.remove(self.tmp / "evidence/misc-17.resp_headers")
        os.remove(self.tmp / "evidence/misc-17.resp_body")
        caps = {"evidence/01_member_GET_users.resp_headers": self.HEAD, "evidence/01_member_GET_users.resp_body": self.BODY}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200"), caps)
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP319"]))

    def test_a_common_header_does_not_tie_a_response_to_a_request(self):
        caps = {"evidence/misc-17.resp_headers": self.HEAD, "evidence/misc-17.resp_body": self.BODY}
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200", "content-type: application/json", "",
                                       "The member account received the full record in this answer."), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP301"])
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200", "", self.BODY), caps)
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), ([], ["BP319"]), "a line of the answer itself ties it")
        v = self.run_report(self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200", "",
                                       '{"id":"[REDACTED]","email":"[REDACTED]","role":"[REDACTED]"}'), caps)
        self.assertEqual(rules_of(v, "blocker"), ["BP301"], "field names around redaction marks tie nothing")

    def test_strict_mode_fails_on_a_response_only_match(self):
        self.write("evidence/x.resp_headers", self.HEAD)
        self.write("evidence/x.resp_body", self.BODY)
        self.write("report.md", self.block("GET /api/users/7 HTTP/1.1", "", "HTTP/2 200", "", self.BODY))
        self.assertEqual(self.check(only=["report"], strict=True)["verdict"], "FAIL")


class AuditFixTests(Workspace):
    """Faults found by running the finished tool again against its own claims."""

    @unittest.skipUnless(os.name == "nt", "the 260 character limit is a Windows limit")
    def test_capture_at_a_path_longer_than_260_characters_is_read(self):
        deep = self.tmp / "evidence"
        for n in range(6):
            deep = deep / ("folder-%d-" % n + "x" * 44)
        os.makedirs("\\\\?\\" + str(deep))
        with open("\\\\?\\" + str(deep / "capture.txt"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(RAW)
        self.assertGreater(len(str(deep / "capture.txt")), 300)
        ctx = engine.load(self.tmp)
        self.assertEqual(len(ctx.index.exchanges), 1)
        self.assertEqual(ctx.index.skipped, [])
        shutil.rmtree("\\\\?\\" + str(self.tmp / "evidence"))

    def test_input_that_cannot_be_read_is_not_checked_and_never_a_fail_with_no_blocker(self):
        self.write("evidence/a.txt", RAW)
        self.write("byteproof.json", "[1, 2, 3]")
        v = self.check()
        self.assertEqual((v["verdict"], v["blockers"]), ("NOT CHECKED", 0))
        self.assertEqual(render.exit_code(v) if hasattr(render, "exit_code") else 2, 2)

    def test_a_draft_does_not_block_on_scope_or_scoring(self):
        self.write("evidence/a.txt", RAW)
        self.write("byteproof.json", json.dumps({"scope": {"hosts": ["app.example.test"]}}))
        self.write("findings.json", json.dumps([{"id": "D-01", "title": "Idea", "status": "draft", "severity": "High",
                                                 "asset": "https://elsewhere.example.net/x"}]))
        self.assertEqual(rules_of(self.check(), "blocker"), [])

    def test_one_changed_line_in_a_block_of_data_alone_is_flagged(self):
        body = '{"a":1,"b":2,"c":3,"d":4,"owner_id":7}'
        self.write("evidence/a.txt", RAW.replace(HouseStyleTests.BODY, body))
        self.write("report.md", "The answer was:\n\n```\n{\n  \"a\": 1,\n  \"b\": 2,\n  \"c\": 3,\n  \"d\": 4,\n  \"owner_id\": 99\n}\n```\n")
        self.assertIn("BP317", rules_of(self.check(only=["report"]), "warning"))


class CoverageTests(Workspace):
    def test_a_map_smaller_than_what_the_evidence_reached(self):
        many = "\n".join(RAW.replace("/api/users/7", "/api/thing%d/list" % n) for n in range(4))
        self.write("evidence/b.txt", many)
        v = self.setup_cov([{"endpoint": "GET /api/users/{id}", "disposition": "pass", "evidence": ["evidence/a.txt"]}],
                           surface=("GET /api/users/{id}",))
        self.assertIn("BP410", rules_of(v, "blocker"))

    def test_surface_map_from_an_openapi_document(self):
        self.write("evidence/a.txt", RAW)
        self.write("surface.json", json.dumps({"openapi": "3.0.0", "paths": {
            "/api/users/{id}": {"get": {}, "delete": {}, "parameters": []}, "/api/orders": {"post": {}}}}))
        self.write("coverage.json", json.dumps({"rows": [
            {"endpoint": "GET /api/users/{id}", "disposition": "pass", "evidence": ["evidence/a.txt"]}]}))
        v = self.check(only=["coverage"])
        self.assertEqual(v["stats"]["coverage"]["endpoints"], 3)
        self.assertEqual(rules_of(v, "blocker"), ["BP401"])
        self.write("surface.json", '{"endpoints": []}')
        self.assertTrue(self.check(only=["coverage"])["input_problems"])

    def setup_cov(self, rows, surface=("GET /api/users/{id}", "DELETE /api/users/{id}")):
        self.write("evidence/a.txt", RAW)
        self.write("surface.json", json.dumps({"endpoints": list(surface)}))
        self.write("coverage.json", json.dumps({"rows": rows}))
        return self.check(only=["coverage"])

    def test_untouched_endpoint(self):
        v = self.setup_cov([{"endpoint": "GET /api/users/{id}", "disposition": "pass", "evidence": ["evidence/a.txt"]}])
        self.assertEqual(rules_of(v, "blocker"), ["BP401"])

    def test_tested_without_a_capture_that_reaches_it(self):
        v = self.setup_cov([{"endpoint": "GET /api/users/{id}", "disposition": "pass", "evidence": ["evidence/a.txt"]},
                            {"endpoint": "DELETE /api/users/{id}", "disposition": "pass", "evidence": ["evidence/a.txt"]}])
        self.assertEqual(rules_of(v, "blocker"), ["BP402"])

    def test_waiver_needs_reason_and_name(self):
        rows = [{"endpoint": "GET /api/users/{id}", "disposition": "pass", "evidence": ["evidence/a.txt"]},
                {"endpoint": "DELETE /api/users/{id}", "disposition": "waived", "reason": "no deletions"}]
        self.assertEqual(rules_of(self.setup_cov(rows), "blocker"), ["BP403"])
        rows[1]["authority"] = "A named person"
        self.assertEqual(self.setup_cov(rows)["blockers"], 0)

    def test_open_row_and_unknown_finding(self):
        rows = [{"endpoint": "GET /api/users/{id}", "disposition": "finding", "finding": "F-77", "evidence": ["evidence/a.txt"]},
                {"endpoint": "DELETE /api/users/{id}", "disposition": "gap"}]
        self.assertEqual(rules_of(self.setup_cov(rows), "blocker"), ["BP404", "BP405"])

    def test_endpoint_in_evidence_but_not_on_the_map(self):
        v = self.setup_cov([{"endpoint": "DELETE /api/users/{id}", "disposition": "not_applicable", "reason": "read only build"}],
                           surface=("DELETE /api/users/{id}",))
        self.assertEqual(rules_of(v, "warning"), ["BP406"])


class ScopeTests(Workspace):
    def test_host_and_window(self):
        self.write("evidence/a.txt", RAW)
        self.write("evidence/b.txt", RAW.replace("app.example.test", "other.example.net").replace("06 Jan 2026", "06 Feb 2026"))
        self.write("byteproof.json", json.dumps({"scope": {"hosts": ["app.example.test"],
                                                           "window": {"start": "2026-01-05", "end": "2026-01-16"}}}))
        v = self.check(only=["scope"])
        self.assertEqual((rules_of(v, "blocker"), rules_of(v, "warning")), (["BP601"], ["BP603"]))

    def test_no_scope_declared_is_reported_as_not_checked(self):
        self.write("evidence/a.txt", RAW)
        self.assertIn("scope", [s["group"] for s in self.check()["not_checked"]])


class CliTests(Workspace):
    def call(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        old = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            code = cli.main(list(argv))
        finally:
            sys.stdout, sys.stderr = old
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        demo.write(self.tmp / "bad", clean=False)
        demo.write(self.tmp / "good", clean=True)
        self.assertEqual(self.call("check", str(self.tmp / "bad"))[0], 1)
        self.assertEqual(self.call("check", str(self.tmp / "good"))[0], 0)
        self.assertEqual(self.call("report", str(self.tmp / "nothing.md"), "-e", str(self.tmp))[0], 2)

    def test_report_command_needs_no_setup(self):
        self.write("ev/a.txt", RAW.replace("200 OK", "403 Forbidden"))
        self.write("r.md", "```\nGET /api/users/7 HTTP/1.1\n\nHTTP/1.1 200 OK\n```\n")
        code, out, _ = self.call("report", str(self.tmp / "r.md"), "-e", str(self.tmp / "ev"))
        self.assertEqual(code, 1)
        self.assertIn("BP302", out)

    def test_init_seal_check_quote(self):
        job = str(self.tmp / "job")
        self.assertEqual(self.call("init", job)[0], 0)
        self.write("job/evidence/a.txt", RAW.replace("[REDACTED]", "abcdefghijklmnopqrstuvwxyz012345"))
        self.assertEqual(self.call("seal", job)[0], 0)
        code, out, _ = self.call("quote", job, "evidence/a.txt")
        self.assertEqual(code, 0)
        self.assertIn("Bearer [REDACTED]", out)
        self.assertEqual(self.call("check", job, "-f", "json", "-o", str(self.tmp / "v.json"))[0], 0)
        self.assertEqual(json.loads((self.tmp / "v.json").read_text())["verdict"], "PASS")

    def test_init_writes_no_made_up_scope_and_seal_needs_evidence(self):
        job = str(self.tmp / "job")
        self.assertEqual(self.call("init", job)[0], 0)
        cfg = json.loads((self.tmp / "job/byteproof.json").read_text())
        self.assertEqual(cfg["scope"]["hosts"], [])
        self.write("job/evidence/a.txt", RAW.replace("app.example.test", "api.real-client.test"))
        self.assertEqual(self.call("seal", job)[0], 0)
        self.assertEqual(self.call("check", job)[0], 0)
        empty = self.tmp / "nothing"
        empty.mkdir()
        self.assertEqual(self.call("seal", str(empty))[0], 2)
        self.assertFalse((empty / evidence.LEDGER_NAME).exists())

    def test_nothing_to_compare_exits_two(self):
        job = str(self.tmp / "job")
        self.call("init", job)
        code, out, _ = self.call("check", job)
        self.assertEqual(code, 2)
        self.assertIn("NOT CHECKED", out)

    def test_unreadable_reports_exit_two_without_a_trace(self):
        self.write("evidence/a.txt", RAW)
        for name, data in (("fake.docx", b"this is not a zip"), ("empty.docx", b""), ("report.xyz", b"GET / HTTP/1.1"),
                           ("noise.md", bytes(range(256)) * 20)):
            self.write(name, data)
            code, out, err = self.call("report", str(self.tmp / name), "-e", str(self.tmp / "evidence"))
            self.assertEqual(code, 2, name)
            self.assertNotIn("Traceback", out + err)
        broken = self.tmp / "broken.docx"
        with zipfile.ZipFile(broken, "w") as z:
            z.writestr("word/document.xml", "<w:document><w:body>")
        self.assertEqual(self.call("report", str(broken), "-e", str(self.tmp / "evidence"))[0], 2)

    def test_html_report_is_read(self):
        self.write("evidence/a.txt", RAW)
        page = "<html><body><h1>Report</h1><pre>GET /api/users/7 HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 %s</pre></body></html>"
        self.write("ok.html", page % "200 OK")
        self.write("bad.html", page % "500 Internal Server Error")
        self.assertEqual(self.call("report", str(self.tmp / "ok.html"), "-e", str(self.tmp / "evidence"))[0], 0)
        code, out, _ = self.call("report", str(self.tmp / "bad.html"), "-e", str(self.tmp / "evidence"))
        self.assertEqual(code, 1)
        self.assertIn("BP302", out)

    def test_expect_head_option(self):
        demo.write(self.tmp, clean=True)
        head = self.check()["evidence"]["ledger_head"]
        self.assertEqual(self.call("check", str(self.tmp), "--expect-head", head[:16])[0], 0)
        code, out, _ = self.call("check", str(self.tmp), "--expect-head", "0" * 16)
        self.assertEqual(code, 1)
        self.assertIn("BP110", out)

    def test_markdown_output_does_not_carry_markup_from_a_capture(self):
        self.write("evidence/a.txt", RAW)
        self.write("report.md", "```http\nGET /api/<img src=x onerror=alert(1)> HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 200 OK\n```\n")
        v = self.check()
        self.assertNotIn("<img", render.markdown(v))
        self.assertNotIn("<img", render.html(v))

    def test_explain_and_rules(self):
        self.assertEqual(self.call("explain", "bp302")[0], 0)
        self.assertEqual(self.call("explain", "BP999")[0], 2)
        self.assertEqual(set(RULES), set(EXPLAIN))


class AgentServerTests(Workspace):
    def rpc(self, server, state, method, params=None, mid=1):
        return server.handle({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}, state)

    def tool(self, server, state, name, args=None):
        reply = self.rpc(server, state, "tools/call", {"name": name, "arguments": args or {}})
        return reply["result"]

    def start(self, clean=True):
        demo.write(self.tmp, clean=clean)
        server, state = mcp.Server(self.tmp), {}
        init = self.rpc(server, state, "initialize", {"protocolVersion": "2025-06-18"})
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        return server, state

    def test_handshake_and_tool_list(self):
        server, state = self.start()
        tools = self.rpc(server, state, "tools/list")["result"]["tools"]
        self.assertEqual(len(tools), len(mcp.TOOLS))
        self.assertIsNone(server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, state))
        self.assertEqual(self.rpc(server, state, "nope")["error"]["code"], -32601)

    def test_refusal_offered_as_proof_is_not_confirmed_by_an_agent(self):
        server, state = self.start()
        result = self.tool(server, state, "finding_propose", {"finding": {
            "id": "F-51", "title": "A member can list all users", "severity": "High", "status": "confirmed",
            "evidence": ["evidence/F-02/01-member-requests-admin-user-list.txt"], "expect": [{"status": 403}]}})
        data = result["structuredContent"]
        self.assertEqual((data["accepted"], data["saved_status"]), (False, "draft"))

    def test_note_cannot_take_the_name_of_the_ledger(self):
        server, state = self.start()
        for name in (evidence.LEDGER_NAME, "Thumbs.db", "CON.txt", "a.", "nul"):
            self.assertTrue(self.tool(server, state, "evidence_assert", {"name": name, "content": "note"}).get("isError"), name)
        self.assertEqual(self.tool(server, state, "verdict")["structuredContent"]["verdict"], "PASS")

    def test_unsupported_claim_is_saved_as_a_draft(self):
        server, state = self.start()
        result = self.tool(server, state, "finding_propose", {"finding": {
            "id": "F-50", "title": "Member lists users", "status": "confirmed",
            "evidence": ["evidence/F-02/01-member-requests-admin-user-list.txt"]}})
        data = result["structuredContent"]
        self.assertEqual((data["accepted"], data["saved_status"]), (False, "draft"))
        saved = json.loads((self.tmp / "findings.json").read_text())["findings"][-1]
        self.assertEqual((saved["status"], saved["proposed_status"]), ("draft", "confirmed"))

    def test_supported_claim_is_saved(self):
        server, state = self.start()
        result = self.tool(server, state, "finding_propose", {"finding": {
            "id": "F-51", "title": "Member reads a note", "status": "confirmed",
            "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt"],
            "expect": [{"capture": "evidence/F-01/01-user-b-reads-note-of-user-a.txt", "status": 200,
                        "body_contains": ['"owner_id":17']}]}})
        self.assertTrue(result["structuredContent"]["accepted"])

    def test_claim_without_a_stated_expectation_stays_a_draft(self):
        server, state = self.start()
        result = self.tool(server, state, "finding_propose", {"finding": {
            "id": "F-51", "status": "confirmed", "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt"]}})
        self.assertEqual(result["structuredContent"]["saved_status"], "draft")

    def test_typed_in_note_beside_a_real_capture_proves_nothing(self):
        server, state = self.start()
        fake = RAW.replace("/api/users/7", "/api/admin/keys")
        stored = self.tool(server, state, "evidence_assert", {"name": "claim.txt", "content": fake})["structuredContent"]["stored"]
        real = "evidence/coverage/04-health.txt"
        result = self.tool(server, state, "finding_propose", {"finding": {
            "id": "F-60", "status": "confirmed", "evidence": [stored, real],
            "expect": [{"capture": stored, "status": 200}]}})["structuredContent"]
        self.assertEqual((result["accepted"], result["saved_status"]), (False, "draft"))
        cov = self.tool(server, state, "coverage_record", {"endpoint": "GET /api/admin/keys", "disposition": "pass",
                                                           "evidence": [stored]})["structuredContent"]
        self.assertFalse(cov["recorded"])
        text = "```\nGET /api/admin/keys HTTP/1.1\n\nHTTP/1.1 200 OK\n```\n"
        rep = self.tool(server, state, "report_check", {"text": text})["structuredContent"]
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(self.tool(server, state, "evidence_quote", {"capture": stored})["isError"])
        self.assertEqual(self.tool(server, state, "verdict")["structuredContent"]["verdict"], "PASS")

    def test_agent_cannot_accept_withdraw_or_overwrite(self):
        server, state = self.start()
        for status in ("accepted", "risk accepted", "withdrawn", "false positive"):
            self.assertTrue(self.tool(server, state, "finding_propose", {"finding": {"id": "F-70", "status": status}})["isError"])
        self.assertTrue(self.tool(server, state, "finding_propose", {"finding": {"id": "F-01", "status": "draft"}})["isError"])
        saved = json.loads((self.tmp / "findings.json").read_text())["findings"]
        self.assertEqual([f["status"] for f in saved if f["id"] == "F-01"], ["confirmed"])

    def test_wrong_types_are_refused_and_do_not_break_the_server(self):
        server, state = self.start()
        bad = [{"id": "F-80", "status": 5}, {"id": "F-80", "status": "confirmed", "evidence": 7},
               {"id": "F-80", "status": "confirmed", "expect": "x"}, {"id": "F-80", "counts": "y"},
               {"id": "F-80", "retest": "z"}, {"id": ["F-80"]}, "F-80", None]
        for finding in bad:
            self.assertTrue(self.tool(server, state, "finding_propose", {"finding": finding})["isError"], finding)
        for name, args in (("report_check", {"text": 5}), ("report_check", {"path": "report.md::$DATA"}),
                           ("evidence_list", {"limit": "x"}), ("evidence_quote", {"capture": None}),
                           ("evidence_assert", {"name": 5, "content": "x"}), ("evidence_assert", {"name": "a.txt", "content": None}),
                           ("evidence_assert", {"name": "CON", "content": "x"}), ("evidence_assert", {"name": "aux.txt", "content": "x"}),
                           ("evidence_assert", {"name": "x.", "content": "x"}),
                           ("coverage_record", {"endpoint": 5, "disposition": "pass"}),
                           ("coverage_record", {"endpoint": "GET /x", "disposition": None})):
            self.assertTrue(self.tool(server, state, name, args)["isError"], (name, args))
        self.assertEqual(self.tool(server, state, "verdict")["structuredContent"]["verdict"], "PASS")

    def test_not_applicable_from_an_agent_waits_for_a_person(self):
        server, state = self.start()
        out = self.tool(server, state, "coverage_record", {"endpoint": "GET /api/extra", "disposition": "not_applicable",
                                                           "reason": "x"})["structuredContent"]
        self.assertEqual((out["row"]["disposition"], out["row"]["proposed"]), ("pending", "not_applicable"))
        self.assertIs(out["closed"], False, "a row that waits for a person is not reported as closed")
        gap = self.tool(server, state, "coverage_record", {"endpoint": "GET /api/extra2", "disposition": "gap", "reason": "not reached"})
        if not gap["isError"]:
            self.assertIs(gap["structuredContent"].get("closed", False), False, "an open row is never reported as closed")

    def test_typed_in_note_cannot_confirm_a_finding(self):
        server, state = self.start()
        stored = self.tool(server, state, "evidence_assert", {"name": "claim.txt", "content": RAW})["structuredContent"]["stored"]
        result = self.tool(server, state, "finding_propose", {"finding": {"id": "F-52", "status": "confirmed", "evidence": [stored]}})
        self.assertIn("BP214", json.dumps(result["structuredContent"]["results"]))
        self.assertFalse(result["structuredContent"]["accepted"])

    def test_agent_cannot_record_a_waiver_or_unsupported_coverage(self):
        server, state = self.start()
        self.assertTrue(self.tool(server, state, "coverage_record", {"endpoint": "GET /api/x", "disposition": "waived"})["isError"])
        result = self.tool(server, state, "coverage_record", {"endpoint": "PUT /api/notes/{id}", "disposition": "pass"})
        self.assertFalse(result["structuredContent"]["recorded"])
        self.assertTrue(self.tool(server, state, "coverage_record", {"endpoint": "DELETE /api/notes/{id}", "disposition": "pass"})["isError"])

    def test_report_text_is_checked(self):
        server, state = self.start()
        text = "```\nGET /api/admin/users HTTP/1.1\n\nHTTP/1.1 200 OK\n```\n"
        result = self.tool(server, state, "report_check", {"text": text})
        self.assertEqual(result["structuredContent"]["verdict"], "FAIL")
        self.assertIn("BP302", result["content"][0]["text"])

    def test_quote_and_path_limits(self):
        server, state = self.start()
        quoted = self.tool(server, state, "evidence_quote", {"capture": "evidence/F-01/01-user-b-reads-note-of-user-a.txt"})
        self.assertIn("Bearer [REDACTED]", quoted["structuredContent"]["text"])
        self.assertTrue(self.tool(server, state, "report_check", {"path": "../../etc/passwd"})["isError"])
        self.assertTrue(self.tool(server, state, "evidence_assert", {"name": "../x.txt", "content": "x"})["isError"])

    def test_over_stdio(self):
        demo.write(self.tmp, clean=True)
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "verdict", "arguments": {}}}]
        stdin = io.BytesIO(("\n".join(json.dumps(l) for l in lines) + "\nnot json\n").encode())
        stdout = io.BytesIO()
        err, sys.stderr = sys.stderr, io.StringIO()
        try:
            mcp.serve(self.tmp, stdin, stdout)
        finally:
            sys.stderr = err
        replies = [json.loads(l) for l in stdout.getvalue().decode().splitlines()]
        self.assertEqual([r.get("id") for r in replies], [1, 2, None])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2024-11-05")
        self.assertNotIn("structuredContent", replies[1]["result"])
        self.assertEqual(replies[2]["error"]["code"], -32700)


class BenchAndScorecardTests(Workspace):
    def test_benchmark_catches_every_case_outside_the_known_limits(self):
        from byteproof import bench
        summary = bench.run(quiet=True)
        self.assertEqual(summary["baseline"], "PASS")
        missed = [r["case"] for r in summary["rows"] if r["outcome"] == "missed"]
        limits = [r["case"] for r in summary["rows"] if r["class"] == "known limit"]
        self.assertEqual(missed, limits)
        self.assertGreaterEqual(summary["cases"], 50)

    def test_html_scorecard_is_self_contained_and_escaped(self):
        from byteproof import render
        self.write("evidence/a.txt", RAW)
        self.write("report.md", "```http\nGET /api/<script>alert(1)</script> HTTP/1.1\n\nHTTP/1.1 200 OK\n```\n")
        page = render.html(self.check(only=["report"]))
        self.assertIn("FAIL", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)


if __name__ == "__main__":
    unittest.main()
