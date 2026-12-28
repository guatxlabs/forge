# SPDX-License-Identifier: AGPL-3.0-or-later
"""Trois classes dont l'oracle existait, et que la campagne ne savait pas alimenter.

- `path.traversal` attendait un marqueur que seul un opérateur pouvait poser.
- `csrf.state_change` n'était jamais proposé avec la nature de l'action, ni avec les attributs du cookie.
- `xss.execution` n'était proposé sur aucun paramètre découvert.
"""
import posixpath
import re
import sys
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bench.detection import score                                 # noqa: E402
from forge import browser_client as bc                              # noqa: E402
from forge import session, techniques                               # noqa: E402
from forge.brain import AutoPentestBrain                            # noqa: E402
from forge.modules.clientflow import CsrfStateChange                # noqa: E402
from forge.modules.injection import PathTraversal                   # noqa: E402
from forge.modules.xssexec import VECTORS, XssExecution                      # noqa: E402
from forge.roe import Action, Scope                                 # noqa: E402

HOST = "http://app.test"
CSS = "/static/main.css"
FILES = {CSS: "a{}\nbody { margin: 0; color: #2f2f2f; font: 12px/15px Arial; }\n",
         "/pages/view/home.php": "bienvenue"}
PASSWORD = [("password_new", "", True), ("password_conf", "", True), ("Change", "Change", False)]


def _forms(fields, method="GET", target=HOST + "/account/"):
    return AutoPentestBrain()._chain_from_forms(
        [{"target": target, "title": techniques.form_title(method, fields)}])


class FileRead(unittest.TestCase):
    PAGE = f'<link rel="stylesheet" href="{CSS}"><h1>accueil</h1>'

    def _fire(self, resolve):
        """`resolve(valeur)` -> chemin lu par l'application, ou None."""
        oracle, asked = PathTraversal(), []

        def fetch(url, headers=None, **_kw):
            asked.append((url, session.probe_is_anonymous()))
            parts = urllib.parse.urlsplit(url)
            if parts.path in FILES:
                return 200, FILES[parts.path]
            value = dict(urllib.parse.parse_qsl(parts.query)).get("page", "")
            return 200, self.PAGE + FILES.get(resolve(value) or "", "introuvable")

        oracle._fetch = fetch
        found = oracle.fire(Action("path.traversal", HOST + "/pages/view/?page=home.php",
                                   params={"param": "page", "in_scope": ["app.test"]}))[0]
        return found, asked

    def test_a_public_file_read_through_traversal_is_a_proof(self):
        found, asked = self._fire(lambda v: posixpath.normpath("/pages/view/" + v))
        self.assertEqual((found.status, found.severity), ("vulnerable", "HIGH"))
        self.assertIn(CSS, found.evidence)
        self.assertIn((HOST + CSS, True), asked)                # lu sans session : il est bien public
        self.assertFalse([u for u, _ in asked if "passwd" in u])

    def test_no_proof_when_the_application_does_not_leave_its_directory(self):
        for name, resolve in {
            "nom seul": lambda v: "/pages/view/" + posixpath.basename(v),
            "remontées retirées": lambda v: "/" + v.replace("../", "").lstrip("/"),
            "sert ses fichiers statiques": lambda v: posixpath.normpath("/" + v),
        }.items():
            with self.subTest(name):
                self.assertNotEqual(self._fire(resolve)[0].status, "vulnerable")

    def test_only_a_parameter_that_names_a_file_is_tried(self):
        def kinds(url):
            return {a.kind for a in AutoPentestBrain()._endpoint_oracles(url)}
        for query in ("page=home.php", "file=", "tpl_path=x", "x=doc.pdf"):
            self.assertIn("path.traversal", kinds(f"{HOST}/v?{query}"), query)
        for query in ("id=1", "q=bonjour", "v=1.2", "next=https://app.test/a.php"):
            self.assertNotIn("path.traversal", kinds(f"{HOST}/v?{query}"), query)


class Csrf(unittest.TestCase):
    def test_a_password_form_goes_to_the_csrf_oracle_and_nowhere_else(self):
        for method in ("GET", "POST"):
            only, = _forms(PASSWORD, method)
            self.assertEqual((only.kind, only.target), ("csrf.state_change", HOST + "/account/"))
            self.assertIs(only.params["critical"], True)
            self.assertNotIn("csrf_present", only.params)

    def test_what_protects_the_form_is_seen(self):
        self.assertEqual(_forms([("password_current", "", True)] + PASSWORD), [])
        self.assertEqual(_forms([("email", "", True)] + PASSWORD), [])        # inscription
        for token in (("nonce", "", True), ("x", "f3a9c1d2e4b5a6978812", True)):
            action, = _forms(PASSWORD + [token]) or [None]
            self.assertTrue(action is None or action.params["csrf_present"])
        self.assertTrue(_forms(PASSWORD + [("user_token", "", True)])[0].params["csrf_present"])

    def _fire(self, cookie):
        oracle, asked = CsrfStateChange(), []

        def fetch(url, headers=None, method="GET", **_kw):
            asked.append((url, method, session.probe_is_anonymous()))
            return 200, "<form>", [("Set-Cookie", cookie)] if session.probe_is_anonymous() else []

        oracle._fetch = fetch
        scope = Scope({"in_scope": ["app.test"], "session": {"cookies": {"SID": "s3cret"}}})
        with session.using(session.SessionStore.from_scope(scope)):
            found = oracle.fire(Action("csrf.state_change", HOST + "/account/", params={
                "critical": True, "in_scope": ["app.test"]}))[0]
        return found, asked

    def test_the_cookie_is_judged_on_a_fresh_session(self):
        found, asked = self._fire("SID=neuf; path=/")
        self.assertEqual(found.status, "vulnerable")
        self.assertEqual([a[1:] for a in asked], [("GET", False), ("GET", True)])
        self.assertNotIn("s3cret", found.evidence + found.poc)
        self.assertNotIn("neuf", found.evidence + found.poc)

    def test_a_protected_or_unknown_cookie_is_no_proof(self):
        for cookie in ("SID=neuf; SameSite=Lax", "langue=fr"):
            self.assertEqual(self._fire(cookie)[0].status, "tested", cookie)


    def test_a_page_that_only_talks_about_csrf_has_no_token(self):
        oracle = CsrfStateChange()
        action = Action("csrf.state_change", HOST + "/account/", params={"critical": True})

        def absent(body):
            return oracle._csrf_absent(body, [], action)[0]

        for body in ('<a href="/lab/csrf/">CSRF</a><h1>csrf</h1>',
                     """<li onclick="location='../csrf/'"><input data-u='/src.php?id=csrf&x=1'>""", "<form></form>"):
            self.assertTrue(absent(body), body)
        for body in ('<input type=hidden name=csrf_token/>', '<meta name="csrf-token" content="a/b">',
                     "<script>var a='/x';var csrfToken='1'</script>", '{"csrf": "abc"}', '<body data-csrf="x">'):
            self.assertFalse(absent(body), body)


class XssInTheBrowser(unittest.TestCase):
    @staticmethod
    def _xss(actions):
        return [a for a in actions if a.kind == "xss.execution"]

    def test_every_discovered_parameter_is_rendered(self):
        found = self._xss(AutoPentestBrain()._endpoint_oracles(HOST + "/v?a=1&b=2"))
        self.assertEqual([a.params["param"] for a in found], ["a", "b"])
        self.assertEqual(len({a.id for a in found}), 2)
        self.assertTrue(all(a.exploit and "store_url" not in a.params for a in found))

    def test_a_post_form_is_submitted_then_its_page_is_rendered(self):
        action, = self._xss(_forms([("message", "", True), ("ok", "ok", False)], "POST"))[:1]
        self.assertEqual(action.params["store_method"], "POST")
        self.assertEqual(action.params["view_url"], HOST + "/account/")
        self.assertIn("ok=ok", action.params["store_url"])

    def test_the_payload_replaces_the_original_value(self):
        for base, want in ((HOST + "/v?a=1&b=2", "/v?a=%3Cb%3E&b=2"), (HOST + "/v?b=2", "/v?b=2&a=%3Cb%3E"),
                           (HOST + "/v?a=1&a=2", "/v?a=%3Cb%3E"), (HOST + "/#/s?a=", "/#/s?a=%3Cb%3E"),
                           (HOST + "/v?a=1#top", "/v?a=%3Cb%3E#top"), (HOST + "/v", "/v?a=%3Cb%3E")):
            self.assertEqual(XssExecution._inject_url(base, "a", "<b>"), HOST + want)

    def test_the_payload_survives_every_way_to_decode_a_query(self):
        for name, build in VECTORS[:3]:
            payload = build("forgexec" + "0123456789ab")
            query = XssExecution._inject_url(HOST + "/v", "a", payload).split("?a=", 1)[1]
            self.assertNotIn("+", payload)
            # decodeURI laisse encodés ces caractères : ils ne doivent donc pas l'être.
            self.assertFalse(re.findall("%(?:3B|2F|3F|3A|40|26|3D|2B|24|2C|23)", query), name)
            self.assertEqual(urllib.parse.unquote_plus(query), payload)
            self.assertNotIn("forgexec0123456789ab", payload)

    def test_two_parallel_probes_do_not_share_the_tab(self):
        shown, wrong = [""], []

        def goto(url, tab=None, wait=5):
            shown[0] = url
            threading.Event().wait(0.002)
            return 200, {}

        def probe(url):
            for _ in range(10):
                if XssExecution._browser_probe(url)[1] != url:
                    wrong.append(url)

        with mock.patch.object(bc, "goto", goto), \
                mock.patch.object(bc, "evaluate", lambda *_a, **_k: (200, {"result": shown[0]})), \
                mock.patch.object(bc, "content", lambda **_k: (200, "")):
            threads = [threading.Thread(target=probe, args=(f"{HOST}/{i}",)) for i in range(3)]
            [t.start() for t in threads]
            [t.join() for t in threads]
        self.assertEqual(wrong, [])


class BenchScore(unittest.TestCase):
    def test_an_execution_counts_for_the_page_where_it_happened(self):
        def found(page, kind="xss.execution"):
            rows = score.score_app("dvwa", [{"tool": "x:" + kind, "status": "vulnerable",
                                             "target": HOST + page}]).rows
            return {r.vuln_class for r in rows if r.found}
        self.assertEqual(found("/vulnerabilities/xss_r/?name=x"), {"xss_reflected"})
        self.assertEqual(found("/vulnerabilities/xss_d/?default=x"), {"xss_dom"})
        self.assertEqual(found("/vulnerabilities/sqli/?id=1", "sqli.probe"), {"sqli"})
        self.assertEqual(found("/vulnerabilities/brute/?username=1", "sqli.probe"), set())


if __name__ == "__main__":
    unittest.main()
