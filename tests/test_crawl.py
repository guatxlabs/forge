# SPDX-License-Identifier: AGPL-3.0-or-later
"""`recon.crawl` — l'exploration d'un site fermé, sur un vrai serveur loopback.

Le serveur ne rend ses pages qu'à qui présente le cookie, et enregistre chaque requête : ce qui est
vérifié est ce que la cible reçoit, à commencer par ce qu'elle ne doit PAS recevoir.
"""
import http.server
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forge import pin, resource_profile, session, techniques, throttle        # noqa: E402
from forge.brain import HeuristicBrain                                        # noqa: E402
from forge.engine import Engine                                               # noqa: E402
from forge.modules import crawl                                               # noqa: E402
from forge.roe import Action, Scope                                           # noqa: E402
from forge.schema import Target                                               # noqa: E402

COOKIE = "SID=FACTICE"
LOGIN = '<form method="post"><input name="u"><input type="password" name="p"></form>'
PAGES = {
    "/": '<a href="/menu/">Menu</a>',
    "/menu/": ('<a href="sqli/">SQL</a> <a href="/menu/fi?page=accueil">A</a>'
               '<a href="/menu/fi?page=profil">P</a> <a href="/item/1">1</a><a href="/item/2">2</a>'
               '<a href="/logout.php">Sortir</a> <a href="/x?do=deleteUser">x</a>'
               '<a href="/y"><img alt="Supprimer"></a> <a href="/z">Déconnexion</a>'
               '<a href="/logo.png">i</a> <a href="mailto:a@b.c">m</a> <a href="http://[">casse</a>'
               '<a href="http://tiers.invalid/fuite">t</a> <a href="http://api.app.invalid/v1">api</a>'
               '<form action="/change"><input name="mdp"></form>'),
    "/menu/sqli/": '<a href="/menu/">retour</a><a href="/interdit">i</a><a href="/menu/presets">p</a>',
    "/menu/fi?page=accueil": "ok", "/menu/fi?page=profil": "ok", "/item/1": "un", "/menu/presets": "ok",
}


class _Site(http.server.BaseHTTPRequestHandler):
    seen: list = []
    headers_seen: list = []
    pages: dict = {}

    def do_GET(self):                                             # noqa: N802
        _Site.seen.append(self.path)
        _Site.headers_seen.append({k.lower(): v for k, v in self.headers.items()})
        location = None
        if COOKIE not in (self.headers.get("Cookie") or "") and self.path != "/login":
            status, body, location = 302, "", "/login"
        elif self.path == "/login":
            status, body = 200, LOGIN
        elif str(_Site.pages.get(self.path, "")).startswith("->"):
            status, body, location = 302, "", _Site.pages[self.path][2:]
        elif self.path in _Site.pages:
            status, body = 200, _Site.pages[self.path]
        else:
            status, body = 403, "non"
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class TestCrawl(unittest.TestCase):
    def setUp(self):
        _Site.seen, _Site.headers_seen, _Site.pages = [], [], dict(PAGES)
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        self.base = f"http://app.invalid:{httpd.server_address[1]}"
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)

    def _fire(self, cookie=COOKIE, **scope):
        data = {"in_scope": ["app.invalid", "*.app.invalid"], "allow_private": True, **scope}
        if cookie:
            data["session"] = {"cookies": cookie}
        sc = Scope(data)
        params = {"in_scope": data["in_scope"], "out_scope": []}
        with session.using(session.SessionStore.from_scope(sc)), pin.using(self.base, ["127.0.0.1"]):
            return crawl.Crawl().fire(Action("recon.crawl", self.base, params=params))

    def _endpoints(self, findings):
        return [f.target.replace(self.base, "") for f in findings
                if f.title.startswith(techniques.DISCOVERY_ENDPOINT_MARKER)]

    def test_the_session_opens_the_inside_of_the_site(self):
        out = self._fire()
        self.assertEqual(set(self._endpoints(out)),
                         {"/menu/", "/menu/sqli/", "/menu/fi?page=accueil", "/menu/fi?page=profil", "/item/1",
                          "/menu/presets", "http://api.app.invalid/v1"})
        self.assertIn("?", self._endpoints(out)[0], "les pages à paramètre passent en premier")
        self.assertTrue(all(COOKIE in h.get("cookie", "") for h in _Site.headers_seen))
        self.assertNotIn(COOKIE, repr([f.__dict__ for f in out]), "aucun secret dans les findings")

    def test_links_that_change_state_are_never_requested(self):
        out = self._fire()
        for path in ("/logout.php", "/x?do=deleteUser", "/y", "/z", "/change"):
            self.assertNotIn(path, _Site.seen)
        self.assertIn("Liens à changement d'état non suivis (4)", out[0].evidence)

    def test_nothing_leaves_the_origin(self):
        self._fire()
        self.assertEqual({h["host"] for h in _Site.headers_seen}, {self.base[7:]})

    def test_a_redirect_out_of_scope_is_not_followed(self):
        _Site.pages["/"] = "->http://tiers.invalid/x"
        out = self._fire()
        self.assertEqual(_Site.seen, ["/"])
        self.assertEqual(self._endpoints(out), [])

    def test_a_refused_session_is_said(self):
        out = self._fire(cookie="SID=PERIMEE")
        self.assertEqual([f.status for f in out if "page de connexion servie malgré" in f.title], ["skipped"])

    def test_without_a_session_the_crawl_is_anonymous_and_says_so(self):
        out = self._fire(cookie=None)
        self.assertIn("exploration anonyme", out[0].evidence)
        self.assertFalse([f for f in out if "page de connexion servie malgré" in f.title])

    def test_page_budget_is_held_and_named(self):
        with mock.patch.object(resource_profile, "resolve", lambda *_a, **_k: 3):
            out = self._fire()
        self.assertEqual(len(_Site.seen), 3)
        self.assertIn("coupée : borne de 3 pages", out[0].evidence)

    def test_depth_is_bounded(self):
        _Site.pages = {"/": '<a href="/n/a">a</a>'}
        for i in range(8):
            _Site.pages["/n/" + "a" * (i + 1)] = f'<a href="/n/{"a" * (i + 2)}">suite</a>'
        out = self._fire()
        self.assertEqual(len(_Site.seen), crawl.MAX_DEPTH + 1)
        self.assertIn("borne de profondeur", out[0].evidence)

    def test_every_request_waits_for_the_run_cap_and_carries_the_required_headers(self):
        waits = []
        cap = mock.Mock(wait=lambda: waits.append(1))
        with mock.patch.object(throttle, "current", lambda: cap):
            self._fire(required_headers={"X-Programme": "chercheur"})
        self.assertEqual(len(waits), len(_Site.seen))
        self.assertTrue(all(h.get("x-programme") == "chercheur" for h in _Site.headers_seen))

    def test_unreachable_target_is_skipped(self):
        with mock.patch.object(crawl.Crawl, "_http_get", staticmethod(lambda *_a, **_k: (None, "", {}))):
            self.assertEqual([f.status for f in self._fire()], ["skipped"])

    def test_the_engine_carries_the_session_to_the_crawl(self):
        scope = Scope({"mode": "grey", "in_scope": ["app.invalid"], "allow_private": True,
                       "session": {"cookies": COOKIE}})
        eng = Engine(scope)
        eng.arm("test")
        act = Action("recon.crawl", self.base)
        eng.approve(act.id, "test")
        with mock.patch.object(Scope, "resolve_target_ips", lambda *_a: ["127.0.0.1"]):
            eng.run([act])
        self.assertIn("/menu/sqli/", _Site.seen)

    def test_the_brain_seeds_the_crawl_on_a_web_target(self):
        kinds = {a.kind for a in HeuristicBrain().propose([Target("app.invalid", "url")])}
        self.assertIn("recon.crawl", kinds)


class TestLinkRules(unittest.TestCase):
    def test_changes_state(self):
        for url, text in (("http://a/userLogout", ""), ("http://a/p?action=supprimer", ""),
                          ("http://a/p", "Se déconnecter"), ("http://a/reset?x=1", ""), ("http://a/%64elete", "")):
            self.assertTrue(crawl.changes_state(url, text), (url, text))
        for url, text in (("http://a/presets", ""), ("http://a/blog/logs", "Journal"), ("http://a/login", "")):
            self.assertFalse(crawl.changes_state(url, text), (url, text))

    def test_http_to_https_redirect_is_another_page(self):
        self.assertNotEqual(crawl.shape("http://a/"), crawl.shape("https://a/"))
        self.assertEqual(crawl.shape("http://a"), crawl.shape("http://a/"))


if __name__ == "__main__":
    unittest.main()
