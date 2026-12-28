# SPDX-License-Identifier: AGPL-3.0-or-later
"""La session gouvernée ne suit pas une redirection de la recon hors du périmètre.

`PassiveSurface._http_get` suit les redirections, et urllib recopie TOUS les en-têtes de la requête sur
le saut suivant. Un hôte in-scope qui redirige vers un tiers lui transmettait donc le cookie de session.
Serveur loopback réel : c'est ce que le socket reçoit qui est vérifié, pas un appel simulé.
"""
import http.server
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forge import pin, session                                                # noqa: E402
from forge.modules.recon_surface import PassiveSurface                        # noqa: E402
from forge.roe import Scope                                                   # noqa: E402

SECRET = "SID-FACTICE-42"
KEY = "CLE-FACTICE-42"


class _Server(http.server.BaseHTTPRequestHandler):
    location = ""
    seen: list = []

    def do_GET(self):                                             # noqa: N802
        _Server.seen.append((self.headers.get("Host", "").split(":")[0], self.path,
                             {k.lower(): v for k, v in self.headers.items()}))
        body = b"" if self.path == "/" else b"ok"
        self.send_response(302 if self.path == "/" else 200)
        if self.path == "/":
            self.send_header("Location", _Server.location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestReconRedirectSession(unittest.TestCase):
    def setUp(self):
        _Server.seen = []
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), _Server)
        self.port = self.httpd.server_address[1]
        th = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        th.start()
        self.addCleanup(th.join, 5)
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def _get(self, in_scope, origin, dest, sessions=None, pinned=True, headers=None):
        scope = Scope({"in_scope": in_scope, "allow_private": True, "sessions": sessions or {},
                       "session": {"cookies": {"SID": SECRET}, "headers": {"X-Api-Key": KEY}}})
        scope.resolve_target_ips = lambda _t: ["127.0.0.1"]
        _Server.location = f"http://{dest}:{self.port}/final"
        url = f"http://{origin}:{self.port}/"
        with session.using(session.SessionStore.from_scope(scope)), \
                pin.using(url, ["127.0.0.1"] if pinned else []):
            st, body, _h = PassiveSurface._http_get(url, headers=headers, timeout=5)
        return st, body, _Server.seen

    def test_out_of_scope_redirect_is_not_followed(self):
        st, body, seen = self._get(["app.invalid"], "app.invalid", "tiers.invalid")
        self.assertEqual((st, body), (302, ""), "la 3xx remonte telle quelle")
        self.assertEqual([h for h, _p, _x in seen], ["app.invalid"], "aucune requête vers le tiers")
        self.assertIn(SECRET, seen[0][2]["cookie"], "l'hôte in-scope, lui, reçoit bien la session")

    def test_out_of_scope_redirect_is_not_followed_without_a_pin(self):
        st, _b, seen = self._get(["127.0.0.1"], "127.0.0.1", "localhost", pinned=False)
        self.assertEqual(st, 302)
        self.assertEqual([h for h, _p, _x in seen], ["127.0.0.1"])

    def test_same_host_redirect_keeps_the_session(self):
        for pinned, host in ((True, "app.invalid"), (False, "127.0.0.1")):
            with self.subTest(pinned=pinned):
                _Server.seen = []
                st, body, seen = self._get([host], host, host, pinned=pinned)
                self.assertEqual((st, body), (200, "ok"))
                self.assertIn(SECRET, seen[1][2]["cookie"])
                self.assertEqual(seen[1][2]["x-api-key"], KEY)

    def test_in_scope_cross_host_redirect_swaps_the_session(self):
        other = {"cookies": {"SID": "AUTRE"}}
        st, _b, seen = self._get(["app.invalid", "api.invalid"], "app.invalid", "api.invalid",
                                 sessions={"api.invalid": other},
                                 headers={"Authorization": "Bearer appelant"})
        self.assertEqual(st, 200)
        hop = seen[1][2]
        self.assertEqual(hop["cookie"], "SID=AUTRE", "la session du nouvel hôte remplace l'ancienne")
        self.assertNotIn("x-api-key", hop, "un en-tête de session propre au premier hôte ne suit pas")
        self.assertNotIn("authorization", hop, "l'Authorization de l'appelant ne change pas d'hôte")


if __name__ == "__main__":
    unittest.main()
