# SPDX-License-Identifier: AGPL-3.0-or-later
"""Différentiel deux comptes (`forge/differential.py`) et sessions fraîches (`forge/browser_session.py`).

Verrouille les deux erreurs réelles qui ont motivé ces modules : une session morte ou un témoin en 404
ne doit jamais se lire « accès refusé », et un `{"success": true}` ne doit jamais se lire « modifié ».
"""
import contextlib
import http.server
import io
import json
import stat
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import browser_session, cli                 # noqa: E402
from forge.differential import (A_LIRE, INCHANGE, INVALIDE, PROUVE, PUBLIC, REFUSE,  # noqa: E402
                                Differential, DifferentialError)
from forge.roe import Scope                            # noqa: E402

WHO = {"sid=A": "alice", "sid=B": "bob"}


class _Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *_a):
        pass

    def _out(self, code, body, loc=None, cookie=None):
        raw = body.encode()
        self.send_response(code)
        if cookie:
            self.send_header("Set-Cookie", cookie + "; Path=/; HttpOnly")
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _any(self):
        srv = self.server
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode()
        srv.seen.append((self.command, self.path, self.headers.get("Cookie"), self.headers.get("User-Agent"), data))
        me, path = WHO.get(self.headers.get("Cookie")), self.path.split("?")[0]
        if path == "/public":
            return self._out(200, '{"owner": "bob@x.test"}')
        if path in ("/ligne", "/switch/vuln", "/switch/safe", "/switch/muet", "/switch/mort"):
            jar = dict(c.strip().split("=", 1) for c in (self.headers.get("Cookie") or "").split(";") if "=" in c)
            sid = jar.get("sid", "")
            if path == "/ligne":                          # l'identité vit dans le COOKIE, comme next-auth
                return self._out(200, json.dumps({"login": {"A": "1001", "B": "2002"}.get(sid[:1], "?")}))
            want = json.loads(data)["login"]
            if path == "/switch/mort" or (path == "/switch/safe" and want != "1001"):
                return self._out(403, "")
            if path == "/switch/muet":
                return self._out(200, "{}")
            srv.n += 1
            return self._out(200, "{}", cookie=f"sid={'A' if want == '1001' else 'B'}{srv.n}")
        if me is None:
            return self._out(302, "", "/account/login")
        if path == "/me":
            return self._out(200, json.dumps({"user": me}))
        if path == "/vuln/bob":
            return self._out(200, '{"owner": "bob@x.test"}')
        if path == "/safe/bob":
            return self._out(200, '{"owner": "bob@x.test"}') if me == "bob" else self._out(403, "")
        if path == "/profil":
            return self._out(200, json.dumps({"owner": me + "@x.test"}))
        if path == "/messages":
            return self._out(200, json.dumps(srv.box[me]))
        if path == "/instable":
            srv.n += 1
            return self._out(200, json.dumps({"csrf": srv.n, "msgs": srv.box[me]}))
        if path == "/fuite":
            return self._out(200 if me == "bob" else 500, '{"owner": "bob@x.test"}')
        if path == "/del/vuln":
            srv.box["bob"] = []
            return self._out(500, "")                      # réponse trompeuse dans l'autre sens
        if path == "/del/safe":
            srv.box[me] = []
            return self._out(200, '{"success": true}')
        return self._out(404, "")

    do_GET = do_POST = do_PUT = do_DELETE = _any


class _Base(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        self.srv.seen, self.srv.n, self.srv.box = [], 0, {"alice": [], "bob": ["msg-7"]}
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "scope.json"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def data(self, a="sid=A", b="sid=B", **extra):
        d = {"in_scope": ["127.0.0.1"], "allow_private": True, "rate": 1000, "allow_exploit": True,
             "required_headers": {"User-Agent": "chercheur-1"},
             "auth": {"accounts": [{"label": "attacker", "headers": {"Cookie": a}},
                                   {"label": "victim", "headers": {"Cookie": b}}],
                      "preflight_urls": [self.base + "/me"]}}
        d.update(extra)
        return d

    def diff(self, **kw):
        return Differential(Scope(self.data(**kw)), sleep=lambda _s: None)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue() + err.getvalue()


class TestLecture(_Base):
    def v(self, path, **kw):
        return self.diff().read(self.base + path, **kw)["verdict"]

    def test_verdicts(self):
        m = {"marker": "bob@x.test"}
        self.assertEqual(self.v("/vuln/bob", **m), PROUVE)
        self.assertEqual(self.v("/safe/bob", **m), REFUSE)
        self.assertEqual(self.v("/profil", **m), REFUSE)           # 200, mais sa propre donnée
        self.assertEqual(self.v("/public", **m), PUBLIC)

    def test_marqueur_dans_un_corps_d_erreur(self):
        self.assertEqual(self.v("/fuite", marker="bob@x.test"), PROUVE)
        self.assertEqual(self.v("/fuite"), REFUSE)

    def test_sans_marqueur_jamais_prouve(self):
        self.assertEqual(self.v("/vuln/bob"), A_LIRE)
        self.assertEqual(self.v("/profil"), A_LIRE)

    def test_temoin_en_echec_est_invalide_pas_refuse(self):
        self.assertEqual(self.v("/absent"), INVALIDE)
        self.assertEqual(self.v("/safe/bob", marker="inconnu"), INVALIDE)

    def test_ua_impose_sur_toutes_les_sondes_et_anonyme_sans_cookie(self):
        self.v("/safe/bob")
        self.assertEqual({s[3] for s in self.srv.seen}, {"chercheur-1"})
        self.assertEqual([s[2] for s in self.srv.seen], ["sid=B", "sid=B", None, "sid=A"])

    def test_refus_avant_toute_requete(self):
        for kw, url, marker in (({"allow_exploit": False}, self.base + "/vuln/bob", ""),
                                ({}, "http://ailleurs.test/x", ""),
                                ({}, self.base + "/vuln/bob", "bob")):       # marqueur en écho dans l'URL
            with self.assertRaises(DifferentialError):
                self.diff(**kw).read(url, marker=marker)
        with self.assertRaises(DifferentialError):
            self.diff(b="sid=A")                                   # même session des deux côtés
        self.assertEqual(self.srv.seen, [])


class TestEcriture(_Base):
    def w(self, path, state="/messages", **kw):
        return self.diff().write(self.base + path, state_url=self.base + state, delay=0, **kw)["verdict"]

    def test_juge_a_l_etat_pas_a_la_reponse(self):
        self.assertEqual(self.w("/del/safe"), INCHANGE)            # répond success:true
        self.assertEqual(self.w("/del/vuln"), PROUVE)              # répond 500

    def test_etat_instable_sans_marqueur_n_ecrit_pas(self):
        self.assertEqual(self.w("/del/vuln", "/instable"), INVALIDE)
        self.assertEqual(self.srv.box["bob"], ["msg-7"])
        self.assertEqual(self.w("/del/vuln", "/instable", state_marker="msg-7"), PROUVE)

    def test_etat_illisible_n_ecrit_pas(self):
        self.assertEqual(self.w("/del/vuln", "/absent"), INVALIDE)
        self.assertEqual(self.srv.box["bob"], ["msg-7"])

    def test_destructif_exige_le_roe(self):
        for kw in ({"method": "DELETE"}, {"destructive": True}):
            with self.assertRaises(DifferentialError):
                self.w("/del/vuln", **kw)
        self.assertEqual(self.srv.seen, [])


class TestBascule(_Base):
    def s(self, path, **kw):
        a = {"state_url": self.base + "/ligne", "data": '{"login": "2002"}', "control_data": '{"login": "1001"}',
             "victim_marker": "2002", "own_marker": "1001", "delay": 0}
        a.update(kw)
        return self.diff().switch(self.base + path, **a)

    def logins(self):
        return [json.loads(x[4])["login"] for x in self.srv.seen if x[0] == "PUT"]

    def test_verdicts(self):
        for path, attendu in (("/switch/vuln", PROUVE), ("/switch/safe", REFUSE), ("/switch/muet", A_LIRE)):
            self.srv.seen.clear()
            r = self.s(path)
            self.assertEqual((r["verdict"], r["retour_verifie"]), (attendu, True), path)
            self.assertEqual(self.logins(), ["1001", "2002", "1001"])      # témoin, test, retour

    def test_temoin_refuse_n_envoie_pas_le_test(self):
        self.assertEqual(self.s("/switch/mort")["verdict"], INVALIDE)
        self.assertEqual(self.logins(), ["1001"])

    def test_retour_tente_meme_si_la_relecture_leve(self):
        d, vrai = self.diff(), None
        vrai = d._http

        def http(url, headers, method, data):
            if url.endswith("/ligne") and self.logins()[-1:] == ["2002"]:
                raise RuntimeError("coupure")
            return vrai(url, headers, method, data)
        d._http = http
        with self.assertRaises(RuntimeError):
            d.switch(self.base + "/switch/vuln", state_url=self.base + "/ligne", data='{"login": "2002"}',
                     control_data='{"login": "1001"}', victim_marker="2002", own_marker="1001", delay=0)
        self.assertEqual(self.logins()[-1], "1001")

    def test_refus_avant_reseau(self):
        for kw in ({"victim_marker": "1001"}, {"data": '{"login": "1001"}'}, {"state_url": "http://ailleurs.test/"}):
            with self.assertRaises(DifferentialError):
                self.s("/switch/vuln", **kw)
        self.assertEqual(self.srv.seen, [])

    def test_cli(self):
        self.path.write_text(json.dumps(self.data()))
        code, out = self.cli("diff", "--scope", str(self.path), "--url", self.base + "/switch/vuln", "--method",
                             "PUT", "--data", '{"login":"2002"}', "--control-data", '{"login":"1001"}',
                             "--state-url", self.base + "/ligne", "--state-marker", "2002", "--own-marker", "1001",
                             "--delay", "0")
        self.assertEqual(code, 1, out)
        self.assertNotIn("sid=", out)


class TestCli(_Base):
    def test_codes_et_absence_de_secret(self):
        self.path.write_text(json.dumps(self.data()))
        led = Path(self.tmp.name) / "l.jsonl"
        code, out = self.cli("diff", "--scope", str(self.path), "--url", self.base + "/vuln/bob",
                             "--marker", "bob@x.test", "--ledger", str(led))
        self.assertEqual(code, 1, out)
        for secret in ("sid=", "bob@x.test"):
            self.assertNotIn(secret, out + led.read_text())
        code, _ = self.cli("diff", "--scope", str(self.path), "--url", self.base + "/safe/bob")
        self.assertEqual(code, 0)

    def test_session_morte_de_l_autre_compte_refuse(self):
        self.path.write_text(json.dumps(self.data(a="sid=MORT")))
        code, out = self.cli("diff", "--scope", str(self.path), "--url", self.base + "/vuln/bob")
        self.assertEqual(code, 4, out)
        self.assertFalse([s for s in self.srv.seen if s[1] == "/vuln/bob"])

    def test_ecriture_sans_state_url_refusee(self):
        self.path.write_text(json.dumps(self.data()))
        code, _ = self.cli("diff", "--scope", str(self.path), "--url", self.base + "/del/vuln", "--method", "POST")
        self.assertEqual((code, self.srv.seen), (2, []))


class _Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def _any(self):
        u = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        srv = self.server
        if u.path == "/tabs":
            r = {"tabs": {t: {} for t in srv.tabs}}
        elif u.path == "/goto":
            srv.url = q["url"]
            r = {"url": srv.login or q["url"]}
        elif u.path == "/evaluate":
            r = {"result": srv.ua}
        elif u.path == "/capture-dump":
            r = {"captured": [{"method": "GET", "url": srv.url, "headers": {"cookie": srv.tabs[q["tab"]]}}]}
        else:
            r = {}
        raw = json.dumps(r).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = _any


class TestSessions(_Base):
    def setUp(self):
        super().setUp()
        self.api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Api)
        self.api.tabs, self.api.login, self.api.url = {"ta": "sid=A", "tb": "sid=B"}, None, ""
        self.api.ua = "chercheur-1"
        threading.Thread(target=self.api.serve_forever, args=(0.02,), daemon=True).start()
        self.path.write_text(json.dumps(self.data(a="sid=VIEUX", b="sid=VIEUX2")))
        self.args = ["--scope", str(self.path), "--tab", "attacker=ta", "--tab", "victim=tb",
                     "--api", f"http://127.0.0.1:{self.api.server_address[1]}"]

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        super().tearDown()

    def test_rafraichit_puis_diff_en_une_commande(self):
        code, out = self.cli("diff", *self.args, "--url", self.base + "/vuln/bob", "--marker", "bob@x.test")
        self.assertEqual(code, 1, out)
        self.assertNotIn("sid=", out)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.path.read_text())["auth"]["preflight_urls"], [self.base + "/me"])

    def test_echecs_laissent_le_scope_intact(self):
        avant = self.path.read_text()

        def casse(attr, val):
            old = getattr(self.api, attr)
            setattr(self.api, attr, val)
            code, out = self.cli("sessions", *self.args)
            setattr(self.api, attr, old)
            self.assertEqual(code, 2, out)
            self.assertNotIn("sid=", out)
            self.assertEqual(self.path.read_text(), avant)
        casse("login", self.base + "/account/v2/login?redirect=x")
        casse("tabs", {"ta": "sid=A"})
        casse("tabs", {"ta": "sid=A", "tb": "sid=A"})

    def test_mauvais_user_agent_n_ouvre_aucune_page(self):
        self.api.ua = "Firefox ordinaire"
        code, out = self.cli("sessions", *self.args)
        self.assertEqual((code, self.api.url), (2, ""), out)
        self.assertIn("User-Agent", out)

    def test_api_distante_refusee(self):
        with self.assertRaises(browser_session.RefreshError):
            browser_session.refresh(Scope(self.data()), {"attacker": "ta"}, self.base + "/me",
                                    api="http://api.ailleurs.test:8080")


if __name__ == "__main__":
    unittest.main()
