# SPDX-License-Identifier: AGPL-3.0-or-later
"""Import de trafic (`forge/traffic.py`), pré-vol des sessions (`forge/preflight.py`) et en-têtes
imposés par le programme (`scope.required_headers`).

Ce que ces tests verrouillent, et pourquoi chacun compte :
  - un HAR et une capture du navigateur donnent les MÊMES échanges (aux réponses près) ;
  - le hors-périmètre et le statique n'entrent jamais ; deux appels au même endpoint sur deux objets
    ne font qu'une route ;
  - une requête d'écriture n'est testée que sur demande, et DELETE jamais ;
  - un marqueur n'est jamais une valeur que l'attaquant a vue, ni l'identifiant de la requête
    elle-même (sinon un écho « objet 123 introuvable » prouverait un faux IDOR) ;
  - le pré-vol dit `inerte` quand la session n'achète rien, `reconnu` sinon, et `indetermine`
    plutôt que d'accuser sur une page instable ;
  - l'en-tête imposé part AUSSI avec la sonde anonyme — c'est la raison d'être d'un champ distinct
    de `session`.
"""
import http.server
import json
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import session, traffic                    # noqa: E402
from forge.modules.oracle import Oracle                # noqa: E402
from forge.preflight import (INDETERMINE, INERTE, RECONNU, EXIT_PREFLIGHT,  # noqa: E402
                             Preflight, gate)
from forge.roe import Scope                            # noqa: E402

BASE = "https://app.cible.test"


def _scope(**extra):
    data = {"in_scope": ["app.cible.test"], "rate": 1000}
    data.update(extra)
    return Scope(data)


def _har(entries):
    return json.dumps({"log": {"entries": [
        {"request": {"method": m, "url": u,
                     "headers": [{"name": k, "value": v} for k, v in (h or {}).items()],
                     **({"postData": {"text": body}} if body else {})},
         "response": {"status": st, "content": {"mimeType": "application/json", "text": resp}}}
        for (m, u, h, body, st, resp) in entries]}})


class TestParse(unittest.TestCase):
    def test_har_et_capture_donnent_les_memes_requetes(self):
        har = _har([("GET", f"{BASE}/api/x?a=1", {"Cookie": "sid=1", ":authority": "app"}, None, 200, "{}")])
        cap = json.dumps({"captured": [{"method": "GET", "url": f"{BASE}/api/x?a=1",
                                        "headers": {"Cookie": "sid=1"}, "post_data": None}]})
        a, b = traffic.parse_traffic(har)[0], traffic.parse_traffic(cap)[0]
        for k in ("method", "url", "headers", "body"):
            self.assertEqual(a[k], b[k], k)
        self.assertNotIn(":authority", a["headers"])       # pseudo-en-tête HTTP/2 jeté
        self.assertEqual(a["status"], 200)
        self.assertIsNone(b["status"])                     # la capture ne porte pas la réponse

    def test_format_inconnu_refuse(self):
        with self.assertRaises(ValueError):
            traffic.parse_traffic('{"rien": 1}')


class TestSelectAndActions(unittest.TestCase):
    def setUp(self):
        self.scope = _scope()
        self.ex = traffic.parse_traffic(_har([
            ("GET", f"{BASE}/api/orders/123?view=full", {}, None, 200, "{}"),
            ("GET", f"{BASE}/api/orders/456?view=lite", {}, None, 200, "{}"),     # même route
            ("GET", "https://tiers.test/api", {}, None, 200, "{}"),                # hors périmètre
            ("GET", f"{BASE}/static/app.js", {}, None, 200, "x"),                  # statique
            ("POST", f"{BASE}/api/profile", {}, '{"nom": "a", "age": 3}', 200, "{}"),
            ("DELETE", f"{BASE}/api/orders/123", {}, None, 204, ""),
        ]))

    def test_selection(self):
        kept, c = traffic.select(self.ex, self.scope)
        self.assertEqual((c["hors_scope"], c["statique"], c["doublon"], c["retenus"]), (1, 1, 1, 3))
        self.assertEqual(traffic.route_template(f"{BASE}/api/orders/123?view=x"),
                         "app.cible.test/api/orders/{id}?view")

    def test_cache_buster_de_framework_ignore(self):
        ex = traffic.parse_traffic(_har([("GET", f"{BASE}/account?_rsc=abc", {}, None, 200, "{}"),
                                         ("GET", f"{BASE}/account?_rsc=def", {}, None, 200, "{}")]))
        kept, c = traffic.select(ex, self.scope)
        self.assertEqual(c["doublon"], 1)                  # même route malgré deux _rsc différents
        acts, cnt = traffic.build_actions(kept)
        self.assertEqual(cnt["get_params"], 0)

    def test_ecritures_seulement_sur_demande_et_jamais_delete(self):
        kept, _ = traffic.select(self.ex, self.scope)
        acts, c = traffic.build_actions(kept)
        self.assertFalse([a for a in acts if a["params"].get("method") not in (None, "GET")])
        self.assertEqual(c["ecritures_ignorees"], 2)
        acts_w, c_w = traffic.build_actions(kept, include_writes=True)
        writes = [a for a in acts_w if a["params"].get("method") == "POST"]
        self.assertTrue(writes)
        self.assertTrue(all(Oracle.PAYLOAD_SLOT in a["params"]["body_template"] for a in writes))
        self.assertEqual(c_w["json_fields"], 1)            # seul le champ TEXTE `nom` est une cible
        self.assertFalse([a for a in acts_w if "DELETE" in a["id"]])

    def test_identifiants_uniques_et_un_idor_par_hote(self):
        kept, _ = traffic.select(self.ex, self.scope)
        acts, _ = traffic.build_actions(kept, include_writes=True)
        ids = [a["id"] for a in acts]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual([a["target"] for a in acts if a["kind"] == "access_control.idor"], [BASE])


class TestMarkersAndAuth(unittest.TestCase):
    def setUp(self):
        self.scope = _scope()
        self.att = traffic.parse_traffic(_har([
            ("GET", f"{BASE}/api/me", {"Cookie": "sid=A", "User-Agent": "x"}, None, 200,
             '{"id": 1001, "email": "alice@x.test", "pays": "France"}')]))
        self.vic = traffic.parse_traffic(_har([
            ("GET", f"{BASE}/api/orders/6002", {"Cookie": "sid=B", "X-CSRF-Token": "t"}, None, 200,
             '{"id": "6002", "email": "bob@x.test", "pays": "France", "total": 9}'),
            ("GET", f"{BASE}/api/orders/7003", {"Cookie": "sid=B"}, None, 404,
             '{"error": "objet 7003 introuvable"}')]))

    def test_marqueur_ni_vu_par_l_attaquant_ni_echo_de_la_requete(self):
        m = traffic.derive_marker(self.vic[0], traffic.corpus(self.att))
        self.assertEqual(m, "bob@x.test")                  # « France » : vu par l'attaquant ; « 6002 » : dans l'URL
        self.assertEqual(traffic.derive_marker(self.vic[1], ""), "")   # réponse non 2xx : jamais de marqueur

    def test_bloc_auth_secret_et_resume_sur(self):
        auth, summ = traffic.build_auth(self.att, self.vic, self.scope)
        self.assertEqual([a["label"] for a in auth["accounts"]], ["attacker", "victim"])
        self.assertNotIn("User-Agent", auth["accounts"][0]["headers"])
        self.assertEqual(auth["accounts"][1]["headers"], {"Cookie": "sid=B"})   # la plus fraîche
        self.assertNotIn("sid=", json.dumps(summ))
        self.assertEqual(summ["avec_marqueur"], 1)


# --- réseau loopback : pré-vol et en-têtes imposés -------------------------------------------------
class _H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    seen = []
    unstable = 0

    def log_message(self, *_a):
        pass

    def do_GET(self):                                     # noqa: N802
        ua = self.headers.get("User-Agent", "")
        type(self).seen.append((self.path, ua, self.headers.get("Cookie")))
        if self.path == "/perm":                          # redirection d'URL, la même pour tous
            self.send_response(308)
            self.send_header("Location", "/ailleurs")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/prive" and self.headers.get("Cookie") != "sid=OK":
            self.send_response(302)
            self.send_header("Location", "/account/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/instable":
            type(self).unstable += 1
            body, code = f"<p>csrf={type(self).unstable}</p>", 200
        elif self.headers.get("Cookie") == "sid=A":
            body, code = '{"email": "alice@x.test"}', 200
        elif self.headers.get("Cookie") == "sid=OK":
            body, code = '{"email": "bob@x.test"}', 200
        else:
            body, code = '{"error": "login"}', 401
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestPreflightLoopback(unittest.TestCase):
    def setUp(self):
        _H.seen, _H.unstable = [], 0
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _scope(self, cookie, urls, **extra):
        data = {"in_scope": ["127.0.0.1"], "allow_private": True, "rate": 1000,
                "required_headers": {"User-Agent": "chercheur-BugBounty-1"},
                "auth": {"accounts": [{"label": "attacker", "headers": {"Cookie": cookie}}],
                         "preflight_urls": [self.base + u for u in urls]}}
        data.update(extra)
        return Scope(data)

    def test_session_reconnue(self):
        r = Preflight(self._scope("sid=OK", ["/api/me"])).check_sessions()
        self.assertEqual((r["statut"], r["comptes"]["attacker"]), (RECONNU, RECONNU))

    def test_session_inerte_refuse_le_run(self):
        sc = self._scope("sid=MORT", ["/api/me"])
        self.assertEqual(Preflight(sc).check_sessions()["comptes"]["attacker"], INERTE)
        with self.assertRaises(SystemExit) as cm:
            gate(sc, say=lambda _m: None)
        self.assertEqual(cm.exception.code, EXIT_PREFLIGHT)

    def test_redirection_d_url_identique_ne_fait_pas_accuser(self):
        r = Preflight(self._scope("sid=OK", ["/perm"])).check_sessions()
        self.assertEqual(r["comptes"]["attacker"], INDETERMINE)

    def test_redirection_vers_la_connexion_session_morte(self):
        r = Preflight(self._scope("sid=MORT", ["/prive"])).check_sessions()
        self.assertEqual(r["comptes"]["attacker"], INERTE)

    def test_redirection_seulement_pour_l_anonyme_session_reconnue(self):
        r = Preflight(self._scope("sid=OK", ["/prive"])).check_sessions()
        self.assertEqual(r["comptes"]["attacker"], RECONNU)

    def test_page_instable_ne_fait_pas_accuser(self):
        r = Preflight(self._scope("sid=MORT", ["/instable"])).check_sessions()
        self.assertEqual(r["comptes"]["attacker"], INDETERMINE)

    def test_en_tete_impose_sur_chaque_requete_du_prevol(self):
        Preflight(self._scope("sid=OK", ["/api/me"])).check_sessions()
        self.assertTrue(_H.seen)
        self.assertTrue(all(ua == "chercheur-BugBounty-1" for _p, ua, _c in _H.seen))

    def test_en_tete_impose_meme_sur_la_sonde_anonyme_du_transport(self):
        sc = self._scope("sid=OK", ["/api/me"], session={"headers": {"Cookie": "sid=OK"}})
        store = session.SessionStore.from_scope(sc)
        with session.using(store):
            Oracle._http(self.base + "/api/me", headers={"User-Agent": "module-ua"})
            with session.anonymous_probe():
                Oracle._http(self.base + "/api/me")
        self.assertEqual([(ua, c) for _p, ua, c in _H.seen],
                         [("chercheur-BugBounty-1", "sid=OK"), ("chercheur-BugBounty-1", None)])

    def test_hors_perimetre_rien_n_est_impose(self):
        store = session.SessionStore.from_scope(
            Scope({"in_scope": ["autre.test"], "required_headers": {"X-BB": "1"}}))
        self.assertEqual(store.required_headers_for(self.base + "/api/me"), {})

    def _scope_marqueurs(self, attacker_cookie):
        return Scope({"in_scope": ["127.0.0.1"], "allow_private": True, "rate": 1000,
                      "auth": {"whoami_url": self.base + "/api/me",
                               "accounts": [{"label": "attacker", "headers": {"Cookie": attacker_cookie}},
                                            {"label": "victim", "headers": {"Cookie": "sid=OK"}}],
                               "idor_targets": [{"url": self.base + "/api/orders/9", "owner": "victim"}]}})

    def test_marqueur_derive_en_direct_contre_le_profil_de_l_attaquant(self):
        targets, counts = Preflight(self._scope_marqueurs("sid=A")).derive_markers()
        self.assertEqual((counts["derives"], targets[0]["marker"]), (1, "bob@x.test"))

    def test_derivation_s_abstient_si_le_profil_attaquant_est_illisible(self):
        targets, counts = Preflight(self._scope_marqueurs("sid=MORT")).derive_markers()
        self.assertEqual((counts["derives"], targets[0]["marker"]), (0, ""))
        self.assertIn("profil", counts["motif"])

if __name__ == "__main__":
    unittest.main()
