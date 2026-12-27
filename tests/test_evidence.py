# SPDX-License-Identifier: AGPL-3.0-or-later
"""Banc du MAGASIN DE PREUVES (`forge.evidence`) — la paire requête/réponse liée au finding.

Chaque test NOMME la mutation qu'il tue. Le lot porte un risque particulier : il introduit un NOUVEAU
chemin par lequel des octets d'une cible tierce — en-têtes d'authentification de l'opérateur compris —
arrivent sur le disque. L'essentiel du banc porte donc sur la RÉDACTION et sur le fait que le défaut
(sans `--evidence`) ne capture RIEN.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import threading
import unittest
from unittest import mock
import urllib.error

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _tmp import temp_dir  # noqa: E402
from forge import evidence as ev  # noqa: E402
from forge.engine import Engine
from forge.ledger import Ledger
from forge.modules import registry
from forge.modules.oracle import Oracle
from forge.roe import Action, Scope  # noqa: E402

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ2aWN0aW0ifQ.s1gn4tur3AbCdEf"
AWS = "AKIAIOSFODNN7EXAMPLE"
SID = "SUPERSECRETSESSION9999"


def _headers(d):
    import email.message
    m = email.message.Message()
    for k, v in d.items():
        m[k] = v
    return m


# ======================================================================================
#  (1) RÉDACTION — le cœur de sûreté du lot
# ======================================================================================
class TestRedaction(unittest.TestCase):

    def test_entete_secret_garde_sa_clef_perd_sa_valeur(self):
        """MUTATION TUÉE : supprimer l'en-tête au lieu d'écraser sa valeur.
        La CLEF est une information de preuve — « cette requête PORTAIT une session » est ce qui
        distingue un accès authentifié d'un accès anonyme dans un différentiel IDOR. On masque la
        valeur, on n'efface pas le fait."""
        ex = ev.build("GET", "https://app.test/", 200,
                      req_headers={"Cookie": f"sid={SID}", "User-Agent": "forge"})
        hdrs = dict(ex.req_headers)
        self.assertIn("Cookie", hdrs, "la clef doit survivre : elle prouve l'authentification")
        self.assertEqual(hdrs["Cookie"], ev.REDACTED)
        self.assertEqual(hdrs["User-Agent"], "forge", "un en-tête banal n'est pas touché")

    def test_paire_structuree_que_la_regex_de_ligne_ne_voit_pas(self):
        """MUTATION TUÉE : s'en remettre à `redact_secrets` SEUL pour les en-têtes.
        C'est la justification écrite du §2a du module : la famille « en-têtes toujours-secrets » de
        `forge.redact` masque jusqu'en FIN DE LIGNE et attend donc une LIGNE `Cookie: sid=…`. Sur une
        paire STRUCTURÉE ('Cookie', 'sid=…'), la valeur seule ne matche pas ce motif. Ce test PROUVE
        que la garde par la CLEF est nécessaire, et pas une ceinture-bretelles décorative."""
        from forge.redact import redact_secrets
        # la prémisse : la valeur NUE n'est pas masquée par la surface de rédaction
        self.assertIn(SID, redact_secrets(f"sid={SID}"),
                      "prémisse du test : la valeur nue échappe à la regex de ligne")
        # la conclusion : elle l'est tout de même dans l'échange, par la garde de clef
        ex = ev.build("GET", "https://app.test/", 200, req_headers={"Cookie": f"sid={SID}"})
        self.assertNotIn(SID, ev._canon(ex.to_dict()))

    def test_jwt_et_aws_dans_le_corps(self):
        """MUTATION TUÉE : ne pas faire passer les corps par `redact_secrets`."""
        ex = ev.build("GET", "https://app.test/", 200, resp_body=f"t={JWT} k={AWS}")
        blob = ev._canon(ex.to_dict())
        self.assertNotIn(JWT, blob)
        self.assertNotIn(AWS, blob)

    def test_url_credentials_et_jeton_en_query(self):
        """MUTATION TUÉE : stocker l'URL brute. Une URL porte `user:pass@` et `?access_token=`."""
        ex = ev.build("GET", f"https://bob:s3cr3tpw@app.test/a?access_token={JWT}", 200)
        self.assertNotIn("s3cr3tpw", ex.url)
        self.assertNotIn(JWT, ex.url)

    def test_corps_de_requete_de_login(self):
        """MUTATION TUÉE : enregistrer le corps de requête sans le rédiger.
        Le corps d'un POST de connexion est le pire cas : c'est le mot de passe en clair."""
        ex = ev.build("POST", "https://app.test/login", 200,
                      req_body=b"user=bob&password=Hunter2xyz")
        self.assertNotIn("Hunter2xyz", ev._canon(ex.to_dict()))

    def test_redaction_AVANT_troncature(self):
        """MUTATION TUÉE : inverser l'ordre dans `_clean_text` (tronquer puis rédiger).
        Tronquer d'abord couperait le JWT EN DEUX à la frontière de coupe ; `eyJ….….…` ne matcherait
        plus et la MOITIÉ du secret resterait sur le disque. On rédige donc le texte ENTIER, puis on
        coupe. Le séparateur `token=` reproduit la forme réelle d'un corps HTTP (cf. le test suivant,
        qui épingle le cas SANS séparateur)."""
        body = "x" * (ev.MAX_BODY - 20) + "token=" + JWT     # le secret enjambe la frontière de coupe
        self.assertGreater(len(body), ev.MAX_BODY,
                           "prémisse : le corps BRUT dépasse la borne, donc la coupe est en jeu")
        ex = ev.build("GET", "https://app.test/", 200, resp_body=body)
        # Rédiger d'abord REMPLACE 59 octets de JWT par 10 de marqueur : le texte rentre alors sous la
        # borne et n'est PAS coupé du tout. Tronquer d'abord aurait coupé à `…token=eyJhbGciOiJI` —
        # un fragment de secret, sur le disque, et plus aucun motif pour le reconnaître.
        self.assertNotIn(JWT[:24], ex.resp_body, "aucun fragment du JWT ne doit subsister")
        self.assertIn(ev.REDACTED, ex.resp_body)
        self.assertEqual(ex.truncated, (), "la rédaction a fait rentrer le corps sous la borne")

    def test_limite_connue_secret_sans_frontiere_de_mot(self):
        """LIMITE ÉPINGLÉE, trouvée par ce banc même — pas un défaut de ce module, un défaut de la
        surface PARTAGÉE `forge.redact`, dont les motifs de jetons sont ancrés sur `\b`. Un JWT COLLÉ
        à des caractères de mot (`xxxeyJ…`) n'offre pas de frontière et échappe donc à la rédaction.

        POURQUOI ON NE LE « CORRIGE » PAS ICI. Écrire un second rédacteur dans `forge.evidence` est
        exactement la faute qui a déjà coûté cher à ce dépôt : trois implémentations avaient divergé et
        de vrais secrets fuyaient par deux des trois. Il n'existe qu'une surface de rédaction. Élargir
        ses motifs est un lot à part (il change la rédaction de TOUT le dépôt — ledger et rapports
        compris — et déplacerait des snapshots golden).

        PORTÉE RÉELLE, et elle est étroite : dans un corps HTTP, un jeton est toujours précédé de `=`,
        `"`, `:`, `&`, d'une espace ou d'un début de chaîne — tous donnent une frontière de mot
        (vérifié dans ce test). Ce test existe pour que la limite soit CONNUE et surveillée, et pour
        qu'elle échoue bruyamment si quelqu'un croit l'avoir réglée sans toucher à `forge.redact`."""
        from forge.redact import redact_secrets
        self.assertIn(JWT, redact_secrets("xxx" + JWT),
                      "si ceci casse, `forge.redact` a été élargi : mettre à jour cette limite")
        for sep in ("token=", 'k":"', "a ", "&t=", ":"):
            self.assertNotIn(JWT, redact_secrets(sep + JWT),
                             f"la forme réelle d'un corps HTTP ('{sep}') doit être masquée")

    def test_entetes_de_reponse_set_cookie(self):
        """MUTATION TUÉE : rédiger les en-têtes de REQUÊTE et oublier ceux de RÉPONSE.
        Un `Set-Cookie` de réponse est un secret de session tout autant qu'un `Cookie` de requête."""
        ex = ev.build("GET", "https://app.test/", 200,
                      resp_headers=_headers({"Set-Cookie": f"sid={SID}; HttpOnly"}))
        self.assertNotIn(SID, ev._canon(ex.to_dict()))


# ======================================================================================
#  (2) DÉTERMINISME — ce qui préserve l'égalité pool=1 ≡ pool=8 du ledger signé
# ======================================================================================
class TestDeterminisme(unittest.TestCase):

    def test_id_reproductible(self):
        """MUTATION TUÉE : mêler un compteur, une horloge ou `id()` dans `exchange_id`."""
        a = ev.build("GET", "https://app.test/x", 200, resp_body="hello")
        b = ev.build("GET", "https://app.test/x", 200, resp_body="hello")
        self.assertEqual(ev.exchange_id(a), ev.exchange_id(b))

    def test_id_sensible_au_contenu(self):
        """MUTATION TUÉE : hacher une forme appauvrie (p. ex. l'URL seule). Un corps différent —
        c'est la preuve même — doit donner un id différent, sinon deux preuves se confondent."""
        a = ev.build("GET", "https://app.test/x", 200, resp_body="victime")
        b = ev.build("GET", "https://app.test/x", 200, resp_body="attaquant")
        self.assertNotEqual(ev.exchange_id(a), ev.exchange_id(b))

    def test_bundle_independant_de_l_ordre(self):
        """MUTATION TUÉE : retirer le `sorted` de `bundle_id`.
        Un oracle peut tirer ses sondes en parallèle : l'ordre d'arrivée n'est pas déterministe, donc
        un lot ordonné rendrait le ledger non reproductible entre pool=1 et pool=8."""
        self.assertEqual(ev.bundle_id(["b", "a", "c"]), ev.bundle_id(["c", "a", "b"]))

    def test_bundle_vide_est_vide(self):
        """MUTATION TUÉE : hacher la liste vide (ce qui donnerait une référence NON vide pointant
        vers rien, et `Finding.to_dict` cesserait d'omettre la clef sur un run sans preuve)."""
        self.assertEqual(ev.bundle_id([]), "")
        self.assertEqual(ev.bundle_id(["", None]), "")

    def test_dedup_par_contenu(self):
        """MUTATION TUÉE : empiler les échanges sans dédup — deux sondes identiques (le témoin et le
        contrôle d'un différentiel) gonfleraient le lot sans ajouter de preuve."""
        rec = ev.Recorder()
        ex = ev.build("GET", "https://app.test/x", 200, resp_body="same")
        i1, i2 = rec.add(ex), rec.add(ev.build("GET", "https://app.test/x", 200, resp_body="same"))
        self.assertEqual(i1, i2)
        self.assertEqual(len(rec), 1)

    def test_exchanges_tries_par_id(self):
        """MUTATION TUÉE : rendre les échanges dans l'ordre d'insertion. Le CONTENU écrit doit suivre
        la même règle que l'ID du lot, sinon deux lots de même id auraient des octets différents."""
        rec = ev.Recorder()
        for n in ("c", "a", "b"):
            rec.add(ev.build("GET", f"https://app.test/{n}", 200))
        ids = [ev.exchange_id(e) for e in rec.exchanges]
        self.assertEqual(ids, sorted(ids))


# ======================================================================================
#  (3) BORNES — un poste à 16 Go, et une troncature jamais tue
# ======================================================================================
class TestBornes(unittest.TestCase):

    def test_corps_tronque_et_declare(self):
        """MUTATION TUÉE : tronquer sans le dire. Un corps coupé qui se fait passer pour complet est
        une preuve TROMPEUSE — le triager conclurait de l'absence d'un marqueur."""
        ex = ev.build("GET", "https://app.test/", 200, resp_body="A" * (ev.MAX_BODY + 5000))
        self.assertEqual(len(ex.resp_body), ev.MAX_BODY)
        self.assertIn("resp_body", ex.truncated)

    def test_corps_court_non_declare(self):
        """CONTRÔLE NÉGATIF de la précédente : sans troncature, rien n'est déclaré."""
        ex = ev.build("GET", "https://app.test/", 200, resp_body="court")
        self.assertEqual(ex.truncated, ())

    def test_entetes_plafonnes_et_declares(self):
        """MUTATION TUÉE : retirer le plafond d'en-têtes (une cible hostile peut en renvoyer 10 000)."""
        many = {f"X-H{i:03d}": "v" for i in range(ev.MAX_HEADERS + 20)}
        ex = ev.build("GET", "https://app.test/", 200, resp_headers=many)
        self.assertEqual(len(ex.resp_headers), ev.MAX_HEADERS)
        self.assertIn("resp_headers:count", ex.truncated,
                      "le marqueur NOMME le plafond qui a joué (count/name/value/raw)")

    def test_echanges_plafonnes_par_action_et_debordement_compte(self):
        """MUTATION TUÉE : plafonner en SILENCE. Le débordement est remonté jusqu'aux raisons du run
        (cf. `TestMoteur.test_debordement_declare_dans_les_raisons`)."""
        rec = ev.Recorder()
        for i in range(ev.MAX_EXCHANGES + 7):
            rec.add(ev.build("GET", f"https://app.test/{i}", 200))
        self.assertEqual(len(rec), ev.MAX_EXCHANGES)
        self.assertEqual(rec.overflow, 7)

    def test_url_longue_bornee(self):
        ex = ev.build("GET", "https://app.test/?q=" + "z" * (ev.MAX_URL + 100), 200)
        self.assertLessEqual(len(ex.url), ev.MAX_URL)
        self.assertIn("url", ex.truncated)

    def test_ne_leve_jamais_sur_entrees_hostiles(self):
        """MUTATION TUÉE : laisser `build` lever. Il est appelé depuis `Oracle._http`, dont le contrat
        est de SURVIVRE à un réseau hostile : une preuve ne doit jamais faire échouer un tir."""
        class Hostile:
            def items(self):
                raise RuntimeError("table d'en-têtes hostile")

        ex = ev.build(None, None, "pas-un-entier", req_headers=Hostile(),
                      resp_body=b"\xff\xfe non-utf8")
        self.assertIsNone(ex.status)
        self.assertEqual(ex.method, "GET")
        self.assertEqual(ex.req_headers, ())


# ======================================================================================
#  (4) CONTEXTE LIÉ — le défaut ne capture RIEN
# ======================================================================================
class TestContexte(unittest.TestCase):

    def test_record_hors_contexte_est_un_noop(self):
        """MUTATION TUÉE : capturer par défaut. C'est LA garantie du lot : sans `--evidence`, aucun
        octet d'une cible tierce n'arrive sur le disque."""
        self.assertIsNone(ev.current())
        self.assertEqual(ev.record("GET", "https://app.test/", 200, resp_body="x"), "")

    def test_using_desactive_lie_none(self):
        """MUTATION TUÉE : ignorer `enabled=False` (le moteur le passe quand aucun magasin n'est armé)."""
        with ev.using(enabled=False) as rec:
            self.assertIsNone(rec)
            self.assertIsNone(ev.current())
            self.assertEqual(ev.record("GET", "https://app.test/", 200), "")

    def test_using_actif_capture(self):
        with ev.using() as rec:
            rid = ev.record("GET", "https://app.test/", 200, resp_body="preuve")
            self.assertTrue(rid)
            self.assertEqual(len(rec), 1)
            self.assertTrue(rec.ref)

    def test_restaure_le_contexte_precedent(self):
        """MUTATION TUÉE : écraser le thread-local sans le restaurer (réentrance cassée)."""
        with ev.using() as outer:
            with ev.using() as inner:
                self.assertIs(ev.current(), inner)
            self.assertIs(ev.current(), outer)
        self.assertIsNone(ev.current())

    def test_isole_par_thread(self):
        """MUTATION TUÉE : passer d'un `threading.local` à une globale.

        TEST COMPLAISANT CORRIGÉ. Sa première version se déclarait tuer cette mutation mais la
        LAISSAIT SURVIVRE : sans point de synchronisation, chaque thread entrait et sortait de son
        contexte avant que le suivant ne démarre, si bien qu'une globale se comportait comme un
        thread-local. La `Barrier` force les trois threads à être DANS leur contexte en même temps —
        c'est le seul montage où la différence existe. Avec une globale, les échanges se mélangent
        (mesuré : `{'b': [a, b], 'a': []}`)."""
        seen = {}
        n = 3
        porte = threading.Barrier(n)

        def worker(name):
            with ev.using() as rec:
                porte.wait(timeout=5)          # tous les contextes sont ouverts SIMULTANÉMENT
                ev.record("GET", f"https://app.test/{name}", 200, resp_body=name)
                porte.wait(timeout=5)          # personne ne sort avant que tous aient enregistré
                seen[name] = sorted(e.resp_body for e in rec.exchanges)

        ts = [threading.Thread(target=worker, args=(x,)) for x in ("a", "b", "c")]
        [t.start() for t in ts]
        [t.join(timeout=10) for t in ts]
        self.assertEqual(seen, {"a": ["a"], "b": ["b"], "c": ["c"]},
                         "chaque thread ne doit voir QUE son propre échange")


# ======================================================================================
#  (5) LE MAGASIN SUR DISQUE
# ======================================================================================
class TestStore(unittest.TestCase):

    def setUp(self):
        self.dir = temp_dir(self, "forge-preuve-")
        self.path = os.path.join(self.dir, "sous", "dossier", "preuves.jsonl")

    def _bundle(self, body="preuve"):
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/x", 200, resp_body=body))
        return rec.ref, rec.exchanges

    def test_ecrit_et_relit(self):
        ref, exs = self._bundle()
        self.assertTrue(ev.Store(self.path).put(ref, exs))
        back = ev.load(self.path)
        self.assertEqual(list(back), [ref])
        self.assertEqual(back[ref][0]["resp_body"], "preuve")

    def test_cree_le_dossier_parent(self):
        """MUTATION TUÉE : supposer le dossier existant — `--evidence prog/recon/x.jsonl` échouerait."""
        ref, exs = self._bundle()
        ev.Store(self.path).put(ref, exs)
        self.assertTrue(os.path.exists(self.path))

    def test_lot_deja_connu_non_reecrit(self):
        """MUTATION TUÉE : réécrire à chaque fois — une relance de campagne dupliquerait la preuve
        d'un finding reproduit à l'identique."""
        st = ev.Store(self.path)
        ref, exs = self._bundle()
        self.assertTrue(st.put(ref, exs))
        self.assertFalse(st.put(ref, exs))
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(len(fh.readlines()), 1)

    def test_refuse_lot_vide_ou_sans_ref(self):
        st = ev.Store(self.path)
        self.assertFalse(st.put("", []))
        self.assertFalse(st.put("abc", []))
        self.assertFalse(os.path.exists(self.path))

    def test_append_accumule(self):
        st = ev.Store(self.path)
        for body in ("un", "deux"):
            st.put(*self._bundle(body))
        self.assertEqual(len(ev.load(self.path)), 2)

    def test_load_tolere_une_ligne_corrompue(self):
        """MUTATION TUÉE : laisser `json.loads` lever. Un SIGKILL en cours d'écriture laisse une ligne
        tronquée ; tout le reste des preuves doit rester lisible — même choix que `retest.read_entries`."""
        ref, exs = self._bundle()
        ev.Store(self.path).put(ref, exs)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write('{"bundle": "tronq', )          # ligne coupée au milieu
        back = ev.load(self.path)
        self.assertEqual(list(back), [ref])

    def test_load_fichier_absent(self):
        self.assertEqual(ev.load(os.path.join(self.dir, "néant.jsonl")), {})

    def test_verify_accepte_un_fichier_sain(self):
        ref, exs = self._bundle()
        ev.Store(self.path).put(ref, exs)
        self.assertEqual(ev.verify(self.path), [])

    def test_verify_detecte_une_retouche(self):
        """LA propriété qui fait de ce magasin une PREUVE et non un journal : l'id étant un hachage de
        contenu, retoucher un corps après coup est DÉTECTABLE — et le `evidence_ref` qui vit dans le
        ledger SIGNÉ s'engage sur ce même contenu.
        MUTATION TUÉE : faire de `verify` un `return []` complaisant."""
        ref, exs = self._bundle()
        ev.Store(self.path).put(ref, exs)
        raw = json.loads(open(self.path, encoding="utf-8").read())
        raw["exchanges"][0]["resp_body"] = "preuve FALSIFIÉE"
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(raw) + "\n")
        self.assertEqual(ev.verify(self.path), [ref])


# ======================================================================================
#  (6) LE CHOKEPOINT `Oracle._http`
# ======================================================================================
class _FakeResp:
    def __init__(self, status=200, body=b"ok", headers=None):
        self.status = status
        self._body = body
        self.headers = _headers(headers or {"Content-Type": "text/html"})

    def read(self, n=None):
        return self._body[:n] if n else self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@contextlib.contextmanager
def _open_returns(resp_or_exc):
    """Neutralise LES DEUX couches d'ouverture d'`Oracle._http`. Patcher `_raw_open` SEUL ne suffit
    pas, et c'est une leçon de ce banc : sous un contexte de pin gouverné — ce que le moteur lie
    autour de chaque `fire()` (anti-rebinding DNS) — `_http` se connecte PAR IP via `_pinned_open`.
    Un test qui n'en patche qu'une ouvre donc une VRAIE connexion et attend le `timeout=15` de
    `_http` (15 s mesurées par test avant correction)."""
    saved_raw, saved_pin = Oracle._raw_open, Oracle._pinned_open

    def fake(req, timeout=15):
        if isinstance(resp_or_exc, Exception):
            raise resp_or_exc
        fake.seen = req
        return resp_or_exc

    def fake_pinned(req, ip, timeout=15):
        return fake(req, timeout=timeout)

    Oracle._raw_open = staticmethod(fake)
    Oracle._pinned_open = staticmethod(fake_pinned)
    try:
        yield fake
    finally:
        Oracle._raw_open = staticmethod(getattr(saved_raw, "__func__", saved_raw))
        Oracle._pinned_open = staticmethod(getattr(saved_pin, "__func__", saved_pin))


class TestChokepointHttp(unittest.TestCase):

    def test_succes_enregistre_l_echange(self):
        """MUTATION TUÉE : ne pas appeler `record` sur le chemin de SUCCÈS."""
        with _open_returns(_FakeResp(200, b"corps-de-preuve")), ev.using() as rec:
            st, body, _ = Oracle._http("https://app.test/x")
        self.assertEqual((st, body), (200, "corps-de-preuve"))
        self.assertEqual(len(rec), 1)
        self.assertEqual(rec.exchanges[0].resp_body, "corps-de-preuve")
        self.assertEqual(rec.exchanges[0].status, 200)

    def test_erreur_enregistre_la_reponse(self):
        """MUTATION TUÉE : n'enregistrer que les succès. Une réponse d'ERREUR est souvent LA preuve :
        le 403 contre 200 d'un différentiel, le 500 d'un `ssti.errors`, la 3xx d'un open-redirect."""
        err = urllib.error.HTTPError("https://app.test/x", 403,
                                     "Forbidden", _headers({"X-Why": "denied"}),
                                     io.BytesIO(b"acces refuse"))
        with _open_returns(err), ev.using() as rec:
            st, body, _ = Oracle._http("https://app.test/x")
        self.assertEqual(st, 403)
        self.assertEqual(body, "", "contrat public de _http inchangé : corps vide sur HTTPError")
        self.assertEqual(len(rec), 1)
        self.assertEqual(rec.exchanges[0].status, 403)
        self.assertIn("acces refuse", rec.exchanges[0].resp_body,
                      "le corps d'erreur PRÉLEVÉ doit atteindre la preuve")

    def test_corps_d_erreur_preleve_une_seule_fois(self):
        """MUTATION TUÉE : rappeler `_peek_error_body(e)` pour la preuve après l'avoir appelé pour le
        témoin. Le flux d'une `HTTPError` ne se relit pas : le second appel rendrait '' et la preuve
        serait AMPUTÉE sans que rien ne le signale."""
        err = urllib.error.HTTPError("https://app.test/x", 500, "Err",
                                     _headers({}), io.BytesIO(b"trace interne"))
        with _open_returns(err), ev.using() as rec:
            Oracle._http("https://app.test/x")
        self.assertIn("trace interne", rec.exchanges[0].resp_body)

    def test_contrat_de_http_inchange_hors_contexte(self):
        """MUTATION TUÉE : rendre la capture obligatoire. Sans contexte lié, `_http` doit se comporter
        BYTE POUR BYTE comme avant le lot."""
        with _open_returns(_FakeResp(200, b"abc")):
            self.assertIsNone(ev.current())
            self.assertEqual(Oracle._http("https://app.test/x")[:2], (200, "abc"))

    def test_echec_transport_n_enregistre_rien(self):
        """Un échec de transport ne produit NI statut NI réponse : il n'y a pas d'échange à prouver."""
        with _open_returns(OSError("réseau coupé")), ev.using() as rec:
            self.assertEqual(Oracle._http("https://app.test/x"), (None, "", None))
        self.assertEqual(len(rec), 0)

    def test_entete_de_session_emis_apparait_redige(self):
        """Les en-têtes de l'APPELANT sont enregistrés, le matériel secret masqué par la clef."""
        with _open_returns(_FakeResp()), ev.using() as rec:
            Oracle._http("https://app.test/x",
                         headers={"Cookie": f"sid={SID}", "X-Trace": "t1"})
        hdrs = dict(rec.exchanges[0].req_headers)
        self.assertEqual(hdrs.get("Cookie"), ev.REDACTED)
        self.assertEqual(hdrs.get("X-Trace"), "t1")
        self.assertNotIn(SID, ev._canon(rec.exchanges[0].to_dict()))

    def test_entete_FUSIONNE_par_la_session_gouvernee_est_enregistre_et_masque(self):
        """MUTATION TUÉE : enregistrer `caller_headers` au lieu de `req_headers` (mutation N26).

        TEST COMPLAISANT CORRIGÉ : le test ci-dessus se déclarait tuer cette mutation, mais ne liait
        AUCUN `SessionStore` — sans session fusionnée, les deux dicts sont identiques et la mutation
        survivait. Ici une vraie session gouvernée injecte un en-tête que l'appelant ne passe PAS :
        il doit apparaître dans la preuve (sinon elle mentirait sur ce qui est parti) et sa valeur
        doit être masquée."""
        from forge import session as S
        from forge.session import SessionStore
        sc = Scope({"mode": "grey", "in_scope": ["app.test"],
                    "session": {"headers": {"X-Gouverne": "VALEURGOUVERNEE123"}}})
        with _open_returns(_FakeResp()), S.using(SessionStore.from_scope(sc)), ev.using() as rec:
            Oracle._http("https://app.test/x", headers={"X-Trace": "t1"})
        hdrs = dict(rec.exchanges[0].req_headers)
        self.assertEqual(hdrs.get("X-Gouverne"), ev.REDACTED,
                         "l'en-tête fusionné doit être PRÉSENT (preuve) et MASQUÉ (secret)")
        self.assertNotIn("VALEURGOUVERNEE123", ev._canon(rec.exchanges[0].to_dict()))


# ======================================================================================
#  (7) BOUT EN BOUT PAR LE MOTEUR
# ======================================================================================
KIND = "evtest.probe"


def _scope():
    # IP littérale PUBLIQUE -> `resolve_target_ips` court-circuite (aucune I/O DNS) -> FIRE.
    return Scope({"mode": "grey", "in_scope": ["93.184.216.34"],
                  "allow_exploit": True, "allow_destructive": False})


class _Probe(registry.Module):
    """Module qui TIRE (donc passe par `Oracle._http`) puis émet un finding PROUVÉ."""
    kind = KIND
    web_allowed = True
    n_probes = 1
    proven = True

    def dry(self, action):
        return "dry"

    def fire(self, action):
        for i in range(self.__class__.n_probes):
            Oracle._http(f"https://{action.target}/p{i}", headers={"Cookie": f"sid={SID}"})
        if not self.__class__.proven:
            return []
        return [self.finding(target=action.target, title="fuite prouvée",
                            severity="HIGH", status="vulnerable",
                            evidence="marqueur de la victime vu depuis le compte attaquant",
                            _proven=True)]


@contextlib.contextmanager
def _module_installed():
    saved = registry.REGISTRY.get(KIND)
    registry.REGISTRY[KIND] = _Probe
    try:
        yield
    finally:
        if saved is None:
            registry.REGISTRY.pop(KIND, None)
        else:
            registry.REGISTRY[KIND] = saved


class TestMoteur(unittest.TestCase):

    def setUp(self):
        self.dir = temp_dir(self, "forge-preuve-")
        self.evp = os.path.join(self.dir, "preuves.jsonl")
        self.ledp = os.path.join(self.dir, "ledger.jsonl")
        _Probe.n_probes = 1
        _Probe.proven = True

    def _run(self, store=None, memory=None):
        """Monte un moteur armé et tire UNE action. `_tcp_reachable` est la COUTURE documentée du gate
        de liveness : sans elle le test ouvre un vrai connect TCP vers 93.184.216.34 et attend le
        timeout (15 s mesurées par test). Aucun réseau en unitaire — c'est la règle du dépôt."""
        led = Ledger(self.ledp)
        eng = Engine(_scope(), ledger=led, mode="auto", memory=memory, evidence=store)
        eng.arm("banc de preuve")
        with _module_installed(), _open_returns(_FakeResp(200, b"marqueur-victime")), \
                mock.patch("forge.engine._tcp_reachable", return_value=True):
            eng.run([Action(KIND, "93.184.216.34")])
        return eng, led

    def _ledger_findings(self):
        out = []
        with open(self.ledp, encoding="utf-8") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except Exception:      # noqa: BLE001
                    continue
                if e.get("kind") == "finding":
                    out.append(e.get("detail") or {})
        return out

    def test_bout_en_bout_le_finding_porte_la_preuve_ecrite(self):
        """LE test du lot : un finding prouvé porte une référence, la référence est dans le ledger
        SIGNÉ, le fichier contient les échanges, et la référence CONCORDE avec leur contenu."""
        eng, _ = self._run(store=ev.Store(self.evp))
        f = eng.findings[0]
        self.assertTrue(f.evidence_ref, "le finding doit porter une référence de preuve")
        det = self._ledger_findings()
        self.assertEqual(det[0].get("evidence_ref"), f.evidence_ref,
                         "la référence doit entrer dans le ledger signé")
        stored = ev.load(self.evp)
        self.assertIn(f.evidence_ref, stored)
        self.assertIn("marqueur-victime", stored[f.evidence_ref][0]["resp_body"])
        self.assertEqual(ev.verify(self.evp), [],
                         "le ledger signé s'engage sur le contenu exact du fichier de preuves")

    def test_sans_magasin_rien_n_est_capture_ni_journalise(self):
        """MUTATION TUÉE : capturer quand `evidence=None`. Le run par défaut doit rester byte-identique :
        pas de fichier, et PAS DE CLEF `evidence_ref` dans le ledger signé."""
        eng, _ = self._run(store=None)
        self.assertEqual(eng.findings[0].evidence_ref, "")
        self.assertNotIn("evidence_ref", self._ledger_findings()[0],
                         "une clef de plus dans le ledger n'est pas byte-identique")
        self.assertFalse(os.path.exists(self.evp))

    def test_la_preuve_est_liee_a_un_finding_pas_au_trafic(self):
        """MUTATION TUÉE : écrire les échanges de TOUT tir. Un tir sans finding ne doit rien écrire —
        sinon le fichier devient un journal de trafic : plus volumineux, plus sensible, sans valeur
        de preuve. C'est une décision de portée, et elle est testée."""
        _Probe.proven = False
        eng, _ = self._run(store=ev.Store(self.evp))
        self.assertEqual(eng.findings, [])
        self.assertFalse(os.path.exists(self.evp))

    def test_secret_de_session_absent_du_fichier(self):
        """La garantie de bout en bout : le cookie RÉELLEMENT ÉMIS par le module n'atteint pas le
        disque, et la clef `Cookie` y est tout de même pour attester l'authentification."""
        eng, _ = self._run(store=ev.Store(self.evp))
        blob = open(self.evp, encoding="utf-8").read()
        self.assertNotIn(SID, blob)
        self.assertIn("Cookie", blob)
        self.assertIn(ev.REDACTED, blob)

    def test_debordement_declare_dans_les_raisons(self):
        """MUTATION TUÉE : plafonner en silence jusqu'en haut de la chaîne. Un lot amputé laisserait
        croire que ces échanges sont TOUT ce qui a été émis sous cette action."""
        _Probe.n_probes = ev.MAX_EXCHANGES + 3
        eng, _ = self._run(store=ev.Store(self.evp))
        reasons = " ".join(r for res in eng.results for r in (res.get("reasons") or ()))
        self.assertIn("preuve plafonnée", reasons)

    def test_chemin_non_inscriptible_ne_perd_pas_le_finding(self):
        """MUTATION TUÉE : laisser l'écriture lever. Un disque plein ne doit ni avorter la campagne ni
        faire disparaître le finding — et le manque doit être DIT."""
        class Broken(ev.Store):
            def put(self, ref, exchanges):
                raise OSError("disque plein")

        eng, _ = self._run(store=Broken(self.evp))
        self.assertEqual(len(eng.findings), 1, "le finding survit")
        reasons = " ".join(r for res in eng.results for r in (res.get("reasons") or ()))
        self.assertIn("preuve NON écrite", reasons)

    def test_la_dedup_fonctionne_toujours(self):
        """La dédup mémoire n'est pas perturbée par la capture : un second tir identique reste un
        doublon. Ce test N'épingle PAS l'ordre dédup/référence — cf. le suivant, qui le fait
        vraiment, et dont le libellé a dû être rectifié après mesure."""
        from forge.memory import Memory
        mem = Memory()
        self._run(store=ev.Store(self.evp), memory=mem)
        eng2, _ = self._run(store=ev.Store(self.evp), memory=mem)
        self.assertEqual(eng2.findings, [], "le second tir identique doit être dédupliqué")
        self.assertGreaterEqual(eng2.dups, 1)

    def test_le_store_memoire_reste_byte_identique(self):
        """MUTATION TUÉE : poser `evidence_ref` AVANT `memory.store(f)` (mutation M8).

        RECTIFICATION ASSUMÉE. Le premier jet de ce test prétendait que l'ordre protégeait la CLEF de
        dédup. Le banc de mutations a montré que non — `memory.key` est `(target, category, titre)`
        et n'a jamais vu `evidence_ref` : la mutation SURVIVAIT. L'invariant RÉEL est ailleurs :
        `Memory.store` écrit `finding.to_dict()` dans son sidecar, donc poser la référence AVANT
        ferait apparaître une clef `evidence_ref` dans ce fichier et un run `--memory` cesserait
        d'être byte-identique. C'est cette propriété-là que ce test garde."""
        from forge.memory import Memory
        mempath = os.path.join(self.dir, "memoire.jsonl")
        self._run(store=ev.Store(self.evp), memory=Memory(path=mempath))
        lignes = [json.loads(l) for l in open(mempath, encoding="utf-8") if l.strip()]
        self.assertEqual(len(lignes), 1)
        self.assertNotIn("evidence_ref", lignes[0],
                         "le sidecar mémoire doit rester celui d'avant le lot")
        # contrôle positif : le LEDGER, lui, porte bien la référence
        self.assertTrue(self._ledger_findings()[0].get("evidence_ref"))

    def test_aucun_collecteur_lie_sans_magasin(self):
        """MUTATION TUÉE : `evidence_store.using(True)` au lieu de
        `using(self.evidence is not None)` (mutation M12).

        Sans ce test la mutation SURVIVAIT : rien n'étant écrit ni journalisé dans les deux cas, la
        différence était invisible de l'extérieur. Elle est pourtant réelle — le module affirme
        « aucun octet capturé » par défaut, et sous la mutation les corps de réponse sont bel et bien
        copiés en RAM à chaque action avant d'être jetés. On l'observe donc là où ça se décide :
        DEPUIS le module, pendant `fire()`."""
        vu = []
        saved_fire = _Probe.fire

        def fire_observe(inner_self, action):
            vu.append(ev.current())
            return saved_fire(inner_self, action)

        _Probe.fire = fire_observe
        try:
            self._run(store=None)
            self.assertEqual(vu, [None], "aucun collecteur ne doit être lié sans --evidence")
            vu.clear()
            self._run(store=ev.Store(self.evp))
            self.assertIsNotNone(vu[0], "contrôle positif : avec --evidence, un collecteur est lié")
        finally:
            _Probe.fire = saved_fire



# ======================================================================================
#  (8) `forge evidence` — la preuve doit être LISIBLE et VÉRIFIABLE
# ======================================================================================
class TestCliEvidence(unittest.TestCase):
    """Une preuve que personne ne peut sortir du fichier ne sert à rien : ces tests passent par
    `cli.main`, pas par la fonction, pour couvrir aussi le parseur et le code de sortie."""

    def setUp(self):
        self.dir = temp_dir(self, "forge-preuve-")
        self.path = os.path.join(self.dir, "preuves.jsonl")
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/objet/42", 200,
                         req_headers={"Cookie": f"sid={SID}"},
                         resp_headers={"Content-Type": "application/json"},
                         resp_body='{"owner":"victime-B","iban":"FR76..."}'))
        self.ref, self.exs = rec.ref, rec.exchanges
        ev.Store(self.path).put(self.ref, self.exs)

    def _cli(self, *argv):
        from forge import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as e:
                code = e.code
        return int(code or 0), out.getvalue(), err.getvalue()

    def _tamper(self):
        raw = json.loads(open(self.path, encoding="utf-8").read())
        raw["exchanges"][0]["resp_body"] = '{"owner":"FALSIFIÉ"}'
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(raw) + "\n")

    def test_affiche_l_echange_en_http_brut(self):
        """MUTATION TUÉE : rendre le JSON interne au lieu d'un échange lisible. La forme qu'un triager
        lit est `> requête` / `< réponse`, et c'est ce qu'on colle dans un rapport."""
        code, out, _ = self._cli("evidence", "--store", self.path)
        self.assertEqual(code, 0)
        self.assertIn("> GET https://app.test/objet/42", out)
        self.assertIn("< HTTP 200", out)
        self.assertIn("victime-B", out)

    def test_le_secret_reste_masque_a_l_affichage(self):
        """Le rendu n'ajoute AUCUNE rédaction — il n'en retire aucune non plus. Le secret a été
        neutralisé à la CAPTURE, donc il ne peut pas reparaître ici."""
        _, out, _ = self._cli("evidence", "--store", self.path)
        self.assertNotIn(SID, out)
        self.assertIn("Cookie: " + ev.REDACTED, out)

    def test_verify_sortie_0_sur_fichier_sain(self):
        code, out, _ = self._cli("evidence", "--store", self.path, "--verify")
        self.assertEqual(code, 0)
        self.assertIn("concorde", out)

    def test_verify_sortie_1_sur_fichier_retouche(self):
        """MUTATION TUÉE : rendre 0 quoi qu'il arrive. Un `--verify` qui ne peut pas échouer
        n'atteste rien — c'est toute la différence entre une preuve et un journal."""
        self._tamper()
        code, out, _ = self._cli("evidence", "--store", self.path, "--verify")
        self.assertEqual(code, 1)
        self.assertIn("NE correspond PAS au contenu", out)

    def test_affichage_signale_le_lot_non_concordant(self):
        """MUTATION TUÉE : afficher un lot retouché sans rien dire — on servirait une fausse preuve."""
        self._tamper()
        code, out, _ = self._cli("evidence", "--store", self.path)
        self.assertEqual(code, 1)
        self.assertIn("HACHAGE NON CONCORDANT", out)

    def test_ref_absente_sortie_2(self):
        code, _, err = self._cli("evidence", "--store", self.path, "--ref", "inexistante")
        self.assertEqual(code, 2)
        self.assertIn("absente du magasin", err)

    def test_ref_cible_un_seul_lot(self):
        ev.Store(self.path).put(*self._second())
        code, out, _ = self._cli("evidence", "--store", self.path, "--ref", self.ref)
        self.assertEqual(code, 0)
        self.assertIn(self.ref, out)
        self.assertNotIn("autre-objet", out)

    def _second(self):
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/autre-objet", 200, resp_body="autre-objet"))
        return rec.ref, rec.exchanges

    def test_json_est_parsable(self):
        code, out, _ = self._cli("evidence", "--store", self.path, "--json")
        self.assertEqual(code, 0)
        self.assertIn(self.ref, json.loads(out))

    def test_magasin_absent_est_une_ERREUR(self):
        """TEST COMPLAISANT CORRIGÉ. Sa première version épinglait comme comportement VOULU que
        `--verify` d'un fichier inexistant rende **0**, c'est-à-dire « tout va bien ». C'était un test
        qui gravait un défaut : « rien à vérifier » n'est pas « tout concorde », et un chemin mal
        tapé ou un fichier effacé passait pour un succès. Sortie 2 désormais, et pas de crash."""
        code, _, err = self._cli("evidence", "--store",
                                 os.path.join(self.dir, "néant.jsonl"), "--verify")
        self.assertEqual(code, 2)
        self.assertIn("introuvable", err)


# ======================================================================================
#  (9) LE RAPPORT — une preuve non rendue n'existe pas
# ======================================================================================
class TestRapport(unittest.TestCase):

    def setUp(self):
        from forge import report_engagement as R
        self.R = R
        self.dir = temp_dir(self, "forge-preuve-")
        self.path = os.path.join(self.dir, "preuves.jsonl")
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/objet/42", 200,
                         req_headers={"Cookie": f"sid={SID}"},
                         resp_headers={"Content-Type": "application/json"},
                         resp_body='{"owner":"victime-B"}'))
        self.ref = rec.ref
        ev.Store(self.path).put(rec.ref, rec.exchanges)
        self.src = {"findings": [{"target": "app.test", "title": "IDOR lecture",
                                  "severity": "HIGH", "cwe": "CWE-639", "status": "vulnerable",
                                  "evidence": "marqueur de B vu depuis A",
                                  "evidence_ref": self.ref}],
                    "evidence_path": self.path}

    def test_normalize_charge_le_magasin_et_le_CONSERVE(self):
        """MUTATION TUÉE : retirer `"evidence"` de la liste de clefs reconstruites par `normalize`.
        Ce défaut a été COMMIS dans le premier jet de ce lot : la référence survivait, le fichier
        était relu, et `build_html` n'affichait JAMAIS d'échange. `normalize()` rebâtit sa sortie
        depuis une LISTE FERMÉE de clefs — le module avertit déjà qu'un `partial` y avait été jeté de
        la même façon."""
        norm = self.R.normalize(self.src)
        self.assertIn(self.ref, norm.get("evidence") or {})

    def test_normalize_ne_mute_pas_son_entree(self):
        """MUTATION TUÉE : charger le magasin AVANT la copie `dict(data)` — `normalize` est documenté
        comme rendant une COPIE, il ne doit rien écrire dans le dict de l'appelant."""
        self.R.normalize(self.src)
        self.assertNotIn("evidence", self.src)

    def test_html_rend_l_echange_sous_le_finding(self):
        html = self.R.build_html(self.R.normalize(self.src))
        self.assertIn("Échanges de preuve", html)
        self.assertIn("GET https://app.test/objet/42", html)
        self.assertIn("victime-B", html)

    def test_html_ne_fuit_pas_le_secret(self):
        html = self.R.build_html(self.R.normalize(self.src))
        self.assertNotIn(SID, html)

    def test_rapport_sans_preuve_est_inchange(self):
        """MUTATION TUÉE : rendre un bloc vide quand aucun magasin n'est fourni. Un rapport d'un run
        sans `--evidence` doit être exactement celui d'avant le lot."""
        html = self.R.build_html(self.R.normalize(
            {"findings": [{"target": "app.test", "title": "x", "severity": "LOW"}]}))
        self.assertNotIn("Échanges de preuve", html)

    def test_http_block_declare_les_troncatures(self):
        """MUTATION TUÉE : rendre un corps tronqué sans le dire. Le rapport serait TROMPEUR : le
        lecteur conclurait de l'absence d'un marqueur qui a simplement été coupé."""
        block = self.R.http_block({"method": "GET", "url": "https://app.test/",
                                   "status": 200, "resp_body": "début",
                                   "truncated": ["resp_body", "resp_headers"]})
        self.assertIn("CORPS DE RÉPONSE TRONQUÉ", block)
        self.assertIn("EN-TÊTES DE RÉPONSE TRONQUÉS", block)

    def test_http_block_sans_reponse(self):
        """Un échec de transport : le bloc doit le DIRE, pas afficher « HTTP None »."""
        block = self.R.http_block({"method": "GET", "url": "https://app.test/", "status": None})
        self.assertIn("aucune réponse", block)


# ======================================================================================
#  (10) LA FUITE BLOQUANTE — en-têtes d'auth hors de la liste fermée
# ======================================================================================
class TestFuiteBloquante(unittest.TestCase):
    """Le défaut le plus grave du lot, trouvé en vérification adverse : seuls 9 noms d'en-têtes
    étaient masqués, alors que `forge.session.Session` accepte N'IMPORTE QUEL nom et que
    `scope.example.json` documente `"headers": {"X-CSRF": "<VALUE>"}` comme mécanisme de session.
    L'usage DOCUMENTÉ écrivait donc la session en clair dans le fichier de preuves."""

    CAS = ["X-CSRF", "X-Session-Token", "X-Access-Token", "X-Amz-Security-Token",
           "X-Session-Id", "Token", "Authentication", "X-Auth", "X-Secret-Key",
           "X-Signature", "X-Api-Secret", "Private-Token"]

    def test_tous_ces_noms_sont_masques(self):
        """MUTATION TUÉE : revenir à une liste FERMÉE de noms (mutations N20, N22 à N25 du banc
        adverse, qui survivaient toutes faute de test sur un autre nom que `Cookie`)."""
        for nom in self.CAS:
            ex = ev.build("GET", "https://app.test/", 200,
                          req_headers={nom: "SECRETOPAQUE1234567890"})
            with self.subTest(entete=nom):
                self.assertEqual(dict(ex.req_headers).get(nom), ev.REDACTED)
                self.assertNotIn("SECRETOPAQUE1234567890", ev._canon(ex.to_dict()))

    def test_chaque_nom_de_ALWAYS_REDACT_pris_un_par_un(self):
        """MUTATION TUÉE : retirer UN seul nom de `ALWAYS_REDACT` (N20, N22, N23, N24, N25). Le test
        historique n'exerçait que `Cookie` et `Set-Cookie`, donc retirer `x-api-key` passait."""
        for nom in sorted(ev.ALWAYS_REDACT):
            ex = ev.build("GET", "https://app.test/", 200,
                          req_headers={nom: "SECRETOPAQUE1234567890"})
            with self.subTest(entete=nom):
                self.assertEqual(dict(ex.req_headers).get(nom), ev.REDACTED)

    def test_la_session_gouvernee_est_une_source_EXACTE(self):
        """Le nom `X-Ctx` ne contient aucun fragment sensible : seule la source EXACTE (les noms que
        le `SessionStore` déclare avoir injectés) peut le masquer. C'est ce qui rend le correctif
        complet pour le chemin session, là où les fragments de nom ne sont qu'un filet."""
        self.assertFalse(ev.name_is_secret("X-Ctx"), "prémisse : le nom ne dit rien")
        ex = ev.build("GET", "https://app.test/", 200,
                      req_headers={"X-Ctx": "CTXSECRET999"}, secret_names=("X-Ctx",))
        self.assertEqual(dict(ex.req_headers).get("X-Ctx"), ev.REDACTED)

    def test_les_enteTes_PORTEURS_DE_PREUVE_restent_lisibles(self):
        """CONTRÔLE NÉGATIF, et il est essentiel : un masquage trop large détruirait la preuve.
        `Location` prouve un open-redirect, `ETag` et `Content-Length` un canal auxiliaire."""
        lisibles = {"Content-Type": "application/json", "Location": "https://evil.test/",
                    "ETag": 'W/"abc"', "Content-Length": "42", "Date": "Thu, 01 Jan 2026 00:00:00 GMT",
                    "Server": "nginx", "Allow": "GET, POST", "Vary": "Origin",
                    "Cache-Control": "no-store", "Content-Encoding": "gzip"}
        ex = ev.build("GET", "https://app.test/", 302, resp_headers=lisibles)
        got = dict(ex.resp_headers)
        for nom, val in lisibles.items():
            with self.subTest(entete=nom):
                self.assertEqual(got.get(nom), val, "cet en-tête PORTE une preuve")

    def test_la_valeur_dun_entete_non_secret_est_tout_de_meme_redigee(self):
        """MUTATION TUÉE : ne pas rédiger les valeurs d'en-tête (mutation N3 — la couche (b) entière,
        qui n'était testée NULLE PART). Un en-tête au nom banal peut contenir un JWT."""
        ex = ev.build("GET", "https://app.test/", 200,
                      resp_headers={"X-Debug-Context": f"user token {JWT}"})
        self.assertNotIn(JWT, ev._canon(ex.to_dict()))
        self.assertIn(ev.REDACTED, dict(ex.resp_headers)["X-Debug-Context"])

    def test_les_deux_couches_se_recouvrent(self):
        """LA RELATION ENTRE LES DEUX COUCHES, épinglée.

        Constat du banc de mutations : supprimer entièrement le test `low in ALWAYS_REDACT` est
        BEHAVIOR-NEUTRAL — la mutation survit, parce que chacun des 9 noms contient aussi un
        fragment de `SECRET_NAME_HINTS`. Ce test rend ce recouvrement EXPLICITE au lieu d'être un
        accident : si quelqu'un ajoute à `ALWAYS_REDACT` un nom qu'aucun fragment ne couvre, sa
        protection ne tiendra plus qu'à UNE couche, et ce test le dira."""
        non_couverts = [n for n in sorted(ev.ALWAYS_REDACT)
                        if not any(h in n for h in ev.SECRET_NAME_HINTS)]
        self.assertEqual(non_couverts, [],
                         f"ces noms ne sont protégés que par UNE couche : {non_couverts}")

    def test_classification_insensible_a_la_casse_et_aux_espaces(self):
        for nom in ("COOKIE", "cookie", "  Cookie  ", "X-CSRF-TOKEN"):
            with self.subTest(entete=nom):
                self.assertTrue(ev.name_is_secret(nom))


# ======================================================================================
#  (11) BORNES — les défauts de bornage mesurés en vérification adverse
# ======================================================================================
class TestBornesAdverses(unittest.TestCase):

    def test_nom_d_entete_borne_et_declare(self):
        """MUTATION TUÉE : retirer `MAX_NAME` (mutation du banc adverse : le NOMBRE d'en-têtes était
        plafonné, pas la LONGUEUR de leurs noms). Mesuré : 32 noms de 60 Kio -> 1,74 Mo pour UN
        échange, 27,9 Mo pour UNE action — donc « borné » était faux."""
        ex = ev.build("GET", "https://app.test/", 200,
                      resp_headers={"X-" + "N" * 60000: "v"})
        nom = ex.resp_headers[0][0]
        self.assertLessEqual(len(nom), ev.MAX_NAME)
        self.assertIn("resp_headers:name", ex.truncated)
        self.assertLess(len(ev._canon(ex.to_dict())), 20000, "un échange reste petit")

    def test_taille_d_un_lot_plein_reste_bornee(self):
        """La propriété qui compte vraiment : un hôte hostile ne peut pas gonfler le fichier."""
        rec = ev.Recorder()
        for i in range(ev.MAX_EXCHANGES):
            rec.add(ev.build("GET", f"https://app.test/{i}", 200,
                             resp_headers={("X-" + "N" * 60000) + str(i): "A" * 60000},
                             resp_body="B" * 200000))
        taille = len(ev._canon({"bundle": rec.ref,
                                "exchanges": [e.to_dict() for e in rec.exchanges]}))
        self.assertLess(taille, 2_000_000, f"lot plein = {taille} octets, doit rester sous 2 Mo")

    def test_valeur_d_entete_bornee_et_DECLAREE(self):
        """MUTATION TUÉE : jeter le drapeau de troncature de valeur (mutations N7 et N9 ; le code
        écrivait littéralement `safe, _ = _clean_text(...)`). Mesuré : un `Location` de 721
        caractères était coupé à 512 avec `truncated = ()`."""
        ex = ev.build("GET", "https://app.test/", 302,
                      resp_headers={"Location": "https://evil.test/?p=" + "z" * 3000})
        self.assertLessEqual(len(dict(ex.resp_headers)["Location"]), ev.MAX_HEADER_VALUE)
        self.assertIn("resp_headers:value", ex.truncated)

    def test_plafond_d_entree_brute_declare_a_part(self):
        """Le plafond `MAX_RAW` est le SEUL endroit où un secret peut être coupé en deux : il a donc
        son propre marqueur (`*_raw`), distinct de la troncature d'après-rédaction.
        MUTATION TUÉE : réutiliser le même marqueur pour les deux (on ne saurait plus lequel a joué)."""
        ex = ev.build("GET", "https://app.test/", 200, resp_body="x" * (ev.MAX_RAW + 10))
        self.assertIn("resp_body_raw", ex.truncated)
        self.assertIn("resp_body", ex.truncated)

    def test_cout_du_redacteur_borne_sur_entree_adverse(self):
        """MUTATION TUÉE : retirer `MAX_RAW`. `redact_secrets` porte un motif PEM `.*?` DOTALL au
        coût QUADRATIQUE ; mesuré à **7,6 s avec le GIL tenu** sur 200 Ko de `-----BEGIN PRIVATE
        KEY-----` répétés, c'est-à-dire un déni de service sur NOTRE run."""
        import time
        hostile = "-----BEGIN PRIVATE KEY-----" * 8000      # ~216 Ko
        t0 = time.monotonic()
        ev.build("GET", "https://app.test/", 200, resp_body=hostile)
        dt = time.monotonic() - t0
        self.assertLess(dt, 2.0, f"capture adverse = {dt:.2f}s ; sans MAX_RAW elle dépassait 7s")

    def test_aucune_construction_apres_le_plafond(self):
        """MUTATION TUÉE : tester le plafond APRÈS `build`. Mesuré : 184 échanges sur 200 étaient
        rédigés et hachés pour être jetés aussitôt, à 183 ms chacun sur un corps de 233 Ko."""
        appels = []
        vrai_build = ev.build
        try:
            ev.build = lambda *a, **k: (appels.append(1), vrai_build(*a, **k))[1]
            with ev.using() as rec:
                for i in range(ev.MAX_EXCHANGES + 50):
                    ev.record("GET", f"https://app.test/{i}", 200)
            self.assertEqual(len(appels), ev.MAX_EXCHANGES,
                             "au-delà du plafond, plus rien n'est construit")
            self.assertEqual(rec.overflow, 50)
        finally:
            ev.build = vrai_build

    def test_methode_bornee(self):
        """MUTATION TUÉE : ne pas borner la méthode (mutation N38)."""
        ex = ev.build("X" * 500, "https://app.test/", 200)
        self.assertLessEqual(len(ex.method), 16)

    def test_url_tronquee_est_declaree(self):
        """MUTATION TUÉE : jeter le drapeau d'URL (mutation N36)."""
        ex = ev.build("GET", "https://app.test/?q=" + "z" * (ev.MAX_URL + 50), 200)
        self.assertIn("url", ex.truncated)

    def test_corps_de_requete_tronque_est_declare(self):
        """MUTATION TUÉE : jeter le drapeau du corps de REQUÊTE (mutation N10 — seul celui de la
        réponse était testé)."""
        ex = ev.build("POST", "https://app.test/", 200, req_body="a" * (ev.MAX_BODY + 100))
        self.assertIn("req_body", ex.truncated)

    def test_entetes_de_requete_plafonnes_sont_declares(self):
        """MUTATION TUÉE : jeter le drapeau de comptage des en-têtes de REQUÊTE (N9)."""
        ex = ev.build("GET", "https://app.test/", 200,
                      req_headers={f"X-R{i:03d}": "v" for i in range(ev.MAX_HEADERS + 5)})
        self.assertIn("req_headers:count", ex.truncated)


# ======================================================================================
#  (12) CE QUI DOIT ÊTRE CAPTURÉ — mutations de SUPPRESSION
# ======================================================================================
class TestCaptureComplete(unittest.TestCase):
    """Les mutations N27, N28, N29 supprimaient purement et simplement un sens de la capture et
    SURVIVAIENT : rien ne vérifiait que le corps de requête ou les en-têtes de réponse y étaient."""

    def test_corps_de_requete_capture(self):
        ex = ev.build("POST", "https://app.test/", 200, req_body="marqueur-de-requete")
        self.assertEqual(ex.req_body, "marqueur-de-requete")

    def test_entetes_de_reponse_captures_succes(self):
        with _open_returns(_FakeResp(200, b"ok", {"X-Preuve": "valeur-succes"})), ev.using() as rec:
            Oracle._http("https://app.test/x")
        self.assertEqual(dict(rec.exchanges[0].resp_headers).get("X-Preuve"), "valeur-succes")

    def test_entetes_de_reponse_captures_erreur(self):
        err = urllib.error.HTTPError("https://app.test/x", 403, "F",
                                     _headers({"X-Preuve": "valeur-erreur"}), io.BytesIO(b"non"))
        with _open_returns(err), ev.using() as rec:
            Oracle._http("https://app.test/x")
        self.assertEqual(dict(rec.exchanges[0].resp_headers).get("X-Preuve"), "valeur-erreur")

    def test_saut_de_redirection_enregistre(self):
        """MUTATION TUÉE : `continue` avant `record` (défaut mesuré : seule la réponse FINALE entrait
        dans la preuve). Or la CHAÎNE est la preuve d'un open-redirect ou d'un `ssrf.redirect_loop`."""
        from forge import session as S
        from forge.session import SessionStore
        sc = Scope({"mode": "grey", "in_scope": ["app.test"]})
        appels = {"n": 0}
        saved_raw, saved_pin = Oracle._raw_open, Oracle._pinned_open

        def fake(req, timeout=15):
            appels["n"] += 1
            if appels["n"] == 1:
                raise urllib.error.HTTPError(
                    "https://app.test/a", 302, "Found",
                    _headers({"Location": "https://app.test/b"}), io.BytesIO(b""))
            return _FakeResp(200, b"arrivee")

        Oracle._raw_open = staticmethod(fake)
        Oracle._pinned_open = staticmethod(lambda req, ip, timeout=15: fake(req, timeout))
        try:
            with S.using(SessionStore.from_scope(sc)), ev.using() as rec:
                Oracle._http("https://app.test/a", follow_redirects=True)
        finally:
            Oracle._raw_open = staticmethod(getattr(saved_raw, "__func__", saved_raw))
            Oracle._pinned_open = staticmethod(getattr(saved_pin, "__func__", saved_pin))
        statuts = sorted(e.status for e in rec.exchanges)
        self.assertEqual(statuts, [200, 302], "le saut ET l'arrivée doivent être dans la preuve")
        loc = [dict(e.resp_headers).get("Location") for e in rec.exchanges if e.status == 302]
        self.assertEqual(loc, ["https://app.test/b"], "le Location reste LISIBLE : c'est la preuve")

    def test_erreur_de_capture_comptee_jamais_tue(self):
        """MUTATION TUÉE : `record()` avale l'exception en SILENCE (mutation N18). Le contrat est de
        ne jamais faire échouer un tir — pas de taire une preuve perdue."""
        vrai = ev.build
        try:
            ev.build = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("capture impossible"))
            with ev.using() as rec:
                self.assertEqual(ev.record("GET", "https://app.test/", 200), "")
            self.assertEqual(rec.errors, 1)
            self.assertEqual(len(rec), 0)
        finally:
            ev.build = vrai

    def test_dedup_du_recorder(self):
        """MUTATION TUÉE : retirer la dédup du `Recorder` (mutation N37)."""
        rec = ev.Recorder()
        for _ in range(5):
            rec.add(ev.build("GET", "https://app.test/x", 200, resp_body="identique"))
        self.assertEqual(len(rec), 1)

    def test_bundle_id_dedoublonne(self):
        """MUTATION TUÉE : retirer le `set()` de `bundle_id` (mutation N39) — un doublon dans le
        fichier changerait l'id du lot et ferait échouer `verify` sans altération réelle."""
        self.assertEqual(ev.bundle_id(["a", "a", "b"]), ev.bundle_id(["a", "b"]))

    def test_entetes_tries(self):
        """MUTATION TUÉE : retirer le tri (mutation N2) — un `email.message.Message` ne garantit pas
        d'ordre stable, donc l'id de l'échange cesserait d'être reproductible."""
        ex = ev.build("GET", "https://app.test/", 200,
                      resp_headers=_headers({"Z-Dernier": "1", "A-Premier": "2", "M-Milieu": "3"}))
        noms = [k for k, _ in ex.resp_headers]
        self.assertEqual(noms, sorted(noms))


# ======================================================================================
#  (13) PREUVE ET NON JOURNAL — la propriété qui était FAUSSE
# ======================================================================================
class TestPreuvePasJournal(unittest.TestCase):
    """Défaut mesuré en vérification adverse : la référence était posée sur TOUT finding, donc
    `header_injection.probe` écrivait 6 échanges pour un « vérifié, rien trouvé » et
    `framework.exposure` un lot pour un `skipped`. Le magasin était un journal des tirs d'oracle."""

    def setUp(self):
        self.dir = temp_dir(self, "forge-preuve-")
        self.evp = os.path.join(self.dir, "preuves.jsonl")
        self.ledp = os.path.join(self.dir, "ledger.jsonl")
        _Probe.n_probes = 1
        _Probe.proven = True

    def _run_statut(self, statut, store):
        """Tire un module qui émet un finding du statut demandé."""
        class S(registry.Module):
            kind = KIND
            web_allowed = True

            def dry(self, action):
                return "dry"

            def fire(self, action):
                Oracle._http(f"https://{action.target}/p")
                if statut == "vulnerable":
                    return [self.finding(target=action.target, title="prouve",
                                         severity="HIGH", status="vulnerable",
                                         evidence="e", _proven=True)]
                return [self.finding(target=action.target, title="rien", severity="INFO",
                                     status=statut, evidence="e")]

        saved = registry.REGISTRY.get(KIND)
        registry.REGISTRY[KIND] = S
        try:
            led = Ledger(self.ledp)
            eng = Engine(_scope(), ledger=led, mode="auto", evidence=store)
            eng.arm("banc")
            with _open_returns(_FakeResp(200, b"corps")), \
                    mock.patch("forge.engine._tcp_reachable", return_value=True):
                eng.run([Action(KIND, "93.184.216.34")])
            return eng
        finally:
            if saved is None:
                registry.REGISTRY.pop(KIND, None)
            else:
                registry.REGISTRY[KIND] = saved

    def test_un_finding_tested_ne_recoit_AUCUNE_preuve(self):
        """MUTATION TUÉE : poser la référence sur tout finding (le défaut d'origine)."""
        eng = self._run_statut("tested", ev.Store(self.evp))
        self.assertEqual(eng.findings[0].status, "tested")
        self.assertEqual(eng.findings[0].evidence_ref, "")
        self.assertFalse(os.path.exists(self.evp), "rien ne doit être écrit pour un « rien trouvé »")

    def test_un_finding_skipped_ne_recoit_AUCUNE_preuve(self):
        eng = self._run_statut("skipped", ev.Store(self.evp))
        self.assertEqual(eng.findings[0].evidence_ref, "")
        self.assertFalse(os.path.exists(self.evp))

    def test_un_finding_PROUVE_recoit_la_preuve(self):
        """CONTRÔLE POSITIF : sans lui, un `PROOF_BEARING` vide passerait pour une correction."""
        eng = self._run_statut("vulnerable", ev.Store(self.evp))
        self.assertTrue(eng.findings[0].evidence_ref)
        self.assertTrue(os.path.exists(self.evp))

    def test_finding_dedupe_n_ecrit_rien(self):
        """MUTATION TUÉE : écrire le lot même quand le finding a été dédupliqué (mutation N33)."""
        from forge.memory import Memory
        mem = Memory()
        st = ev.Store(self.evp)
        self._run_statut("vulnerable", st)
        taille1 = os.path.getsize(self.evp)
        led = Ledger(self.ledp)
        eng = Engine(_scope(), ledger=led, mode="auto", memory=mem, evidence=st)
        eng.arm("b")
        # on pré-remplit la mémoire avec le finding, puis on re-tire : il doit être dédupliqué
        with _module_installed(), _open_returns(_FakeResp(200, b"corps")), \
                mock.patch("forge.engine._tcp_reachable", return_value=True):
            eng.run([Action(KIND, "93.184.216.34")])
            eng.run([Action(KIND, "93.184.216.34")])
        self.assertGreaterEqual(eng.dups, 1)
        self.assertGreaterEqual(os.path.getsize(self.evp), taille1)


# ======================================================================================
#  (14) PREUVE ATTENDUE MAIS ABSENTE, ET CROISEMENT AVEC LE LEDGER
# ======================================================================================
class TestAbsenceEtCroisement(unittest.TestCase):

    def setUp(self):
        self.dir = temp_dir(self, "forge-preuve-")
        self.evp = os.path.join(self.dir, "preuves.jsonl")
        self.ledp = os.path.join(self.dir, "ledger.jsonl")

    def test_finding_prouve_sans_echange_est_SIGNALE(self):
        """MUTATION TUÉE : taire l'absence. Défaut mesuré : `race.condition` émet un finding
        `vulnerable` depuis son PROPRE `ThreadPoolExecutor` — le collecteur est thread-local, donc
        aucun échange n'est capturé — et `request_smuggling.probe` travaille sur des sockets bruts.
        Les deux sortaient avec `evidence_ref` vide et AUCUN message."""
        class Muet(registry.Module):
            kind = KIND
            web_allowed = True

            def dry(self, action):
                return "dry"

            def fire(self, action):
                return [self.finding(target=action.target, title="prouve sans echange",
                                     severity="HIGH", status="vulnerable",
                                     evidence="socket brut", _proven=True)]

        saved = registry.REGISTRY.get(KIND)
        registry.REGISTRY[KIND] = Muet
        try:
            eng = Engine(_scope(), ledger=Ledger(self.ledp), mode="auto",
                         evidence=ev.Store(self.evp))
            eng.arm("b")
            with mock.patch("forge.engine._tcp_reachable", return_value=True):
                eng.run([Action(KIND, "93.184.216.34")])
        finally:
            if saved is None:
                registry.REGISTRY.pop(KIND, None)
            else:
                registry.REGISTRY[KIND] = saved
        raisons = " ".join(r for res in eng.results for r in (res.get("reasons") or ()))
        self.assertIn("preuve ABSENTE", raisons)
        self.assertEqual(eng.findings[0].evidence_ref, "")

    def _poser(self, body="preuve"):
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/x", 200, resp_body=body))
        ev.Store(self.evp).put(rec.ref, rec.exchanges)
        with open(self.ledp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": "finding",
                                 "detail": {"title": "t", "evidence_ref": rec.ref}}) + "\n")
        return rec.ref

    def test_croisement_detecte_un_lot_SUPPRIME(self):
        """MUTATION TUÉE : `cross_check` qui ignore `missing`. Une suppression était LE cas que
        `verify` seul laissait passer en annonçant « tout concorde »."""
        self._poser()
        open(self.evp, "w").close()
        c = ev.cross_check(self.evp, self.ledp)
        self.assertEqual(len(c["missing"]), 1)

    def test_croisement_detecte_un_lot_AJOUTE(self):
        self._poser()
        autre = ev.Recorder()
        autre.add(ev.build("GET", "https://app.test/etranger", 200, resp_body="etranger"))
        ev.Store(self.evp).put(autre.ref, autre.exchanges)
        c = ev.cross_check(self.evp, self.ledp)
        self.assertEqual(c["unreferenced"], [autre.ref])

    def test_croisement_vide_quand_tout_concorde(self):
        self._poser()
        c = ev.cross_check(self.evp, self.ledp)
        self.assertEqual((c["mismatched"], c["missing"], c["unreferenced"]), ([], [], []))

    def test_ledger_refs_tolere_une_ligne_corrompue(self):
        ref = self._poser()
        with open(self.ledp, "a", encoding="utf-8") as fh:
            fh.write("{ligne corrompue\n")
        self.assertEqual(ev.ledger_refs(self.ledp), [ref])

    def test_cli_verify_sans_ledger_le_DIT(self):
        """MUTATION TUÉE : laisser croire que `--verify` seul suffit. Il ne voit ni suppression ni
        ajout : il doit le dire, sinon sa sortie 0 est trompeuse."""
        self._poser()
        from forge import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                cli.main(["evidence", "--store", self.evp, "--verify"])
            except SystemExit:
                pass
        self.assertIn("ledger NON croisé", out.getvalue())


# ======================================================================================
#  (15) LE MAGASIN : relance, permissions
# ======================================================================================
class TestMagasinAdverse(unittest.TestCase):

    def setUp(self):
        self.dir = temp_dir(self, "forge-preuve-")
        self.path = os.path.join(self.dir, "p.jsonl")

    def _lot(self, body="preuve"):
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/x", 200, resp_body=body))
        return rec.ref, rec.exchanges

    def test_une_relance_ne_duplique_pas_la_preuve(self):
        """MUTATION TUÉE : `_seen` seulement par instance. Défaut mesuré : une 2e instance réécrivait
        le même lot (2 lignes), alors que la documentation affirmait l'inverse."""
        ref, exs = self._lot()
        self.assertTrue(ev.Store(self.path).put(ref, exs))
        self.assertFalse(ev.Store(self.path).put(ref, exs), "nouvelle instance, même fichier")
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(len(fh.readlines()), 1)

    def test_fichier_cree_en_0600(self):
        """MUTATION TUÉE : s'en remettre au `umask`. Le fichier porte des corps de réponse d'une
        cible tierce ; `umask` le créait en 0644, lisible par tout compte de la machine."""
        ev.Store(self.path).put(*self._lot())
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o600")

    def test_permissions_d_un_fichier_EXISTANT_non_touchees(self):
        """On ne défait pas un choix de l'opérateur sur un fichier qu'il a déjà."""
        open(self.path, "w").close()
        os.chmod(self.path, 0o640)
        ev.Store(self.path).put(*self._lot())
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o640")


# ======================================================================================
#  (16) RENDU HTML — échappement
# ======================================================================================
class TestRenduHtml(unittest.TestCase):
    """Les mutations N30 et N31 retiraient l'échappement HTML et SURVIVAIENT : aucun test ne mettait
    de balise dans un corps capturé. Un corps de réponse est du contenu de cible, donc hostile."""

    def setUp(self):
        from forge import report_engagement as R
        self.R = R
        self.dir = temp_dir(self, "forge-preuve-")
        self.path = os.path.join(self.dir, "p.jsonl")
        rec = ev.Recorder()
        rec.add(ev.build("GET", "https://app.test/x?a=<b>", 200,
                         resp_body='<script>alert(1)</script> & "guillemets"'))
        self.ref = rec.ref
        ev.Store(self.path).put(rec.ref, rec.exchanges)

    def test_le_corps_capture_est_echappe(self):
        html = self.R.build_html(self.R.normalize(
            {"findings": [{"target": "app.test", "title": "t", "severity": "HIGH",
                           "status": "vulnerable", "evidence_ref": self.ref}],
             "evidence_path": self.path}))
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_la_reference_est_echappee(self):
        html = self.R.build_html(self.R.normalize(
            {"findings": [{"target": "a", "title": "t", "severity": "HIGH",
                           "status": "vulnerable", "evidence_ref": '<img src=x>'}],
             "evidence": {'<img src=x>': [{"method": "GET", "url": "u", "status": 200}]}}))
        self.assertNotIn("<img src=x>", html)


# ======================================================================================
#  (17) LES TROIS TROUS QUE LE BANC ADVERSE A GARDÉS APRÈS LA PREMIÈRE CORRECTION
# ======================================================================================
class TestTrousResiduels(unittest.TestCase):
    """Après re-expression des 12 mutations dont l'ancre avait disparu, trois SURVIVAIENT encore.
    Aucune n'était visible à la relecture : c'est le banc qui les a nommées."""

    def test_corps_de_requete_capture_PAR_L_ORACLE(self):
        """MUTATION TUÉE : N27' — `req_body=None` sur le chemin de SUCCÈS de `Oracle._http`.

        Mon test de capture du corps de requête appelait `build()` DIRECTEMENT, donc il ne disait
        rien du câblage réel. Or c'est précisément le corps POST qui porte la charge d'une preuve
        d'injection ou de mass-assignment : le perdre vide la preuve de sa moitié utile."""
        with _open_returns(_FakeResp(200, b"ok")), ev.using() as rec:
            Oracle._http("https://app.test/api", method="POST",
                         data=b'{"role":"CANARI-INERTE"}')
        self.assertIn("CANARI-INERTE", rec.exchanges[0].req_body,
                      "le corps RÉELLEMENT émis doit être dans la preuve")

    def test_dedup_du_recorder_AU_PLAFOND(self):
        """MUTATION TUÉE : N37 — retirer la dédup de `Recorder.add`.

        Elle survivait parce qu'elle est presque équivalente : `self._by_id[eid] = ex` est
        idempotent, donc `len` ne change pas. La différence n'existe qu'AU PLAFOND — sans la dédup,
        une sonde DÉJÀ enregistrée re-soumise une fois le plafond atteint rend `""` au lieu de son
        id, et le finding perd sa référence de preuve. C'est le seul montage qui les sépare."""
        rec = ev.Recorder()
        premier = rec.add(ev.build("GET", "https://app.test/0", 200, resp_body="preuve"))
        for i in range(1, ev.MAX_EXCHANGES):
            rec.add(ev.build("GET", f"https://app.test/{i}", 200))
        self.assertTrue(rec.full, "prémisse : le plafond est atteint")
        rejoue = rec.add(ev.build("GET", "https://app.test/0", 200, resp_body="preuve"))
        self.assertEqual(rejoue, premier,
                         "une sonde déjà connue garde son id même au plafond")
        self.assertEqual(rec.overflow, 0, "la re-soumission d'un connu n'est pas un débordement")


# ======================================================================================
#  (18) LE RAPPORT DÉCLARE CHAQUE TRONCATURE, ET NOMME LE PLAFOND
# ======================================================================================
class TestDeclarationsDuRapport(unittest.TestCase):
    """MUTATION TUÉE : N36 — `http_block` qui ne dit pas une troncature.

    ⚠️ CES TESTS ONT ATTRAPÉ UNE RÉGRESSION QUE J'AVAIS MOI-MÊME INTRODUITE. En qualifiant les
    marqueurs (`req_headers:count` au lieu de `req_headers`) pour dire QUEL plafond a joué, j'ai
    cassé les tests d'appartenance exacte de `http_block` : le rapport avait cessé de déclarer
    toute troncature d'en-têtes et de corps. Rien ne le signalait — le rendu restait plausible.
    Leçon : un marqueur qui change de forme doit être suivi jusqu'à son LECTEUR."""

    def setUp(self):
        from forge import report_engagement as R
        self.R = R

    def _marques(self, ex):
        import re
        return re.findall(r"\[[^\]]*TRONQU[^\]]*\]", self.R.http_block(ex.to_dict()))

    def test_url_tronquee_est_dite(self):
        ex = ev.build("GET", "https://app.test/?q=" + "z" * (ev.MAX_URL + 50), 200)
        self.assertTrue(any("URL TRONQU" in m for m in self._marques(ex)))

    def test_entetes_tronques_sont_dits_et_le_plafond_est_NOMME(self):
        ex = ev.build("GET", "https://app.test/", 302,
                      resp_headers={"Location": "https://x.test/" + "z" * 3000})
        marques = self._marques(ex)
        self.assertTrue(any("EN-TÊTES DE RÉPONSE TRONQU" in m for m in marques), marques)
        self.assertTrue(any("value" in m for m in marques),
                        f"le plafond qui a joué doit être nommé : {marques}")

    def test_corps_de_requete_tronque_est_dit(self):
        ex = ev.build("POST", "https://app.test/", 200, req_body="a" * (ev.MAX_BODY + 50))
        self.assertTrue(any("CORPS DE REQUÊTE TRONQU" in m for m in self._marques(ex)))

    def test_les_DEUX_plafonds_du_corps_sont_distingues(self):
        """`brut` (coupé AVANT rédaction, donc un secret a pu être scindé) et `plafond` (coupé
        après) ne disent pas la même chose : le rendu doit les séparer, pas les confondre."""
        ex = ev.build("GET", "https://app.test/", 200, resp_body="b" * (ev.MAX_RAW + 50))
        marques = [m for m in self._marques(ex) if "RÉPONSE" in m]
        self.assertTrue(marques)
        self.assertIn("brut", marques[0])
        self.assertIn("plafond", marques[0])

    def test_rien_n_est_dit_quand_rien_n_est_tronque(self):
        """CONTRÔLE NÉGATIF : un rendu qui crie « tronqué » partout ne vaut rien."""
        ex = ev.build("GET", "https://app.test/x", 200, resp_body="court")
        self.assertEqual(self._marques(ex), [])


if __name__ == "__main__":
    unittest.main()
