# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests hermetiques de `creds.verify` — aucun reseau.

CE QUE CES TESTS EPINGLENT, et pourquoi ce module existe.

Un secret TROUVE n'est pas un secret PROUVE. Un jeton lisible dans un fichier de configuration se
lit « information disclosure seule » tant que personne n'a montre qu'il FONCTIONNE et ce qu'il
ouvre. `recon.secrets` trouve et REDACTE ; aucun module ne faisait le pas suivant. Celui-ci le fait.

TROIS CONTRATS SONT EPINGLES ICI, et les deux derniers comptent autant que le premier.

  (1) LA CONJONCTION — la preuve exige TROIS observations : l'endpoint REFUSE l'anonyme (sinon
      il est public et le credential ne prouve rien), le credential FRANCHIT ce refus, et un
      credential ALTERE est REFUSE comme l'anonyme (sinon l'endpoint accepte n'importe quoi).
      Aucune des trois ne suffit seule. C'est le Gate Impact mecanise, pas une heuristique.

  (2) LA RETENUE — l'oracle prouve que le credential est VIVANT sans jamais s'en servir pour
      muter quoi que ce soit : verbes GET/HEAD uniquement, trois requetes au plus, jamais de
      balayage. Un test verifie qu'un verbe mutant est REFUSE sans reseau. C'est la ligne entre
      « je demontre que ce secret ouvre une porte » et « je me sers du secret ».

  (3) LE SECRET RESTE SECRET — le materiel vient du SessionStore scope-guarde, jamais de
      `action.params`, et sa valeur n'apparait dans AUCUN champ d'AUCUN finding. Un test le
      verifie champ par champ. C'est la garantie que publier le rapport ne publie pas le jeton.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from forge import session as sessionmod
from forge.roe import Action, Scope
from forge.session import SessionStore
from forge.modules.creds import CredsVerify

TGT = "https://collector.app.test/services/collector/health"
SECRET = "Splunk 11111111-2222-3333-4444-555555555555"
HDRS = {"Authorization": SECRET}


def _store(in_scope=("app.test", "collector.app.test"), material=None):
    scope = Scope({"in_scope": list(in_scope)})
    return SessionStore(scope, default=material if material is not None else {"headers": dict(HDRS)})


class _Repondeur:
    """Seam de fetch : rend (status, body) selon que la requete porte le credential EXACT,
    un credential ALTERE, ou rien. Compte les requetes emises."""

    def __init__(self, anon=(401, "denied"), cred=(200, '{"index":"journaux"}'), tampered=(401, "denied")):
        self.anon, self.cred, self.tampered = anon, cred, tampered
        self.n = 0
        self.vus = []

    def __call__(self, url, headers=None, timeout=15, method="GET"):
        # Remplace `_probe_raw` via patch.object : une INSTANCE n'est pas un descripteur, donc
        # elle n'est PAS liee comme methode et ne recoit pas `self` de l'oracle. Voulu : le seam
        # reste une fonction pure (url, headers) -> (status, body), sans etat d'oracle.
        self.n += 1
        h = dict(headers or {})
        self.vus.append(h)
        val = h.get("Authorization")
        if val is None:
            return self.anon
        if val == SECRET:
            return self.cred
        return self.tampered


def _fire(rep, params=None, store=None, target=TGT):
    p = {"in_scope": ["app.test", "collector.app.test"]}
    p.update(params or {})
    st = store if store is not None else _store()
    with patch.object(CredsVerify, "_probe_raw", rep), sessionmod.using(st):
        return CredsVerify().fire(Action("creds.verify", target, params=p))


class TestConjonction(unittest.TestCase):
    """(1) La preuve exige les trois observations — aucune ne suffit seule."""

    def test_credential_vivant_est_prouve(self):
        rep = _Repondeur()
        f = _fire(rep)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].status, "vulnerable")
        self.assertEqual(f[0].cwe, "CWE-798")
        self.assertIn(f[0].severity, ("HIGH", "CRITICAL"))

    def test_endpoint_public_ne_prouve_rien(self):
        """L'anonyme obtient deja 200 : le credential n'a rien achete."""
        rep = _Repondeur(anon=(200, "public"), cred=(200, "public"))
        f = _fire(rep)
        self.assertEqual(f[0].status, "tested")
        self.assertIn("anonyme", f[0].evidence.lower())

    def test_credential_inerte_nest_pas_une_preuve(self):
        """Meme refus avec et sans le materiel : le credential est mort ou ignore."""
        rep = _Repondeur(cred=(401, "denied"))
        f = _fire(rep)
        self.assertEqual(f[0].status, "tested")

    def test_catchall_accepte_tout_nest_pas_une_preuve(self):
        """Un credential ALTERE passe aussi : l'endpoint ne verifie rien."""
        rep = _Repondeur(tampered=(200, '{"index":"journaux"}'))
        f = _fire(rep)
        self.assertEqual(f[0].status, "tested")
        self.assertIn("alt", f[0].evidence.lower())

    def test_marqueur_dacces_eleve_la_severite(self):
        """Montrer CE QUE le jeton ouvre est ce qui separe l'informatif du qualifiant."""
        rep = _Repondeur(cred=(200, '{"index":"journaux","host":"collector-1"}'))
        f = _fire(rep, params={"access_marker": "journaux"})
        self.assertEqual(f[0].status, "vulnerable")
        self.assertEqual(f[0].severity, "CRITICAL")


class TestRetenue(unittest.TestCase):
    """(2) Prouver sans se servir : pas de mutation, pas de balayage."""

    def test_verbe_mutant_refuse_sans_reseau(self):
        rep = _Repondeur()
        f = _fire(rep, params={"method": "POST"})
        self.assertEqual(rep.n, 0, "un verbe mutant ne doit emettre AUCUNE requete")
        self.assertEqual(f[0].status, "skipped")

    def test_trois_requetes_au_plus(self):
        rep = _Repondeur()
        _fire(rep)
        self.assertLessEqual(rep.n, CredsVerify.MAX_PROBES)
        self.assertEqual(rep.n, 3, "temoin anonyme + test + controle negatif")

    def test_aucun_balayage_dalphabet(self):
        """Un seul credential altere, jamais une famille de variantes."""
        rep = _Repondeur()
        _fire(rep)
        valeurs = [h.get("Authorization") for h in rep.vus if h.get("Authorization")]
        self.assertEqual(len(valeurs), 2, "exactement 2 requetes portent du materiel")
        self.assertEqual(len(set(valeurs)), 2, "l'exact et UN seul altere")


class TestSecret(unittest.TestCase):
    """(3) Le materiel vient du store scope-guarde et ne fuite dans aucun finding."""

    def test_le_credential_est_attache_aux_requetes_in_scope(self):
        rep = _Repondeur()
        _fire(rep)
        self.assertTrue(any(h.get("Authorization") == SECRET for h in rep.vus),
                        "le materiel du store aurait du etre attache")

    def test_le_credential_ne_fuite_dans_aucun_champ(self):
        rep = _Repondeur()
        f = _fire(rep, params={"access_marker": "journaux"})
        for fd in f:
            blob = f"{fd.target} {fd.title} {fd.evidence} {fd.poc} {fd.fix}"
            self.assertNotIn(SECRET, blob, "la valeur du credential a fuite dans le finding")
            self.assertNotIn(SECRET.split()[-1], blob, "un fragment du credential a fuite")

    def test_hors_scope_aucun_reseau(self):
        rep = _Repondeur()
        f = _fire(rep, params={"in_scope": ["autre.test"]}, target="https://ailleurs.test/x")
        self.assertEqual(rep.n, 0, "hors perimetre : aucune requete (fail-closed)")
        self.assertEqual(f[0].status, "skipped")

    def test_sans_materiel_aucun_reseau(self):
        rep = _Repondeur()
        store = _store(material={})
        f = _fire(rep, store=store)
        self.assertEqual(rep.n, 0, "sans materiel : rien a verifier, aucune requete")
        self.assertEqual(f[0].status, "skipped")


class TestAbstention(unittest.TestCase):
    """Une cible muette ne produit JAMAIS un verdict — le defaut le plus cher du depot."""

    def test_cible_injoignable_degrade(self):
        rep = _Repondeur(anon=(None, None))
        f = _fire(rep)
        self.assertEqual(f[0].status, "skipped")
        self.assertIn("injoignable", f[0].title.lower())


if __name__ == "__main__":
    unittest.main()
