# SPDX-License-Identifier: AGPL-3.0-or-later
"""`--run-rate` — armer le PLAFOND DE DÉBIT DU RUN depuis la ligne de commande.

CE QUE CES TESTS GARDENT. Le mécanisme de bridage existait déjà et il est complet (`forge/throttle.py`
— deux étages chaînés, back-off 429/503 honorant `Retry-After`). Ce qui manquait était la PÉDALE : il
ne s'armait que par `scope.run_rate`, donc en éditant un fichier de périmètre pour une valeur qui
dépend de la cible du jour. Les tests ci-dessous pinnent les deux propriétés qui comptent :

  1. SANS le drapeau, RIEN ne change — c'est le scope qui décide, et le défaut reste « aucun plafond ».
     Un frein armé d'office effondrerait la couverture (mesure citée dans `roe.py` : `rate: 5` imposé
     à naabu le fait passer de 1,1 min à 3,6 h). Ce test est le contrôle NÉGATIF du lot.
  2. AVEC le drapeau, l'override atteint RÉELLEMENT le seau de débit du moteur — pas seulement
     l'attribut du scope. Un override qui s'arrêterait au `Scope` serait un réglage décoratif.

`python -m unittest -v tests.test_cli_run_rate`"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge.cli import build_parser  # noqa: E402
from forge.cli.engine import _apply_run_rate  # noqa: E402
from forge.roe import Scope  # noqa: E402
from forge.engine import Engine  # noqa: E402
from tests._tmp import temp_dir  # noqa: E402


def _args(*extra, cmd="campaign"):
    """Parse une ligne de commande réelle : le drapeau doit exister sur le parseur d'ENGAGEMENT,
    pas seulement dans notre tête."""
    base = [cmd, "--scope", "s.json"]
    if cmd == "campaign":
        base += ["--targets", "t.json"]
    elif cmd == "retest":
        base += ["--prior", "p.jsonl"]
    return build_parser().parse_args(base + list(extra))


class TestDrapeauPresent(unittest.TestCase):
    def test_present_sur_les_trois_commandes_dengagement(self):
        for cmd in ("run", "campaign", "retest"):
            self.assertEqual(_args("--run-rate", "3", cmd=cmd).run_rate, "3", cmd)

    def test_absent_vaut_none(self):
        self.assertIsNone(_args().run_rate)


class TestOverride(unittest.TestCase):
    def _scope(self, **kw):
        return Scope({"mode": "grey", "in_scope": ["93.184.216.34"], **kw})

    def test_sans_drapeau_le_scope_decide(self):
        """CONTRÔLE NÉGATIF : aucun override ne doit toucher au réglage du scope, dans les deux sens."""
        sc = self._scope()
        _apply_run_rate(_args(), sc)
        self.assertEqual((sc.run_rate, sc.run_rate_source), (0.0, ""))   # défaut : aucun plafond
        sc2 = self._scope(run_rate=7)
        _apply_run_rate(_args(), sc2)
        self.assertEqual((sc2.run_rate, sc2.run_rate_source), (7.0, "scope.run_rate"))

    def test_le_drapeau_arme_le_plafond(self):
        sc = self._scope()
        _apply_run_rate(_args("--run-rate", "2.5"), sc)
        self.assertEqual(sc.run_rate, 2.5)
        self.assertEqual(sc.run_rate_source, "--run-rate")

    def test_le_drapeau_prime_sur_le_scope(self):
        sc = self._scope(run_rate=20)
        _apply_run_rate(_args("--run-rate", "1"), sc)
        self.assertEqual(sc.run_rate, 1.0)

    def test_zero_desarme_un_plafond_arme_par_le_scope(self):
        """Même sémantique que `run_rate: 0` dans le scope, qui prime et désarme."""
        sc = self._scope(run_rate=20)
        _apply_run_rate(_args("--run-rate", "0"), sc)
        self.assertEqual((sc.run_rate, sc.run_rate_source), (0.0, ""))

    def test_zero_desarme_aussi_un_plafond_derive_de_rate_explicit(self):
        sc = self._scope(rate=5, rate_explicit=True)
        self.assertGreater(sc.run_rate, 0)                 # armé par dérivation
        _apply_run_rate(_args("--run-rate", "0"), sc)
        self.assertEqual(sc.run_rate, 0.0)

    def test_valeur_invalide_echoue_fail_closed(self):
        for bad in ("abc", "", "-1", "1,5"):
            with self.assertRaises(SystemExit, msg=bad):
                _apply_run_rate(_args("--run-rate", bad), self._scope())


class TestAtteintLeMoteur(unittest.TestCase):
    """L'override doit atteindre le SEAU du moteur, pas s'arrêter à l'attribut du scope."""

    def _scope(self, **kw):
        return Scope({"mode": "grey", "in_scope": ["93.184.216.34"], **kw})

    def test_le_moteur_construit_un_runcap_depuis_loverride(self):
        from forge import throttle
        sc = self._scope()
        self.assertIsNone(Engine(sc, mode="auto")._run_cap, "sans plafond, le défaut doit rester None")
        _apply_run_rate(_args("--run-rate", "4"), sc)
        cap = Engine(sc, mode="auto")._run_cap
        self.assertIsInstance(cap, throttle.RunCap)
        self.assertEqual(cap.rate, 4.0)
        self.assertEqual(cap.source, "--run-rate")
        self.assertAlmostEqual(cap.min_interval, 0.25)      # 1/4 s entre deux requêtes du RUN

    def test_desarmer_rend_un_moteur_sans_seau(self):
        sc = self._scope(run_rate=10)
        self.assertIsNotNone(Engine(sc, mode="auto")._run_cap)
        _apply_run_rate(_args("--run-rate", "0"), sc)
        self.assertIsNone(Engine(sc, mode="auto")._run_cap)

    def test_le_plafond_est_annonce_dans_la_couverture(self):
        """Un run bridé doit le DIRE : sinon il ralentit mystérieusement."""
        sc = self._scope()
        _apply_run_rate(_args("--run-rate", "4"), sc)
        rep = Engine(sc, mode="auto").coverage()["run_rate"]
        self.assertTrue(rep, "le plafond armé doit apparaître dans coverage()['run_rate']")
        self.assertIn("--run-rate", json.dumps(rep, ensure_ascii=False))


class TestBoutEnBout(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir(self, "forge-runrate-")

    def test_une_commande_reelle_arme_le_plafond(self):
        """`forge retest --run-rate` : du parseur jusqu'au seau, en passant par le vrai Scope.load."""
        sp = self.dir / "s.json"
        sp.write_text(json.dumps({"mode": "grey", "in_scope": ["93.184.216.34"]}), encoding="utf-8")
        sc = Scope.load(sp)
        self.assertEqual(sc.run_rate, 0.0)
        _apply_run_rate(_args("--run-rate", "2", cmd="retest"), sc)
        self.assertEqual(Engine(sc, mode="auto")._run_cap.rate, 2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
