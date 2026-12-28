# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le plafond de débit d'un RUN atteint-il les OUTILS, et nomme-t-il ceux qui y échappent ?

Le plafond ne bornait que les oracles natifs. `--run-rate 2` sur un scope à `rate: 5` laissait donc
feroxbuster à 5 req/s et sqlmap sans aucun délai : un seul outil dépassait le chiffre annoncé pour tout
le run. Chaque test regarde l'ARGV réellement construit ou la sortie du moteur, sans rien exécuter."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests._dns import setUpModule, tearDownModule            # noqa: F401,E402
from tests._tmp import temp_dir                               # noqa: E402
from forge import engine as eng                               # noqa: E402
from forge import modules as mods                             # noqa: E402
from forge.engine import Engine                               # noqa: E402
from forge.ledger import Ledger                               # noqa: E402
from forge.modules import registry                            # noqa: E402
from forge.roe import Action, Scope                           # noqa: E402

URL = "http://app.test"


def _engine(**scope):
    return Engine(Scope({"mode": "grey", "in_scope": ["app.test"], "rate": 5, **scope}))


def _params(kind, params=None, **scope):
    action = Action(kind, URL, params=dict(params or {}))
    _engine(**scope)._inject_rate_context([action])
    return action.params


class LePlafondAtteintLesOutils(unittest.TestCase):

    def test_un_outil_en_requetes_par_seconde_recoit_le_plus_serre_des_deux(self):
        for kind in ("recon.feroxbuster", "recon.katana", "web.nuclei", "recon.httpx", "recon.content"):
            with self.subTest(kind=kind):
                self.assertEqual(_params(kind, run_rate=2)["rate"], 2)
                self.assertEqual(_params(kind, run_rate=50)["rate"], 5, "un plafond large n'élargit rien")

    def test_un_outil_a_delai_recoit_le_plafond_sans_opt_in(self):
        for kind in ("sqli.sqlmap", "fuzz.wfuzz", "xss.dalfox", "web.wpscan"):
            with self.subTest(kind=kind):
                self.assertEqual(_params(kind, run_rate=2)["rate_delay_ms"], "500")
                self.assertNotIn("rate", _params(kind), "sans plafond, l'argv reste celui de l'outil")

    def test_le_drapeau_arrive_dans_l_argv(self):
        for kind, flag, value in (("recon.feroxbuster", "--rate-limit", "2"), ("recon.katana", "-rl", "2"),
                                  ("sqli.sqlmap", "--delay", "0.500")):
            with self.subTest(kind=kind):
                action = Action(kind, URL)
                _engine(run_rate=2)._inject_rate_context([action])
                argv = mods.get(kind)._argv(action)
                self.assertEqual(argv[argv.index(flag) + 1], value)

    def test_un_drapeau_entier_ne_recoit_jamais_zero_ni_une_fraction(self):
        """`--rate-limit 0` veut dire « sans limite » pour feroxbuster : l'arrondi désarmerait le frein."""
        self.assertEqual(_params("recon.feroxbuster", run_rate=0.5)["rate"], 1)
        self.assertEqual(_params("recon.feroxbuster", run_rate=2.9)["rate"], 2)
        self.assertEqual(_params("sqli.sqlmap", run_rate=0.5)["rate_delay_s"], "2.000")

    def test_un_plafond_sans_rate_au_scope_bride_quand_meme(self):
        self.assertEqual(_params("recon.feroxbuster", rate=0, run_rate=3)["rate"], 3)

    def test_sqlmap_lance_par_l_oracle_sqli_suit_le_plafond(self):
        self.assertEqual(_params("sqli.probe", run_rate=2)["rate_delay_s"], "0.500")

    def test_un_debit_pose_sur_l_action_est_respecte(self):
        self.assertEqual(_params("recon.feroxbuster", {"rate": 9}, run_rate=2)["rate"], 9)

    def test_ce_qui_ne_vise_pas_la_cible_garde_son_debit(self):
        for kind in ("recon.dnsx", "recon.subfinder"):
            with self.subTest(kind=kind):
                self.assertEqual(_params(kind, run_rate=1)["rate"], 5)
        self.assertNotIn("rate", _params("recon.gobuster_dns", run_rate=1))

    def test_les_scanners_de_ports_gardent_leur_opt_in(self):
        """65 535 ports à 5 paquets/s prennent 3,6 h : un plafond HTTP ne doit pas l'imposer."""
        for kind in ("recon.naabu", "recon.nmap"):
            with self.subTest(kind=kind):
                self.assertNotIn("rate", _params(kind, run_rate=2))

    def test_les_outils_brides_sont_derives_du_catalogue(self):
        """Garde contre la dérive : un outil HTTP qui déclare un débit est bridé sans liste à tenir."""
        for kind in eng._TOOLSPEC_RATE_KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(kind in eng._TARGET_HTTP_TOOL_KINDS, mods.get(kind).spec.speaks_http)
        self.assertGreaterEqual(len(eng._TARGET_HTTP_TOOL_KINDS), 9)


class CeQuiEchappeAuPlafondEstNomme(unittest.TestCase):

    def _run(self, kinds, params=None, **scope):
        saved = {k: registry.REGISTRY[k] for k in kinds}
        for k in kinds:
            registry.REGISTRY[k] = type("Muet", (registry.Module,), {
                "kind": k, "available": True, "spec": getattr(saved[k](), "spec", None),
                "fire": lambda self, a: [], "dry": lambda self, a: ""})
        try:
            path = temp_dir(self, "forge-uncapped-") / "ledger.jsonl"
            lines = []
            e = Engine(Scope({"mode": "grey", "in_scope": ["app.test"], "rate": 5, **scope}),
                       ledger=Ledger(path), mode="auto", progress=lines.append)
            e.arm("test du plafond")
            e.run([Action(k, URL, desc=f"{k}-{i}", params={"n": i, **(params or {})})
                   for k in kinds for i in range(2)])
            entries = [x["detail"]["kind"] for x in map(json.loads, path.read_text("utf-8").splitlines())
                       if x["kind"] == "engine.run_rate_uncapped"]
            return e, [ln for ln in lines if "échappe au plafond" in ln], entries
        finally:
            registry.REGISTRY.update(saved)

    def test_un_outil_sans_reglage_est_nomme_une_seule_fois(self):
        e, said, entries = self._run(["web.nikto", "recon.feroxbuster"], run_rate=2)
        self.assertEqual(entries, ["web.nikto"])
        self.assertEqual(len(said), 1)
        self.assertEqual(e.coverage()["run_rate"]["uncapped_tools"], ["web.nikto"])

    def test_les_outils_HTTP_sans_debit_du_catalogue_sont_tous_nommes(self):
        kinds = ["recon.wafw00f", "recon.whatweb", "web.nikto", "web.testssl", "web.zap_baseline"]
        self.assertEqual(self._run([*kinds, "recon.curl", "recon.dig"], run_rate=2)[2], kinds)

    def test_un_scanner_de_ports_est_nomme_sauf_s_il_est_bride(self):
        self.assertEqual(self._run(["recon.naabu"], run_rate=2)[2], ["recon.naabu"])
        self.assertEqual(self._run(["recon.naabu"], rate_explicit=True)[2], [])

    def test_sans_plafond_rien_n_est_dit(self):
        e, said, entries = self._run(["web.nikto"])
        self.assertEqual((said, entries, e.coverage()["run_rate"]), ([], [], {}))


if __name__ == "__main__":
    unittest.main()
