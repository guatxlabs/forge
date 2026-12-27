# SPDX-License-Identifier: AGPL-3.0-or-later
"""`forge retest` DE BOUT EN BOUT, par `cli.main` — la couche que la 1re version ne testait pas.

POURQUOI CE FICHIER EXISTE. La vérification adverse du lot a montré que l'invariant central tenait
dans la bibliothèque pure (`forge/retest.py`) et se perdait au CLI, là où il compte : **aucun test
n'appelait `cmd_retest`**. Neuf mutations passaient donc inaperçues, dont la pire — remplacer
`measured_pairs(cov)` par `set(pairs)`, ce qui déclare tirés TOUS les couples du plan et annule
l'invariant d'un seul coup. Un invariant ne vaut que mesuré de bout en bout.

CHAQUE TEST ICI TUE UNE MUTATION NOMMÉE, et les trois premiers gardent la propriété dont tout le
module dépend : **un finding non MESURÉ n'est jamais rendu « corrigé »**.

Hermétique : module stubé, cible = IP LITTÉRALE PUBLIQUE (aucune I/O DNS, aucun réseau), ledger et
scope écrits dans un répertoire temporaire.

`python -m unittest -v tests.test_retest_cli`"""
import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import cli  # noqa: E402
from forge import retest  # noqa: E402
from forge.cli.engine import EXIT_VULN, EXIT_UNVERIFIED  # noqa: E402
from forge.modules import registry  # noqa: E402
from forge.schema import Finding  # noqa: E402
from tests._tmp import temp_dir  # noqa: E402

TARGET = "93.184.216.34"
KIND = "demo.retestcli"
CWE = "CWE-79"
TITLE = "XSS dans q"


class _Base(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir(self, "forge-retestcli-")
        self.scope = self.dir / "scope.json"
        self.scope.write_text(json.dumps(
            {"mode": "grey", "in_scope": [TARGET], "out_scope": []}), encoding="utf-8")
        self.prior = self.dir / "prior.jsonl"

    # ── fabrication du ledger antérieur ────────────────────────────────────────────────────────
    def write_prior(self, *, status="vulnerable", title=TITLE, kind=KIND, with_decision=True,
                    orphan=False):
        """Écrit un ledger antérieur dans l'ORDRE RÉEL du moteur : roe.decision -> finding -> runrecord.
        `orphan=True` coupe avant le run-record (comme un `_apply` qui échoue en milieu d'action)."""
        from forge.ledger import Ledger
        led = Ledger(self.prior, key=b"k" * 32)
        if with_decision:
            led.append("roe.decision", {"verdict": "FIRE", "target": TARGET, "kind": kind})
        d = Finding(target=TARGET, title=title, severity="HIGH", category=CWE).to_dict()
        d["status"] = status
        led.append("finding", d)
        if orphan:
            led.append("engine.error", {"action": "x", "target": TARGET, "kind": kind,
                                        "verdict": "ERROR", "reasons": ["boom"], "output": None})
            led.append("roe.decision", {"verdict": "FIRE", "target": TARGET, "kind": "demo.autre"})
            led.append("purple.runrecord", {"target": TARGET, "kind": "demo.autre",
                                            "mitre": "T1190", "fired": True, "source": "forge"})
        else:
            led.append("purple.runrecord", {"target": TARGET, "kind": kind,
                                            "mitre": "T1190", "fired": True, "source": "forge"})
        assert led.verify()["ok"]

    # ── module stubé ───────────────────────────────────────────────────────────────────────────
    @contextlib.contextmanager
    def stub(self, emit, *, exploit=False):
        """Installe un module `KIND` dont `fire()` rend `emit(action)`. Restaure le registre en sortie."""
        outer = self

        class Stub(registry.Module):
            kind = KIND
            web_allowed = True

            def dry(self, action):
                return "dry"

            def fire(self, action):
                outer.fired.append(action.target)
                return emit(action)

        Stub.exploit = exploit
        self.fired = []
        saved = registry.REGISTRY.get(KIND)
        registry.REGISTRY[KIND] = Stub
        try:
            yield
        finally:
            if saved is None:
                registry.REGISTRY.pop(KIND, None)
            else:
                registry.REGISTRY[KIND] = saved

    def run_cli(self, *extra):
        """Lance `forge retest` et rend (code de sortie, stdout, stderr)."""
        argv = ["retest", "--scope", str(self.scope), "--prior", str(self.prior),
                "--report", str(self.dir / "r.md")] + list(extra)
        so, se = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(so), contextlib.redirect_stderr(se):
            rc = cli.main(argv)
        return rc, so.getvalue(), se.getvalue()

    def verdicts_of(self, *extra):
        """Lance le CLI en `--json --out` et rend la charge utile analysée (depuis le FICHIER, pas
        depuis stdout : cela éprouve `--out` en même temps)."""
        out = self.dir / "v.json"
        rc, so, se = self.run_cli("--json", "--out", str(out), *extra)
        return rc, json.loads(out.read_text(encoding="utf-8")), so, se


# ═════════════════════════════════════════════════════════════════════════════════════════════════
#  L'INVARIANT : UN FINDING NON MESURÉ N'EST JAMAIS « CORRIGÉ »
# ═════════════════════════════════════════════════════════════════════════════════════════════════
class TestInvariantDeMesure(_Base):
    def test_un_oracle_qui_tire_sans_mesurer_sort_unverified(self):
        """LE test central du lot. Un oracle appelé SANS sa configuration (ou dont la cible ne répond
        pas) émet `status='skipped'` : il a TIRÉ mais n'a RIEN mesuré. La 1re version rendait `GONE` —
        mesuré sur les 43 oracles du registre contre un port fermé : 43 `GONE`.

        Tue la mutation « `cmd_retest` passe `set(pairs)` au lieu de `measured_pairs(cov)` » et le
        retour de `fired_pairs` à une lecture laxiste de `coverage()['fired']`."""
        self.write_prior()
        emit = lambda a: [Finding(target=a.target, title="XSS reflected non testé — config manquante",
                                  severity="INFO", category=CWE, status="skipped")]
        with self.stub(emit):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        self.assertEqual(self.fired, [TARGET], "le stub doit avoir tiré, sinon le test est inopérant")
        [row] = pay["verdicts"]
        self.assertEqual(row["verdict"], retest.UNVERIFIED)
        self.assertNotEqual(row["verdict"], retest.GONE)
        self.assertIn("non vérifié", row["why"])
        self.assertEqual(rc, EXIT_UNVERIFIED)

    def test_un_oracle_qui_mesure_et_ne_retrouve_rien_sort_gone(self):
        """Le SEUL `GONE` honnête : le module a mesuré (aucun `skipped`) et rien n'est revenu."""
        self.write_prior()
        with self.stub(lambda a: []):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        self.assertEqual(self.fired, [TARGET])
        self.assertEqual(pay["verdicts"][0]["verdict"], retest.GONE)
        self.assertEqual(rc, 0, "tout mesuré et rien ne tient : le seul cas où 0 veut dire 0")

    def test_un_veto_roe_sort_unverified_et_code_3(self):
        """Sans `--arm`/`--mode auto`, rien ne tire : aucune conclusion, et le code de sortie le DIT.
        Tue la mutation « code de sortie toujours 0 »."""
        self.write_prior()
        with self.stub(lambda a: []):
            rc, pay, so, se = self.verdicts_of()
        self.assertEqual(self.fired, [], "rien ne doit tirer sans armement")
        self.assertEqual(pay["verdicts"][0]["verdict"], retest.UNVERIFIED)
        self.assertEqual(rc, EXIT_UNVERIFIED)

    def test_un_plancher_exploit_sort_unverified(self):
        """Un module d'exploitation sans `allow_exploit` est vétoé — le retest n'est pas une porte
        dérobée. Tue la mutation « drapeaux exploit ignorés dans `_retest_actions` »."""
        self.write_prior()
        with self.stub(lambda a: [], exploit=True):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        self.assertEqual(self.fired, [])
        self.assertEqual(pay["verdicts"][0]["verdict"], retest.UNVERIFIED)

    def test_un_blocage_rate_limite_nest_pas_un_correctif(self):
        """Niveau unité (le moteur ne sait pas simuler un 429 depuis un stub) : la raison
        « rate-limited » posée par le moteur doit retirer le couple des MESURÉS."""
        cov = {"fired": [{"target": TARGET, "kind": KIND, "output": [],
                          "reasons": ["FIRE", "rate-limited: 3 réponse(s) 429/WAF après back-off"]}]}
        self.assertEqual(retest.measured_pairs(cov), set())
        self.assertIn("429/WAF", retest.unmeasured_reasons(cov)[(TARGET, KIND)])


# ═════════════════════════════════════════════════════════════════════════════════════════════════
#  LES AUTRES VERDICTS, PAR LE CLI
# ═════════════════════════════════════════════════════════════════════════════════════════════════
class TestVerdictsParLeCli(_Base):
    def _proof(self, a, title=TITLE):
        return [registry.Module.finding(_proven=True, target=a.target, title=title, severity="HIGH",
                                        category=CWE, status="vulnerable")]

    def test_preuve_reformee_sort_holds_et_code_vuln(self):
        self.write_prior()
        with self.stub(self._proof):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        self.assertEqual(pay["verdicts"][0]["verdict"], retest.HOLDS)
        self.assertEqual(rc, EXIT_VULN, "un finding qui TIENT est une vulnérabilité vivante")

    def test_memory_est_ignore_sinon_un_finding_reproduit_sortirait_gone(self):
        """Défaut BLOQUANT corrigé : `--memory` (du parseur d'engagement partagé) dédupliquait le
        finding REPRODUIT contre le run d'origine, qui sortait donc `GONE` au lieu de `HOLDS`.
        Tue la mutation « rendre `memory` à `cmd_retest` »."""
        self.write_prior()
        mem = self.dir / "mem.json"
        mem.write_text(json.dumps([]), encoding="utf-8")
        with self.stub(self._proof):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto", "--memory", str(mem))
            # 2e passage sur la MÊME mémoire : sans le correctif, le finding y est déjà connu.
            rc2, pay2, so2, se2 = self.verdicts_of("--arm", "--mode", "auto", "--memory", str(mem))
        self.assertEqual(pay["verdicts"][0]["verdict"], retest.HOLDS)
        self.assertEqual(pay2["verdicts"][0]["verdict"], retest.HOLDS,
                         "un retest doit voir ce qu'il vient de mesurer, pas dédupliquer contre le passé")
        self.assertEqual((rc, rc2), (EXIT_VULN, EXIT_VULN))
        self.assertIn("--memory est IGNORÉ", so + se)

    def test_titre_portant_une_valeur_mesuree_tient_quand_meme(self):
        """Plusieurs oracles mettent un nombre mesuré DANS leur titre. « 3 succès » puis « 5 succès »
        est la MÊME vulnérabilité : la clé normalise les chiffres."""
        self.write_prior(title="Race gagnée — 3 succès concurrents")
        with self.stub(lambda a: self._proof(a, "Race gagnée — 5 succès concurrents")):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        self.assertEqual(pay["verdicts"][0]["verdict"], retest.HOLDS)
        self.assertEqual(pay["appeared"], [], "ce n'est pas une nouveauté, c'est le même finding")

    def test_titre_change_mais_classe_presente_sort_weakened_pas_gone(self):
        """Les oracles emploient un libellé DIFFÉRENT selon qu'ils prouvent ou non. Sans filet de
        classe, chaque preuve affaiblie se lisait « corrigée »."""
        self.write_prior()
        with self.stub(lambda a: [Finding(target=a.target, title="XSS non confirmé sur q",
                                          severity="INFO", category=CWE, status="tested")]):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        row = pay["verdicts"][0]
        self.assertEqual(row["verdict"], retest.WEAKENED)
        self.assertIn("AUTRE libellé", row["why"])

    def test_un_finding_orphelin_nherite_pas_du_module_voisin(self):
        """`_apply` peut échouer APRÈS le finding et AVANT son run-record : le finding orphelin
        héritait du module de l'action SUIVANTE, donc le plan re-tirait le mauvais module."""
        self.write_prior(orphan=True)
        with self.stub(lambda a: []):
            rc, pay, so, se = self.verdicts_of("--arm", "--mode", "auto")
        self.assertEqual(self.fired, [], "aucun module ne doit être re-tiré pour un finding orphelin")
        row = pay["verdicts"][0]
        self.assertEqual(row["verdict"], retest.UNVERIFIED)
        self.assertEqual(row["module"], "")
        self.assertNotEqual(row["module"], "demo.autre")


# ═════════════════════════════════════════════════════════════════════════════════════════════════
#  DRAPEAUX
# ═════════════════════════════════════════════════════════════════════════════════════════════════
class TestDrapeaux(_Base):
    def test_plan_only_nemet_aucune_requete(self):
        """Tue la mutation « `--plan-only` tire quand même »."""
        self.write_prior()
        with self.stub(lambda a: []):
            rc, so, se = self.run_cli("--plan-only", "--arm", "--mode", "auto")
        self.assertEqual(self.fired, [])
        self.assertEqual(rc, 0)
        self.assertIn("Plan de re-tir", so)

    def test_par_defaut_un_finding_tested_nest_pas_retestee(self):
        self.write_prior(status="tested")
        with self.stub(lambda a: []):
            rc, so, se = self.run_cli("--arm", "--mode", "auto")
        self.assertEqual(self.fired, [])
        self.assertIn("Rien à retester", so)
        self.assertEqual(rc, 0)

    def test_all_reteste_aussi_les_findings_tested(self):
        """Tue la mutation « `--all` ignoré »."""
        self.write_prior(status="tested")
        with self.stub(lambda a: []):
            rc, pay, so, se = self.verdicts_of("--all", "--arm", "--mode", "auto")
        self.assertEqual(self.fired, [TARGET])
        self.assertEqual(pay["retested"], 1)

    def test_run_rate_atteint_le_moteur_par_la_commande_reelle(self):
        """Tue la mutation « suppression de l'appel `_apply_run_rate` dans `cmd_retest` » : le test
        unitaire appelait le helper DIRECTEMENT, donc le drapeau pouvait devenir inerte sans bruit.
        Ici on passe par `cli.main`, et c'est le MOTEUR qui annonce son plafond."""
        self.write_prior()
        with self.stub(lambda a: []):
            rc, so, se = self.run_cli("--arm", "--mode", "auto", "--run-rate", "3")
        trace = so + se
        self.assertIn("--run-rate", trace)
        self.assertIn("3 req/s pour TOUT le run", trace,
                      "l'annonce du MOTEUR prouve que le plafond a atteint le throttle")

    def test_run_rate_refuse_nan_et_inf(self):
        self.write_prior()
        for bad in ("nan", "inf", "-inf", "1e-9"):
            with self.stub(lambda a: []), self.assertRaises(SystemExit, msg=bad):
                self.run_cli("--plan-only", "--run-rate", bad)

    def test_json_sur_stdout_est_analysable(self):
        """La progression doit partir sur stderr sous `--json`, sinon `json.loads(stdout)` échoue."""
        self.write_prior()
        with self.stub(lambda a: []):
            rc, so, se = self.run_cli("--arm", "--mode", "auto", "--json")
        pay = json.loads(so)
        self.assertEqual(pay["retested"], 1)
        self.assertIn("summary", pay)

    def test_out_non_inscriptible_nemporte_pas_le_rendu(self):
        """`--out` vivait dans le `finally` AVANT `_render` : un chemin invalide emportait rapport,
        checkpoint de ledger et sidecar de durées — le défaut que l'en-tête du CLI documente comme
        ayant déjà coûté deux campagnes."""
        self.write_prior()
        rapport = self.dir / "r.md"
        with self.stub(lambda a: []):
            rc, so, se = self.run_cli("--arm", "--mode", "auto",
                                      "--out", str(self.dir / "nexiste" / "pas" / "v.json"))
        self.assertIn("échec écriture de --out", so + se)
        self.assertTrue(rapport.exists(), "le rapport doit être écrit malgré l'échec de --out")

    def test_un_ledger_vide_ne_pretend_pas_avoir_reteste(self):
        self.prior.write_text("", encoding="utf-8")
        rc, so, se = self.run_cli()
        self.assertIn("Rien à retester", so)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
