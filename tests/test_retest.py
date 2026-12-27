# SPDX-License-Identifier: AGPL-3.0-or-later
"""Preuves du retest (`forge/retest.py`). `python -m unittest -v tests.test_retest`.

CE QUE CES TESTS GARDENT EN PRIORITÉ. Le mode de défaillance coûteux d'un outil de retest n'est pas
de rater un finding : c'est d'annoncer « corrigé » un finding qu'il n'a simplement pas mesuré, ce qui
fait ABANDONNER une vulnérabilité valide. `test_un_module_qui_na_pas_tire_nest_jamais_gone` et ses
voisins sont donc des tests de MUTATION : inverser l'ordre des deux conditions de `verdicts()`, ou
lire `dry_run`/`vetoed`/`errors` comme des tirs, les fait tomber.

Le second invariant gardé est l'ASSOCIATION finding -> module par séquence, qui repose sur le fait que
la phase d'écriture du moteur est sérielle. Un test la pin sur un ledger RÉEL écrit par `Ledger`,
pas sur des dicts fabriqués, pour que le jour où l'ordre d'écriture change le test le dise."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import retest  # noqa: E402
from forge.ledger import Ledger  # noqa: E402
from forge.schema import Finding  # noqa: E402
from tests._tmp import temp_dir  # noqa: E402


def _entry(seq, kind, detail):
    """Une entrée de ledger réduite à ce que le retest lit (seq/kind/detail)."""
    return {"seq": seq, "ts": "2026-11-28T00:00:00+00:00", "kind": kind, "detail": detail}


def _finding(target, title, status="vulnerable", cwe="CWE-79", severity="HIGH"):
    return {"target": target, "title": title, "status": status, "cwe": cwe,
            "severity": severity, "category": cwe}


def _rr(target, kind, fired=True):
    return {"target": target, "kind": kind, "mitre": "T1190", "fired": fired, "source": "forge"}


class TestAssociation(unittest.TestCase):
    """finding -> module : par le PREMIER run-record de séquence supérieure."""

    def test_le_finding_herite_du_runrecord_qui_le_suit(self):
        e = [_entry(1, "finding", _finding("app.test", "XSS dans q")),
             _entry(2, "purple.runrecord", _rr("app.test", "xss.reflected"))]
        [p] = retest.prior_findings(e)
        self.assertEqual(p.kind, "xss.reflected")
        self.assertEqual(p.origin, "app.test")
        self.assertEqual(p.target, "app.test")

    def test_plusieurs_findings_dune_meme_action_partagent_son_module(self):
        e = [_entry(1, "finding", _finding("app.test", "A")),
             _entry(2, "finding", _finding("app.test", "B")),
             _entry(3, "purple.runrecord", _rr("app.test", "xss.reflected"))]
        self.assertEqual([p.kind for p in retest.prior_findings(e)],
                         ["xss.reflected", "xss.reflected"])

    def test_chaque_action_garde_son_propre_module(self):
        """Le finding de la 1re action ne doit PAS hériter du module de la 2e."""
        e = [_entry(1, "finding", _finding("app.test", "A")),
             _entry(2, "purple.runrecord", _rr("app.test", "xss.reflected")),
             _entry(3, "finding", _finding("app.test", "B")),
             _entry(4, "purple.runrecord", _rr("app.test", "sqli.probe"))]
        self.assertEqual([(p.title, p.kind) for p in retest.prior_findings(e)],
                         [("A", "xss.reflected"), ("B", "sqli.probe")])

    def test_les_entrees_dautres_kinds_sont_traversees(self):
        """Décisions ROE, checkpoints, entrées de la console Rust : l'association doit les ignorer."""
        e = [_entry(1, "roe.decision", {"verdict": "FIRE"}),
             _entry(2, "finding", _finding("app.test", "A")),
             _entry(3, "console.run.start", {"run": "x"}),
             _entry(4, "ledger.checkpoint", {"seq": 3}),
             _entry(5, "purple.runrecord", _rr("app.test", "xss.reflected"))]
        [p] = retest.prior_findings(e)
        self.assertEqual(p.kind, "xss.reflected")

    def test_un_runrecord_non_tire_nadopte_pas_les_findings(self):
        e = [_entry(1, "finding", _finding("app.test", "A")),
             _entry(2, "purple.runrecord", _rr("app.test", "xss.reflected", fired=False))]
        [p] = retest.prior_findings(e)
        self.assertEqual(p.kind, "")

    def test_un_finding_sans_runrecord_suivant_na_pas_de_module(self):
        """Ledger coupé entre les deux écritures : on ne DEVINE pas un module pour afficher un verdict."""
        e = [_entry(1, "purple.runrecord", _rr("app.test", "xss.reflected")),
             _entry(2, "finding", _finding("app.test", "A"))]
        [p] = retest.prior_findings(e)
        self.assertEqual(p.kind, "")
        self.assertEqual(p.origin, "app.test")        # repli sur la cible du finding

    def test_cible_derivee_on_retire_lorigine_on_compare_la_derivee(self):
        """Un module de découverte émet sur une cible dérivée : re-tirer là ne reproduirait pas le chemin."""
        e = [_entry(1, "finding", _finding("admin.app.test", "Panneau exposé")),
             _entry(2, "purple.runrecord", _rr("app.test", "recon.subdomains"))]
        [p] = retest.prior_findings(e)
        self.assertEqual(p.origin, "app.test")             # ce qu'on re-tire
        self.assertEqual(p.target, "admin.app.test")       # ce qu'on compare
        self.assertEqual(retest.plan([p]), [("app.test", "recon.subdomains")])


class TestLecture(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir(self, "forge-retest-")

    def test_une_ligne_corrompue_ne_fait_pas_echouer_la_lecture(self):
        p = self.dir / "l.jsonl"
        p.write_text(json.dumps(_entry(1, "finding", _finding("app.test", "A"))) + "\n"
                     + "{ceci n'est pas du json\n"
                     + json.dumps(_entry(3, "purple.runrecord", _rr("app.test", "xss.reflected"))) + "\n"
                     + "\n", encoding="utf-8")
        e = retest.read_entries(p)
        self.assertEqual(len(e), 2)
        self.assertEqual(retest.prior_findings(e)[0].kind, "xss.reflected")

    def test_derniere_ligne_tronquee_sans_newline(self):
        p = self.dir / "t.jsonl"
        p.write_text(json.dumps(_entry(1, "finding", _finding("app.test", "A"))) + "\n"
                     + '{"seq": 2, "kind": "purple.run', encoding="utf-8")
        self.assertEqual(len(retest.read_entries(p)), 1)

    def test_association_sur_un_ledger_reellement_ecrit(self):
        """Pin de l'ordre d'écriture du moteur : findings PUIS run-record, via le vrai `Ledger`."""
        path = self.dir / "real.jsonl"
        led = Ledger(path, key=b"k" * 32)
        f = Finding(target="app.test", title="XSS dans q", severity="HIGH", category="CWE-79")
        led.append("finding", f.to_dict())
        led.append("purple.runrecord", _rr("app.test", "xss.reflected"))
        self.assertTrue(led.verify()["ok"])
        [p] = retest.prior_findings(retest.read_entries(path))
        self.assertEqual((p.kind, p.origin, p.title), ("xss.reflected", "app.test", "XSS dans q"))


class TestSelectionEtPlan(unittest.TestCase):
    def test_par_defaut_seuls_les_findings_prouves(self):
        e = [_entry(1, "finding", _finding("a.test", "prouve", status="vulnerable")),
             _entry(2, "finding", _finding("a.test", "teste", status="tested")),
             _entry(3, "purple.runrecord", _rr("a.test", "xss.reflected"))]
        pri = retest.prior_findings(e)
        self.assertEqual([p.title for p in retest.select(pri)], ["prouve"])
        self.assertEqual(len(retest.select(pri, only_proven=False)), 2)

    def test_dedup_sur_la_cle_didentite(self):
        e = [_entry(1, "finding", _finding("a.test", "A")),
             _entry(2, "purple.runrecord", _rr("a.test", "xss.reflected")),
             _entry(3, "finding", _finding("a.test", "A")),
             _entry(4, "purple.runrecord", _rr("a.test", "xss.reflected"))]
        self.assertEqual(len(retest.select(retest.prior_findings(e))), 1)

    def test_le_plan_est_minimal_et_stable(self):
        """Dix findings d'un même module sur une même cible = UN tir (clause « pas de gros trafic »)."""
        e = []
        for i in range(10):
            e.append(_entry(2 * i + 1, "finding", _finding("a.test", f"A{i}")))
            e.append(_entry(2 * i + 2, "purple.runrecord", _rr("a.test", "xss.reflected")))
        e.append(_entry(100, "finding", _finding("b.test", "B")))
        e.append(_entry(101, "purple.runrecord", _rr("b.test", "sqli.probe")))
        plan = retest.plan(retest.select(retest.prior_findings(e)))
        self.assertEqual(plan, [("a.test", "xss.reflected"), ("b.test", "sqli.probe")])

    def test_un_finding_sans_module_nentre_pas_dans_le_plan(self):
        e = [_entry(1, "finding", _finding("a.test", "A"))]
        self.assertEqual(retest.plan(retest.prior_findings(e)), [])


class TestPreuveDeTir(unittest.TestCase):
    """`fired_pairs` est la pièce qui AUTORISE le verdict GONE."""

    def test_seuls_les_tirs_reels_comptent(self):
        cov = {"fired": [{"target": "a.test", "kind": "xss.reflected"}],
               "dry_run": [{"target": "b.test", "kind": "xss.reflected"}],
               "vetoed": [{"target": "c.test", "kind": "xss.reflected"}],
               "errors": [{"target": "d.test", "kind": "xss.reflected"}]}
        self.assertEqual(retest.fired_pairs(cov), {("a.test", "xss.reflected")})

    def test_couverture_vide_ou_absente(self):
        self.assertEqual(retest.fired_pairs({}), set())
        self.assertEqual(retest.fired_pairs({"fired": []}), set())


class TestVerdicts(unittest.TestCase):
    def _prior(self, target="a.test", kind="xss.reflected", title="A", status="vulnerable"):
        return retest.PriorFinding(target=target, origin=target, kind=kind, title=title,
                                   cwe="CWE-79", severity="HIGH", status=status, seq=1)

    def test_holds_quand_la_preuve_se_reforme(self):
        p = self._prior()
        new = [_finding("a.test", "A", status="vulnerable")]
        [row] = retest.verdicts([p], new, {("a.test", "xss.reflected")})
        self.assertEqual(row["verdict"], retest.HOLDS)
        self.assertEqual(row["now"], "vulnerable")

    def test_weakened_quand_le_finding_revient_sans_preuve(self):
        p = self._prior()
        new = [_finding("a.test", "A", status="tested")]
        [row] = retest.verdicts([p], new, {("a.test", "xss.reflected")})
        self.assertEqual(row["verdict"], retest.WEAKENED)

    def test_gone_exige_la_preuve_du_tir(self):
        p = self._prior()
        [row] = retest.verdicts([p], [], {("a.test", "xss.reflected")})
        self.assertEqual(row["verdict"], retest.GONE)

    def test_un_module_qui_na_pas_tire_nest_jamais_gone(self):
        """LE test central. Sans tir, l'absence du finding n'informe de RIEN : UNVERIFIED, pas GONE.
        Inverser les deux conditions de `verdicts()` transforme chaque veto/WAF/outil absent en
        « vulnérabilité corrigée » — et fait abandonner un finding valide."""
        p = self._prior()
        for fired in (set(), {("autre.test", "xss.reflected")}, {("a.test", "sqli.probe")}):
            [row] = retest.verdicts([p], [], fired)
            self.assertEqual(row["verdict"], retest.UNVERIFIED, fired)
            self.assertNotEqual(row["verdict"], retest.GONE)

    def test_sans_module_associe_cest_unverified(self):
        p = self._prior(kind="")
        [row] = retest.verdicts([p], [], {("a.test", "xss.reflected")})
        self.assertEqual(row["verdict"], retest.UNVERIFIED)
        self.assertIn("non associable", row["why"])

    def test_un_finding_present_mais_non_tire_reste_unverified(self):
        """Garde-fou : même si un AUTRE module a émis le même finding, le couple non tiré ne conclut pas.
        Sinon un finding chaîné depuis un autre module ferait croire à une vérification qui n'a pas eu lieu."""
        p = self._prior()
        new = [_finding("a.test", "A", status="vulnerable")]
        [row] = retest.verdicts([p], new, set())
        self.assertEqual(row["verdict"], retest.UNVERIFIED)

    def test_la_cle_ignore_evidence_et_poc(self):
        """Un finding intact dont la preuve porte une longueur/un jeton différent ne doit PAS sortir GONE."""
        p = self._prior()
        new = [dict(_finding("a.test", "A"), evidence="len=4312 token=zzz", poc="curl ...")]
        [row] = retest.verdicts([p], new, {("a.test", "xss.reflected")})
        self.assertEqual(row["verdict"], retest.HOLDS)

    def test_tri_par_gravite_de_decision(self):
        """Ordre de restitution : HOLDS, WEAKENED, UNVERIFIED, GONE — l'ordre de DÉCISION.
        Le finding `g` porte une CWE DIFFÉRENTE, sinon le filet de classe le rendrait WEAKENED
        (cf. `test_titre_change_mais_classe_presente_nest_pas_gone`) et GONE serait inatteignable."""
        pri = [retest.PriorFinding(target="a.test", origin="a.test", kind="xss.reflected",
                                   title="g", cwe="CWE-22", severity="HIGH",
                                   status="vulnerable", seq=1),
               self._prior(title="h"), self._prior(title="u", kind="")]
        rows = retest.verdicts(pri, [_finding("a.test", "h")], {("a.test", "xss.reflected")})
        self.assertEqual([r["verdict"] for r in rows],
                         [retest.HOLDS, retest.UNVERIFIED, retest.GONE])

    def test_accepte_des_objets_finding_comme_des_dicts(self):
        p = self._prior(title="XSS dans q")
        f = Finding(target="a.test", title="XSS dans q", severity="HIGH", category="CWE-79")
        [row] = retest.verdicts([p], [f], {("a.test", "xss.reflected")})
        self.assertEqual(row["verdict"], retest.WEAKENED)   # Finding() direct => 'tested' (gate de preuve)

    def test_la_preuve_lemporte_sur_une_collision_de_cle(self):
        """DANS LES DEUX ORDRES. La 1re version ne testait que « preuve en dernier », donc la mutation
        « le dernier gagne » survivait : l'ordre d'émission aurait décidé du verdict."""
        p = self._prior()
        for new in ([_finding("a.test", "A", status="tested"),
                     _finding("a.test", "A", status="vulnerable")],
                    [_finding("a.test", "A", status="vulnerable"),
                     _finding("a.test", "A", status="tested")]):
            [row] = retest.verdicts([p], new, {("a.test", "xss.reflected")})
            self.assertEqual(row["verdict"], retest.HOLDS, [d["status"] for d in new])


class TestNouveautesEtSynthese(unittest.TestCase):
    def test_appeared_se_compare_a_TOUS_les_findings_du_ledger(self):
        """Un finding consigné 'tested' n'est pas une nouveauté, même s'il n'était pas dans la sélection."""
        e = [_entry(1, "finding", _finding("a.test", "connu", status="tested")),
             _entry(2, "purple.runrecord", _rr("a.test", "xss.reflected"))]
        allp = retest.prior_findings(e)
        new = [_finding("a.test", "connu"), _finding("a.test", "inedit")]
        self.assertEqual([r["title"] for r in retest.appeared(allp, new)], ["inedit"])

    def test_summary_porte_toujours_les_quatre_cles(self):
        s = retest.summary([])
        self.assertEqual(set(s), set(retest.VERDICT_ORDER))
        self.assertEqual(sum(s.values()), 0)

    def test_summary_compte_par_verdict(self):
        rows = [{"verdict": retest.HOLDS}, {"verdict": retest.HOLDS}, {"verdict": retest.GONE}]
        s = retest.summary(rows)
        self.assertEqual((s[retest.HOLDS], s[retest.GONE], s[retest.UNVERIFIED]), (2, 1, 0))



class TestBoucleComplete(unittest.TestCase):
    """INTÉGRATION — le maillon que les tests unitaires ne peuvent pas prouver : que les couples lus sur
    `Engine.coverage()['fired']` correspondent BIEN à ceux du plan `(origin, kind)`. Si l'un des deux
    côtés changeait de convention (cible de l'action vs cible du finding), tous les verdicts
    basculeraient en `UNVERIFIED` sans qu'aucun test unitaire ne bronche.

    Hermétique : module stubé, cibles = IP LITTÉRALES PUBLIQUES (aucune I/O DNS, aucun réseau) — le
    patron éprouvé de `tests/test_engine_parallel.py`."""

    TARGET = "93.184.216.34"
    KIND = "demo.retest"

    def _scope(self):
        from forge.roe import Scope
        return Scope({"mode": "grey", "in_scope": [self.TARGET], "out_scope": []})

    def _fire(self, emitted):
        """Joue un retest dont le module émet `emitted` et rend (verdicts, couples tirés)."""
        from forge.modules import registry
        from forge.roe import Action
        from forge.engine import Engine

        class Stub(registry.Module):
            kind = "demo.retest"
            web_allowed = True

            def dry(self, action):
                return "dry"

            def fire(self, action):
                return [Finding(**dict(d, target=action.target)) for d in emitted]

        saved = registry.REGISTRY.get(self.KIND)
        registry.REGISTRY[self.KIND] = Stub
        try:
            eng = Engine(self._scope(), mode="auto")
            eng.arm("test retest")
            eng.run([Action(kind=self.KIND, target=self.TARGET, desc="retest")])
            return eng, retest.fired_pairs(eng.coverage())
        finally:
            if saved is None:
                registry.REGISTRY.pop(self.KIND, None)
            else:
                registry.REGISTRY[self.KIND] = saved

    def _prior(self, title, status="vulnerable"):
        return retest.PriorFinding(target=self.TARGET, origin=self.TARGET, kind=self.KIND,
                                   title=title, cwe="CWE-79", severity="HIGH", status=status, seq=1)

    def test_le_couple_tire_correspond_au_couple_du_plan(self):
        eng, fired = self._fire([{"title": "A", "severity": "HIGH", "category": "CWE-79"}])
        self.assertEqual(len(eng.coverage()["fired"]), 1, "le stub n'a pas tiré : test inopérant")
        self.assertIn((self.TARGET, self.KIND), fired)

    def test_un_finding_non_reemis_sort_gone_apres_un_tir_reel(self):
        eng, fired = self._fire([{"title": "autre chose", "severity": "INFO", "category": "CWE-200"}])
        [row] = retest.verdicts([self._prior("A")], eng.findings, fired)
        self.assertEqual(row["verdict"], retest.GONE)

    def test_un_finding_reemis_sort_weakened_sans_preuve(self):
        """Le stub ne passe pas par `Oracle.proof` : son finding est clampé à 'tested' par le gate de
        preuve du schéma. Le verdict doit donc être WEAKENED — et c'est exactement ce qu'on veut lire
        d'une preuve qui ne se reforme plus."""
        eng, fired = self._fire([{"title": "A", "severity": "HIGH", "category": "CWE-79"}])
        [row] = retest.verdicts([self._prior("A")], eng.findings, fired)
        self.assertEqual(row["verdict"], retest.WEAKENED)

    def test_un_finding_reemis_avec_preuve_sort_holds(self):
        from forge.modules import registry
        eng, fired = self._fire([{"title": "A", "severity": "HIGH", "category": "CWE-79"}])
        # On reconstruit le finding par le chemin de preuve SANCTIONNÉ (`Module.finding(_proven=True)`),
        # seul moyen légitime d'obtenir 'vulnerable' — on ne forge pas un statut pour faire passer un test.
        prouve = registry.Module.finding(_proven=True, target=self.TARGET, title="A",
                                         severity="HIGH", category="CWE-79", status="vulnerable")
        self.assertEqual(prouve.status, "vulnerable")
        [row] = retest.verdicts([self._prior("A")], [prouve], fired)
        self.assertEqual(row["verdict"], retest.HOLDS)

if __name__ == "__main__":
    unittest.main(verbosity=2)
