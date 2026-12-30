"""Le périmètre tient quand la cible, un argument libre ou un paramètre de module tente d'en sortir."""
import os
import tempfile
import unittest
from unittest import mock

from forge import runner, session
from forge.engine import Engine
from forge.modules import registry
from forge.modules.oracle import Oracle
from forge.modules.toolspec import build_argv, check_extra_args, unsafe_extra_args
from forge.roe import VETO, Action, Roe, Scope


def _verdict(target, **scope):
    data = {"in_scope": ["203.0.113.0/28", "client.test", "*.client.test"],
            "out_scope": ["203.0.113.5", "vip.client.test"], **scope}
    return Roe(Scope(data)).decide(Action("recon.nmap", target)).verdict


class TestTargetReading(unittest.TestCase):
    def test_une_plage_doit_tenir_entiere_dans_le_perimetre(self):
        for target in ("203.0.113.1/0", "203.0.113.1/24", "203.0.113.0/27"):
            self.assertEqual(_verdict(target), VETO, target)
        self.assertNotEqual(_verdict("203.0.113.8/29"), VETO)

    def test_une_plage_qui_contient_une_adresse_exclue_est_refusee(self):
        self.assertEqual(_verdict("203.0.113.4/30"), VETO)
        self.assertEqual(_verdict("203.0.113.4/30", out_scope=["203.0.113.5*"]), VETO)

    def test_une_plage_qui_recouvre_du_prive_est_refusee(self):
        self.assertEqual(_verdict("0.0.0.0/0", in_scope=["0.0.0.0/0"], out_scope=[]), VETO)
        self.assertEqual(_verdict("172.0.0.0/8", in_scope=["0.0.0.0/0"], out_scope=[]), VETO)

    def test_un_hote_lu_differemment_selon_l_outil_est_refuse(self):
        for target in ("evil.test,a.client.test", "evil.test a.client.test", "evil.test;a.client.test",
                       "http://evil.test\\.client.test/", "http://evil.test\\@a.client.test/",
                       "-oN.client.test", "straße.client.test"):
            self.assertEqual(_verdict(target), VETO, target)

    def test_une_exclusion_ne_se_contourne_pas_par_l_ecriture(self):
        for target in ("vip.client.test.", "\uff56ip.client.test", "vip\u3002client.test"):
            self.assertEqual(_verdict(target, in_scope=["*"]), VETO, target)

    def test_un_motif_d_adresses_ne_couvre_pas_un_nom(self):
        self.assertEqual(_verdict("203.0.113.evil.test", in_scope=["203.0.113.*"]), VETO)
        self.assertNotEqual(_verdict("203.0.113.9", in_scope=["203.0.113.*"]), VETO)

    def test_un_nom_accentue_reste_utilisable(self):
        self.assertNotEqual(_verdict("bücher.test", in_scope=["bücher.test"]), VETO)
        self.assertNotEqual(_verdict("a.bücher.test", in_scope=["*.bücher.test"]), VETO)
        self.assertNotEqual(_verdict("xn--bcher-kva.test", in_scope=["bücher.test"]), VETO)

    def test_une_adresse_exclue_reste_exclue_sous_sa_forme_ipv6(self):
        self.assertEqual(_verdict("[::ffff:203.0.113.5]:80", in_scope=["*"]), VETO)
        scope = Scope({"in_scope": ["a.test"], "out_scope": ["203.0.113.0/24"]})
        self.assertTrue(scope.out_scope_matches_ips(["::ffff:203.0.113.7"]))


class TestFreeArguments(unittest.TestCase):
    def _refused(self, kind, extra):
        return unsafe_extra_args(registry.REGISTRY[kind].spec, {"extra_args": extra})

    def test_une_valeur_isolee_serait_une_cible_de_plus(self):
        allow = registry.REGISTRY["recon.nmap"].FLAG_ALLOWLIST
        for extra in (["198.51.100.7"], ["-Pn", "198.51.100.7"], ["-p", "80", "198.51.100.7"], ["-p"]):
            self.assertIsNotNone(check_extra_args(extra, allow, "nmap")[0], extra)
        self.assertIsNone(check_extra_args(["-Pn", "-p", "80"], allow, "nmap")[0])
        self.assertIsNotNone(self._refused("recon.curl", ["file:///etc/hostname"]))
        self.assertIsNotNone(self._refused("recon.dig", ["autre.test"]))
        self.assertIsNone(self._refused("recon.dig", ["+tcp", "+time=2"]))
        self.assertIsNotNone(self._refused("recon.dig", ["+https"]))

    def test_outil_ajoute_sans_table_de_drapeaux(self):
        self.assertIsNone(check_extra_args(["-w", "/usr/share/w.txt", "-t", "4"], ["-w", "-t"], "outil")[0])
        for extra in (["-v", "evil.test"], ["-v", "http://evil.test/"], ["-t", "4", "5"], ["evil"]):
            self.assertIsNotNone(check_extra_args(extra, ["-v", "-t"], "outil")[0], extra)

    def test_un_fichier_prive_n_est_jamais_transmis_a_un_outil(self):
        with tempfile.NamedTemporaryFile() as f:
            os.chmod(f.name, 0o600)
            self.assertIsNotNone(self._refused("recon.feroxbuster", ["-w", f.name]))
            spec = registry.REGISTRY["recon.feroxbuster"].spec
            self.assertIsNotNone(unsafe_extra_args(spec, {"wordlist": f.name}))
            os.chmod(f.name, 0o644)
            self.assertIsNone(unsafe_extra_args(spec, {"wordlist": f.name}))
            curl = registry.REGISTRY["recon.curl"].spec
            self.assertIsNotNone(unsafe_extra_args(curl, {"header": "@" + f.name}))

    def test_tous_les_outils_livres_ont_leur_table(self):
        import forge.modules.toolcatalog  # noqa: F401 (enregistre le catalogue)
        from forge.modules.toolspec import VALUE_FLAGS
        specs = [cls.spec for cls in registry.REGISTRY.values()
                 if getattr(cls, "spec", None) is not None and cls.__name__.startswith("ExternalTool_")]
        livres = [s for s in specs if s.kind.split(".")[0] in ("recon", "web", "xss", "sqli", "fuzz")
                  and s.flag_allowlist and "contrib" not in s.kind]
        self.assertGreater(len(livres), 15)
        for spec in livres:
            self.assertIn(spec.binary, VALUE_FLAGS, spec.kind)
            self.assertLessEqual(set(VALUE_FLAGS[spec.binary]), set(spec.flag_allowlist), spec.kind)


class TestToolInvocations(unittest.TestCase):
    SCOPE = {"in_scope": ["ok.test"], "allow_private": True}

    def _tool_calls(self, action, **scope):
        calls = []

        def _tool(binary, image=None, args=None, **_kw):
            calls.append([binary, *map(str, args or [])])
            return 0, "", ""
        with mock.patch.object(runner, "tool", _tool), \
                mock.patch.object(runner, "available", lambda *a, **k: True), \
                mock.patch("forge.roe._resolve_ips", lambda *a, **k: []):
            engine = Engine(Scope({**self.SCOPE, **scope}), mode="auto")
            engine.arm("test")
            engine.run([action])
        return calls

    def test_la_virgule_d_une_url_n_ouvre_pas_une_seconde_cible(self):
        url = "http://ok.test/a,http://evil.test/"
        for kind in ("web.nuclei", "recon.httpx", "recon.katana"):
            for call in self._tool_calls(Action(kind, url)):
                self.assertNotIn(",http", " ".join(call), kind)
        spec = registry.REGISTRY["recon.katana"].spec
        self.assertIn("http://ok.test/a%2Cb", build_argv(spec, "http://ok.test/a,b"))

    def test_nmap_refuse_hote_barre_n(self):
        self.assertEqual(self._tool_calls(Action("recon.nmap", "ok.test/24")), [])
        self.assertEqual(len(self._tool_calls(Action("recon.nmap", "ok.test"))), 1)

    def test_nmap_sans_exploitation_ecarte_les_scripts_a_fort_impact(self):
        def script(value, **scope):
            call = self._tool_calls(Action("recon.nmap", "ok.test", params={"scripts": value}), **scope)[0]
            return call[call.index("--script") + 1]
        self.assertEqual(script("exploit", allow_exploit=True), "exploit")
        for value in ("exploit", "http-*,dos"):
            for part in script(value).split(","):
                self.assertIn("and not (dos or exploit", part)
        self.assertNotIn("x.nse", script("default,scripts/x.nse"))

    def test_type_d_enregistrement_dig_pris_pour_une_option(self):
        action = Action("recon.dig", "ok.test", params={"record_type": "-f/etc/hostname"})
        self.assertEqual(self._tool_calls(action), [])


class TestModuleParamsCannotWidenScope(unittest.TestCase):
    EVIL = "http://evil.test/p?id=1"

    def _urls(self, kind, params):
        urls = []

        def _open(req, *_a, **_k):
            urls.append(req.full_url)
            raise OSError("hors ligne")
        cls = registry.REGISTRY[kind]
        with mock.patch.object(Oracle, "_raw_open", staticmethod(_open)), \
                mock.patch.object(Oracle, "_pinned_open", staticmethod(_open)), \
                mock.patch("forge.roe._resolve_ips", lambda *a, **k: []):
            engine = Engine(Scope({"in_scope": ["ok.test"], "allow_exploit": True, "allow_destructive": True,
                                   "rate": 100000}), mode="auto")
            engine.arm("test")
            engine.run([Action(kind, "http://ok.test/a?id=1", params=params,
                               exploit=cls.exploit, destructive=cls.destructive)])
        return [u for u in urls if "evil.test" in u]

    def test_une_url_derivee_hors_perimetre_n_est_jamais_requetee(self):
        for kind, name in (("csrf.state_change", "probe_url"), ("path.traversal", "read_url"),
                           ("xss.stored", "store_url"), ("xss.execution", "store_url")):
            params = {"param": "id", "canary_marker": "Z", "action": "change", name: self.EVIL}
            self.assertEqual(self._urls(kind, params), [], kind)

    def test_un_in_scope_fourni_en_parametre_est_ignore(self):
        params = {"param": "id", "canary_marker": "Z", "read_url": self.EVIL, "in_scope": ["*"]}
        self.assertEqual(self._urls("path.traversal", params), [])
        engine = Engine(Scope({"in_scope": ["ok.test"]}))
        action = Action("recon.crawl", "ok.test", params={"in_scope": ["*"], "out_scope": []})
        engine._inject_scope_context([action])
        self.assertEqual(action.params["in_scope"], ["ok.test"])


if __name__ == "__main__":
    session.bind(None)
    unittest.main()
