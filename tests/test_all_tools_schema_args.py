# SPDX-License-Identifier: AGPL-3.0-or-later
"""FEATURE (généralisée) — SCHÉMA d'args + drapeaux de débit + allowlist extra_args pour TOUS les outils.

Étend les garanties déjà prouvées pour nmap/nuclei à l'ENSEMBLE du catalogue OSS (toolcatalog.py) ET
aux modules natifs qui shellent un scanner (ffuf `recon.content`, httpx `recon.httpx`, sqlmap
`sqli.probe`). Zéro I/O réel : subprocess mocké / build_argv pur.

Garanties (échantillon représentatif du jeu d'outils) :
  (A) PARAMS -> ARGV : un jeu de params produit l'argv attendu avec les BONS drapeaux (naabu/feroxbuster/
      gobuster/katana/dalfox/wfuzz/sqlmap-catalog + ffuf-natif/httpx-natif).
  (B) FAIL-CLOSED : un drapeau HORS allowlist (`-o /etc/x`, `--config /etc/passwd`, `--proxy http://evil`)
      est REFUSÉ -> `skipped`, ZÉRO processus (runner.tool jamais atteint).
  (C) DÉBIT : `rate` (ou ses dérivées d'unité) se propage au bon drapeau par-outil ; absent => aucun drapeau.
  (D) BYTE-IDENTIQUE : params non fournis -> argv défaut inchangé (aucun drapeau optionnel orphelin).
  (E) SCHÉMA SERVI : `forge modules --json` émet un `params_schema` non vide pour ~tous les kinds-outils.
"""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import cli                                                          # noqa: E402
from forge import runner                                                       # noqa: E402
from forge import modules as mods                                             # noqa: E402
from forge.roe import Action                                                   # noqa: E402
from forge.modules.toolspec import build_argv                                  # noqa: E402
from forge.modules.recon_active import ContentDiscovery                        # noqa: E402
from forge.modules.injection import SqliProbe                                  # noqa: E402


class _Patch:
    def __init__(self, **attrs):
        self.attrs, self.saved = attrs, {}

    def __enter__(self):
        for k, v in self.attrs.items():
            self.saved[k] = getattr(runner, k)
            setattr(runner, k, v)
        return self

    def __exit__(self, *a):
        for k, v in self.saved.items():
            setattr(runner, k, v)


def _boom(*a, **k):
    raise AssertionError("runner.tool appelé alors que le garde-fou aurait dû court-circuiter")


def _spec(kind):
    return mods.get(kind).spec


def _rows_json():
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.cmd_modules(type("A", (), {"json": True})())
    assert rc == 0
    return {r["kind"]: r for r in json.loads(buf.getvalue())}


# =================================================================================================
class TestWrapperParamArgv(unittest.TestCase):
    """(A) params-set -> argv attendu (build_argv pur)."""

    def test_naabu_ports_top_rate(self):
        argv = build_argv(_spec("recon.naabu"), "host.test",
                          {"ports": "80,443", "top_ports": 100, "rate": 500, "concurrency": 25})
        self.assertEqual(argv[argv.index("-p") + 1], "80,443")
        self.assertEqual(argv[argv.index("-top-ports") + 1], "100")
        self.assertEqual(argv[argv.index("-rate") + 1], "500")
        self.assertEqual(argv[argv.index("-c") + 1], "25")

    def test_feroxbuster_full_knobs(self):
        argv = build_argv(_spec("recon.feroxbuster"), "http://host.test",
                          {"wordlist": "/wl.txt", "threads": 20, "depth": 3,
                           "extensions": "php,txt", "status_codes": "200,301", "rate": 12})
        self.assertEqual(argv[argv.index("-w") + 1], "/wl.txt")
        self.assertEqual(argv[argv.index("-t") + 1], "20")
        self.assertEqual(argv[argv.index("-d") + 1], "3")
        self.assertEqual(argv[argv.index("-x") + 1], "php,txt")
        self.assertEqual(argv[argv.index("-s") + 1], "200,301")
        self.assertEqual(argv[argv.index("--rate-limit") + 1], "12")

    def test_katana_depth_rate(self):
        argv = build_argv(_spec("recon.katana"), "http://host.test",
                          {"depth": 4, "rate": 8, "crawl_duration": "5m"})
        self.assertEqual(argv[argv.index("-d") + 1], "4")
        self.assertEqual(argv[argv.index("-rl") + 1], "8")
        self.assertEqual(argv[argv.index("-ct") + 1], "5m")

    def test_dalfox_param_worker(self):
        # `--workers`, PAS `-w` : mesuré sur dalfox 3.1.2, 3.4.1 (binaire épinglé de tools.json) et 3.2.0
        # (image hahwul/dalfox), `-w` n'existe plus. La cible passe par `--url` (positionnel refusé
        # en 3.x) — on le verrouille ici pour que le retour au positionnel casse le test.
        argv = build_argv(_spec("xss.dalfox"), "http://host.test/?q=1",
                          {"param": "q", "worker": 50, "rate_delay_ms": "200"})
        self.assertEqual(argv[argv.index("--url") + 1], "http://host.test/?q=1")
        self.assertEqual(argv[argv.index("-p") + 1], "q")
        self.assertEqual(argv[argv.index("--workers") + 1], "50")
        self.assertEqual(argv[argv.index("--delay") + 1], "200")
        self.assertNotIn("-w", argv)

    def test_wfuzz_wordlist_codes(self):
        argv = build_argv(_spec("fuzz.wfuzz"), "http://host.test",
                          {"wordlist": "/wl.txt", "hide_codes": "404,403", "show_codes": "200"})
        self.assertEqual(argv[argv.index("-w") + 1], "/wl.txt")
        self.assertEqual(argv[argv.index("--hc") + 1], "404,403")
        self.assertEqual(argv[argv.index("--sc") + 1], "200")

    def test_sqlmap_catalog_level_risk_technique_dbms(self):
        argv = build_argv(_spec("sqli.sqlmap"), "http://host.test/?id=1",
                          {"level": "3", "risk": "2", "technique": "BEU", "dbms": "MySQL"})
        self.assertEqual(argv[argv.index("--level") + 1], "3")
        self.assertEqual(argv[argv.index("--risk") + 1], "2")
        self.assertEqual(argv[argv.index("--technique") + 1], "BEU")
        self.assertEqual(argv[argv.index("--dbms") + 1], "MySQL")

    def test_gobuster_wordlist_and_resolver(self):
        argv = build_argv(_spec("recon.gobuster_dns"), "host.test",
                          {"wordlist": "/wl.txt", "resolver": "1.1.1.1:53"})
        self.assertEqual(argv[argv.index("-w") + 1], "/wl.txt")
        self.assertEqual(argv[argv.index("--resolver") + 1], "1.1.1.1:53")


# =================================================================================================
class TestWrapperDefaultsByteIdentical(unittest.TestCase):
    """(D) params non fournis -> argv défaut BYTE-IDENTIQUE (aucun drapeau optionnel émis)."""

    def test_subfinder_default(self):
        self.assertEqual(build_argv(_spec("recon.subfinder"), "good.test", {}),
                         ["-silent", "-d", "good.test"])

    def test_gobuster_default_no_optional_flags(self):
        # sans wordlist l'argv reste minimal — et `fire()` SKIPPE avant tout tir (requires_params).
        self.assertEqual(build_argv(_spec("recon.gobuster_dns"), "host.test", {}),
                         ["dns", "-q", "--domain", "host.test"])

    def test_wfuzz_default_hc_404(self):
        argv = build_argv(_spec("fuzz.wfuzz"), "http://good.test", {})
        self.assertEqual(argv, ["--hc", "404", "-u", "http://good.test/FUZZ"])

    def test_naabu_default_no_optional_flags(self):
        argv = build_argv(_spec("recon.naabu"), "host.test", {})
        self.assertEqual(argv, ["-silent", "-host", "host.test"])              # aucun -p/-rate/-c orphelin

    def test_feroxbuster_default_no_wordlist(self):
        # `--quiet` ET PAS `--silent` (correctif D8) : `--silent` n'imprime QUE des URLs, donc la
        # colonne de STATUT n'existe pas et forge ingérait les 404 comme de la surface (mesuré sur
        # DVWA : 17 des 21 URLs ingérées étaient des 404). `--quiet` garde la ligne complète.
        argv = build_argv(_spec("recon.feroxbuster"), "http://good.test", {})
        self.assertEqual(argv, ["--quiet", "-u", "http://good.test"])


# =================================================================================================
class TestWrapperRateFlags(unittest.TestCase):
    """(C) le débit se propage au bon drapeau par-outil ; absent => aucun drapeau."""

    CASES = {
        "recon.naabu": ({"rate": 30}, "-rate", "30"),
        "recon.feroxbuster": ({"rate": 12}, "--rate-limit", "12"),
        "recon.katana": ({"rate": 9}, "-rl", "9"),
        "recon.dnsx": ({"rate": 15}, "-rl", "15"),
        "sqli.sqlmap": ({"rate_delay_s": "0.200"}, "--delay", "0.200"),
        "xss.dalfox": ({"rate_delay_ms": "200"}, "--delay", "200"),
        "recon.gobuster_dns": ({"rate_delay_dur": "200ms"}, "--delay", "200ms"),
        "fuzz.wfuzz": ({"rate_delay_s": "0.200"}, "-s", "0.200"),
    }

    def test_rate_flag_present_when_set(self):
        for kind, (params, flag, val) in self.CASES.items():
            argv = build_argv(_spec(kind), "http://host.test/?id=1", params)
            self.assertIn(flag, argv, f"{kind}: {flag} attendu")
            self.assertEqual(argv[argv.index(flag) + 1], val, f"{kind}: mauvaise valeur pour {flag}")

    def test_no_rate_flag_when_unset(self):
        # aucun outil n'émet de drapeau de débit sans override explicite (argv défaut byte-identique).
        for kind, (_p, flag, _v) in self.CASES.items():
            argv = build_argv(_spec(kind), "http://host.test/?id=1", {})
            self.assertNotIn(flag, argv, f"{kind} ne doit pas émettre {flag} sans débit")


# =================================================================================================
class TestWrapperDisallowedFlagFailClosed(unittest.TestCase):
    """(B) un drapeau HORS allowlist -> fire() REFUSE fail-closed, ZÉRO processus (runner.tool=_boom)."""

    KINDS = ("recon.naabu", "recon.feroxbuster", "recon.katana", "xss.dalfox",
             "fuzz.wfuzz", "recon.gobuster_dns", "sqli.sqlmap", "recon.subfinder")
    BAD = (["-o", "/etc/x"], ["--config", "/etc/passwd"], ["--proxy", "http://evil"])

    def test_disallowed_flags_refused_zero_io(self):
        for kind in self.KINDS:
            for bad in self.BAD:
                with _Patch(available=lambda *a, **k: True, tool=_boom):
                    f = mods.get(kind).fire(Action(kind, "http://good.test/?id=1",
                                                   params={"in_scope": ["good.test"], "extra_args": bad}))
                self.assertEqual(f[0].status, "skipped", f"{kind} {bad}: pas skipped")
                self.assertIn("refusé", f[0].title.lower(), f"{kind} {bad}: pas 'refusé'")

    def test_extra_args_string_refused(self):
        with _Patch(available=lambda *a, **k: True, tool=_boom):
            f = mods.get("recon.naabu").fire(Action("recon.naabu", "good.test",
                                             params={"in_scope": ["good.test"], "extra_args": "-p 80 -o /x"}))
        self.assertEqual(f[0].status, "skipped")

    def test_allowlisted_extra_runs_and_expands(self):
        # un drapeau DANS l'allowlist passe et apparaît dans l'argv (naabu -Pn).
        argv = build_argv(_spec("recon.naabu"), "good.test", {"extra_args": ["-Pn"]})
        self.assertIn("-Pn", argv)
        with _Patch(available=lambda *a, **k: True, tool=lambda *a, **k: (0, "good.test:80\n", "")):
            f = mods.get("recon.naabu").fire(Action("recon.naabu", "good.test",
                                             params={"in_scope": ["good.test", "*.good.test"],
                                                     "extra_args": ["-Pn"]}))
        self.assertTrue(all(x.status in ("tested", "reported_by_tool") for x in f))


# =================================================================================================
class TestNativeFfuf(unittest.TestCase):
    """recon.content (ffuf natif) : extensions/match_codes dans l'argv ; disallowed refusé ; défaut inchangé."""

    def _ffuf_argv(self, **kw):
        cap = {}
        with _Patch(tool=lambda binary, docker_image=None, args=None, **k: cap.setdefault("args", args) or (0, "", "")):
            ContentDiscovery._run_ffuf("http://good.test", "/wl.txt", 10, 10, 120, **kw)
        return cap["args"]

    def test_default_argv_byte_identical(self):
        argv = self._ffuf_argv()
        self.assertEqual(argv, ["-u", "http://good.test/FUZZ", "-w", "/wl.txt:FUZZ",
                                "-mc", ContentDiscovery.MATCH_CODES, "-rate", "10", "-t", "10",
                                "-timeout", "10", "-json", "-s", "-noninteractive"])

    def test_extensions_and_match_codes_flow(self):
        argv = self._ffuf_argv(match_codes="200,403", extensions=".php,.bak")
        self.assertEqual(argv[argv.index("-mc") + 1], "200,403")
        self.assertEqual(argv[argv.index("-e") + 1], ".php,.bak")

    def test_allowlisted_extra_flows(self):
        argv = self._ffuf_argv(extra=["-recursion", "-ac"])
        self.assertIn("-recursion", argv)
        self.assertIn("-ac", argv)

    def test_disallowed_extra_refused_zero_io(self):
        def boom_run(*a, **k):
            raise AssertionError("ffuf lancé malgré un extra_arg interdit")
        orig = ContentDiscovery._run_ffuf
        ContentDiscovery._run_ffuf = staticmethod(boom_run)
        orig_av = ContentDiscovery._tool_available
        ContentDiscovery._tool_available = staticmethod(lambda: True)
        try:
            f = ContentDiscovery().fire(Action("recon.content", "good.test",
                                        params={"in_scope": ["good.test"], "extra_args": ["-o", "/etc/x"]}))
        finally:
            ContentDiscovery._run_ffuf = staticmethod(orig)
            ContentDiscovery._tool_available = staticmethod(orig_av)
        self.assertEqual(f[0].status, "skipped")
        self.assertIn("refusé", f[0].title.lower())


# =================================================================================================
class TestNativeHttpx(unittest.TestCase):
    """recon.httpx natif : threads/status_codes/paths dans _args ; défaut inchangé ; disallowed refusé."""

    def _argv(self, params):
        return mods.get("recon.httpx")._args(Action("recon.httpx", "scan.test", params=params))

    def test_default_argv_byte_identical(self):
        """RUPTURE NOMMÉE (défaut D17, sûreté). Le défaut ne porte PLUS `-tech-detect`.

        Ce drapeau SORT vers un tiers : mesuré au rejeu du banc, **92,6 Mio téléchargés depuis
        huggingface.co à CHACUN des 4 tirs** du module (~370 Mio), seul egress prouvé sur 4 906
        findings — dans un banc annoncé « loopback strict ». Un outil qui gate l'assist LLM et le
        backend mémoire sur l'egress ne peut pas laisser un module de recon sortir par défaut :
        l'exclusion portait sur l'INTENTION déclarée, pas sur l'egress OBSERVÉ.

        L'intention de ce test est CONSERVÉE — « le défaut ne bouge pas quand on ne demande rien » —
        et le byte-à-byte historique reste vérifié dès que l'opérateur AUTORISE l'egress
        (`test_default_argv_byte_identical_when_egress_allowed`)."""
        self.assertEqual(self._argv({}),
                         ["-u", "scan.test", "-silent", "-status-code", "-title",
                          "-json", "-no-color"])

    def test_default_argv_byte_identical_when_egress_allowed(self):
        """L'autre versant : autorisé, l'argv redevient EXACTEMENT l'historique, `-tech-detect`
        à sa position d'origine (index 5). Borner l'egress ne doit rien coûter à qui l'accepte."""
        self.assertEqual(self._argv({"_egress_allowed": True}),
                         ["-u", "scan.test", "-silent", "-status-code", "-title", "-tech-detect",
                          "-json", "-no-color"])

    def test_egress_flag_cannot_sneak_back_via_extra_args(self):
        """L'ALLOWLIST N'EST PAS LA PORTE D'EGRESS. `-tech-detect` y figure légitimement (il est sûr
        du point de vue option-smuggling) : le laisser passer par `extra_args` rouvrirait par la
        fenêtre ce qu'on vient de fermer par la porte."""
        self.assertNotIn("-tech-detect", self._argv({"extra_args": "-tech-detect"}))

    def test_threads_status_paths(self):
        argv = self._argv({"threads": 40, "status_codes": "200,301", "paths": "/,/admin"})
        self.assertEqual(argv[argv.index("-threads") + 1], "40")
        self.assertEqual(argv[argv.index("-mc") + 1], "200,301")
        self.assertEqual(argv[argv.index("-path") + 1], "/,/admin")

    def test_disallowed_extra_refused_zero_io(self):
        with _Patch(available=lambda *a, **k: True, tool=_boom):
            f = mods.get("recon.httpx").fire(Action("recon.httpx", "scan.test",
                                             params={"extra_args": ["-o", "/etc/x"]}))
        self.assertEqual(f[0].status, "skipped")
        self.assertIn("refusé", f[0].title.lower())


# =================================================================================================
class TestNativeSqlmapProbe(unittest.TestCase):
    """sqli.probe : corroboration sqlmap — opts level/risk/technique/dbms/delay ; défaut byte-identique."""

    def _sqlmap_argv(self, opts=None):
        cap = {}
        with _Patch(tool=lambda binary, docker_image=None, args=None, **k: cap.setdefault("args", args) or (0, "", "")):
            SqliProbe._run_sqlmap("http://good.test/?id=1", "id", "GET", 120, opts)
        return cap["args"]

    def test_default_argv_byte_identical(self):
        argv = self._sqlmap_argv()
        self.assertEqual(argv, ["-u", "http://good.test/?id=1", "-p", "id", "--batch", "--level", "1",
                                "--risk", "1", "--technique", "BE", "--flush-session", "--answers",
                                "quit=N", "--timeout", "10", "--retries", "1", "--disable-coloring"])

    def test_opts_level_risk_technique_dbms_delay(self):
        argv = self._sqlmap_argv({"level": "3", "risk": "2", "technique": "BEU",
                                  "dbms": "MySQL", "delay": "0.200"})
        self.assertEqual(argv[argv.index("--level") + 1], "3")
        self.assertEqual(argv[argv.index("--risk") + 1], "2")
        self.assertEqual(argv[argv.index("--technique") + 1], "BEU")
        self.assertEqual(argv[argv.index("--dbms") + 1], "MySQL")
        self.assertEqual(argv[argv.index("--delay") + 1], "0.200")

    def test_hostile_level_falls_back_to_default(self):
        argv = self._sqlmap_argv({"level": "-oJ"})              # valeur hostile -> repli défaut 1
        self.assertEqual(argv[argv.index("--level") + 1], "1")


# =================================================================================================
class TestSchemaServedForAllTools(unittest.TestCase):
    """(E) `forge modules --json` émet un params_schema NON VIDE pour ~tous les kinds-outils."""

    TOOL_KINDS = (
        "recon.subfinder", "recon.amass", "recon.dnsx", "recon.naabu", "recon.katana", "recon.gau",
        "recon.feroxbuster", "recon.whatweb", "recon.wafw00f", "web.nikto",
        "web.wpscan", "web.testssl", "xss.dalfox", "sqli.sqlmap",
        "recon.gobuster_dns", "fuzz.wfuzz", "web.zap_baseline",
        "recon.nmap", "web.nuclei", "recon.httpx", "recon.content", "sqli.probe", "origin.find",
    )

    def test_count_of_kinds_with_schema_exceeds_15(self):
        rows = _rows_json()
        with_schema = [k for k, r in rows.items() if r.get("params_schema")]
        self.assertGreater(len(with_schema), 15, f"seulement {len(with_schema)} kinds avec schéma")

    def test_each_tool_kind_carries_non_empty_schema_and_allowlist(self):
        rows = _rows_json()
        for k in self.TOOL_KINDS:
            self.assertIn(k, rows, f"{k} absent de modules --json")
            self.assertTrue(rows[k]["params_schema"], f"{k}: params_schema vide")
            names = {d["name"] for d in rows[k]["params_schema"]}
            self.assertIn("extra_args", names, f"{k}: pas de champ extra_args")
            self.assertTrue(rows[k]["flag_allowlist"], f"{k}: flag_allowlist vide")

    def test_no_output_or_proxy_flags_in_any_allowlist(self):
        # garde ANTI-RÉGRESSION : aucun drapeau d'écriture fichier / lecture config / proxy ne se glisse.
        # UNAMBIGUS : écriture fichier / lecture config / proxy exfil / RCE-exfil sqlmap. On EXCLUT
        # volontairement les flags CONTEXTE-DÉPENDANTS bénins selon l'outil (-w=whitelist gospider,
        # -r=robots gospider, -x=méthodes httpx) — ils ne sont dangereux que pour d'autres binaires.
        forbidden = {"-o", "-oN", "-oX", "-oA", "-oJ", "-oG", "-of", "--output", "--output-dir",
                     "-output", "--config", "-config", "--proxy", "-proxy", "--http-proxy",
                     "-http-proxy", "--replay-proxy", "--dump", "--dump-all", "--os-shell",
                     "--os-cmd", "--file-read", "--file-write", "--eval", "--tamper", "-sr", "-srd",
                     "--debug-log", "--load-cookies", "-oD"}
        rows = _rows_json()
        for k in self.TOOL_KINDS:
            allow = set(rows[k]["flag_allowlist"])
            leaked = allow & forbidden
            self.assertFalse(leaked, f"{k}: drapeaux dangereux dans l'allowlist: {leaked}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
