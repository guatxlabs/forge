# SPDX-License-Identifier: AGPL-3.0-or-later
"""Quatre défauts mesurés sur DVWA, campagne autonome avec exploration authentifiée.

- `rce.probe` rendait CRITICAL une page qui réaffiche son paramètre.
- Un lien `?phpids=on`, rejoué par les oracles, allumait le pare-feu de la cible pour tout le run.
- Un formulaire POST était testé en GET : sa branche vulnérable restait hors d'atteinte.
- `ssrf.xspa` prenait un changement d'état de la cible, en plein scan, pour des ports ouverts.
"""
import html
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import techniques                                        # noqa: E402
from forge.brain import AutoPentestBrain, HeuristicBrain            # noqa: E402
from forge.modules.crawl import changes_state                       # noqa: E402
from forge.modules.rce import RceProbe                              # noqa: E402
from forge.modules.ssrf import SsrfXspa                             # noqa: E402
from forge.roe import Action                                        # noqa: E402

URL = "http://app.test/page?name=x"
FORM = "http://app.test/exec/"


def _rce(answer):
    probe = RceProbe()
    probe._send = lambda action, payload, method: (action.target, 200, answer(payload))
    return probe.fire(Action("rce.probe", URL, params={"param": "name", "in_scope": ["app.test"]},
                             exploit=True))[0]


class RceNeedsExecution(unittest.TestCase):
    def test_a_page_that_echoes_its_parameter_is_not_an_rce(self):
        for name, answer in {
            "brut": lambda p: f"<pre>Hello {p}</pre>",
            "échappé": lambda p: html.escape(p),
            "espaces retirés": lambda p: p.replace(" ", ""),
        }.items():
            with self.subTest(name):
                self.assertEqual(_rce(answer).status, "tested")

    def test_an_executed_command_is_still_proven(self):
        def product(p):
            m = re.search(r"(\d+)\*(\d+)", p)
            return str(int(m[1]) * int(m[2])) if m else ""

        def echo_only(p):
            m = re.match(r"; echo (\w+)$", p)
            return m[1] if m else ""

        for answer in (product, echo_only):
            found = _rce(answer)
            self.assertEqual((found.status, found.severity), ("vulnerable", "CRITICAL"))


class ASwitchIsNotATarget(unittest.TestCase):
    def test_a_switch_is_recognised_by_its_value(self):
        for url in ("/s?phpids=on", "/s?a=1&debug=disable", "/s?waf=OFF#x"):
            self.assertTrue(techniques.flips_setting(url), url)
        for url in ("/s?q=onion", "/on", "/s?q=office", "/s?id=1"):
            self.assertFalse(techniques.flips_setting(url), url)

    def test_the_crawl_does_not_follow_it_and_the_brain_does_not_replay_it(self):
        url = "http://app.test/security.php?phpids=on"
        self.assertTrue(changes_state(url, "enable PHPIDS"))
        self.assertEqual(AutoPentestBrain()._endpoint_oracles(url), [])
        self.assertTrue(AutoPentestBrain()._endpoint_oracles("http://app.test/s.php?id=1"))


class PostForms(unittest.TestCase):
    @staticmethod
    def _chain(brain, target, method, fields):
        return brain()._chain_from_forms([{"target": target,
                                           "title": techniques.form_title(method, fields)}])

    def _methods(self, *args):
        return {a.params.get("method") for a in self._chain(*args) if a.kind == "cmdi.probe"}

    def test_the_auto_pentest_submits_a_post_form_as_post(self):
        fields = [("ip", "", True), ("Submit", "Submit", False)]
        self.assertEqual(self._methods(AutoPentestBrain, FORM, "POST", fields), {"POST"})
        self.assertEqual(self._methods(AutoPentestBrain, FORM, "GET", fields), {None})

    def test_an_ordinary_campaign_submits_no_post_form(self):
        self.assertNotIn("POST", self._methods(HeuristicBrain, FORM, "POST", [("ip", "", True)]))

    def test_a_form_that_announces_a_change_of_state_is_not_submitted(self):
        self.assertNotIn("POST", self._methods(
            AutoPentestBrain, "http://app.test/account/delete", "POST", [("id", "1", True)]))

    def test_a_form_that_sets_a_password_is_never_replayed(self):
        new = [("password_new", "", True), ("password_conf", "", True), ("Change", "Change", False)]
        login = [("username", "", True), ("password", "", True)]
        for method in ("GET", "POST"):
            kinds = [a.kind for a in self._chain(AutoPentestBrain, FORM, method, new)]
            self.assertEqual(kinds, ["csrf.state_change"])          # il lit la page, sans rien soumettre
            self.assertTrue(self._chain(AutoPentestBrain, FORM, method, login))


class XspaNeedsAStableTarget(unittest.TestCase):
    @staticmethod
    def _scan(answer):
        probe, seen = SsrfXspa(), []

        def inject(action, param, url, method, headers, timeout, **kw):
            seen.append(kw["port"])
            return 200, answer(kw["port"], len(seen))

        probe._inject = inject
        return probe.fire(Action("ssrf.xspa", "http://app.test/fi?page=a", params={
            "param": "page", "ports": [22, 80, 8080], "in_scope": ["app.test"]}))[0]

    def test_a_target_that_changes_during_the_scan_gives_no_verdict(self):
        found = self._scan(lambda _port, n: "avant" if n < 5 else "après")
        self.assertEqual(found.status, "skipped")
        self.assertIn("a changé pendant le scan", found.title)

    def test_an_open_port_is_still_proven(self):
        found = self._scan(lambda port, _n: "bannière" if port == 80 else "refus")
        self.assertEqual(found.status, "vulnerable")
        self.assertIn("[80]", found.evidence)


if __name__ == "__main__":
    unittest.main()
