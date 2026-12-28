# SPDX-License-Identifier: AGPL-3.0-or-later
"""`nosql.probe` concluait HIGH sur une seule réponse différente : une requête perdue en pleine campagne
suffisait, sur une page dont le rejeu rendait six réponses identiques."""
import sys
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge.modules.injection_probes import NoSqlProbe               # noqa: E402
from forge.roe import Action                                        # noqa: E402

HOST = "http://app.test"


class NoSqlNeedsAStableDifference(unittest.TestCase):
    @staticmethod
    def _fire(answer):
        oracle, seen = NoSqlProbe(), []

        def fetch(url, **_kw):
            seen.append(url)
            return answer(urllib.parse.unquote(url), len(seen))

        oracle._fetch = fetch
        return oracle.fire(Action("nosql.probe", HOST + "/login?user=x",
                                  params={"param": "user", "in_scope": ["app.test"]}))[0].status

    def test_a_passing_disturbance_is_no_proof(self):
        refused = (200, "refusé")
        for hiccup in ((None, ""), (500, ""), (200, "page de maintenance")):
            self.assertEqual(self._fire(lambda _u, n, h=hiccup: h if n == 2 else refused), "tested", hiccup)

    def test_an_interpreted_operator_is_still_proven(self):
        self.assertEqual(self._fire(
            lambda u, _n: (200, "bienvenue" if "[$ne]" in u or "[$gt]" in u else "refusé")), "vulnerable")


if __name__ == "__main__":
    unittest.main()
