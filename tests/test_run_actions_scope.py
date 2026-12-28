# SPDX-License-Identifier: AGPL-3.0-or-later
"""`forge run --actions` pose le périmètre dans les actions, comme la campagne.

Le bloc ne vivait que dans `_prepare`. Une action de découverte tirée depuis un fichier écartait donc tout
ce qu'elle trouvait, et `access_control.idor` n'avait plus de contrôle de périmètre par URL.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forge.engine import Engine                                               # noqa: E402
from forge.modules._scopeguard import ScopeGuardMixin                         # noqa: E402
from forge.roe import Action, Scope                                           # noqa: E402


class TestRunInjectsTheScope(unittest.TestCase):
    def _run(self, action):
        eng = Engine(Scope({"mode": "grey", "in_scope": ["app.test"], "out_scope": ["old.app.test"]}))
        eng.run([action])                                        # non armé : DRY-RUN, aucune requête
        return action

    def test_discovery_and_derived_url_modules_receive_the_scope(self):
        for kind in ("recon.js_endpoints", "access_control.idor"):
            with self.subTest(kind=kind):
                params = self._run(Action(kind, "app.test")).params
                self.assertEqual((params.get("in_scope"), params.get("out_scope")),
                                 (["app.test"], ["old.app.test"]))

    def test_the_per_url_guard_is_enforced(self):
        enforce, scope = ScopeGuardMixin()._scope(self._run(Action("access_control.idor", "app.test")))
        self.assertTrue(enforce)
        self.assertFalse(scope.is_in_scope("https://tiers.test/x"))

    def test_other_modules_are_untouched(self):
        self.assertNotIn("in_scope", self._run(Action("xss.reflected", "app.test")).params)


if __name__ == "__main__":
    unittest.main()
