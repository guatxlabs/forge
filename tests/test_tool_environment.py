"""Un outil externe ne reçoit pas les secrets que la console a confiés au moteur."""
import os
import sys
import unittest
from unittest import mock

from forge import runner


class TestToolEnvironment(unittest.TestCase):
    PRIVATE = {"FORGE_CONSOLE_TOKEN": "a", "FORGE_FIELD_KEY": "b", "FORGE_DB_URL": "c", "BURP_API_KEY": "d",
               "MSF_RPC_PASS": "e", "FORGE_CONSOLE_OPERATOR_HASH": "f"}
    KEPT = {"FORGE_RUN_MARKER": "m", "FORGE_ENGINE_SPAWN": "n", "UN_REGLAGE_D_OUTIL": "o"}

    def _child_env(self, env=None):
        code = "import os; print('\\n'.join(sorted(os.environ)))"
        rc, out, err = runner.tool(sys.executable, args=["-c", code], timeout=30, env=env)
        self.assertEqual(rc, 0, err)
        return set(out.split())

    def test_les_secrets_restent_dans_le_moteur(self):
        with mock.patch.dict(os.environ, {**self.PRIVATE, **self.KEPT}):
            for env in (None, dict(os.environ)):
                seen = self._child_env(env)
                self.assertEqual(seen & set(self.PRIVATE), set())
                self.assertLessEqual(set(self.KEPT) | {"PATH"}, seen)


if __name__ == "__main__":
    unittest.main()
