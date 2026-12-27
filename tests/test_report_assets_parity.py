# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les deux moteurs (Python et console Rust) rendent le MÊME rapport : leurs feuilles doivent rester
identiques, et le rapport doit rester autonome et sobre."""
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from forge import report_engagement as R  # noqa: E402

PY, RS = REPO / "forge" / "report_assets", REPO / "console" / "assets" / "report"


def _f(sev, title, status="tested", **k):
    return dict({"severity": sev, "title": title, "status": status, "target": "a.test"}, **k)


class TestReportAssets(unittest.TestCase):
    def test_shared_files_are_byte_identical(self):
        for name in ("rapport.css", "polices.css", "OFL-LibreFranklin.txt"):
            self.assertEqual((PY / name).read_bytes(), (RS / name).read_bytes(), name)

    def test_severity_wording_is_the_same_in_both_engines(self):
        rust = (REPO / "console" / "src" / "report_render" / "page.rs").read_text(encoding="utf-8")
        for sev, (cls, label, sens) in R.GRAVITES.items():
            self.assertIn(f'("{sev}", "{cls}", "{label}", "{sens}")', rust)

    def test_report_is_self_contained(self):
        html = R.build_html({"engagement": {"name": "x"}})
        self.assertNotRegex(html, r'(?:src|href)="(?!#)|url\((?!data:)')

    def test_no_decoration_comes_back(self):
        css = (PY / "rapport.css").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"border-radius:([^;}]+)", css)), {"0"})
        for banned in ("text-transform", "gradient", "box-shadow", "border-left"):
            self.assertNotIn(banned, css)


class TestReportContent(unittest.TestCase):
    def test_skipped_check_is_a_limit_not_a_finding(self):
        html = R.build_html({"findings": [_f("HIGH", "SSRF", "skipped", evidence="collecteur absent")]})
        self.assertIn("Aucun constat n&#39;a été retenu.", html)
        self.assertGreater(html.index("collecteur absent"), html.index("<h2>Limites de cet audit</h2>"))
        self.assertIn("Avis : réservé.", html)

    def test_partial_audit_never_gets_a_favourable_opinion(self):
        html = R.build_html({"runs": [{"run_id": "r", "status": "timeout"}]})
        self.assertIn("Avis : réservé.", html)
        self.assertNotIn("Avis : favorable", html)

    def test_no_run_no_opinion(self):
        self.assertIn("Avis : non rendu.", R.build_html({}))

    def test_docx_and_html_carry_the_same_text(self):
        """Le DOCX perdait les échanges de preuve et les raisons : même description, mêmes textes."""
        norm = R.normalize({"findings": [_f("HIGH", "IDOR", "vulnerable", evidence="preuve-1", fix="corr-1"),
                                         _f("INFO", "SQLi", "not_vulnerable", tool="sqli.probe")],
                            "runs": [{"run_id": "r", "status": "done"}]})
        docx, html = R._docx_document_xml(norm), R.build_html(norm)
        for t in ("preuve-1", "corr-1", "sqli.probe", "Ce qui a résisté", "C-01"):
            self.assertIn(t, html)
            self.assertIn(t, docx)

    def test_docx_survives_control_characters(self):
        from xml.dom import minidom
        xml = R._docx_document_xml(R.normalize({"findings": [_f("LOW", "x", evidence="a\x00b\x1b[0m")]}))
        minidom.parseString(xml.encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
