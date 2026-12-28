# SPDX-License-Identifier: AGPL-3.0-or-later
"""Applications dont la navigation n'existe qu'en JavaScript : routes lues dans les morceaux chargés à la
demande, chemins à partie variable, et proposition du navigateur gouverné.

Les extraits viennent de la sortie réelle de Vite et de webpack 5 sur une même petite application.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forge import techniques                                                  # noqa: E402
from forge.brain import HeuristicBrain                                        # noqa: E402
from forge.graph import EngagementGraph                                       # noqa: E402
from forge.modules import evasion, js_routes                                  # noqa: E402
from forge.modules.recon_surface import JsEndpoints                           # noqa: E402
from forge.roe import Action                                                  # noqa: E402

BASE = "https://app.test"
SHELL = ('<!doctype html><html><head><script type="module" crossorigin src="/assets/index-BV7.js"></script>'
         '</head><body><div id="app"></div></body></html>')
VITE = {
    "/assets/index-BV7.js": ('var c=[{path:`/users/:id`,c:()=>i(()=>import(`./users-DX7.js`),[])},'
                             '{path:`/orders`,c:()=>i(()=>import(`./orders-DgQ.js`),[])}];'),
    "/assets/users-DX7.js": ('import{t}from"./index-BV7.js";var e=`https://app.test`;async function n(n){let r=await '
                             'fetch(`/api/users/${n}/invoices?year=${new Date().getFullYear()}`),i=await '
                             'fetch(`/api/profile/`+n),a=await fetch(`${e}/api/audit/${n}`);'
                             '(await t(async()=>{let{default:t}=await import(`./deep-1BV.js`)},[]))}'),
    "/assets/deep-1BV.js": "var e=e=>fetch(`/api/search?q=`+encodeURIComponent(e)).then(e=>e.json());",
    "/assets/orders-DgQ.js": "var e=()=>fetch(`/api/orders?page=1&sort=date`).then(e=>e.json());",
}
WEBPACK = ('t.u=e=>"static/js/"+e+"."+{251:"c47aab5e",572:"103bca54"}[e]+".chunk.js",t.p="/";'
           'r.u=e=>"js/"+({12:"admin"}[e]||e)+"-"+{12:"ab12",13:"cd34"}[e]+".js"')


def _fire(files, html=SHELL, asked=None):
    def get(url, headers=None, timeout=20, maxlen=500000):
        path = url[len(BASE):] or "/"
        if asked is not None:
            asked.append(url)
        return (200, html, {}) if path == "/" else (200, files[path], {}) if path in files else (404, "", {})
    with mock.patch.object(JsEndpoints, "_http_get", staticmethod(get)):
        return JsEndpoints().fire(Action("recon.js_endpoints", BASE, params={"in_scope": ["app.test"]}))


def _endpoints(findings):
    return [f.target[len(BASE):] for f in findings
            if f.title.startswith(techniques.DISCOVERY_ENDPOINT_MARKER) and f.target != BASE]


class TestRoutes(unittest.TestCase):
    def test_variable_parts_become_a_value(self):
        self.assertEqual(js_routes.routes(VITE["/assets/users-DX7.js"]),
                         ["/api/audit/1", "/api/profile/1", "/api/users/1/invoices?year=1"])
        self.assertEqual(js_routes.routes('a.get("/v1/item/".concat(e));b("/x?a=&b=2")'), ["/v1/item/1", "/x?a=1&b=2"])

    def test_code_files_are_not_routes(self):
        self.assertEqual(js_routes.routes('"/assets/a.js" "/a.css" "//cdn.test/x" "/logo"'), ["/logo"])

    def test_webpack_chunk_names_are_rebuilt(self):
        self.assertEqual(js_routes.scripts(WEBPACK, BASE + "/static/js/main.js", BASE + "/"),
                         [f"{BASE}/static/js/251.c47aab5e.chunk.js", f"{BASE}/static/js/572.103bca54.chunk.js",
                          f"{BASE}/js/admin-ab12.js", f"{BASE}/js/13-cd34.js"])

    def test_hostile_input_never_raises(self):
        for text in (None, "", '"http://[.js"', '`${' * 2000, '"/' + "a" * 200000):
            js_routes.routes(text)
            js_routes.scripts(text, BASE, BASE)


class TestJsEndpointsFollowsChunks(unittest.TestCase):
    def test_routes_of_lazy_chunks_are_found(self):
        self.assertEqual(set(_endpoints(_fire(VITE))),
                         {"/api/users/1/invoices?year=1", "/api/profile/1", "/api/audit/1", "/api/search?q=1",
                          "/api/orders?page=1&sort=date", "/users/1", "/orders"})

    def test_routes_with_a_value_come_first(self):
        self.assertEqual(_endpoints(_fire(VITE))[-1], "/orders")

    def test_each_script_is_read_once_and_only_in_scope(self):
        asked: list = []
        files = dict(VITE)
        files["/assets/orders-DgQ.js"] += 'import("https://cdn.tiers.test/x.js")'
        _fire(files, asked=asked)
        self.assertEqual(len(asked), len(set(asked)))
        self.assertTrue(all(u.startswith(BASE) for u in asked))

    def test_the_chunk_budget_is_held_and_named(self):
        files = {"/assets/index-BV7.js": "".join(f'import("./c{i}.js");' for i in range(50))}
        asked: list = []
        out = _fire({**files, **{f"/assets/c{i}.js": '"/route"' for i in range(50)}}, asked=asked)
        self.assertEqual(len(asked), 2 + JsEndpoints.MAX_CHUNKS)
        self.assertIn("30 morceau(x) non lu(s)", out[0].evidence)

    def _marked(self, html):
        return any(techniques.DISCOVERY_SPA_MARKER in f.title for f in _fire(VITE, html=html))

    def test_a_page_without_links_is_named(self):
        self.assertTrue(self._marked(SHELL))
        self.assertFalse(self._marked(SHELL.replace("<body>", '<body><a href="/orders">o</a>')))


class TestBrowserIsProposed(unittest.TestCase):
    def _discover(self, findings):
        graph = EngagementGraph()
        graph.add_host("app.test", kind="url")
        for f in findings:
            f.target = "app.test"
            graph.add_finding(f)
        return [a for a in HeuristicBrain().propose(graph) if a.kind == "evasion.discover"]

    def test_only_for_a_script_built_navigation(self):
        spa = [f for f in _fire(VITE) if techniques.DISCOVERY_SPA_MARKER in f.title]
        self.assertEqual([a.params for a in self._discover(spa)], [{"render_only": True}])
        self.assertEqual(self._discover([]), [])

    def test_render_only_never_clicks_a_challenge(self):
        browser = mock.Mock(DEFAULT_TAB="forge")
        browser.health.return_value = True
        browser.content.return_value = (200, '<a href="/orders">o</a>')
        browser.capture_dump.return_value = (200, [])
        with mock.patch.object(evasion, "bc", browser), \
                mock.patch.object(evasion.EvasionDiscover, "_health_cached", lambda _s: True):
            out = evasion.EvasionDiscover().fire(Action("evasion.discover", "app.test", params={
                "in_scope": ["app.test"], "render_only": True}))
        browser.goto.assert_called_once()
        browser.vision_click_os.assert_not_called()
        self.assertIn("rendu seul", out[0].evidence)


if __name__ == "__main__":
    unittest.main()
