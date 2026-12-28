# SPDX-License-Identifier: AGPL-3.0-or-later
"""GARDE-FOU du refactor de dédup (base Oracle + registre unique techniques.py).

Ce fichier est la PREUVE que le refactor n'a RIEN changé d'observable :
  (a) le MÊME ensemble de kinds reste enregistré (pinné littéralement + snapshot JSON figé) ;
  (b) l'ensemble QUALIFYING du planner == l'ancien (pinné littéralement) + DEFAULT_CHECKLIST ;
  (c) schema.DEFAULT_FIXES == snapshot pré-refactor pour CHAQUE clé (rien n'a dérivé) ;
  (d) chaque oracle émet un Finding équivalent au snapshot pré-refactor (réseau mocké — zéro I/O) ;
  (e) anti-drift : le mitre/cwe déclaré par chaque module == la table techniques.py (source unique) ;
  (f) le câblage HTTP partagé Oracle._http renvoie la forme exacte attendue par chaque `_fetch`
      (les autres tests monkeypatchent `_fetch` et ne couvriraient pas une régression de `_http`).

Les snapshots (`tests/_snapshots/*.json`) ont été CAPTURÉS sur le code PRÉ-refactor : ce sont eux
l'oracle de non-régression, pas la table (comparaison non circulaire).

⚠️ MODIFICATION DÉLIBÉRÉE DU SNAPSHOT (2026-08-08) — et il faut la justifier, puisque tout l'intérêt
d'un snapshot est de RÉSISTER au changement. Cinq entrées (`auth_skip`, `cors_skip`, `idor_skip`,
`ssrf_skip`, `idor_write_failclosed`) passent de `status='tested'` à `status='skipped'`. Ce ne sont pas des verdicts
négatifs : ce sont des `Oracle.skip()` — « config manquante », « capacité non autorisée » — pour
lesquels AUCUN octet n'a été émis. Elles affirmaient « j'ai vérifié, rien trouvé » sur des tests qui
n'ont jamais eu lieu (1 750 findings de cette forme sur une campagne réelle).

Le snapshot avait donc figé un DÉFAUT, et un snapshot fidèle à un défaut le perpétue. Les quatre entrées
`*_negative` restent `tested` : celles-là ont bel et bien tiré et n'ont rien trouvé — c'est la
distinction que ce fichier doit continuer à garder.
"""
import email.message
import io
import json
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge import schema, planner, purple, techniques           # noqa: E402
from forge import modules as mods                                # noqa: E402
from forge.roe import Action                                     # noqa: E402
from forge.modules.oracle import Oracle                          # noqa: E402
from forge.modules.ssrf import SsrfCallback                      # noqa: E402
from forge.modules.auth import AuthTakeover                      # noqa: E402
from forge.modules.cors import CorsCredentials                   # noqa: E402
from forge.modules.access_control import IdorDifferential        # noqa: E402

SNAP = Path(__file__).resolve().parent / "_snapshots"


def _snap(name):
    return json.loads((SNAP / name).read_text(encoding="utf-8"))


def _strip(d):
    d = dict(d)
    d.pop("ts", None)                        # seul champ volatile (horodatage)
    return d


def _patch(cls, fn):
    """Remplace cls._fetch par fn (staticmethod) et restaure PROPREMENT (delattr si hérité).

    `cls.__dict__` : le DESCRIPTEUR staticmethod. `cls._fetch` le déréférencerait en fonction NUE
    (et le plus souvent HÉRITÉE de la base) : la reposer laisserait sur `cls` une fonction nue —
    donc une méthode d'INSTANCE, qui reçoit `self` en 1er positionnel et décale tout le seam. On
    restaure le descripteur, ou on RETIRE l'override quand l'attribut était hérité."""
    had = "_fetch" in cls.__dict__
    orig = cls.__dict__.get("_fetch")
    cls._fetch = staticmethod(fn)

    def restore():
        if had:
            cls._fetch = orig
        else:
            del cls._fetch
    return restore


# Ensemble de kinds attendu — pinné LITTÉRALEMENT. Additif : les 5 modules PASSIFS de cartographie
# de surface (recon_surface.py) + les 3 modules ACTIFS de reachability (recon_active.py) sont des
# kinds LIVRÉS au même titre que recon.httpx/recon.nmap.
EXPECTED_KINDS = {
    # NOUVEAU MODULE 2026-09-04 — oracle FILE UPLOAD a preuve benigne (CWE-434). Comble la
    # seule classe a haut rendement (50 % de marche) qui n'avait aucun module dans le moteur.
    "upload.unrestricted",
    # NOUVEAU MODULE — oracle d'ARMEMENT d'un credential EXPOSE (CWE-798). Comble un trou de
    # NATURE, pas de classe : `recon.secrets` TROUVE un secret et le REDACTE, et AUCUN module ne
    # prouvait qu'il FONCTIONNE. C'est la frontiere exacte entre « information disclosure seule »
    # (refusee) et « hard-coded credentials » (acceptee). Preuve par CONJONCTION : l'anonyme est
    # refuse, le materiel franchit, un materiel ALTERE est refuse — aucune des trois ne suffit.
    # GET/HEAD seuls, 3 requetes au plus, valeur jamais journalisee.
    "creds.verify",
    # 2026-09-09 : module de SURFACE (lecture du JS de meme origine) qui porte la classe
    # "cspt". Categorie recon, proof_required=False — il LIT, il ne prouve rien ; la
    # preuve reste l'affaire d'un oracle, encore a construire pour cette classe.
    "recon.client_sinks",
    # 2026-09-09 : ORACLE A PREUVE du CSPT. Le module de surface ci-dessus produit des
    # candidats ; celui-ci PROUVE, par differentiel de profondeur de chemin (meme canari
    # avec et sans "../", comparaison des chemins REELLEMENT emis par le navigateur).
    "cspt.redirect",
    # 2026-09-09 (2e passe) : famille des DIFFERENTIELS D'INTERPRETATION — theme dominant
    # du Top 10 des techniques web 2025 de PortSwigger (normalisation Unicode 4e, Parser
    # Differentials 10e). Preuve par CONJONCTION a trois points : temoin reflete, ASCII
    # filtre, confusable qui passe ET revient normalise. Aucune des trois ne suffit seule.
    "parserdiff.unicode",
    # 2026-09-09 (2e passe) : « ORM Leaking More Than You Joined For » (Alex Brown), 2e du
    # Top 10 PortSwigger 2025, presente comme remplacant la SQLi a mesure que les bases
    # murissent. Rattache a la classe `access_control` : une fuite par filtre EST une
    # lecture non autorisee, et une classe neuve la sortirait du plancher anti-famine.
    "ormleak.filter",
    # 2026-09-09 (3e passe) : « Novel SSRF Technique Involving HTTP Redirect Loops »
    # (Shubham Shah), 3e du Top 10 PortSwigger 2025. Premiere fois qu'une lecture de veille
    # nous fait RECUPERER une classe abandonnee : notre doctrine range le blind SSRF parmi
    # les non-qualifiantes, et cette technique le rend visible, donc payable.
    "ssrf.redirect_loop",
    # 2026-09-09 (5e passe) — deux trous mesures contre 10 articles de veille.
    # MASS ASSIGNMENT : aucun fichier de tout l'arsenal ne le nommait, alors que la
    # litterature API le cite comme voie DIRECTE vers la prise de compte. La valeur
    # injectee est un CANARI inerte : prouver que `role` est assignable n'exige pas
    # d'ecrire `admin`. Champs de propriete (userId, ownerId) JAMAIS sondes.
    "massassign.params",
    # INVARIANTS METIER : `business_logic.scan` ne portait que 3 verifications de commerce
    # en ligne redigees en TEXTE LIBRE, qui ne testaient rien. Celui-ci DERIVE les
    # invariants de l'objet observe (negatif, borne entre champs, somme) et les viole
    # avec des valeurs que le serveur DOIT rejeter — jamais une declaration valide
    # mais mensongere.
    "business_logic.invariants",
    # 2026-09-09 (6e passe) — BASE posee en avance du besoin, et assumee comme telle :
    # les perimetres exposant un actif IA restent rares aujourd'hui. Oracle d'INJECTION DE PROMPT,
    # PAS de jailbreak : les canaris sont des chaines inertes, aucun contenu nuisible
    # n'est demande — un test l'epingle explicitement.
    "llm.prompt_injection",
    "access_control.idor", "auth.takeover", "burp.scan", "cors.credentials", "demo.fingerprint",
    "evasion.idor_intercept", "evasion.turnstile", "evasion.xhr", "evasion.discover",
    "msf.module", "origin.find",
    "recon.httpx", "recon.nmap", "ssrf.callback", "web.nuclei",
    "recon.subdomains", "recon.dns", "recon.js_endpoints", "recon.urls", "recon.tech",
    "recon.content", "recon.secrets", "recon.waf",
    # AJOUT NOMMÉ (défaut « GraphQL 0/6 ») — décrit la surface INJECTABLE d'une API GraphQL. Ce pin
    # est un verrou volontaire : aucun module n'apparaît sans qu'on l'écrive ici. Une API GraphQL n'a
    # ni query-string ni formulaire, son point d'injection est un argument DANS la chaîne `query` :
    # sans ce producteur, toute une famille d'applications reste hors d'atteinte des oracles.
    "recon.graphql",
    # AJOUT NOMMÉ (mur « DVWA piste B 0/9 ») — lit les FORMULAIRES d'une page découverte.
    # Un crawler découvre des chemins, pas des paramètres : sans lui, les oracles à injection
    # restent sans cible sur toute application à formulaires.
    "recon.forms",
    # AJOUT NOMMÉ — exploration de lien en lien avec la session gouvernée : les crawlers externes sont
    # anonymes et ne voient que la page de connexion d'une application fermée.
    "recon.crawl",
    # oracles d'injection server-side à preuve bénigne (injection.py)
    "ssti.eval", "path.traversal", "sqli.probe",
    # 2026-09-23 : CANAL AUXILIAIRE par forme de reponse (famille XS-Leak / length-leak du Top 10 web
    # 2025). Prouve un ORACLE D'EXISTENCE sur l'etat d'un tiers (statut/ETag/longueur distinguent
    # present d'absent), read-only. Classe propre `side_channel` HORS DEFAULT_CHECKLIST (comme llm) :
    # qualifiante mais pas exigee sur toute cible par coverage_gaps().
    "sidechannel.shape",
    # 2026-09-23 : « Successful Errors » (Gareth Heyes), 1re du Top 10 des techniques web 2025 de
    # PortSwigger — le seul rang du Top 10 qui restait sans module. Complement de `ssti.eval` : quand
    # le produit evalue N'EST PAS reflechi (SSTI aveugle), une division par zero fait fuiter la preuve
    # d'evaluation par le CANAL D'ERREUR. Preuve par conjonction (erreur arithmetique test-only vs
    # controle inerte + temoin), meme classe RCE que ssti.eval -> aucune nouvelle entree de checklist.
    "ssti.errors",
    # oracles client-side / flux de requête à preuve minimale (clientflow.py)
    "xss.reflected", "redirect.open", "csrf.state_change",
    # oracle d'EXÉCUTION XSS confirmée par le navigateur gouverné (xssexec.py) — complément de
    # xss.reflected/xss.stored : eux prouvent le REFLET exécutable, lui prouve que ça a TOURNÉ.
    "xss.execution",
    # oracles token/API à preuve compte-opérateur (tokenapi.py)
    "jwt.weakness", "graphql.access",
    # LOT SCALE — nouvelles classes de vuln, chacune self-describing (une entrée technique + un module)
    "access_control.privesc",                                     # PrivEsc vertical (access_control.py)
    "xxe.probe",                                                  # XXE à preuve bénigne (xxe.py)
    "rfi.probe",                                                  # RFI marqueur bénin (rfi.py)
    "ssrf.xspa",                                                  # XSPA port-scan différentiel (ssrf.py)
    "xss.stored",                                                 # Stored/DOM XSS via browser (clientflow.py)
    "rce.probe",                                                  # RCE gouvernée pentest-only (rce.py)
    "business_logic.scan",                                        # scaffold logique métier pentest-only (business_logic.py)
    # LOT INJECTION/PROTOCOLE — injections server-side à preuve bénigne (injection_probes.py)
    "nosql.probe",                                                # NoSQLi différentiel d'opérateur ($ne/$gt/$regex)
    "lucene.probe",                                               # SearchInjection Lucene/ES (rupture de syntaxe)
    "cmdi.probe",                                                 # CommandInjection benign (echo/arith, distinct de rce.probe)
    "prototype_pollution.probe",                                  # PrototypePollution (marqueur proto réfléchi)
    # LOT INJECTION/PROTOCOLE — attaques flux/protocole HTTP à preuve bénigne (httpflow.py)
    "request_smuggling.probe",                                    # RequestSmuggling CL.TE/TE.CL (timing différentiel)
    "cache_poisoning.probe",                                      # CachePoisoning (en-tête non clé réfléchi cacheable)
    "header_injection.probe",                                     # HeaderInjection/HostHeader (CRLF + host poisoning)
    # LOT AUTH-FLOW / RACE — flux d'authentification & concurrence à preuve compte/flux-opérateur
    "race.condition",                                             # Race/TOCTOU rafale bornée compte-opérateur (race.py)
    "oauth.flow",                                                 # faiblesses de flux OAuth/OIDC redirect_uri/state/PKCE (oauth.py)
    # LOT RECON/EXPOSURE/TAKEOVER — recon/exposition/takeover natifs à preuve minimale & bénigne
    "subdomain.takeover",                                         # CNAME pendant vers service tiers non réclamé (takeover.py)
    "framework.exposure",                                         # Spring Actuator/Next.js/Laravel exposés (exposure.py)
    "ssrf.cloud_metadata",                                        # SSRF métadonnées cloud AWS/GCP/Azure IMDS (ssrf.py)
    # LOT PENTEST-ONLY (réseau/mobile) — classes adossées aux connecteurs (pentest.py), ZÉRO exploit natif
    "network.smb",                                                # SMB/EternalBlue via msf.module (exploit, gaté)
    "network.ftp",                                                # FTP anonyme/énum via nmap NSE / msf.module
    "network.ssh",                                                # test d'auth SSH via msf.module / nmap NSE (exploit, gaté)
    "mobile.apk",                                                 # analyse APK/IAP via MobSF/apktool (externe documenté)
    # LOT MIGRATION-SUPERSET — outils OSS PRÉ-WRAPPÉS via ToolSpec (toolcatalog.py), self-registering, dégradent si absent
    "recon.subfinder", "recon.amass", "recon.dnsx", "recon.naabu",    # découverte de surface (subdomains/DNS/ports)
    "recon.katana", "recon.gau", "recon.feroxbuster",  # crawl / URLs d'archive / content discovery
    "recon.whatweb", "recon.wafw00f",                            # fingerprint techno / détection WAF
    "web.nikto", "web.wpscan", "web.testssl",                    # scanners serveur web / WordPress / TLS (reported_by_tool)
    "xss.dalfox",                                                # scanner XSS (access, reported_by_tool)
    "sqli.sqlmap",                                               # exploitation SQLi (exploit, gatée par le plancher opt-in)
    # INTÉGRATIONS EXTERNES SUPPLÉMENTAIRES (recon/scan/OSINT, non-destructif/non-exploit, proof-oriented)
    "recon.gobuster_dns",                                        # énumération DNS de sous-domaines (complète feroxbuster)
    "fuzz.wfuzz",                                                # fuzzing de contenu/paramètres web
    "web.zap_baseline",                                          # scan web BASELINE PASSIF OWASP ZAP (aucune attaque active)
    # SONDES RÉSEAU GOUVERNÉES (HTTP/DNS) — non-exploit/non-destructif, UI-configurables (params_schema)
    "recon.curl",                                                # sonde HTTP bénigne (réponse -> STDOUT, aucun exfil/upload/proxy)
    "recon.dig",                                                 # lookup DNS PASSIF (+short ; -f/-k fichiers refusés)
    # AUDIT DE DURCISSEMENT — en-têtes HTTP de sécurité + cookies (security_headers.py), INFO/LOW tested
    "web.security_headers",                                      # CSP/X-Frame-Options/nosniff/Referrer/HSTS/Permissions-Policy/cookies
}
# Ensemble QUALIFYING attendu — pinné LITTÉRALEMENT (ancien planner.QUALIFYING codé en dur).
# RÉVISION LOCALE 2026-09-04 : ajout délibéré de "lfi" et "xss". Ce n'est PAS une dérive de
# taxonomie que ce test doit attraper, c'est la correction d'un biais d'allocation MESURÉ.
# Sur 2 077 rapports de hacktivité réelle, le path traversal est la classe la mieux acceptée du
# marché (70 %) et le XSS la deuxième (57-65 %) — or les deux étaient NON qualifiantes et ABSENTES
# de la checklist. Conséquence : `coverage_gaps()` ne pouvait structurellement jamais signaler
# « jamais tenté » sur elles, et une campagne pouvait déclarer la surface couverte sans les avoir
# effleurées. C'est exactement le biais constaté sur 501 findings réels (33 % d'Information
# Disclosure, classe à 25 % de marché ; zéro finding de traversal).
EXPECTED_QUALIFYING = {
    "idor", "bola", "access_control", "auth", "auth_bypass", "ato",
    "rce", "sqli", "ssrf", "business_logic", "biz", "privesc",
    "lfi", "xss",
    # 2e passe 2026-09-04 : "file_upload" arrive AVEC son module (upload.unrestricted). Classe
    # mesuree a 50 % d'acceptation — la seule des cinq mieux payees qui n'avait aucun oracle.
    "file_upload",
    # 3e passe 2026-09-09 : "cspt" (Client-Side Path Traversal) arrive AVEC son module
    # (recon.client_sinks). Meme defaut structurel que lfi et xss avant le 2026-09-04 :
    # « client-side path traversal » rendait ZERO fichier dans tout le toolkit et ZERO module
    # ici, alors que la technique est acceptee en bug bounty (Facebook, GitLab ; whitepaper
    # CSPT2CSRF de Doyensec sur Mattermost et Rocket.Chat). Sans classe qualifiante declaree,
    # le plancher anti-famine du planner ne la protege pas et coverage_gaps() reste aveugle.
    "cspt",
    # 4e passe 2026-09-09 : classe de la famille des differentiels d'interpretation.
    "parser_diff",
    # 6e passe : qualifiante, mais ABSENTE de la checklist (1 cible sur 72 a de l'IA).
    "llm",
    # 7e passe : "credentials" arrive AVEC son module (creds.verify). Le defaut comble ici n'est
    # PAS une classe oubliee — c'est un maillon oublie. Les 22 classes decrivaient ce qu'on
    # CHERCHE ; aucune ne decrivait ce qu'on PROUVE une fois la position acquise.
    # Qualifiante (donc protegee par le plancher anti-famine) ET inscrite dans la checklist, pour
    # que coverage_gaps() puisse dire « des secrets trouves ici n'ont jamais ete armes ».
    "credentials",
}
# ORDRE = taux d'acceptation MESURÉ, décroissant (cf. techniques_data.DEFAULT_CHECKLIST).
# Les entrées à partir de "cspt" n'ont PAS de taux mesuré : elles sont rangées sous les huit
# classes chiffrées, délibérément. Leur donner un rang plus haut reviendrait à leur inventer un
# rendement — l'inverse exact de ce que cet ordre est censé encoder.
EXPECTED_CHECKLIST = ["lfi", "xss", "access_control", "business_logic", "file_upload",
                      "sqli", "ssrf", "auth", "cspt", "credentials", "parser_diff", "ato", "rce"]


class TestModuleKindSetUnchanged(unittest.TestCase):
    def test_kind_set_matches_literal_pin(self):
        self.assertEqual(set(mods.kinds()), EXPECTED_KINDS)

    def test_idor_lives_in_access_control_not_web(self):
        # access_control.idor a bien été SORTI de web.py vers access_control.py
        import forge.modules.web as webmod
        import forge.modules.access_control as acmod
        self.assertFalse(hasattr(webmod, "IdorDifferential"))     # plus dans web.py
        self.assertTrue(hasattr(acmod, "IdorDifferential"))       # dans access_control.py
        self.assertIs(mods.get("access_control.idor").__class__, acmod.IdorDifferential)
        # web.py n'enregistre plus QUE web.nuclei
        web_kinds = [k for k, c in mods.REGISTRY.items() if c.__module__ == webmod.__name__]
        self.assertEqual(web_kinds, ["web.nuclei"])

    def test_oracles_build_on_base(self):
        for k in ("access_control.idor", "ssrf.callback", "auth.takeover", "cors.credentials"):
            self.assertIsInstance(mods.get(k), Oracle, f"{k} devrait hériter d'Oracle")


class TestPlannerQualifyingUnchanged(unittest.TestCase):
    def test_qualifying_equals_literal_pin(self):
        self.assertEqual(set(planner.QUALIFYING), EXPECTED_QUALIFYING)

    def test_qualifying_derived_from_table(self):
        self.assertEqual(set(planner.QUALIFYING), techniques.qualifying_classes())

    def test_checklist_unchanged(self):
        self.assertEqual(planner.DEFAULT_CHECKLIST, EXPECTED_CHECKLIST)


class TestSchemaRemediationUnchanged(unittest.TestCase):
    def test_default_fixes_equals_pre_refactor_snapshot(self):
        # (c) — pour CHAQUE clé connue, la remédiation est identique au pré-refactor.
        before = _snap("default_fixes.json")
        self.assertEqual(schema.DEFAULT_FIXES, before)
        self.assertEqual(set(schema.DEFAULT_FIXES), set(before))
        for k in before:
            self.assertEqual(schema.DEFAULT_FIXES[k], before[k], f"remédiation dérivée pour {k}")

    def test_default_fix_for_stable_for_every_known_key(self):
        # default_fix_for(cwe=clé) renvoie exactement la remédiation de la table pour chaque clé.
        for k, v in _snap("default_fixes.json").items():
            self.assertEqual(schema.default_fix_for(cwe=k), v, f"default_fix_for({k})")


class TestPurpleMitreUnchanged(unittest.TestCase):
    def test_mitre_by_kind_equals_snapshot(self):
        self.assertEqual(purple.DEFAULT_MITRE_BY_KIND, _snap("mitre_by_kind.json"))


class TestNoTaxonomyDrift(unittest.TestCase):
    """(e) — chaque module déclare EXACTEMENT le mitre/cwe de la table unique (aucune dérive possible)."""

    def test_module_mitre_matches_table(self):
        for key, t in techniques.TECHNIQUES.items():
            if "." not in key:                          # seuls les KINDS de module (clé pointée)
                continue
            self.assertEqual(mods.get(key).mitre, t.mitre, f"mitre dérive pour {key}")

    def test_oracle_cwe_matches_table(self):
        for k in ("access_control.idor", "ssrf.callback", "auth.takeover", "cors.credentials"):
            self.assertEqual(mods.get(k).cwe, techniques.cwe_for(k), f"cwe dérive pour {k}")


class TestBrainClsExploitDerivedFromTable(unittest.TestCase):
    """Le cerveau dérive cls/exploit de la table — pins littéraux du comportement historique."""

    EXPECT = {
        "access_control.idor": ("access_control", True),
        "ssrf.callback": ("ssrf", True),
        "auth.takeover": ("auth", True),
        "cors.credentials": ("access_control", True),
        "web.nuclei": ("", False), "recon.httpx": ("", False),
        "origin.find": ("", False), "recon.nmap": ("", False),
    }

    def test_action_class_and_exploit(self):
        for kind, (cls, exp) in self.EXPECT.items():
            self.assertEqual(techniques.action_class(kind), cls, kind)
            self.assertEqual(techniques.action_exploit(kind), exp, kind)

    def test_brain_proposes_expected_cls_exploit(self):
        from forge.brain import HeuristicBrain
        from forge.schema import Target
        acts = {a.kind: a for a in HeuristicBrain().propose([Target("app.test", kind="app")])}
        # cors.credentials est classé 'access_control' (plancher planner) et exploit=True
        self.assertEqual(acts["cors.credentials"].cls, "access_control")
        self.assertTrue(acts["cors.credentials"].exploit)
        self.assertEqual(acts["ssrf.callback"].cls, "ssrf")
        self.assertEqual(acts["access_control.idor"].cls, "access_control")
        # recon.httpx : pas d'override -> Action dérive le suffixe 'httpx', non-exploit
        self.assertEqual(acts["recon.httpx"].cls, "httpx")
        self.assertFalse(acts["recon.httpx"].exploit)


class TestOracleFindingsMatchSnapshot(unittest.TestCase):
    """(d) — chaque oracle émet un Finding équivalent au pré-refactor (réseau mocké)."""

    def _cases(self):
        cases = {}
        tok = SsrfCallback._token("https://app.test/fetch", "url")
        base = {"param": "url", "callback_base": "http://cb.test", "callback_check_url": "http://cb.test/seen"}
        r = _patch(SsrfCallback, lambda url, headers=None, timeout=15, method="GET", data=None:
                   (200, f"seen {tok}") if "cb.test/seen" in url else (200, "ok"))
        cases["ssrf_proof"] = _strip(SsrfCallback().fire(Action("ssrf.callback", "https://app.test/fetch", params=base))[0].to_dict()); r()
        r = _patch(SsrfCallback, lambda url, headers=None, timeout=15, method="GET", data=None:
                   (200, "no cb") if "cb.test/seen" in url else (200, "ok"))
        cases["ssrf_negative"] = _strip(SsrfCallback().fire(Action("ssrf.callback", "https://app.test/fetch", params=base))[0].to_dict()); r()
        cases["ssrf_skip"] = _strip(SsrfCallback().fire(Action("ssrf.callback", "https://app.test", params={"param": "url"}))[0].to_dict())

        r = _patch(AuthTakeover, lambda url, headers=None, timeout=15, method="GET", data=None:
                   (200, '{"email":"victim@corp.test","id":777}', {}))
        cases["auth_proof"] = _strip(AuthTakeover().fire(Action("auth.takeover", "https://app.test", params={
            "whoami_url": "https://app.test/me", "victim_marker": "victim@corp.test",
            "attacker_marker": "attacker@corp.test", "attacker_session_headers": {"Cookie": "s=forged"}}))[0].to_dict()); r()
        r = _patch(AuthTakeover, lambda url, headers=None, timeout=15, method="GET", data=None:
                   (200, '{"email":"attacker@corp.test"}', {}))
        cases["auth_negative"] = _strip(AuthTakeover().fire(Action("auth.takeover", "https://app.test", params={
            "whoami_url": "https://app.test/me", "victim_marker": "victim@corp.test",
            "attacker_marker": "attacker@corp.test"}))[0].to_dict()); r()
        cases["auth_skip"] = _strip(AuthTakeover().fire(Action("auth.takeover", "https://app.test", params={}))[0].to_dict())

        r = _patch(CorsCredentials, lambda url, headers=None, timeout=15:
                   (200, '{"balance":42}', {"access-control-allow-origin": "https://attacker.example",
                                            "access-control-allow-credentials": "true"}))
        cases["cors_high"] = _strip(CorsCredentials().fire(Action("cors.credentials", "https://api.app.test/account",
                                    params={"attacker_origin": "https://attacker.example"}))[0].to_dict()); r()
        r = _patch(CorsCredentials, lambda url, headers=None, timeout=15:
                   (200, '{"email":"victim@corp.test"}', {"access-control-allow-origin": "https://attacker.example",
                                                          "access-control-allow-credentials": "true"}))
        cases["cors_critical"] = _strip(CorsCredentials().fire(Action("cors.credentials", "https://api.app.test/account",
                                        params={"attacker_origin": "https://attacker.example",
                                                "session_marker": "victim@corp.test", "auth_headers": {"Cookie": "s=victim"}}))[0].to_dict()); r()
        r = _patch(CorsCredentials, lambda url, headers=None, timeout=15:
                   (200, "{}", {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}))
        cases["cors_negative"] = _strip(CorsCredentials().fire(Action("cors.credentials", "https://api.app.test/account",
                                        params={"attacker_origin": "https://attacker.example"}))[0].to_dict()); r()
        cases["cors_skip"] = _strip(CorsCredentials().fire(Action("cors.credentials", "https://api.app.test/account", params={}))[0].to_dict())

        A = {"headers": {"Cookie": "a"}}
        B = {"headers": {"Cookie": "b"}}

        def idor_read(url, headers, timeout=15, method="GET", body=None):
            return (200, '{"owner":"A","data":"secret"}', "application/json") if headers.get("Cookie") in ("a", "b") else (403, "", "")
        r = _patch(IdorDifferential, idor_read)
        cases["idor_read_proof"] = _strip(IdorDifferential().fire(Action("access_control.idor", "https://app.test",
                                          params={"accounts": [A, B], "urls": ["https://app.test/orders/1"]}))[0].to_dict()); r()

        def idor_neg(url, headers, timeout=15, method="GET", body=None):
            if headers.get("Cookie") == "a":
                return (200, "X" * 600, "application/json")
            return (403, "", "")
        r = _patch(IdorDifferential, idor_neg)
        cases["idor_read_negative"] = _strip(IdorDifferential().fire(Action("access_control.idor", "https://app.test",
                                             params={"accounts": [A, B], "urls": ["https://app.test/orders/1"]}))[0].to_dict()); r()

        state = {"n": 0}

        def idor_write(url, headers, timeout=15, method="GET", body=None):
            if method == "GET":
                return (200, f'{{"v":{state["n"]}}}', "application/json")
            state["n"] += 1
            return (200, "", "application/json")
        r = _patch(IdorDifferential, idor_write)
        act = Action("access_control.idor", "https://app.test",
                     params={"accounts": [A, B], "urls": ["https://app.test/orders/1"], "method": "PATCH"})
        act.destructive = True
        cases["idor_write_proof"] = _strip(IdorDifferential().fire(act)[0].to_dict()); r()
        cases["idor_skip"] = _strip(IdorDifferential().fire(Action("access_control.idor", "https://app.test",
                                    params={"accounts": [{"headers": {}}], "urls": []}))[0].to_dict())
        cases["idor_write_failclosed"] = _strip(IdorDifferential().fire(Action("access_control.idor", "https://app.test",
                                                params={"accounts": [A, B], "urls": ["https://app.test/o/1"], "method": "PUT"}))[0].to_dict())
        return cases

    def test_every_oracle_finding_matches_snapshot(self):
        # Le snapshot golden a été CAPTURÉ pré-rédaction-centrale (A1). Depuis, `Finding.to_dict()` passe
        # TOUT champ texte par la surface unique `redact.redact_secrets` (chokepoint anti-fuite vers le
        # ledger SIGNÉ). Le seul écart INTENTIONNEL entre le golden et la sortie actuelle est donc
        # exactement cette rédaction : on compare `after` au golden RÉDIGÉ par la MÊME fonction. Ce test
        # devient ainsi une PREUVE que la rédaction centrale est le SEUL delta observable (toute autre
        # dérive — titre/sévérité/cwe/fix… — ferait échouer la comparaison).
        from forge.report_engagement import redact_finding
        before = {name: redact_finding(f) for name, f in _snap("oracle_findings.json").items()}
        after = self._cases()
        self.assertEqual(set(after), set(before))
        for name in sorted(before):
            self.assertEqual(after[name], before[name], f"Finding '{name}' a changé (régression observable)")


# --- (f) garde du câblage HTTP partagé Oracle._http (seam non couvert par les autres tests) ---
def _mkheaders(d):
    m = email.message.Message()
    for k, v in d.items():
        m[k] = v
    return m


class _FakeResp:
    def __init__(self, status, body, headers):
        self.status = status
        self._body = body.encode("utf-8")
        self.headers = _mkheaders(headers)

    def read(self, n=-1):
        return self._body[:n] if (n is not None and n >= 0) else self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestSharedHttpWiring(unittest.TestCase):
    """Oracle._http + chaque `_fetch` réel : forme du tuple exacte sur succès / HTTPError / transport."""

    def _with_urlopen(self, fn):
        # le câblage HTTP des oracles ouvre le réseau via `Oracle._raw_open` (opener no-follow), PAS
        # via `urllib.request.urlopen` -> on monkeypatch ce seam (une 3xx serait sinon suivie à l'aveugle).
        # `__dict__` : le DESCRIPTEUR staticmethod (l'accès attribut le déréférencerait en fonction
        # nue, et la reposer en ferait une méthode d'INSTANCE -> tout le seam décale d'un argument).
        orig = Oracle.__dict__["_raw_open"]
        Oracle._raw_open = staticmethod(fn)
        self.addCleanup(lambda: setattr(Oracle, "_raw_open", orig))

    def test_success_shapes(self):
        self._with_urlopen(lambda req, timeout=15: _FakeResp(200, '{"a":1}', {"Content-Type": "application/json; charset=utf-8"}))
        self.assertEqual(IdorDifferential._fetch("http://x", {}), (200, '{"a":1}', "application/json"))
        self.assertEqual(SsrfCallback._fetch("http://x"), (200, '{"a":1}'))
        st, body, h = AuthTakeover._fetch("http://x")
        self.assertEqual((st, body), (200, '{"a":1}'))
        self.assertEqual(h.get("Content-Type"), "application/json; charset=utf-8")   # dict d'en-têtes
        st, body, h = CorsCredentials._fetch("http://x")
        self.assertEqual((st, body), (200, '{"a":1}'))
        self.assertEqual(h.get("content-type"), "application/json; charset=utf-8")   # clés minuscules

    def test_httperror_shapes(self):
        def boom(req, timeout=15):
            # fp réel (BytesIO) -> pas de SpooledTemporaryFile implicite (évite un ResourceWarning 3.14)
            err = urllib.error.HTTPError("http://x", 403, "Forbidden",
                                         _mkheaders({"Content-Type": "text/html"}), io.BytesIO(b""))
            self.addCleanup(err.close)
            raise err
        self._with_urlopen(boom)
        self.assertEqual(IdorDifferential._fetch("http://x", {}), (403, "", "text/html"))
        self.assertEqual(SsrfCallback._fetch("http://x"), (403, ""))
        self.assertEqual(AuthTakeover._fetch("http://x")[:2], (403, ""))
        self.assertEqual(CorsCredentials._fetch("http://x")[:2], (403, ""))

    def test_transport_error_shapes(self):
        def boom(req, timeout=15):
            raise urllib.error.URLError("connection refused")
        self._with_urlopen(boom)
        self.assertEqual(IdorDifferential._fetch("http://x", {}), (None, "", ""))
        self.assertEqual(SsrfCallback._fetch("http://x"), (None, ""))
        self.assertEqual(AuthTakeover._fetch("http://x"), (None, "", {}))
        self.assertEqual(CorsCredentials._fetch("http://x"), (None, "", {}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
