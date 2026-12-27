# SPDX-License-Identifier: AGPL-3.0-or-later
"""LOT CREDENTIAL EXPOSE — oracle d'ARMEMENT a PREUVE (`creds.verify`).

POURQUOI CE MODULE EXISTE.

Le moteur savait TROUVER un secret (`recon.secrets`, categorie `recon`, valeur REDACTEE) et ne
savait pas en PROUVER l'usage. Toutes les classes declarees decrivaient ce qu'on CHERCHE ; aucune
ne decrivait ce qu'on PROUVE une fois la position acquise. Un secret lisible dans un fichier de
configuration se lit comme une simple divulgation d'information ; il change de nature avec UNE
observation de plus : le secret FONCTIONNE, voici ce qu'il ouvre.

Ce module est cette observation, et il la rend REPRODUCTIBLE au lieu de dependre de la discipline.

  « ce jeton est expose »       -> informatif               (ce que `recon.secrets` peut dire)
  « ce jeton FONCTIONNE, voici  -> qualifiant               (ce que `creds.verify` prouve)
    ce qu'il ouvre »

LA PREUVE EST UNE CONJONCTION DE TROIS OBSERVATIONS, jamais une seule :

  (1) TEMOIN ANONYME — l'endpoint REFUSE la sonde sans materiel (statut de barriere d'auth).
      Sans ce temoin, un endpoint PUBLIC repondrait 200 a tout le monde et le credential
      semblerait « marcher » : c'est le faux positif le plus facile a produire, et le plus
      humiliant a soumettre.
  (2) TEST — le materiel FRANCHIT ce refus (reponse autorisee, et DIFFERENTE de l'anonyme).
      `Oracle.auth_inert` est la source unique de ce jugement : materiel inerte -> pas de preuve.
  (3) CONTROLE NEGATIF — un credential ALTERE (un seul, jamais une famille) est REFUSE comme
      l'anonyme. Sans lui, un endpoint qui accepte n'importe quel en-tete `Authorization`
      passerait pour une porte ouverte par NOTRE jeton.

Aucune des trois ne suffit seule. C'est le Gate Impact mecanise : `proof(proven=…)` ne peut
estampiller `vulnerable` que si les trois tiennent.

GARDE-FOUS DURS (chacun epingle par un test) :

  (1) SCOPE-GUARD fail-closed — cible hors perimetre -> `skipped`, AUCUN octet emis. Le materiel
      ne peut physiquement pas quitter le perimetre declare (`headers_for` rend {} hors-scope).
  (2) SECRET — le materiel vient du SessionStore gouverne, JAMAIS de `action.params` (que le
      moteur peut exposer). Sa valeur n'entre dans AUCUN champ d'AUCUN finding : l'evidence ne
      porte que des compteurs, des statuts et le NOM des en-tetes ; le PoC porte un
      PLACEHOLDER (`$FORGE_CRED`). Publier le rapport ne publie pas le jeton.
  (3) NON MUTANT par contrat — GET/HEAD uniquement. Un verbe mutant est REFUSE sans reseau.
      C'est volontairement restrictif : prouver qu'un jeton Splunk est vivant ne demande pas
      d'y injecter de faux journaux, et un POST avec le credential d'autrui n'est plus une
      demonstration, c'est un usage. L'operateur vise un endpoint d'identite ou de sante
      (p.ex. `/services/collector/health`), pas un endpoint d'ecriture.
  (4) BORNE — TROIS requetes au plus, pour toujours. Un seul credential altere. Aucun balayage,
      aucune variante : prouver qu'on peut entrer n'exige pas d'essayer mille portes.
  (5) ABSTENTION — cible muette -> `degraded` (`skipped`), jamais un verdict. Absence de reponse
      n'est pas absence de vulnerabilite, et un rapport propre et vide est le mode d'echec le
      plus cher du depot.

`exploit=True` est DELIBERE (fail-safe) : le module authentifie avec un materiel que l'operateur
a trouve expose, donc l'engine exige `allow_exploit`. Ce n'est pas une precaution decorative —
c'est ce qui empeche une campagne large d'armer des credentials sans decision explicite.
"""
from __future__ import annotations

from .. import techniques
from .oracle import Oracle, ScopeGuardedOracle
from .registry import register
from .. import session as _session


#: En-tetes porteurs de materiel d'authentification, par ordre de preference pour l'alteration.
#: Sert UNIQUEMENT a fabriquer le controle negatif ; jamais a deviner un secret.
_BEARING = ("authorization", "x-api-key", "api-key", "x-auth-token", "token", "private-token")


def _tamper(value):
    """Altere la FIN d'un credential pour le controle negatif — un seul variant, deterministe.

    On ne touche que le dernier caractere (remplace par un autre du meme alphabet), ce qui conserve
    la FORME du jeton (prefixe `Splunk `/`Bearer `, longueur, separateurs) : le serveur doit donc
    rejeter sur la VALEUR, pas sur un format casse. Un jeton trop court pour etre altere rend None
    -> l'oracle s'abstient plutot que d'envoyer un controle qui ne controle rien."""
    s = str(value or "")
    if len(s.strip()) < 8:
        return None
    last = s[-1]
    repl = "x" if last not in ("x", "X") else "y"
    return s[:-1] + repl


def _bearing_header(headers):
    """(nom, valeur) du premier en-tete porteur de materiel, sinon (None, None). Casse-insensible."""
    low = {str(k).lower(): (k, v) for k, v in (headers or {}).items()}
    for name in _BEARING:
        if name in low:
            return low[name]
    for k, v in (headers or {}).items():       # materiel non standard : on prend le premier
        return k, v
    return None, None


@register("creds.verify")
class CredsVerify(ScopeGuardedOracle):
    kind = "creds.verify"
    exploit = True                       # authentifie avec un materiel expose -> allow_exploit (fail-safe)
    destructive = False                  # GET/HEAD uniquement, aucune mutation possible par contrat
    web_allowed = True
    available = True                     # urllib stdlib
    mitre = techniques.mitre_for("creds.verify")      # source de verite : forge/techniques.py (T1078)
    cwe = "CWE-798"                      # category + cwe des findings (via Oracle.proof/skip)
    tool = "forge/modules/creds.py:creds.verify"
    fix = ("Revoquer et faire tourner IMMEDIATEMENT le credential expose (il est actif, pas "
           "seulement lisible), puis retirer le secret de l'asset servi : aucun credential ne "
           "doit figurer dans un bundle client, un fichier de configuration servi en statique "
           "ou un depot. Utiliser un gestionnaire de secrets, un scan de secrets en CI, et "
           "restreindre le jeton au strict necessaire (portee, duree, adresses) (CWE-798).")
    description = ("Oracle d'ARMEMENT de credential a PREUVE : un secret expose est-il VIVANT ? "
                   "Preuve par CONJONCTION — l'anonyme est refuse, le materiel franchit, un "
                   "materiel ALTERE est refuse. GET/HEAD seuls, 3 requetes au plus, valeur "
                   "jamais journalisee. Sinon tested. CWE-798.")

    SAFE_METHODS = ("GET", "HEAD")       # non mutant par contrat (cf. garde-fou 3)
    MAX_PROBES = 3                       # temoin + test + controle negatif (cf. garde-fou 4)

    # --- seam de fetch (patchable par les tests ; aucun etat d'oracle) --------------------------
    @staticmethod
    def _probe_raw(url, headers=None, timeout=15, method="GET"):
        """(status, body) — adosse le cablage urllib partage. Les redirections ne sont PAS suivies
        (defaut d'`Oracle._http`) : un 3xx est deja un statut de barriere, et suivre un saut
        reexposerait le materiel a un hote de destination."""
        st, body, _h = Oracle._http(url, headers=headers, timeout=timeout,
                                    method=method, maxlen=100000)
        return st, body

    def _probe(self, url, headers, timeout, method):
        st, body = self._probe_raw(url, headers=headers, timeout=timeout, method=method)
        return st, (body or "")

    def dry(self, action):
        return (f"# {action.params.get('method', 'GET')} {action.target} en TROIS sondes : "
                f"(1) anonyme -> doit REFUSER, (2) avec le materiel de session gouverne -> doit "
                f"FRANCHIR, (3) materiel ALTERE -> doit REFUSER ; PREUVE = les trois a la fois "
                f"(credential expose VIVANT, CWE-798) ; sinon tested. Valeur jamais journalisee.")

    def fire(self, action):
        # (1) SCOPE-GUARD fail-closed — hors perimetre : aucun octet. La sonde porterait un
        # credential ; il ne peut pas quitter le perimetre declare.
        if not self._in_scope(action, action.target):
            return [self._scope_refused(action)]

        p = action.params or {}
        timeout = p.get("timeout", 15)

        # (3) NON MUTANT — un verbe d'ecriture est refuse AVANT tout reseau. Prouver qu'un jeton
        # est vivant ne demande jamais d'ecrire avec.
        method = str(p.get("method", "GET")).upper()
        if method not in self.SAFE_METHODS:
            return [self.skip(
                target=action.target,
                title=f"creds.verify non teste — verbe mutant {method} refuse (non destructif par contrat)",
                evidence=(f"Seuls {'/'.join(self.SAFE_METHODS)} sont admis : demontrer qu'un credential "
                          f"est VIVANT n'exige pas de muter l'etat du service. Viser un endpoint "
                          f"d'identite ou de sante. Aucune requete emise."),
                poc=self.dry(action))]

        # (2) SECRET — le materiel vient du store gouverne, scope-guarde, jamais de params.
        store = _session.current()
        material = dict(store.headers_for(action.target)) if store is not None else {}
        hdr_name, hdr_value = _bearing_header(material)
        if not material or hdr_value is None:
            return [self.skip(
                target=action.target,
                title="creds.verify non teste — aucun materiel de session pour cette cible",
                evidence=("Requiert un credential declare dans le SessionStore gouverne pour cet hote "
                          "(jamais via action.params : le moteur peut les exposer). Rien a verifier, "
                          "aucune requete emise."),
                poc=self.dry(action))]

        altere = _tamper(hdr_value)
        if altere is None:
            return [self.skip(
                target=action.target,
                title="creds.verify non teste — materiel trop court pour un controle negatif",
                evidence=(f"Le materiel porte par {hdr_name!r} est trop court pour etre altere sans "
                          f"casser sa forme : le controle negatif ne controlerait rien, donc la "
                          f"conjonction de preuve serait creuse. Abstention, aucune requete emise."),
                poc=self.dry(action))]

        # --- SONDE 1/3 : TEMOIN ANONYME ---------------------------------------------------------
        st_anon, body_anon = self._probe(action.target, None, timeout, method)
        # (5) ABSTENTION — cible muette : aucun verdict. Sans temoin, les deux autres sondes ne
        # veulent rien dire, et `proven=False` affirmerait « verifie, rien trouve ».
        if st_anon is None:
            return [self.degraded(
                target=action.target,
                title="creds.verify non teste — cible injoignable (aucune reponse au temoin anonyme)",
                evidence=(f"Aucune reponse de {action.target!r} : la cible doit etre une URL COMPLETE "
                          f"(schema inclus). Aucun verdict rendu — absence de reponse n'est pas "
                          f"absence de vulnerabilite."),
                poc=self.dry(action))]

        # --- SONDE 2/3 : LE MATERIEL ------------------------------------------------------------
        st_cred, body_cred = self._probe(action.target, material, timeout, method)
        # --- SONDE 3/3 : CONTROLE NEGATIF (un seul variant) -------------------------------------
        neg = dict(material)
        neg[hdr_name] = altere
        st_tam, body_tam = self._probe(action.target, neg, timeout, method)

        # --- LA CONJONCTION ---------------------------------------------------------------------
        barriere = st_anon in Oracle._AUTH_BARRIER            # (1) l'anonyme est REFUSE
        autorise = st_cred is not None and 200 <= st_cred < 300
        vivant = autorise and not self.auth_inert((st_cred, body_cred), (st_anon, body_anon))  # (2)
        # (3) l'altere doit etre REFUSE : soit il n'obtient pas 2xx, soit il repond comme l'anonyme.
        altere_refuse = (st_tam is None or not (200 <= st_tam < 300)
                         or self.auth_inert((st_tam, body_tam), (st_anon, body_anon)))
        prouve = barriere and vivant and altere_refuse

        # Montrer CE QUE le credential ouvre est ce qui separe l'informatif du qualifiant : un marqueur
        # d'acces retrouve dans la reponse autorisee eleve la severite.
        marker = p.get("access_marker")
        ouvre = bool(prouve and marker and marker in body_cred)

        pourquoi = []
        if not barriere:
            pourquoi.append(f"l'endpoint ne refuse PAS la sonde anonyme (HTTP {st_anon}) — il est "
                            f"public, le materiel n'achete aucun acces")
        if barriere and not vivant:
            pourquoi.append(f"le materiel n'a pas franchi le refus (HTTP {st_cred}) — credential mort, "
                            f"revoque, ou ignore par ce service")
        if barriere and vivant and not altere_refuse:
            pourquoi.append(f"un materiel ALTERE est accepte lui aussi (HTTP {st_tam}) — l'endpoint ne "
                            f"verifie pas la valeur, ce n'est pas NOTRE credential qui ouvre")

        return [self.proof(
            target=action.target, proven=prouve,
            title=("Credential expose VIVANT — le secret authentifie reellement sur un service in-scope"
                   if prouve else
                   "Credential expose non arme (la conjonction de preuve n'est pas etablie)"),
            severity=("CRITICAL" if ouvre else "HIGH" if prouve else "INFO"),
            evidence=(f"temoin anonyme HTTP {st_anon} (barriere={barriere}) ; "
                      f"avec materiel HTTP {st_cred} (franchit={vivant}) ; "
                      f"materiel ALTERE HTTP {st_tam} (refuse={altere_refuse}) ; "
                      f"en-tete porteur={hdr_name!r} (valeur NON journalisee) ; "
                      f"sondes={self.MAX_PROBES} ; marqueur_d_acces_visible={ouvre}"
                      + ("" if prouve else " ; non prouve : " + " ; ".join(pourquoi))),
            poc=(f"# $FORGE_CRED = valeur du credential (hors de ce rapport, cf. notes locales)\n"
                 f"curl -sS -o /dev/null -w '%{{http_code}} anonyme\\n' -X {method} '{action.target}'\n"
                 f"curl -sS -w '\\n%{{http_code}} avec materiel\\n' -X {method} "
                 f"-H \"{hdr_name}: $FORGE_CRED\" '{action.target}'\n"
                 f"curl -sS -o /dev/null -w '%{{http_code}} materiel altere\\n' -X {method} "
                 f"-H \"{hdr_name}: ${{FORGE_CRED%?}}x\" '{action.target}'\n"
                 f"# PREUVE = refus anonyme + franchissement + refus de l'altere"))]
