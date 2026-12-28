# SPDX-License-Identifier: AGPL-3.0-or-later
"""recon.graphql — DÉCOUVERTE de la surface injectable d'une API GraphQL (T1595).

POURQUOI CE MODULE EXISTE — le mur mesuré. Deux campagnes de banc, **DVGA à 0 sur 6 classes
opposables**, et la cause n'était ni le jugement ni la découverte au sens habituel : une API GraphQL
n'a NI query-string NI formulaire. Toute sa surface tient derrière UN SEUL `POST /graphql`, et son
point d'injection est un ARGUMENT dans la chaîne `query` d'un corps JSON. La découverte de forge sait
énumérer des URL et lire des paramètres de query ; elle ne sait pas lire un schéma. Les oracles
d'injection restaient donc sans cible sur toute une famille d'applications.

CE QUE CE MODULE FAIT, ET RIEN DE PLUS : il interroge l'introspection, énumère les champs qui portent
un argument SCALAIRE, et émet un finding par argument — dont le titre est encodé par
`techniques.graphql_arg_title`, que le cerveau relit avec `parse_graphql_arg_title`. Émetteur et
détecteur partagent le code, jamais un format recopié : c'est la leçon des listes tenues à la main
de ce dépôt (`_RATE_FLAG_KINDS`, `_SQL_ERROR_SIGNS`), qui ont toutes fini par diverger du terrain.

CE QU'IL NE FAIT PAS, ET C'EST DÉLIBÉRÉ :
  · il n'INJECTE rien — il décrit une surface, les oracles jugent. `exploit=False`, `destructive=False` ;
  · il ne DEVINE pas les co-arguments. `systemDiagnostics(cmd:…)` de DVGA exige `username`/`password`
    corrects : sans eux l'application répond « Password Incorrect » et l'oracle s'abstiendra. Un
    producteur générique ne peut pas inventer ces valeurs ; l'opérateur les fournit par un gabarit
    explicite. La limite est RÉELLE et écrite plutôt que masquée par une heuristique ;
  · il ne juge pas l'introspection elle-même. Un schéma exposé est une information, pas un impact —
    règle du dépôt, et `graphql.access` l'émet déjà en informatif.
"""
from __future__ import annotations

import json
import re

from ._scopeguard import ScopeGuardMixin, web_url_candidates
from .crawl import names_state_change
from .oracle import Oracle
from .registry import register, Module
from .. import techniques

#: Requête d'introspection MINIMALE : juste ce qu'il faut pour nommer les champs et leurs arguments.
#: On ne demande PAS le schéma complet — inutile pour décrire une surface, et volumineux pour rien.
#: On demande AUSSI le type de RETOUR de chaque champ (`type{kind ofType{kind ofType{kind}}}`) : GraphQL
#: exige une sélection de sous-champs sur un champ qui rend un objet et l'INTERDIT sur un scalaire. Sans
#: cette information, le gabarit dérivé serait syntaxiquement faux une fois sur deux, et l'erreur de
#: syntaxe se lirait comme « pas vulnérable » — un faux négatif total, charge pourtant envoyée.
#: Forme RÉDUITE, sans les objets d'entrée : repli pour un serveur qui borne la taille d'une requête.
INTROSPECTION_MIN = (
    "{__schema"
    "{queryType{name fields{name type{kind ofType{kind ofType{kind ofType{kind}}}}"
    "args{name type{name kind ofType{name kind}}}}}"
    "mutationType{name fields{name type{kind ofType{kind ofType{kind ofType{kind}}}}"
    "args{name type{name kind ofType{name kind}}}}}}}")

_TYPE = "type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}"
#: Forme complète : elle demande aussi les OBJETS D'ENTRÉE et les énumérations. Une API courante écrit
#: `createUser(input: CreateUserInput!)` ; sans leurs champs, aucun de ses arguments n'est atteignable.
INTROSPECTION = (
    "{__schema{"
    "queryType{name fields{name %(t)s args{name %(t)s}}}"
    "mutationType{name fields{name %(t)s args{name %(t)s}}}"
    "types{kind name enumValues{name} inputFields{name %(t)s}}}}" % {"t": _TYPE})

#: Chemins d'endpoint GraphQL usuels, sondés SI la cible n'en est pas déjà un.
CANDIDATE_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/query", "/gql")

#: Types d'arguments dans lesquels une charge a un sens. Un `Boolean` ou un type d'entrée composite
#: n'est pas un point d'injection de chaîne : le proposer ne produirait que des erreurs de type.
#: `Int` non plus : le serveur refuse toute chaîne avant le résolveur (« Int cannot represent non-integer
#: value »), la charge ne serait jamais exécutée. Il voyage seulement comme co-argument.
SCALAR_ARGS = ("String", "ID")
_BUILTIN = (*SCALAR_ARGS, "Int", "Float", "Boolean")

#: Borne du fan-out. Un schéma large (des centaines de champs) ne doit pas noyer un plan de campagne ;
#: la borne est DÉCLARÉE ici et RAPPELÉE dans le finding de synthèse, jamais silencieuse.
MAX_ARGS = 40
#: Profondeur d'objets d'entrée imbriqués : un type d'entrée peut se contenir lui-même.
MAX_INPUT_DEPTH = 3
#: Co-arguments FACULTATIFS portés par un appel ; les obligatoires le sont toujours.
MAX_OPTIONAL = 12
#: Corps lu : le schéma d'une API réelle dépasse souvent la borne commune de 200 000 octets, et un JSON
#: tronqué se lirait comme « pas de schéma ».
MAXLEN = 4_000_000

#: Scalaires PERSONNALISÉS dont la valeur est une chaîne libre ou presque.
_TEXT_SCALAR = re.compile(r"(?i)(string|text|html|markdown|url|uri|email|path|name)$")
#: Ordre d'essai : un `ID` est souvent converti ou validé avant usage, il passe en dernier.
_RANK = {"String": 0, "ID": 2}


def _unwrap(node):
    """(nom, kind, obligatoire) du type nu d'un argument, NON_NULL et LIST dépliés. Une liste accepte une
    valeur seule (coercition GraphQL) : rien d'autre à retenir d'elle. Pur, ne lève jamais."""
    t = (node or {}).get("type") or {}
    required = t.get("kind") == "NON_NULL"
    for _ in range(4):
        if not t.get("ofType"):
            break
        t = t["ofType"]
    return t.get("name") or "", t.get("kind") or "", required


def _injectable(name, kind):
    return name in SCALAR_ARGS or (kind == "SCALAR" and bool(_TEXT_SCALAR.search(name)))


#: `kind` d'un type GraphQL qui EXIGE une sélection de sous-champs.
_SELECTABLE_KINDS = ("OBJECT", "INTERFACE", "UNION")


def _returns_object(field):
    """Ce champ rend-il un type qui EXIGE une sélection de sous-champs ? Déplie NON_NULL/LIST jusqu'au
    type nu — `[PasteObject!]!` doit compter comme un objet, pas comme une liste opaque.
    Pur, ne lève jamais."""
    t = field.get("type") or {}
    for _ in range(4):                       # profondeur demandée à l'introspection
        if t.get("kind") in _SELECTABLE_KINDS:
            return True
        nxt = t.get("ofType")
        if not nxt:
            break
        t = nxt
    return False


@register("recon.graphql")
class GraphqlSurface(ScopeGuardMixin, Module):
    kind = "recon.graphql"
    exploit = False              # description de surface : jamais d'exploitation
    destructive = False          # lecture seule : aucune mutation d'état
    web_allowed = True           # interaction web (réseau) -> gardée par le ROE
    available = True             # stdlib
    category = "recon"
    mitre = techniques.mitre_for("recon.graphql") or "T1595"
    tool = "forge/modules/graphql_surface.py:recon.graphql"
    emit_endpoint_discovery = True     # producteur de surface -> le planner le classe en découverte
    description = ("Découvre la surface INJECTABLE d'une API GraphQL : introspection, puis un finding "
                   "par argument scalaire de champ (query et mutation). N'injecte rien — la surface "
                   "décrite est chaînée vers les oracles d'injection par le cerveau.")
    fix = ("Désactiver l'introspection en production ; valider et typer chaque argument côté "
           "résolveur ; ne jamais concaténer un argument dans une requête SQL, une commande shell "
           "ou un chemin de fichier.")

    # --- réseau (seam patché par les tests) ---------------------------------------------------
    @staticmethod
    def _post(url, body, headers=None, timeout=15):
        """POST JSON -> (status, body). Adossé au câblage partagé `Oracle._http`."""
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        st, text, _hdrs = Oracle._http(url, headers=h, timeout=timeout, method="POST", data=body,
                                       maxlen=MAXLEN)
        return st, text

    def _endpoints(self, action):
        """Endpoints à sonder : la cible si elle EST déjà un endpoint GraphQL, sinon les chemins
        usuels sur son origine. Scope-guardé PAR URL (fail-closed) — aucune requête hors périmètre."""
        cands = web_url_candidates(action.target)
        base = cands[0] if cands else str(action.target)
        if any(base.rstrip("/").endswith(p) for p in CANDIDATE_PATHS):
            urls = [base]
        else:
            root = base.rstrip("/")
            urls = [root + p for p in CANDIDATE_PATHS]
        return [u for u in urls if self._in_scope(action, u)]

    def _leaves(self, args, types, prefix="", required=True, depth=0, seen=()):
        """[(chemin, type, injectable, obligatoire)] — les VALEURS qu'un appel peut porter, objets d'entrée
        dépliés en chemins pointés (`input.email`). Un type d'énumération est rendu avec sa première valeur
        (`Enum.ACTIVE`). Pur, ne lève jamais."""
        out = []
        for arg in args or []:
            name, kind, needed = _unwrap(arg)
            path, needed = prefix + (arg.get("name") or ""), needed and required
            spec = types.get(name) or {}
            if spec.get("inputFields"):
                if depth < MAX_INPUT_DEPTH and name not in seen:
                    out += self._leaves(spec["inputFields"], types, path + ".", needed, depth + 1,
                                        (*seen, name))
            elif spec.get("enumValues"):
                out.append((path, "Enum." + str(spec["enumValues"][0].get("name")), False, needed))
            elif name:
                out.append((path, name, _injectable(name, kind), needed))
        return out

    def _schema_args(self, doc):
        """[(operation, field, arg, type, objet, co-arguments)] — les arguments injectables du schéma,
        chaînes d'abord. Pur, ne lève jamais."""
        out = []
        schema = ((doc or {}).get("data") or {}).get("__schema") or {}
        types = {t.get("name"): t for t in (schema.get("types") or [])}
        for op, key in (("query", "queryType"), ("mutation", "mutationType")):
            for field in ((schema.get(key) or {}).get("fields") or []):
                obj = _returns_object(field)
                leaves = self._leaves(field.get("args"), types)
                for path, name, injectable, _needed in leaves:
                    if injectable:
                        out.append((op, field.get("name", ""), path, name, obj, self._siblings(path, leaves)))
        return sorted(out, key=lambda a: _RANK.get(a[3], 1))

    @staticmethod
    def _siblings(path, leaves):
        """CO-ARGUMENTS (leçon de D6) : les AUTRES valeurs du même appel, pour qu'il soit COMPLET. Mesuré :
        sans eux, la chaîne automatique n'atteignait qu'une classe sur six — `systemDiagnostics` appelé avec
        le seul `username` n'a même pas de commande à exécuter.

        Un champ facultatif d'un AUTRE objet d'entrée, une énumération et un scalaire personnalisé
        facultatifs sont omis : le serveur accepte leur absence, alors qu'une valeur neutre mal formée
        ferait refuser l'appel entier."""
        parent, out, optional = path.rpartition(".")[0], [], 0
        for other, name, _inj, needed in leaves:
            near = other.rpartition(".")[0] in ("", parent)
            if other == path or not (needed or (near and name in _BUILTIN and optional < MAX_OPTIONAL)):
                continue
            optional += not needed
            out.append((other, name))
        return tuple(out)

    def _introspect(self, url, headers, timeout):
        """(le serveur a répondu, arguments) — forme complète, puis réduite si elle ne rend pas de schéma."""
        answered = False
        for query in (INTROSPECTION, INTROSPECTION_MIN):
            st, text = self._post(url, json.dumps({"query": query}), headers, timeout)
            if st is None:
                return answered, []
            answered = True
            try:
                doc = json.loads(text or "")
            except ValueError:
                return True, []                             # pas du JSON : ce n'est pas du GraphQL
            args = self._schema_args(doc if isinstance(doc, dict) else {})
            if args:
                return True, args
        return True, []

    def _keep(self, action, args):
        """(arguments retenus, phrase sur les mutations écartées). Une mutation MODIFIE des données : celles
        dont le nom annonce une suppression ou une déconnexion ne sont jamais proposées, et une campagne
        ordinaire n'en propose aucune."""
        mode = action.params.get("mutations", action.params.get("mutations_default", True))
        if mode == "all":
            return args, ""
        kept = [a for a in args if a[0] == "query" or (mode and not names_state_change(a[1]))]
        dropped = sorted({a[1] for a in args} - {a[1] for a in kept})
        if not dropped:
            return kept, ""
        return kept, (f" Mutations NON proposées aux oracles ({len(dropped)}) : {', '.join(dropped[:10])}"
                      f"{' …' if len(dropped) > 10 else ''}. Réglage : `recon.graphql.mutations` "
                      f"(true : toutes sauf les suppressions ; \"all\" : toutes).")

    def dry(self, action):
        return (f"# POST {action.target} : introspection ({INTROSPECTION[:48]}…) puis un finding par "
                f"argument scalaire de champ — AUCUNE injection émise")

    def fire(self, action):
        headers = dict(action.params.get("headers", {}))
        timeout = int(action.params.get("timeout", 15) or 15)
        endpoints = self._endpoints(action)
        if not endpoints:
            return [self._finding(action, action.target,
                                  "Surface GraphQL non sondée — aucun endpoint candidat in-scope",
                                  "Le scope-guard a refusé tous les chemins candidats ; AUCUNE requête émise.")]
        seen_network = False
        for url in endpoints:
            answered, exposed = self._introspect(url, headers, timeout)
            seen_network = seen_network or answered
            if not exposed:
                continue
            args, note = self._keep(action, exposed)
            findings = [self._finding(
                action, url, f"Surface GraphQL découverte — {len(exposed)} argument(s) scalaire(s)",
                (f"introspection ACTIVÉE sur {url} ; arguments scalaires ({'/'.join(SCALAR_ARGS)}) "
                 f"exposés={len(exposed)}, retenus={min(len(args), MAX_ARGS)} (borne MAX_ARGS={MAX_ARGS}, "
                 f"déclarée — jamais de troncature silencieuse). Ce finding DÉCRIT une surface : "
                 f"aucune charge n'a été envoyée.{note}"))]
            for op, field, arg, atype, obj, freres in args[:MAX_ARGS]:
                findings.append(self._finding(
                    action, url, techniques.graphql_arg_title(op, field, arg, returns_object=obj,
                                                              siblings=freres),
                    (f"argument {arg}:{atype} du champ {op} {field} — point d'injection candidat. "
                     f"Le cerveau en dérive un gabarit de corps ; les oracles jugent. "
                     f"CO-ARGUMENTS NON DEVINÉS : un champ qui exige d'autres arguments (auth, id) "
                     f"restera non concluant tant qu'un gabarit explicite ne les porte pas.")))
            return findings
        if not seen_network:
            return [self._finding(action, action.target,
                                  "Surface GraphQL non testée — réseau indisponible (dégradation gracieuse)",
                                  "Aucune réponse d'aucun endpoint candidat ; offline-safe.")]
        return [self._finding(action, endpoints[0],
                              "Surface GraphQL non détectée — pas de schéma introspectable",
                              (f"{len(endpoints)} endpoint(s) candidat(s) sondé(s) ; aucun n'a rendu de "
                               f"schéma exploitable (introspection désactivée, ou pas de GraphQL ici)."))]

    def _finding(self, action, target, title, evidence):
        return self.finding(target=target, title=title, evidence=evidence,
                            severity="INFO", status="tested", category=self.category,
                            mitre=self.mitre, tool=self.tool, fix=self.fix, poc=self.dry(action))
