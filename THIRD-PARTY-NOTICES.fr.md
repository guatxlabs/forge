# Composants tiers embarqués

[English](THIRD-PARTY-NOTICES.md) | [Français](THIRD-PARTY-NOTICES.fr.md)

Forge embarque les composants ci-dessous. Ils sont distribués **sous leur propre
licence**, pas sous l'AGPL v3 de Forge. L'AGPL v3 s'applique au code propre au
projet ; rien ici ne la leur substitue.

Ces composants sont volontairement **embarqués** (`console/web/fonts/`) plutôt
que récupérés à l'exécution : la console doit s'afficher sans réseau sortant vers
un CDN de polices. Sur un outil offensif la contrainte est plus forte encore —
une console qui appelle un CDN tiers signale l'engagement en cours à ce tiers.

## Inter

- **Emplacement** : `console/web/fonts/inter-latin.woff2`,
  `console/web/fonts/inter-latin-ext.woff2`
- **Licence** : SIL Open Font License 1.1 (`OFL-1.1`)
- **Texte** : [`console/web/fonts/OFL-Inter.txt`](console/web/fonts/OFL-Inter.txt)
- **Amont** : <https://github.com/rsms/inter>
- **Version** : 4.001 — la table `name` de la police porte
  `Version 4.001;git-66647c0bb`
- **Copyright** : `Copyright 2016 The Inter Project Authors` — le texte OFL amont
  écrit la même chose avec un `(c)` que la table `name` n'a pas

## JetBrains Mono

- **Emplacement** : `console/web/fonts/jetbrains-mono-latin.woff2`,
  `console/web/fonts/jetbrains-mono-latin-ext.woff2`
- **Licence** : SIL Open Font License 1.1 (`OFL-1.1`)
- **Texte** : [`console/web/fonts/OFL-JetBrainsMono.txt`](console/web/fonts/OFL-JetBrainsMono.txt)
- **Amont** : <https://github.com/JetBrains/JetBrainsMono>
- **Version** : 2.211 — la table `name` de la police porte `Version 2.211`
- **Copyright** : `Copyright 2020 The JetBrains Mono Project Authors`

## Libre Franklin

- **Emplacement** : `console/assets/report/polices.css`,
  `forge/report_assets/polices.css` (la même feuille, police incluse en base64)
- **Licence** : SIL Open Font License 1.1 (`OFL-1.1`)
- **Texte** : [`console/assets/report/OFL-LibreFranklin.txt`](console/assets/report/OFL-LibreFranklin.txt),
  repris dans [`forge/report_assets/OFL-LibreFranklin.txt`](forge/report_assets/OFL-LibreFranklin.txt)
- **Amont** : <https://github.com/googlefonts/Libre-Franklin>
- **Version** : 3.000 — la table `name` de la police porte `Version 3.000`
- **Copyright** : `Copyright 2020 The Libre Franklin Project Authors`
- **Usage** : le rapport client, qui embarque un sous-ensemble latin en WOFF2 sous le
  nom de famille CSS `Franklin Rapport`

Les avis de copyright ci-dessus sont ceux **lus dans la police elle-même**
(table `name`, identifiant 0), pas déduits du nom de fichier. Chaque texte de
licence a été récupéré de l'amont **tel quel** : celui d'Inter au commit
`66647c0bb` que la police déclare, celui de JetBrains Mono dans une révision où
il est identique d'une version à l'autre autour de la 2.211.

Ces fichiers sont des sous-ensembles `latin` / `latin-ext` convertis en WOFF2 —
donc des **Modified Versions** au sens de l'OFL. Cela reste autorisé : ni Inter
ni JetBrains Mono ne déclarent de **Reserved Font Name** après leur avis de
copyright, la clause 3 ne mord donc pas, et la clause 5 (rester sous OFL) est
respectée puisque nous ne les redistribuons sous aucune autre licence.

L'OFL n'est pas contaminante pour le reste du projet : sa clause 5 précise que
l'obligation de rester sous OFL ne s'étend pas aux documents produits avec la
police, et sa clause 2 autorise explicitement la redistribution **groupée avec
n'importe quel logiciel** dès lors que chaque copie porte l'avis de copyright et
la licence. C'est le cas ici pour le source **et pour l'image** : le `Dockerfile`
copie `console/web/` en entier, donc les deux fichiers de licence voyagent avec
les polices qu'ils couvrent.

---

## Ce qui n'est PAS un tiers embarqué

À relire avant d'ajouter une entrée ci-dessus, pour ne pas grossir la liste avec
ce qui n'y appartient pas :

- **Les dépendances Rust ne sont pas vendorisées.** Elles sont récupérées par
  Cargo au build (`console/Cargo.lock` les épingle) : ce dépôt ne redistribue pas
  leur code, donc n'a pas à redistribuer leur texte de licence. Cela changerait
  si un `vendor/` Cargo était commité.
- **Les dépendances Python ne sont pas vendorisées** non plus : `pyproject.toml`
  les déclare, pip les installe au build.
- **`guatx-core` est une git-dep**, pas une copie : elle est épinglée par commit,
  sous `LGPL-3.0-or-later`, et vit dans son propre dépôt.
- **Les captures de `docs/media/`, les SVG de `console/web/` et les `.jsonl` de
  `examples/reference-engagement/`** sont des productions du projet — les
  fixtures d'engagement de référence sont synthétiques (domaines `*.example`).

## Note de conformité

Les quatre `.woff2` étaient redistribués **sans aucun texte d'OFL** dans le
dépôt : l'OFL 1.1 exige à sa clause 2 que « each copy contains the above
copyright notice and this license », ce qui n'était pas satisfait. Les deux
textes ont été récupérés depuis l'amont et ajoutés avant toute publication.

Le défaut ne se voyait pas en cherchant des *fichiers de licence manquants* — il
se voit en recensant ce que le dépôt **redistribue**, par type de contenu et non
par extension. Le recensement a été refait ainsi : hors les polices, les seuls
binaires suivis sont des captures d'écran et des SVG produits par le projet, et
aucun JS/CSS tiers n'est embarqué (aucun bundle minifié, aucun en-tête
`@license`).

Toute mise à jour d'une police doit **reprendre son fichier de licence en même
temps que le binaire**, et mettre à jour la version indiquée ci-dessus — la
version se lit dans la table `name`, pas dans le nom de fichier.

## Racines de confiance Mozilla (`webpki-roots`) — embarquées dans le binaire

Le **seam TLS sortant** (`console/src/tls.rs`, cf. [`docs/DEPLOYMENT.md`
§3quater](docs/DEPLOYMENT.fr.md)) vérifie les certificats contre les racines
**compilées dans le binaire**, jamais contre le magasin du système — c'est ce
qui garde la posture « zéro bibliothèque système » (pas de `schannel`, pas de
`security-framework`, pas d'`openssl`). Ces racines sont donc, elles aussi, un
composant tiers **redistribué**.

- **Emplacement** : compilé dans le binaire depuis la dépendance cargo
  `webpki-roots` (déclarée dans `console/Cargo.toml`, épinglée dans
  `console/Cargo.lock`) — pas un fichier suivi dans ce dépôt.
- **Contenu** : le magasin de confiance CA de Mozilla (NSS), converti en
  ancres de confiance.
- **Licence** : `CDLA-Permissive-2.0` (autorisée nommément dans `deny.toml`).
- **Amont** : <https://github.com/rustls/webpki-roots>

Une mise à jour de cette dépendance change **l'ensemble des autorités que la
console accepte** : ce n'est pas un bump de routine, et il se relit comme tel.

## Ce que la feature `object-store` ajoute à ce que vous redistribuez

Ce dépôt ne vendorise pas ses dépendances Rust (cf. plus haut), mais **un binaire
en redistribue le code compilé**. Le build **par défaut** n'appelle rien de
particulier ici : tout son graphe est permissif (MIT / Apache-2.0 / ISC / BSD /
Unicode-3.0), sans obligation d'attribution au-delà de ce que l'AGPL impose déjà.

Le build `--features object-store` (S3/MinIO), lui, ajoute **51 crates** — et deux
d'entre eux appellent une obligation qui ne se voit pas dans le champ `license` :

- **`attohttpc` (MPL-2.0)** — le client HTTP de `rust-s3`. Copyleft **par
  fichier** : quiconque distribue un binaire construit avec cette feature doit
  garder les avis MPL et **rendre disponible le source de ces fichiers-là** (leur
  version amont non modifiée suffit — nous ne les modifions pas). La MPL-2.0 §3.3
  autorise explicitement le « Larger Work » sous AGPL, et `attohttpc` **ne porte
  pas** la notice « Incompatible With Secondary Licenses » (vérifié fichier par
  fichier) : il n'y a donc pas de conflit, seulement une obligation à honorer.
- **`aws-lc-sys` (~69 Mo de C vendu — BoringSSL/OpenSSL)** — sa licence est une
  conjonction de sept termes portant sur cinq licences (ISC, Apache-2.0, MIT, BSD-3-Clause, MIT-0). Son
  fichier `LICENSE`, qui recense l'origine de chaque portion, **doit voyager avec
  toute redistribution binaire**. Deux points vérifiés parce qu'ils sont le risque
  réel et non le risque supposé : le code dérivé d'OpenSSL y est **relicencié
  Apache-2.0** (aucune trace de la clause publicitaire incompatible GPL), et la
  bibliothèque `jitterentropy`, double BSD-3-Clause **ou** GPLv2, est
  **expressément distribuée sous BSD-3-Clause et non sous GPLv2** par AWS.

Ces 51 crates sont ceux que `cargo-deny` **ne lit pas** (cause, chiffres et garde
compensatoire : [`docs/DEPLOYMENT.md`
§3quater.2](docs/DEPLOYMENT.fr.md#perimetre-de-l-audit-de-licences)). Leurs licences
sont contrôlées par `python3 scripts/check_dep_licenses.py`, câblé en CI.

## Ce que la feature `encryption` ajoute à ce que vous redistribuez

Le build `--features encryption` (SQLCipher au repos) bascule `rusqlite` sur
`bundled-sqlcipher`. Chaîne : `encryption` → `rusqlite/bundled-sqlcipher` →
`libsqlite3-sys` 0.40.0 → `sqlcipher-src` 420.0.0, une dépendance **de build** dont le
champ `license` est `MIT AND BSD-3-Clause AND blessing AND WTFPL`. Ce qui finit réellement
dans le binaire est plus étroit que cette expression :

- **SQLCipher 4.20.0 (BSD-3-Clause)** — l'amalgame `sqlcipher/sqlcipher.c` est compilé dans
  le binaire. La BSD-3-Clause exige que **toute redistribution binaire reproduise la notice
  ci-dessous** dans la documentation ou les autres documents fournis : elle voyage avec tout
  binaire construit avec `encryption`.
- **SQLite 3.54.1 (domaine public, `blessing`)** — dans le même amalgame. L'auteur renonce au
  droit d'auteur et place une bénédiction à la place d'une mention légale : aucune obligation.
- **libtomcrypt 1.18.2 (domaine public ou `WTFPL`)** — livré dans la crate pour les cibles sans
  bibliothèque crypto système. Sur un build natif, il **n'est pas compilé** : `libsqlite3-sys`
  compile l'amalgame seul et lie dynamiquement la `libcrypto` du système (son `build.rs`) ;
  vérifié sur un build Linux, qui produit `sqlcipher.o` et aucun objet libtomcrypt. Compilé ou
  non, aucune de ses deux licences n'impose quoi que ce soit.
- **Le code propre de la crate (MIT)** — du Rust exécuté par le script de build seulement, non
  lié dans le binaire.
- **La `libcrypto` d'OpenSSL** — liée dynamiquement depuis l'hôte, non embarquée : sa licence
  est celle de la bibliothèque installée sur la machine.

Aucun de ces termes n'est réciproque : rien n'entre donc en conflit avec l'AGPL. `blessing` et
`WTFPL` sont autorisées nommément dans `deny.toml`, avec cette justification. La notice à
reproduire, recopiée de `sqlcipher/LICENSE-sqlcipher` de la crate :

```text
Copyright (c) 2025, ZETETIC LLC
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the ZETETIC LLC nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY ZETETIC LLC ''AS IS'' AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL ZETETIC LLC BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
