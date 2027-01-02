# Catalogue de modules

[English](MODULES.md) | [Français](MODULES.fr.md)

> [Sommaire](README.fr.md) · Voir aussi : [Concepts §4](CONCEPTS.fr.md#4-catalogue-de-modules--techniques) ·
> [Référence CLI](CLI.fr.md) (`forge modules`, `forge doctor`)

Un **module** est un outil d'attaque autonome orchestré par l'engine derrière la gate ROE. Il ne
tire jamais sans verdict `FIRE`, s'auto-neutralise si son outil sous-jacent est absent
(`available:false`), et ne produit aucun effet de bord en `dry-run`. Le contrat et le modèle de
gouvernance sont décrits dans [Architecture §2.3](ARCHITECTURE.fr.md#23-le-registre-de-modules-forgemodules).

> La source de vérité est le **registre**, pas cette page : `python3 -m forge.cli modules --json`. Pour
> connaître la disponibilité **sur votre machine** (outil présent ou non) : `python3 -m forge.cli doctor`.
>
> La table ci-dessous couvre les **90 modules** du registre (mesuré le 2027-01-02 :
> `python3 -m forge.cli modules --json`). Si une version plus récente diffère, croyez la commande, pas la page.

> **Outils embarqués dans l'image `full` (défaut).** Depuis l'ajout de la suite de scanners au
> `Dockerfile`, le profil `full` livre — en plus de `nmap`/`curl`/`dig`/`httpx`/`nuclei`/`subfinder` —
> les binaires `dnsx`, `naabu`, `katana`, `amass`, `gau`, `feroxbuster`, `ffuf`,
> `gobuster`, `whatweb`, `wafw00f`, `wfuzz`, `nikto`, `testssl.sh`, `dalfox`, `sqlmap`. Les modules du
> **catalogue OSS** (`recon.dnsx`, `recon.amass`, `web.nikto`, `web.testssl`, `xss.dalfox`, `sqli.sqlmap`…)
> ainsi que les modules natifs à **outil optionnel** (`recon.content` → ffuf, `recon.waf` → wafw00f,
> `sqli.probe` → sqlmap) sont donc `available:true` **d'office** en `full`. En `mini` ils dégradent en
> `available:false`. Non embarqués (par design) : `wpscan`/`zap-baseline` (repli `docker_image`), **Burp** &
> **Metasploit** (services externes ENV) — cf.
> [TOOLS.md §5(a)](TOOLS.fr.md#a-il-est-déjà-dans-limage-full).

## Colonnes

- **exploit** — le module exploite (⇒ exige `allow_exploit` dans le scope, sinon `VETO`).
- **destructif** — le module est destructif (⇒ exige `allow_destructive`).
- **ATT&CK** — technique MITRE (badge console + clé de jointure purple).
- **dépendance** — outil/service attendu (`stdlib` = toujours disponible, pur Python ; sinon
  auto-neutralisé si absent).

## Les 90 modules du registre

| kind | exploit | destructif | ATT&CK | dépendance | description |
|---|:---:|:---:|---|---|---|
| `access_control.idor` | oui | — | T1190 | stdlib (params.accounts+urls) | Oracle différentiel IDOR/BOLA à PREUVE sur 2 comptes : A possède l'objet, B obtient-il le MÊME corps normalisé (anon refusé) ? Énumère aussi des IDs. CWE-639. |
| `access_control.privesc` | oui | — | T1068 | stdlib (2 comptes) | Oracle d'élévation de privilège VERTICALE à PREUVE sur 2 comptes détenus par l'opérateur : le compte bas-privilège atteint-il une fonction réservée à l'admin (admin = référence, anonyme refusé) ? Sinon tested. CWE-269. |
| `auth.takeover` | oui | oui | T1212 | stdlib | Oracle ATO/auth-bypass à PREUVE : après le flux de bypass, le whoami renvoie-t-il l'identité de la VICTIME ? Sinon tested. CWE-287/640. |
| `burp.scan` | — | — | T1595.002 | REST API Burp | Pilote la REST API de Burp Suite : scan actif (authentifié via la session gouvernée, scope-locké), sonde l'état, rapatrie les issues → Finding(s). |
| `business_logic.invariants` | — | — | T1190 | stdlib | DERIVE les invariants arithmetiques d'un objet metier (negatifs, bornes entre champs, sommes, valeurs hors grille) puis tente de les violer avec des valeurs que le serveur DOIT rejeter. Complete `business_logic.scan`, dont les trois verifications de commerce en ligne, redigees en texte libre, ne pouvaient rien tester d'elles-memes et ne decrivaient qu'un seul metier. |
| `business_logic.scan` | — | — | T1190 | stdlib | **Pentest seulement.** Contrôles semi-automatisés de logique métier (quantité négative, prix altéré, cumul de coupons) par une sonde DEVIS non destructive et un `anomaly_marker` ; sinon note « revue manuelle » (`skipped`). CWE-840. |
| `cache_poisoning.probe` | — | — | T1190 | stdlib | Oracle d'empoisonnement de cache à PREUVE : un en-tête NON CLÉ (`X-Forwarded-Host`…) portant un marqueur bénin est reflété dans une réponse CACHEABLE. Cache-buster unique, rien de nuisible ne persiste. Sinon tested. CWE-525. |
| `cmdi.probe` | — | — | T1059 | stdlib | Oracle d'injection de commande à PREUVE BÉNIGNE : marqueur echo/arithmétique dont la sortie UNIQUE revient ; jamais de commande nuisible. Sinon tested. CWE-78. |
| `cors.credentials` | oui | — | T1539 | stdlib | Oracle CORS-credentials à PREUVE : ACAO reflète l'origine attaquante (pas `*`) ET ACAC=true sur un endpoint authentifié. Sinon tested. CWE-942. |
| `creds.verify` | oui | — | T1078 | stdlib | Oracle à PREUVE : un secret exposé authentifie-t-il ? L'anonyme est refusé, le secret passe, le même secret altéré est refusé. GET/HEAD seuls, valeur jamais journalisée. Sinon tested. CWE-798. |
| `cspt.redirect` | oui | — | T1190 | stdlib | PROUVE un Client-Side Path Traversal par DIFFERENTIEL DE PROFONDEUR : le meme canari est envoye avec et sans `../`, et l'on compare les chemins REELLEMENT emis par le navigateur. Preuve = le chemin de la sonde traversal porte strictement moins de segments — la normalisation a bien eu lieu et la requete authentifiee est partie ailleurs. |
| `csrf.state_change` | — | — | T1204 | stdlib | Oracle CSRF à PREUVE CIBLÉE (non destructif) : `vulnerable` UNIQUEMENT pour une action CRITIQUE sans anti-CSRF ET SameSite confirmé absent. Les attributs du cookie sont lus sur une session neuve. Détection seule. CWE-352. |
| `demo.fingerprint` | — | — | T1595 | aucune | Module de démonstration — illustre le pipeline (plan→ROE→dry/fire→finding→ledger) sans aucun I/O réseau. |
| `evasion.discover` | — | — | T1594 | browser-automation:8080 | Découverte d'endpoints derrière WAF via browser-automation : franchit le challenge managé puis extrait DOM/JS/XHR in-scope, émis avec le marqueur de découverte. |
| `evasion.idor_intercept` | oui | — | T1190 | browser-automation:8080 | Arme l'interception IDOR en vol via browser intercept-modify (substitution d'identifiant) — preuve via `/intercept-dump`. CWE-639. |
| `evasion.turnstile` | — | — | T1556 | browser-automation:8080 | Franchit le Cloudflare Turnstile interactif via vision-click-os (détection template + clic OS X11) — enabler d'accès. |
| `evasion.xhr` | — | — | T1190 | browser-automation:8080 | Observation des requêtes XHR via la session browser-automation (capture-start/dump) — contournement WAF/DataDome. |
| `framework.exposure` | — | — | T1592.002 | stdlib | Exposition de framework : Spring Actuator, `__NEXT_DATA__` de Next.js, Laravel Telescope/Horizon/Ignition. PREUVE = surface joignable qui FUIT configuration ou données (secret rédigé). Sinon tested. CWE-200. |
| `fuzz.wfuzz` | — | — | T1595 | wfuzz (bin/docker) | **Pentest seulement.** Fuzzing de contenu/paramètres web (mot-clé `FUZZ`, 404 masqués). Wordlist fournie par l'opérateur (`params.wordlist`). |
| `graphql.access` | — | — | T1190 | stdlib | Oracle GraphQL à PREUVE DEUX-COMPTES-OPÉRATEUR : introspection (informatif) + BOLA objet/champ (A lit l'objet de B, tous deux détenus par l'opérateur ; anon refusé). Sinon tested. CWE-639. |
| `header_injection.probe` | — | — | T1190 | stdlib | Oracle d'injection d'en-tête/d'hôte à PREUVE BÉNIGNE : un en-tête injecté apparaît dans la réponse (CRLF, CWE-113) ou le marqueur d'hôte est reflété dans le corps/`Location` (CWE-644). Sinon tested. |
| `jwt.weakness` | — | — | T1606 | stdlib | Oracle JWT à PREUVE COMPTE-OPÉRATEUR : alg=none, confusion RS256→HS256, secret HMAC faible (liste bornée), injection kid. PREUVE = jeton forgé accepté POUR LE COMPTE OPÉRATEUR. Sinon tested. CWE-347. |
| `llm.prompt_injection` | — | — | T1059 | stdlib | Eprouve la frontiere de confiance entre les instructions systeme d'une application a modele de langage et l'entree utilisateur. Huit sondes, classees par rendement : sortie non assainie (un XSS dont la charge transite par le modele), amorce de completion, contrainte de formatage, fuite par narration, fuite a faible signal, evasion par fragments, deflexion de tache, confusion de delimiteur. Les canaris sont INERTES — ce n'est pas un outil de jailbreak et il ne demande jamais de contenu nuisible. |
| `lucene.probe` | — | — | T1190 | stdlib | Oracle d'injection de recherche (Lucene/Elasticsearch) à PREUVE : rupture de syntaxe bénigne levant une erreur absente de la référence, OU différentiel booléen. Aucun dump. Sinon tested. CWE-943. |
| `massassign.params` | — | — | T1078 | stdlib | PROUVE qu'une API desserialise en bloc en acceptant un champ privilegie que le formulaire n'expose pas. Trois points : etat de reference lu AVANT, injection d'un CANARI inerte, persistance verifiee a la relecture. La valeur injectee n'a aucun pouvoir — prouver que `role` est assignable n'exige pas d'ecrire `admin`. |
| `mobile.apk` | — | — | T1406 | MobSF / apktool (externes) | **Pentest seulement.** RENVOIE vers des outils externes pour l'analyse statique hors-ligne d'un APK et de sa logique d'achat intégré. Aucun exploit natif Forge. |
| `msf.module` | oui | — | T1210 | msfrpcd | Pilote msfrpcd (RPC msgpack) : lance le module MSF choisi par l'opérateur, PROUVE la réussite (session ouverte / CheckCode confirmée), promeut `vulnerable` QU'AVEC preuve — sinon reported_by_tool. Scope-guard + plancher exploit. |
| `network.ftp` | — | — | T1046 | nmap / msfrpcd | **Pentest seulement.** FTP anonyme et énumération : RENVOIE vers nmap NSE (`ftp-anon`) ou `msf.module`. Non destructif, aucun exploit natif. |
| `network.smb` | oui | — | T1210 | msfrpcd | **Pentest seulement.** SMB / EternalBlue (MS17-010) : RENVOIE vers le connecteur gouverné `msf.module` (exige `allow_exploit`). Aucun exploit natif. |
| `network.ssh` | oui | — | T1110.001 | nmap / msfrpcd | **Pentest seulement.** Test d'authentification SSH avec des identifiants de l'OPÉRATEUR : RENVOIE vers `msf.module` (`ssh_login`) ou nmap NSE. Authentification active, donc `allow_exploit`. |
| `nosql.probe` | — | — | T1190 | stdlib | Oracle d'injection NoSQL à PREUVE : différentiel d'OPÉRATEUR (Mongo `$ne`/`$gt`/`$regex` élargissent, `$eq`/`$lt` restreignent). Aucun dump, hash et statut seulement. Sinon tested. CWE-943. |
| `oauth.flow` | — | — | T1528 | stdlib | Oracle du FLUX OAuth/OIDC à PREUVE MINIMALE sur le flux de l'opérateur : contournement de `redirect_uri` (CWE-601), `state` non imposé (CWE-352), rétrogradation PKCE (CWE-287). Redirections NON suivies ; le jeton lui-même relève de `jwt.weakness`. Sinon tested. |
| `origin.find` | — | — | T1590.005 | subfinder+httpx | Trouve l'IP d'origine derrière un CDN/WAF (subfinder + préfixes passifs → DNS → drop-CF → vérif Host-header) — bypass WAF si l'origine est joignable. Tir **borné à 600 s** (`origin.MAX_RUNTIME`, annoncée au moteur via `max_runtime`, rabotée au budget restant) : ce que la borne coupe sort en `skipped` compté, jamais en « rien trouvé ». |
| `ormleak.filter` | — | — | T1190 | stdlib | PROUVE qu'une API de recherche laisse filtrer sur un champ qu'elle n'expose pas, ce qui en fait un oracle booleen sur son contenu. Trois points : le discriminant existe sur un champ connu, un champ sensible est ACCEPTE comme critere, et il discrimine lui aussi. S'arrete la — prouver qu'on peut lire n'exige pas de lire. |
| `parserdiff.unicode` | — | — | T1027 | stdlib | PROUVE un ecart de normalisation Unicode entre le filtre en amont (WAF) et l'application. Differentiel a trois points : le marqueur nu passe, sa variante ASCII sensible est refusee, sa variante CONFUSABLE passe ET revient normalisee en ASCII. C'est la conjonction des trois qui prouve — l'ecart ENTRE les deux lectures est la vulnerabilite, pas l'un des deux resultats pris seul. |
| `path.traversal` | — | — | T1190 | stdlib | Oracle path-traversal à PREUVE BÉNIGNE : lit un CANARI non sensible via traversal (jamais de fichier système). PREUVE = le marqueur bénin revient. Sans marqueur, il relit par traversée un fichier que le site sert déjà à tous (feuille de style, script). Sinon tested. CWE-22. |
| `prototype_pollution.probe` | — | — | T1190 | stdlib | Oracle de pollution de prototype à PREUVE BÉNIGNE : un marqueur de propriété (`__proto__[MARK]=VAL`) dont l'effet n'apparaît QUE par le vecteur proto. Aucun gadget exploité. Sinon tested. CWE-1321. |
| `race.condition` | — | — | T1190 | stdlib | Oracle de course/TOCTOU à PREUVE sur le compte de l'OPÉRATEUR : une petite rafale bornée de requêtes parallèles montre qu'une action à usage limité réussit PLUS que son quota. Ressource propre seulement, jamais un DoS. Sinon tested. CWE-362/367. |
| `rce.probe` | oui | — | T1059 | stdlib | **Pentest seulement.** Oracle RCE GOUVERNÉ à PREUVE BÉNIGNE (sortie echo/arithmétique unique), derrière le plancher exploit/fort-impact (`allow_exploit`, `allow_high_impact`). Non destructif. Sinon tested. CWE-78. |
| `recon.amass` | — | — | T1590 | amass (bin/docker) | **Pentest seulement.** Énumération PASSIVE de sous-domaines (OWASP amass) ; assets re-validés contre le scope. |
| `recon.client_sinks` | — | — | T1595 | stdlib | Lit le JavaScript de MEME ORIGINE et en extrait les couples source -> puits (XSS DOM) et les chemins d'API a segment construit (Client-Side Path Traversal). Aucun oracle ne LISAIT le code client : les deux classes qui paient le mieux sont precisement celles qui se trouvent en lisant, pas en arrosant des parametres devines. |
| `recon.content` | — | — | T1595.003 | ffuf (local) | Découverte ACTIVE de contenu/routes web via ffuf — scope-locked, rate-limité, lecture seule. **Producteur de surface** : les routes in-scope portent `DISCOVERY_ENDPOINT_MARKER` et sont chaînées vers les oracles (sélection partagée : interrogeables d'abord, non-cibles d'infra écartées, cap `crawl_max_endpoints`). ffuf absent → skipped. |
| `recon.crawl` | — | — | T1594 | stdlib | Explore le site de lien en lien **avec la session gouvernée** et émet les pages trouvées. GET seulement, sur l'origine de la cible ; aucun formulaire soumis, aucun lien de déconnexion ou de suppression suivi. |
| `recon.curl` | — | — | T1595 | curl (bin/docker) | **Pentest seulement.** Sonde HTTP gouvernée : la réponse va sur stdout, jamais d'écriture de fichier, d'upload, de proxy ni de données POST. Méthode, en-tête et délai par `params`. |
| `recon.dig` | — | — | T1590.002 | dig (bin/docker) | **Pentest seulement.** Requête DNS PASSIVE gouvernée (`dig +short`) : `params.record_type`, `params.resolver` optionnel. Les options de fichier (`-f`/`-k`) sont refusées. |
| `recon.dns` | — | — | T1590.002 | stdlib socket (dnspython/dig opt.) | Résolution DNS (A/AAAA/CNAME/MX/TXT/NS) des hôtes in-scope. Backend dnspython > dig > socket ; impossible → skipped. |
| `recon.dnsx` | — | — | T1590.002 | dnsx (bin/docker) | **Pentest seulement.** Énumération DNS de sous-domaines. La wordlist est REQUISE (liste en ligne `www,mail,dev` acceptée) : sans elle, saut nommé et zéro processus. |
| `recon.feroxbuster` | — | — | T1595.003 | feroxbuster (bin/docker) | **Pentest seulement.** Découverte de contenu/routes, chemins re-validés contre le scope. NON AUTHENTIFIÉ : il n'emporte pas la session gouvernée, voir [Configuration](CONFIGURATION.fr.md#pourquoi-les-crawlers-externes-nont-pas-la-session). |
| `recon.forms` | — | — | T1595 | stdlib | **Pentest seulement.** Lit les FORMULAIRES d'une page du périmètre et émet leurs champs : un crawler trouve des chemins, pas des paramètres, et sans eux les oracles à injection n'ont pas de cible. |
| `recon.gau` | — | — | T1596 | gau (bin/docker) | **Pentest seulement.** URLs d'archive (Wayback/CommonCrawl), re-validées contre le scope et émises comme points d'entrée pour les oracles à injection. Saut propre sur une IP littérale. |
| `recon.gobuster_dns` | — | — | T1590.002 | gobuster (bin/docker) | **Pentest seulement.** Énumération DNS de sous-domaines (gobuster 3.x). Wordlist REQUISE par `params.wordlist`, `params.resolver` optionnel. |
| `recon.graphql` | — | — | T1595 | stdlib | Lit le schéma d'une API GraphQL et émet un constat par argument injectable, champs des objets d'entrée compris (`createUser(input: {email})`). N'injecte rien. Les mutations dont le nom annonce une suppression ne sont pas proposées ; une campagne ordinaire n'en propose aucune (param `mutations` : `true` ou `"all"`). |
| `recon.httpx` | — | — | T1595 | httpx (bin/docker) | Fingerprint HTTP (httpx) : status, titre, techno détectées. |
| `recon.js_endpoints` | — | — | T1594 | stdlib | Récupère les pages in-scope et extrait routes/URLs d'API référencées dans leur JavaScript, morceaux chargés à la demande (Vite, webpack) et chemins à partie variable (`/users/${id}`) compris. Endpoints jamais appelés. |
| `recon.katana` | — | — | T1594 | katana (bin/docker) | **Pentest seulement.** Crawler de points d'entrée, URLs re-validées contre le scope et transmises aux oracles à injection. NON AUTHENTIFIÉ (même limite que `recon.feroxbuster`) ; pour la session gouvernée, utiliser `recon.crawl`. |
| `recon.naabu` | — | — | T1046 | naabu (bin/docker) | **Pentest seulement.** Scan de ports rapide, `host:port` ouverts re-validés contre le scope. Les ports confirmés HTTP deviennent des cibles web. |
| `recon.nmap` | — | — | T1046 | nmap (bin/docker) | Découverte des services exposés (`nmap -sV`) sur le top 1000 ports par défaut. Param opt-in `full_ports` → `-p-` (scan complet 1-65535, prime sur `ports`/`top_ports`). |
| `recon.secrets` | — | — | T1552.001 | trufflehog/gitleaks | Détecte les SECRETS EXPOSÉS dans les assets in-scope joignables (bundles JS, config) via trufflehog OU gitleaks. Secret redacté. Absent/KO → skipped. |
| `recon.subdomains` | — | — | T1590 | stdlib (crt.sh) | Énumération PASSIVE de sous-domaines (crt.sh CT + passive DNS optionnel), verrouillée aux racines in-scope. |
| `recon.subfinder` | — | — | T1590 | subfinder (bin/docker) | **Pentest seulement.** Énumération PASSIVE de sous-domaines ; assets re-validés contre le scope. |
| `recon.tech` | — | — | T1592.002 | stdlib (httpx opt.) | Fingerprint techno depuis les réponses HTTP (Server/X-Powered-By/cookies/meta) ; enrichi par httpx si dispo. Passif, in-scope. |
| `recon.urls` | — | — | T1596 | stdlib (Wayback) | Découverte PASSIVE d'URLs historiques (Wayback CDX / CommonCrawl), filtrée aux racines déclarées. Aucune URL requêtée. |
| `recon.waf` | — | — | T1590 | stdlib (wafw00f opt.) | Identifie le WAF/CDN devant un hôte in-scope (heuristique passive + wafw00f si présent). Fingerprint INFORMATIF. |
| `recon.wafw00f` | — | — | T1590 | wafw00f (binaire seul) | **Pentest seulement.** Identifie le WAF/CDN devant la cible. Aucune image officielle : binaire seul (dans l'image `full`). |
| `recon.whatweb` | — | — | T1592.002 | whatweb (binaire seul) | **Pentest seulement.** Empreinte des technologies web (bannières, CMS, frameworks). Aucune image officielle : binaire seul (dans l'image `full`). |
| `redirect.open` | — | — | T1204.001 | stdlib | Oracle open-redirect à PREUVE IMPACTANTE : `vulnerable` UNIQUEMENT si cible attaquant-contrôlée ET chaînable à un sink sensible (OAuth/token/email). Redirections non suivies. Sinon tested. CWE-601. |
| `request_smuggling.probe` | — | — | T1190 | stdlib | Oracle de request smuggling à PREUVE DE TEMPS : une variante CL.TE/TE.CL ambiguë BLOQUE un back-end vulnérable. Sonde auto-contenue, aucune requête d'autrui empoisonnée. Sinon tested. CWE-444. |
| `rfi.probe` | — | — | T1190 | stdlib | Oracle RFI à PREUVE BÉNIGNE : injecte l'URL d'un marqueur inoffensif contrôlé par l'opérateur ; PREUVE = son contenu est INCLUS dans la réponse. Sinon tested. CWE-98. |
| `sidechannel.shape` | — | — | T1592 | stdlib | Oracle de CANAL AUXILIAIRE par forme de réponse (XS-Leak / length-leak) : PREUVE = la forme (statut/ETag/longueur) du PRÉSENT est stable ET diffère de l'ABSENT, révélant un oracle d'existence sur l'état d'un tiers. Read-only, bénin. Sinon tested. CWE-203. |
| `sqli.probe` | — | — | T1190 | stdlib | Oracle SQLi à PREUVE : différentiel BOOLÉEN fiable et/ou version SGBD error-based UNIQUEMENT (jamais de dump). sqlmap optionnel. Sinon tested. CWE-89. |
| `sqli.sqlmap` | oui | — | T1190 | sqlmap (binaire seul) | **Pentest seulement.** Exploitation SQLi, GARDÉE par `allow_exploit`. Résultats en `reported_by_tool`. Aucune image officielle : binaire seul (dans l'image `full`). |
| `ssrf.callback` | oui | — | T1190 | stdlib + collecteur callback | Oracle SSRF à PREUVE : injecte une URL de callback unique et confirme la réception côté collecteur. Pas de callback → tested (jamais vuln aveugle). CWE-918. |
| `ssrf.cloud_metadata` | — | — | T1190 | stdlib (collecteur de callback opt.) | Oracle SSRF vers les métadonnées cloud (AWS/GCP/Azure) à PREUVE BÉNIGNE : signature de contenu dans la réponse (identifiant rédigé) OU callback confirmé. Verrouillé au scope. Sinon tested. CWE-918. |
| `ssrf.redirect_loop` | — | — | T1190 | stdlib | Rend VISIBLE un SSRF aveugle par une boucle de redirection a codes incrementaux (302, 303, … 311), qui pousse le client HTTP de la cible hors des codes qu'il sait traiter : il entre en erreur et divulgue la chaine, reponse interne comprise. Preuve a trois points — atteinte, aveuglement de la sonde directe, visibilite par la boucle — et evidence MASQUEE. |
| `ssrf.xspa` | — | — | T1190 | stdlib | Oracle de scan de ports par SSRF à PREUVE DIFFÉRENTIELLE, contre la cible du périmètre seulement : joignabilité de ports internes comparée à deux références fermées. Réponse qui ne varie pas ⇒ skipped. CWE-918. |
| `ssti.errors` | — | — | T1190 | stdlib | Oracle SSTI AVEUGLE par le canal d'erreur (« Successful Errors ») : preuve par conjonction — une erreur ARITHMÉTIQUE apparaît sur N*M/0 (test) mais pas sur le marqueur inerte (contrôle) ni le témoin. HIGH si le produit fuite dans l'erreur, sinon MEDIUM. Aucune exécution de code. Sinon tested. CWE-1336. |
| `ssti.eval` | — | — | T1190 | stdlib | Oracle SSTI à PREUVE BÉNIGNE : injecte un produit arithmétique unique ; PREUVE = le produit ÉVALUÉ est réfléchi. Aucune exécution de code. Sinon tested. CWE-1336. |
| `subdomain.takeover` | — | — | T1584.001 | stdlib | Oracle de prise de contrôle de sous-domaine à PREUVE MINIMALE : CNAME pendant vers un service tiers NON RÉCLAMÉ. Ne réclame JAMAIS la ressource. Sinon tested. CWE-350. |
| `upload.unrestricted` | — | — | T1190 | stdlib | Oracle FILE UPLOAD à PREUVE BÉNIGNE : téléverse un fichier INERTE (marqueur texte, aucun code) sous des noms qui contournent les filtres d'extension/MIME ; PREUVE = le marqueur est RESSERVI, avec extension dangereuse préservée ou Content-Type rendant. Aucun webshell n'est jamais construit. Sinon tested. CWE-434. |
| `web.nikto` | — | — | T1595.002 | nikto (bin/docker) | **Pentest seulement.** Scanner de serveur web : mauvaises configurations et fichiers exposés, `reported_by_tool`. |
| `web.nuclei` | — | — | T1595.002 | nuclei (bin/docker) | Scan de vulnérabilités par templates nuclei (medium/high/critical). |
| `web.security_headers` | — | — | T1595.002 | stdlib | Audit des en-têtes HTTP de sécurité (CSP/X-Frame-Options/nosniff/Referrer-Policy/HSTS sur https/Permissions-Policy) + cookies non sécurisés (Secure/HttpOnly/SameSite). Un finding INFO/LOW par écart, status=tested (jamais vulnerable). CWE-693. |
| `web.testssl` | — | — | T1595.002 | testssl.sh (bin/docker) | **Pentest seulement.** Audit TLS : protocoles et chiffrements faibles, CVE TLS, `reported_by_tool`. |
| `web.wpscan` | — | — | T1595.002 | wpscan (docker) | **Pentest seulement.** Scanner WordPress : plugins, thèmes, vulnérabilités, `reported_by_tool`. Jeton d'API optionnel (`params.wpscan_token`). |
| `web.zap_baseline` | — | — | T1595.002 | OWASP ZAP (docker) | **Pentest seulement.** Scan de référence PASSIF (spider + règles passives, aucune attaque active) ; alertes en `reported_by_tool`. |
| `xss.dalfox` | — | — | T1059 | dalfox (bin/docker) | **Pentest seulement.** Scanner XSS (dalfox 3.x) : PoC de reflet/DOM en `reported_by_tool`, à PROUVER par un oracle. |
| `xss.execution` | oui | — | T1059 | browser-automation:8080 | Oracle d'EXÉCUTION XSS par le navigateur gouverné : injecte un marqueur inerte et confirme qu'il a TOURNÉ en lisant le DOM vivant. Voit le XSS DOM/SPA que la réponse serveur ne montre pas. Sans navigateur ⇒ skipped. CWE-79. |
| `xss.reflected` | — | — | T1059 | stdlib | Oracle Reflected XSS à PREUVE BÉNIGNE : marqueur unique réfléchi NON échappé en contexte JS-exécutable. L'exécution réelle + la chaînabilité exigent le module navigateur/évasion. Sinon tested. CWE-79. |
| `xss.stored` | — | — | T1059 | browser-automation:8080 | Oracle XSS stocké/DOM à PREUVE BÉNIGNE : enregistre un marqueur unique avec le compte de l'opérateur et confirme qu'il revient NON échappé dans une AUTRE vue rendue. Sans navigateur ⇒ skipped. CWE-79. |
| `xxe.probe` | — | — | T1190 | stdlib (collecteur de callback opt.) | Oracle XXE à PREUVE BÉNIGNE : entité externe ⇒ callback de l'opérateur OU canari inoffensif renvoyé. Refuse les fichiers sensibles. Sinon tested. CWE-611. |

## Gouvernance des connecteurs

Un administrateur peut **désactiver** (« désinstaller ») un connecteur depuis la console — il est
alors SKIP au tir **même si son binaire/service est présent**, y compris quand c'est le planner (et
non `--modules`) qui l'a choisi. Voir [Administration → Gouvernance des connecteurs](ADMINISTRATION.fr.md#3-gouvernance-des-connecteurs-installerdésinstaller)
et `POST /api/modules/:kind` dans la [Référence API](HTTP_API.fr.md).

## Connecteurs opérateur (outils standards pilotés)

Forge n'ajoute aucune capacité offensive propre : deux connecteurs **pilotent** des outils que
l'opérateur exécute déjà, et **mappent** leurs résultats en Findings derrière la même gate ROE. Tous
deux sondent leur service **à fire-time** (jamais au catalogue) et s'auto-neutralisent si le service
est injoignable.

| Module | Outil piloté | Variables d'env (défauts) |
|---|---|---|
| `msf.module` | **msfrpcd** (RPC msgpack) — lance le module MSF choisi par l'opérateur ; aucun payload généré par Forge | `MSF_RPC_HOST` (127.0.0.1) · `MSF_RPC_PORT` (55553) · `MSF_RPC_USER` (msf) · `MSF_RPC_PASS` · `MSF_RPC_SSL` (true) · `MSF_RPC_TOKEN` |
| `burp.scan` | **REST API Burp Suite** Pro/Enterprise — lance un scan in-scope, rapatrie les issues | `BURP_API_URL` (http://127.0.0.1:1337) · `BURP_API_KEY` |

Gouvernance : `msf.module` déclare `exploit=True` (fail-safe → l'engine exige `allow_exploit`) ;
`burp.scan` reste `exploit=False` mais émet `reported_by_tool` (jamais `vulnerable` sans preuve
d'exploitabilité — comme nuclei). `forge doctor` indique lesquels sont joignables. Configuration :
[Configuration §1.9](CONFIGURATION.fr.md#19-connecteurs-opérateur-optionnels).
