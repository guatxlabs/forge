// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mise en page COMMUNE des livrables HTML de la console (rapport d'essai, rapport d'engagement).
//!
//! MIROIR de `forge/report_engagement.py` : mêmes textes, même ordre, même feuille
//! (`console/assets/report/` et `forge/report_assets/` sont identiques octet pour octet, gardé par
//! `tests/test_report_assets_parity.py`). Les deux rapports avaient chacun leur gabarit : ils
//! partagent désormais ces fonctions, un seul endroit à corriger.
//!
//! Tout texte dynamique est échappé ICI. La RÉDACTION des secrets, elle, est faite en amont (elle est
//! distincte de l'échappement : `html_escape` ne masque rien).

use crate::html_escape as e;
use serde_json::Value;

/// Style du rapport, polices comprises : le document reste autonome (aucune ressource externe).
pub(crate) const REPORT_CSS: &str = concat!(
    "<style>\n",
    include_str!("../../assets/report/polices.css"),
    include_str!("../../assets/report/rapport.css"),
    "</style>"
);
/// Quetzal de la page de garde, tracé pour le papier (pas de halo ni de dégradé).
pub(crate) const QUETZAL: &str = include_str!("../../assets/report/quetzal-imprime.svg");

/// (sévérité, classe CSS, libellé, ce que le commanditaire doit en comprendre), de la pire à la moindre.
const GRAVITES: [(&str, &str, &str, &str); 5] = [
    ("CRITICAL", "critique", "Critique", "Prise de contrôle ou accès massif aux données. À corriger immédiatement."),
    ("HIGH", "elevee", "Élevée", "Atteinte directe aux données ou aux comptes. À corriger en priorité."),
    ("MEDIUM", "moyenne", "Moyenne", "Exploitation sous conditions, ou effet limité. À corriger dans le cycle courant."),
    ("LOW", "faible", "Faible", "Effet réduit. À corriger à l'occasion d'une évolution."),
    ("INFO", "info", "Information", "Observation sans effet démontré. Aucune correction exigée."),
];

/// Rang dans [`GRAVITES`] ; une sévérité inconnue est de l'information (comme côté Python).
fn rang(sev: &str) -> usize {
    let s = sev.trim().to_ascii_uppercase();
    GRAVITES.iter().position(|g| g.0 == s).unwrap_or(4)
}

pub(crate) fn gravite_html(sev: &str) -> String {
    let g = GRAVITES[rang(sev)];
    format!("<span class=\"{}\">{}</span>", g.1, g.2)
}

/// Un constat prêt à rendre (texte brut, déjà rédigé, pas encore échappé).
#[derive(Default, Clone)]
pub(crate) struct Constat {
    pub(crate) title: String,
    pub(crate) target: String,
    pub(crate) severity: String,
    pub(crate) classe: String,
    pub(crate) cwe: String,
    pub(crate) cvss: String,
    pub(crate) mitre: String,
    pub(crate) status: String,
    pub(crate) tool: String,
    pub(crate) evidence: String,
    pub(crate) poc: String,
    pub(crate) fix: String,
}

impl Constat {
    fn statut(&self) -> String {
        let s = self.status.trim().to_lowercase();
        if s.is_empty() { "tested".into() } else { s }
    }
    fn prouve(&self) -> bool {
        matches!(self.statut().as_str(), "vulnerable" | "submitted" | "accepted" | "confirmé" | "confirmed")
    }
    fn etat(&self) -> String {
        match self.statut().as_str() {
            "vulnerable" | "submitted" | "accepted" => "Confirmé par une preuve".into(),
            "confirmé" | "confirmed" => "Confirmé".into(),
            "tested" => "Testé, exploitation non démontrée".into(),
            "reported_by_tool" => "Signalé par un outil, non vérifié à la main".into(),
            "informative" => "Informatif".into(),
            "invalid" => "Écarté".into(),
            _ => self.status.clone(),
        }
    }
    fn titre(&self) -> &str {
        if self.title.is_empty() { "Sans titre" } else { &self.title }
    }
}

/// Les constats triés par nature. Un `skipped` n'est PAS un constat : il dit qu'une vérification n'a
/// pas eu lieu. Le ranger parmi les constats gonflait le compte et cachait la limite.
#[derive(Default)]
pub(crate) struct Partage {
    /// du plus grave au moindre, puis par classe ; le numéro affiché est l'indice + 1.
    pub(crate) constats: Vec<Constat>,
    pub(crate) tenus: Vec<Constat>,
    pub(crate) manques: Vec<Constat>,
}

pub(crate) fn partage(tous: Vec<Constat>) -> Partage {
    let mut p = Partage::default();
    for c in tous {
        match c.statut().as_str() {
            "skipped" => p.manques.push(c),
            "not_vulnerable" => p.tenus.push(c),
            _ => p.constats.push(c),
        }
    }
    p.constats.sort_by(|a, b| rang(&a.severity).cmp(&rang(&b.severity)).then_with(|| a.classe.cmp(&b.classe)));
    p
}

/// « 1 constat », « 3 constats » (accord au nombre).
pub(crate) fn pl(n: usize, un: &str, plusieurs: &str) -> String {
    format!("{n} {}", if n < 2 { un } else { plusieurs })
}

fn compte(constats: &[Constat]) -> [usize; 5] {
    let mut n = [0; 5];
    for c in constats {
        n[rang(&c.severity)] += 1;
    }
    n
}

/// Avis d'audit, DÉDUIT des seules données. Un audit incomplet ne rend jamais un avis favorable.
pub(crate) fn avis(p: &Partage, partiel: bool, essais: bool) -> String {
    let n = compte(&p.constats);
    let suite = if partiel { " L'audit est de plus incomplet." } else { "" };
    if n[0] > 0 {
        return format!("Avis : défavorable. {} une correction immédiate.{suite}",
            pl(n[0], "constat critique appelle", "constats critiques appellent"));
    }
    if n[1] > 0 {
        return format!("Avis : défavorable en l'état. {} à corriger en priorité.{suite}",
            pl(n[1], "constat de gravité élevée est", "constats de gravité élevée sont"));
    }
    if n[2] > 0 {
        return format!("Avis : favorable sous réserve de corriger {}.{suite}",
            pl(n[2], "constat de gravité moyenne", "constats de gravité moyenne"));
    }
    if partiel {
        return "Avis : réservé. Une partie des essais n'est pas allée au bout, l'absence de constat grave \
                ne vaut donc pas un bon résultat.".into();
    }
    if !essais {
        return "Avis : non rendu. Aucun essai n'a été enregistré.".into();
    }
    if !p.manques.is_empty() {
        return format!("Avis : réservé. Aucun constat grave, mais {}.",
            pl(p.manques.len(), "vérification n'a pas abouti", "vérifications n'ont pas abouti"));
    }
    "Avis : favorable sur le périmètre testé. Aucun constat de gravité moyenne ou supérieure.".into()
}

fn prose(p: &Partage) -> String {
    let n = compte(&p.constats);
    let total = p.constats.len();
    if total == 0 {
        return "Aucun constat n'a été retenu.".into();
    }
    let noms = [("critique", "critiques"), ("de gravité élevée", "de gravité élevée"),
        ("de gravité moyenne", "de gravité moyenne"), ("de gravité faible", "de gravité faible"),
        ("d'information", "d'information")];
    let parts: Vec<String> = (0..5).filter(|i| n[*i] > 0).map(|i| pl(n[i], noms[i].0, noms[i].1)).collect();
    let prouves = p.constats.iter().filter(|c| c.prouve()).count();
    let suite = if prouves == 0 { "Aucun n'est confirmé par une preuve d'exploitation.".to_string() }
        else if prouves == total { "Tous sont confirmés par une preuve.".to_string() }
        else { format!("{} par une preuve.", pl(prouves, "est confirmé", "sont confirmés")) };
    format!("L'audit retient {} : {}. {suite}", pl(total, "constat", "constats"), parts.join(", "))
}

/// Ouverture du document jusqu'à `<body>`.
pub(crate) fn tete(h: &mut String, lang: &str, titre: &str) {
    h.push_str(&format!("<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>", e(titre)));
    h.push_str(REPORT_CSS);
    h.push_str("</head><body>");
}

/// Fiche clé/valeur. Une valeur vide n'est pas affichée ; `code` la compose en chasse fixe.
pub(crate) fn fiche(h: &mut String, rows: &[(&str, String, bool)]) {
    h.push_str("<table class=\"fiche\"><tbody>");
    for (k, v, code) in rows.iter().filter(|r| !r.1.is_empty()) {
        let v = if *code { format!("<code>{}</code>", e(v)) } else { e(v) };
        h.push_str(&format!("<tr><th scope=\"row\">{}</th><td>{v}</td></tr>", e(k)));
    }
    h.push_str("</tbody></table>");
}

/// Tableau. Les en-têtes préfixés `#` sont des colonnes de nombres. Cellules DÉJÀ en HTML.
pub(crate) fn table(h: &mut String, heads: &[&str], rows: &[Vec<String>]) {
    let cls = |i: usize| if heads[i].starts_with('#') { " class=\"n\"" } else if heads[i] == "Réf." { " class=\"cle\"" } else { "" };
    h.push_str("<table><thead><tr>");
    for (i, t) in heads.iter().enumerate() {
        h.push_str(&format!("<th{}>{}</th>", cls(i), e(t.trim_start_matches('#'))));
    }
    h.push_str("</tr></thead><tbody>");
    for r in rows {
        h.push_str("<tr>");
        for (i, c) in r.iter().enumerate() {
            h.push_str(&format!("<td{}>{c}</td>", cls(i)));
        }
        h.push_str("</tr>");
    }
    h.push_str("</tbody></table>");
}

pub(crate) fn code(s: &str) -> String {
    format!("<code>{}</code>", e(s))
}

/// Page de garde. `embleme` est du HTML de confiance (SVG embarqué ou `<img>` déjà échappé) ; la
/// `reserve` (partialité) BORNE tout ce qui suit, elle se lit donc dès la garde, AVANT le titre
/// d'aucune partie.
pub(crate) fn garde(h: &mut String, embleme: &str, objet: &str, reserve: &str, rows: &[(&str, String, bool)]) {
    h.push_str("<section class=\"garde\">");
    h.push_str(embleme);
    h.push_str(&format!("<h1 class=\"cover-title\">Audit de sécurité</h1><p class=\"objet\">{}</p>", e(objet)));
    if !reserve.is_empty() {
        h.push_str(&format!("<p class=\"reserve\">{}</p>", e(reserve)));
    }
    fiche(h, rows);
    h.push_str("</section>");
}

/// Avis, prose, constats à traiter d'abord, tableau des gravités.
pub(crate) fn synthese(h: &mut String, p: &Partage, partiel: bool, essais: bool, intro: &str) {
    h.push_str(&format!("<p class=\"avis\">{}</p>", e(&avis(p, partiel, essais))));
    h.push_str(&format!("<p>{}</p>", e(format!("{intro} {}", prose(p)).trim())));
    let graves: Vec<String> = p.constats.iter().enumerate().filter(|(_, c)| rang(&c.severity) < 2).take(3)
        .map(|(i, c)| format!("C-{:02}, {} ({})", i + 1, c.titre(),
            if c.target.is_empty() { "cible non précisée" } else { &c.target }))
        .collect();
    if !graves.is_empty() {
        h.push_str("<p>À traiter en premier :</p><ul>");
        for g in &graves {
            h.push_str(&format!("<li>{}</li>", e(g)));
        }
        h.push_str("</ul>");
    }
    if !p.manques.is_empty() {
        h.push_str(&format!("<p>{}. Voir la partie « Limites de cet audit ».</p>",
            pl(p.manques.len(), "vérification n'a pas abouti", "vérifications n'ont pas abouti")));
    }
    let n = compte(&p.constats);
    let rows: Vec<Vec<String>> = GRAVITES.iter().enumerate()
        .map(|(i, g)| vec![gravite_html(g.0), n[i].to_string(), e(g.3)]).collect();
    table(h, &["Gravité", "#Constats", "Ce que cela veut dire"], &rows);
}

pub(crate) fn sommaire(h: &mut String, entrees: &[(&str, &str)]) {
    h.push_str("<nav class=\"toc\"><h3>Sommaire</h3><ol>");
    for (ancre, titre) in entrees {
        h.push_str(&format!("<li><a href=\"#{ancre}\">{}</a></li>", e(titre)));
    }
    h.push_str("</ol></nav>");
}

/// Tableau récapitulatif puis une fiche par constat.
pub(crate) fn constats(h: &mut String, p: &Partage) {
    if p.constats.is_empty() {
        h.push_str("<p>Aucun constat n'a été retenu.</p>");
        return;
    }
    let recap: Vec<Vec<String>> = p.constats.iter().enumerate().filter(|(_, c)| rang(&c.severity) < 4)
        .map(|(i, c)| vec![format!("C-{:02}", i + 1), e(c.titre()), e(&c.target), gravite_html(&c.severity)])
        .collect();
    if recap.len() > 1 {
        table(h, &["Réf.", "Constat", "Cible", "Gravité"], &recap);
        let infos = p.constats.len() - recap.len();
        if infos > 0 {
            h.push_str(&format!("<p>{} à la suite, sans être repris dans ce tableau.</p>",
                pl(infos, "constat d'information figure", "constats d'information figurent")));
        }
    }
    for (i, c) in p.constats.iter().enumerate() {
        let classe_cwe = if c.cwe.eq_ignore_ascii_case(&c.classe) { c.classe.clone() } else {
            [c.classe.as_str(), c.cwe.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", ")
        };
        h.push_str(&format!("<article class=\"constat\"><h3>C-{:02}&ensp;{}</h3>", i + 1, e(c.titre())));
        h.push_str(&format!("<table class=\"fiche\"><tbody><tr><th scope=\"row\">Gravité</th><td>{}{}</td></tr>",
            gravite_html(&c.severity),
            if c.cvss.is_empty() { String::new() } else { format!(", CVSS {}", e(&c.cvss)) }));
        for (k, v, chasse) in [
            ("Type", classe_cwe, false),
            ("Cible", c.target.clone(), true),
            ("État", if rang(&c.severity) == 4 && c.statut() == "tested" { String::new() } else { c.etat() }, false),
            ("Technique", if c.mitre.is_empty() { String::new() } else { format!("ATT&CK {}", c.mitre) }, false),
            ("Outil", c.tool.clone(), true),
        ] {
            if !v.is_empty() {
                let v = if chasse { code(&v) } else { e(&v) };
                h.push_str(&format!("<tr><th scope=\"row\">{k}</th><td>{v}</td></tr>"));
            }
        }
        h.push_str("</tbody></table>");
        if !c.evidence.is_empty() {
            h.push_str(&format!("<h4>Preuve</h4><pre>{}</pre>", e(&c.evidence)));
        }
        if !c.poc.is_empty() {
            h.push_str(&format!("<h4>Reproduction</h4><pre>{}</pre>", e(&c.poc)));
        }
        if c.evidence.is_empty() && c.poc.is_empty() && rang(&c.severity) < 4 {
            h.push_str("<p>Aucune preuve n'est enregistrée pour ce constat : il reste à confirmer.</p>");
        }
        if !c.fix.is_empty() {
            h.push_str(&format!("<h4>Correction</h4><p>{}</p>", e(&c.fix)));
        }
        h.push_str("</article>");
    }
}

/// « Ce qui a résisté » : rien si aucune attaque n'a été menée en vain.
pub(crate) fn resiste(h: &mut String, p: &Partage) {
    if p.tenus.is_empty() {
        return;
    }
    h.push_str("<section id=\"resiste\"><h2>Ce qui a résisté</h2><p>Ces attaques ont été menées sans succès.</p>");
    let rows: Vec<Vec<String>> = p.tenus.iter().map(|c| vec![e(c.titre()), e(&c.target), code(&c.tool)]).collect();
    table(h, &["Attaque", "Cible", "Outil"], &rows);
    h.push_str("</section>");
}

pub(crate) const PORTEE: &str = "<p>L'audit décrit l'état des cibles pendant les essais. Une classe de faille \
absente de ce rapport n'est pas pour autant écartée : seules les vérifications citées ont été faites.</p>";

/// Les vérifications non abouties, UNE PAR UNE (aucune n'est fondue dans un compte).
pub(crate) fn manques(h: &mut String, p: &Partage) {
    if p.manques.is_empty() {
        return;
    }
    h.push_str("<p>Les vérifications suivantes n'ont pas pu être menées à bien. Elles ne permettent aucune \
conclusion, dans un sens ni dans l'autre.</p>");
    let rows: Vec<Vec<String>> = p.manques.iter()
        .map(|c| vec![e(c.titre()), e(&c.target), e(if c.evidence.is_empty() { "Non précisée" } else { &c.evidence })])
        .collect();
    table(h, &["Vérification", "Cible", "Raison"], &rows);
}

/// Matrice de détection à TROIS états (exact / parente approximative / raté), jamais fondus.
pub(crate) fn detection(h: &mut String, a: &Value) {
    let n = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_i64()).unwrap_or(0);
    let s = |v: &Value, k: &str| e(v.get(k).and_then(|x| x.as_str()).unwrap_or("?"));
    let rows: Vec<Vec<String>> = [
        ("Exercées", "techniques_fired"),
        ("Détectées exactement", "techniques_detected"),
        ("Seule la technique parente alerte (non compté comme détecté)", "techniques_parent_approx"),
        ("Non détectées", "techniques_missed"),
    ].iter().map(|(l, k)| vec![e(l), n(a, k).to_string()]).collect();
    table(h, &["Résultat", "#Techniques"], &rows);
    let mut liste = |titre: &str, k: &str, ligne: &dyn Fn(&Value) -> String| {
        if let Some(arr) = a.get(k).and_then(|v| v.as_array()).filter(|x| !x.is_empty()) {
            h.push_str(&format!("<h3>{titre}</h3><ul>"));
            for m in arr {
                h.push_str(&format!("<li>{}</li>", ligne(m)));
            }
            h.push_str("</ul>");
        }
    };
    let alertes = |x: i64| pl(x.max(0) as usize, "alerte", "alertes");
    liste("Techniques non détectées", "missed", &|m| format!("{}, exercée {} fois", s(m, "mitre"), n(m, "fires")));
    liste("Angles morts : seule la technique parente alerte", "parent_approx", &|m| format!(
        "{}, exercée {} fois. Aucune règle ne vise cette sous-technique, seule {} alerte ({}).",
        s(m, "mitre"), n(m, "fires"), s(m, "parent"), alertes(n(m, "parent_alert_count"))));
    liste("Techniques détectées", "detected", &|m| format!("{}, {}, délai de détection {}",
        s(m, "mitre"), alertes(n(m, "alert_count")),
        m.get("mttd_secs").and_then(|v| v.as_i64()).map(|x| format!("{x} s")).unwrap_or_else(|| "non mesuré".into())));
}

/// Annexe d'intégrité du journal (chaîne de custody).
pub(crate) struct Journal<'a> {
    pub(crate) path: &'a str,
    pub(crate) entries: i64,
    pub(crate) alg: &'a str,
    pub(crate) head: &'a str,
    pub(crate) chain_ok: bool,
    pub(crate) why: &'a str,
    pub(crate) pubkey: &'a str,
    /// attribution (rapport d'essai seulement ; vide sinon).
    pub(crate) acteur: String,
}

pub(crate) const TITRE_ANNEXE: &str = "Annexe : intégrité du journal des essais";

pub(crate) fn journal(h: &mut String, j: &Journal) {
    h.push_str(&format!("<section id=\"custody\"><h2>{TITRE_ANNEXE}</h2><p>Chaque action de l'audit est inscrite \
dans un journal dont chaque ligne scelle la précédente (SHA-256). Cette chaîne de custody permet à un tiers de \
vérifier que rien n'a été retiré ni modifié, sans détenir aucun secret.</p>"));
    let integrite = if j.chain_ok { "Valide, chaîne recalculée".to_string() }
        else { format!("ROMPUE : {}", if j.why.is_empty() { "intégrité non vérifiée" } else { j.why }) };
    fiche(h, &[
        ("Intégrité", integrite, false),
        ("Attribution", j.acteur.clone(), false),
        ("Journal", j.path.to_string(), true),
        ("Entrées", j.entries.to_string(), false),
        ("Algorithme", j.alg.to_string(), false),
        ("Dernière empreinte", j.head.to_string(), true),
        ("Clé publique", j.pubkey.to_string(), true),
    ]);
    if !j.path.is_empty() {
        let pk = if j.pubkey.is_empty() { "<clé_publique_hex>" } else { j.pubkey };
        h.push_str(&format!("<p>Commande de vérification :</p><pre>forge ledger verify --ledger {} --pubkey {}</pre>",
            e(j.path), e(pk)));
    }
    h.push_str("</section>");
}

pub(crate) fn mode(m: &str) -> String {
    match m.trim().to_ascii_lowercase().as_str() {
        "grey" | "gray" => "Boîte grise".into(),
        "black" => "Boîte noire".into(),
        "white" => "Boîte blanche".into(),
        "propose" => "Actions soumises à l'accord d'un opérateur".into(),
        "auto" => "Exécution automatique dans les règles d'engagement".into(),
        _ => m.to_string(),
    }
}

/// « 2026-07-03 14:05 » depuis un horodatage ISO ; le texte d'origine s'il n'en est pas un.
pub(crate) fn moment(ts: &str) -> String {
    let b = ts.as_bytes();
    let iso = b.len() >= 16 && b[..16].iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => *c == b'T' || *c == b' ',
        13 => *c == b':',
        _ => c.is_ascii_digit(),
    });
    if iso { format!("{} {}", &ts[..10], &ts[11..16]) } else { ts.to_string() }
}

/// « 3 juillet 2026 » depuis un horodatage ISO ; le texte d'origine s'il n'en est pas un.
pub(crate) fn date(ts: &str) -> String {
    const MOIS: [&str; 12] = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août",
        "septembre", "octobre", "novembre", "décembre"];
    let p: Vec<&str> = ts.get(..10).unwrap_or("").split('-').collect();
    if let [a, m, j] = p[..] {
        if let (Ok(a), Ok(m @ 1..=12), Ok(j)) = (a.parse::<u32>(), m.parse::<usize>(), j.parse::<u32>()) {
            let j = if j == 1 { "1er".to_string() } else { j.to_string() };
            return format!("{j} {} {a}", MOIS[m - 1]);
        }
    }
    ts.to_string()
}
