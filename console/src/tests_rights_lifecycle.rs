// SPDX-License-Identifier: AGPL-3.0-or-later
//! Forge console — ce que devient un droit quand le compte ou l'engagement qui le portait disparaît.
use super::*;
use crate::testutil::*;

fn count(app: &App, sql: &str) -> i64 {
    app.db().query_row(sql, [], |r| r.get(0)).unwrap()
}

async fn new_engagement(app: &App, admin: &HeaderMap) -> i64 {
    let resp = engagements_create(State(app.clone()), conn_info(), admin.clone(),
        Json(json!({"name": "E", "scope_json": {"in_scope": ["a.example.com"]}}))).await.into_response();
    assert_eq!(resp.status(), StatusCode::OK);
    resp_json(resp).await["engagement"]["id"].as_i64().unwrap()
}

/// SQLite redonne l'id d'un compte supprimé au compte créé ensuite : il ne doit rien en hériter.
#[tokio::test]
async fn a_new_account_never_inherits_the_rights_of_a_deleted_one() {
    let ledger = tmp_path("rights-user");
    let (app, _alice, _bob, _fa, fb) = seed_two_tenants(&ledger, &tmp_path("rights-user-b"));
    { let db = app.db(); upsert_user(&db, "root", "admin", &hash_pw("pw")).unwrap(); upsert_user(&db, "carol", "operator", &hash_pw("pw")).unwrap(); }
    let carol = uid_of(&app, "carol");
    grant_tenant(&app, carol, 2, "tenant_admin");
    {
        let db = app.db();
        db.execute("INSERT INTO engagement_grant(user_id,engagement_id,role,created) VALUES(?,2,'admin','')", [carol]).unwrap();
        db.execute("INSERT INTO notification(user_id,kind,text) VALUES(?,'assign','client B')", [carol]).unwrap();
        db.execute("UPDATE finding SET assignee=? WHERE id=?", [carol, fb]).unwrap();
    }
    admin_delete_user(&app, "root", "carol").unwrap();
    { let db = app.db(); upsert_user(&db, "dave", "viewer", &hash_pw("pw")).unwrap(); }
    let dave = uid_of(&app, "dave");
    assert_eq!(dave, carol, "le test n'a de sens que si l'id est redonné");
    for table in ["tenant_grant", "engagement_grant", "notification"] {
        assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM {table} WHERE user_id={dave}")), 0, "{table}");
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM finding WHERE assignee IS NOT NULL"), 0);
    let (tok, _) = create_session(&app, dave);
    assert!(!tenancy::engagement_visible(&app, &bearer_headers(&tok), 2), "dave ne voit pas le tenant B");
}

/// Le ledger d'un engagement supprimé reste sur disque : son id ne doit plus servir, et ni le client ni les
/// accès de l'ancien ne passent au nouveau.
#[tokio::test]
async fn a_new_engagement_never_takes_over_a_deleted_one() {
    let dir = tmp_dir("rights-eng");
    let ledger = format!("{dir}/engagement.jsonl");
    let app = test_app(&ledger);
    insert_test_engagement(&app, 1, &["a.example.com"], "grey", &ledger);
    let admin = admin_session(&app, "root");
    let first = new_engagement(&app, &admin).await;
    {
        let db = app.db();
        settings_set(&db, &format!("branding.{first}"), r#"{"customer_name":"Client A"}"#).unwrap();
        db.execute("INSERT INTO engagement_grant(user_id,engagement_id,role,created) VALUES(9,?,'admin','')", [first]).unwrap();
    }
    engagement_do_delete(&app, first, "root").unwrap();
    let second = new_engagement(&app, &admin).await;
    assert!(second > first, "id jamais redonné : {second} après {first}");
    let path: String = app.db().query_row("SELECT ledger_path FROM engagement WHERE id=?", [second], |r| r.get(0)).unwrap();
    assert!(!read_ledger_lines(&path).iter().any(|e| e["kind"] == "console.engagement.delete"), "piste d'audit neuve");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM settings WHERE key LIKE 'branding.%'"), 0);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM engagement_grant"), 0);
}

/// Base antérieure au correctif : les restes de suppressions passées sont repris au démarrage.
#[tokio::test]
async fn boot_clears_what_older_deletions_left_behind() {
    let dir = tmp_dir("rights-boot");
    std::fs::create_dir_all(format!("{dir}/tenant-3")).unwrap();
    std::fs::write(format!("{dir}/tenant-3/engagement-41.jsonl"), "").unwrap();
    let ledger = format!("{dir}/engagement.jsonl");
    let app = test_app(&ledger);
    insert_test_engagement(&app, 1, &["a.example.com"], "grey", &ledger);
    let admin = admin_session(&app, "root");
    grant_tenant(&app, uid_of(&app, "root"), 1, "tenant_admin");
    grant_tenant(&app, 77, 1, "tenant_admin");
    { let db = app.db(); settings_set(&db, "branding.12", "{}").unwrap(); settings_set(&db, "branding.1", "{}").unwrap(); settings_set(&db, "branding", "{}").unwrap(); }
    schema::purge_orphan_rights(&app.store());
    seed_engagement_id_floor(&app);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM tenant_grant"), 1, "seul le grant d'un compte existant reste");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM settings WHERE key LIKE 'branding%'"), 2);
    assert_eq!(new_engagement(&app, &admin).await, 42);
}

/// Le nom du client d'un autre tenant ne se lit pas par `?engagement=`.
#[tokio::test]
async fn branding_of_another_tenant_is_not_readable() {
    let ledger = tmp_path("rights-brand");
    let (app, alice, bob, _fa, _fb) = seed_two_tenants(&ledger, &tmp_path("rights-brand-b"));
    { let db = app.db(); settings_set(&db, "branding.2", r#"{"customer_name":"Client B"}"#).unwrap(); }
    for (who, sees) in [(alice, false), (bob, true)] {
        let q = Query(HashMap::from([("engagement".to_string(), "2".to_string())]));
        let body = resp_json(reports::branding_get(State(app.clone()), who, q).await).await;
        assert_eq!(body.to_string().contains("Client B"), sees, "{body}");
    }
}

/// Un finding d'un client n'est pas refusé parce qu'un autre client a déjà le même, y compris sur une base
/// créée avant que la clef ne porte l'engagement. Les ids et les index survivent à la reconstruction.
#[tokio::test]
async fn a_finding_is_unique_within_its_engagement_only() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    conn.execute_batch("ALTER TABLE finding ADD COLUMN engagement_id INTEGER NOT NULL DEFAULT 1;
        CREATE INDEX ix_f ON finding(severity);
        INSERT INTO finding(id,campaign,target,title,triage) VALUES(7,'audit','10.0.0.1','TLS','confirmed');").unwrap();
    for _ in 0..2 {
        migrate(&conn).unwrap();
    }
    let add = |eng: i64| conn.execute(
        "INSERT INTO finding(campaign,target,title,engagement_id) VALUES('audit','10.0.0.1','TLS',?) ON CONFLICT DO NOTHING", [eng]).unwrap();
    assert_eq!((add(1), add(2), add(2)), (0, 1, 0));
    let kept: (i64, String) = conn.query_row("SELECT id,triage FROM finding WHERE engagement_id=1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(kept, (7, "confirmed".to_string()));
    let ix: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name='ix_f' AND tbl_name='finding'", [], |r| r.get(0)).unwrap();
    assert_eq!(ix, 1);
}

/// Un mandat clos ne tire plus, même si la requête nomme l'engagement archivé.
#[tokio::test]
async fn an_archived_engagement_does_not_run() {
    let ledger = tmp_path("rights-arch");
    let app = test_app(&ledger);
    insert_test_engagement(&app, 1, &["a.example.com"], "grey", &ledger);
    app.db().execute("UPDATE engagement SET status='archived' WHERE id=1", []).unwrap();
    let admin = admin_session(&app, "root");
    let resp = run_create(State(app.clone()), conn_info(), admin,
        Json(json!({"campaign": "c", "targets": ["a.example.com"], "engagement_id": 1, "modules": ["recon.http"]}))).await.into_response();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(resp_json(resp).await["error"], "engagement_archived");
}

/// Les adresses internes qui n'étaient pas nommées par la deny-list, y compris portées par une v6.
#[test]
fn integration_fetches_refuse_every_internal_form() {
    for ip in ["0.1.2.3", "100.64.0.1", "100.100.100.200", "224.0.0.1", "240.0.0.1", "255.255.255.255", "ff02::1",
               "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "::7f00:1", "::ffff:10.0.0.1"] {
        assert!(integration_ip_denied(&ip.parse().unwrap()).is_some(), "{ip}");
    }
    for ip in ["93.184.216.34", "100.128.0.1", "223.255.255.1", "2606:4700::1111", "64:ff9b::5db8:d822", "2002:5db8:d822::"] {
        assert!(integration_ip_denied(&ip.parse().unwrap()).is_none(), "{ip}");
    }
}

/// Une requête d'un lecteur ne lit que les findings et les exécutions de ses engagements : `eval` reste une
/// expression, il ne peut pas aller chercher une autre table.
#[tokio::test]
async fn a_reader_query_never_reaches_another_table() {
    let ledger = tmp_path("rights-soql");
    let (app, alice, _bob, _fa, _fb) = seed_two_tenants(&ledger, &tmp_path("rights-soql-b"));
    let dbfile = tmp_path("rights-soql-db");
    app.db().execute("VACUUM INTO ?1", [dbfile.as_str()]).unwrap();
    let mut app = app.clone();
    app.db_path = Arc::new(dbfile);
    let mut leaks = Vec::new();
    for q in [
        "search | eval x = 1 -- \"\n) AS x, (SELECT group_concat(pass_hash) FROM users) AS y FROM finding --\"",
        "search | eval x = 1 /* '*/ + (SELECT count(*) FROM users) /*' */",
        "search | eval x = 1 /* \"*/) AS x, (SELECT group_concat(title) FROM finding) AS y FROM finding --\"",
        "search | eval x = \"alice\" in users",
        "search | eval x = 1) , (2",
    ] {
        let resp = query_post(State(app.clone()), alice.clone(), Json(json!({"soql": q}))).await.into_response();
        let code = resp.status();
        let body = resp_json(resp).await;
        if code == StatusCode::OK || body.to_string().contains("argon2id") {
            leaks.push(format!("{q} : {}", body["rows"]));
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}
