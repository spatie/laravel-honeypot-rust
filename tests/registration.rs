//! Real framework routing, `MiniJinja`, sessions, CSRF, form parsing, and spam protection.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use laravel::Application;
use laravel::crypt::{Cipher, Encrypter};
use laravel::http::{Json, Request};
use laravel::testing::{MakesHttpRequests, TestResponse};
use laravel::time::{SignedDuration, Timestamp};
use laravel::validation::{Field, InputValue, RuleError, Validate, ValidationRule};
use scraper::{Html, Selector};
use serde::Deserialize;
use serde_json::json;
use spatie_honeypot::{Config, ConfigError, Fields, Honeypot, ProtectAgainstSpam, RejectSpam};

#[derive(Deserialize, Validate)]
#[validate(anyone)]
struct Registration {
    #[validate(required)]
    name: String,
    #[validate(required, email)]
    email: String,
    #[validate(required, confirmed)]
    password: String,
}

#[derive(Deserialize, Validate)]
#[validate(anyone)]
struct ProtectedRegistration {
    #[validate(required)]
    name: String,
    #[validate(required, email)]
    email: String,
    #[validate(required, confirmed)]
    password: String,
    #[validate(RegistrationHoneypot)]
    valid_from: Option<serde_json::Value>,
}

struct RegistrationHoneypot;

tokio::task_local! {
    static REGISTRATION_HONEYPOT: Honeypot;
}

impl ValidationRule for RegistrationHoneypot {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let honeypot = REGISTRATION_HONEYPOT.with(Clone::clone);
        honeypot.validate(field).await
    }

    fn implicit(&self) -> bool {
        true
    }
}

fn app(config: Config) -> (Application, Honeypot, Arc<AtomicUsize>) {
    let key = Encrypter::generate_key(Cipher::Aes256Cbc);
    let honeypot = Honeypot::new(Encrypter::new(&key, Cipher::Aes256Cbc).unwrap())
        .configure(config)
        .unwrap();
    let for_views = honeypot.clone();
    let for_routes = honeypot.clone();
    let for_rules = honeypot.clone();
    let hits = Arc::new(AtomicUsize::new(0));
    let registered = hits.clone();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("SESSION_LIFETIME", "180")
        .with_config(move |config, _| { config.app.key = Some(key); })
        .with_views(move |views, _| {
            views.namespace("honeypot-test", laravel::embed!("tests/views"));
            views.minijinja(move |environment| for_views.register(environment));
        })
        .with_errors(|errors, _| {
            #[cfg(laravel_legacy_csrf)]
            let _ = errors;
            #[cfg(not(laravel_legacy_csrf))]
            errors.respond(|mut response, error, _| {
                if error.is::<laravel::http::middleware::TokenMismatch>() {
                    response.headers_mut().insert("x-test-token-mismatch", "true".parse().unwrap());
                }
                response
            });
        })
        .with_routing(move |routing, _| {
            routing.web(move |route| {
                route.get("/register", || async { laravel::view::view("honeypot-test::register", ()) });
                route.post("/register", move |request: Request| {
                    let hits = registered.clone();
                    async move {
                        let registration = request.validate::<Registration>().await?;
                        hits.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, laravel::Error>(Json(json!({
                            "registered": registration.name,
                            "email": registration.email,
                            "password_length": registration.password.len(),
                            "raw_body_preserved": request.content().is_some_and(|body| !body.is_empty()),
                        })))
                    }
                }).middleware(ProtectAgainstSpam::new(for_routes.clone()).respond_with(RejectSpam));
                route.post("/rule", move |request: Request| {
                    let honeypot = for_rules.clone();
                    async move {
                        let ProtectedRegistration {
                            name,
                            email,
                            password,
                            valid_from: _valid_from,
                        } = REGISTRATION_HONEYPOT
                            .scope(honeypot, request.validate::<ProtectedRegistration>())
                            .await?;
                        Ok::<_, laravel::Error>(Json(json!({
                            "validated": name,
                            "email": email,
                            "password_length": password.len(),
                        })))
                    }
                });
                route.post("/raw", |body: laravel::axum::body::Bytes| async move { body })
                    .middleware(ProtectAgainstSpam::new(for_routes.clone()).respond_with(RejectSpam));
                route.post("/limited", || async { "should not run" })
                    .middleware((laravel::http::middleware::LimitBody::bytes(32), ProtectAgainstSpam::new(for_routes.clone()).respond_with(RejectSpam)));
                route.get("/control", || async { "unprotected get" }).middleware(ProtectAgainstSpam::new(for_routes).respond_with(RejectSpam));
            });
        }).create();
    app.travel_to(origin());
    (app, honeypot, hits)
}

fn origin() -> Timestamp {
    "2026-11-30T12:00:00.123456700Z".parse().unwrap()
}

fn form(page: &TestResponse) -> Vec<(String, String)> {
    page.assert_ok();
    let document = Html::parse_document(&page.text());
    let selector = Selector::parse("form input[name]").unwrap();
    document
        .select(&selector)
        .map(|element| {
            (
                element.value().attr("name").unwrap().to_owned(),
                element.value().attr("value").unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

#[laravel::test]
async fn raw_body_is_replayed_byte_for_byte_and_framework_limits_still_apply() {
    let (app, _, _) = app(Config::default());
    let page = app.get("/register").await;
    let fields = form(&page);
    let encoded = serde_urlencoded::to_string(&fields).unwrap();
    app.travel(Duration::from_secs(1));
    let response = app
        .post("/raw")
        .form(&fields)
        .header(
            "content-type",
            "Application/X-Www-Form-Urlencoded; charset=UTF-8",
        )
        .await;
    response.assert_ok();
    assert_eq!(response.text(), encoded);
    app.post("/limited").form(&fields).await.assert_status(413);
}

#[laravel::test]
async fn forms_from_another_purpose_or_key_cannot_register() {
    let (app, honeypot, hits) = app(Config::default());
    let page = app.get("/register").await;
    let original = form(&page);
    let other_purpose = honeypot
        .configure(Config {
            scope: "contact".into(),
            ..Config::default()
        })
        .unwrap();
    let other_key = Honeypot::new(
        Encrypter::new(
            Encrypter::generate_key(Cipher::Aes256Cbc),
            Cipher::Aes256Cbc,
        )
        .unwrap(),
    );
    for other in [other_purpose, other_key] {
        let fields = app.scope(async || other.fields().unwrap()).await;
        let mut submission = original.clone();
        submission.retain(|(name, _)| !name.starts_with("my_name_") && name != "valid_from");
        submission.push((fields.name_field, String::new()));
        submission.push((fields.timing_field, fields.token));
        app.travel(Duration::from_secs(1));
        app.post("/register")
            .form(&submission)
            .await
            .assert_status(422);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[laravel::test]
async fn real_forms_enforce_both_exact_timing_boundaries() {
    // The framework clock uses SystemTime, whose Windows ticks are 100 nanoseconds.
    let tick = if cfg!(windows) { 100 } else { 1 };
    for (age, status) in [
        (-tick, 422),
        (0, 422),
        (1_000_000_000 - tick, 422),
        (1_000_000_000, 200),
        (7_200_000_000_000, 200),
        (7_200_000_000_000 + tick, 422),
    ] {
        let (app, _, hits) = app(Config::default());
        let page = app.get("/register").await;
        let fields = form(&page);
        app.travel_to(
            origin()
                .checked_add(SignedDuration::from_nanos(age))
                .unwrap(),
        );
        let actual_age = app
            .scope(async || laravel::now().timestamp().as_nanosecond() - origin().as_nanosecond())
            .await;
        assert_eq!(actual_age, i128::from(age));
        let response = app
            .post("/register")
            .with_cookies_from(&page)
            .header("sec-fetch-site", "cross-site")
            .form(&fields)
            .await;
        eprintln!("POST /register age={age}ns -> {}", response.status());
        response.assert_status(status);
        assert_eq!(hits.load(Ordering::SeqCst), usize::from(status == 200));
        if status == 200 {
            assert_eq!(
                response.json(),
                json!({"registered": "Zoë Example", "email": "zoe@example.com", "password_length": 16, "raw_body_preserved": true})
            );
        }
    }
}

#[laravel::test]
async fn clock_rollback_is_too_fast_even_with_no_minimum_age() {
    let (app, honeypot, _) = app(Config {
        minimum_age: Duration::ZERO,
        ..Config::default()
    });
    let fields = app.scope(async || honeypot.fields().unwrap()).await;
    app.travel_to(
        origin()
            .checked_add(SignedDuration::from_nanos(-1_000_000_000))
            .unwrap(),
    );
    let input = [
        (fields.name_field, InputValue::String(String::new())),
        (fields.timing_field, InputValue::String(fields.token)),
    ]
    .into_iter()
    .collect();

    let result = app.scope(async || honeypot.check(&input)).await;

    assert_eq!(result, Err(spatie_honeypot::Spam::TooFast));
}

#[laravel::test]
async fn filled_values_are_rejected_before_framework_trimming() {
    let (app, _, hits) = app(Config::default());
    let page = app.get("/register").await;
    let original = form(&page);
    app.travel(Duration::from_secs(2));
    for fill in ["bot", "0", " ", "\n", "false"] {
        let mut fields = original.clone();
        fields
            .iter_mut()
            .find(|(name, _)| name.starts_with("my_name_"))
            .unwrap()
            .1 = fill.into();
        let response = app
            .post("/register")
            .with_cookies_from(&page)
            .form(fields)
            .await;
        eprintln!("POST /register trap={fill:?} -> {}", response.status());
        response.assert_status(422);
        assert_eq!(
            response.text(),
            "This form could not be accepted. Reload the page and try again."
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[laravel::test]
async fn missing_extra_nested_duplicate_and_modified_fields_fail_closed() {
    let (app, _, hits) = app(Config::default());
    let page = app.get("/register").await;
    let original = form(&page);
    let trap = original
        .iter()
        .position(|(name, _)| name.starts_with("my_name_"))
        .unwrap();
    let timing = original
        .iter()
        .position(|(name, _)| name == "valid_from")
        .unwrap();
    app.travel(Duration::from_secs(2));
    for case in [
        "no fields",
        "no trap",
        "no timing",
        "array trap",
        "object trap",
        "extra trap",
        "extra base",
        "extra timing",
        "duplicate filled first",
        "duplicate filled last",
        "duplicate timing",
        "modified token",
        "renamed trap",
        "array timing",
        "oversized token",
    ] {
        let mut fields = original.clone();
        match case {
            "no fields" => {
                fields.retain(|(name, _)| !name.starts_with("my_name_") && name != "valid_from");
            }
            "no trap" => {
                fields.remove(trap);
            }
            "no timing" => {
                fields.remove(timing);
            }
            "array trap" => fields[trap].0.push_str("[]"),
            "object trap" => fields[trap].0.push_str("[value]"),
            "extra trap" => fields.push(("my_name_decoy".into(), String::new())),
            "extra base" => fields.push(("my_name[]".into(), String::new())),
            "extra timing" => fields.push(("valid_from[]".into(), String::new())),
            "duplicate filled first" => fields.insert(0, (fields[trap].0.clone(), "bot".into())),
            "duplicate filled last" => fields.push((fields[trap].0.clone(), "bot".into())),
            "duplicate timing" => fields.push(fields[timing].clone()),
            "modified token" => {
                let index = fields[timing].1.len() / 2;
                let replacement = if &fields[timing].1[index..=index] == "A" {
                    "B"
                } else {
                    "A"
                };
                fields[timing].1.replace_range(index..=index, replacement);
            }
            "renamed trap" => fields[trap].0 = "my_name_other".into(),
            "array timing" => fields[timing].0.push_str("[]"),
            "oversized token" => fields[timing].1 = "A".repeat(4097),
            _ => unreachable!(),
        }
        let response = app
            .post("/register")
            .with_cookies_from(&page)
            .form(&fields)
            .await;
        eprintln!("POST /register {case} -> {}", response.status());
        response.assert_status(422);
        assert!(!response.text().contains(&original[timing].1));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[laravel::test]
async fn csrf_and_body_readers_coexist_without_origin_bypass() {
    let (app, _, hits) = app(Config::default());
    let page = app.get("/register").await;
    let mut fields = form(&page);
    app.travel(Duration::from_secs(2));
    let valid = app
        .post("/register")
        .with_cookies_from(&page)
        .header("sec-fetch-site", "cross-site")
        .form(&fields)
        .await;
    valid.assert_ok();
    fields
        .iter_mut()
        .find(|(name, _)| name == "_token")
        .unwrap()
        .1 = "incorrect".into();
    let invalid = app
        .post("/register")
        .with_cookies_from(&page)
        .header("sec-fetch-site", "cross-site")
        .form(&fields)
        .await;
    #[cfg(laravel_legacy_csrf)]
    invalid.assert_status(419);
    #[cfg(not(laravel_legacy_csrf))]
    invalid
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch")
        .assert_header("x-test-token-mismatch", "true");
    fields.retain(|(name, _)| name != "_token");
    let missing = app
        .post("/register")
        .with_cookies_from(&page)
        .header("sec-fetch-site", "cross-site")
        .form(&fields)
        .await;
    #[cfg(laravel_legacy_csrf)]
    missing.assert_status(419);
    #[cfg(not(laravel_legacy_csrf))]
    missing
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch")
        .assert_header("x-test-token-mismatch", "true");
    eprintln!(
        "POST /register cross-site: valid CSRF -> {}; invalid -> {}; missing -> {}",
        valid.status(),
        invalid.status(),
        missing.status()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[laravel::test]
async fn unrelated_fields_are_allowed_but_query_fields_cannot_replace_body_fields() {
    let (app, _, hits) = app(Config::default());
    let page = app.get("/register").await;
    let mut fields = form(&page);
    fields.push(("newsletter".into(), "on".into()));
    fields.push(("my_nameish".into(), "ordinary field".into()));
    app.travel(Duration::from_secs(2));
    app.post("/register").form(&fields).await.assert_ok();
    let query = serde_urlencoded::to_string(&fields).unwrap();
    app.post(format!("/register?{query}"))
        .form([("name", "attacker")])
        .await
        .assert_status(422);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[laravel::test]
async fn tokens_are_bound_to_the_form_and_support_key_rotation() {
    for cipher in [Cipher::Aes256Cbc, Cipher::Aes256Gcm] {
        let key = Encrypter::generate_key(cipher);
        let encrypter = Encrypter::new(&key, cipher).unwrap();
        let (app, _, _) = app(Config::default());
        app.scope(async || {
            let protected = Honeypot::new(encrypter.clone());
            let fields = protected.fields().unwrap();
            app.travel(Duration::from_secs(1));
            let input = [
                (
                    fields.name_field.clone(),
                    laravel::validation::InputValue::String(String::new()),
                ),
                (
                    fields.timing_field.clone(),
                    laravel::validation::InputValue::String(fields.token),
                ),
            ]
            .into_iter()
            .collect();
            protected.check(&input).unwrap();
            let other_scope = protected
                .clone()
                .configure(Config {
                    scope: "other-form".into(),
                    ..Config::default()
                })
                .unwrap();
            assert_eq!(other_scope.check(&input), Err(spatie_honeypot::Spam::Token));
            let other_key =
                Honeypot::new(Encrypter::new(Encrypter::generate_key(cipher), cipher).unwrap());
            assert_eq!(other_key.check(&input), Err(spatie_honeypot::Spam::Token));
            let mut settings = app.config().app.clone();
            settings.cipher = cipher;
            settings.key = Some(Encrypter::generate_key(cipher));
            settings.previous_keys = vec![key.clone()];
            Honeypot::new(Encrypter::from_config(&settings).unwrap())
                .check(&input)
                .unwrap();
            assert!(!format!("{protected:?}").contains(&key));
        })
        .await;
    }
}

#[laravel::test]
async fn real_validation_rule_runs_for_absent_and_wrongly_typed_values() {
    let (app, _, _) = app(Config::default());
    let page = app.get("/register").await;
    let original = form(&page);
    app.travel(Duration::from_secs(1));
    app.post("/rule")
        .form(&original)
        .await
        .assert_ok()
        .assert_see("validated");
    let trap = original
        .iter()
        .find(|(name, _)| name.starts_with("my_name_"))
        .unwrap()
        .0
        .clone();
    let token = original
        .iter()
        .find(|(name, _)| name == "valid_from")
        .unwrap()
        .1
        .clone();
    for value in [
        json!(false),
        json!(0),
        json!([]),
        json!({"value": ""}),
        json!("0"),
    ] {
        let response = app.post("/rule").json(json!({"name": "Zoë", "email": "zoe@example.com", "password": "correct password", "password_confirmation": "correct password", &trap: value, "valid_from": token})).await;
        response.assert_status(422);
    }
    app.post("/rule").json(json!({"name": "Zoë", "email": "zoe@example.com", "password": "correct password", "password_confirmation": "correct password"})).await.assert_status(422);
}

#[laravel::test]
async fn rendering_produces_fresh_hidden_safe_fields_and_respects_disable_switch() {
    let (app, _, _) = app(Config::default());
    let first = app.get("/register").await;
    let second = app.get("/register").await;
    let first_fields = form(&first);
    let second_fields = form(&second);
    assert_ne!(
        first_fields
            .iter()
            .find(|(name, _)| name.starts_with("my_name_"))
            .unwrap()
            .0,
        second_fields
            .iter()
            .find(|(name, _)| name.starts_with("my_name_"))
            .unwrap()
            .0
    );
    let document = Html::parse_document(&first.text());
    assert_eq!(
        document
            .select(
                &Selector::parse(
                    "form div[hidden][aria-hidden=true] input[tabindex='-1'][autocomplete=off]"
                )
                .unwrap()
            )
            .count(),
        2
    );
    assert!(!first.text().contains("&lt;div"));
    let malicious = Fields {
        enabled: true,
        name_field: "\" onfocus=\"alert(1)".into(),
        timing_field: "<script>".into(),
        token: "\"><script>alert(1)</script>".into(),
    };
    let html = malicious.html().to_string();
    let document = Html::parse_fragment(&html);
    assert_eq!(
        document
            .select(&Selector::parse("script, [onfocus]").unwrap())
            .count(),
        0
    );
    assert_eq!(
        document.select(&Selector::parse("input").unwrap()).count(),
        2
    );
}

#[laravel::test]
async fn minijinja3_renders_fresh_safe_fields_and_respects_disabled_configuration() {
    for enabled in [true, false] {
        let (app, honeypot, _) = app(Config {
            enabled,
            ..Config::default()
        });
        app.scope(async || {
            let mut environment = minijinja::Environment::new();
            environment.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
            honeypot.register_minijinja3(&mut environment);
            let first = environment
                .render_str("{{ honeypot_fields() }}", ())
                .unwrap();
            let second = environment
                .render_str("{{ honeypot_fields() }}", ())
                .unwrap();
            if enabled {
                let document = Html::parse_fragment(&first);
                assert_eq!(
                    document.select(&Selector::parse("input").unwrap()).count(),
                    2
                );
                assert_ne!(first, second);
            } else {
                assert_eq!(first, "");
                assert_eq!(second, "");
            }
        })
        .await;
    }
}

#[laravel::test]
async fn explicit_optional_disabled_and_fixed_name_settings_work() {
    let (disabled, _, _) = app(Config {
        enabled: false,
        ..Config::default()
    });
    assert!(!disabled.get("/register").await.text().contains("my_name"));
    disabled
        .post("/register")
        .form([
            ("name", "A"),
            ("email", "a@example.com"),
            ("password", "test"),
            ("password_confirmation", "test"),
        ])
        .await
        .assert_ok();
    let (optional, _, _) = app(Config {
        required: false,
        ..Config::default()
    });
    optional
        .post("/register")
        .form([
            ("name", "A"),
            ("email", "a@example.com"),
            ("password", "test"),
            ("password_confirmation", "test"),
        ])
        .await
        .assert_ok();
    optional
        .post("/register")
        .form([("my_name_partial", "")])
        .await
        .assert_status(422);
    let (fixed, _, _) = app(Config {
        randomize_name: false,
        minimum_age: Duration::ZERO,
        ..Config::default()
    });
    let page = fixed.get("/register").await;
    let fields = form(&page);
    assert!(fields.iter().any(|(name, _)| name == "my_name"));
    fixed.post("/register").form(fields).await.assert_ok();
    fixed
        .get("/control")
        .await
        .assert_ok()
        .assert_see("unprotected get");
    fixed
        .post("/register")
        .json(json!({}))
        .await
        .assert_status(422);
}

#[laravel::test]
fn invalid_configuration_is_rejected_before_serving() {
    let honeypot = Honeypot::new(Encrypter::new([7; 32], Cipher::Aes256Cbc).unwrap());
    for (name, timing) in [
        ("", "valid_from"),
        ("my_name", "my_name_extra"),
        ("valid_from_extra", "valid_from"),
        ("my_name[]", "valid_from"),
        ("same", "same"),
        ("a\"x", "valid_from"),
    ] {
        assert_eq!(
            honeypot
                .clone()
                .configure(Config {
                    name_field: name.into(),
                    timing_field: timing.into(),
                    ..Config::default()
                })
                .unwrap_err(),
            ConfigError::FieldNames
        );
    }
    assert_eq!(
        honeypot
            .clone()
            .configure(Config {
                minimum_age: Duration::from_secs(3),
                maximum_age: Duration::from_secs(2),
                ..Config::default()
            })
            .unwrap_err(),
        ConfigError::Ages
    );
    assert_eq!(
        honeypot
            .configure(Config {
                scope: String::new(),
                ..Config::default()
            })
            .unwrap_err(),
        ConfigError::Scope
    );
}
