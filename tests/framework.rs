//! PHP Honeypot/ProtectAgainstSpam scenarios through native HTTP, configuration, and event fakes.

use std::time::Duration;

use laravel::config::Env;
use laravel::container::Inject;
use laravel::crypt::{Cipher, Encrypter};
use laravel::http::client::Attachment;
use laravel::http::{Json, Next, Request, Response};
use laravel::testing::MakesHttpRequests;
use laravel::validation::{InputObject, InputValue};
use laravel::{Application, event};
use serde_json::json;
use spatie_honeypot::{
    Config, ConfigError, Honeypot, ProtectAgainstSpam, RedirectBackResponder, RejectSpam, Spam,
    SpamDetectedEvent, SpamProtection, SpamResponder, service_provider,
};

struct CustomProtection;

impl SpamProtection for CustomProtection {
    fn check(&self, input: &InputObject) -> Result<(), Spam> {
        if input.get("secret").and_then(InputValue::as_str) == Some("let me in") {
            Ok(())
        } else {
            Err(Spam::Filled)
        }
    }
}

struct CustomResponder;

impl SpamResponder for CustomResponder {
    async fn respond(
        &self,
        request: Request,
        next: Next,
        reason: Spam,
    ) -> laravel::Result<Response> {
        Ok(next
            .run(request)
            .await
            .with_header("x-spam-responder", "custom")
            .with_header("x-spam-reason", reason.to_string()))
    }
}

fn create() -> Application {
    let config = Config {
        randomize_name: false,
        ..Config::default()
    };
    let honeypot = Honeypot::new(Encrypter::new([7; 32], Cipher::Aes256Cbc).unwrap())
        .configure(config)
        .unwrap();
    let forms = honeypot.clone();
    let optional = honeypot
        .clone()
        .configure(Config {
            required: false,
            randomize_name: false,
            ..Config::default()
        })
        .unwrap();
    let no_timing = honeypot
        .clone()
        .configure(Config {
            check_timing: false,
            randomize_name: false,
            ..Config::default()
        })
        .unwrap();
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(|config, env| {
            config.set(Config::from_env(env));
        })
        .with_routing(move |routing, _| {
            routing.web(move |route| {
                route.get("/fields", move || {
                    let honeypot = forms.clone();
                    async move { Ok::<_, laravel::Error>(Json(honeypot.fields()?)) }
                });
                route
                    .post("/default", || async { "handler ran" })
                    .middleware(ProtectAgainstSpam::new(honeypot.clone()));
                route.post("/back", || async { "handler ran" }).middleware(
                    ProtectAgainstSpam::new(honeypot.clone()).respond_with(RedirectBackResponder),
                );
                route
                    .post("/reasons", || async { "handler ran" })
                    .middleware(
                        ProtectAgainstSpam::new(honeypot.clone()).respond_with(CustomResponder),
                    );
                route
                    .post("/strict", || async { "handler ran" })
                    .middleware(ProtectAgainstSpam::new(honeypot).respond_with(RejectSpam));
                route
                    .post("/optional", || async { "handler ran" })
                    .middleware(ProtectAgainstSpam::new(optional));
                route
                    .post("/no-timing", || async { "handler ran" })
                    .middleware(ProtectAgainstSpam::new(no_timing));
                route
                    .post("/custom", || async { "handler ran" })
                    .middleware(
                        ProtectAgainstSpam::new(CustomProtection).respond_with(CustomResponder),
                    );
                let protection = ProtectAgainstSpam::new(CustomProtection);
                route
                    .get("/methods", || async { "handler ran" })
                    .middleware(protection.clone());
                route
                    .put("/methods", || async { "handler ran" })
                    .middleware(protection.clone());
                route
                    .patch("/methods", || async { "handler ran" })
                    .middleware(protection.clone());
                route
                    .delete("/methods", || async { "handler ran" })
                    .middleware(protection);
            });
        })
        .create()
}

#[laravel::test(app = create)]
async fn spam_returns_a_blank_page_and_dispatches_its_reason_without_query_secrets(
    app: Application,
) {
    let events = event::fake();
    let response = app
        .post("/default?password=not-for-events")
        .form([("my_name", "0")])
        .await;
    response.assert_ok();
    assert_eq!(response.text(), "");
    events.assert_dispatched_times::<SpamDetectedEvent>(1);
    events.assert_dispatched_where::<SpamDetectedEvent>(|event| {
        event.path == "/default" && event.method == "POST" && event.reason == Spam::Filled
    });
}

#[laravel::test(app = create)]
async fn optional_forms_and_disabled_timestamp_checks_accept_valid_submissions(app: Application) {
    let events = event::fake();
    app.post("/optional")
        .form([] as [(&str, &str); 0])
        .await
        .assert_see("handler ran");
    app.post("/no-timing")
        .form([("my_name", "")])
        .await
        .assert_see("handler ran");
    events.assert_not_dispatched::<SpamDetectedEvent>();
    assert_eq!(
        app.post("/no-timing").form([("my_name", "0")]).await.text(),
        ""
    );
    assert_eq!(
        app.post("/no-timing")
            .form([("valid_from", "ignored")])
            .await
            .text(),
        ""
    );
    events.assert_dispatched_times::<SpamDetectedEvent>(2);
}

#[laravel::test(app = create)]
async fn custom_policy_and_responder_can_continue_the_pipeline(app: Application) {
    let events = event::fake();
    let response = app.post("/custom").form([("secret", "wrong")]).await;
    response
        .assert_see("handler ran")
        .assert_header("x-spam-responder", "custom")
        .assert_header("x-spam-reason", "honeypot field was filled");
    events.assert_dispatched_times::<SpamDetectedEvent>(1);
    let accepted = app.post("/custom").form([("secret", "let me in")]).await;
    accepted.assert_see("handler ran");
    assert!(accepted.header("x-spam-responder").is_none());
    events.assert_dispatched_times::<SpamDetectedEvent>(1);
    let accepted = app
        .post("/custom")
        .attach(
            "__honeypot",
            Attachment::from_data(b"unrelated".to_vec(), "file.txt"),
        )
        .form([("secret", "let me in")])
        .await;
    accepted.assert_see("handler ran");
    assert!(accepted.header("x-spam-responder").is_none());
    app.post("/custom")
        .attach(
            "avatar",
            Attachment::from_data(b"avatar".to_vec(), "avatar.txt"),
        )
        .form([("secret", "wrong")])
        .await
        .assert_header("x-spam-reason", "honeypot field was filled");
    events.assert_dispatched_times::<SpamDetectedEvent>(2);
}

#[laravel::test(app = create)]
async fn concurrent_multipart_requests_keep_their_own_spam_policy(app: Application) {
    let mut tasks = Vec::new();
    for (path, accepted) in [("/custom", true), ("/strict", false)]
        .into_iter()
        .cycle()
        .take(8)
    {
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            let response = app
                .post(path)
                .attach(
                    "avatar",
                    Attachment::from_data(b"avatar".to_vec(), "avatar.txt"),
                )
                .form([("secret", "let me in")])
                .await;
            if accepted {
                response.assert_see("handler ran");
                assert!(response.header("x-spam-responder").is_none());
            } else {
                response.assert_status(422);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[laravel::test(app = create)]
async fn custom_responders_receive_each_reason_for_json_and_multipart(app: Application) {
    let fields = app.get("/fields").await.json();
    let token = fields["token"].as_str().unwrap();
    let cases = [
        (vec![], Spam::Fields),
        (vec![("my_name", "bot")], Spam::Filled),
        (
            vec![("my_name", ""), ("valid_from", "modified")],
            Spam::Token,
        ),
        (vec![("my_name", ""), ("valid_from", token)], Spam::TooFast),
    ];
    for (input, reason) in cases {
        app.post("/reasons")
            .json(
                input
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), json!(value)))
                    .collect::<serde_json::Map<_, _>>(),
            )
            .await
            .assert_header("x-spam-reason", &reason.to_string());
        app.post("/reasons")
            .attach(
                "avatar",
                Attachment::from_data(b"avatar".to_vec(), "avatar.txt"),
            )
            .form(input)
            .await
            .assert_header("x-spam-reason", &reason.to_string());
    }
    app.travel(Duration::from_secs(7201));
    app.post("/reasons")
        .json(json!({"my_name": "", "valid_from": token}))
        .await
        .assert_header("x-spam-reason", "form expired");
    app.post("/reasons")
        .attach(
            "avatar",
            Attachment::from_data(b"avatar".to_vec(), "avatar.txt"),
        )
        .form([("my_name", ""), ("valid_from", token)])
        .await
        .assert_header("x-spam-reason", "form expired");
}

#[laravel::test(app = create)]
async fn redirect_back_returns_303_without_flashing_spam_input_or_errors(app: Application) {
    app.post("/back")
        .from("/contact")
        .form([("my_name", "bot"), ("password", "secret")])
        .await
        .assert_status(303)
        .assert_redirect_to("/contact")
        .assert_session_missing("_old_input")
        .assert_session_missing("errors");
    app.post("/back")
        .form([("my_name", "bot")])
        .await
        .assert_status(303)
        .assert_redirect_to("/");
}

#[laravel::test(app = create)]
async fn non_post_requests_pass_through_cloned_middleware_with_a_non_clone_policy(
    app: Application,
) {
    let events = event::fake();
    app.get("/methods?my_name=bot")
        .await
        .assert_see("handler ran");
    app.put("/methods")
        .form([("my_name", "bot")])
        .await
        .assert_see("handler ran");
    app.patch("/methods")
        .form([("my_name", "bot")])
        .await
        .assert_see("handler ran");
    app.delete("/methods")
        .form([("my_name", "bot")])
        .await
        .assert_see("handler ran");
    events.assert_not_dispatched::<SpamDetectedEvent>();
}

#[laravel::test(app = create)]
async fn json_and_multipart_use_the_same_fields_and_events(app: Application) {
    let events = event::fake();
    let fields = app.get("/fields").await.json();
    app.travel(Duration::from_secs(1));
    let token = fields["token"].as_str().unwrap();
    for trap in [json!(""), json!(null)] {
        app.post("/strict")
            .json(json!({"my_name": trap, "valid_from": token}))
            .await
            .assert_see("handler ran");
    }
    app.post("/strict")
        .attach(
            "avatar",
            Attachment::from_data(b"avatar".to_vec(), "avatar.txt"),
        )
        .form([("my_name", ""), ("valid_from", token)])
        .await
        .assert_see("handler ran");
    events.assert_not_dispatched::<SpamDetectedEvent>();
    for trap in [json!(" "), json!(false), json!(0), json!([]), json!({})] {
        app.post("/strict")
            .json(json!({"my_name": trap, "valid_from": token}))
            .await
            .assert_status(422);
    }
    app.post("/strict")
        .attach(
            "my_name",
            Attachment::from_data(b"bot".to_vec(), "trap.txt"),
        )
        .form([("valid_from", token)])
        .await
        .assert_status(422);
    for pair in [
        r#""my_name":"bot","my_name":"""#,
        r#""my_name":"","my_name":"bot""#,
    ] {
        app.post("/strict")
            .header("content-type", "application/json")
            .body(format!(
                "{{{pair},\"valid_from\":{}}}",
                serde_json::to_string(token).unwrap()
            ))
            .await
            .assert_status(422);
    }
    let optional = app
        .post("/optional")
        .attach(
            "my_name",
            Attachment::from_data(b"bot".to_vec(), "trap.txt"),
        )
        .attach(
            "valid_from",
            Attachment::from_data(b"bot".to_vec(), "time.txt"),
        )
        .await;
    optional.assert_ok();
    assert_eq!(optional.text(), "");
    events.assert_dispatched_times::<SpamDetectedEvent>(9);
}

#[laravel::test(app = create)]
async fn invalid_and_unsupported_bodies_return_native_errors_without_spam_events(app: Application) {
    let events = event::fake();

    app.post("/strict")
        .header("content-type", "application/json")
        .body("{invalid json")
        .await
        .assert_status(400);
    app.post("/strict")
        .header("content-type", "text/plain")
        .header("accept", "application/json")
        .body("not a form")
        .await
        .assert_status(415);

    events.assert_not_dispatched::<SpamDetectedEvent>();
}

#[laravel::test]
async fn real_event_listeners_run_before_the_responder_and_failures_propagate() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_events(|events, _| {
            events.listen(|event: event::Event<SpamDetectedEvent>| async move {
                assert_eq!(event.reason, Spam::Filled);
                Err::<(), _>(laravel::abort_with(503, "Spam listener failed."))
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .post("/custom", || async { "handler ran" })
                    .middleware(
                        ProtectAgainstSpam::new(CustomProtection).respond_with(CustomResponder),
                    );
            });
        })
        .create();
    app.post("/custom")
        .form([("secret", "wrong")])
        .await
        .assert_status(503);
    app.post("/custom")
        .form([("secret", "let me in")])
        .await
        .assert_see("handler ran");
}

#[laravel::test]
fn native_typed_config_reads_every_environment_option_and_reports_invalid_values() {
    let env = Env::from_iter([
        ("HONEYPOT_ENABLED", "false"),
        ("HONEYPOT_FIELDS_REQUIRED", "false"),
        ("HONEYPOT_NAME", "contact"),
        ("HONEYPOT_VALID_FROM", "starts"),
        ("HONEYPOT_RANDOMIZE", "false"),
        ("HONEYPOT_VALID_FROM_TIMESTAMP", "false"),
        ("HONEYPOT_SECONDS", "3"),
        ("HONEYPOT_MAX_SECONDS", "90"),
        ("HONEYPOT_SCOPE", "contact-form"),
    ]);
    let app = Application::configure()
        .replace_env(env)
        .with_config(|config, env| {
            config.set(Config::from_env(env));
        })
        .create();
    let config = app.config().section::<Config>();
    assert!(!config.enabled && !config.required && !config.randomize_name && !config.check_timing);
    assert_eq!(
        (&*config.name_field, &*config.timing_field, &*config.scope),
        ("contact", "starts", "contact-form")
    );
    assert_eq!(
        (config.minimum_age.as_secs(), config.maximum_age.as_secs()),
        (3, 90)
    );
    let invalid = Env::from_iter([
        ("HONEYPOT_SECONDS", "wrong"),
        ("HONEYPOT_ENABLED", "perhaps"),
    ]);
    let _ = Config::from_env(&invalid);
    let error = invalid.validate().unwrap_err().to_string();
    assert!(error.contains("HONEYPOT_SECONDS") && error.contains("HONEYPOT_ENABLED"));
}

#[laravel::test]
async fn typed_config_controls_generated_fields_and_route_protection() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("HONEYPOT_NAME", "contact_name"),
            ("HONEYPOT_VALID_FROM", "contact_time"),
            ("HONEYPOT_SCOPE", "contact"),
            ("HONEYPOT_SECONDS", "0"),
            ("HONEYPOT_RANDOMIZE", "false"),
        ])
        .with_providers(|providers| {
            providers.add(service_provider());
        })
        .with_config(|config, _| {
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
            config.section_mut::<Config>().name_field = "inquiry_name".into();
        })
        .with_routing(|routing, config| {
            let honeypot = Honeypot::new(Encrypter::from_config(&config.app).unwrap())
                .configure(config.section::<Config>().clone())
                .unwrap();
            routing.web(move |route| {
                route.get("/fields", async |honeypot: Inject<Honeypot>| {
                    Ok::<_, laravel::Error>(Json(honeypot.fields()?))
                });
                route
                    .post("/contact", || async { "sent" })
                    .middleware(ProtectAgainstSpam::new(honeypot).respond_with(RejectSpam));
            });
        })
        .create();
    let fields = app.get("/fields").await.json();
    assert_eq!(fields["name_field"], "inquiry_name");
    assert_eq!(fields["timing_field"], "contact_time");
    let token = fields["token"].as_str().unwrap();
    app.post("/contact")
        .json(json!({"inquiry_name": "", "contact_time": token}))
        .await
        .assert_see("sent");
    app.post("/contact")
        .json(json!({"my_name": "", "valid_from": token}))
        .await
        .assert_status(422);
}

#[laravel::test]
async fn resolving_invalid_package_settings_preserves_the_typed_error() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(service_provider());
        })
        .with_config(|config, _| {
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
            config.section_mut::<Config>().maximum_age = Duration::ZERO;
        })
        .create();

    let error = app
        .scope(async || laravel::resolve::<Honeypot>().await)
        .await
        .unwrap_err();

    assert_eq!(
        error.downcast_ref::<ConfigError>(),
        Some(&ConfigError::Ages)
    );
}

#[laravel::test]
async fn applications_can_replace_the_package_service_without_an_application_key() {
    // This resolution probe deliberately has no key; for_testing would generate one.
    let app = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(service_provider());
        })
        .with_services(|services| {
            let honeypot = Honeypot::new(Encrypter::new([7; 32], Cipher::Aes256Cbc).unwrap())
                .configure(Config {
                    enabled: false,
                    ..Config::default()
                })
                .unwrap();
            services.instance(honeypot);
        })
        .create();

    let honeypot = app.resolve::<Honeypot>().await;

    assert!(!honeypot.fields().unwrap().enabled);
}

#[cfg(feature = "inertia")]
mod inertia {
    use super::*;
    use laravel::inertia::{self, Page, props};

    struct HandleInertiaRequests;
    impl inertia::Middleware for HandleInertiaRequests {}

    fn create() -> Application {
        let honeypot = Honeypot::new(Encrypter::new([7; 32], Cipher::Aes256Cbc).unwrap());
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_middleware(|middleware, _| {
                middleware.web(|web| {
                    web.append(inertia::middleware(HandleInertiaRequests));
                });
            })
            .with_routing(move |routing, _| {
                routing.web(move |route| {
                    let fields = honeypot.clone();
                    route.get("/contact", move || {
                        let honeypot = fields.clone();
                        async move {
                            Ok::<Page, laravel::Error>(inertia::render(
                                "Contact",
                                props! { honeypot => honeypot.fields()? },
                            ))
                        }
                    });
                    route
                        .post("/quiet", || async { "handler must not run" })
                        .middleware(
                            ProtectAgainstSpam::new(honeypot.clone())
                                .respond_with(RedirectBackResponder),
                        );
                    route
                        .post("/contact", || async { "sent" })
                        .middleware(ProtectAgainstSpam::new(honeypot).respond_with(RejectSpam));
                });
            })
            .create()
    }

    #[laravel::test(app = create)]
    async fn rejected_inertia_forms_redirect_to_a_fresh_page_without_errors(app: Application) {
        let page = app.get("/contact").header("x-inertia", "true").await.json();
        let fields = &page["props"]["honeypot"];
        let name = fields["name_field"].as_str().unwrap();
        let token = fields["token"].as_str().unwrap();
        for trap in ["", "bot"] {
            app.post("/quiet")
                .from("/contact")
                .header("x-inertia", "true")
                .json(json!({name: trap, "valid_from": token}))
                .await
                .assert_status(303)
                .assert_redirect_to("/contact")
                .assert_session_missing("errors")
                .assert_session_missing("_old_input");
        }
        let fresh = app.get("/contact").header("x-inertia", "true").await;
        fresh.assert_ok().assert_header("x-inertia", "true");
        let fresh_page = fresh.json();
        assert_eq!(fresh_page["component"], "Contact");
        assert_eq!(fresh_page["props"]["errors"], json!({}));
        assert_ne!(fresh_page["props"]["honeypot"]["token"], token);
    }

    #[laravel::test(app = create)]
    async fn native_inertia_prop_round_trips_to_a_protected_json_post(app: Application) {
        let events = event::fake();
        let response = app.get("/contact").header("x-inertia", "true").await;
        response.assert_ok();
        let page = response.json();
        assert_eq!(page["component"], "Contact");
        let fields = &page["props"]["honeypot"];
        let name = fields["name_field"].as_str().unwrap();
        let token = fields["token"].as_str().unwrap();
        let mut submission = json!({name: "", "valid_from": token});
        app.post("/contact")
            .header("x-inertia", "true")
            .json(&submission)
            .await
            .assert_status(422);
        app.travel(Duration::from_secs(1));
        app.post("/contact")
            .header("x-inertia", "true")
            .json(&submission)
            .await
            .assert_see("sent");
        submission[name] = json!("0");
        app.post("/contact")
            .header("x-inertia", "true")
            .json(submission)
            .await
            .assert_status(422);
        events.assert_dispatched_times::<SpamDetectedEvent>(2);
    }
}
