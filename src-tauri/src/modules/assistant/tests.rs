use super::*;
use serde_json::json;

#[test]
fn assistant_drop_is_wired_once_to_the_main_window() {
    let source = include_str!("../../lib.rs");
    let (_, handler) = source.split_once(".on_window_event(|window,").unwrap();
    let (_, main) = handler.split_once("if label != \"main\"").unwrap();
    let (route, _) = main
        .split_once("assistant::dropped(")
        .expect("window content drops must reach the main window handler");
    assert!(route.contains("WindowEvent::DragDrop(tauri::DragDropEvent::Drop"));
    assert_eq!(source.matches("assistant::dropped(").count(), 1);
}

#[test]
fn ipc_negative() {
    for (raw, allowed) in [
        ("tauri://localhost", true),
        ("tauri://localhost/", true),
        ("tauri://localhost/index.html", true),
        ("http://tauri.localhost/index.html", cfg!(windows)),
        ("http://localhost:1420/", cfg!(debug_assertions)),
        ("http://tauri.localhost:8080/", false),
    ] {
        assert_eq!(main_url(&url::Url::parse(raw).unwrap()), allowed);
    }
    for raw in [
        "https://elsewhere.invalid/",
        "tauri://localhost.invalid",
        "tauri://localhost:1420",
        "tauri://user@localhost",
        "tauri://user:pass@localhost",
        "tauri://localhost/%2findex.html",
        "tauri://localhost/settings.html",
        "tauri://localhost/float.html",
        "http://localhost:1420/other",
    ] {
        assert!(!main_url(&url::Url::parse(raw).unwrap()));
    }
    let id = Uuid::new_v4();
    for invalid in [
        json!({"chatId":id,"revision":1,"taskId":id,"action":"approve"}),
        json!({"chatId":id,"revision":1,"taskId":id,"action":"continue","approved":true}),
    ] {
        assert!(input::<TaskInput>(invalid).is_err());
    }
    let image =
        |action: Value| input::<ImagesInput>(json!({"chatId":id,"revision":1,"action":action}));
    assert!(image(json!("pick")).is_ok());
    assert!(image(json!({"paste":{"base64":["AA=="]}})).is_ok());
    assert!(image(json!({"drop":{"offer":id}})).is_ok());
    assert!(image(json!({"remove":{"id":id}})).is_ok());
    assert!(image(json!({"drop":{"offer":id,"path":"/tmp/x"}})).is_err());
    assert!(input::<Configure>(
        json!({"action":"save","expectedGeneration":null,"provider":null,"key":"test"})
    )
    .is_err());
    assert_eq!(json!(Error::UnknownJob), json!({"code":"unknownJob"}));
    let event = Event {
        chat_id: id,
        revision: 2,
        seq: 5,
        task_id: None,
        data: Data::Error(Error::Stale),
    };
    assert_eq!(
        json!(event),
        json!({"chatId":id,"revision":2,"seq":5,"taskId":null,"data":{"error":{"code":"stale"}}})
    );
    assert_eq!(json!(Data::Text("hi".into())), json!({"text":"hi"}));
}

#[test]
fn lifecycle_single_use() {
    let mut auth = Authority::new(Uuid::new_v4(), Uuid::new_v4(), Mode::Auto);
    auth.sharing = true;
    let id = Uuid::new_v4();
    assert!(auth.reserve(1, id).is_ok());
    assert!(auth.reserve(1, id).is_err());
    assert!(auth.reserve(2, Uuid::new_v4()).is_err());
    let request = auth.begin(id).unwrap();
    let call = auth.consume(id, request).unwrap();
    assert!(auth.consume(id, request).is_err());
    let permit = auth.permit(id, call, "pwd", Some("/"), vec![]).unwrap();
    assert!(auth.valid(&permit));
    let mut wrong = permit.clone();
    wrong.command = "ls".into();
    assert!(!auth.valid(&wrong));
    wrong = permit.clone();
    wrong.cwd = None;
    assert!(!auth.valid(&wrong));
    wrong = permit.clone();
    wrong.task = Uuid::new_v4();
    assert!(!auth.valid(&wrong));
    wrong = permit.clone();
    wrong.generation = Uuid::new_v4();
    assert!(!auth.valid(&wrong));
    wrong = permit.clone();
    wrong.policy = Uuid::new_v4();
    assert!(!auth.valid(&wrong));
    auth.pause();
    assert!(!auth.valid(&permit));
    assert!(!auth.sharing);
    assert!(auth.reserve(2, id).is_err());
    assert!(auth.begin(id).is_err());
    auth.end(true);
    assert!(auth.reserve(2, id).is_ok());
    assert!(!auth.sharing);
    assert!(auth.begin(id).is_err());
}

#[test]
fn stop_abandons_permission_review_before_the_next_action() {
    for pending in [Some(Mode::Yolo), Some(Mode::Auto), None] {
        let mut auth = Authority::new(Uuid::new_v4(), Uuid::new_v4(), Mode::Yolo);
        let policy = auth.policy;
        auth.review_change(Mode::Ask, pending);
        assert!(auth.changing);
        assert_eq!(auth.pending, pending);
        auth.end(true);
        assert!(!auth.changing, "Stop must retire the old review");
        assert_eq!(auth.pending, None);
        assert_eq!(auth.mode, Mode::Ask);
        assert_eq!(auth.policy, policy);
        assert!(auth.reserve(1, Uuid::new_v4()).is_ok());
        auth.review_change(Mode::Ask, Some(Mode::Read));
        assert_eq!(auth.pending, Some(Mode::Read));
        auth.mode = Mode::Read;
        auth.end(true);
        assert_eq!(auth.mode, Mode::Read, "do not lift a write in progress");
    }
}

#[test]
fn lifecycle_job_control() {
    let chat_id = Uuid::new_v4();
    let job_id = Uuid::new_v4();
    let (stop, mut received) = watch::channel(false);
    let mut g = Gate {
        control: Some(Control {
            status: Status {
                chat_id,
                revision: 7,
                target: Target {
                    host: "example.invalid".into(),
                    user: "test".into(),
                    port: 22,
                    fingerprint: "test".into(),
                    leaf_id: 1,
                },
                job: Some(Job {
                    job_id,
                    version: 0,
                    state: State::Running,
                    stdout: Stream::default(),
                    stderr: Stream::default(),
                    exit_code: None,
                    signal: None,
                    cwd: None,
                    stop: Stop::None,
                    withheld: true,
                }),
            },
            stop,
            settled: watch::channel(false).0,
        }),
        ..Default::default()
    };
    let epoch = g.epoch;
    g.cache_off = Some(Uuid::new_v4());
    g.reserve_edit(Uuid::new_v4());
    assert_ne!(epoch, g.epoch);
    assert!(g.cache_off.is_none());
    assert!(matches!(
        g.stop(Uuid::new_v4(), job_id),
        Err(Error::UnknownJob)
    ));
    assert!(matches!(
        g.stop(chat_id, Uuid::new_v4()),
        Err(Error::UnknownJob)
    ));
    assert!(!received.has_changed().unwrap());
    let scope = g.status().unwrap();
    assert_eq!(scope.revision, 7);
    assert!(scope.job.unwrap().withheld);
    assert_eq!(g.stop(chat_id, job_id).unwrap().stop, Stop::Requested);
    assert!(*received.borrow_and_update());
    assert_eq!(g.stop(chat_id, job_id).unwrap().version, 2);
    assert!(!received.has_changed().unwrap());
}

#[test]
fn pause_orders() {
    let mut a = Authority::new(Uuid::new_v4(), Uuid::new_v4(), Mode::Ask);
    let task = Uuid::new_v4();
    a.reserve(1, task).unwrap();
    assert!(a.begin(task).is_err());
    a.sharing = true;
    let first = a.begin(task).unwrap();
    a.pause();
    assert!(a.consume(task, first).is_err());
    a.sharing = true;
    assert!(a.begin(task).is_err());
    a.paused = false;
    let second = a.begin(task).unwrap();
    assert!(a.consume(task, first).is_err());
    let ordinal = a.consume(task, second).unwrap();
    let original = a.permit(task, ordinal, "pwd", None, vec![]).unwrap();
    a.pause();
    assert!(!a.valid(&original));
    a.sharing = true;
    a.paused = false;
    let replacement = a.permit(task, ordinal, "pwd", None, vec![]).unwrap();
    assert!(!a.valid(&original));
    assert!(a.valid(&replacement));
    a.end(true);
    assert!(!a.valid(&replacement));
    assert!(a.reserve(1, task).is_err());
    a.reserve(2, Uuid::new_v4()).unwrap();
    assert!(a.begin(task).is_err());
}

#[test]
fn lifecycle_heavy_rechecks() {
    let mut auth = Authority::new(Uuid::new_v4(), Uuid::new_v4(), Mode::Auto);
    let id = Uuid::new_v4();
    auth.sharing = true;
    auth.reserve(1, id).unwrap();
    for i in 1..=32 {
        let request = auth.begin(id).unwrap();
        let ordinal = auth.consume(id, request).unwrap();
        assert_eq!(ordinal, i);
        let permit = auth
            .permit(id, ordinal, "/usr/bin/df -Pk /", Some("/"), vec![])
            .unwrap();
        assert!(auth.valid(&permit));
        auth.permit = None;
        assert!(!auth.valid(&permit));
        assert!(auth
            .permit(id, ordinal, "/usr/bin/df -Pk /", Some("/"), vec![])
            .is_err());
    }
    assert_eq!(auth.begin(id).unwrap(), 33);
    assert!(auth.consume(id, 1).is_err());
    assert!(auth.sharing);
}
