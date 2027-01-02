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
fn rdp_action_review_reaches_pane_before_native_window() {
    let source = include_str!("task.rs");
    let (_, control) = source.split_once("async fn control(").unwrap();
    let (before, _) = control.split_once("native::confirm(").unwrap();
    let (_, review) = before.split_once("Phase::Review").unwrap();
    assert!(
        review.contains("run.deliver(review).await?"),
        "hover protection must be active before showing Allow once"
    );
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
fn ipc_negative_rdp() {
    let id = Uuid::new_v4();
    let mut ssh = json!({"sessionId":1,"shellId":2,"leafId":3,"binding":id,"generation":id});
    assert!(input::<Open>(ssh.clone()).is_ok());
    ssh["kind"] = json!("rdp");
    assert!(input::<Open>(ssh).is_err());
    let mut open = json!({"kind":"rdp","sessionId":1,"leafId":2,"binding":id,"generation":id});
    assert!(input::<Open>(open.clone()).is_ok());
    for key in ["shellId", "approved", "mode", "imageSupport"] {
        open[key] = json!(1);
        assert!(input::<Open>(open.clone()).is_err());
        open.as_object_mut().unwrap().remove(key);
    }
    open.as_object_mut().unwrap().remove("generation");
    open["chatId"] = json!(id);
    open["revision"] = json!(1);
    open["action"] = json!("resume");
    assert!(input::<ViewInput>(open.clone()).is_ok());
    open["kind"] = json!("ssh");
    assert!(input::<ViewInput>(open).is_err());
}

#[test]
fn rdp_modes_never_elevate_on_exit_or_abandoned_review() {
    for mode in [Mode::Ask, Mode::Read, Mode::Yolo] {
        let mut auth = Authority::new(Uuid::new_v4(), Uuid::new_v4(), mode);
        assert_eq!(
            auth.rdp_fallback(),
            if mode == Mode::Read {
                Mode::Read
            } else {
                Mode::Ask
            }
        );
        assert!(auth.rdp_change(Some(Mode::Auto), false).is_err());
        assert!(auth.rdp_change(None, true).is_err());
        assert_eq!(auth.mode, mode);
        auth.sharing = true;
        auth.rdp_change(Some(Mode::Yolo), false).unwrap();
        assert!(!auth.sharing);
        assert_eq!(auth.pending, Some(Mode::Yolo));
        auth.end(true);
        assert_eq!(
            auth.mode,
            if mode == Mode::Read {
                Mode::Read
            } else {
                Mode::Ask
            }
        );
        assert!(auth.pending.is_none());
    }
}

#[test]
fn rdp_wait() {
    for (args, secs) in [
        (json!({}), 0),
        (json!({"waitSeconds":0}), 0),
        (json!({"waitSeconds":30}), 30),
    ] {
        assert_eq!(task::wait_seconds(args).unwrap(), secs);
    }
    for args in [
        json!({"waitSeconds":-1}),
        json!({"waitSeconds":31}),
        json!({"waitSeconds":0.5}),
        json!({"waitSeconds":null}),
        json!({"waitSeconds":1,"approved":true}),
    ] {
        assert_eq!(task::wait_seconds(args), Err(Error::Invalid));
    }
}

#[test]
fn rdp_paste_reply_only_until_next_consumption() {
    let task = Uuid::new_v4();
    let binding = Binding::Rdp {
        kind: Desktop::Rdp,
        session_id: 1,
        leaf_id: 7,
        binding: Uuid::new_v4(),
    };
    let screen = Screen {
        epoch: 15,
        width: 2,
        height: 2,
        image: Arc::new(images::screenshot(2, 2, vec![0; 16]).unwrap()),
    };
    let id = Uuid::new_v4();
    for mode in [Mode::Ask, Mode::Yolo] {
        for revoke in 0..7 {
            let mut a = Authority::new(Uuid::new_v4(), Uuid::new_v4(), mode);
            a.sharing = true;
            a.reserve(1, task).unwrap();
            let request = a.begin(task).unwrap();
            let ordinal = a.consume(task, request).unwrap();
            let action = gesture::parse(
                "rdp_paste",
                json!({"text":"a\r\nb","screenshotId":screen.image.id}),
                &screen,
            )
            .unwrap();
            let event = RdpAction {
                id,
                mode,
                ordinal,
                summary: action.summary.clone(),
                status: ActionStatus::Committed,
            };
            a.grant(task, binding, &screen, event, action).unwrap();
            assert!(!a.reply(id, binding, 15));
            assert!(a.current(id, 0, binding, &screen));
            a.grant.as_mut().unwrap().next += 1;
            assert!(!a.current(id, 0, binding, &screen));
            assert!(!a.reply(id, binding, 15));
            a.paste = Some(id);
            assert!(a.reply(id, binding, 15));
            assert!(a.current(id, 1, binding, &screen));
            assert!(a.begin(task).is_err());
            let grant = a.grant.as_mut().unwrap();
            assert!(gesture::safe_frame(&grant.frames.pop_front().unwrap()));
            grant.next += 1;
            assert!(!a.current(id, 1, binding, &screen));
            assert!(a.reply(id, binding, 15));
            assert!(!a.reply(id, binding, 16));
            assert!(!a.reply(Uuid::new_v4(), binding, 15));
            assert_eq!(a.grant.as_ref().unwrap().text.as_deref(), Some("a\nb"));
            assert!(a.begin(task).is_err());
            a.grant.as_mut().unwrap().action.status = ActionStatus::Sent;
            let next = a.begin(task).unwrap();
            assert!(a.reply(id, binding, 15));
            match revoke {
                0 => {
                    a.consume(task, next).unwrap();
                }
                1 => a.pause(),
                2 => a.end(true),
                3 => a.rdp_change(Some(Mode::Read), false).unwrap(),
                4 => a.generation = Uuid::new_v4(),
                5 => a.policy = Uuid::new_v4(),
                _ => a.sharing = false,
            }
            assert!(!a.reply(id, binding, 15));
        }
    }
}

#[test]
fn rdp_revoke_order() {
    let task = Uuid::new_v4();
    let binding = Binding::Rdp {
        kind: Desktop::Rdp,
        session_id: 1,
        leaf_id: 7,
        binding: Uuid::new_v4(),
    };
    let mut screen = Screen {
        epoch: 15,
        width: 2,
        height: 2,
        image: Arc::new(images::screenshot(2, 2, vec![0; 16]).unwrap()),
    };
    let id = Uuid::new_v4();
    for mode in [Mode::Read, Mode::Auto, Mode::Ask, Mode::Yolo] {
        for committed in [false, true] {
            for change in 0..8 {
                let mut a = Authority::new(Uuid::new_v4(), Uuid::new_v4(), mode);
                a.sharing = true;
                a.reserve(1, task).unwrap();
                let request = a.begin(task).unwrap();
                let ordinal = a.consume(task, request).unwrap();
                let event = RdpAction {
                    id,
                    mode,
                    ordinal,
                    summary: String::new(),
                    status: ActionStatus::Committed,
                };
                let frames = || {
                    gesture::parse(
                        "rdp_type",
                        json!({"text":"a".repeat(128),"screenshotId":screen.image.id}),
                        &screen,
                    )
                    .unwrap()
                };
                let issued = a.grant(task, binding, &screen, event.clone(), frames());
                if matches!(mode, Mode::Read | Mode::Auto) {
                    assert!(issued.is_err());
                    continue;
                }
                issued.unwrap();
                assert!(a.grant(task, binding, &screen, event, frames()).is_err());
                assert!(a.current(id, 0, binding, &screen));
                assert!(!a.current(id, 1, binding, &screen));
                assert!(!a.current(Uuid::new_v4(), 0, binding, &screen));
                let next = usize::from(committed);
                if committed {
                    let p = a.grant.as_mut().unwrap();
                    let frame = p.frames.pop_front().unwrap();
                    assert!(gesture::safe_frame(&frame));
                    assert_eq!(
                        frame.len(),
                        3,
                        "only one scalar and release may survive Stop"
                    );
                    p.next += 1;
                    assert!(!a.current(id, 0, binding, &screen));
                    assert!(a.current(id, 1, binding, &screen));
                }
                let mut other = binding;
                match change {
                    0 => a.end(true),
                    1 => a.pause(),
                    2 => a.rdp_change(Some(Mode::Read), false).unwrap(),
                    3 => screen.epoch += 1,
                    4 => a.policy = Uuid::new_v4(),
                    5 => a.generation = Uuid::new_v4(),
                    6 => a.request += 1,
                    _ => {
                        if let Binding::Rdp { binding, .. } = &mut other {
                            *binding = Uuid::new_v4()
                        }
                    }
                }
                assert!(!a.current(id, next, other, &screen));
            }
        }
    }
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
                    kind: None,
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
