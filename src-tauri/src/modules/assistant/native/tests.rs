use super::*;
use crate::modules::assistant::profile::Effort;
#[test]
fn privacy_native_decisions() {
    let target = "test@host:22";
    let mut a = Answer::default();
    assert!(!accepts(Some(target), &a));
    a.values.push(target.into());
    assert!(!accepts(Some(target), &a));
    a.checked = true;
    assert!(!accepts(Some(target), &a));
    a.action = Action::Accept;
    assert!(accepts(Some(target), &a));
    assert!(!accepts(Some("new@host:22"), &a));
    a.action = Action::Deny;
    assert!(!accepts(None, &a));
}
#[test]
fn native_review_failure_is_not_a_user_decision() {
    assert_eq!(decision(None, Err(Error::Cancelled)), Err(Error::Cancelled));
    assert_eq!(decision(None, Ok(Answer::default())), Err(Error::Denied));
    let answer = Answer {
        action: Action::Accept,
        ..Default::default()
    };
    assert_eq!(decision(None, Ok(answer)), Ok(()));
}

#[test]
fn replacement_closes_old_popup_before_delayed_dismissal() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    for late in [true, false] {
        let mut active = Some((a, 11));
        let mut closed = Vec::new();
        let mut update = |id, hwnd| {
            if let Some(old) = update_popup(&mut active, id, hwnd) {
                closed.push(old);
            }
        };
        if !late {
            update(a, None);
        }
        update(b, Some(22));
        update(a, None);
        update(b, None);
        assert_eq!(closed, [11, 22]);
        assert!(active.is_none());
    }
}

#[test]
fn provider_change_retires_pending_review() {
    let (cancel, mut pending) = oneshot::channel();
    let mut gate = Gate {
        review: Some(Pending {
            id: Uuid::new_v4(),
            cancel,
        }),
        ..Gate::default()
    };
    gate.reserve_edit(Uuid::new_v4());
    assert!(pending.try_recv().is_ok());
    assert!(gate.review.is_none());
}

#[test]
fn privacy_native_draft_scope() {
    let stored = Profile {
        generation: Uuid::new_v4(),
        key: Zeroizing::new("fake-fixture".into()),
        provider: Provider {
            base_url: "https://example.invalid/v1".into(),
            auth: Auth::Key,
            protocol: Protocol::Openai,
            model: "org/one".into(),
            effort: Some(Effort::High),
        },
    };
    let mut a = Answer {
        values: vec![
            "OpenAI".into(),
            stored.provider.base_url.clone(),
            "API key".into(),
            "org/two".into(),
            "high".into(),
        ],
        action: Action::Accept,
        ..Default::default()
    };
    let p = draft(&a, Some(&stored), Some(stored.generation)).unwrap();
    assert_eq!(p.provider.effort, None);
    assert!(p.key == stored.key);
    assert!(draft(&a, Some(&stored), None).is_none());
    a.values[1] = "https://other.invalid/v1".into();
    assert!(draft(&a, Some(&stored), Some(stored.generation)).is_none());
    a.secret = Zeroizing::new("different-fixture".into());
    assert!(draft(&a, Some(&stored), Some(stored.generation)).is_some());
}
