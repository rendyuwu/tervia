use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Mode {
    Read,
    Ask,
    Auto,
    Yolo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Effect {
    Block,
    AskAuto,
    AllowAuto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Rule {
    pub id: Uuid,
    pub effect: Effect,
    pub program: String,
    pub args: Vec<Vec<String>>,
    pub cwd: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Decision {
    Pending,
    Once,
    Rule,
    Yolo,
    Denied,
}

pub(crate) fn safe(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(|c| c.is_control() || matches!(c,'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}'))
}
pub(crate) fn line(value: &str) -> bool {
    value.len() <= 512 && safe(value)
}
fn literal(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        && !value.split('/').any(|s| matches!(s, "." | ".."))
}

pub(crate) fn expand(rules: &[Rule]) -> Option<Vec<(&Rule, String)>> {
    if rules.len() > 16 {
        return None;
    }
    let mut rows = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        if r.id.is_nil()
            || rules[..i].iter().any(|v| v.id == r.id)
            || !r.program.starts_with('/')
            || !literal(&r.program)
            || !r.cwd.starts_with('/')
            || r.cwd.len() > 256
            || !literal(&r.cwd)
            || r.args.len() > 8
        {
            return None;
        }
        let mut commands = vec![r.program.clone()];
        for slot in &r.args {
            if !(1..=8).contains(&slot.len())
                || rows.len() + commands.len() * slot.len() > 32
                || !slot.iter().all(|s| literal(s))
            {
                return None;
            }
            commands = commands
                .iter()
                .flat_map(|cmd| slot.iter().map(move |arg| format!("{cmd} {arg}")))
                .collect();
        }
        if rows.len() + commands.len() > 32 || commands.iter().any(|s| s.len() > 512) {
            return None;
        }
        rows.extend(commands.into_iter().map(|cmd| (r, cmd)));
    }
    Some(rows)
}

pub(crate) fn evaluate(
    rules: &[Rule],
    mode: Mode,
    cmd: &str,
    cwd: Option<&str>,
) -> (Decision, Vec<Uuid>, &'static str) {
    if !line(cmd) || cwd.is_some_and(|p| !p.starts_with('/') || p.len() > 256 || !safe(p)) {
        return (Decision::Denied, vec![], "Invalid command or cwd");
    }
    let Some(rows) = expand(rules) else {
        return (Decision::Denied, vec![], "Invalid policy");
    };
    let mut ids = Vec::new();
    let mut block = false;
    let mut ask = false;
    for (r, c) in rows {
        if c == cmd && Some(r.cwd.as_str()) == cwd {
            if !ids.contains(&r.id) {
                ids.push(r.id);
            }
            block |= r.effect == Effect::Block;
            ask |= r.effect == Effect::AskAuto;
        }
    }
    match mode {
        _ if block => (Decision::Denied, ids, "Exact block"),
        Mode::Read => (Decision::Denied, ids, "Read mode"),
        Mode::Ask => (Decision::Pending, ids, "One-time approval required"),
        Mode::Yolo => (Decision::Yolo, ids, "YOLO for this chat"),
        Mode::Auto if ask => (Decision::Pending, ids, "Ask exception"),
        Mode::Auto if ids.is_empty() => {
            (Decision::Pending, ids, "No exact allow for command and cwd")
        }
        Mode::Auto => (Decision::Rule, ids, "Exact allow"),
    }
}

pub(crate) fn effective_allow(rules: &[Rule]) -> bool {
    expand(rules).is_some_and(|rows| {
        rows.iter()
            .any(|(r, cmd)| evaluate(rules, Mode::Auto, cmd, Some(&r.cwd)).0 == Decision::Rule)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule(effect: Effect) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            effect,
            program: "/usr/bin/df".into(),
            cwd: "/".into(),
            args: vec![
                vec!["-Pk".into(), "-Pi".into()],
                vec!["/".into(), "/var".into(), "/var/log".into()],
            ],
        }
    }

    #[test]
    fn assistant_auto_overlaps() {
        let mut rules = vec![rule(Effect::AllowAuto)];
        let cmd = "/usr/bin/df -Pk /";
        let decision = |r: &[Rule], m| evaluate(r, m, cmd, Some("/")).0;
        assert_eq!(expand(&rules).unwrap().len(), 6);
        assert_eq!(decision(&rules, Mode::Read), Decision::Denied);
        assert_eq!(decision(&rules, Mode::Ask), Decision::Pending);
        assert_eq!(decision(&rules, Mode::Auto), Decision::Rule);
        for miss in [
            "/usr/bin/df '-Pk' /",
            "/usr/bin/df -Pk  /",
            "/usr/bin/df -Pk /tmp",
        ] {
            assert_eq!(
                evaluate(&rules, Mode::Auto, miss, Some("/")).0,
                Decision::Pending
            );
        }
        assert_eq!(evaluate(&rules, Mode::Auto, cmd, None).0, Decision::Pending);
        rules.push(rule(Effect::AskAuto));
        assert_eq!(decision(&rules, Mode::Auto), Decision::Pending);
        assert!(!effective_allow(&rules));
        assert_eq!(decision(&rules, Mode::Yolo), Decision::Yolo);
        rules.insert(0, rule(Effect::Block));
        for m in [Mode::Ask, Mode::Auto, Mode::Yolo] {
            assert_eq!(decision(&rules, m), Decision::Denied);
        }
        rules.reverse();
        assert_eq!(decision(&rules, Mode::Auto), Decision::Denied);
    }

    #[test]
    fn assistant_investigation_reviews() {
        let mut load = Vec::new();
        for command in [
            "/usr/bin/uptime",
            "/usr/bin/getconf _NPROCESSORS_ONLN",
            "/usr/bin/vmstat 1 3",
            "/usr/bin/free -m",
        ] {
            let mut parts = command.split(' ');
            load.push(Rule {
                program: parts.next().unwrap().into(),
                args: parts.map(|arg| vec![arg.into()]).collect(),
                ..rule(Effect::AllowAuto)
            });
        }
        for (rules, steps) in [
            (
                vec![rule(Effect::AllowAuto)],
                [
                    "/usr/bin/df -Pk /var",
                    "/usr/bin/df -Pi /var",
                    "/usr/bin/df -Pk /",
                    "/usr/bin/df -Pk /var/log",
                    "/usr/bin/df -Pi /var/log",
                ],
            ),
            (
                load,
                [
                    "/usr/bin/uptime",
                    "/usr/bin/getconf _NPROCESSORS_ONLN",
                    "/usr/bin/vmstat 1 3",
                    "/usr/bin/free -m",
                    "/usr/bin/vmstat 1 3",
                ],
            ),
        ] {
            for (mode, expected) in [
                (Mode::Read, 1),
                (Mode::Ask, 6),
                (Mode::Auto, 2),
                (Mode::Yolo, 2),
            ] {
                let mut reviews = 1 + usize::from(matches!(mode, Mode::Auto | Mode::Yolo));
                for command in steps {
                    let decision = evaluate(&rules, mode, command, Some("/")).0;
                    assert_eq!(decision == Decision::Denied, mode == Mode::Read);
                    reviews += usize::from(decision == Decision::Pending);
                }
                assert_eq!(reviews, expected);
            }
        }
    }

    #[test]
    fn assistant_policy_invalid() {
        for bad in [
            "",
            "df\n",
            "a\u{202e}",
            "\u{2066}",
            "cmd\u{0085}",
            "\x1bfoo",
            &"e".repeat(513),
        ] {
            assert!(!line(bad));
        }
        for bad in ["", "df ../", "../foo", "./", "a/./b", "a;echo", "a/..", "*"] {
            let mut r = rule(Effect::AllowAuto);
            r.args[0][0] = bad.into();
            assert!(expand(&[r]).is_none());
        }
        let mut r = rule(Effect::AllowAuto);
        r.args = vec![vec!["a".into(), "b".into()]; 6];
        assert!(expand(&[r]).is_none());
        assert_eq!(
            evaluate(&[], Mode::Yolo, "pwd", Some("relative")).0,
            Decision::Denied
        );
    }
}
