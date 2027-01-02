use super::{input, Error, Result, Screen};
use crate::modules::rdp::InputOp::{self, Op, ReleaseAll};
use ironrdp_input::{MouseButton, MousePosition, Operation::*, Scancode};
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

pub(super) struct Action {
    pub frames: Vec<Vec<InputOp>>,
    pub typing_gap: Duration,
    pub paste: Option<String>,
    pub summary: String,
    pub review: String,
    pub points: Vec<(u32, u32)>,
}

impl Action {
    pub fn review_body(&self, ordinal: u64, description: &str) -> String {
        let prompt = format!(
            "Step {ordinal}. Approve this action once? The desktop may have changed since the screenshot."
        );
        let legend = match self.points.len() {
            1 => "Cyan + marks the target.",
            2 => "Drag from cyan + to pink X.",
            _ => {
                return format!(
                    "{description}\n\n{prompt}\n{}\n{}",
                    self.summary, self.review
                )
            }
        };
        // The marked preview leaves only a few lines visible above the fold.
        format!("{}\n{legend}\n{prompt}\n\n{description}", self.summary)
    }
}

fn axis(pixel: u32, image: u32, desktop: u16) -> Result<u16> {
    if pixel >= image || desktop == 0 {
        return Err(Error::Invalid);
    }
    let center = (2 * u64::from(pixel) + 1) * u64::from(desktop) / (2 * u64::from(image));
    u16::try_from(center).map_err(|_| Error::Invalid)
}

pub(super) fn parse(name: &str, mut args: Value, screen: &Screen) -> Result<Action> {
    let id = args
        .as_object_mut()
        .and_then(|fields| fields.remove("screenshotId"))
        .ok_or(Error::Invalid)?;
    let id = id.as_str().ok_or(Error::Invalid)?;
    if id != screen.image.id.to_string() {
        return Err(Error::Stale);
    }
    let mut points = Vec::new();
    let mut point = |x, y| -> Result<_> {
        let dx = axis(x, screen.image.width, screen.width)?;
        let dy = axis(y, screen.image.height, screen.height)?;
        points.push((x, y));
        Ok((
            MousePosition { x: dx, y: dy },
            format!("({x}, {y}) on screenshot, ({dx}, {dy}) on desktop"),
        ))
    };
    let mut frames = Vec::new();
    let mut typing_gap = Duration::ZERO;
    let mut paste = None;
    let mut review = String::new();
    let mut frame = Vec::new();
    let summary = match name {
        "rdp_click" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Click {
                x: u32,
                y: u32,
                button: String,
                count: u8,
            }
            let Click {
                x,
                y,
                button,
                count,
            } = input(args)?;
            let dom = match button.as_str() {
                "left" => 0,
                "right" => 2,
                _ => return Err(Error::Invalid),
            };
            let b = MouseButton::from_web_button(dom).ok_or(Error::Invalid)?;
            if !(1..=2).contains(&count) {
                return Err(Error::Invalid);
            }
            let (pos, label) = point(x, y)?;
            frame.push(Op(MouseMove(pos)));
            for _ in 0..count {
                frame.extend([Op(MouseButtonPressed(b)), Op(MouseButtonReleased(b))]);
            }
            format!("Click {button} x{count}: {label}")
        }
        "rdp_drag" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Drag {
                from_x: u32,
                from_y: u32,
                to_x: u32,
                to_y: u32,
            }
            let Drag {
                from_x,
                from_y,
                to_x,
                to_y,
            } = input(args)?;
            if (from_x, from_y) == (to_x, to_y) {
                return Err(Error::Invalid);
            }
            let (start, from) = point(from_x, from_y)?;
            let (end, to) = point(to_x, to_y)?;
            let left = MouseButton::from_web_button(0).ok_or(Error::Invalid)?;
            frame.extend([
                Op(MouseMove(start)),
                Op(MouseButtonPressed(left)),
                Op(MouseMove(end)),
                Op(MouseButtonReleased(left)),
            ]);
            format!("Drag left button from {from} to {to}")
        }
        "rdp_scroll" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Scroll {
                x: u32,
                y: u32,
                direction: String,
                amount: u8,
            }
            let Scroll {
                x,
                y,
                direction,
                amount,
            } = input(args)?;
            let rotation_units = match direction.as_str() {
                "up" => 120,
                "down" => -120,
                _ => return Err(Error::Invalid),
            };
            if !(1..=10).contains(&amount) {
                return Err(Error::Invalid);
            }
            let (pos, label) = point(x, y)?;
            frame.push(Op(MouseMove(pos)));
            for _ in 0..amount {
                frame.push(Op(WheelRotations(ironrdp_input::WheelRotations {
                    is_vertical: true,
                    rotation_units,
                })));
            }
            format!("Scroll {direction} x{amount}: {label}")
        }
        "rdp_key" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Key {
                modifiers: Vec<String>,
                key: String,
            }
            let Key { modifiers, key } = input(args)?;
            chord(&modifiers, &key, &mut frame)?
        }
        "rdp_paste" | "rdp_type" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Type {
                text: String,
            }
            let Type { text } = input(args)?;
            let text = text.replace("\r\n", "\n");
            if text.is_empty() {
                return Err(Error::Invalid);
            }
            let mut characters = 0;
            let mut breaks = 0;
            for ch in text.chars() {
                if name == "rdp_paste" && ch == '\n' {
                    breaks += 1;
                    continue;
                }
                if ch.is_control()
                    || matches!(ch,'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{206f}'|'\u{feff}')
                {
                    return Err(Error::Invalid);
                }
                characters += 1;
            }
            if name == "rdp_paste" {
                chord(&["Shift".into()], "Insert", &mut frame)?;
                review.push_str("Replace the remote clipboard with this text and press Shift+Insert. Remote programs can read it. If the remote clipboard updates late, its previous content can be pasted. A terminal can run pasted lines.\n");
                for (i, line) in text.split('\n').enumerate() {
                    if i != 0 {
                        review.push_str("\n[line break]\n");
                    }
                    review.push_str(&format!("{line:?}"));
                }
                paste = Some(text);
                format!("Paste {characters} characters, {breaks} line breaks")
            } else {
                // Spacing reduces, but cannot prevent, substitutions. See KNOWN-LIMITS.md.
                typing_gap = Duration::from_millis(if text.chars().any(|c| c.len_utf16() == 2) {
                    103
                } else {
                    13
                });
                for ch in text.chars() {
                    frames.push(vec![
                        Op(UnicodeKeyPressed(ch)),
                        Op(UnicodeKeyReleased(ch)),
                        ReleaseAll,
                    ]);
                }
                review = format!("{text:?}");
                format!("Type {characters} characters. Characters may arrive incorrectly.")
            }
        }
        _ => return Err(Error::Invalid),
    };
    if !frame.is_empty() {
        frame.push(ReleaseAll);
        frames.push(frame);
    }
    Ok(Action {
        typing_gap,
        paste,
        frames,
        summary: format!("{summary}\nScreenshot: {id}"),
        review,
        points,
    })
}

fn chord(modifiers: &[String], key: &str, frame: &mut Vec<InputOp>) -> Result<String> {
    let mut codes = Vec::new();
    let mut label = String::new();
    for (name, code) in [
        ("Ctrl", 0x1d),
        ("Alt", 0x38),
        ("Shift", 0x2a),
        ("Windows", 0xe05b),
    ] {
        if modifiers.iter().any(|m| m == name) {
            if key == name {
                return Err(Error::Invalid);
            }
            codes.push(code);
            label.push_str(name);
            label.push('+');
        }
    }
    if codes.len() != modifiers.len() {
        return Err(Error::Invalid);
    }
    let code = match key {
        "Enter" => 0x1c,
        "Escape" => 0x01,
        "Tab" => 0x0f,
        "Space" => 0x39,
        "Backspace" => 0x0e,
        "Delete" => 0xe053,
        "Insert" => 0xe052,
        "Home" => 0xe047,
        "End" => 0xe04f,
        "PageUp" => 0xe049,
        "PageDown" => 0xe051,
        "ArrowUp" => 0xe048,
        "ArrowDown" => 0xe050,
        "ArrowLeft" => 0xe04b,
        "ArrowRight" => 0xe04d,
        "ContextMenu" => 0xe05d,
        "Windows" => 0xe05b,
        "F1" => 0x3b,
        "F2" => 0x3c,
        "F3" => 0x3d,
        "F4" => 0x3e,
        "F5" => 0x3f,
        "F6" => 0x40,
        "F7" => 0x41,
        "F8" => 0x42,
        "F9" => 0x43,
        "F10" => 0x44,
        "F11" => 0x57,
        "F12" => 0x58,
        _ if !codes.is_empty() => position(key)?,
        _ => return Err(Error::Invalid),
    };
    codes.push(code);
    for &c in &codes {
        frame.push(Op(KeyPressed(Scancode::from_u16(c))));
    }
    for &c in codes.iter().rev() {
        frame.push(Op(KeyReleased(Scancode::from_u16(c))));
    }
    if !safe_frame(frame) {
        return Err(Error::Forbidden);
    }
    if let Some(c) = key
        .strip_prefix("Key")
        .or_else(|| key.strip_prefix("Digit"))
    {
        label.push_str(c);
        label.push_str("\nSent as the US key position. Another remote keyboard layout can read it as a different letter.");
    } else {
        label.push_str(key);
    }
    Ok(format!("Press {label}"))
}

fn position(key: &str) -> Result<u16> {
    // Set-1 physical rows, as in SCANCODES.
    for (prefix, row, first) in [
        ("Key", "QWERTYUIOP", 0x10),
        ("Key", "ASDFGHJKL", 0x1e),
        ("Key", "ZXCVBNM", 0x2c),
        ("Digit", "1234567890", 0x02),
    ] {
        if let Some(index) = key
            .strip_prefix(prefix)
            .filter(|c| c.len() == 1)
            .and_then(|c| row.find(c))
        {
            return Ok(first + index as u16);
        }
    }
    Err(Error::Invalid)
}

pub(super) fn safe_frame(ops: &[InputOp]) -> bool {
    let mut ctrl = false;
    let mut alt = false;
    let mut delete = false;
    for op in ops {
        if let Op(KeyPressed(code)) = op {
            match code.as_u8().1 {
                0x1d => ctrl = true,
                0x38 => alt = true,
                0x53 => delete = true,
                _ => (),
            }
        }
    }
    !(ctrl && alt && delete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::assistant::images::Frozen;
    use ironrdp_input::Database;
    use serde_json::json;

    fn screen() -> Screen {
        Screen {
            epoch: 1,
            width: 11,
            height: 7,
            image: Frozen {
                id: uuid::Uuid::nil(),
                width: 5,
                height: 3,
                png64: String::new(),
                preview: Vec::new(),
            }
            .into(),
        }
    }

    fn action(name: &str, mut args: Value) -> Result<Action> {
        let s = screen();
        args["screenshotId"] = json!(s.image.id);
        parse(name, args, &s)
    }

    fn single(a: &Action) -> &[InputOp] {
        assert_eq!(a.frames.len(), 1);
        let (tail, ops) = a.frames[0].split_last().unwrap();
        assert!(matches!(tail, ReleaseAll));
        assert!(safe_frame(ops));
        ops
    }

    #[test]
    fn rdp_pixel_centers() {
        for (x, y, dx, dy) in [(0, 0, 1, 1), (2, 1, 5, 3), (4, 2, 9, 5)] {
            let a = action("rdp_click", json!({"x":x,"y":y,"button":"left","count":1})).unwrap();
            assert_eq!(a.points, [(x, y)]);
            assert!(matches!(single(&a)[0], Op(MouseMove(p)) if (p.x,p.y)==(dx,dy)));
            assert!(a.summary.contains(&format!("({dx}, {dy})")));
            assert!(a.summary.contains(&screen().image.id.to_string()));
        }
        for (x, y) in [(5, 0), (0, 3), (-1, 1), (0, -1)] {
            assert!(action("rdp_click", json!({"x":x,"y":y,"button":"left","count":1})).is_err());
        }
        assert_eq!(axis(65534, 65535, 65535), Ok(65534));
        assert_eq!(axis(0, 1, 8), Ok(4));
        assert!(axis(0, 0, 8).is_err());
    }

    #[test]
    fn rdp_actions_closed_and_current() {
        let s = screen();
        let mut args = json!({"text":"ok"});
        assert!(parse("rdp_type", args.clone(), &s).is_err());
        for id in [json!(uuid::Uuid::new_v4()), json!(1), json!("bad")] {
            args["screenshotId"] = id;
            assert!(parse("rdp_type", args.clone(), &s).is_err());
        }
        assert!(parse("rdp_type", json!([s.image.id, "ok"]), &s).is_err());
        for (name, args) in [
            ("rdp_move", json!({"x":0,"y":0})),
            ("rdp_click", json!({"x":0,"y":0,"count":1})),
            (
                "rdp_click",
                json!({"x":0.5,"y":0,"button":"right","count":2}),
            ),
            (
                "rdp_click",
                json!({"x":0,"y":0,"button":"middle","count":1}),
            ),
            ("rdp_click", json!({"x":0,"y":0,"button":"left","count":3})),
            ("rdp_drag", json!({"fromX":1,"fromY":2,"toX":1,"toY":2})),
            ("rdp_drag", json!({"fromX":1,"fromY":2,"toX":5,"toY":2})),
            (
                "rdp_scroll",
                json!({"x":0,"y":0,"direction":"left","amount":1}),
            ),
            (
                "rdp_scroll",
                json!({"x":0,"y":0,"direction":"up","amount":0}),
            ),
            (
                "rdp_scroll",
                json!({"x":0,"y":0,"direction":"up","amount":11}),
            ),
            ("rdp_type", json!({"text":"ok","submit":true})),
            ("rdp_key", json!({"key":"Enter"})),
            ("rdp_key", json!({"key":"Enter","modifiers":[],"hold":true})),
        ] {
            assert!(action(name, args).is_err());
        }
    }

    #[test]
    fn rdp_actions_pointer_review_leads_with_action_and_marks() {
        let description = "Target and provider details\n".repeat(20);
        for (name, args, legend) in [
            (
                "rdp_click",
                json!({"x":1,"y":1,"button":"right","count":2}),
                "Cyan +",
            ),
            (
                "rdp_drag",
                json!({"fromX":0,"fromY":1,"toX":4,"toY":2}),
                "Drag from cyan + to pink X",
            ),
            (
                "rdp_scroll",
                json!({"x":1,"y":1,"direction":"down","amount":10}),
                "Cyan +",
            ),
        ] {
            let a = action(name, args).unwrap();
            let body = a.review_body(7, &description);
            let (first, _) = body.split_once(&description).unwrap();
            assert!(first.contains(&a.summary) && first.contains(legend));
            assert!(body.contains("Step 7") && body.contains("desktop may have changed"));
        }
    }

    #[test]
    fn rdp_actions_pointer() {
        for (button, dom) in [("left", 0), ("right", 2)] {
            for count in [1, 2] {
                let a = action(
                    "rdp_click",
                    json!({"x":1,"y":1,"button":button,"count":count}),
                )
                .unwrap();
                assert!(a.summary.contains(button));
                let ops = single(&a);
                assert_eq!(ops.len(), 1 + 2 * count);
                for pair in ops[1..].chunks(2) {
                    assert!(
                        matches!(pair,[Op(MouseButtonPressed(b)),Op(MouseButtonReleased(up))]
                        if b==up && Some(*b)==MouseButton::from_web_button(dom))
                    );
                }
            }
        }
        let a = action("rdp_drag", json!({"fromX":0,"fromY":1,"toX":4,"toY":2})).unwrap();
        assert_eq!(a.points, [(0, 1), (4, 2)]);
        assert!(a.summary.contains("(1, 3)") && a.summary.contains("(9, 5)"));
        assert!(
            matches!(single(&a), [Op(MouseMove(start)),Op(MouseButtonPressed(b)),Op(MouseMove(end)),Op(MouseButtonReleased(up))]
            if (start.x,start.y,end.x,end.y)==(1,3,9,5) && b==up && Some(*b)==MouseButton::from_web_button(0))
        );
        for (direction, units) in [("up", 120), ("down", -120)] {
            for amount in [1, 10] {
                let a = action(
                    "rdp_scroll",
                    json!({"x":2,"y":1,"direction":direction,"amount":amount}),
                )
                .unwrap();
                let ops = single(&a);
                assert_eq!(ops.len(), amount + 1);
                assert!(matches!(
                    ops[0],
                    Op(MouseMove(MousePosition { x: 5, y: 3 }))
                ));
                assert!(ops[1..].iter().all(|op| matches!(op,Op(WheelRotations(w)) if w.is_vertical && w.rotation_units==units)));
                assert!(a.summary.contains(direction));
            }
        }
    }

    #[test]
    fn rdp_actions_text() {
        let a = action("rdp_paste", json!({"text":" A\"\\ \r\n\nZ\n"})).unwrap();
        assert!(a.summary.contains("6 characters") && a.summary.contains("3 line break"));
        assert!(!a.summary.contains('Z'));
        assert_eq!(a.paste.as_deref(), Some(" A\"\\ \n\nZ\n"));
        assert!(a.review.contains(
            "\" A\\\"\\\\ \"\n[line break]\n\"\"\n[line break]\n\"Z\"\n[line break]\n\"\""
        ));
        assert!(a.review.contains("A terminal can run pasted lines."));
        assert!(a.review.contains("previous content"));
        assert!(a.review.contains("Shift+Insert") && a.review.contains("remote clipboard"));
        assert!(a.review_body(7, "Target").ends_with(&a.review));
        assert!(
            matches!(single(&a),[Op(KeyPressed(s)),Op(KeyPressed(i)),Op(KeyReleased(u)),Op(KeyReleased(r))] if s.as_u16()==0x2a && i.as_u16()==0xe052 && s==r && i==u)
        );
        for text in ["\n", "\r\n", "a\nb", "x\r\n"] {
            assert!(action("rdp_type", json!({"text":text})).is_err());
            assert!(action("rdp_paste", json!({"text":text})).is_ok());
        }
        let a = action("rdp_type", json!({"text":" A "})).unwrap();
        assert!(a.summary.contains("Characters may arrive incorrectly"));
        assert_eq!(a.typing_gap.as_millis(), 13);
        assert_eq!(a.frames.len(), 3);
        for (frame, ch) in a.frames.iter().zip(" A ".chars()) {
            assert!(
                matches!(frame.as_slice(),[Op(UnicodeKeyPressed(k)),Op(UnicodeKeyReleased(u)),ReleaseAll] if *k==ch && *u==ch)
            );
        }
        for text in [
            "", "\r", "a\rb", "\t", "a\0", "\u{85}", "\u{61c}", "\u{200f}", "\u{2028}", "\u{202e}",
            "\u{2066}",
        ] {
            for tool in ["rdp_type", "rdp_paste"] {
                assert!(action(tool, json!({"text":text})).is_err());
            }
        }
    }

    #[test]
    fn rdp_actions_complete_scalar_frames() {
        let text = format!("{}\u{10437}{}", "a".repeat(126), "é".repeat(125));
        let a = action("rdp_type", json!({"text":text})).unwrap();
        assert_eq!(a.frames.len(), text.chars().count());
        assert_eq!(a.typing_gap.as_millis(), 103);
        let mut db = Database::new();
        for (mut frame, ch) in a.frames.into_iter().zip(text.chars()) {
            let count = 2 * ch.len_utf16();
            assert!(matches!(frame.pop(), Some(ReleaseAll)));
            let ops: Vec<_> = frame
                .into_iter()
                .map(|op| match op {
                    Op(event) => event,
                    ReleaseAll => panic!(),
                })
                .collect();
            assert_eq!(db.apply(ops).len(), count);
            assert!(db.release_all().is_empty());
        }
    }

    fn key(key: &str, modifiers: &[&str]) -> Result<Action> {
        action("rdp_key", json!({"key":key,"modifiers":modifiers}))
    }

    #[test]
    fn rdp_actions_chords() {
        let a = key("KeyW", &["Shift", "Windows", "Alt", "Ctrl"]).unwrap();
        assert!(a.summary.contains("Ctrl+Alt+Shift+Windows+W"));
        assert!(a.summary.contains("Sent as the US key position. Another remote keyboard layout can read it as a different letter."));
        let ops = single(&a);
        assert_eq!(ops.len(), 10);
        for (i, code) in [0x1d, 0x38, 0x2a, 0xe05b, 0x11].into_iter().enumerate() {
            assert!(matches!(ops[i],Op(KeyPressed(k)) if k.as_u16()==code));
            assert!(matches!(ops[9-i],Op(KeyReleased(k)) if k.as_u16()==code));
        }
        for (name, code) in [
            ("Enter", 0x1c),
            ("Escape", 1),
            ("Tab", 15),
            ("Space", 0x39),
            ("Backspace", 14),
            ("Delete", 0xe053),
            ("Insert", 0xe052),
            ("Home", 0xe047),
            ("End", 0xe04f),
            ("PageUp", 0xe049),
            ("PageDown", 0xe051),
            ("ArrowUp", 0xe048),
            ("ArrowDown", 0xe050),
            ("ArrowLeft", 0xe04b),
            ("ArrowRight", 0xe04d),
            ("ContextMenu", 0xe05d),
            ("Windows", 0xe05b),
        ] {
            let a = key(name, &[]).unwrap();
            assert!(
                matches!(single(&a),[Op(KeyPressed(k)),Op(KeyReleased(u))] if k.as_u16()==code && u.as_u16()==code)
            );
        }
        for (n, code) in (1..=12).zip((0x3b..=0x44).chain([0x57, 0x58])) {
            let a = key(&format!("F{n}"), &[]).unwrap();
            assert!(matches!(single(&a)[0], Op(KeyPressed(k)) if k.as_u16()==code));
        }
        for (prefix, row, first) in [
            ("Digit", "1234567890", 2),
            ("Key", "QWERTYUIOP", 16),
            ("Key", "ASDFGHJKL", 30),
            ("Key", "ZXCVBNM", 44),
        ] {
            for (code, c) in (first..).zip(row.chars()) {
                let name = format!("{prefix}{c}");
                assert!(key(&name, &[]).is_err());
                let a = key(&name, &["Alt"]).unwrap();
                assert!(matches!(single(&a)[1], Op(KeyPressed(k)) if k.as_u16()==code));
            }
        }
        for name in [
            "NumpadDecimal",
            "NumpadDelete",
            "0xe053",
            "Del",
            "Ctrl",
            "F13",
            "Keya",
            "Digit10",
            "Key",
            "Keyé",
        ] {
            assert!(key(name, &["Ctrl"]).is_err());
        }
        assert!(key("Windows", &["Windows"]).is_err());
        assert!(key("Tab", &["Ctrl", "Ctrl"]).is_err());
        assert!(key("Tab", &["Meta"]).is_err());
    }

    #[test]
    fn rdp_actions_secure_attention() {
        for (ctrl, alt) in [("Ctrl", "Alt"), ("Alt", "Ctrl")] {
            assert!(key("Delete", &[ctrl, alt]).is_err());
            assert!(key("Delete", &["Windows", ctrl, "Shift", alt]).is_err());
        }
        for delete in [0x53, 0xe053] {
            let mut ops =
                [0xe038, 0x2a, 0xe01d, delete].map(|k| Op(KeyPressed(Scancode::from_u16(k))));
            assert!(safe_frame(&ops[..3]));
            assert!(safe_frame(&ops[1..]));
            assert!(!safe_frame(&ops));
            ops.reverse();
            assert!(!safe_frame(&ops));
        }
    }
}
