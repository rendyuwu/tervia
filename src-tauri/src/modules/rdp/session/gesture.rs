//! One committed, balanced gesture. Only a drag needs paced FastPath PDUs.

use super::{Duration, FramedWrite};
use std::io;

use super::apply_input;
use crate::modules::rdp::InputOp;
use ironrdp_input::{Database, MousePosition, Operation};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::{mouse::PointerFlags, MousePdu};
use ironrdp_session::{image::DecodedImage, ActiveStage, ActiveStageOutput};

pub(super) fn held(keys: &Database, unicode: usize) -> bool {
    unicode != 0 || keys.keyboard_state().any() || keys.mouse_buttons_state().any()
}

// Database exposes no Unicode set. Count emitted UTF-16 units, including repeat releases.
pub(super) fn track(unicode: &mut usize, events: &[FastPathInputEvent]) {
    for event in events {
        if let FastPathInputEvent::UnicodeKeyboardEvent(flags, _) = event {
            if flags.contains(KeyboardFlags::RELEASE) {
                *unicode = unicode.saturating_sub(1);
            } else {
                *unicode = unicode.saturating_add(1);
            }
        }
    }
}

fn movement(pos: MousePosition) -> FastPathInputEvent {
    FastPathInputEvent::MouseEvent(MousePdu {
        flags: PointerFlags::MOVE,
        number_of_wheel_rotation_units: 0,
        x_position: pos.x,
        y_position: pos.y,
    })
}

pub(super) fn encode(
    keys: &mut Database,
    ops: Vec<InputOp>,
    stage: &mut ActiveStage,
    image: &mut DecodedImage,
) -> Result<Vec<ActiveStageOutput>, String> {
    let start = match ops.first() {
        Some(InputOp::Op(Operation::MouseMove(pos))) => Some(*pos),
        _ => None,
    };
    let deduped = start.filter(|pos| *pos == keys.mouse_position());
    let mut events = apply_input(keys, ops);
    // A wheel target can depend on the last explicit MOVE, not the wheel coordinates.
    if let Some(pos) = deduped {
        events.insert(0, movement(pos));
    }
    let input = FastPathInput::new(events).map_err(|_| "rdp: invalid gesture size")?;
    let end = keys.mouse_position();
    if start.is_some() {
        stage.update_mouse_pos(end.x, end.y);
    }
    // ActiveStage paints only the first mouse event. For a drag, paint just the destination.
    let drag = start.filter(|pos| *pos != end);
    let repaint = [movement(end)];
    let mut outputs = stage
        .process_fastpath_input(
            image,
            if drag.is_some() {
                &repaint
            } else {
                input.input_events()
            },
        )
        .map_err(|e| super::session_error("rdp: encoding input failed", &e))?;
    if let Some(start) = drag {
        let [initial, down, _, up] = input.input_events() else {
            return Err("rdp: invalid drag".into());
        };
        if !matches!(outputs.first(), Some(ActiveStageOutput::ResponseFrame(_))) {
            return Err("rdp: missing gesture frame".into());
        }
        // Encode through release before writing even the first button transition.
        let packet = |events| {
            let pdu = FastPathInput::new(events).map_err(|_| "rdp: invalid drag size")?;
            ironrdp_core::encode_vec(&pdu)
                .map(ActiveStageOutput::ResponseFrame)
                .map_err(|_| "rdp: encoding drag failed")
        };
        let mut frames = vec![packet(vec![*initial, *down])?];
        for step in 1..=4u32 {
            let axis =
                |a: u16, b: u16| ((u32::from(a) * (4 - step) + u32::from(b) * step) / 4) as u16;
            frames.push(packet(vec![movement(MousePosition {
                x: axis(start.x, end.x),
                y: axis(start.y, end.y),
            })])?);
        }
        frames.push(packet(vec![*up])?);
        outputs.splice(..1, frames);
    }
    Ok(outputs)
}

// The session owns the whole write, even if Stop or close arrives after button-down.
pub(super) async fn write<W: FramedWrite>(
    writer: &mut W,
    outputs: &mut Vec<ActiveStageOutput>,
    deadline: Duration,
) -> io::Result<()> {
    let count = outputs
        .iter()
        .take_while(|o| matches!(o, ActiveStageOutput::ResponseFrame(_)))
        .count();
    if !matches!(count, 1 | 6) {
        return Err(io::Error::other("invalid gesture frames"));
    }
    tokio::time::timeout(deadline, async {
        for (index, output) in outputs.drain(..count).enumerate() {
            let ActiveStageOutput::ResponseFrame(bytes) = output else {
                return Err(io::Error::other("missing gesture frame"));
            };
            // Give the remote UI time to start dragging and process each move before button-up.
            if index >= 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            writer.write_all(&bytes).await?;
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gesture write timed out"))?
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::modules::rdp::session::build_config;
    use ironrdp_connector::{
        connection_activation::ConnectionActivationSequence, ConnectionResult,
    };
    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_input::{MouseButton, Operation::*, Scancode};
    use ironrdp_pdu::input::fast_path::FastPathInputEvent::{KeyboardEvent, UnicodeKeyboardEvent};

    pub(in crate::modules::rdp::session) fn outputs(
        keys: &mut Database,
        ops: Vec<InputOp>,
    ) -> Vec<ActiveStageOutput> {
        let input = serde_json::from_value(serde_json::json!({
            "host": "test", "username": "test", "width": 64, "height": 64,
            "credential": {"kind": "inline", "password": ""}
        }))
        .expect("test connection");
        let config = build_config(&input, "");
        let mut stage = ActiveStage::new(ConnectionResult {
            io_channel_id: 1,
            user_channel_id: 2,
            share_id: 3,
            static_channels: Default::default(),
            desktop_size: config.desktop_size,
            enable_server_pointer: true,
            pointer_software_rendering: true,
            connection_activation: ConnectionActivationSequence::new(config, 1, 2),
            compression_type: None,
        });
        let mut image = DecodedImage::new(PixelFormat::RgbA32, 64, 64);
        let outputs = encode(keys, ops, &mut stage, &mut image).expect("encode gesture");
        assert!(!held(keys, 0));
        outputs
    }
    fn packets(keys: &mut Database, ops: Vec<Operation>) -> Vec<Vec<u8>> {
        let mut ops: Vec<_> = ops.into_iter().map(InputOp::Op).collect();
        ops.push(InputOp::ReleaseAll);
        outputs(keys, ops)
            .into_iter()
            .map(|out| match out {
                ActiveStageOutput::ResponseFrame(bytes) => bytes,
                _ => panic!("no repaint without a cursor bitmap"),
            })
            .collect()
    }
    fn frame(keys: &mut Database, ops: Vec<Operation>) -> Vec<u8> {
        let mut frames = packets(keys, ops);
        assert_eq!(frames.len(), 1);
        frames.pop().unwrap()
    }

    #[test]
    fn rdp_actions_force_move_before_each_signed_vertical_scroll() {
        let mut keys = Database::new();
        let pos = MousePosition { x: 7, y: 9 };
        keys.apply([MouseMove(pos)]);
        for (rotation_units, flags) in [(120, [0x78, 0x02]), (-120, [0x88, 0x03])] {
            for count in [1, 10] {
                let mut ops = vec![MouseMove(pos)];
                ops.extend(vec![
                    WheelRotations(ironrdp_input::WheelRotations {
                        is_vertical: true,
                        rotation_units,
                    });
                    count
                ]);
                let bytes = frame(&mut keys, ops);
                assert_eq!(&bytes[2..9], &[0x20, 0, 8, 7, 0, 9, 0]);
                assert_eq!(bytes.len(), 9 + 7 * count);
                for wheel in bytes[9..].as_chunks::<7>().0 {
                    assert_eq!(wheel, &[0x20, flags[0], flags[1], 7, 0, 9, 0]);
                }
            }
        }
    }

    #[test]
    fn rdp_actions_double_click_and_drag_keep_move_down_up_order() {
        let mut keys = Database::new();
        let start = MousePosition { x: 3, y: 5 };
        let end = MousePosition { x: 17, y: 19 };
        let mouse = |flags, pos: MousePosition| {
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                x_position: pos.x,
                y_position: pos.y,
                number_of_wheel_rotation_units: 0,
            })
        };
        let bytes = frame(
            &mut keys,
            vec![
                MouseMove(start),
                MouseButtonPressed(MouseButton::Right),
                MouseButtonReleased(MouseButton::Right),
                MouseButtonPressed(MouseButton::Right),
                MouseButtonReleased(MouseButton::Right),
            ],
        );
        let down = mouse(PointerFlags::RIGHT_BUTTON | PointerFlags::DOWN, start);
        let up = mouse(PointerFlags::RIGHT_BUTTON, start);
        assert_eq!(
            ironrdp_core::decode::<FastPathInput>(&bytes)
                .expect("click")
                .input_events(),
            &[mouse(PointerFlags::MOVE, start), down, up, down, up]
        );
        let drag = packets(
            &mut keys,
            vec![
                MouseMove(start),
                MouseButtonPressed(MouseButton::Left),
                MouseMove(end),
                MouseButtonReleased(MouseButton::Left),
            ],
        );
        assert_eq!(drag.len(), 6);
        let decoded: Vec<_> = drag
            .iter()
            .map(|bytes| {
                ironrdp_core::decode::<FastPathInput>(bytes)
                    .unwrap()
                    .input_events()
                    .to_vec()
            })
            .collect();
        assert_eq!(
            decoded[0],
            [
                mouse(PointerFlags::MOVE, start),
                mouse(PointerFlags::LEFT_BUTTON | PointerFlags::DOWN, start)
            ]
        );
        for (i, (x, y)) in [(6, 8), (10, 12), (13, 15), (17, 19)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(decoded[i + 1], [movement(MousePosition { x, y })]);
        }
        assert_eq!(decoded[5], [mouse(PointerFlags::LEFT_BUTTON, end)]);
        assert_eq!(keys.mouse_position(), end);
    }

    #[tokio::test]
    async fn rdp_revoke_order_stalled_gesture_drops_the_frame_without_replay() {
        use super::super::tests::StalledWriter;
        let ctrl = Scancode::from_u16(0x1d);
        let key = Scancode::from_u16(0x11);
        let left = MouseButton::Left;
        let mut keys = Database::new();
        for ops in [
            vec![
                MouseMove(MousePosition { x: 2, y: 3 }),
                MouseButtonPressed(left),
                MouseButtonReleased(left),
                MouseButtonPressed(left),
                MouseButtonReleased(left),
            ],
            vec![
                KeyPressed(ctrl),
                KeyPressed(key),
                KeyReleased(key),
                KeyReleased(ctrl),
            ],
            (0..127)
                .flat_map(|_| [UnicodeKeyPressed('a'), UnicodeKeyReleased('a')])
                .collect(),
        ] {
            let mut outputs = vec![ActiveStageOutput::ResponseFrame(frame(&mut keys, ops))];
            let error = tokio::time::timeout(
                Duration::from_secs(2),
                write(&mut StalledWriter, &mut outputs, Duration::from_millis(5)),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(outputs.is_empty());
        }
    }

    #[tokio::test]
    async fn rdp_revoke_order_drag_write_is_paced_bounded_and_never_retried() {
        #[derive(Default)]
        struct Writer {
            sent: Vec<u8>,
            fail_at: Option<u8>,
        }
        impl FramedWrite for Writer {
            type WriteAllFut<'a> = std::future::Ready<io::Result<()>>;
            fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> Self::WriteAllFut<'a> {
                self.sent.extend_from_slice(bytes);
                std::future::ready(if self.fail_at == Some(bytes[0]) {
                    Err(io::ErrorKind::BrokenPipe.into())
                } else {
                    Ok(())
                })
            }
        }
        let frames = || {
            (0..6)
                .map(|i| ActiveStageOutput::ResponseFrame(vec![i]))
                .collect::<Vec<_>>()
        };
        let mut writer = Writer::default();
        let mut outputs = frames();
        let before = std::time::Instant::now();
        write(&mut writer, &mut outputs, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(writer.sent, [0, 1, 2, 3, 4, 5]);
        assert!(before.elapsed() >= Duration::from_millis(80));
        assert!(outputs.is_empty());
        let mut writer = Writer {
            fail_at: Some(2),
            ..Default::default()
        };
        let failure = write(&mut writer, &mut frames(), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(writer.sent, [0, 1, 2]);
        let mut writer = Writer::default();
        let timeout = write(&mut writer, &mut frames(), Duration::from_millis(5))
            .await
            .unwrap_err();
        assert_eq!(timeout.kind(), io::ErrorKind::TimedOut);
        assert_eq!(writer.sent, [0, 1]);
    }

    #[test]
    fn rdp_actions_unicode_and_enter_are_separate_balanced_frames() {
        let mut keys = Database::new();
        let enter = Scancode::from_u16(0x1c);
        let bytes = frame(
            &mut keys,
            vec![UnicodeKeyPressed('𝄞'), UnicodeKeyReleased('𝄞')],
        );
        let down = KeyboardFlags::empty();
        let up = KeyboardFlags::RELEASE;
        assert_eq!(
            ironrdp_core::decode::<FastPathInput>(&bytes)
                .expect("text")
                .input_events(),
            &[
                UnicodeKeyboardEvent(down, 0xd834),
                UnicodeKeyboardEvent(down, 0xdd1e),
                UnicodeKeyboardEvent(up, 0xd834),
                UnicodeKeyboardEvent(up, 0xdd1e),
            ]
        );
        let bytes = frame(&mut keys, vec![KeyPressed(enter), KeyReleased(enter)]);
        assert_eq!(
            ironrdp_core::decode::<FastPathInput>(&bytes)
                .unwrap()
                .input_events(),
            &[KeyboardEvent(down, 0x1c), KeyboardEvent(up, 0x1c)]
        );
    }

    #[test]
    fn rdp_actions_chord_releases_modifiers_in_reverse_order() {
        let mut keys = Database::new();
        let ctrl = Scancode::from_u16(0x1d);
        let shift = Scancode::from_u16(0x2a);
        let key = Scancode::from_u16(0x11);
        let bytes = frame(
            &mut keys,
            vec![
                KeyPressed(ctrl),
                KeyPressed(shift),
                KeyPressed(key),
                KeyReleased(key),
                KeyReleased(shift),
                KeyReleased(ctrl),
            ],
        );
        assert_eq!(
            &bytes[2..],
            &[0, 0x1d, 0, 0x2a, 0, 0x11, 1, 0x11, 1, 0x2a, 1, 0x1d]
        );
    }

    #[test]
    fn manual_input_blocks_gestures_until_the_last_release() {
        let mut keys = Database::new();
        let mut unicode = 0;
        let key = Scancode::from_u16(0xe05b);
        for press in [KeyPressed(key), MouseButtonPressed(MouseButton::X2)] {
            track(
                &mut unicode,
                &apply_input(&mut keys, vec![InputOp::Op(press)]),
            );
            assert!(held(&keys, unicode));
            track(
                &mut unicode,
                &apply_input(&mut keys, vec![InputOp::ReleaseAll]),
            );
            assert!(!held(&keys, unicode));
        }
        for (op, count) in [
            (UnicodeKeyPressed('𝄞'), 2),
            (UnicodeKeyPressed('𝄞'), 2),
            (UnicodeKeyPressed('a'), 3),
            (UnicodeKeyReleased('𝄞'), 1),
        ] {
            track(&mut unicode, &apply_input(&mut keys, vec![InputOp::Op(op)]));
            assert_eq!(unicode, count);
            assert!(held(&keys, unicode));
        }
        track(
            &mut unicode,
            &apply_input(&mut keys, vec![InputOp::ReleaseAll]),
        );
        assert!(!held(&keys, unicode));
    }
}
