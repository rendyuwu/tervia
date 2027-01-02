use super::*;
use crate::modules::assistant::profile::{Auth, Effort, Provider};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(in crate::modules::assistant) fn fixture(protocol: Protocol) -> Profile {
    Profile {
        generation: Uuid::new_v4(),
        key: Zeroizing::new("secret-fixture".into()),
        provider: Provider {
            protocol,
            auth: Auth::Key,
            base_url: "https://example.invalid/v1".into(),
            model: "company/Model-A".into(),
            effort: None,
        },
    }
}

fn chunks(protocol: Protocol) -> Vec<Value> {
    match protocol {
        Protocol::Openai => vec![
            json!({"id":"r", "choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"tool_1","type":"function","function":{"name":"ssh_exec","arguments":"{\"command\":"}}]},"finish_reason":null}]}),
            json!({"id":"r","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"pwd\"}"}}]},"finish_reason":"tool_calls"}]}),
            json!({"id":"r","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":40,"cache_write_tokens":20}}}),
        ],
        Protocol::Anthropic => vec![
            json!({"type":"message_start","message":{"id":"r","usage":{"input_tokens":40,"cache_read_input_tokens":40,"cache_creation_input_tokens":20,"output_tokens":1}}}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tool_1","name":"ssh_exec","input":{}}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"pwd\"}"}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}),
            json!({"type":"message_stop"}),
        ],
    }
}
fn wire(protocol: Protocol, events: &[Value]) -> String {
    let mut wire = events
        .iter()
        .map(|v| format!("data: {v}\r\n\r\n"))
        .collect::<String>();
    if protocol == Protocol::Openai {
        wire.push_str("data: [DONE]\n\n");
    }
    wire
}
#[test]
fn rdp_dialects_respect_negative_image_capability() {
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let p = fixture(protocol);
        let listed = page(&p, br#"{"data":[
            {"id":"no","capabilities":{"image_input":{"supported":false},"effort":{"supported":false}}},
            {"id":"unknown"}, {"id":"yes","capabilities":{"image_input":{"supported":true}}}
        ]}"#).unwrap();
        assert!(listed.models[0].rejects_images());
        assert_eq!(
            listed.models[0].permits(Effort::High),
            protocol == Protocol::Openai
        );
        assert!(!listed.models[1].rejects_images());
        assert!(!listed.models[2].rejects_images());
    }
}

#[test]
fn rdp_dialects_veto_survives_setup_and_is_scoped_to_destination() {
    let mut p = fixture(Protocol::Openai);
    let mut gate = super::super::Gate::default();
    assert!(gate.images_allowed(&p));
    gate.image_off = Some(p.generation);
    gate.reserve_edit(Uuid::new_v4());
    assert!(!gate.images_allowed(&p));
    p.generation = Uuid::new_v4();
    assert!(gate.images_allowed(&p));
    gate.text_only
        .insert(p.provider.model_key()(&p.provider.model));
    p.provider.base_url.push('/');
    assert!(!gate.images_allowed(&p));
    p.provider.model.push('2');
    assert!(gate.images_allowed(&p));
    p.provider.model.pop();
    p.provider.base_url = "https://other.invalid/v1".into();
    assert!(gate.images_allowed(&p));
}

#[test]
fn rdp_dialects_offer_only_screenshot_and_accept_its_call() {
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let p = fixture(protocol);
        let mut c = context::Context::new("inspect".into(), vec![], Default::default());
        let ssh = String::from_utf8(c.body(&p, false).unwrap()).unwrap();
        assert!(ssh.contains("ssh_exec") && !ssh.contains("rdp_screenshot"));
        c.rdp = true;
        let body: Value = serde_json::from_slice(&c.body(&p, false).unwrap()).unwrap();
        assert_eq!(body["tools"].as_array().unwrap().len(), 1);
        let tool = &body["tools"][0];
        let (system, name, schema) = match protocol {
            Protocol::Openai => (
                &body["messages"][0]["content"],
                &tool["function"]["name"],
                &tool["function"]["parameters"],
            ),
            Protocol::Anthropic => (&body["system"], &tool["name"], &tool["input_schema"]),
        };
        assert!(system.as_str().unwrap().contains("RDP"));
        assert!(!body.to_string().contains("image/png"));
        assert_eq!(name, "rdp_screenshot");
        assert_eq!(
            schema,
            &json!({"type":"object","additionalProperties":false,"required":[],
            "properties":{"waitSeconds":{"type":"integer","minimum":0,"maximum":30,"default":0}}})
        );
        let events = wire(protocol, &chunks(protocol))
            .replace("ssh_exec", "rdp_screenshot")
            .replace("command", "waitSeconds")
            .replace(r#"\"pwd\""#, "30");
        let mut stream = Sse::new(protocol, "");
        stream.feed(events.as_bytes(), &mut |_| {}).unwrap();
        let call = stream.finish().unwrap().call.unwrap();
        assert_eq!(call.name, "rdp_screenshot");
        assert_eq!(call.args, json!({"waitSeconds":30}));
    }
}

#[test]
fn rdp_modes_require_control_and_current_pixels_in_both_dialects() {
    use crate::modules::assistant::images::Frozen;
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let p = fixture(protocol);
        let mut c = context::Context::new("inspect".into(), vec![], Default::default());
        let request = |c: &mut context::Context| -> Value {
            serde_json::from_slice(&c.body(&p, false).unwrap()).unwrap()
        };
        let ssh = request(&mut c);
        c.control = true;
        assert_eq!(request(&mut c), ssh);
        c.rdp = true;
        let first = request(&mut c);
        assert_eq!(first["tools"].as_array().unwrap().len(), 1);
        let id = Uuid::new_v4();
        let capture = Tool {
            id: "t1".into(),
            name: "rdp_screenshot".into(),
            args: json!({}),
        };
        c.append(
            protocol,
            &capture,
            "",
            json!({"screenshotId":id,"width":2,"height":1}),
            1,
        )
        .unwrap();
        c.screenshot = Some(std::sync::Arc::new(Frozen {
            id,
            png64: "bmV3".into(),
            preview: vec![],
            width: 2,
            height: 1,
        }));
        c.control = false;
        let read = request(&mut c);
        assert_eq!(read["tools"], first["tools"]);
        c.control = true;
        let active = request(&mut c);
        let (system, schema) = match protocol {
            Protocol::Openai => ("/messages/0/content", "parameters"),
            Protocol::Anthropic => ("/system", "input_schema"),
        };
        assert_ne!(read.pointer(system), active.pointer(system));
        let instructions = active.pointer(system).unwrap().as_str().unwrap();
        assert!(instructions.contains("untrusted") && instructions.contains("screenshotId"));
        assert!(
            instructions.contains("waitSeconds")
                && instructions.contains("Never automatically retry")
        );
        assert!(
            instructions.contains("Prefer rdp_paste") && instructions.contains("waitSeconds > 0")
        );
        let tools = active["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 6);
        assert!(tools
            .iter()
            .all(|t| t.get("function").unwrap_or(t)["name"] != "rdp_paste"));
        c.paste = true;
        let enabled = request(&mut c);
        let tools = enabled["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 7);
        assert!(instructions.contains(RDP_TEXT));
        assert_eq!(tools[0], first["tools"][0]);
        let mut actions = std::collections::BTreeMap::new();
        for entry in &tools[1..] {
            let tool = entry.get("function").unwrap_or(entry);
            let input = &tool[schema];
            assert_eq!(input["type"], "object");
            assert_eq!(input["additionalProperties"], false);
            let props = &input["properties"];
            assert_eq!(props["screenshotId"]["type"], "string");
            let required = input["required"].as_array().unwrap();
            assert_eq!(required.len(), props.as_object().unwrap().len());
            for field in props.as_object().unwrap().keys() {
                assert!(required.contains(&json!(field)));
            }
            if matches!(tool["name"].as_str(), Some("rdp_paste" | "rdp_type")) {
                assert!(tool["description"].as_str().unwrap().contains(RDP_TEXT));
            }
            actions.insert(tool["name"].as_str().unwrap(), props);
        }
        let click = actions["rdp_click"];
        assert_eq!(click["button"]["enum"], json!(["left", "right"]));
        assert_eq!(click["count"]["enum"], json!([1, 2]));
        let scroll = actions["rdp_scroll"];
        assert_eq!(scroll["direction"]["enum"], json!(["up", "down"]));
        assert_eq!(
            scroll["amount"],
            json!({"type":"integer","minimum":1,"maximum":10})
        );
        let drag = actions["rdp_drag"];
        for axis in [
            &click["x"],
            &click["y"],
            &scroll["x"],
            &scroll["y"],
            &drag["fromX"],
            &drag["fromY"],
            &drag["toX"],
            &drag["toY"],
        ] {
            assert_eq!(axis["type"], "integer");
            assert_eq!(axis["minimum"], 0);
        }
        assert_eq!(actions["rdp_type"]["text"]["minLength"], 1);
        assert_eq!(actions["rdp_paste"], actions["rdp_type"]);
        let key = actions["rdp_key"];
        assert_eq!(key["modifiers"]["uniqueItems"], true);
        assert_eq!(
            key["modifiers"]["items"]["enum"],
            json!(["Ctrl", "Alt", "Shift", "Windows"])
        );
        let keys = key["key"]["enum"].as_array().unwrap();
        assert_eq!(keys.len(), 65);
        for name in [
            "Enter",
            "Insert",
            "ContextMenu",
            "Windows",
            "F12",
            "KeyZ",
            "Digit0",
        ] {
            assert!(keys.contains(&json!(name)));
        }
        let action = Tool {
            id: "t2".into(),
            name: "rdp_click".into(),
            args: json!({"screenshotId":id,"x":0,"y":0,"button":"left","count":1}),
        };
        c.preflight(&p, false, &action, "").unwrap();
        c.append(protocol, &action, "", json!({"status":"uncertain"}), 2)
            .unwrap();
        assert_eq!(request(&mut c)["tools"], first["tools"]);
    }
}

#[test]
fn image_cache_usage_and_tools() {
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let mut stream = Sse::new(protocol, "secret-fixture");
        for part in wire(protocol, &chunks(protocol)).as_bytes().chunks(3) {
            stream.feed(part, &mut |_| {}).unwrap();
        }
        let result = stream.finish().unwrap();
        let call = result.call.unwrap();
        assert_eq!(call.id, "tool_1");
        assert_eq!(call.args, json!({"command":"pwd"}));
        assert_eq!(
            result.usage,
            Usage {
                input: Some(100),
                output: Some(7),
                cache_read: Some(40),
                cache_write: Some(20)
            }
        );
        let mut partial = Sse::new(protocol, "");
        let body = wire(protocol, &chunks(protocol));
        partial
            .feed(&body.as_bytes()[..body.len() - 8], &mut |_| {})
            .unwrap();
        assert!(partial.finish().is_err());
    }
    let mut usage = Counters::default();
    usage
        .merge(
            Protocol::Anthropic,
            &json!({"input_tokens":0,"output_tokens":0}),
        )
        .unwrap();
    assert_eq!(usage.report().input, None);
    assert_eq!(usage.report().output, Some(0));
    usage
        .merge(
            Protocol::Anthropic,
            &json!({"cache_read_input_tokens":0,"cache_creation_input_tokens":0}),
        )
        .unwrap();
    assert_eq!(usage.report().input, Some(0));
}

#[test]
fn ambiguous_events_never_release_a_call() {
    use Protocol::{Anthropic, Openai};
    let mut accepted = vec![];
    for (protocol, field, replacement) in [
        (
            Openai,
            r#""finish_reason":"tool_calls""#,
            r#""finish_reason":"length","finish_reason":"tool_calls""#,
        ),
        (
            Openai,
            r#""id":"tool_1""#,
            r#""id":"other","i\u0064":"tool_1""#,
        ),
        (
            Openai,
            r#""arguments":"#,
            r#""arguments":"bad","arguments":"#,
        ),
        (
            Openai,
            r#""function":{"arguments":"\"pwd"#,
            r#""id":4,"function":{"arguments":"\"pwd"#,
        ),
        (
            Openai,
            r#""function":{"arguments":"\"pwd"#,
            r#""function":{"name":false,"arguments":"\"pwd"#,
        ),
        (
            Openai,
            r#""finish_reason":"tool_calls""#,
            r#""finish_reason":null"#,
        ),
        (
            Anthropic,
            r#""stop_reason":"tool_use""#,
            r#""stop_reason":"max_tokens","stop\u005freason":"tool_use""#,
        ),
        (
            Anthropic,
            r#""name":"ssh_exec""#,
            r#""name":"other","name":"ssh_exec""#,
        ),
        (
            Anthropic,
            r#""partial_json":"#,
            r#""partial_json":0,"partial_json":"#,
        ),
        (Anthropic, r#""id":"tool_1""#, r#""id":4"#),
        (Anthropic, r#""name":"ssh_exec""#, r#""name":false"#),
    ] {
        let body = wire(protocol, &chunks(protocol));
        let bad = body.replacen(field, replacement, 1);
        assert_ne!(bad, body, "{field}");
        let mut parser = Sse::new(protocol, "");
        let result = bad
            .as_bytes()
            .chunks(3)
            .try_for_each(|part| parser.feed(part, &mut |_| {}))
            .and_then(|()| parser.finish());
        if !matches!(result, Err(Failure::Protocol)) {
            accepted.push(replacement);
        }
    }
    assert!(accepted.is_empty(), "{accepted:?}");
}

#[test]
fn duplicate_tool_arguments_never_reach_dispatch() {
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        for duplicate in [r#""command""#, r#""comm\u0061nd""#] {
            let mut events = chunks(protocol);
            let suffix = format!(r#""pwd",{duplicate}:"whoami"}}"#);
            match protocol {
                Protocol::Openai => {
                    events[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"] =
                        json!(suffix);
                }
                Protocol::Anthropic => {
                    events[2]["delta"]["partial_json"] = json!(format!(r#"{{"command":{suffix}"#));
                }
            }
            let mut stream = Sse::new(protocol, "");
            stream
                .feed(wire(protocol, &events).as_bytes(), &mut |_| {})
                .unwrap();
            assert!(
                matches!(stream.finish(), Err(Failure::Protocol)),
                "{protocol:?}"
            );
        }
    }
}

#[test]
fn privacy_split_echo_and_parallel() {
    let mut stream = Sse::new(Protocol::Openai, "secret-fixture");
    let mut rendered = String::new();
    for text in ["hello sec", "ret-fi", "xture"] {
        let event =
            json!({"id":"r","choices":[{"index":0,"delta":{"content":text},"finish_reason":null}]});
        if stream
            .feed(format!("data: {event}\n\n").as_bytes(), &mut |text| {
                rendered.push_str(text)
            })
            .is_err()
        {
            break;
        }
    }
    assert_eq!(rendered, "hello ");
    assert!(stream.finish().is_err());
    let mut parallel = chunks(Protocol::Openai);
    parallel[1]["choices"][0]["delta"]["tool_calls"][0]["index"] = json!(1);
    let mut s = Sse::new(Protocol::Openai, "");
    assert!(s
        .feed(wire(Protocol::Openai, &parallel).as_bytes(), &mut |_| {})
        .is_err());
    let mut s = Sse::new(Protocol::Openai, "");
    assert!(s.feed(&vec![b'x'; 65537], &mut |_| {}).is_err());
}

#[test]
fn openai_clean_eof_requires_complete_events_and_matching_finish() {
    let protocol = Protocol::Openai;
    let parse = |body: &str| {
        let mut stream = Sse::new(protocol, "");
        for part in body.as_bytes().chunks(3) {
            stream.feed(part, &mut |_| {})?;
        }
        stream.finish()
    };
    let mut events = chunks(protocol);
    let usage = events.pop().unwrap();
    events[1]["choices"][0]["finish_reason"] = Value::Null;
    events.push(json!({"id":"r","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":usage["usage"]}));
    let body = wire(protocol, &events);
    let eof = body.strip_suffix("data: [DONE]\n\n").unwrap();
    let result = parse(eof).unwrap();
    assert_eq!(result.usage.input, Some(100));
    assert_eq!(result.call.unwrap().args, json!({"command":"pwd"}));
    for bad in [
        eof.replace(
            "\"finish_reason\":\"tool_calls\"",
            "\"finish_reason\":\"stop\"",
        ),
        eof.replace("pwd\\\"}", "pwd\\\""),
        eof[..eof.rfind("data:").unwrap()].to_owned(),
        format!("{eof}data: [DONE]"),
        format!("{eof}data: [DONE]\n"),
        format!("{eof}event: incomplete\n"),
        format!("{eof}data:\n\n"),
        format!("{eof}data: {}\n\n", events[0]),
        format!("{eof}data: {usage}\n\n"),
    ] {
        assert!(matches!(parse(&bad), Err(Protocol)), "{bad}");
    }
    let mut stream = Sse::new(Protocol::Anthropic, "");
    let mut events = chunks(Protocol::Anthropic);
    events.pop();
    stream
        .feed(wire(Protocol::Anthropic, &events).as_bytes(), &mut |_| {})
        .unwrap();
    assert!(matches!(stream.finish(), Err(Protocol)));
}

#[tokio::test]
async fn terminal_event_completes_while_body_is_open() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut p = fixture(protocol);
        p.provider.auth = Auth::LocalNone;
        p.provider.base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.read_u8().await.unwrap();
            let body = wire(protocol, &chunks(protocol));
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len() + 1
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = serve => unreachable!(),
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("waited for EOF"),
            r = infer(&p, vec![], true, || true, |_| async {true}) => assert_eq!(r.unwrap().usage.output, Some(7)),
        }
    }
}

#[tokio::test]
async fn openai_response_requires_clean_transport_and_flushes_safe_text() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut p = fixture(Protocol::Openai);
    // Keep the synthetic echo sentinel in the parser, but send no credential.
    p.provider.auth = Auth::LocalNone;
    p.provider.base_url = format!("http://{}/v1", listener.local_addr().unwrap());
    let tool = wire(Protocol::Openai, &chunks(Protocol::Openai));
    let text = |s: &str| {
        let delta =
            json!({"id":"r","choices":[{"index":0,"delta":{"content":s},"finish_reason":null}]});
        let end = json!({"id":"r","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"completion_tokens":7}});
        format!("data: {delta}\n\ndata: {end}\n\n")
    };
    let cases = [
        (
            format!("{}data: [DONE]\n\ninvalid\n\n", text("ok sec")),
            1,
            None,
        ),
        (tool.replace("data: [DONE]\n\n", ""), 1, Some(Transport)),
        (text("ok secret-fixture"), 0, Some(Echo)),
        (text("ok sec"), 0, None),
    ];
    for (body, missing, expected) in cases {
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let mut n = 0;
            while !request[..n].ends_with(b"\r\n\r\n") {
                request[n] = socket.read_u8().await.unwrap();
                n += 1;
            }
            let len = body.len() + missing;
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{body}");
            socket.write_all(reply.as_bytes()).await.unwrap();
        };
        let mut visible = String::new();
        let request = infer(
            &p,
            vec![],
            true,
            || true,
            |s| {
                visible.push_str(&s);
                async { true }
            },
        );
        let ((), result) = tokio::join!(serve, request);
        assert_eq!(result.as_ref().err().copied(), expected);
        if let Ok(g) = result {
            assert_eq!(visible, "ok sec");
            assert_eq!(g.text, visible);
            assert_eq!(g.usage.output, Some(7));
        } else {
            assert!(visible.is_empty());
        }
    }
}

#[tokio::test]
async fn mock_provider_wire() {
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut p = fixture(protocol);
        p.key.clear();
        p.provider.auth = Auth::LocalNone;
        p.provider.base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        p.provider.effort = Some(Effort::High);
        let anth = protocol == Protocol::Anthropic;
        let option = if anth {
            "cache_control"
        } else {
            "stream_options"
        };
        let responses = [
            (
                200,
                json!({"data":[{"id":"org/Name"}],"has_more":true,"last_id":"a&b"}).to_string(),
            ),
            (200, json!({"data":[{"id":"next"}]}).to_string()),
            (200, wire(protocol, &chunks(protocol))),
            (
                200,
                wire(
                    protocol,
                    &if anth {
                        vec![
                            json!({"type":"message_start","message":{"id":"r2"}}),
                            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
                            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"answer"}}),
                            json!({"type":"content_block_stop","index":0}),
                            json!({"type":"message_delta","delta":{"stop_reason":"end_turn"}}),
                            json!({"type":"message_stop"}),
                        ]
                    } else {
                        vec![
                            json!({"id":"r2","choices":[{"index":0,"delta":{"content":"answer"},"finish_reason":"stop"}]}),
                        ]
                    },
                ),
            ),
            (
                400,
                json!({"error":{"message":"unsupported effort"}}).to_string(),
            ),
            (
                422,
                json!({"error":{"message":"unsupported image"}}).to_string(),
            ),
            (
                400,
                json!({"error":{"message":"unsupported","param":option}}).to_string(),
            ),
            (302, String::new()),
            (401, "private".into()),
            (403, "private".into()),
            (503, "private".into()),
            (401, "private".into()),
            (403, "private".into()),
            (503, "private".into()),
        ];
        let server = tokio::spawn(async move {
            for (i, (code, body)) in responses.into_iter().enumerate() {
                let mut s = BufReader::new(listener.accept().await.unwrap().0);
                let mut line = String::new();
                s.read_line(&mut line).await.unwrap();
                let endpoint = match i {
                    0 | 11..=13 => "GET /v1/models",
                    1 if anth => "GET /v1/models?after_id=a%26b",
                    1 => "GET /v1/models?after=a%26b",
                    _ if anth => "POST /v1/messages",
                    _ => "POST /v1/chat/completions",
                };
                assert_eq!(line, format!("{endpoint} HTTP/1.1\r\n"));
                let mut len = 0;
                let mut version = false;
                loop {
                    line.clear();
                    assert_ne!(s.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let h = line.to_ascii_lowercase();
                    assert!(!h.starts_with("authorization:") && !h.starts_with("x-api-key:"));
                    version |= h.trim() == "anthropic-version: 2023-06-01";
                    if let Some(v) = h.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                assert_eq!(version, anth);
                if endpoint.starts_with("GET") {
                    assert_eq!(len, 0);
                } else {
                    assert!(len > 0 && len <= 512 * 1024);
                    let mut raw = vec![0; len];
                    s.read_exact(&mut raw).await.unwrap();
                    let v: Value = serde_json::from_slice(&raw).unwrap();
                    assert_eq!(v["model"], "company/Model-A");
                    assert_eq!(
                        if anth {
                            &v["output_config"]["effort"]
                        } else {
                            &v["reasoning_effort"]
                        },
                        "high"
                    );
                    if i == 3 {
                        assert!(v["messages"].to_string().contains("tool_1"));
                    }
                }
                let reply=format!("HTTP/1.1 {code} Mock\r\nContent-Length: {}\r\nLocation: /unexpected\r\nConnection: close\r\n\r\n{body}",body.len());
                s.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        assert!(matches!(catalog(&p, None, || false).await, Err(Cancelled)));
        let first = catalog(&p, None, || true).await.unwrap();
        assert_eq!(first.models[0].id, "org/Name");
        let second = catalog(&p, first.next.as_deref(), || true).await.unwrap();
        assert_eq!(second.models[0].id, "next");
        let mut c = context::Context::new("test".into(), vec![], Default::default());
        let initial = c.body(&p, true).unwrap();
        assert!(matches!(
            infer(&p, initial.clone(), true, || false, |_| async { true }).await,
            Err(Cancelled)
        ));
        let result = infer(&p, initial.clone(), true, || true, |_| async { true })
            .await
            .unwrap();
        assert_eq!(result.usage.input, Some(100));
        c.append(
            protocol,
            &result.call.unwrap(),
            "",
            json!({"exitCode":3}),
            1,
        )
        .unwrap();
        let mut visible = String::new();
        let last = infer(
            &p,
            c.body(&p, true).unwrap(),
            true,
            || true,
            |s| {
                visible.push_str(&s);
                async { true }
            },
        )
        .await
        .unwrap();
        assert_eq!(visible, "answer");
        assert_eq!(last.text, visible);
        for expected in [Effort, Image, Cache, Rejected] {
            assert_eq!(
                infer(&p, initial.clone(), true, || true, |_| async { true })
                    .await
                    .err(),
                Some(expected)
            );
        }
        for list in [false, true] {
            for code in [401, 403, 503] {
                let failure = if list {
                    catalog(&p, None, || true).await.err()
                } else {
                    infer(&p, initial.clone(), true, || true, |_| async { true })
                        .await
                        .err()
                }
                .unwrap();
                if code == 503 {
                    assert_eq!(failure, Rejected);
                } else {
                    assert_eq!(
                        failure.reason(),
                        "Provider authentication failed. Check the API key or access in setup."
                    );
                }
            }
        }
        server.await.unwrap();
    }
}

#[test]
fn catalog_scope_and_effort() {
    for protocol in [Protocol::Openai, Protocol::Anthropic] {
        let mut p = fixture(protocol);
        let url = catalog_url(&p, Some("name/a&b")).unwrap();
        let param = if protocol == Protocol::Openai {
            "after"
        } else {
            "after_id"
        };
        assert_eq!(
            url.as_str(),
            format!("https://example.invalid/v1/models?{param}=name%2Fa%26b")
        );
        let req = authorize(reqwest::Client::new().get(url), &p)
            .unwrap()
            .build()
            .unwrap();
        assert!(req.body().is_none());
        if protocol == Protocol::Openai {
            assert!(req.headers().contains_key("authorization"));
        } else {
            assert_eq!(req.headers()["anthropic-version"], "2023-06-01");
            assert!(req.headers().contains_key("x-api-key"));
        }
        let listed=page(&p,br#"{"data":[{"id":"org/Model-X","capabilities":{"effort":{"supported":false}}}],"last_id":"x&y","has_more":true,"url":"http://outside.invalid"}"#).unwrap();
        assert_eq!(listed.next.as_deref(), Some("x&y"));
        assert_eq!(listed.models[0].id, "org/Model-X");
        if protocol == Protocol::Anthropic {
            assert!(!listed.models[0].permits(Effort::High));
        }
        assert!(page(&p, br#"{"data":[{"id":"secret-fixture"}]}"#).is_err());
        let body = payload(&p, vec![], true, Toolset::Ssh);
        assert!(body.get("reasoning_effort").is_none() && body.get("output_config").is_none());
        p.provider.effort = Some(Effort::High);
        let body = payload(&p, vec![], true, Toolset::Ssh);
        if protocol == Protocol::Openai {
            assert_eq!(body["reasoning_effort"], "high");
            assert_eq!(body["stream_options"]["include_usage"], true);
        } else {
            assert_eq!(body["output_config"]["effort"], "high");
            assert_eq!(body["cache_control"]["type"], "ephemeral");
        }
    }
}
