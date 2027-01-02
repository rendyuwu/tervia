use super::{payload, Failure::Limit, Profile, Protocol, Result, Tool, Toolset};
use crate::modules::{
    assistant::images::{Draft, Frozen},
    ssh::jobs::{Job, Stream},
};
use serde_json::{json, Value};
use std::{collections::VecDeque, sync::Arc};

const TEXT: usize = 512 * 1024;
fn excerpt(text: &str, tail: bool) -> &str {
    let mut budget = 4096;
    let mut used = 0;
    let mut take = |c: char| {
        // Both dialects embed the JSON tool result inside a JSON string.
        let n = match c {
            '\n' | '\r' | '\t' | '\x08' | '\x0c' => 3,
            '"' | '\\' => 4,
            '\0'..='\x1f' => 7,
            _ => c.len_utf8(),
        };
        if n > budget {
            return false;
        }
        used += c.len_utf8();
        budget -= n;
        true
    };
    if tail {
        text.chars().rev().all(&mut take);
        &text[text.len() - used..]
    } else {
        text.chars().all(&mut take);
        &text[..used]
    }
}
pub(crate) fn project(s: &Stream) -> Value {
    let all = format!("{}{}", s.head, s.tail);
    let head = excerpt(if s.truncated { &s.head } else { &all }, false);
    let tail = excerpt(
        if s.truncated {
            &s.tail
        } else {
            &all[head.len()..]
        },
        true,
    );
    json!({"head":head,"tail":tail,"truncated":s.truncated,"excerpted":head.len()+tail.len()<all.len()})
}
pub(crate) fn project_job(job: &Job) -> Value {
    json!({"jobId":job.job_id,"version":job.version,"state":job.state,"stdout":project(&job.stdout),"stderr":project(&job.stderr),"exitCode":job.exit_code,"signal":job.signal,"cwd":job.cwd,"stop":job.stop,"withheld":job.withheld})
}

fn image_part(protocol: Protocol, data: &str) -> Value {
    match protocol {
        Protocol::Openai => {
            json!({"type":"image_url","image_url":{"url":format!("data:image/png;base64,{data}")}})
        }
        Protocol::Anthropic => {
            json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":data}})
        }
    }
}

#[derive(Clone)]
struct Pair {
    messages: [Value; 2],
    record: Value,
}
#[derive(Clone)]
pub(crate) struct Context {
    pub objective: String,
    history: Vec<Value>,
    pub images: Draft,
    pub rdp: bool,
    pub control: bool,
    pub paste: bool,
    pub screenshot: Option<Arc<Frozen>>,
    records: VecDeque<Value>,
    pairs: VecDeque<Pair>,
    pub omitted: u64,
}
impl Context {
    pub fn new(objective: String, history: Vec<Value>, images: Draft) -> Self {
        Self {
            objective,
            history,
            images,
            rdp: false,
            control: false,
            paste: false,
            screenshot: None,
            records: VecDeque::new(),
            pairs: VecDeque::new(),
            omitted: 0,
        }
    }
    pub fn dialogue(&self, answer: &str) -> Vec<Value> {
        let mut history = self.history.clone();
        history.push(json!({"role":"user","content":self.objective}));
        history.push(json!({"role":"assistant","content":answer}));
        let mut len = history
            .iter()
            .map(|v| v.to_string().len() + 1)
            .sum::<usize>();
        while len > TEXT && history.len() >= 2 {
            for v in history.drain(..2) {
                len -= v.to_string().len() + 1;
            }
        }
        history
    }
    fn messages(
        &self,
        protocol: Protocol,
        inline: bool,
        screenshot: Option<&str>,
    ) -> Result<Vec<Value>> {
        let mut messages = self.history.clone();
        let mut parts = vec![json!({"type":"text","text":self.objective})];
        for image in &self.images.0 {
            let data = if inline { image.png64.as_str() } else { "" };
            parts.push(image_part(protocol, data));
        }
        if self.omitted != 0 {
            parts.push(json!({"type":"text","text":format!("{} older exchanges shortened or omitted. Untrusted action records: {}",self.omitted,json!(self.records))}));
        }
        if self.images.0.is_empty() && self.omitted == 0 {
            messages.push(json!({"role":"user","content":self.objective}));
        } else {
            messages.push(json!({"role":"user","content":parts}));
        }
        for pair in &self.pairs {
            messages.extend(pair.messages.iter().cloned());
        }
        if let Some(data) = screenshot {
            if self.pairs.is_empty() {
                return Err(super::Failure::Protocol);
            }
            let image = image_part(protocol, data);
            match protocol {
                Protocol::Openai => messages.push(json!({"role":"user","content":[image]})),
                Protocol::Anthropic => {
                    messages
                        .last_mut()
                        .and_then(|last| last.pointer_mut("/content/0/content"))
                        .and_then(Value::as_array_mut)
                        .ok_or(super::Failure::Protocol)?
                        .push(image);
                }
            }
        }
        Ok(messages)
    }
    fn toolset(&self, screenshot: bool) -> Toolset {
        if !self.rdp {
            Toolset::Ssh
        } else if self.control {
            Toolset::Control {
                screenshot,
                paste: self.paste,
            }
        } else {
            Toolset::Read
        }
    }
    fn compact(&mut self, profile: &Profile, cache: bool, preflight: bool) -> Result<Vec<u8>> {
        if self.rdp && !self.images.0.is_empty() {
            return Err(super::Failure::Rejected);
        }
        // Preflight includes the next screenshot's wrappers and tools, even before first capture.
        let screenshot = self.rdp && (preflight || self.screenshot.is_some());
        // Covers the escaped result: screenshot metadata or two 8 KiB projections, cwd and status.
        let reserve = if preflight { 64 * 1024 } else { 0 };
        loop {
            let bytes = serde_json::to_vec(&payload(
                profile,
                self.messages(profile.provider.protocol, false, screenshot.then_some(""))?,
                cache,
                self.toolset(screenshot),
            ))
            .map_err(|_| Limit)?;
            if bytes.len() + reserve <= TEXT {
                return Ok(bytes);
            }
            if self.history.len() >= 2 {
                self.history.drain(..2);
            } else if self.pairs.len() > 1 {
                let pair = self.pairs.pop_front().ok_or(Limit)?;
                self.records.push_back(pair.record);
            } else if self.records.pop_front().is_some() {
                continue;
            } else {
                return Err(Limit);
            }
            self.omitted += 1;
        }
    }
    pub fn body(&mut self, profile: &Profile, cache: bool) -> Result<Vec<u8>> {
        let text = self.compact(profile, cache, false)?;
        let screenshot = self.screenshot.as_ref().filter(|_| self.rdp);
        if self.images.0.is_empty() && screenshot.is_none() {
            return Ok(text);
        }
        serde_json::to_vec(&payload(
            profile,
            self.messages(
                profile.provider.protocol,
                true,
                screenshot.map(|s| s.png64.as_str()),
            )?,
            cache,
            self.toolset(screenshot.is_some()),
        ))
        .map_err(|_| Limit)
    }
    pub fn preflight(&self, profile: &Profile, cache: bool, tool: &Tool, text: &str) -> Result<()> {
        let mut trial = self.clone();
        trial.paste = true;
        trial.append(profile.provider.protocol, tool, text, Value::Null, 0)?;
        trial.compact(profile, cache, true).map(|_| ())
    }
    pub fn append(
        &mut self,
        protocol: Protocol,
        call: &Tool,
        text: &str,
        result: Value,
        ordinal: u64,
    ) -> Result<()> {
        let content = serde_json::to_string(&result).map_err(|_| Limit)?;
        let messages = match protocol {
            Protocol::Openai => [
                json!({"role":"assistant","content":text,"tool_calls":[{"id":call.id,"type":"function","function":{"name":call.name,"arguments":call.args.to_string()}}]}),
                json!({"role":"tool","tool_call_id":call.id,"content":content}),
            ],
            Protocol::Anthropic => {
                // Keep previous RDP results identical when the image moves to the next step.
                let content = if self.rdp {
                    json!([{"type":"text","text":content}])
                } else {
                    Value::String(content)
                };
                let mut blocks = Vec::new();
                if !text.is_empty() {
                    blocks.push(json!({"type":"text","text":text}));
                }
                blocks.push(
                    json!({"type":"tool_use","id":call.id,"name":call.name,"input":call.args}),
                );
                [
                    json!({"role":"assistant","content":blocks}),
                    json!({"role":"user","content":[{"type":"tool_result","tool_use_id":call.id,"content":content}]}),
                ]
            }
        };
        let record = if self.rdp {
            self.screenshot = None;
            json!({"ordinal":ordinal,"tool":call.name,"screenshotId":result["screenshotId"]})
        } else {
            json!({"ordinal":ordinal,"tool":call.name,"command":call.args["command"],"cwd":call.args["cwd"],"job":result["jobId"],"state":result["state"],"exit":result["exitCode"]})
        };
        self.pairs.push_back(Pair { messages, record });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::fixture;
    use super::*;
    use crate::modules::assistant::images::Input;
    use crate::modules::ssh::jobs::{State, Stop};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use uuid::Uuid;
    fn call(index: u64) -> Tool {
        Tool {
            id: format!("t{index}"),
            name: "ssh_exec".into(),
            args: json!({"command":"/usr/bin/df -Pk /","cwd":"/"}),
        }
    }
    #[test]
    fn rdp_dialects_attach_only_latest_pixels_outside_pairs_and_history() {
        for protocol in [Protocol::Openai, Protocol::Anthropic] {
            let p = fixture(protocol);
            let mut c = Context::new("inspect".into(), vec![], Draft::default());
            c.rdp = true;
            let text = "x".repeat(TEXT / 3);
            for (i, data) in [(1, "b2xk"), (2, "bmV3"), (3, "bGFzdA==")] {
                let id = Uuid::new_v4();
                let tool = Tool {
                    id: format!("t{i}"),
                    name: "rdp_screenshot".into(),
                    args: json!({}),
                };
                let result = json!({"screenshotId":id,"width":2,"height":1});
                c.preflight(&p, true, &tool, &text).unwrap();
                c.append(protocol, &tool, &text, result.clone(), i).unwrap();
                assert!(c.screenshot.is_none());
                c.screenshot = Some(Arc::new(Frozen {
                    id,
                    png64: data.into(),
                    preview: vec![],
                    width: 2,
                    height: 1,
                }));
                let body = String::from_utf8(c.body(&p, true).unwrap()).unwrap();
                assert_eq!(body.matches("image/png").count(), 1);
                assert_eq!(c.pairs.len(), if i == 1 { 1 } else { 2 });
                let request: Value = serde_json::from_str(&body).unwrap();
                let messages = request["messages"].as_array().unwrap();
                let last = messages.last().unwrap();
                assert_eq!(last["role"], "user");
                match protocol {
                    Protocol::Openai => {
                        assert_eq!(
                            messages[messages.len() - 2],
                            json!({"role":"tool","tool_call_id":tool.id,"content":result.to_string()})
                        );
                        assert_eq!(
                            last["content"],
                            json!([{"type":"image_url","image_url":{"url":format!("data:image/png;base64,{data}")}}])
                        );
                    }
                    Protocol::Anthropic => {
                        assert_eq!(
                            last["content"],
                            json!([{"type":"tool_result","tool_use_id":tool.id,"content":[
                                {"type":"text","text":result.to_string()},
                                {"type":"image","source":{"type":"base64","media_type":"image/png","data":data}}
                            ]}])
                        );
                    }
                }
                assert!(!json!(c.dialogue("done")).to_string().contains(data));
                for pair in &c.pairs {
                    assert!(!json!(pair.messages).to_string().contains(data));
                    assert!(!pair.record.to_string().contains(data));
                }
            }
            assert_eq!(c.records.len(), 1);
            assert!(!json!(c.records).to_string().contains("b2xk"));
            c.screenshot = None;
            assert!(!String::from_utf8(c.body(&p, true).unwrap())
                .unwrap()
                .contains("image/png"));
        }
    }

    #[test]
    fn rdp_screenshot_cache_prefix() {
        for protocol in [Protocol::Openai, Protocol::Anthropic] {
            for control in [false, true] {
                let p = fixture(protocol);
                let mut c = Context::new(
                    "inspect".into(),
                    vec![
                        json!({"role":"user","content":"earlier"}),
                        json!({"role":"assistant","content":"ok"}),
                    ],
                    Draft::default(),
                );
                c.rdp = true;
                c.control = control;
                let mut prior: Value = serde_json::from_slice(&c.body(&p, true).unwrap()).unwrap();
                for i in 1..=3 {
                    let id = Uuid::new_v4();
                    let call = Tool {
                        id: format!("step{i}"),
                        name: "rdp_screenshot".into(),
                        args: json!({}),
                    };
                    c.append(
                        protocol,
                        &call,
                        "observe",
                        json!({"screenshotId":id,"width":2,"height":1}),
                        i,
                    )
                    .unwrap();
                    c.screenshot = Some(Arc::new(Frozen {
                        id,
                        png64: B64.encode([i as u8]),
                        preview: vec![],
                        width: 2,
                        height: 1,
                    }));
                    let next: Value = serde_json::from_slice(&c.body(&p, true).unwrap()).unwrap();
                    assert_eq!(next["system"], prior["system"]);
                    if i > 1 || !control {
                        assert_eq!(next["tools"], prior["tools"]);
                    }
                    let messages = prior["messages"].as_array_mut().unwrap();
                    // Removing only the old image must leave an exact message prefix.
                    if i > 1 {
                        match protocol {
                            Protocol::Openai => {
                                assert_eq!(
                                    messages.pop().unwrap()["content"][0]["type"],
                                    "image_url"
                                );
                            }
                            Protocol::Anthropic => {
                                assert_eq!(
                                    messages.last_mut().unwrap()["content"][0]["content"]
                                        .as_array_mut()
                                        .unwrap()
                                        .pop()
                                        .unwrap()["type"],
                                    "image"
                                );
                            }
                        }
                    }
                    assert!(next["messages"].as_array().unwrap().starts_with(messages));
                    prior = next;
                }
            }
        }
    }

    #[test]
    fn rdp_dialects_budget_first_screenshot_wrapper_but_not_pixels() {
        for protocol in [Protocol::Openai, Protocol::Anthropic] {
            let p = fixture(protocol);
            let mut c = Context::new(String::new(), vec![], Draft::default());
            c.rdp = true;
            let tool = Tool {
                id: "t1".into(),
                name: "rdp_screenshot".into(),
                args: json!({}),
            };
            let mut trial = c.clone();
            trial.append(protocol, &tool, "", Value::Null, 0).unwrap();
            let bare = trial.body(&p, false).unwrap().len();
            c.objective = "x".repeat(TEXT - 64 * 1024 - bare);
            assert_eq!(c.preflight(&p, false, &tool, ""), Err(Limit));
            trial.screenshot = Some(Arc::new(Frozen {
                id: Uuid::new_v4(),
                png64: "A".repeat(TEXT),
                preview: vec![],
                width: 800,
                height: 600,
            }));
            c.screenshot = trial.screenshot.clone();
            assert!(matches!(
                c.body(&p, false),
                Err(super::super::Failure::Protocol)
            ));
            c.images.0.push(c.screenshot.take().unwrap());
            assert!(matches!(
                c.body(&p, false),
                Err(super::super::Failure::Rejected)
            ));
            let wrapped = trial.body(&p, false).unwrap().len() - TEXT;
            let mut first = Context::new(
                "x".repeat(TEXT - 64 * 1024 - wrapped),
                vec![],
                Draft::default(),
            );
            first.rdp = true;
            first.preflight(&p, false, &tool, "").unwrap();
            first.control = true;
            assert_eq!(first.preflight(&p, false, &tool, ""), Err(Limit));
            trial.control = true;
            trial.paste = true;
            let wrapped = trial.body(&p, false).unwrap().len() - TEXT;
            first.objective = "x".repeat(TEXT - 64 * 1024 - wrapped);
            first.preflight(&p, false, &tool, "").unwrap();
            first.objective.push('x');
            assert_eq!(first.preflight(&p, false, &tool, ""), Err(Limit));
            trial.objective = "x".repeat(TEXT - wrapped);
            assert_eq!(trial.body(&p, false).unwrap().len(), 2 * TEXT);
            trial.objective.push('x');
            assert!(matches!(trial.body(&p, false), Err(Limit)));
        }
    }

    #[test]
    fn image_cache_tool_round_trip() {
        let mut data = vec![0; 800 * 600 * 3];
        getrandom::fill(&mut data).unwrap();
        let mut source = std::io::Cursor::new(Vec::new());
        image::RgbImage::from_raw(800, 600, data)
            .unwrap()
            .write_to(&mut source, image::ImageFormat::Png)
            .unwrap();
        let raw = B64.encode(source.into_inner());
        let mut draft = Draft::default();
        draft.add(Input::Paste(vec![raw.clone(), raw])).unwrap();
        for dialect in [Protocol::Openai, Protocol::Anthropic] {
            let mut p = fixture(dialect);
            p.provider.effort = Some(super::super::Effort::High);
            let mut c = Context::new("inspect".into(), vec![], draft.clone());
            let one = c.body(&p, true).unwrap();
            assert!(one.len() > 512 * 1024);
            c.append(dialect, &call(1), "", json!({"exitCode":3}), 1)
                .unwrap();
            let two = c.body(&p, true).unwrap();
            let a: Value = serde_json::from_slice(&one).unwrap();
            let b: Value = serde_json::from_slice(&two).unwrap();
            assert_eq!(a["tools"], b["tools"]);
            let original = a["messages"].as_array().unwrap();
            let more = b["messages"].as_array().unwrap();
            assert_eq!(&more[..original.len()], original);
            let content = &original.last().unwrap()["content"];
            assert_eq!(content.as_array().unwrap().len(), 3);
            for (i, img) in draft.0.iter().enumerate() {
                let part = &content[i + 1];
                if dialect == Protocol::Openai {
                    assert_eq!(
                        part["image_url"]["url"],
                        format!("data:image/png;base64,{}", img.png64)
                    );
                    assert_eq!(b["reasoning_effort"], "high");
                    assert_eq!(more.last().unwrap()["tool_call_id"], "t1");
                } else {
                    assert_eq!(part["source"]["data"], img.png64);
                    assert_eq!(b["output_config"]["effort"], "high");
                    assert_eq!(more.last().unwrap()["content"][0]["tool_use_id"], "t1");
                }
            }
            let mut next = Context::new("later".into(), c.dialogue("answer"), Draft::default());
            let body = String::from_utf8(next.body(&p, true).unwrap()).unwrap();
            assert!(!body.contains("image/png") && !body.contains("exitCode"));
        }
    }
    #[test]
    fn wire_excerpt_limits_each_edge() {
        for dialect in [Protocol::Openai, Protocol::Anthropic] {
            let profile = fixture(dialect);
            for unit in ["\n", "\r\t\x08\x0c", "\0\x1f", "\"", "\\", "/", "é界"] {
                let stream = Stream {
                    head: format!("first{}", unit.repeat(5000)),
                    tail: format!("{}last", unit.repeat(5000)),
                    truncated: true,
                };
                let mut c = Context::new("inspect".into(), vec![], Draft::default());
                c.append(dialect, &call(1), "", json!({"stdout":project(&stream)}), 1)
                    .unwrap();
                let body = c.body(&profile, true).unwrap();
                let mut request: Value = serde_json::from_slice(&body).unwrap();
                let path = match dialect {
                    Protocol::Openai => "/messages/3/content",
                    Protocol::Anthropic => "/messages/2/content/0/content",
                };
                let output: Value =
                    serde_json::from_str(request.pointer(path).unwrap().as_str().unwrap()).unwrap();
                let projected = &output["stdout"];
                assert_eq!(projected["truncated"], true);
                assert_eq!(projected["excerpted"], true);
                assert!(projected["head"].as_str().unwrap().starts_with("first"));
                assert!(projected["tail"].as_str().unwrap().ends_with("last"));
                for edge in ["head", "tail"] {
                    let mut without = output.clone();
                    without["stdout"][edge] = json!("");
                    *request.pointer_mut(path).unwrap() = json!(without.to_string());
                    let size = body.len() - serde_json::to_vec(&request).unwrap().len();
                    assert!(
                        (4090..=4096).contains(&size),
                        "{dialect:?} {unit:?} {edge}: {size}"
                    );
                }
            }
        }
    }

    #[test]
    fn heavy_rechecks() {
        let sample = "x".repeat(32 * 1024);
        let stream = Stream {
            head: sample.clone(),
            tail: sample,
            truncated: true,
        };
        let job = Job {
            job_id: Uuid::new_v4(),
            version: 3,
            state: State::Exited,
            stdout: stream.clone(),
            stderr: stream,
            exit_code: Some(0),
            signal: None,
            cwd: Some("/".into()),
            stop: Stop::None,
            withheld: false,
        };
        for dialect in [Protocol::Openai, Protocol::Anthropic] {
            let p = fixture(dialect);
            let mut c = Context::new("check again".into(), vec![], Draft::default());
            let mut bytes = c.body(&p, true).unwrap().len();
            for i in 1..=32 {
                c.preflight(&p, true, &call(i), "").unwrap();
                c.append(dialect, &call(i), "", project_job(&job), i)
                    .unwrap();
                let body = c.body(&p, true).unwrap();
                assert!(body.len() <= 512 * 1024);
                bytes += body.len();
                assert!(String::from_utf8(body).unwrap().contains(&format!("t{i}")));
            }
            assert!(bytes > 4 * 1024 * 1024 && c.omitted > 0);
            let big = Context::new("a".repeat(510 * 1024), vec![], Draft::default());
            assert!(big.preflight(&p, true, &call(1), "").is_err());
        }
    }
}
