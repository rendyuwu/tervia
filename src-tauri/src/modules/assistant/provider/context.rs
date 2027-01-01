use super::{payload, Failure::Limit, Profile, Protocol, Result, Tool};
use crate::modules::{
    assistant::images::Draft,
    ssh::jobs::{Job, Stream},
};
use serde_json::{json, Value};
use std::collections::VecDeque;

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
    fn messages(&self, protocol: Protocol, inline: bool) -> Vec<Value> {
        let mut messages = self.history.clone();
        let mut parts = vec![json!({"type":"text","text":self.objective})];
        for image in &self.images.0 {
            let data = if inline { image.png64.as_str() } else { "" };
            parts.push(match protocol {
                Protocol::Openai=>json!({"type":"image_url","image_url":{"url":format!("data:image/png;base64,{data}")}}),
                Protocol::Anthropic=>json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":data}}),
            });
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
        messages
    }
    fn compact(&mut self, profile: &Profile, cache: bool, reserve: usize) -> Result<Vec<u8>> {
        loop {
            let bytes = serde_json::to_vec(&payload(
                profile,
                self.messages(profile.provider.protocol, false),
                cache,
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
        let text = self.compact(profile, cache, 0)?;
        if self.images.0.is_empty() {
            return Ok(text);
        }
        serde_json::to_vec(&payload(
            profile,
            self.messages(profile.provider.protocol, true),
            cache,
        ))
        .map_err(|_| Limit)
    }
    pub fn preflight(&self, profile: &Profile, cache: bool, tool: &Tool, text: &str) -> Result<()> {
        let mut trial = self.clone();
        trial.append(profile.provider.protocol, tool, text, Value::Null, 0)?;
        // Two 8 KiB wire projections plus a bounded cwd, status and outer JSON escaping.
        trial.compact(profile, cache, 64 * 1024).map(|_| ())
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
        let record = json!({"ordinal":ordinal,"tool":call.name,"command":call.args["command"],"cwd":call.args["cwd"],"job":result["jobId"],"state":result["state"],"exit":result["exitCode"]});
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
