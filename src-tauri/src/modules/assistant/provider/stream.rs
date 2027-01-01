use super::*;
use crate::modules::strict_json;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Usage {
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub cache_read: Option<u64>,
    pub cache_write: Option<u64>,
}
#[derive(Default)]
pub(super) struct Counters {
    usage: Usage,
    base: Option<u64>,
}
impl Counters {
    pub(super) fn merge(&mut self, protocol: Protocol, data: &Value) -> Result<()> {
        fn set(slot: &mut Option<u64>, value: &Value) -> Result<()> {
            if !value.is_null() {
                *slot = Some(
                    value
                        .as_u64()
                        .filter(|n| *n <= 9_007_199_254_740_991)
                        .ok_or(Protocol)?,
                );
            }
            Ok(())
        }
        let u = &mut self.usage;
        match protocol {
            Protocol::Openai => {
                set(&mut u.input, &data["prompt_tokens"])?;
                set(&mut u.output, &data["completion_tokens"])?;
                let d = &data["prompt_tokens_details"];
                set(&mut u.cache_read, &d["cached_tokens"])?;
                set(&mut u.cache_write, &d["cache_write_tokens"])?;
            }
            Protocol::Anthropic => {
                set(&mut self.base, &data["input_tokens"])?;
                set(&mut u.output, &data["output_tokens"])?;
                set(&mut u.cache_read, &data["cache_read_input_tokens"])?;
                set(&mut u.cache_write, &data["cache_creation_input_tokens"])?;
                u.input = self
                    .base
                    .zip(u.cache_read)
                    .zip(u.cache_write)
                    .map(|((a, b), c)| a + b + c)
                    .filter(|n| *n <= 9_007_199_254_740_991);
            }
        }
        Ok(())
    }
    pub(super) fn report(&self) -> Usage {
        self.usage
    }
}

#[derive(Clone)]
pub(crate) struct Tool {
    pub id: String,
    pub name: String,
    pub args: Value,
}
#[derive(Clone)]
pub(crate) struct Generation {
    pub text: String,
    pub call: Option<Tool>,
    pub usage: Usage,
}

#[derive(Default)]
struct Partial {
    id: String,
    name: String,
    arguments: String,
}

pub(super) struct Sse<'a> {
    protocol: Protocol,
    key: &'a str,
    count: usize,
    line: Vec<u8>,
    data: Vec<u8>,
    event_len: usize,
    response: Option<String>,
    text: String,
    visible: usize,
    call: Option<Partial>,
    counters: Counters,
    index: u64,
    block: Option<&'static str>,
    finish: bool,
    allow_usage: bool,
    pub(super) done: bool,
}
impl<'a> Sse<'a> {
    pub(super) fn new(protocol: Protocol, key: &'a str) -> Self {
        Self {
            protocol,
            key,
            count: 0,
            line: vec![],
            data: vec![],
            event_len: 0,
            response: None,
            text: String::new(),
            visible: 0,
            call: None,
            counters: Counters::default(),
            index: 0,
            block: None,
            finish: false,
            allow_usage: false,
            done: false,
        }
    }
    pub(super) fn visible(&self) -> usize {
        self.visible
    }
    pub(super) fn feed(&mut self, bytes: &[u8], emit: &mut impl FnMut(&str)) -> Result<()> {
        for &b in bytes {
            if self.done {
                break;
            }
            self.count += 1;
            if self.count > RESPONSE {
                return Err(Limit);
            }
            self.event_len += 1;
            if self.event_len > 64 * 1024 {
                return Err(Limit);
            }
            if b != b'\n' {
                self.line.push(b);
                continue;
            }
            if self.line.last() == Some(&b'\r') {
                self.line.pop();
            }
            if self.line.is_empty() {
                self.event_len = 0;
                if !self.data.is_empty() {
                    let data = std::mem::take(&mut self.data);
                    self.event(&data[..data.len() - 1])?;
                    let pending = &self.text[self.visible..];
                    if !self.key.is_empty() && pending.contains(self.key) {
                        return Err(Echo);
                    }
                    let keep = prefix(pending, self.key);
                    let end = self.text.len() - keep;
                    if self.visible < end {
                        emit(&self.text[self.visible..end]);
                        self.visible = end;
                    }
                }
            } else if let Some(data) = self.line.strip_prefix(b"data:") {
                self.data
                    .extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
                self.data.push(b'\n');
            } else if ![b":".as_slice(), b"event:", b"retry:", b"id:"]
                .iter()
                .any(|p| self.line.starts_with(p))
            {
                return Err(Protocol);
            }
            self.line.clear();
        }
        Ok(())
    }
    fn event(&mut self, data: &[u8]) -> Result<()> {
        if self.protocol == Protocol::Openai && data == b"[DONE]" {
            if !self.finish {
                return Err(Protocol);
            }
            self.done = true;
            return Ok(());
        }
        let v = strict_json::parse(data).map_err(|_| Protocol)?;
        if !v["error"].is_null() {
            return Err(Rejected);
        }
        match self.protocol {
            Protocol::Openai => self.chat(&v),
            Protocol::Anthropic => self.messages(&v),
        }
    }
    fn chat(&mut self, v: &Value) -> Result<()> {
        let id = v["id"].as_str().filter(|s| safe(s)).ok_or(Protocol)?;
        if self.response.get_or_insert_with(|| id.to_owned()) != id {
            return Err(Protocol);
        }
        self.counters.merge(self.protocol, &v["usage"])?;
        let choices = v["choices"].as_array().ok_or(Protocol)?;
        if choices.is_empty() && self.allow_usage && v["usage"].is_object() {
            self.allow_usage = false;
            return Ok(());
        }
        if self.finish || choices.len() != 1 || choices[0]["index"] != 0 {
            return Err(Protocol);
        }
        let d = &choices[0]["delta"];
        if !d.is_object() || !d["function_call"].is_null() || !d["refusal"].is_null() {
            return Err(Protocol);
        }
        if !d["content"].is_null() {
            self.text.push_str(d["content"].as_str().ok_or(Protocol)?);
        }
        if !d["tool_calls"].is_null() {
            let calls = d["tool_calls"].as_array().ok_or(Protocol)?;
            if calls.len() != 1 || calls[0]["index"] != 0 {
                return Err(Protocol);
            }
            let c = &calls[0];
            if !c["type"].is_null() && c["type"] != "function" {
                return Err(Protocol);
            }
            let call = self.call.get_or_insert_with(Partial::default);
            if !c["id"].is_null() {
                let id = c["id"].as_str().ok_or(Protocol)?;
                if !call.id.is_empty() && call.id != id {
                    return Err(Protocol);
                }
                call.id = id.to_string();
            }
            let f = &c["function"];
            if !f.is_null() && !f.is_object() {
                return Err(Protocol);
            }
            if !f["name"].is_null() {
                call.name.push_str(f["name"].as_str().ok_or(Protocol)?);
            }
            if !f["arguments"].is_null() {
                call.arguments
                    .push_str(f["arguments"].as_str().ok_or(Protocol)?);
            }
        }
        let reason = &choices[0]["finish_reason"];
        if !reason.is_null() {
            if reason
                != if self.call.is_some() {
                    "tool_calls"
                } else {
                    "stop"
                }
            {
                return Err(Protocol);
            }
            self.finish = true;
            self.allow_usage = v["usage"].is_null();
        }
        Ok(())
    }
    fn messages(&mut self, v: &Value) -> Result<()> {
        let ty = v["type"].as_str().ok_or(Protocol)?;
        if ty == "ping" {
            return Ok(());
        }
        if ty == "message_start" && self.response.is_none() {
            let msg = &v["message"];
            self.response = Some(
                msg["id"]
                    .as_str()
                    .filter(|s| safe(s))
                    .ok_or(Protocol)?
                    .to_owned(),
            );
            return self.counters.merge(self.protocol, &msg["usage"]);
        }
        if self.response.is_none() || (ty.starts_with("content_block_") && v["index"] != self.index)
        {
            return Err(Protocol);
        }
        if self.finish && ty != "message_stop" {
            return Err(Protocol);
        }
        match ty {
            "content_block_start" if self.block.is_none() => {
                let b = &v["content_block"];
                self.block = Some(match b["type"].as_str() {
                    Some("text") => {
                        self.text.push_str(b["text"].as_str().ok_or(Protocol)?);
                        "text"
                    }
                    Some("tool_use") if self.call.is_none() && b["input"] == json!({}) => {
                        self.call = Some(Partial {
                            id: b["id"].as_str().ok_or(Protocol)?.into(),
                            name: b["name"].as_str().ok_or(Protocol)?.into(),
                            arguments: String::new(),
                        });
                        "tool"
                    }
                    _ => return Err(Protocol),
                });
            }
            "content_block_delta" => {
                let d = &v["delta"];
                match (self.block, d["type"].as_str()) {
                    (Some("text"), Some("text_delta")) => {
                        self.text.push_str(d["text"].as_str().ok_or(Protocol)?)
                    }
                    (Some("tool"), Some("input_json_delta")) => self
                        .call
                        .as_mut()
                        .ok_or(Protocol)?
                        .arguments
                        .push_str(d["partial_json"].as_str().ok_or(Protocol)?),
                    _ => return Err(Protocol),
                }
            }
            "content_block_stop" if self.block.take().is_some() => self.index += 1,
            "message_delta" if self.block.is_none() => {
                self.counters.merge(self.protocol, &v["usage"])?;
                let reason = &v["delta"]["stop_reason"];
                if !reason.is_null() {
                    if reason
                        != if self.call.is_some() {
                            "tool_use"
                        } else {
                            "end_turn"
                        }
                    {
                        return Err(Protocol);
                    }
                    self.finish = true;
                }
            }
            "message_stop" if self.finish => self.done = true,
            _ => return Err(Protocol),
        }
        Ok(())
    }
    pub(super) fn finish(self) -> Result<Generation> {
        if !self.finish
            || (self.protocol == Protocol::Anthropic && !self.done)
            || self.event_len != 0
            || (self.call.is_none() && self.text.trim().is_empty())
        {
            return Err(Protocol);
        }
        let call = if let Some(c) = self.call {
            if !safe(&c.id) || !safe(&c.name) {
                return Err(Protocol);
            }
            let raw = if c.arguments.is_empty() && self.protocol == Protocol::Anthropic {
                "{}"
            } else {
                &c.arguments
            };
            let args = strict_json::parse(raw.as_bytes()).map_err(|_| Protocol)?;
            if !args.is_object() {
                return Err(Protocol);
            }
            if !self.key.is_empty()
                && (c.id.contains(self.key)
                    || c.name.contains(self.key)
                    || args.to_string().contains(self.key)
                    || args.as_object().is_some_and(|m| {
                        m.values()
                            .filter_map(Value::as_str)
                            .any(|v| v.contains(self.key))
                    }))
            {
                return Err(Echo);
            }
            Some(Tool {
                id: c.id,
                name: c.name,
                args,
            })
        } else {
            None
        };
        Ok(Generation {
            text: self.text,
            call,
            usage: self.counters.report(),
        })
    }
}

fn prefix(text: &str, key: &str) -> usize {
    let bytes = text.as_bytes();
    let mut len = bytes.len().min(key.len().saturating_sub(1));
    while len > 0 && !bytes.ends_with(&key.as_bytes()[..len]) {
        len -= 1;
    }
    len
}
