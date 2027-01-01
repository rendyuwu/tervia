use super::{profile::Provider, provider::Usage};
use crate::modules::ssh::jobs::{
    policy::{Decision, Mode, Rule},
    Job,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(tag = "code", rename_all = "camelCase")]
pub enum Error {
    Invalid,
    Forbidden,
    Unconfigured,
    Secret,
    Policy,
    Stale,
    Busy,
    Denied,
    Disconnected,
    Capacity,
    Exec,
    UnknownJob,
    Provider,
    ProviderAuth,
    Protocol,
    Limit,
    Cancelled,
}
pub(super) type Result<T> = std::result::Result<T, Error>;
pub(super) fn input<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| Error::Invalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Empty {}
#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub(super) enum ConfigureAction {
    Initialize,
    Save,
    Forget,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Configure {
    pub expected_generation: Option<Uuid>,
    pub action: ConfigureAction,
    pub provider: Option<Provider>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding {
    pub session_id: u32,
    pub shell_id: u32,
    pub leaf_id: u64,
    pub binding: Uuid,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Open {
    pub session_id: u32,
    pub shell_id: u32,
    pub leaf_id: u64,
    pub binding: Uuid,
    pub generation: Uuid,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ChatId {
    pub chat_id: Uuid,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum ViewAction {
    Suspend,
    Resume,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum TaskAction {
    Pause,
    Continue,
    Cancel,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum JobAction {
    Read,
    Stop,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) enum ImageAction {
    Pick,
    Paste { base64: Vec<String> },
    Drop { offer: Uuid },
    Remove { id: Uuid },
}
macro_rules! scoped {
    ($name:ident { $($key:ident:$ty:ty),* })=>{
        #[derive(Deserialize)]
        #[serde(rename_all="camelCase",deny_unknown_fields)]
        pub(super) struct $name {pub chat_id:Uuid,pub revision:u64,$(pub $key:$ty),*}
    }
}
scoped!(ViewInput {
    session_id: u32,
    shell_id: u32,
    leaf_id: u64,
    binding: Uuid,
    action: ViewAction
});
scoped!(ModeInput { mode: Mode });
scoped!(RulesInput{rules:Vec<Rule>});
scoped!(ImagesInput {
    action: ImageAction
});
scoped!(SendInput{send_seq:u64,text:String,include_terminal:bool,image_ids:Vec<Uuid>});
scoped!(TaskInput {
    task_id: Uuid,
    action: TaskAction
});
scoped!(JobInput {
    job_id: Uuid,
    action: JobAction
});

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub fingerprint: String,
    pub leaf_id: u64,
}
impl Target {
    pub fn challenge(&self) -> String {
        format!("{}@{}:{}", self.user, self.host, self.port)
    }
    pub fn label(&self) -> String {
        format!(
            "{}\nFingerprint: {}\nTerminal: {}",
            self.challenge(),
            self.fingerprint,
            self.leaf_id
        )
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum View {
    Active,
    Suspended,
    Control,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Chat {
    pub(super) chat_id: Uuid,
    pub(super) revision: u64,
    pub(super) target: Target,
    pub(super) base: Mode,
    pub(super) mode: Mode,
    pub(super) rules: Vec<Rule>,
    pub(super) view: View,
    pub(super) next_send: u64,
    pub(super) sharing: bool,
    pub(super) pending_mode: Option<Mode>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub(super) chat_id: Uuid,
    pub(super) revision: u64,
    pub(super) target: Target,
    pub(super) job: Option<Job>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Call {
    pub call_id: Uuid,
    pub ordinal: u64,
    pub job_id: Option<Uuid>,
    pub command: String,
    pub cwd: Option<String>,
    pub decision: Decision,
    pub rule_ids: Vec<Uuid>,
    pub reason: String,
}
#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum Phase {
    Review,
    Stream,
    Wait,
    Paused,
    Done,
    Cancelled,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Task {
    pub phase: Phase,
    pub reason: String,
    pub usage: Option<Usage>,
    pub omitted: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Data {
    State(Chat),
    Text(String),
    Job(Job),
    Suggest(String),
    Error(Error),
    Call(Call),
    Task(Task),
    Drop { offer: Uuid, x: f64, y: f64 },
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub(super) chat_id: Uuid,
    pub(super) revision: u64,
    pub(super) seq: u64,
    pub(super) task_id: Option<Uuid>,
    pub(super) data: Data,
}
