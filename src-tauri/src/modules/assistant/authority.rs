use super::{
    wire::{Error, Result},
    Mode,
};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Permit {
    nonce: Uuid,
    pub task: Uuid,
    pub request: u64,
    pub ordinal: u64,
    pub generation: Uuid,
    pub policy: Uuid,
    pub mode: Mode,
    pub command: String,
    pub cwd: Option<String>,
    pub rules: Vec<Uuid>,
}

pub(super) struct Authority {
    pub generation: Uuid,
    pub policy: Uuid,
    pub mode: Mode,
    pub pending: Option<Mode>,
    pub changing: bool,
    pub sharing: bool,
    pub next_send: u64,
    pub task: Option<Uuid>,
    pub paused: bool,
    pub permit: Option<Permit>,
    pub request: u64,
    pub ordinal: u64,
    awaiting: bool,
    available: bool,
}
impl Authority {
    pub fn new(generation: Uuid, policy: Uuid, mode: Mode) -> Self {
        Self {
            generation,
            policy,
            mode,
            pending: None,
            changing: false,
            sharing: false,
            next_send: 1,
            task: None,
            paused: false,
            permit: None,
            request: 0,
            ordinal: 0,
            awaiting: false,
            available: false,
        }
    }
    pub fn reserve(&mut self, seq: u64, id: Uuid) -> Result<()> {
        if self.task.is_some() {
            return Err(Error::Busy);
        }
        if self.next_send != seq {
            return Err(Error::Stale);
        }
        self.next_send += 1;
        self.task = Some(id);
        self.request = 0;
        self.ordinal = 0;
        Ok(())
    }
    pub fn allows(&self, id: Uuid) -> bool {
        self.task == Some(id) && self.sharing && !self.paused
    }
    pub fn begin(&mut self, id: Uuid) -> Result<u64> {
        if !self.allows(id) || self.awaiting || self.permit.is_some() {
            return Err(Error::Stale);
        }
        self.available = false;
        self.request += 1;
        self.awaiting = true;
        Ok(self.request)
    }
    pub fn consume(&mut self, id: Uuid, request: u64) -> Result<u64> {
        if !self.allows(id) || !self.awaiting || request != self.request {
            return Err(Error::Stale);
        }
        self.awaiting = false;
        self.available = true;
        self.ordinal += 1;
        Ok(self.ordinal)
    }
    pub fn permit(
        &mut self,
        task: Uuid,
        ordinal: u64,
        command: &str,
        cwd: Option<&str>,
        rules: Vec<Uuid>,
    ) -> Result<Permit> {
        if !self.allows(task)
            || !self.available
            || self.ordinal != ordinal
            || ordinal == 0
            || self.permit.is_some()
            || self.mode == Mode::Read
        {
            return Err(Error::Stale);
        }
        self.available = false;
        let p = Permit {
            nonce: Uuid::new_v4(),
            task,
            request: self.request,
            ordinal,
            generation: self.generation,
            policy: self.policy,
            mode: self.mode,
            command: command.into(),
            cwd: cwd.map(str::to_owned),
            rules,
        };
        self.permit = Some(p.clone());
        Ok(p)
    }
    pub fn valid(&self, p: &Permit) -> bool {
        self.allows(p.task)
            && self.permit.as_ref() == Some(p)
            && p.generation == self.generation
            && p.policy == self.policy
            && p.mode == self.mode
            && p.ordinal == self.ordinal
            && p.request == self.request
    }
    pub fn review_change(&mut self, base: Mode, pending: Option<Mode>) {
        self.end(true);
        self.mode = base;
        self.changing = true;
        self.pending = pending;
    }
    pub fn clear_change(&mut self) {
        // Review already restored the base; a write in progress must stay in Read.
        self.pending = None;
        self.changing = false;
    }
    pub fn pause(&mut self) {
        self.paused = true;
        self.sharing = false;
        self.available |= self.permit.take().is_some();
        self.awaiting = false;
    }
    pub fn end(&mut self, revoke: bool) {
        self.clear_change();
        self.task = None;
        self.available = false;
        self.paused = false;
        self.permit = None;
        self.awaiting = false;
        if revoke {
            self.sharing = false;
        }
    }
}
