use super::*;
use tauri::ipc::Channel;
use tokio::sync::{mpsc, oneshot};

struct Delivery {
    event: Event,
    ack: Option<oneshot::Sender<()>>,
}
pub(super) struct Events {
    seq: u64,
    tx: mpsc::Sender<Delivery>,
}
impl Events {
    #[cfg(test)]
    pub fn recording() -> (Self, impl FnMut() -> Vec<String>) {
        let (tx, mut rx) = mpsc::channel::<Delivery>(16);
        (Self { seq: 0, tx }, move || {
            let mut statuses = Vec::new();
            while let Ok(d) = rx.try_recv() {
                if let Data::RdpAction(action) = d.event.data {
                    statuses.push(
                        serde_json::json!(action.status)
                            .as_str()
                            .unwrap()
                            .to_owned(),
                    );
                }
            }
            statuses
        })
    }
    pub fn new(webview: tauri::Webview, channel: Channel<Event>, chat: Uuid, doc: u64) -> Self {
        let (tx, mut rx) = mpsc::channel::<Delivery>(16);
        tauri::async_runtime::spawn(async move {
            let id = channel.id();
            let mut index = 0u64;
            while let Some(d) = rx.recv().await {
                let valid = {
                    let g = GATE.lock_or_recover();
                    let terminal = matches!(
                        d.event.data,
                        Data::Error(Error::Policy | Error::Disconnected)
                    );
                    g.document == doc
                        && (terminal || g.live.as_ref().is_some_and(|s| s.id == chat && s.bound()))
                };
                if !valid {
                    continue;
                }
                let Ok(value) = serde_json::to_string(&d.event) else {
                    break;
                };
                // Channel::send parks large JSON in an unbounded fetch queue. Deliver one
                // indexed message at a time and wait for this document's callback instead.
                let quoted = serde_json::Value::String(value).to_string();
                let js=format!("(()=>{{const t=window.__TAURI_INTERNALS__;if(!t?.callbacks?.has({id}))return false;t.runCallback({id},{{index:{index},message:JSON.parse({quoted})}});return true}})()");
                let (sent, done) = oneshot::channel();
                let pending = Mutex::new(Some(sent));
                let result = webview.eval_with_callback(js, move |result| {
                    if let Some(tx) = pending.lock_or_recover().take() {
                        let _ = tx.send(result == "true");
                    }
                });
                if result.is_err() || done.await != Ok(true) {
                    break;
                }
                index += 1;
                if let Some(tx) = d.ack {
                    let _ = tx.send(());
                }
            }
            let mut g = GATE.lock_or_recover();
            if g.live.as_ref().is_some_and(|s| s.id == chat) {
                g.revoke();
            }
            let cleanup = g.document == doc && index != 0;
            drop(g);
            drop(channel);
            if cleanup {
                let _=webview.eval(format!("window.__TAURI_INTERNALS__?.callbacks?.get({id})?.({{end:true,index:{index}}})"));
            }
        });
        Self { seq: 0, tx }
    }
    pub fn push(
        &mut self,
        chat_id: Uuid,
        revision: u64,
        task_id: Option<Uuid>,
        data: Data,
        ack: Option<oneshot::Sender<()>>,
    ) -> bool {
        self.seq += 1;
        let event = Event {
            chat_id,
            revision,
            seq: self.seq,
            task_id,
            data,
        };
        self.tx.try_send(Delivery { event, ack }).is_ok()
    }
}
