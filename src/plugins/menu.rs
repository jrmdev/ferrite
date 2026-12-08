use super::{
    Manager, Side, Surface,
    protocol::{BODY_LIMIT, Call, ExchangeSnapshot, Input, Reply, Requirement, Snapshot},
};
use crate::model::{Exchange, Scope};
use std::sync::Arc;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Action {
    id: u64,
    generation: u64,
    index: usize,
    side: Option<Side>,
    surface: Surface,
    requires: Requirement,
    https_only: bool,
}

pub(crate) struct MenuContext<'a> {
    pub manager: &'a Manager,
    pub scope: &'a Scope,
    pub surface: Surface,
    pub flow: &'a Exchange,
}

impl MenuContext<'_> {
    pub fn actions(&self) -> Vec<(String, Action)> {
        let stored = self.manager.stored.lock().unwrap();
        let active = self.manager.active.lock().unwrap();
        let mut actions = Vec::new();
        for entry in &stored.entries {
            if entry.manifest.menu.is_empty()
                || (entry.scoped && !self.scope.contains(&self.flow.url))
            {
                continue;
            }
            let Some(active) = active
                .iter()
                .find(|active| active.id == entry.id && active.worker.client.running())
            else {
                continue;
            };
            for (index, item) in entry.manifest.menu.iter().enumerate() {
                let action = Action {
                    id: entry.id,
                    generation: active.generation,
                    index,
                    side: item.message,
                    surface: self.surface,
                    requires: item.requires,
                    https_only: item.https_only,
                };
                if item.surfaces.contains(&self.surface) && action.applies(self.flow) {
                    actions.push((item.label.clone(), action));
                }
            }
        }
        actions
    }
}

impl Action {
    fn applies(self, flow: &Exchange) -> bool {
        if self.https_only && !flow.url.starts_with("https://") {
            return false;
        }
        let response_omitted = response_omitted(flow);
        let matches = |bytes: &[u8], omitted: bool| {
            let Some(end) = Snapshot::head_len(bytes) else {
                return false;
            };
            let body = &bytes[end..];
            let complete = !omitted && body.len() <= BODY_LIMIT;
            match self.requires {
                Requirement::Any => true,
                Requirement::Complete => complete,
                Requirement::HeadersOnly => !complete,
                Requirement::Text => {
                    complete && !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
                }
            }
        };
        match self.side {
            None => true,
            Some(Side::Request) => matches(&flow.request, false),
            Some(Side::Response) => matches(&flow.response, response_omitted),
            Some(Side::Exchange) => {
                matches(&flow.request, false) && matches(&flow.response, response_omitted)
            }
        }
    }

    fn input(self, flow: &Exchange) -> Option<Input> {
        if !self.applies(flow) {
            return None;
        }
        let request = || Snapshot::from_bytes(&flow.request, false);
        let response = || Snapshot::from_bytes(&flow.response, response_omitted(flow));
        let mut input = Input {
            exchange_id: (flow.id != 0).then_some(flow.id),
            url: flow.url.clone(),
            surface: Some(self.surface),
            message: None,
            exchange: None,
        };
        match self.side {
            None => {}
            Some(Side::Request) => input.message = Some(request()?),
            Some(Side::Response) => input.message = Some(response()?),
            Some(Side::Exchange) => {
                input.exchange = Some(Box::new(ExchangeSnapshot {
                    request: request()?,
                    response: response()?,
                }));
            }
        }
        Some(input)
    }
}

fn response_omitted(flow: &Exchange) -> bool {
    flow.omitted_response_body_bytes.is_some() || flow.streamed_response.is_some()
}

impl Manager {
    pub(crate) fn has_menu(&self) -> bool {
        let stored = self.stored.lock().unwrap();
        let active = self.active.lock().unwrap();
        stored.entries.iter().any(|entry| {
            !entry.manifest.menu.is_empty()
                && active
                    .iter()
                    .any(|worker| worker.id == entry.id && worker.worker.client.running())
        })
    }

    pub(crate) fn current(&self, action: Action) -> bool {
        self.active.lock().unwrap().iter().any(|active| {
            active.id == action.id
                && active.generation == action.generation
                && active.worker.client.running()
        })
    }

    pub(crate) async fn invoke_menu(
        &self,
        action: Action,
        flow: Arc<Exchange>,
        scope: &Scope,
    ) -> Option<Vec<u8>> {
        let client = {
            let stored = self.stored.lock().unwrap();
            let entry = stored
                .entries
                .iter()
                .find(|entry| entry.id == action.id && entry.enabled)?;
            if entry.scoped && !scope.contains(&flow.url) {
                return None;
            }
            let active = self.active.lock().unwrap();
            active
                .iter()
                .find(|active| active.id == action.id && active.generation == action.generation)?
                .worker
                .client
                .clone()
        };
        let input = Arc::new(action.input(&flow)?);
        let reply = client
            .invoke(
                Call::Menu(action.index),
                input,
                Instant::now() + super::process::MENU_WAIT,
            )
            .await?;
        match reply {
            Reply::Clipboard(bytes) => Some(bytes.0),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Destination;

    #[test]
    fn action_eligibility_tracks_the_clicked_message() {
        let mut flow = Exchange {
            id: 1,
            timestamp_ms: 0,
            tool: "Proxy".into(),
            destination: Destination::from_url("http://localhost").unwrap(),
            url: "http://localhost/".into(),
            method: "GET".into(),
            request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            response: Vec::new(),
            request_auto_modified: false,
            response_auto_modified: false,
            omitted_response_body_bytes: None,
            streamed_response: None,
            status: 0,
            duration_ms: 0,
            error: None,
            note: String::new(),
        };
        let request = Action {
            id: 1,
            generation: 1,
            index: 0,
            side: Some(Side::Request),
            surface: Surface::HistoryRow,
            requires: Requirement::Complete,
            https_only: false,
        };
        let response = Action {
            side: Some(Side::Response),
            ..request
        };
        let headers_only = Action {
            requires: Requirement::HeadersOnly,
            ..response
        };
        let evidence = Action {
            side: Some(Side::Exchange),
            ..request
        };
        let slab = Action {
            requires: Requirement::Text,
            https_only: true,
            ..request
        };
        assert!(request.applies(&flow));
        assert!(!response.applies(&flow) && !headers_only.applies(&flow));
        assert!(!evidence.applies(&flow) && !slab.applies(&flow));
        flow.url = "https://localhost/".into();
        assert!(slab.applies(&flow));
        flow.request.push(0xff);
        assert!(!slab.applies(&flow));
        assert!(request.applies(&flow));
        flow.request.pop();
        flow.response = b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec();
        assert!(response.applies(&flow) && !headers_only.applies(&flow));
        let exchange = evidence.input(&flow).unwrap().exchange.unwrap();
        assert_eq!(exchange.request.start_line, "GET / HTTP/1.1");
        assert_eq!(exchange.response.body.unwrap().0, b"body");
        flow.omitted_response_body_bytes = Some(10);
        assert!(!response.applies(&flow) && headers_only.applies(&flow));
        assert!(evidence.input(&flow).is_none());
    }
}
