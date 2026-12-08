use super::{
    Hook, Manager,
    protocol::{BODY_LIMIT, Call, HEADER_LIMIT, Input, Patch, Snapshot},
};
use crate::{
    http::Message,
    model::{Destination, Settings},
};
use anyhow::{Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

const PHASE_WAIT: Duration = Duration::from_millis(50);

pub(crate) struct Traffic<'a> {
    pub id: u64,
    pub url: &'a str,
    pub message: &'a Message,
    pub live: bool,
}

impl Traffic<'_> {
    fn input(&self) -> Option<Arc<Input>> {
        Some(Arc::new(Input {
            exchange_id: Some(self.id),
            url: self.url.to_owned(),
            surface: None,
            message: Some(Snapshot::of(self.message, !self.live)?),
            exchange: None,
        }))
    }
}

impl Manager {
    pub(crate) async fn modify(
        &self,
        hook: Hook,
        id: u64,
        message: &mut Message,
        dest: &Destination,
        response: Option<(&str, &str, bool)>,
        settings: &Settings,
    ) {
        let clients = self.hook_clients(hook);
        let end = Instant::now() + PHASE_WAIT;
        for (plugin, scoped, client) in clients {
            if Instant::now() >= end {
                break;
            }
            let url = response.map_or_else(|| message.url(dest), |(url, _, _)| url.to_owned());
            if (scoped || settings.drop_out_of_scope) && !settings.scope.contains(&url) {
                continue;
            }
            let live = response.is_some_and(|(_, _, live)| live);
            let event = Traffic {
                id,
                url: &url,
                message,
                live,
            };
            let Some(input) = event.input() else { break };
            let Some(super::Reply::Edit(patch)) = client.invoke(Call::Hook(hook), input, end).await
            else {
                continue;
            };
            if let Err(error) = apply(message, patch, dest, response, settings, scoped) {
                self.report_plugin_edit(plugin, error);
            }
        }
    }

    pub(crate) fn observation(
        &self,
        hook: Hook,
        event: Traffic<'_>,
        in_scope: impl FnOnce() -> bool,
    ) -> Option<crate::transport::Sent> {
        let mut clients = self.hook_clients(hook);
        if clients.iter().any(|(_, scoped, _)| *scoped) && !in_scope() {
            clients.retain(|(_, scoped, _)| !scoped);
        }
        let clients: Vec<_> = clients.into_iter().map(|(_, _, client)| client).collect();
        if clients.is_empty() {
            return None;
        }
        let input = event.input()?;
        Some(Box::new(move || {
            for client in clients {
                client.observe(Call::Hook(hook), input.clone());
            }
        }))
    }

    fn report_plugin_edit(&self, id: u64, error: anyhow::Error) {
        let stored = self.stored.lock().unwrap();
        if let Some(entry) = stored.entries.iter().find(|entry| entry.id == id) {
            self.report(&entry.manifest.name)(format!("Ignored HTTP edit: {error}"));
        }
    }
}

// Validate a candidate as a whole before moving any part of it into the message.
fn apply(
    message: &mut Message,
    patch: Patch,
    dest: &Destination,
    response: Option<(&str, &str, bool)>,
    settings: &Settings,
    scoped: bool,
) -> Result<()> {
    if patch.start_line.is_none() && patch.headers.is_none() && patch.body.is_none() {
        return Ok(());
    }
    let length = patch
        .body
        .as_ref()
        .map_or(message.body.len(), |body| body.0.len());
    let mut candidate = Message {
        start: patch.start_line.unwrap_or_else(|| message.start.clone()),
        headers: patch.headers.unwrap_or_else(|| message.headers.clone()),
        body: vec![],
    };
    ensure!(
        !candidate
            .start
            .bytes()
            .any(|byte| byte < b' ' || byte == 127),
        "Invalid HTTP start line"
    );
    for (name, value) in &candidate.headers {
        ::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("Invalid HTTP header name"))?;
        ::http::HeaderValue::from_str(value)
            .map_err(|_| anyhow::anyhow!("Invalid HTTP header value"))?;
    }
    let live = response.is_some_and(|(_, _, live)| live);
    let connection_fields: Vec<_> = message
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("Connection"))
        .flat_map(|(_, value)| value.split(',').map(str::trim))
        .collect();
    let protected = |name: &str| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "keep-alive"
                | "te"
                | "trailer"
                | "expect"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
        ) || name
            .get(..14)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sec-websocket-"))
            || (live && name.eq_ignore_ascii_case("content-encoding"))
            || connection_fields
                .iter()
                .any(|other| name.eq_ignore_ascii_case(other))
    };
    ensure!(
        candidate
            .headers
            .iter()
            .filter(|(name, _)| protected(name))
            .eq(message.headers.iter().filter(|(name, _)| protected(name))),
        "Routing, framing and upgrade headers are managed by Ferrite"
    );

    if let Some((_, method, live)) = response {
        if live || message.status() == 101 {
            ensure!(
                candidate.start == message.start,
                "Cannot change the status of a stream or upgrade"
            );
        }
        let mut parts = candidate.start.splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        let code = parts.next().unwrap_or_default();
        ensure!(
            matches!(version, "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0")
                && code.len() == 3
                && code.bytes().all(|byte| byte.is_ascii_digit())
                && (candidate.status() == 101 || (200..=599).contains(&candidate.status())),
            "Invalid HTTP response status"
        );
        ensure!(
            candidate.status() != 101 || message.status() == 101,
            "Cannot create an upgrade"
        );
        ensure!(
            patch.body.is_none()
                || (method != "HEAD" && !matches!(candidate.status(), 101 | 204 | 304)),
            "This response cannot carry a body"
        );
    } else {
        if candidate.start != message.start {
            let mut parts = candidate.start.split(' ');
            let method = parts.next().unwrap_or_default();
            let path = parts.next().unwrap_or_default();
            let version = parts.next().unwrap_or_default();
            ensure!(
                parts.next().is_none()
                    && !method.eq_ignore_ascii_case("CONNECT")
                    && version == message.start.split_whitespace().last().unwrap_or_default()
                    && (path == "*"
                        || (path.starts_with('/')
                            && !path.starts_with("//")
                            && path.parse::<::http::uri::PathAndQuery>().is_ok())),
                "Expected an origin-form request with the existing HTTP version"
            );
        }
        let mut prepared = candidate.clone_head();
        prepared
            .prepare_request(dest)
            .map_err(|_| anyhow::anyhow!("Invalid HTTP request"))?;
        ensure!(
            !(scoped || settings.drop_out_of_scope) || settings.scope.contains(&prepared.url(dest)),
            "Edited request is outside target scope"
        );
        prepared.normalize_body_length(length);
        ensure!(
            prepared.encoded_len() + length <= settings.max_message_bytes,
            "Prepared request exceeds size limit"
        );
    }
    if patch.body.is_some() {
        ensure!(
            !live && message.body.len() <= BODY_LIMIT,
            "Message body is unavailable"
        );
    }
    let header_size = candidate.encoded_len();
    // A live response can have a Content-Length larger than the buffering limit.
    ensure!(
        header_size <= HEADER_LIMIT && header_size + length <= settings.max_message_bytes,
        "Edited message exceeds size limit"
    );
    // Intercept sees a complete editor message with consistent buffered framing.
    if !live
        && (response.is_none()
            || response.is_some_and(|(_, method, _)| {
                method != "HEAD" && !matches!(candidate.status(), 101 | 204 | 304)
            }))
    {
        candidate.normalize_body_length(length);
        ensure!(
            candidate.encoded_len() + length <= settings.max_message_bytes,
            "Edited message exceeds size limit after normalization"
        );
    }
    if response.is_none() && crate::websocket::is_websocket(message) {
        ensure!(length == 0, "A WebSocket handshake cannot carry a body");
        crate::websocket::validate_request(&candidate)
            .map_err(|_| anyhow::anyhow!("Invalid WebSocket handshake"))?;
    }
    candidate.body = patch
        .body
        .map_or_else(|| std::mem::take(&mut message.body), |body| body.0);
    *message = candidate;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::protocol::Binary;

    #[test]
    fn a_rejected_patch_leaves_the_body_and_duplicate_headers_intact() {
        let mut message = Message::parse(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: one\r\nX-Test: two\r\n\r\n\xff",
        )
        .unwrap();
        let original = message.clone();
        let patch = Patch {
            headers: Some(vec![("Host".into(), "different.test".into())]),
            body: Some(Binary(vec![1, 2])),
            ..Patch::default()
        };
        let dest = Destination::from_url("http://localhost").unwrap();
        assert!(
            apply(
                &mut message,
                patch,
                &dest,
                None,
                &Settings::default(),
                false
            )
            .is_err()
        );
        assert_eq!(message, original);
    }

    #[test]
    fn buffered_body_replacement_updates_length_and_live_body_edits_are_rejected() {
        let mut message =
            Message::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
        let dest = Destination::from_url("http://localhost").unwrap();
        let settings = Settings::default();
        apply(
            &mut message,
            Patch {
                body: Some(Binary(vec![0, 255, 3])),
                ..Patch::default()
            },
            &dest,
            Some(("http://localhost/", "GET", false)),
            &settings,
            false,
        )
        .unwrap();
        assert_eq!(message.header("Content-Length"), Some("3"));
        assert_eq!(message.body, [0, 255, 3]);
        let original = message.clone();
        let result = apply(
            &mut message,
            Patch {
                body: Some(Binary(vec![1])),
                ..Patch::default()
            },
            &dest,
            Some(("http://localhost/", "GET", true)),
            &settings,
            false,
        );
        assert!(result.is_err());
        assert_eq!(message, original);
    }
}
