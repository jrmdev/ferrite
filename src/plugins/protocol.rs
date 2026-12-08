use crate::http::Message;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SOURCE_LIMIT: usize = 256 * 1024;
pub const BODY_LIMIT: usize = 1024 * 1024;
pub const HEADER_LIMIT: usize = 64 * 1024;
pub const MESSAGE_LIMIT: usize = BODY_LIMIT + HEADER_LIMIT;
pub const EXCHANGE_CLIPBOARD_LIMIT: usize = 2 * MESSAGE_LIMIT + 32;
const FRAME_LIMIT: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    pub hooks: Vec<Hook>,
    pub menu: Vec<Menu>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hook {
    BeforeRequest,
    AfterRequest,
    BeforeResponse,
    AfterResponse,
}

impl Hook {
    pub fn name(self) -> &'static str {
        match self {
            Self::BeforeRequest => "before_request",
            Self::AfterRequest => "after_request",
            Self::BeforeResponse => "before_response",
            Self::AfterResponse => "after_response",
        }
    }

    pub fn modifies(self) -> bool {
        matches!(self, Self::BeforeRequest | Self::BeforeResponse)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    HistoryRow,
    RequestPane,
    ResponsePane,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Request,
    Response,
    Exchange,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    #[default]
    Any,
    Complete,
    HeadersOnly,
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Menu {
    pub label: String,
    pub surfaces: Vec<Surface>,
    pub message: Option<Side>,
    pub requires: Requirement,
    #[serde(default)]
    pub https_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Input {
    pub exchange_id: Option<u64>,
    pub url: String,
    pub surface: Option<Surface>,
    pub message: Option<Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange: Option<Box<ExchangeSnapshot>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeSnapshot {
    pub request: Snapshot,
    pub response: Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub start_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Binary>,
    pub raw_head: Option<Binary>,
}

impl Snapshot {
    pub fn of(message: &Message, body_available: bool) -> Option<Self> {
        if message.encoded_len() - message.body.len() > HEADER_LIMIT {
            return None;
        }
        Some(Self {
            start_line: message.start.clone(),
            headers: message.headers.clone(),
            body: (body_available && message.body.len() <= BODY_LIMIT)
                .then(|| Binary(message.body.clone())),
            raw_head: None,
        })
    }

    #[cfg(feature = "gui")]
    pub fn from_bytes(bytes: &[u8], omit_body: bool) -> Option<Self> {
        let split = Self::head_len(bytes)?;
        let message = Message::parse(&bytes[..split]).ok()?;
        let mut snapshot = Self::of(&message, false)?;
        snapshot.raw_head = Some(Binary(bytes[..split].to_vec()));
        if !omit_body && bytes.len() - split <= BODY_LIMIT {
            snapshot.body = Some(Binary(bytes[split..].to_vec()));
        }
        Some(snapshot)
    }

    #[cfg(feature = "gui")]
    pub fn head_len(bytes: &[u8]) -> Option<usize> {
        bytes[..bytes.len().min(HEADER_LIMIT)]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 4)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Binary(#[serde(with = "base64_bytes")] pub Vec<u8>);

mod base64_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        STANDARD.decode(&encoded).map_err(D::Error::custom)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Patch {
    pub start_line: Option<String>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Binary>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Call {
    Hook(Hook),
    Menu(usize),
}

#[derive(Serialize, Deserialize)]
pub enum Command {
    Load(String),
    Invoke(Call, Input),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Loaded(Manifest),
    Done,
    Edit(Patch),
    Clipboard(Binary),
    Error(String),
    Fatal(String),
}

pub async fn write_frame<T: Serialize>(
    pipe: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> Result<()> {
    let payload = encode_frame(value)?;
    pipe.write_u32(payload.len() as u32).await?;
    pipe.write_all(&payload).await?;
    pipe.flush().await?;
    Ok(())
}

pub async fn read_frame<T: serde::de::DeserializeOwned>(
    pipe: &mut (impl AsyncRead + Unpin),
) -> Result<Option<T>> {
    let mut length = [0; 4];
    if pipe.read(&mut length[..1]).await? == 0 {
        return Ok(None);
    }
    pipe.read_exact(&mut length[1..]).await?;
    let mut payload = frame_buffer(length)?;
    pipe.read_exact(&mut payload).await?;
    Ok(Some(serde_json::from_slice(&payload)?))
}

// The worker owns dedicated synchronous pipes. The parent's pipes stay async
// so a stopped child cannot block forwarding.
pub fn write_worker_frame<T: Serialize>(pipe: &mut impl std::io::Write, value: &T) -> Result<()> {
    let payload = encode_frame(value)?;
    pipe.write_all(&(payload.len() as u32).to_be_bytes())?;
    pipe.write_all(&payload)?;
    pipe.flush()?;
    Ok(())
}

pub fn read_worker_frame<T: serde::de::DeserializeOwned>(
    pipe: &mut impl std::io::Read,
) -> Result<Option<T>> {
    let mut length = [0; 4];
    if pipe.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    pipe.read_exact(&mut length[1..])?;
    let mut payload = frame_buffer(length)?;
    pipe.read_exact(&mut payload)?;
    Ok(Some(serde_json::from_slice(&payload)?))
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)?;
    ensure!(
        payload.len() <= FRAME_LIMIT,
        "Plugin IPC frame exceeds size limit"
    );
    Ok(payload)
}

fn frame_buffer(length: [u8; 4]) -> Result<Vec<u8>> {
    let length = u32::from_be_bytes(length) as usize;
    ensure!(length <= FRAME_LIMIT, "Plugin IPC frame exceeds size limit");
    Ok(vec![0; length])
}
