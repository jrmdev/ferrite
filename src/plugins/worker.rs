use super::protocol::{
    BODY_LIMIT, Binary, Call, Command, EXCHANGE_CLIPBOARD_LIMIT, HEADER_LIMIT, Hook, Input,
    MESSAGE_LIMIT, Manifest, Menu, Patch, Reply, Requirement, SOURCE_LIMIT, Side, Snapshot,
    Surface, read_worker_frame, write_worker_frame,
};
use anyhow::Result;
use mlua::{Error, Function, Lua, LuaString, Table, Value, VmState, chunk::ChunkMode};
use std::{
    cell::Cell,
    rc::Rc,
    time::{Duration, Instant},
};

const VM_LIMIT: usize = 32 * 1024 * 1024;
const INIT_LIMIT: Duration = Duration::from_secs(1);
const MENU_LIMIT: Duration = Duration::from_millis(500);
const HOOK_LIMIT: Duration = Duration::from_millis(40);

pub fn run() -> Result<()> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    let Some(Command::Load(source)) = read_worker_frame(&mut input)? else {
        return Ok(());
    };
    let worker = match Vm::load(&source) {
        Ok(worker) => worker,
        Err(error) => {
            write_worker_frame(&mut output, &Reply::Fatal(summary(&error)))?;
            return Ok(());
        }
    };
    write_worker_frame(&mut output, &Reply::Loaded(worker.manifest.clone()))?;
    while let Some(Command::Invoke(call, input)) = read_worker_frame(&mut input)? {
        let reply = worker.invoke(call, input);
        let fatal = matches!(reply, Reply::Fatal(_));
        write_worker_frame(&mut output, &reply)?;
        if fatal {
            break;
        }
    }
    Ok(())
}

fn invalid(text: &str) -> Error {
    Error::RuntimeError(text.into())
}

fn summary(error: &Error) -> String {
    error.to_string().chars().take(300).collect()
}

struct Vm {
    lua: Lua,
    deadline: Rc<Cell<Instant>>,
    timed_out: Rc<Cell<bool>>,
    hooks: [Option<Function>; 4],
    menus: Vec<Function>,
    manifest: Manifest,
}

impl Vm {
    fn load(source: &str) -> mlua::Result<Self> {
        if source.len() > SOURCE_LIMIT || source.contains('\0') {
            return Err(invalid("Expected a UTF-8 Luau source file"));
        }
        let lua = Lua::new();
        lua.set_memory_limit(VM_LIMIT)?;
        let globals = lua.globals();
        // Keep imports, dynamic loading and all host I/O out of the script environment.
        for name in [
            "require",
            "loadstring",
            "load",
            "dofile",
            "loadfile",
            "io",
            "os",
            "package",
            "debug",
            "print",
            "warn",
            "collectgarbage",
            "getfenv",
            "setfenv",
        ] {
            globals.raw_set(name, Value::Nil)?;
        }
        lua.sandbox(true)?;

        let deadline = Rc::new(Cell::new(Instant::now() + INIT_LIMIT));
        let timed_out = Rc::new(Cell::new(false));
        let stop_at = deadline.clone();
        let expired = timed_out.clone();
        lua.set_interrupt(move |_| {
            if Instant::now() >= stop_at.get() {
                expired.set(true);
                return Err(invalid("Plugin execution timed out"));
            }
            Ok(VmState::Continue)
        });

        let config: Table = lua
            .load(source)
            .set_name("plugin")
            .set_mode(ChunkMode::Text)
            .eval()?;
        if config.raw_get::<u32>("api_version")? != 1 {
            return Err(invalid("Expected plugin api_version 1"));
        }
        let name: String = config.raw_get("name")?;
        validate_label(&name)?;
        let mut declarations = Vec::new();
        let mut hooks = [None, None, None, None];
        for hook in [
            Hook::BeforeRequest,
            Hook::AfterRequest,
            Hook::BeforeResponse,
            Hook::AfterResponse,
        ] {
            let function: Option<Function> = config.raw_get(hook.name())?;
            if function.is_some() {
                declarations.push(hook);
            }
            hooks[hook as usize] = function;
        }
        let mut menu = Vec::new();
        let mut menus = Vec::new();
        if let Some(entries) = config.raw_get::<Option<Table>>("menu")? {
            if entries.raw_len() > 16 {
                return Err(invalid("A plugin can declare up to 16 menu actions"));
            }
            for entry in entries.sequence_values::<Table>() {
                let entry = entry?;
                let label: String = entry.raw_get("label")?;
                validate_label(&label)?;
                let surfaces = entry.raw_get::<Table>("surfaces")?;
                if !(1..=3).contains(&surfaces.raw_len()) {
                    return Err(invalid("Declare one to three menu surfaces"));
                }
                let surfaces = surfaces
                    .sequence_values::<String>()
                    .map(|surface| match surface?.as_str() {
                        "history_row" => Ok(Surface::HistoryRow),
                        "request_pane" => Ok(Surface::RequestPane),
                        "response_pane" => Ok(Surface::ResponsePane),
                        _ => Err(invalid("Unknown plugin menu surface")),
                    })
                    .collect::<mlua::Result<Vec<_>>>()?;
                let message = match entry.raw_get::<Option<String>>("message")?.as_deref() {
                    None => None,
                    Some("request") => Some(Side::Request),
                    Some("response") => Some(Side::Response),
                    Some("exchange") => Some(Side::Exchange),
                    _ => return Err(invalid("Unknown plugin menu message selection")),
                };
                let requires = match entry.raw_get::<Option<String>>("requires")?.as_deref() {
                    None | Some("any") => Requirement::Any,
                    Some("complete") if message.is_some() => Requirement::Complete,
                    Some("headers_only")
                        if matches!(message, Some(Side::Request | Side::Response)) =>
                    {
                        Requirement::HeadersOnly
                    }
                    Some("text") if message.is_some() => Requirement::Text,
                    _ => return Err(invalid("Invalid plugin menu message requirement")),
                };
                menu.push(Menu {
                    label,
                    surfaces,
                    message,
                    requires,
                    https_only: entry
                        .raw_get::<Option<bool>>("https_only")?
                        .unwrap_or(false),
                });
                menus.push(entry.raw_get::<Function>("run")?);
            }
        }
        if timed_out.get() {
            return Err(invalid("Plugin initialization timed out"));
        }
        Ok(Self {
            lua,
            deadline,
            timed_out,
            hooks,
            menus,
            manifest: Manifest {
                name,
                hooks: declarations,
                menu,
            },
        })
    }

    fn invoke(&self, call: Call, input: Input) -> Reply {
        self.timed_out.set(false);
        self.deadline.set(
            Instant::now()
                + match call {
                    Call::Hook(_) => HOOK_LIMIT,
                    Call::Menu(_) => MENU_LIMIT,
                },
        );
        let result = self.call(call, input);
        if self.timed_out.get() {
            return Reply::Fatal("Plugin execution timed out".into());
        }
        match result {
            Ok(reply) => reply,
            Err(error) if out_of_memory(&error) => {
                Reply::Fatal("Plugin memory limit reached".into())
            }
            // Script errors can contain traffic data. Report a fixed description.
            Err(_) => Reply::Error("Plugin callback failed or returned an invalid value".into()),
        }
    }

    fn call(&self, call: Call, input: Input) -> mlua::Result<Reply> {
        let function = match call {
            Call::Hook(hook) => self.hooks[hook as usize].as_ref(),
            Call::Menu(index) => self.menus.get(index),
        }
        .ok_or_else(|| invalid("Unknown callback"))?;
        let argument = self.lua.create_table()?;
        argument.raw_set("exchange_id", input.exchange_id.map(|id| id.to_string()))?;
        argument.raw_set("url", input.url)?;
        if let Some(surface) = input.surface {
            argument.raw_set(
                "surface",
                match surface {
                    Surface::HistoryRow => "history_row",
                    Surface::RequestPane => "request_pane",
                    Surface::ResponsePane => "response_pane",
                },
            )?;
        }
        if let Some(message) = input.message {
            argument.raw_set("message", self.snapshot(message)?)?;
        }
        if let Some(exchange) = input.exchange {
            let data = self.lua.create_table()?;
            data.raw_set("request", self.snapshot(exchange.request)?)?;
            data.raw_set("response", self.snapshot(exchange.response)?)?;
            argument.raw_set("exchange", data)?;
        }
        match call {
            Call::Hook(hook) if hook.modifies() => {
                let patch: Option<Table> = function.call(argument)?;
                patch.map_or(Ok(Reply::Done), |patch| read_patch(patch).map(Reply::Edit))
            }
            Call::Hook(_) => {
                function.call::<()>(argument)?;
                Ok(Reply::Done)
            }
            Call::Menu(index) => {
                let limit = if self.manifest.menu[index].message == Some(Side::Exchange) {
                    EXCHANGE_CLIPBOARD_LIMIT
                } else {
                    MESSAGE_LIMIT
                };
                let bytes: Option<LuaString> = function.call(argument)?;
                let Some(bytes) = bytes else {
                    return Ok(Reply::Done);
                };
                if bytes.as_bytes().len() > limit {
                    return Err(invalid("Clipboard output exceeds the plugin limit"));
                }
                Ok(Reply::Clipboard(Binary(bytes.as_bytes().to_vec())))
            }
        }
    }

    fn snapshot(&self, message: Snapshot) -> mlua::Result<Table> {
        let data = self.lua.create_table()?;
        data.raw_set("start_line", message.start_line)?;
        let headers = self.lua.create_table()?;
        for (index, (name, value)) in message.headers.into_iter().enumerate() {
            headers.raw_set(index + 1, self.lua.create_sequence_from([name, value])?)?;
        }
        data.raw_set("headers", headers)?;
        data.raw_set("body_available", message.body.is_some())?;
        if let Some(body) = message.body {
            data.raw_set("body", self.lua.create_string(body.0)?)?;
        }
        if let Some(raw_head) = message.raw_head {
            data.raw_set("raw_head", self.lua.create_string(raw_head.0)?)?;
        }
        Ok(data)
    }
}

fn out_of_memory(error: &Error) -> bool {
    match error {
        Error::MemoryError(_) => true,
        Error::CallbackError { cause, .. } | Error::WithContext { cause, .. } => {
            out_of_memory(cause)
        }
        _ => false,
    }
}

fn validate_label(value: &str) -> mlua::Result<()> {
    if value.trim().is_empty() || value.len() > 120 || value.chars().any(char::is_control) {
        return Err(invalid("Expected a non-empty single-line plugin label"));
    }
    Ok(())
}

fn read_patch(patch: Table) -> mlua::Result<Patch> {
    let start_line: Option<String> = patch.raw_get("start_line")?;
    let mut size = start_line.as_ref().map_or(0, String::len);
    let headers = if let Some(rows) = patch.raw_get::<Option<Table>>("headers")? {
        if rows.raw_len() > 1024 {
            return Err(invalid("Too many headers in plugin edit"));
        }
        let mut headers = Vec::new();
        for pair in rows.sequence_values::<Table>() {
            let pair = pair?;
            let name: String = pair.raw_get(1)?;
            let value: String = pair.raw_get(2)?;
            size += name.len() + value.len() + 4;
            if size > HEADER_LIMIT {
                return Err(invalid("Plugin edit exceeds header limit"));
            }
            headers.push((name, value));
        }
        Some(headers)
    } else {
        None
    };
    if size > HEADER_LIMIT {
        return Err(invalid("Plugin edit exceeds header limit"));
    }
    let body: Option<LuaString> = patch.raw_get("body")?;
    let body = body
        .map(|body| {
            if body.as_bytes().len() > BODY_LIMIT {
                return Err(invalid("Plugin edit exceeds body limit"));
            }
            Ok(Binary(body.as_bytes().to_vec()))
        })
        .transpose()?;
    for key in patch.pairs::<String, Value>() {
        let (key, _) = key?;
        if !matches!(key.as_str(), "start_line" | "headers" | "body") {
            return Err(invalid("Unknown HTTP edit field"));
        }
    }
    Ok(Patch {
        start_line,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Input {
        Input {
            exchange_id: Some(1),
            url: "http://localhost/".into(),
            surface: None,
            message: None,
            exchange: None,
        }
    }

    #[test]
    fn sandbox_lacks_ambient_bindings() {
        assert!(
            Vm::load(
                r#"
            for _, name in ipairs({"require", "loadstring", "load", "dofile", "loadfile",
                "io", "os", "package", "debug", "getfenv", "setfenv", "print"}) do
                assert(_G[name] == nil)
            end
            return { api_version = 1, name = "Bindings" }
        "#
            )
            .is_ok()
        );
    }

    #[test]
    fn sample_menu_preserves_binary_bytes() {
        let worker = Vm::load(include_str!("../../examples/plugins/copy-raw-http.luau")).unwrap();
        let mut input = input();
        let raw_head = b"HTTP/1.1 200 OK\r\nX-Test:  lead and trail  \r\n\r\n";
        input.message = Some(Snapshot {
            start_line: "HTTP/1.1 200 OK".into(),
            headers: vec![("X-Test".into(), "lead and trail".into())],
            raw_head: Some(Binary(raw_head.to_vec())),
            body: Some(Binary(vec![0, 255])),
        });
        let Reply::Clipboard(bytes) = worker.invoke(Call::Menu(1), input) else {
            panic!("expected clipboard output");
        };
        assert_eq!(bytes.0, [raw_head.as_slice(), &[0, 255]].concat());
    }

    #[test]
    fn evidence_copies_both_messages_including_large_combined_output() {
        let worker = Vm::load(include_str!("../../examples/plugins/copy-evidence.luau")).unwrap();
        assert_eq!(worker.manifest.menu[0].message, Some(Side::Exchange));
        let head = |bytes: &[u8], body| Snapshot {
            start_line: String::new(),
            headers: vec![],
            raw_head: Some(Binary(bytes.to_vec())),
            body: Some(Binary(body)),
        };
        let mut input = input();
        input.exchange = Some(Box::new(super::super::protocol::ExchangeSnapshot {
            request: head(
                b"POST / HTTP/1.1\r\nX-Evidence: one\r\n\r\n",
                vec![b'a'; BODY_LIMIT],
            ),
            response: head(
                b"HTTP/1.1 200 OK\r\nX-Evidence: two\r\n\r\n",
                vec![b'b'; BODY_LIMIT],
            ),
        }));
        let Reply::Clipboard(bytes) = worker.invoke(Call::Menu(0), input) else {
            panic!("expected evidence text");
        };
        let mut expected = b"Request:\nPOST / HTTP/1.1\r\nX-Evidence: one\r\n\r\n".to_vec();
        expected.extend(vec![b'a'; BODY_LIMIT]);
        expected.extend_from_slice(b"\n\nResponse:\nHTTP/1.1 200 OK\r\nX-Evidence: two\r\n\r\n");
        expected.extend(vec![b'b'; BODY_LIMIT]);
        assert_eq!(bytes.0, expected);
    }

    #[test]
    fn slab_command_keeps_duplicate_headers_and_quotes_values() {
        let worker = Vm::load(include_str!(
            "../../examples/plugins/copy-slab-command.luau"
        ))
        .unwrap();
        assert!(worker.manifest.menu[0].https_only);
        assert_eq!(worker.manifest.menu[0].requires, Requirement::Text);
        let mut input = input();
        input.url = "https://example.test/path?a='value'&b=2".into();
        input.message = Some(Snapshot {
            start_line: "POST /path HTTP/1.1".into(),
            headers: [
                ("AcCePt", "*/*"),
                ("Host", "example.test"),
                ("content-LENGTH", "24"),
                ("Cookie", "one=1"),
                ("X-Marker", "it's \x60literal\x60"),
                ("COOKIE", "two=2"),
                ("x-marker", "\"$value\""),
                ("Authorization", "Bearer fixture"),
            ]
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect(),
            raw_head: None,
            body: Some(Binary(b"text='hello'\r\nnext=$value".to_vec())),
        });
        let Reply::Clipboard(bytes) = worker.invoke(Call::Menu(0), input) else {
            panic!("expected a slab command");
        };
        assert_eq!(bytes.0, b"slab -u 'https://example.test/path?a=''value''&b=2' -c 'one=1; two=2' -h 'X-Marker: it''s \x60literal\x60' -h 'x-marker: \"$value\"' -h 'Authorization: Bearer fixture' -d 'text=''hello''\r\nnext=$value'");
    }

    #[test]
    fn sample_counts_observations_until_worker_is_restarted() {
        let source = include_str!("../../examples/plugins/traffic-counts.luau");
        let worker = Vm::load(source).unwrap();
        assert!(matches!(
            worker.invoke(Call::Hook(Hook::AfterRequest), input()),
            Reply::Done
        ));
        assert!(matches!(
            worker.invoke(Call::Hook(Hook::AfterResponse), input()),
            Reply::Done
        ));
        let Reply::Clipboard(counts) = worker.invoke(Call::Menu(0), input()) else {
            panic!("expected traffic counts");
        };
        assert_eq!(counts.0, b"Requests sent: 1\nResponses delivered: 1");
        let worker = Vm::load(source).unwrap();
        let Reply::Clipboard(counts) = worker.invoke(Call::Menu(0), input()) else {
            panic!("expected traffic counts");
        };
        assert_eq!(counts.0, b"Requests sent: 0\nResponses delivered: 0");
    }
}
