# Luau plugins

Ferrite loads single-file Luau plugins. Plugins can observe or edit Proxy HTTP messages and add actions to the **Plugins** context submenu.

## Install and try the samples

In **Plugins**, select **Load file…** and choose a `.luau` file, or enter the HTTPS URL of the source and choose **Load URL**. Under **Installed**, you can filter by name or source. Review **Source and capabilities**, then select **Enabled**. Choose **In-scope only** to limit a plugin to matching Target scope, including when invoked from a menu. Uncheck **Enabled** to stop its callbacks. If a worker stops, choose **Retry** to start it again or **Disable** to turn it off.

Ferrite keeps a local snapshot of the source and its SHA-256 digest in its application configuration. Use **Reload** to check the original path or URL for changes. A changed script needs to be enabled again. Choose **Remove…** and confirm to delete the installed copy.

To try the examples, start a local HTTP server with `python -m http.server 8000 --bind 127.0.0.1`. Start the Ferrite proxy and request the server through the listener. With the default listener address:

```sh
curl --noproxy "" --proxy http://127.0.0.1:8080 --verbose http://127.0.0.1:8000/
```

- [Copy raw HTTP](../examples/plugins/copy-raw-http.luau) adds the relevant clipboard actions under **Plugins**. Try a request or response pane, or right-click the exchange in **History**. The bytes represent Ferrite’s stored or edited HTTP message. Binary clipboard output uses reversible hex.
- [Demo headers](../examples/plugins/demo-headers.luau) adds `X-Ferrite-Demo: luau` to Proxy requests and responses for loopback origins. Expand the History exchange to see the request header and inspect the response using curl. This plugin uses HTTP hooks only.
- [Traffic counts](../examples/plugins/traffic-counts.luau) counts completed sends observed by its worker. Right-click a **History** row and choose **Plugins → Copy traffic counts**, then paste the result. Disable and enable it again to reset the counters.
- [Copy evidence](../examples/plugins/copy-evidence.luau) copies the full request and response under `Request:` and `Response:` headings. Right-click a completed History row or a pane with both messages available. Binary clipboard output uses reversible hex.
- [Copy slab command](../examples/plugins/copy-slab-command.luau) copies a PowerShell 7.3+ command for a complete HTTPS request with a text body. It combines Cookie headers in `-c`, emits one `-h` per other header in capture order, and omits Content-Length, Host, and Accept. It uses `-d` for a request body and for an empty POST.

In headless proxy mode, pass `--enable-plugins` alongside `--headless` to run approved HTTP hooks from the same configuration. The GUI is used to install and approve plugins.

## API version 1

Return a table with `api_version = 1`, a display `name`, and the callbacks or menu actions your plugin uses.

| Callback | When it runs | Return value |
| --- | --- | --- |
| `before_request(event)` | After Proxy Match and Replace and before manual request interception | `nil` or a patch |
| `after_request(event)` | After Ferrite writes or uploads the request to the upstream transport | Ignored |
| `before_response(event)` | After Proxy Match and Replace and before manual response interception, or before sending a live response head | `nil` or a patch |
| `after_response(event)` | After Ferrite completes the downstream send, including live stream completion | Ignored |

Each event has an `exchange_id` string, an effective `url`, and a `message` table. The message has a `start_line`, ordered `headers` as two-element arrays, and a `body_available` flag. When present, `body` is a byte-preserving Luau string. Live bodies and bodies larger than 1 MiB are unavailable. Headers occupy at most 64 KiB in the plugin interface.

A patch can replace `start_line`, `headers`, or `body`. Omitted keys retain the existing values. Ferrite manages routing, scope checks, framing, and upgrade headers. Live responses accept ordinary header edits. After hooks observe successful sends through Ferrite’s transport. HTTP/2 can deliver a response before the request upload completes. Under load, Ferrite may skip a plugin callback to keep forwarding.

Declare an optional `menu` list. Each entry has `label`, `surfaces`, and `run(event)`. The surfaces are `history_row`, `request_pane`, and `response_pane` in History, Intercept, and Repeater. Set `message` to `request`, `response`, or `exchange` to select one message or both. Use `requires = "complete"` for full messages, `"text"` for complete UTF-8 bodies without NUL bytes, or `"headers_only"` when a single selected body is unavailable. The default is `"any"`. Set `https_only = true` to require an HTTPS URL. The submenu appears only when an action applies to the row or pane.

Menu events include the `surface`, and `exchange_id` is absent for an unsent draft. A single message is available as `event.message`. An exchange provides `event.exchange.request` and `event.exchange.response`. Each selected message includes `raw_head` with the header terminator. Return a string to ask Ferrite to copy it to the clipboard, or return `nil` for no clipboard action. The GUI invokes the callback on click.

## Runtime and limits

Ferrite launches a worker with its bundled Luau VM for each enabled plugin. Scripts have no filesystem, network, process, or module-loading bindings. Plugin state lives in the worker and lasts until disablement, reload, or exit. Ferrite accepts source files up to 256 KiB and supports up to 32 installed plugins, with up to 8 enabled at a time. Each worker has a 32 MiB VM cap. Modifying phases share a 50 ms wait budget. Ferrite preserves the last valid message when a callback cannot complete or an edit is rejected, and reports stopped workers in **Alerts** or headless diagnostics.

Compiler and runtime limits are part of Ferrite’s plugin interface. The format currently accepts Luau source. A future compiled extension format could use WebAssembly and explicit host capabilities.
