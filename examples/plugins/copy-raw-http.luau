-- Copy Ferrite's stored or edited HTTP bytes. Ferrite handles binary clipboard output.
local function copy_message(event)
    return event.message.raw_head .. event.message.body
end

local function copy_headers(event)
    return event.message.raw_head
end

return {
    api_version = 1,
    name = "Copy raw HTTP",
    menu = {
        {
            label = "Copy raw request",
            surfaces = { "request_pane", "history_row" },
            message = "request",
            requires = "complete",
            run = copy_message,
        },
        {
            label = "Copy raw response",
            surfaces = { "response_pane", "history_row" },
            message = "response",
            requires = "complete",
            run = copy_message,
        },
        {
            label = "Copy response headers",
            surfaces = { "response_pane", "history_row" },
            message = "response",
            requires = "headers_only",
            run = copy_headers,
        },
    },
}
