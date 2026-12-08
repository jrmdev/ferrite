local requests = 0
local responses = 0

return {
    api_version = 1,
    name = "Traffic counts",
    after_request = function()
        requests += 1
    end,
    after_response = function()
        responses += 1
    end,
    menu = {
        {
            label = "Copy traffic counts",
            surfaces = { "history_row" },
            run = function()
                return string.format("Requests sent: %d\nResponses delivered: %d", requests, responses)
            end,
        },
    },
}
