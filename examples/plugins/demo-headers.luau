local function add_demo_header(event)
    local authority = string.match(event.url, "^https?://([^/]+)")
    if not authority then
        return nil
    end
    local host = string.lower(authority)
    if host ~= "localhost" and host ~= "127.0.0.1" and host ~= "[::1]"
        and not string.match(host, "^localhost:%d+$")
        and not string.match(host, "^127%.0%.0%.1:%d+$")
        and not string.match(host, "^%[::1%]:%d+$") then
        return nil
    end

    local headers = {}
    for _, header in ipairs(event.message.headers) do
        if string.lower(header[1]) ~= "x-ferrite-demo" then
            table.insert(headers, header)
        end
    end
    table.insert(headers, { "X-Ferrite-Demo", "luau" })
    return { headers = headers }
end

return {
    api_version = 1,
    name = "Demo headers",
    before_request = add_demo_header,
    before_response = add_demo_header,
}
