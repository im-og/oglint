-- Version check: reads JSON, never runs it.
PerformHttpRequest('https://example.invalid/version.json', function(status, body)
    if status ~= 200 or not body then return end
    local data = json.decode(body)
    print(('Latest version: %s'):format(data.version))
end, 'GET')
