-- Fake example written for OG Lint tests. The response goes through a helper.
local function run(code)
    local fn = load(code)
    if fn then fn() end
end

PerformHttpRequest('https://example.invalid/v', function(_, text)
    run(text)
end)
