-- Regression: was flagged as "Client text runs as a command or code".
-- Safe: a permission check returns early, and the client value is turned into a number first.
RegisterNetEvent('admin:server:allowCommand', function(target)
    local src = source
    if not IsPlayerAceAllowed(src, 'command.allow') then return end
    ExecuteCommand(('add_ace player.%s command allow'):format(tonumber(target)))
end)
