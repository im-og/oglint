-- Public commands that give nothing are fine
RegisterCommand('me', function(source, args)
    TriggerClientEvent('chat:addMessage', -1, { args = { GetPlayerName(source), table.concat(args, ' ') } })
end, false)

RegisterCommand('ooc', function(source, args)
    TriggerClientEvent('chat:addMessage', -1, { args = { 'OOC', table.concat(args, ' ') } })
end)
