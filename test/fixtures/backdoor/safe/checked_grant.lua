-- A server event that sets a group after a permission check
RegisterNetEvent('admin:server:setGroup', function(target, group)
    if not IsPlayerAceAllowed(source, 'command.setgroup') then return end
    local xPlayer = ESX.GetPlayerFromId(target)
    if xPlayer and Config.Groups[group] then xPlayer.setGroup(group) end
end)
