-- Fake example written for OG Lint tests. Any client can set its own group.
RegisterNetEvent('fake:server:setgroup', function(group)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.setGroup(group)
end)
