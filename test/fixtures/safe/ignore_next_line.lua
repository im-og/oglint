local QBCore = exports['qb-core']:GetCoreObject()
RegisterNetEvent('dev:server:give', function(amount)
    local Player = QBCore.Functions.GetPlayer(source)
    -- oglint-ignore-next-line
    Player.Functions.AddMoney('cash', amount)
end)
