local QBCore = exports['qb-core']:GetCoreObject()
RegisterNetEvent('dev:server:give', function(amount)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddMoney('cash', amount) -- oglint-ignore
end)
