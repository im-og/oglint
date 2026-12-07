local QBCore = exports['qb-core']:GetCoreObject()
local function pay(src, value)
    local Player = QBCore.Functions.GetPlayer(src)
    Player.Functions.AddMoney('cash', value)
end
RegisterNetEvent('job:server:finish', function(reward)
    pay(source, reward)
end)
