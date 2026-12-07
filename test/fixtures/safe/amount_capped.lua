local QBCore = exports['qb-core']:GetCoreObject()
RegisterNetEvent('shop:server:sell', function(amount)
    amount = tonumber(amount)
    if not amount or amount < 1 or amount > 10 then return end
    local Player = QBCore.Functions.GetPlayer(source)
    if not Player.Functions.RemoveItem('fish', amount) then return end
    Player.Functions.AddMoney('cash', amount * 20)
end)
