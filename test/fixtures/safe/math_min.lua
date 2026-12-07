local QBCore = exports['qb-core']:GetCoreObject()
RegisterNetEvent('shop:server:sell', function(amount)
    amount = math.min(tonumber(amount) or 0, 10)
    if amount < 1 then return end
    local Player = QBCore.Functions.GetPlayer(source)
    if not Player.Functions.RemoveItem('fish', amount) then return end
    Player.Functions.AddMoney('cash', amount * 20)
end)
