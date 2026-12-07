local QBCore = exports['qb-core']:GetCoreObject()
Config = { Price = 150 }
RegisterNetEvent('shop:server:sell', function()
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    if not Player.Functions.RemoveItem('fish', 1) then return end
    Player.Functions.AddMoney('cash', Config.Price)
end)
