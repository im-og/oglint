local QBCore = exports['qb-core']:GetCoreObject()
Config = { Items = { water = 5, bread = 8 } }
RegisterNetEvent('shop:server:buy', function(item)
    local price = Config.Items[item]
    if not price then return end
    local Player = QBCore.Functions.GetPlayer(source)
    if not Player.Functions.RemoveMoney('cash', price) then return end
    Player.Functions.AddItem(item, 1)
end)
