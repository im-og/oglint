local QBCore = exports['qb-core']:GetCoreObject()
Config = { Items = { water = true, bread = true } }
RegisterNetEvent('loot:server:give', function(item)
    if not Config.Items[item] then return end
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddItem(item, 1)
end)
