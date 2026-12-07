local QBCore = exports['qb-core']:GetCoreObject()
local allowedItems = { fish = true }
RegisterNetEvent('og-test:server:giveItem', function(item)
    if type(item) ~= 'string' or not allowedItems[item] then return end
    local Player = QBCore.Functions.GetPlayer(source)
    if not Player then return end
    Player.Functions.AddItem(item, 1)
end)
