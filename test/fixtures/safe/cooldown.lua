local QBCore = exports['qb-core']:GetCoreObject()
local allowedItems = { fish = true }
local lastGive = {}
RegisterNetEvent('og-test:server:giveItem', function(item)
    local src = source
    if type(item) ~= 'string' or not allowedItems[item] then return end
    local now = os.time()
    if lastGive[src] and now - lastGive[src] < 60 then return end
    lastGive[src] = now
    local Player = QBCore.Functions.GetPlayer(src)
    if not Player then return end
    Player.Functions.AddItem(item, 1)
end)
