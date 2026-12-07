local QBCore = exports['qb-core']:GetCoreObject()
local shop = vector3(25.7, -1347.3, 29.5)
RegisterNetEvent('shop:server:buy', function(coords)
    if #(coords - shop) > 3.0 then return end
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddItem('water', 1)
end)
