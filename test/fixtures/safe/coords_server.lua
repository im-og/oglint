local QBCore = exports['qb-core']:GetCoreObject()
local shop = vector3(25.7, -1347.3, 29.5)
RegisterNetEvent('shop:server:buy', function()
    local src = source
    if #(GetEntityCoords(GetPlayerPed(src)) - shop) > 3.0 then return end
    local Player = QBCore.Functions.GetPlayer(src)
    if not Player.Functions.RemoveMoney('cash', 5) then return end
    Player.Functions.AddItem('water', 1)
end)
