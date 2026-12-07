local QBCore = exports['qb-core']:GetCoreObject()
RegisterNetEvent('job:server:paycheck', function()
    local Player = QBCore.Functions.GetPlayer(source)
    if not Player then return end
    Player.Functions.AddMoney('bank', 250)
end)
