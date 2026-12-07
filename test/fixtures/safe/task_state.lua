local QBCore = exports['qb-core']:GetCoreObject()
local activeJobs = {}
RegisterNetEvent('delivery:server:finish', function()
    local src = source
    if not activeJobs[src] then return end
    activeJobs[src] = nil
    local Player = QBCore.Functions.GetPlayer(src)
    Player.Functions.AddMoney('bank', 300)
end)
