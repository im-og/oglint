local QBCore = exports['qb-core']:GetCoreObject()
RegisterNetEvent('admin:server:giveMoney', function(targetId, amount)
    if not QBCore.Functions.HasPermission(source, 'admin') then return end
    local Target = QBCore.Functions.GetPlayer(targetId)
    Target.Functions.AddMoney('cash', amount)
end)
