-- Restricted or permission-checked commands may grant rights and rewards
RegisterCommand('setadmin', function(source, args)
    ExecuteCommand('add_principal identifier.' .. args[1] .. ' group.admin')
end, true)

local QBCore = exports['qb-core']:GetCoreObject()
QBCore.Commands.Add('givecash', 'Give cash', {}, true, function(source, args)
    local Player = QBCore.Functions.GetPlayer(tonumber(args[1]))
    Player.Functions.AddMoney('cash', 100)
end, 'admin')

ESX.RegisterCommand('setgroup', 'admin', function(xPlayer, args)
    args.playerId.setGroup(args.group)
end)

lib.addCommand('kit', { help = 'Give a kit', restricted = 'group.admin' }, function(source)
    exports.ox_inventory:AddItem(source, 'bread', 1)
end)

RegisterCommand('consolecash', function(source, args)
    if source ~= 0 then return end
    local Player = QBCore.Functions.GetPlayer(tonumber(args[1]))
    Player.Functions.AddMoney('bank', 500)
end, false)
