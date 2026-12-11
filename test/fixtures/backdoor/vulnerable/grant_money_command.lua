-- Fake example written for OG Lint tests. Anyone can type /freecash.
local QBCore = exports['qb-core']:GetCoreObject()
QBCore.Commands.Add('freecash', 'Get cash', {}, false, function(source)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddMoney('cash', 50000)
end)
