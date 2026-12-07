RegisterNetEvent('hud:client:update', function(amount)
    SendNUIMessage({ action = 'money', amount = amount })
end)
