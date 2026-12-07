RegisterNetEvent('bridge:server:call', function(eventName, data)
    TriggerEvent(eventName, data)
end)
