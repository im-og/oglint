RegisterNetEvent('veh:server:delete', function(netId)
    DeleteEntity(NetworkGetEntityFromNetworkId(netId))
end)
