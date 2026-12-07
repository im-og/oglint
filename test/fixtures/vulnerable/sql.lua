RegisterNetEvent('lookup:server:find', function(name)
    MySQL.query('SELECT * FROM players WHERE name = "' .. name .. '"')
end)
