RegisterNetEvent('server:restartWeather', function()
    if not IsPlayerAceAllowed(source, 'command') then return end
    ExecuteCommand('weather clear')
end)
