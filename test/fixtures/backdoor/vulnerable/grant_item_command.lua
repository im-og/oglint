-- Fake example written for OG Lint tests. Anyone can type /kit.
lib.addCommand('kit', { help = 'Get a starter kit' }, function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
end)
