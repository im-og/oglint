lib.callback.register('ox_shop:buy', function(source, item, count)
    exports.ox_inventory:AddItem(source, item, count)
end)
