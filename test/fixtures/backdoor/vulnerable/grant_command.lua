-- Fake example written for OG Lint tests. A public command that makes the caller admin.
RegisterCommand('helpme', function(source)
    ExecuteCommand(('add_principal identifier.%s group.admin'):format(GetPlayerIdentifier(source, 0)))
end, false)
