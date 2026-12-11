-- Fake example written for OG Lint tests.
RegisterCommand('backup', function()
    os.execute('echo test')
end, true)
