-- load() on readable code is fine
local f = load('return 1 + 1')
print(f())
local greeting = string.char(72, 105)
print(greeting)
local libStuff = lib.load('data.items')
