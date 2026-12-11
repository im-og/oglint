-- Deleting a fixed file inside this resource is normal
local base = GetResourcePath(GetCurrentResourceName())
os.remove(base .. '/cache/old.json')
os.remove(GetResourcePath(GetCurrentResourceName()) .. '/cache/tmp.json')
os.remove('cache/tmp.json')
