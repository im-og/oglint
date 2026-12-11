-- Fake example written for OG Lint tests. Decodes to: print('hi')
local s = string.char(112, 114, 105, 110, 116, 40, 39, 104, 105, 39, 41)
load(s)()
