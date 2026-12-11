# Changelog

## 0.2.0

- Suspicious code checks: detects suspicious remote code loading and lookalike file names, in the editor and in a new section of the scan report.
  - Code downloaded with `PerformHttpRequest` and run with `load` / `loadstring`.
  - `load` / `loadstring` on text built with `string.char`, escapes or a long encoded string.
  - `os.execute`, `io.popen`, and `os.remove` outside the resource.
  - Public commands and server events that grant aces, groups or admin (and, for commands, money or items) with no permission check. Public commands that only chat or show something are not flagged.
  - File names with letters from another alphabet, invisible characters or a double extension, across the whole resource folder, `fxmanifest.lua` and `require` / `import` paths in `.js` files.
  - Files loaded by `fxmanifest.lua` that are hidden, packed on one line, or whose content does not match their extension.
- `fxmanifest.lua` is checked as you type.
- New settings: `oglint.checkSuspiciousCode` and `oglint.ignoreFiles`.
- A trailing `**` in `fxmanifest.lua` (`'html/**'`) now matches every file below the folder, as in FiveM.
- One problem per line: when two rules hit the same line, only the most specific is shown and its message names the other. A file loaded by `fxmanifest.lua` gets one finding.
- Commands and SQL: a client value turned into a number with `tonumber`, `math.floor`, `math.ceil` or `math.tointeger` is no longer reported as text in a command or query.
- Commands: a permission check that returns early (`if not IsPlayerAceAllowed(...) then return end`), or a block that only runs with the permission, now clears "Client text runs as a command or code".

## 0.1.6

- Free rewards: an event that gives money or items is now flagged when its only checks are on what the client sent (a type check, a range or a whitelist) or that the player exists. Those checks do not stop someone firing the event in a loop. A cost, a cooldown, a position check or a task state on the server still counts as a real check.
- Clearer message for free rewards.
- Test suite (`npm test`) with vulnerable and safe examples, run on every push.

## 0.1.5

- First public release.
