# OG Lint

[![tests](https://img.shields.io/github/actions/workflow/status/im-og/oglint/test.yml?branch=main&label=tests)](https://github.com/im-og/oglint/actions/workflows/test.yml)
[![VS Code Marketplace](https://img.shields.io/visual-studio-marketplace/v/imog.oglint?label=VS%20Code%20Marketplace)](https://marketplace.visualstudio.com/items?itemName=imog.oglint)
[![Open VSX](https://img.shields.io/open-vsx/v/imog/oglint?label=Open%20VSX)](https://open-vsx.org/extension/imog/oglint)

**Find unsafe server events before players find them.**

Every `RegisterNetEvent` and server callback on a FiveM server can be fired by any player, with any values. OG Lint reads your server Lua and follows those values into the places that hurt: money, items, jobs, SQL, console commands and other players. It underlines the exact line and tells you, in plain words, how a player could abuse it.

![Problems underlined in the editor, with a Fix button above each line](editor.jpg)

## What it catches

| Problem | Example |
| --- | --- |
| Client decides the money amount | `AddMoney('cash', amount * price)` where `price` comes from the client |
| Client decides the item or its amount | `AddItem(src, item, count)` with no server-side list |
| Client decides the job or gang | `SetJob(job, grade)` straight from the event |
| Unsafe SQL | `"SELECT ... WHERE name = '" .. name .. "'"` |
| Commands or code from the client | `ExecuteCommand(...)`, `load(...)` built from event data |
| Client chooses which server event runs | `TriggerEvent(eventName, ...)` |
| Free rewards | pay or give items with no cost, cooldown, position or task check on the server, so it can be fired in a loop. Checking only what the client sent (a type check or a whitelist) does not count |
| Fake distance checks | `#(clientCoords - shopCoords)` where the coords come from the client |
| Client picks the player or entity | removing money from, kicking or deleting something by an id the client sends |
| Player data written from the client | `SetMetaData(key, value)` with client values |

It understands QBCore, Qbox, ESX and ox (`lib.callback`), follows values through local helper functions, and recognises real checks: whitelists like `Config.Items[item]`, upper limits, balance checks, `math.min`, distance checks against the real ped position, and permission or job checks.

## Suspicious code checks

OG Lint also detects suspicious remote code loading and lookalike file names in the resources you own or downloaded, so you can review them before you run them. These checks show up in the editor and in a separate section of the scan report.

| Check | What it looks for |
| --- | --- |
| Downloaded code is run | the response of `PerformHttpRequest` passed to `load`, `loadstring` or `assert(load(...))`, also through a local helper function |
| Hidden code is run | `load` / `loadstring` on text built with `string.char`, full of `\x..` / `\ddd` escapes, or a long encoded string |
| Runs programs or deletes files | `os.execute`, `io.popen`, and `os.remove` on a path that is not a fixed path inside the resource |
| Rights or rewards with no permission check | a public command (`RegisterCommand` not restricted, `QBCore.Commands.Add` with `user`, `ESX.RegisterCommand`, `lib.addCommand` without `restricted`) that grants aces, groups, admin, money or items, or a server event that grants aces, groups or admin, with no permission check first. Public commands that only chat or show something, like `/me` or `/ooc`, are not flagged |
| Lookalike file names | file and folder names that mix in letters from another alphabet (a Cyrillic `а` in `mаin.lua`), use invisible or text-direction characters, or hide the real type with a double extension (`logo.png.lua`). The whole resource folder is checked, as well as paths in `fxmanifest.lua` and in `require` / `import` in `.js` files |
| Loaded file is not what it looks like | a file `fxmanifest.lua` loads that is hidden (starts with a dot), loaded as a script without a script extension, named `.png` but full of text, named `.lua` but binary, or packed on one very long line |

To silence a finding you have checked, add `-- oglint-ignore` to the line (for file name findings, the line in `fxmanifest.lua` that loads the file), or list the files in `oglint.ignoreFiles`. In `.js` files use `// oglint-ignore`.

![Whole server scan report](report.jpg)

## How to use it

1. Open your server's `resources` folder (or one resource) in VS Code.
2. Open any server Lua file. Problems are underlined as you type and listed in the Problems panel.
3. Click **Fix** above the underlined line to repair it in one click, or press `Alt+Enter` on the line.
4. Run **OG Lint: Scan whole server** from the Command Palette (`Ctrl+Shift+P`), or click the shield in the status bar, to check every resource at once. Click a finding in the report to jump to it.

Only files listed as `server_script` or `shared_script` in `fxmanifest.lua` are checked for event problems and suspicious code. Client files are skipped. File name checks cover the whole resource folder, and open `fxmanifest.lua` files are checked as you type.

## One-click fixes

A **Fix** and an **Ignore** button appear above every problem line. The same fixes are also in the light bulb menu.

- **Reject bad values**: adds a number and range check at the top of the event.
- **Only allow items / jobs from a server list**: adds a whitelist check.
- **Ignore this line**: adds `-- oglint-ignore` for a line you have checked yourself. `-- oglint-ignore-next-line` works on the line above.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `oglint.enable` | `true` | Check files while you type |
| `oglint.minimumSeverity` | `warning` | Set to `error` to see critical issues only |
| `oglint.showFixButtons` | `true` | Show Fix and Ignore buttons above problem lines |
| `oglint.lintUnlistedFiles` | `false` | Also check Lua files no manifest lists |
| `oglint.defaultMaxAmount` | `1000` | Upper limit used by the range fix |
| `oglint.checkSuspiciousCode` | `true` | Run the suspicious code checks |
| `oglint.ignoreFiles` | `[]` | Glob patterns the suspicious code checks skip, relative to the resource folder (`html/vendor/**`) or starting with the resource name (`my-resource/dist/server.js`) |

## Good to know

OG Lint reads code, it never runs it, so treat each finding as a lead to check and a clean scan as a good sign, not a guarantee. Escrow-encrypted files cannot be read and are skipped.

Made by OG. X: [@im__og](https://x.com/im__og)

## Install

- **VS Code:** search for **OG Lint** in the Extensions view, or install it from the [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=imog.oglint).
- **Cursor, VSCodium and other editors that use Open VSX:** search for **OG Lint** in the Extensions view, or get it from [Open VSX](https://open-vsx.org/extension/imog/oglint).
- **Offline:** download the `.vsix` from [Releases](https://github.com/im-og/oglint/releases), then in the Extensions view open the `...` menu and choose **Install from VSIX**.

Open a FiveM server folder and OG Lint starts on any server Lua file.

## Build from source

```
npm install
npm run build
```

## Tests

```
npm test
```

`test/fixtures/vulnerable` holds one small Lua file per rule, and each must be flagged on the right line. `test/fixtures/safe` holds code that is written correctly (server-side prices, whitelists, placeholders, permission checks, `-- oglint-ignore`), and none of it may be flagged. `test/fixtures/backdoor` does the same for the suspicious code checks with small examples written for the tests (they only call `print`, and their addresses use the unreachable `example.invalid`); lookalike file names are created in a temp folder while the tests run. Tests also run on every push through GitHub Actions.

## License

MIT
