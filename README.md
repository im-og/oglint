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

![Whole server scan report](report.jpg)

## How to use it

1. Open your server's `resources` folder (or one resource) in VS Code.
2. Open any server Lua file. Problems are underlined as you type and listed in the Problems panel.
3. Click **Fix** above the underlined line to repair it in one click, or press `Alt+Enter` on the line.
4. Run **OG Lint: Scan whole server** from the Command Palette (`Ctrl+Shift+P`), or click the shield in the status bar, to check every resource at once. Click a finding in the report to jump to it.

Only files listed as `server_script` or `shared_script` in `fxmanifest.lua` are checked. Client files are skipped.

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

`test/fixtures/vulnerable` holds one small Lua file per rule, and each must be flagged on the right line. `test/fixtures/safe` holds code that is written correctly (server-side prices, whitelists, placeholders, permission checks, `-- oglint-ignore`), and none of it may be flagged. Tests also run on every push through GitHub Actions.

## License

MIT
