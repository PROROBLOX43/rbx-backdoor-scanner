# rbxscan — Roblox backdoor scanner

Find backdoors and suspicious code hidden in Roblox places, free models and plugins **before** they end up in your game.

`rbxscan` reads `.rbxlx` / `.rbxmx` files (and loose `.lua` / `.luau` files or whole Rojo folders), walks every `Script`, `LocalScript` and `ModuleScript`, and flags the patterns that free-model viruses and stolen-model loggers rely on.

- Single file, **zero dependencies** — just Python 3.8+
- Shows the full path of each bad script (`Workspace.Tree.Leaves.Vaccine`) and the exact line
- Plain-English explanation of every finding (`--explain`)
- JSON output and exit codes, so you can run it in CI before every publish

```
$ python rbxscan.py examples/infected_model.rbxmx

Tree.Leaves.Vaccine  [Script]  (examples/infected_model.rbxmx)
  HIGH     line 2     Global looked up through getfenv()[...]
           getfenv(0)["re".."quire"](tonumber(id))
  MEDIUM   line 1     Long escaped byte string
           local id = "\52\56\49\53\49\54\50\51\52\50\49\50\51"
  MEDIUM   line 2     getfenv / setfenv usage
  LOW      name       Script name used by known viruses

Tree.Trunk.Weld  [Script]  (examples/infected_model.rbxmx)
  HIGH     line 2     Discord webhook URL
  HIGH     line 4     require() with a numeric asset id
           require(1234567890)

Scanned 3 script(s): 3 high, 3 medium, 2 low.
```

## Quick start

1. Download `rbxscan.py` (or clone this repo).
2. In Roblox Studio, save the place or model you want to check as **XML**:
   - Place: **File → Save to File As… → `.rbxlx`**
   - Model / free model: right-click it → **Save to File… → `.rbxmx`**
3. Run:

```bash
python rbxscan.py MyGame.rbxlx
python rbxscan.py SuspiciousModel.rbxmx --explain
python rbxscan.py src/                      # a Rojo project folder
```

> Binary `.rbxl` / `.rbxm` files are skipped with a message — save as `.rbxlx` / `.rbxmx` instead.

## What it detects

| Severity | Check | Why it matters |
|---|---|---|
| HIGH | `require(123456789)` | Loads code from the library at runtime — the real code isn't in your game and can change any time |
| HIGH | `require(tonumber(...))`, `require(a..b)`, `require("123")` | The asset id is being hidden |
| HIGH | `getfenv()[...]` | Globals like `require` fetched by name to dodge searches |
| HIGH | `loadstring(...)` | Runs strings as code — rarely needed in a game |
| HIGH | Discord webhook URLs | Model/place loggers send your data out this way |
| MEDIUM | `getfenv` / `setfenv` | Environment tampering |
| MEDIUM | `HttpService` requests | Talks to an external server |
| MEDIUM | `InsertService:LoadAsset` | Pulls hidden assets in at runtime |
| MEDIUM | Long `\ddd` escape strings, `string.char(…)` chains | Text obfuscation |
| MEDIUM | Lines over 1500 characters | Typical of obfuscated code |
| LOW | `string.reverse` on literals, `MainModule` | Sometimes used to hide ids |
| LOW | Scripts named `Vaccine`, `Virus`, `Infected`, `Weld`, `Fix`, `Spread`, `Anti-Lag` | Classic free-model virus names |

A finding is a reason to **look**, not proof of malware — plenty of legit scripts use `HttpService`. HIGH findings in a free model you just grabbed from the Toolbox, though, are almost always bad news.

## Options

```
--explain                     explain what each finding means
--min-severity low|medium|high  hide findings below this level
--fail-on low|medium|high|never exit code 1 if a finding at this level exists (default: high)
--json                        machine-readable output
--no-color                    plain output
```

Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` bad input.

## Use it in CI (Rojo projects)

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: curl -sO https://raw.githubusercontent.com/PROROBLOX43/rbx-backdoor-scanner/main/rbxscan.py
- run: python rbxscan.py src/ --fail-on high
```

## Adding a rule

Rules live in the `RULES` list at the top of `rbxscan.py` — an id, a severity, a regex and one sentence of advice. Add a test in `tests/test_rbxscan.py` and open a PR. New backdoor samples (with the ids defanged) are very welcome as issues.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT © QuartzGamesStudios
