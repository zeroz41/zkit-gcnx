# zkit

zkit is a command-line tool for decompiling GameCube and Switch games, and for building native ports from those
decomps. It also gives AI coding agents (Claude Code, Codex, Gemini / Antigravity, or any MCP agent) the evidence they need to work on a
decomp without guessing.

## What it does

- **Starts a decomp from your own copy of a game.** Give it a disc image and it finds the functions, splits the
  program into units (source files), recovers classes and names, and relinks everything into a byte-identical
  executable. If the disc ships a linker map of another build (some games carry a debug build's `.MAP`), zkit
  takes unit names, function names and data sizes from it wherever that build matches yours.
- **Builds and checks the decomp.** It fetches the compilers and tools the platform needs, compiles your source,
  compares it with the original function by function (objdiff), and relinks the game to prove nothing broke.
- **Helps you match functions.** It shows the original code, gives a starting C version (m2c, Ghidra), compiles
  candidates without touching your tree, and runs decomp-permuter on near-misses.
- **Keeps the work honest.** Progress is counted by original address, so renames and file moves never look like
  losses, and a finish gate checks what a session leaves behind.


It runs locally. It only uses the network when you ask it to download tools (`zkit build --download`), and each
download is pinned and checked against its hash.

## Install

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), git and ninja. Then:

```sh
uv tool install git+https://github.com/zeroz41/zkit-gcnx
```

The compilers and tools a project needs are fetched into that project's `build/` folder by
`zkit build --download`. Only the tools for the game's platform are fetched.

To let your agent use zkit, install the plugin (tools, skills and a session brief):

```sh
# Claude Code
claude plugin marketplace add zeroz41/zkit-gcnx
claude plugin install zkit@zkit

# Codex
codex plugin marketplace add zeroz41/zkit-gcnx
codex plugin add zkit@zkit

# Gemini / Antigravity (installs global plugin into ~/.gemini/config/plugins/zkit)
zkit setup --refresh-agents
# From a local checkout:
zkit setup --refresh-agents --plugin-source /path/to/gcn-zkit
```

Any other MCP agent can use `zkit serve`. `zkit setup` (below) installs the plugin for you (Claude Code, Codex and
Gemini / Antigravity). The plugin also brings `zkit:zkit-worker` (`zkit-worker` in Gemini / Antigravity), a subagent
for parallel matching rounds that carries only the tools that work needs. In Gemini / Antigravity, the global plugin's
`SessionStart` hook resolves each workspace's registered project automatically, while the global MCP server serves the
default project (`zkit use <manifest>`); to pin a specific project's MCP server to one workspace, run
`zkit install gemini --write <repo>` (writes `<repo>/.agents/plugins/zkit/`, keep it untracked).

## Update

```sh
uv tool upgrade zkit
zkit setup --refresh-agents
```

## Use

**A new decomp**, from your own copy of the game:

```sh
zkit new game.iso mygame/
cd mygame
zkit build --download
```

**An existing decomp** (and its port, if there is one):

```sh
zkit setup ~/code/mygame-decomp
zkit setup ~/code/mygame-decomp --native ~/ports/mygame-port
```

If you have a linker map from another build of the same game, `zkit units --map map.MAP` shows what it would
change, and `--write` applies it. Units that already have source in `src/` are never changed.

If another build kept its names (a Switch game's first release often exports every symbol, its updates none),
build its signatures and analyze the build you decompile: `zkit signatures build v100 --image old/main --symbols
old/symbols.txt --splits old/splits.txt`, then `zkit analyze --out analysis/` writes the target's symbols and
splits with that build's names, data and units wherever the code proves them, and the evidence for each.

**With an agent**, open it in the project folder and give it a short prompt:

```
Continue the decomp. Use zkit-resume, then zkit-recover-function. Go for big wins.
Naming, folding and data matching are all wanted; move code to its real units. Finish with zkit-finish.
```

```
Continue the port on the next milestone in its status doc. Use zkit-resume, then zkit-port-system.
Shared systems, no one-off fixes. Give matched functions and found behavior back to the decomp. Finish with zkit-finish.
```

```
Clean up the decomp source in large proven steps. Use zkit-clean-source. Finish with zkit-finish.
```

**By hand**, the commands you'll use most:

| | |
| --- | --- |
| `zkit brief` | where things stand |
| `zkit lookup 0x80012345` | everything about a function |
| `zkit m2c 0x80012345` | a C starting point for a GameCube function |
| `zkit try 0x80012345 f.cpp` | compile a candidate and compare it with the original |
| `zkit try --unit <unit> f.cpp` | a whole unit file: every function, what it gained or lost against the tree |
| `zkit misses [addr] [--unit U]` | the closest kept candidate per unmatched function (every try, try --unit and sweep is kept with its header copies) |
| `zkit misses addr --restore DIR` | write a kept candidate and its headers out to start from |
| `zkit misses --retry` | compile the kept candidates again against today's tree: what became identical |
| `zkit misses --import DIR...` | keep candidates left as files by earlier work |
| `zkit twins [addr...] [--unit U] [--min 0.85]` | unmatched functions whose code has the shape of a matched one (immediates, branch and address targets masked; registers too for similarity): the matched one's source is a template; `--families` groups unmatched functions of one shape |
| `zkit params [--limit N]` | Switch: functions whose original callers fill an argument register (x0-x7, v0-v7) the compiled callers never fill and the original reads: a parameter the declaration lacks (or, the reverse, one the original lacks); one header change moves every caller |
| `zkit probe <unit> test.cpp` | compile an experiment with the unit's exact command and read its code |
| `zkit fold plan` / `check` / `apply` | units the original shows are one file: grouped with the evidence, merged and compiled outside the tree, then applied in one rebuild that keeps only what verifies (see the zkit-fold-units skill) |
| `zkit compiled 0x80012345` | your built function against the original |
| `zkit progress` | how much is matched and linked |
| `zkit report --readme` | the browsable progress pages (a table by unit and function, and a treemap of every function and data section), and the progress table between your README's `<!-- progress -->` markers |
| `zkit report --badges DIR` | also shields.io endpoint badges of the first target: `code.json`, `data.json`, `functions.json`, `code-linked.json`, `data-linked.json`, `units-linked.json` |
| `zkit build` | build, check and relink the project |
| `zkit ci check --base main` | the pull request gate: build, nothing matched or linked lost against the latest saved baseline (or `--baseline FILE`), no decompiler leftovers in the added lines, no files that must not be committed; `--out FILE` keeps the result |
| `zkit ci comment FILE` / `zkit ci report --sha SHA --out FILE` | for CI: the result as a pull request comment, and the report a trusted run kept for a commit (see [CI](docs/ci.md)) |
| `zkit extract [folder]` | Switch: take the original executable out of the game's `.nsp`/`.xci` files (with your `prod.keys`) or `.nup`; `zkit build` does it by itself when they sit in the original's folder or one above it |
| `zkit gate` | what to run before you stop |

`zkit --help` lists everything, and `zkit doctor` checks your setup and says how to fix what's missing.

## Remove

`uv tool uninstall zkit`, remove the zkit plugin from your agent, and delete `~/.config/zkit`, `~/.cache/zkit`
and `~/.local/state/zkit`.

More: [how zkit works](docs/architecture.md), [the project file](docs/project-file.md). GPL-3.0.
