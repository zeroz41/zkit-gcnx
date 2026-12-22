"""Client configuration without the plugin. Prints by default; --write REPO edits that repo's files.

Everything calls `zkit` from PATH (installed with `uv tool install`), so the same text works on
Linux, macOS and Windows. The plugin (README) is the easier route and also brings the skills.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from .project import Project

COMMAND = "zkit"
SKILLS = ["zkit-resume", "zkit-recover-function", "zkit-fold-units", "zkit-clean-source", "zkit-port-system",
          "zkit-start-project", "zkit-finish"]


AGENTS = ["zkit-worker"]
# Claude Code compacts a session when its context reaches this size instead of near the model's window. Every turn
# re-reads the whole context, so a long session that runs toward a 1M window costs several times one compacted here,
# and 200k keeps each request below the long-context price boundary. Users who chose a value keep it.
AUTO_COMPACT_WINDOW = 200000


def compact_window_set(root: Path | None = None) -> str | None:
    """Where an auto-compact window is already chosen: the user's settings, or the repository's."""
    places = [Path.home() / ".claude" / "settings.json"]
    if root is not None:
        places += [root / ".claude" / "settings.json", root / ".claude" / "settings.local.json"]
    for path in places:
        try:
            if "autoCompactWindow" in json.loads(path.read_text(encoding="utf-8")):
                return str(path)
        except (OSError, ValueError):
            continue
    return None


def compact_window(root: Path, changed: list[str]) -> None:
    """Set the auto-compact window in the repository's local Claude settings, unless one is chosen already."""
    if compact_window_set(root):
        return
    path = root / ".claude" / "settings.local.json"
    path.parent.mkdir(exist_ok=True)
    data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    data["autoCompactWindow"] = AUTO_COMPACT_WINDOW
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    changed.append(f"{path} (autoCompactWindow {AUTO_COMPACT_WINDOW})")


def skills_source(kind: str = "skills") -> Path | None:
    """The skills (or agents) folder of a source checkout (an editable install); a wheel install has none."""
    folder = Path(__file__).resolve().parents[2] / kind
    return folder if folder.is_dir() else None


def _server(project: Project) -> dict:
    return {"command": COMMAND, "args": ["--project", str(project.path), "serve"]}


def _hook(project: Project, event: str, timeout: int) -> dict:
    return {"type": "command", "timeout": timeout,
            "command": f'{COMMAND} --project "{project.path}" hook {event}'}


def _copy_skills(target: Path, changed: list[str]) -> None:
    source = skills_source()
    if source is None:
        changed.append("(skills not copied: install the plugin for them, or clone the repo and rerun)")
        return
    target.mkdir(parents=True, exist_ok=True)
    for name in SKILLS:
        destination = target / name
        if destination.exists() or destination.is_symlink():
            continue
        try:
            destination.symlink_to(source / name, target_is_directory=True)
        except OSError:  # Windows without developer mode cannot create symlinks
            shutil.copytree(source / name, destination)
        changed.append(str(destination))


def _copy_agents(target: Path, changed: list[str], source: Path | None = None) -> None:
    source = source or skills_source("agents")
    if source is None or not source.is_dir():
        return
    target.mkdir(parents=True, exist_ok=True)
    for name in AGENTS:
        src = source / f"{name}.md"
        if not src.is_file():
            continue
        destination = target / f"{name}.md"
        if destination.exists() or destination.is_symlink():
            continue
        try:
            destination.symlink_to(src)
        except OSError:
            shutil.copy2(src, destination)
        changed.append(str(destination))


def _stage_gemini_plugin(checkout: Path, dest: Path) -> None:
    """Assemble an Antigravity / Gemini native plugin directory from a zkit checkout."""
    src_gemini = checkout / ".gemini-plugin"
    src_skills = checkout / "skills"
    if not (src_gemini / "plugin.json").is_file() or not src_skills.is_dir():
        raise ValueError(f"{checkout} does not contain .gemini-plugin/plugin.json and skills/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{dest.name}.", dir=dest.parent))
    try:
        for name in ("plugin.json", "mcp_config.json", "hooks.json"):
            src = src_gemini / name
            if src.is_file():
                shutil.copy2(src, stage / name)
        if (src_gemini / "agents").is_dir():
            shutil.copytree(src_gemini / "agents", stage / "agents")
        if (src_gemini / "rules").is_dir():
            shutil.copytree(src_gemini / "rules", stage / "rules")
        shutil.copytree(src_skills, stage / "skills")
        stage.chmod(0o755)
        if dest.is_symlink() or dest.is_file():
            dest.unlink()
        elif dest.is_dir():
            shutil.rmtree(dest)
        stage.rename(dest)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise


def install_gemini_plugin(source: Path | str | None = None, target: Path | None = None,
                          dry_run: bool = False) -> list[str]:
    """Install or refresh the global Antigravity / Gemini plugin at ~/.gemini/config/plugins/zkit."""
    from . import REPOSITORY
    from .health import _gemini_config_dir

    dest = (target or (_gemini_config_dir() / "plugins" / "zkit")).expanduser()
    local: Path | None = None
    if source:
        candidate = Path(source).expanduser()
        if candidate.is_dir():
            local = candidate.resolve()
    if local is None:
        found = skills_source()
        if found is not None and (found.parent / ".gemini-plugin" / "plugin.json").is_file():
            local = found.parent
    if local is not None:
        if dry_run:
            return [f"would install: Gemini/Antigravity plugin from {local} to {dest}"]
        _stage_gemini_plugin(local, dest)
        return [f"installed: Gemini/Antigravity plugin to {dest}"]
    origin = str(source or REPOSITORY)
    url = origin if ("://" in origin or origin.startswith("git@")) else f"https://github.com/{origin}.git"
    if dry_run:
        return [f"would install: Gemini/Antigravity plugin from {url} to {dest}"]
    with tempfile.TemporaryDirectory(prefix="zkit-gemini-") as tmp:
        clone = Path(tmp) / "repo"
        result = subprocess.run(["git", "clone", "--depth", "1", url, str(clone)],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        if result.returncode != 0:
            return [f"FAILED: git clone {url}\n  {(result.stderr or result.stdout).strip()[:300]}"]
        _stage_gemini_plugin(clone, dest)
    return [f"installed: Gemini/Antigravity plugin to {dest}"]


def install(project: Project, client: str, write: Path | None) -> str:
    if client == "claude":
        mcp = {"mcpServers": {"zkit": _server(project)}}
        hook = {"hooks": {"SessionStart": [{"matcher": "startup|resume|clear|compact",
                                            "hooks": [_hook(project, "session-start", 30)]}],
                          "SubagentStart": [{"hooks": [_hook(project, "subagent-start", 15)]}]}}
        if not write:
            return "\n".join([
                "# Easiest: the plugin (MCP server, session brief and skills together):",
                "#   claude plugin marketplace add <zkit repo or folder>",
                "#   claude plugin install zkit@zkit",
                "# Or per repository. .mcp.json:",
                json.dumps(mcp, indent=2),
                "# .claude/settings.local.json (merge into existing \"hooks\"):",
                json.dumps(hook, indent=2),
                "# or let zkit write both: zkit install claude --write <repo>"])
        root = write.resolve(strict=True)
        changed: list[str] = []
        path = root / ".mcp.json"
        data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        data.setdefault("mcpServers", {})["zkit"] = _server(project)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        changed.append(str(path))
        path = root / ".claude" / "settings.local.json"
        path.parent.mkdir(exist_ok=True)
        data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        for event, ours in hook["hooks"].items():
            hooks = data.setdefault("hooks", {}).setdefault(event, [])
            hooks[:] = [h for h in hooks if "zkit" not in json.dumps(h)] + ours
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        changed.append(str(path))
        compact_window(root, changed)
        _copy_skills(root / ".claude" / "skills", changed)
        _copy_agents(root / ".claude" / "agents", changed)
        return "updated:\n  " + "\n  ".join(changed) + "\nrestart Claude Code in that repo; `/mcp` lists zkit"
    if client == "codex":
        toml = (f'[mcp_servers.zkit]\ncommand = "{COMMAND}"\n'
                f'args = ["--project", {json.dumps(str(project.path))}, "serve"]\n'
                'startup_timeout_sec = 20\ntool_timeout_sec = 120\n')
        if not write:
            return ("# ~/.codex/config.toml (or <repo>/.codex/config.toml):\n" + toml +
                    "# Prefer the Codex plugin (README), which also brings the skills and the session-start hook.")
        root = write.resolve(strict=True)
        path = root / ".codex" / "config.toml"
        path.parent.mkdir(exist_ok=True)
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        if "[mcp_servers.zkit]" not in text:
            path.write_text(text + ("\n" if text else "") + toml, encoding="utf-8")
        changed = [str(path)]
        _copy_skills(root / ".agents" / "skills", changed)
        return "updated:\n  " + "\n  ".join(changed)
    if client == "gemini":
        from . import __version__
        mcp = {"mcpServers": {"zkit": _server(project)}}
        hook = {"zkit": {"SessionStart": [{"type": "command", "timeout": 30,
                                           "command": f'{COMMAND} --project "{project.path}" hook session-start --client gemini'}]}}
        if not write:
            return "\n".join([
                "# Easiest: the global Antigravity / Gemini plugin (~/.gemini/config/plugins/zkit):",
                "#   zkit setup --refresh-agents",
                "# (The global hook picks each workspace's project; global MCP serves `zkit use <manifest>`.)",
                "# Or per repository (<repo>/.agents/plugins/zkit/) to pin this project's MCP server.",
                "# mcp_config.json:",
                json.dumps(mcp, indent=2),
                "# hooks.json:",
                json.dumps(hook, indent=2),
                "# or let zkit write the workspace plugin: zkit install gemini --write <repo>"])
        root = write.resolve(strict=True)
        plugin_dir = root / ".agents" / "plugins" / "zkit"
        plugin_dir.mkdir(parents=True, exist_ok=True)
        changed: list[str] = []
        src_gemini = skills_source(".gemini-plugin")
        manifest_path = plugin_dir / "plugin.json"
        if src_gemini and (src_gemini / "plugin.json").is_file():
            shutil.copy2(src_gemini / "plugin.json", manifest_path)
        else:
            manifest_path.write_text(json.dumps({
                "name": "zkit",
                "displayName": "zkit",
                "version": __version__,
                "description": "GameCube and Switch decomp and port toolkit",
            }, indent=2) + "\n", encoding="utf-8")
        changed.append(str(manifest_path))
        mcp_path = plugin_dir / "mcp_config.json"
        mcp_path.write_text(json.dumps(mcp, indent=2) + "\n", encoding="utf-8")
        changed.append(str(mcp_path))
        hooks_path = plugin_dir / "hooks.json"
        hooks_path.write_text(json.dumps(hook, indent=2) + "\n", encoding="utf-8")
        changed.append(str(hooks_path))
        _copy_skills(plugin_dir / "skills", changed)
        if src_gemini and (src_gemini / "agents").is_dir():
            _copy_agents(plugin_dir / "agents", changed, source=src_gemini / "agents")
        if src_gemini and (src_gemini / "rules").is_dir():
            rules_dst = plugin_dir / "rules"
            rules_dst.mkdir(parents=True, exist_ok=True)
            for src_rule in sorted((src_gemini / "rules").iterdir()):
                if src_rule.is_file():
                    dst_rule = rules_dst / src_rule.name
                    shutil.copy2(src_rule, dst_rule)
                    changed.append(str(dst_rule))
        return "updated:\n  " + "\n  ".join(changed)
    if client == "git-hook":
        scripts = {
            "pre-commit": ("#!/bin/sh\n# zkit: lint the staged change against the repo contract (errors block the "
                           f'commit).\nexec {COMMAND} --project "{project.path}" check --staged\n'),
            "commit-msg": ("#!/bin/sh\n# zkit: one short line, the project's identity, no AI co-author trailer.\n"
                           f'exec {COMMAND} --project "{project.path}" commit-msg "$1"\n'),
        }
        if not write:
            return "\n".join(f"# <repo>/.git/hooks/{name} (git runs it with its own sh, also on Windows):\n{text}"
                             for name, text in scripts.items()) + \
                "# or run: zkit install git-hook --write <repo>   (bypass once with git commit --no-verify)"
        root = write.resolve(strict=True)
        hooks = Path(subprocess.run(["git", "-C", str(root), "rev-parse", "--git-path", "hooks"], capture_output=True,
                                    text=True, encoding="utf-8", check=True).stdout.strip())
        hooks = hooks if hooks.is_absolute() else root / hooks
        installed = []
        for name, text in scripts.items():
            target = hooks / name
            if target.exists() and "zkit" not in target.read_text(encoding="utf-8", errors="replace"):
                raise ValueError(f"{target} already exists and is not ours; merge it by hand")
        hooks.mkdir(parents=True, exist_ok=True)
        for name, text in scripts.items():
            target = hooks / name
            target.write_text(text, encoding="utf-8", newline="\n")
            target.chmod(0o755)
            installed.append(str(target))
        return "installed " + ", ".join(installed)
    source = skills_source()
    where = str(source) if source else "<zkit checkout>/skills"
    return "\n".join(f"copy or link {where}/{name} -> <repo>/.claude/skills/{name}" for name in SKILLS)
