"""Tests for Gemini / Antigravity plugin, hook, setup, install, and doctor integration."""

import support  # noqa: F401
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_bridge

REPO = Path(__file__).resolve().parents[1]


class GeminiIntegrationTests(unittest.TestCase):
    setUp = test_bridge.BridgeTests.setUp
    write_native = test_bridge.BridgeTests.write_native

    def test_gemini_plugin_bundle_files(self):
        base = REPO / ".gemini-plugin"
        manifest = json.loads((base / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "zkit")
        self.assertTrue(manifest.get("description"))
        mcp = json.loads((base / "mcp_config.json").read_text(encoding="utf-8"))
        self.assertEqual(mcp["mcpServers"]["zkit"], {"command": "zkit", "args": ["serve"]})
        hooks = json.loads((base / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("hook session-start --client gemini", json.dumps(hooks["zkit"]["SessionStart"]))
        worker = (base / "agents" / "zkit-worker.md").read_text(encoding="utf-8")
        head = worker.split("---")[1]
        self.assertIn("name: zkit-worker", head)
        self.assertIn("subagent: true", head)
        self.assertIn("mainAgent: false", head)
        self.assertIn("tools: [read_file, edit_file, write_file, run_command, manage_task]", head)
        for rule in ("zkit contract decomp", "byte-identical", "evidence", "relocation", "zkit try --unit",
                     "--include", "zkit probe", "NOTES.md"):
            self.assertIn(rule, worker)
        rules_md = (base / "rules" / "AGENTS.md").read_text(encoding="utf-8")
        self.assertFalse(rules_md.startswith("---"))
        self.assertIn("zkit brief", rules_md)
        self.assertIn("zkit-worker", rules_md)

    def test_gemini_session_start_hook_reads_stdin_cwd_and_outputs_inject_steps(self):
        from zkit import cli
        from zkit.onboard import register

        register(self.manifest)
        outside = Path(self.temp.name) / "plugin-dir"
        outside.mkdir()
        hook_stdin = json.dumps({
            "conversationId": "conv-123",
            "workspacePaths": [str(self.decomp)],
            "cwd": str(self.decomp),
            "hookEventName": "SessionStart",
        })
        orig_cwd = Path.cwd()
        orig_stdin = sys.stdin
        out = io.StringIO()
        try:
            os.chdir(outside)
            sys.stdin = io.StringIO(hook_stdin)
            sys.stdin.isatty = lambda: False
            with mock.patch("select.select", return_value=([sys.stdin], [], [])), contextlib.redirect_stdout(out):
                code = cli.main(["hook", "session-start", "--client", "gemini"])
        finally:
            os.chdir(orig_cwd)
            sys.stdin = orig_stdin
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertIn("injectSteps", payload)
        msg = payload["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("zkit brief", msg)

    def test_gemini_session_start_hook_outside_repo_returns_empty_json(self):
        from zkit import cli

        outside = Path(self.temp.name) / "not-a-project"
        outside.mkdir()
        hook_stdin = json.dumps({
            "conversationId": "conv-456",
            "workspacePaths": [str(outside)],
            "cwd": str(outside),
            "hookEventName": "SessionStart",
        })
        orig_cwd = Path.cwd()
        orig_stdin = sys.stdin
        out = io.StringIO()
        try:
            os.chdir(outside)
            sys.stdin = io.StringIO(hook_stdin)
            sys.stdin.isatty = lambda: False
            with mock.patch("select.select", return_value=([sys.stdin], [], [])), contextlib.redirect_stdout(out):
                code = cli.main(["hook", "session-start", "--client", "gemini"])
        finally:
            os.chdir(orig_cwd)
            sys.stdin = orig_stdin
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue()), {})

    def test_install_gemini_plugin_and_doctor_detection(self):
        from zkit.health import _gemini_plugin, installation
        from zkit.install import SKILLS, install_gemini_plugin

        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {"GEMINI_CONFIG_DIR": temp}):
            self.assertEqual(_gemini_plugin()[0], False)
            steps = install_gemini_plugin(source=REPO)
            self.assertTrue(any("installed:" in s for s in steps), steps)
            plugin_dir = Path(temp) / "plugins" / "zkit"
            for rel in ("plugin.json", "mcp_config.json", "hooks.json", "agents/zkit-worker.md", "rules/AGENTS.md"):
                self.assertTrue((plugin_dir / rel).is_file(), rel)
            for skill in SKILLS:
                self.assertTrue((plugin_dir / "skills" / skill / "SKILL.md").is_file(), skill)

            ok, detail = _gemini_plugin()
            self.assertTrue(ok, detail)
            inv = installation()
            self.assertEqual(len(inv["plugin_caches"]["gemini"]), 1)
            self.assertTrue(inv["plugin_caches"]["gemini"][0]["current"])

            # Detect stale file
            (plugin_dir / "hooks.json").write_text("{}", encoding="utf-8")
            inv = installation()
            self.assertFalse(inv["plugin_caches"]["gemini"][0]["current"])
            self.assertIn("hooks.json", inv["plugin_caches"]["gemini"][0]["different_files"])

            # Respect disabled flag in config.json
            (Path(temp) / "config.json").write_text(json.dumps({"plugins": {"zkit": {"enabled": False}}}),
                                                    encoding="utf-8")
            self.assertFalse(_gemini_plugin()[0])

    def test_install_gemini_per_repo_write(self):
        from zkit.install import install

        repo = Path(self.temp.name) / "ws-repo"
        repo.mkdir()
        text = install(self.project, "gemini", repo)
        self.assertIn("updated:", text)
        plugin_dir = repo / ".agents" / "plugins" / "zkit"
        self.assertTrue((plugin_dir / "plugin.json").is_file())
        mcp = json.loads((plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
        self.assertEqual(mcp["mcpServers"]["zkit"]["args"], ["--project", str(self.manifest), "serve"])
        hooks = json.loads((plugin_dir / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("hook session-start --client gemini", json.dumps(hooks))
        self.assertTrue((plugin_dir / "agents" / "zkit-worker.md").is_file())
        self.assertTrue((plugin_dir / "rules" / "AGENTS.md").is_file())
        self.assertTrue((plugin_dir / "skills" / "zkit-resume" / "SKILL.md").is_file())

    def test_gemini_conversation_identity_matches_hook_and_cli(self):
        from zkit import activity, cli, session
        from zkit.onboard import register

        register(self.manifest)
        cid = "b4b4d81c-8da9-41d1-b2b0-78be23ecab14"
        hook_stdin = json.dumps({
            "conversationId": cid,
            "workspacePaths": [str(self.decomp)],
            "cwd": str(self.decomp),
            "hookEventName": "SessionStart",
        })
        orig_stdin = sys.stdin
        out = io.StringIO()
        try:
            sys.stdin = io.StringIO(hook_stdin)
            sys.stdin.isatty = lambda: False
            env = {k: v for k, v in os.environ.items() if k not in ("ZKIT_AGENT", "ANTIGRAVITY_CONVERSATION_ID")}
            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch("select.select", return_value=([sys.stdin], [], [])), \
                 contextlib.redirect_stdout(out):
                code = cli.main(["hook", "session-start"])
        finally:
            sys.stdin = orig_stdin
        self.assertEqual(code, 0)
        self.assertIn("injectSteps", json.loads(out.getvalue()))
        with mock.patch.dict(os.environ, {"ANTIGRAVITY_CONVERSATION_ID": cid}, clear=False):
            os.environ.pop("ZKIT_AGENT", None)
            self.assertEqual(activity.agent_identity(), "gemini:b4b4d81c")
            start = session.session_start(self.project)
            self.assertIsNotNone(start)
            self.assertEqual(start["agent"], "gemini:b4b4d81c")

    def test_connect_agents_installs_and_refreshes_gemini(self):
        from zkit.onboard import connect_agents

        with tempfile.TemporaryDirectory() as temp, \
             mock.patch.dict(os.environ, {"GEMINI_CONFIG_DIR": temp}), \
             mock.patch("zkit.health._claude_plugin", return_value=(True, "enabled")), \
             mock.patch("zkit.health._codex_plugin", return_value=(True, "enabled")), \
             mock.patch("shutil.which", side_effect=lambda name: None if name in ("claude", "codex") else "/bin/agy"):
            dry = "\n".join(connect_agents(dry_run=True, refresh=False, source=str(REPO)))
            self.assertIn("would install: Gemini/Antigravity plugin", dry)
            self.assertFalse((Path(temp) / "plugins" / "zkit").exists())

            real = "\n".join(connect_agents(dry_run=False, refresh=False, source=str(REPO)))
            self.assertIn("installed: Gemini/Antigravity plugin", real)
            self.assertTrue((Path(temp) / "plugins" / "zkit" / "plugin.json").is_file())

            again = "\n".join(connect_agents(dry_run=False, refresh=False, source=str(REPO)))
            self.assertIn("gemini: plugin already set up", again)


if __name__ == "__main__":
    unittest.main()
