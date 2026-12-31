# Changelog

## 0.6.1 (2026-12-31)

### Added

- Redact, stop and prompt rules work in pi. Run `steer init --agent pi --force` to replace the extension an older steer wrote.

## 0.6.0 (2026-12-21)

### Breaking

- The built-in rule `fff-over-grep` is gone, since it needed an MCP server most people don't have. To keep it, copy it from [search.toml](https://github.com/amalucelli/steer/blob/v0.6.0/tests/rules/search.toml) into your config. If you had turned it off, remove it from `disable`: the hook ignores the name, but `steer validate` fails on it.
- A `context` rule runs once, before the call. It used to run after it as well when `PostToolUse` was registered. To have the note after the call instead, add `events = ["post-tool"]` to the rule.
- Under Claude Code, a deny starts with `steer: <rule>: `, so you can tell which rule it was. Anything that compares the whole message needs the prefix.

### Added

- **A plugin for Claude Code**: it registers every hook steer uses, and shows a denied call as one dim line instead of a red error. `ctrl+o` still shows the whole message. See [rules.md](docs/rules.md#the-claude-code-plugin).
- **`/steer:allow <rule>`** lifts a rule for the rest of the session, and Claude retries what it refused. `/steer:deny <rule>` puts it back. Only you can type them, and the new built-in rule `no-lifting-rules` refuses an agent that tries to lift one another way.
- **`redact` rules** blank out what they match in a tool's output before the model reads it, such as a token in a log. steer's own log leaves it out too. See [rules.md](docs/rules.md#redact).
- **`events`** says when a rule is checked: before a call, after it, on a command a skill runs, on a prompt, or when the agent stops. `steer check` names the rules that match a command only after it ran or in a skill. See [rules.md](docs/rules.md#events).
- **Stop rules** send the agent back once when it finishes without a step you want, such as running the tests after an edit. See [rules.md](docs/rules.md#stop-rules).
- **Prompt rules** refuse a prompt before the model reads it, such as one with a live key pasted in.
- The built-in rules `trash-over-rm`, `no-pipe-to-shell`, `force-with-lease` and `no-interactive-commands` also check the commands a skill runs while it loads.
- `steer harnesses` lists what works under each agent. The same table is in [harnesses.md](docs/harnesses.md). Redact, stop and prompt rules have been tried only in Claude Code; for other agents they follow the agent's documentation, so try one before you rely on it.
- Examples: `redact-tokens` and `no-secret-in-prompt` in `examples/secrets.toml`, and `check-rust-before-stop` in `examples/session.toml`.

### Fixed

- Hooks running at the same time no longer mix their lines in the log.

## 0.5.2 (2026-12-10)

### Added

- Grok Build: `--agent grok` for its CLI, and `--agent cursor` for its desktop app.

## 0.5.1 (2026-11-17)

### Changed

- The Homebrew cask clears the macOS quarantine flag in the form newer versions of Homebrew expect.
- The README is rewritten.

## 0.5.0 (2026-09-07)

### Breaking

- `steer hook` needs `--agent <name>`. It used to work out Claude Code or Codex from the payload. Without the flag it lets every call through and says so.
- Rules name tools and fields the same way under every agent: `shell`, `read`, `edit`, `write`, `search`, `find` and `fetch` instead of `Bash`, `Read` and the rest, and `path` instead of `file_path`. `steer validate` names each rule that still uses an old name.

### Added

- **Fourteen more agents**: Qwen Code, Continue, Junie, Gemini CLI, Cursor, Copilot CLI, Crush, Cline, Goose, Windsurf, Antigravity, OpenCode, pi and Amp.
- `steer init --agent <name>` writes the plugin file OpenCode, pi and Amp load, and `--force` replaces one an older steer wrote.
- `requires = ["read"]` limits a rule to the agents that have those tools.
- A message can have a `default` for every agent, and `{read}`, `{edit}`, `{write}`, `{search}` and `{shell}` in it become that agent's own tool names.
- `steer validate` says which agents each rule reaches, and why it skips the others.

### Changed

- `read-over-shell-pager` applies to every agent with a read tool, not only Claude Code.

## 0.4.0 (2026-09-06)

### Added

- **Examples**: rules to copy from, in `examples/`, for secrets, network, destructive operations, publishing and merging, session hazards and workflow.
- Built-in rules `no-pipe-to-shell`, `force-with-lease` and `no-interactive-commands`.
- `--config <path>` on `steer check` and `steer validate` loads that file and nothing else.

## 0.3.0 (2026-09-03)

### Added

- The built-in rule `edit-over-inplace`, for `sed -i`, `perl -pi` and `awk -i inplace`.
- `builtins = false` turns off every built-in rule.
- `steer suggest --apply` records escapes you accept in your config, as `[[amend]]` entries.

### Changed

- `steer suggest` sorts what it finds: already closed, allowed by design, weak, or something to fix.

### Removed

- `steer suggest --strong`.

## 0.2.0 (2026-09-01)

### Added

- **Codex**: steer works out from the payload which agent is calling, or takes `--agent`. A rule can have a message for each, and `agents = ["claude"]` limits it to one. Codex can't take an edited command, so a rewrite there is a deny that gives the model the corrected one.
- **`steer replay`** shows what your current rules would do to the calls in the log.
- **`steer suggest`** finds commands that got around a deny, and ones no rule covers.
- **`[rules.test]`** holds examples for a rule, and `steer validate` runs them.
- `steer validate` prints every rule in effect and where it comes from.
- `steer check` shows the rules that came closest when nothing matched.
- `add_args` in a rewrite adds arguments.

### Changed

- Allowed shell commands are logged too.

## 0.1.0 (2026-08-31)

The first release: a hook for Claude Code that checks each tool call against rules in TOML, and denies it, rewrites it or adds a note. It comes with `fff-over-grep`, `read-over-shell-pager`, `edit-over-python` and `trash-over-rm`, and the commands `hook`, `check`, `validate` and `init`.
