<!-- Generated: steer harnesses --markdown > docs/harnesses.md -->

# What works where

Denying a call works under every harness. The rest depends on what each one lets a hook do.

- **rewrite**: the call runs with an edited command.
- **context**: the call runs, and the model gets a note before it does.
- **skill**: rules see the commands a skill runs while it loads.
- **redact**: the model gets a tool's output with parts blanked out.
- **stop**: the agent is sent back to work when it tries to stop.
- **prompt**: a prompt is refused before the model reads it.
- **grants**: you lift a rule for the session.

`weaker` works in the lesser form named. `not yet` means the harness documents a way and steer does
not use it. `unknown` means its documentation does not say, and steer treats it as a no.

`skill`, `redact`, `stop`, `prompt` and `grants` have been tried only in Claude Code, and `redact`,
`stop` and `prompt` in pi too. For every other harness, a `yes` or `weaker` there comes from its
documentation. Try one before you rely on it, `redact` above all, since a harness that ignores the answer shows the model the secret and says
nothing: have the agent print a made-up token, and ask it what it read.

A rule that needs something a harness lacks is dropped there, and `steer validate` says which and
why. `steer harnesses --agent <name>` prints one row on its own.

| `--agent` | rewrite | context | skill | redact | stop | prompt | grants |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `claude` | yes | yes | yes | yes | yes | yes | yes |
| `codex` | weaker: deny carrying the command | yes | no | weaker: output comes back as plain text | yes | yes | no |
| `qwen` | yes | yes | no | yes | unknown | unknown | not yet |
| `continue` | yes | yes | no | not yet | unknown | unknown | no |
| `junie` | yes | yes | no | yes | no | unknown | no |
| `gemini` | yes | no | no | weaker: output comes back as plain text | yes | yes | no |
| `cursor` | yes | no | no | not yet | yes | yes | no |
| `copilot` | yes | no | no | yes | yes | no | no |
| `crush` | yes | yes | no | not yet | no | no | no |
| `cline` | weaker: deny carrying the command | yes | unknown | unknown | unknown | unknown | unknown |
| `goose` | weaker: deny carrying the command | no | no | no | not yet | no | no |
| `windsurf` | weaker: deny carrying the command | no | no | unknown | not yet | unknown | no |
| `antigravity` | weaker: deny carrying the command | no | no | yes | yes | not yet | no |
| `grok` | yes | yes | no | unknown | unknown | not yet | no |
| `opencode` | yes | no | no | not yet | unknown | no | no |
| `pi` | yes | no | no | yes | yes | yes | no |
| `amp` | yes | no | no | not yet | not yet | no | no |

## Registration

| `--agent` | Registered in |
| --- | --- |
| `claude` | the steer plugin, or `~/.claude/settings.json` |
| `codex` | `~/.codex/hooks.json`, a `[hooks]` table in `~/.codex/config.toml`, or `.codex/hooks.json` |
| `qwen` | its own `settings.json` |
| `continue` | Claude Code's settings files, which it reads itself |
| `junie` | `~/.junie/config.json` |
| `gemini` | its own `settings.json`, under `BeforeTool`, `AfterTool`, `BeforeAgent` and `AfterAgent` |
| `cursor` | `.cursor/hooks.json`, also for the Grok Build desktop app |
| `copilot` | `~/.copilot/hooks/`, under the camelCase event names |
| `crush` | `crush.json` |
| `cline` | `.clinerules/hooks/PreToolUse`, an executable rather than a config entry |
| `goose` | its own hooks config |
| `windsurf` | its own hooks config, one entry per action |
| `antigravity` | `.agents/hooks.json` or `~/.gemini/config/hooks.json` |
| `grok` | `~/.grok/hooks/*.json` or `.grok/hooks/*.json` |
| `opencode` | `.opencode/plugins/steer.js`, written by `steer init` |
| `pi` | `.pi/extensions/steer.ts`, written by `steer init` |
| `amp` | `.amp/plugins/steer.js`, written by `steer init` |
