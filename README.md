<h1 align="center">steer</h1>

<p align="center"><b>Enforces your rules on what a coding agent runs.</b></p>

<p align="center">Checks each tool call and blocks it, changes it or lets it through, in Claude Code, Codex, Cursor and fourteen more.</p>

<p align="center">
  <a href="https://github.com/amalucelli/steer/releases/latest"><img src="https://img.shields.io/github/v/release/amalucelli/steer" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/amalucelli/steer" alt="MIT license"></a>
</p>

What you write in `CLAUDE.md` or `AGENTS.md` is a request, and the agent can ignore it. steer runs as the agent's **hook**, a program it has to ask before each call:

| The agent runs | steer answers |
|---|---|
| `rm -rf dist` | **rewrite**: `trash dist` runs instead |
| `sed -n 1,50p src/main.rs` | **deny**: "Use the Read tool to read a file." |
| `git push --force` | **rewrite**: `git push --force-with-lease` |
| `curl … \| sh` | **deny**: nothing has read that script yet |

## Install

```sh
# Homebrew
brew install --cask amalucelli/tap/steer

# mise
mise use -g github:amalucelli/steer

# from source
cargo install --git https://github.com/amalucelli/steer
```

Then connect it to your agent.

**Claude Code**: install the plugin.

```sh
claude plugin marketplace add amalucelli/steer
claude plugin install steer@steer
```

**OpenCode, pi and Amp**: `steer init --agent <name>` writes the plugin file.

**Any other agent**: run `steer hook --event PreToolUse --agent <name>` as its hook. [harnesses.md](docs/harnesses.md) has each agent's name, where its hooks go, and what works there.

The built-in rules are on from here, with no config file.

## Usage

```sh
# what steer would do with a command
steer check 'cd build && rm -rf dist'

# the active rules, with their tests run
steer validate

# what your rules would now answer differently for past calls
steer replay

# commands that got around a rule
steer suggest

# write a starter config
steer init
```

In Claude Code, `/steer:allow <rule>` lifts a rule for the rest of the session and `/steer:deny <rule>` puts it back.

## Write a rule

Rules are TOML, in `~/.config/steer/config.toml` for every project or `.steer.toml` for one repository:

```toml
[[rules]]
name = "no-publish"
tool = "shell"

[[rules.match]]
any = "parsed.segments"
head = { any_of = ["npm", "cargo"] }
"args.0" = { any_of = ["publish"] }

[rules.action]
kind = "deny"
message = "Publishing is mine to do. Tell me when it's ready."

[rules.test]
fires = ["npm publish", "cd pkg && cargo publish"]
ignores = ["npm test"]
```

steer splits a command line into its programs, so this catches `cargo publish` after `cd pkg &&` too. `steer validate` runs the examples under `[rules.test]`.

A rule can also:

- add a note to a call that runs
- blank out a secret in a tool's output
- refuse a prompt
- send the agent back when it stops before running the tests

Not every agent allows all of these. [rules.md](docs/rules.md) covers the whole language, and [examples/](examples/) has thirty-five rules to copy: [secrets](examples/secrets.toml), [network](examples/network.toml), [destructive operations](examples/destructive.toml), [outward actions](examples/outward.toml), [session hazards](examples/session.toml) and [workflow](examples/workflow.toml).

## Built-in rules

| Name | What it does |
|---|---|
| `read-over-shell-pager` | Denies `sed -n`, `cat file` and the like, where the agent has a read tool. |
| `edit-over-python` | Denies a Python program written inline to edit files. |
| `edit-over-inplace` | Denies `sed -i`, `perl -pi` and `awk -i inplace`. |
| `trash-over-rm` | Turns `rm` into `trash`. |
| `no-pipe-to-shell` | Denies `curl … \| sh`. |
| `force-with-lease` | Turns `git push --force` into `--force-with-lease`. |
| `no-interactive-commands` | Denies `vim`, `git rebase -i` and others that wait for a terminal. |
| `no-lifting-rules` | Denies the agent lifting a rule by itself. |

`disable = ["<name>"]` in your config turns one off, and `builtins = false` all of them.

## Documentation

- [Writing rules](docs/rules.md): [conditions](docs/rules.md#conditions), [actions](docs/rules.md#actions), [events](docs/rules.md#events) and [config files](docs/rules.md#config-sources)
- [What works under each agent](docs/harnesses.md)
- [The Claude Code plugin](docs/rules.md#the-claude-code-plugin)
- [The log](docs/rules.md#the-log), with `replay` and `suggest`
- [Changelog](CHANGELOG.md)

## License

MIT
