// The capability matrix, for a terminal and for the docs.
//
// Both come off the descriptors the hook path answers with, so neither can
// promise something steer does not do.

use super::ink::{row, Ink};
use crate::harness::{self, Harness, Support};
use crate::Agent;
use anyhow::Result;

pub fn harnesses(agent: Option<Agent>, markdown: bool) -> Result<i32> {
    let ink = Ink::new();
    match agent {
        _ if markdown => print!("{}", page()),
        Some(agent) => detail(harness::of(agent), &ink),
        None => table(&ink),
    }
    Ok(0)
}

fn paint(ink: &Ink, support: Support, text: &str) -> String {
    match support {
        Support::Yes => ink.green(text),
        Support::Weaker(_) => ink.yellow(text),
        _ => ink.dim(text),
    }
}

fn names() -> Vec<&'static str> {
    let capabilities = harness::of(Agent::Claude).capabilities.all();
    capabilities.iter().map(|(name, _)| *name).collect()
}

fn table(ink: &Ink) {
    let mut header = format!("{:<13}", "agent");
    for name in names() {
        header.push_str(&format!("{name:<9}"));
    }
    println!("{}", ink.dim(header.trim_end()));
    for harness in harness::all() {
        // Padded before it is painted: an escape has a length and no width.
        let mut line = ink.bold(&format!("{:<13}", harness.agent.as_str()));
        for (_, support) in harness.capabilities.all() {
            line.push_str(&paint(ink, support, &format!("{:<9}", support.as_str())));
        }
        println!("{}", line.trim_end());
    }
}

fn detail(harness: &Harness, ink: &Ink) {
    row(ink, "agent", &ink.bold(harness.agent.as_str()));
    row(ink, "register", harness.registration);
    for (name, support) in harness.capabilities.all() {
        row(ink, name, &paint(ink, support, &cell(support)));
    }
}

fn cell(support: Support) -> String {
    match support {
        Support::Weaker(how) => format!("weaker: {how}"),
        other => other.as_str().to_string(),
    }
}

fn page() -> String {
    let names = names();
    let mut out = format!(
        "{INTRO}| `--agent` | {} |\n| --- |{}\n",
        names.join(" | "),
        " --- |".repeat(names.len())
    );
    for harness in harness::all() {
        let cells = harness.capabilities.all().map(|(_, support)| cell(support));
        out.push_str(&format!(
            "| `{}` | {} |\n",
            harness.agent.as_str(),
            cells.join(" | ")
        ));
    }
    out.push_str("\n## Registration\n\n| `--agent` | Registered in |\n| --- | --- |\n");
    for harness in harness::all() {
        out.push_str(&format!(
            "| `{}` | {} |\n",
            harness.agent.as_str(),
            harness.registration
        ));
    }
    out
}

const INTRO: &str = "<!-- Generated: steer harnesses --markdown > docs/harnesses.md -->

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

";
