// The hook boundary: payload in on stdin, the harness's own response back out
// on whichever channel it reads — stdout for all but Windsurf, which takes the
// exit code with the reason on stderr. What a payload looks like and what a
// decision reads as belong to the descriptor in `harness`; this file owns the
// sequence between them.
//
// Nothing here is allowed to block a tool call it did not mean to block. Every
// failure path — unreadable stdin, malformed JSON, a broken config, a panic
// caught upstream — exits 0 with a `systemMessage`, because a hook that hard
// fails takes out every Bash call in every session including the ones needed to
// debug it.
//
// The breakage envelope writes `systemMessage` at the top level and nested
// inside `hookSpecificOutput`: it runs before the harness is known, and
// harnesses document opposite placements.

use crate::harness::{self, Answer, Harness};
use crate::rules::{self, Action, Decision, Moment, Outcome, Rule};
use crate::session::{self, Gate, Session};
use crate::{config, log, Agent, Event};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;

/// The payload fields steer reads under one name whatever the harness.
/// Everything a tool call's decision depends on — the tool, its input, the
/// working directory — is addressed through the descriptor's ingest instead,
/// because the key each arrives under is the harness's choice.
#[derive(Debug, Default, Deserialize)]
pub struct Payload {
    /// Filled in from the ingest, since harnesses spell it differently.
    #[serde(skip)]
    pub session_id: Option<String>,
    /// Undocumented but present for subagent calls; logged when it shows up.
    #[serde(default)]
    pub agent_type: Option<String>,
    /// Which subagent made the call, where `agent_type` only says what kind.
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    command_name: String,
    #[serde(default)]
    command_args: String,
}

/// The commands the Claude Code plugin ships to lift a rule and to put it back,
/// as the payload names them.
const ALLOW: &str = "steer:allow";
const DENY: &str = "steer:deny";

/// How a subagent's report opens. It arrives as a prompt nobody typed, and
/// refusing one loses the report with no one there to rephrase it.
const REPORT: &str = "<task-notification>";

/// The exit code is the decision on Windsurf and ignored everywhere else, so a
/// failure path exits 0: a harness that reads the code has no way to tell a
/// deny from steer falling over.
pub fn run(event: Event, agent: Option<Agent>) -> i32 {
    let answer = match decide(event, agent) {
        Ok(answer) => answer,
        Err(err) => {
            let message = format!("steer: {err:#}");
            println!("{}", breakage(event, &message));
            // Also on stderr: the envelope above is a guess, and a harness that
            // reads only the exit code and stderr would otherwise learn nothing
            // about a steer that fell over.
            eprintln!("{message}");
            return 0;
        }
    };
    if let Some(stdout) = answer.stdout {
        println!("{stdout}");
    }
    if let Some(stderr) = answer.stderr {
        eprintln!("{stderr}");
    }
    answer.code
}

pub fn breakage(event: Event, message: &str) -> String {
    json!({
        "systemMessage": message,
        "hookSpecificOutput": {
            "hookEventName": event.as_str(),
            "systemMessage": message,
        }
    })
    .to_string()
}

/// One hook call, with everything the events have in common already settled.
struct Call {
    event: Event,
    harness: &'static Harness,
    raw: Value,
    payload: Payload,
    session: Option<Session>,
    /// The session's working directory, and the only thing that can say where
    /// the workspace is; a rule that needs it declines when it is missing.
    workspace: Option<PathBuf>,
    /// Rules this harness can't run. A redact rule among them still says what
    /// counts as a secret, and the log is steer's own to keep clean.
    dropped: Vec<Rule>,
}

fn decide(event: Event, flag: Option<Agent>) -> Result<Answer> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .context("reading the hook payload from stdin")?;
    let raw: Value = serde_json::from_str(&text).context("parsing the hook payload")?;
    // A harness spelling one of these with an unexpected type costs what the
    // field is for rather than the decision.
    let mut payload = Payload::deserialize(&raw).unwrap_or_default();
    let agent = flag.with_context(|| {
        format!(
            "no harness named; register the hook with --agent {}",
            harness::names()
        )
    })?;
    let harness = harness::of(agent);
    if !harness.capabilities.answers(event) {
        return Ok(Answer::silent());
    }
    payload.session_id = harness.ingest.session_id(&raw);
    let workspace = harness.ingest.workspace(&raw);

    // Config discovery is a different question from where the workspace is, and
    // falls back to the process cwd.
    let config_cwd = match &workspace {
        Some(cwd) => cwd.clone(),
        None => std::env::current_dir()?,
    };
    let ruleset = config::load(&config_cwd, config::Origin::Stack)?;
    // Before the filters below, which would hide a dead rule behind a gate that
    // was never the reason it stopped firing. `validate` exits 1 on the same
    // finding; here it can only be said.
    let note = dead_gates(&ruleset);
    let (mut ruleset, dropped): (Vec<_>, Vec<_>) = ruleset
        .into_iter()
        .partition(|rule| rule.spec.dropped_for(agent).is_none());

    let call = Call {
        event,
        harness,
        session: payload.session_id.as_deref().and_then(Session::open),
        workspace,
        payload,
        raw,
        dropped,
    };

    Ok(match event {
        Event::UserPromptExpansion => call.grant(&ruleset),
        Event::UserPromptSubmit => call.prompt(ruleset, note.as_deref()),
        Event::Stop => call.stop(ruleset, note.as_deref()),
        Event::PreToolUse => call.tool(ruleset, Moment::PreTool, note.as_deref()),
        Event::PreSkillShellCommand => call.tool(ruleset, Moment::Skill, note.as_deref()),
        Event::PostToolUse => call.tool(ruleset, Moment::PostTool, note.as_deref()),
        Event::PostToolUseFailure => {
            // A check that found something still ran. Nothing else is asked here.
            ruleset.retain(|rule| rule.spec.hears(Moment::Stop));
            call.tool(ruleset, Moment::PostTool, note.as_deref())
        }
    })
}

impl Call {
    fn agent(&self) -> Agent {
        self.harness.agent
    }

    fn entry(&self, tool_name: &str, tool_input: Option<&Value>, decision: &Decision) -> Value {
        log::entry(
            self.event,
            self.agent(),
            &self.payload,
            self.workspace.as_deref(),
            tool_name,
            tool_input,
            decision,
        )
    }

    /// The answer to an event that carries no tool call. Only a refusal is
    /// logged, and never what was refused.
    fn answer(&self, decision: &Decision, note: Option<&str>) -> Answer {
        if decision.outcome != Outcome::Allow {
            log::write(&self.entry("", None, decision));
        }
        self.harness
            .render(self.event, &Value::Null, decision, note)
    }

    /// The rules the user lifted, then the ones still standing.
    fn lifted(&self, ruleset: Vec<Rule>) -> (Vec<Rule>, Vec<Rule>) {
        let granted = self
            .session
            .as_ref()
            .map(Session::lifted)
            .unwrap_or_default();
        ruleset
            .into_iter()
            .partition(|rule| granted.contains(&rule.spec.name))
    }

    fn tool(mut self, ruleset: Vec<Rule>, moment: Moment, note: Option<&str>) -> Answer {
        let (lifted, ruleset) = self.lifted(ruleset);
        let ingest = &self.harness.ingest;
        let name = ingest.tool_name(&self.raw);
        let tool_name = ingest.canonical(name).unwrap_or(name).to_string();
        let output = match (moment, ingest.output) {
            (Moment::PostTool, Some(pointer)) => self.raw.pointer(pointer).cloned(),
            _ => None,
        };
        // The harness's shape is what a rewrite has to be handed back in, so the
        // input the rules read is a second, canonical copy of it.
        let raw_input = ingest.read(&mut self.raw);
        let tool_input = ingest.normalize(raw_input.clone());
        let mut asked = tool_input.clone();
        if let (Some(output), Some(fields)) = (&output, asked.as_object_mut()) {
            fields.insert("output".into(), json!(rules::strings(output)));
        }

        let workspace = self.workspace.as_deref();
        let evaluate = |rules: &[Rule]| {
            let agent = Some(self.harness.agent);
            rules::evaluate(rules, moment, &tool_name, &asked, workspace, agent)
        };
        let mut decision = evaluate(&ruleset);
        decision.granted = evaluate(&lifted).fired;
        let redacts = ruleset
            .iter()
            .filter(|rule| matches!(rule.spec.action, Action::Redact {}))
            .any(|rule| decision.fired.contains(&rule.spec.name));
        if let (true, Some(output)) = (redacts, &output) {
            decision.updated_output = Some(rules::redact(
                &ruleset, &tool_name, &asked, workspace, output,
            ));
        }

        // Lifting a stop rule silences it and nothing more: what was edited and
        // checked in the meantime still counts once it is put back.
        let loaded = || ruleset.iter().chain(&lifted);

        // A refused call changed nothing.
        if let (Some(session), true) = (&self.session, decision.outcome != Outcome::Deny) {
            let gate = match moment {
                Moment::PreTool => Gate::Armed,
                _ => Gate::Settled,
            };
            for rule in rules::moved(loaded(), moment, &tool_name, &asked, workspace) {
                session.set_gate(rule, gate);
            }
        }

        // An allowed shell call is the other half of a deny: a rule the model
        // worked around is only visible next to the command it ran instead.
        // Allowed calls to other tools stay unlogged, which keeps edit and write
        // payloads — whole file contents — off disk. Asked once, before the call:
        // the same one comes back after it ran.
        let ran = moment == Moment::PreTool && tool_name == "shell";
        if decision.outcome != Outcome::Allow || !decision.granted.is_empty() || ran {
            // The call that printed a credential may well spell it out.
            let logged = (!redacts).then_some(&tool_input);
            let mut entry = self.entry(&tool_name, logged, &decision);
            for rule in loaded().chain(&self.dropped) {
                rule.mask(&mut entry["tool_input"]);
                rule.mask(&mut entry["updated_command"]);
            }
            log::write(&entry);
        }
        self.harness.render(self.event, &raw_input, &decision, note)
    }

    fn prompt(&self, ruleset: Vec<Rule>, note: Option<&str>) -> Answer {
        let prompt = &self.payload.prompt;
        if prompt.starts_with(REPORT) {
            return Answer::silent();
        }
        let (_, ruleset) = self.lifted(ruleset);
        let decision = rules::evaluate(
            &ruleset,
            Moment::Prompt,
            "",
            &json!({ "prompt": prompt }),
            self.workspace.as_deref(),
            Some(self.agent()),
        );
        self.answer(&decision, note)
    }

    /// The `stop` rules still waiting for their check, each said once per round
    /// of edits. That is also what keeps an agent that cannot satisfy one from
    /// being sent back forever, on harnesses with no cap of their own.
    fn stop(&self, ruleset: Vec<Rule>, note: Option<&str>) -> Answer {
        session::sweep();
        let (_, ruleset) = self.lifted(ruleset);
        let mut decision = Decision::default();
        if let Some(session) = &self.session {
            let mut messages = Vec::new();
            for rule in ruleset.iter().filter(|rule| rule.spec.hears(Moment::Stop)) {
                if session.gate(&rule.spec.name) != Some(Gate::Armed) {
                    continue;
                }
                session.set_gate(&rule.spec.name, Gate::Nudged);
                let message = rule.spec.action.message().text(Some(self.agent()));
                messages.push(message.trim().to_string());
                decision.fired.push(rule.spec.name.clone());
            }
            if !decision.fired.is_empty() {
                decision.outcome = Outcome::Deny;
                decision.message = messages.join("\n\n");
            }
        }
        self.answer(&decision, note)
    }

    /// The user lifting a rule for the rest of the session, or putting it back.
    /// Every other command passes untouched.
    ///
    /// A name no rule carries is refused rather than ignored, since a typo would
    /// otherwise come back as the very deny the user just lifted.
    fn grant(&self, ruleset: &[Rule]) -> Answer {
        let command = self.payload.command_name.as_str();
        let lift = match command {
            ALLOW => true,
            DENY => false,
            _ => return Answer::silent(),
        };
        let refuse = |message: String| {
            let decision = Decision {
                outcome: Outcome::Deny,
                message,
                ..Decision::default()
            };
            self.answer(&decision, None)
        };
        let wanted = self.payload.command_args.trim();
        let Some(session) = &self.session else {
            return refuse("steer: this payload names no session to lift a rule in.".into());
        };
        if !ruleset.iter().any(|rule| rule.spec.name == wanted) {
            let lifted = session.lifted();
            let names: Vec<String> = ruleset
                .iter()
                .map(|rule| &rule.spec.name)
                .map(|name| match lifted.contains(name) {
                    true => format!("{name} (lifted)"),
                    false => name.clone(),
                })
                .collect();
            let problem = match wanted {
                "" => "which rule?".to_string(),
                name => format!("no rule is named `{name}`."),
            };
            return refuse(format!(
                "steer: {problem} Use /{command} <rule>, with one of:\n\n  {}",
                names.join("\n  ")
            ));
        }
        session.set_lifted(wanted, lift);
        let said = match lift {
            true => format!(
                "steer: `{wanted}` is lifted for this session. /{DENY} {wanted} puts it back."
            ),
            false => format!("steer: `{wanted}` applies again."),
        };
        self.answer(&Decision::default(), Some(&said))
    }
}

/// One line for however many rules in the stack name a tool or an input field
/// ingest renames. They match nothing and are invisible in the log for the same
/// reason, so the response is the only place left to say it.
///
/// Summary rather than a line per rule: this rides every tool call until the
/// config is fixed, and a near-identical sentence per rule spends the model's
/// context for nothing. `validate` is where the file and line of each one lives.
fn dead_gates(ruleset: &[Rule]) -> Option<String> {
    let dead: Vec<_> = ruleset
        .iter()
        .filter_map(|rule| {
            let (gate, to) = rule.spec.dead_gate()?;
            Some((rule.spec.name.as_str(), gate, to))
        })
        .collect();
    match dead.as_slice() {
        [] => None,
        // One is the case someone is most likely mid-edit on, so it carries the
        // fix instead of sending them elsewhere for a one-word answer.
        [(name, gate, to)] => Some(format!(
            "steer: `{name}` names `{gate}`, which ingest renames to `{to}`, so it never matches."
        )),
        [(name, ..), rest @ ..] => Some(format!(
            "steer: `{name}` and {} more name a tool or a field ingest renames, so they never match. Run `steer validate`.",
            rest.len()
        )),
    }
}
