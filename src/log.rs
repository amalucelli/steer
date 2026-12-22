// Append-only JSON-lines record of everything steer acted on, plus every shell
// call it allowed, so a surprising deny can be traced back to the rule that
// produced it without re-running the session.
//
// A write failure is swallowed: losing a log line is not a reason to interfere
// with a tool call.

use crate::hook::Payload;
use crate::rules::Decision;
use crate::{Agent, Event};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Everything steer keeps between calls.
pub fn dir() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var_os("HOME")?)
            .join(".local")
            .join("state"),
    };
    Some(base.join("steer"))
}

pub fn path() -> Option<PathBuf> {
    Some(dir()?.join("steer.jsonl"))
}

/// `tool_input` is absent for what must not reach the disk: a prompt that was
/// refused for holding a credential, and the call whose output was redacted.
pub fn entry(
    event: Event,
    agent: Agent,
    payload: &Payload,
    cwd: Option<&Path>,
    tool_name: &str,
    tool_input: Option<&Value>,
    decision: &Decision,
) -> Value {
    json!({
        "ts_ms": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or_default(),
        "event": event.as_str(),
        "outcome": decision.outcome.as_str(),
        "rules": decision.fired,
        "granted": decision.granted,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "agent_type": payload.agent_type,
        "agent_id": payload.agent_id,
        // The harness; `agent_type` is the subagent profile, a different axis.
        "harness": agent.as_str(),
        "session_id": payload.session_id,
        "cwd": cwd.map(|cwd| cwd.display().to_string()),
        "updated_command": decision.updated_command,
    })
}

pub fn write(entry: &Value) {
    if let Some(path) = path() {
        let _ = append(&path, entry);
    }
}

/// One entry as one line. Hooks for parallel tool calls append to the same file,
/// so the line goes out in a single write: formatting straight into the file
/// writes a piece at a time, and the pieces of two entries interleave.
pub fn append(path: &Path, entry: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(format!("{entry}\n").as_bytes())
}
