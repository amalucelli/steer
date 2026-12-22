// What one hook call has to tell a later one in the same session.
//
// Every call is its own process, so a `stop` rule that was armed by an edit and
// a grant the user typed both have to outlive it. They go to a small file per
// session rather than to the log, which is too big to read back on every call.
//
// Append-only for the reason the log is: hooks for parallel calls write at the
// same time, and the last line about a rule is the one that counts.
//
// This keeps an agent from drifting, not a hostile one out. A model with a shell
// can write to this file like any other: the built-in `no-lifting-rules` refuses
// the plain ways to, by this directory's name.

use crate::log;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

const KEPT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Gate {
    Armed,
    Settled,
    /// The agent was told once. It stays quiet until the rule is armed again.
    Nudged,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Note {
    Gate { rule: String, gate: Gate },
    Grant { rule: String, lifted: bool },
}

pub struct Session {
    path: PathBuf,
}

fn dir() -> Option<PathBuf> {
    Some(log::dir()?.join("sessions"))
}

impl Session {
    /// `None` for an id that is not a plain name: it becomes a file name, and it
    /// came in on a payload.
    pub fn open(id: &str) -> Option<Session> {
        let plain = !id.is_empty()
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !plain {
            return None;
        }
        Some(Session {
            path: dir()?.join(format!("{id}.jsonl")),
        })
    }

    fn notes(&self) -> Vec<Note> {
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// A failed write is swallowed, as it is for the log.
    fn write(&self, note: Note) {
        let _ = log::append(&self.path, &serde_json::json!(note));
    }

    pub fn gate(&self, rule: &str) -> Option<Gate> {
        self.notes().into_iter().rev().find_map(|note| match note {
            Note::Gate { rule: name, gate } if name == rule => Some(gate),
            _ => None,
        })
    }

    pub fn set_gate(&self, rule: &str, gate: Gate) {
        if self.gate(rule) != Some(gate) {
            self.write(Note::Gate {
                rule: rule.into(),
                gate,
            });
        }
    }

    pub fn set_lifted(&self, rule: &str, lifted: bool) {
        self.write(Note::Grant {
            rule: rule.into(),
            lifted,
        });
    }

    /// The rules the user lifted and has not put back.
    pub fn lifted(&self) -> HashSet<String> {
        let mut rules = HashSet::new();
        for note in self.notes() {
            match note {
                Note::Grant { rule, lifted: true } => rules.insert(rule),
                Note::Grant { rule, .. } => rules.remove(&rule),
                Note::Gate { .. } => continue,
            };
        }
        rules
    }
}

/// Drops the files of sessions nobody has touched in a week.
pub fn sweep() {
    let Some(files) = dir().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return;
    };
    for file in files.flatten() {
        let stale = file
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > KEPT));
        if stale {
            let _ = std::fs::remove_file(file.path());
        }
    }
}
