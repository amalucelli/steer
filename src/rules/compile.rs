// A spec with its globs and regexes turned into something that can answer a
// question, plus the checks that reject a rule nobody could read.
//
// Compilation is where a rule is judged as a whole. `deny_unknown_fields`
// catches a typo; what it cannot catch is a rule that parses and means nothing —
// two gates that can disagree, a rewrite that edits nothing, a condition with no
// operator. Those fail here, once, at load.
//
// A `[[rules.match]]` block's conditions are AND'd against a single binding, and
// the blocks are OR'd. That matters for correlation: a block bound with
// `any = "parsed.segments"` asks whether *one* segment satisfies every
// condition, so `cd /repo && grep foo` cannot pass by having one segment supply
// the head and another supply the pipeline position.

use super::document::document;
use super::rewrite::splice;
use super::spec::{Action, MatchBlock, Moment, Outcome, Predicate, RuleSpec};
use crate::harness;
use anyhow::{bail, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::{NoExpand, Regex};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::path::Path;

/// What a redact rule leaves where a match was.
pub const REDACTED: &str = "[redacted]";

/// A rule with its globs and regexes compiled once at load.
pub struct Rule {
    pub spec: RuleSpec,
    pub(super) blocks: Vec<CompiledBlock>,
    until: Vec<CompiledBlock>,
}

pub(super) struct CompiledBlock {
    pub(super) binding: Binding,
    /// The path is kept as written as well as parsed, so a report can name the
    /// condition the way the config spells it.
    pub(super) conditions: Vec<(String, Vec<PathPart>, CompiledPredicate)>,
}

pub(super) enum Binding {
    Root,
    Any(Vec<PathPart>),
    All(Vec<PathPart>),
}

#[derive(Default)]
pub(super) struct CompiledPredicate {
    any_of: Option<Vec<String>>,
    none_of: Option<Vec<String>>,
    glob: Option<GlobSet>,
    none_glob: Option<GlobSet>,
    matches: Option<Regex>,
    is: Option<bool>,
}

pub(super) enum PathPart {
    Key(String),
    Index(usize),
}

fn parse_path(path: &str) -> Vec<PathPart> {
    path.split('.')
        .filter(|p| !p.is_empty())
        .map(|p| match p.parse::<usize>() {
            Ok(n) => PathPart::Index(n),
            Err(_) => PathPart::Key(p.to_string()),
        })
        .collect()
}

pub(super) fn resolve<'a>(value: &'a Value, path: &[PathPart]) -> Option<&'a Value> {
    let mut cur = value;
    for part in path {
        cur = match part {
            PathPart::Key(k) => cur.get(k)?,
            PathPart::Index(i) => cur.get(i)?,
        };
    }
    Some(cur)
}

fn build_globs(patterns: &[String], rule: &str, path: &str) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(
            Glob::new(pattern)
                .with_context(|| format!("rule `{rule}`: bad glob `{pattern}` at `{path}`"))?,
        );
    }
    builder.build().map_err(Into::into)
}

/// A message names a tool by writing a token, and a token renders only where
/// the harness has that tool — so a rule writing one has to require it. Without
/// that, a rule writing `{read}` denies a shell command by recommending one
/// wherever the harness has no read tool, and nothing says so.
///
/// Ordered narrowest first, so a typo in `requires` reports as a typo rather
/// than as the rule it leaves reaching nothing.
fn gates(spec: &RuleSpec) -> Result<()> {
    let name = &spec.name;
    if let Some(tool) = spec
        .requires
        .iter()
        .find(|tool| !harness::TOOLS.contains(&tool.as_str()))
    {
        bail!(
            "rule `{name}`: `requires` names `{tool}`, which is not a tool; the tools are {}",
            harness::TOOLS.join(", ")
        );
    }
    // Two gates on one rule can disagree, and a reader has no way to tell which
    // won.
    if spec.agents.is_some() && spec.action.message().gates() {
        bail!(
            "rule `{name}`: a per-harness message already gates this rule; drop `agents`, or add a `default` message so the table is copy rather than a gate"
        );
    }
    let texts = spec.action.message().texts();
    for tool in harness::TOOLS {
        let token = format!("{{{tool}}}");
        let written = texts.iter().any(|text| text.contains(&token));
        if !written || spec.requires.iter().any(|required| required == tool) {
            continue;
        }
        let Some(without) = harness::all().find(|h| h.vocabulary.name(tool).is_none()) else {
            continue;
        };
        bail!(
            "rule `{name}`: its message writes `{token}` and {} has no {tool} tool; add `requires = [\"{tool}\"]` so the rule does not reach a harness it cannot name one for",
            without.agent.as_str()
        );
    }
    if harness::all().all(|h| spec.dropped_for(h.agent).is_some()) {
        bail!(
            "rule `{name}`: its gates reach no harness at all; `agents`, `requires` and the message table have to leave one standing"
        );
    }
    Ok(())
}

/// `events` against the rest of the rule: a moment the action means nothing at,
/// and a rule whose moments read documents with nothing in common, are both
/// rules that would load and never do what they say.
fn moments(spec: &RuleSpec) -> Result<()> {
    let name = &spec.name;
    if spec.moments().is_empty() {
        bail!("rule `{name}`: `events` is empty, so nothing ever asks it");
    }
    let outcome = spec.action.outcome();
    if let Some(moment) = spec
        .moments()
        .iter()
        .find(|m| !m.takes().contains(&outcome))
    {
        let takes: Vec<&str> = moment.takes().iter().map(Outcome::as_str).collect();
        bail!(
            "rule `{name}`: a {} means nothing at `{}`, which takes {}",
            outcome.as_str(),
            moment.as_str(),
            takes.join(" or ")
        );
    }
    let alone = [Moment::Stop, Moment::Prompt]
        .into_iter()
        .find(|moment| spec.hears(*moment));
    if let Some(moment) = alone {
        let moment = moment.as_str();
        if spec.moments().len() > 1 {
            bail!("rule `{name}`: `{moment}` stands alone in `events`; write the other moments as a rule of their own");
        }
        if spec.tool.is_some() {
            bail!("rule `{name}`: `tool` gates nothing at `{moment}`; match on `tool_name` inside a block instead");
        }
    }
    match (spec.hears(Moment::Stop), spec.until.is_empty()) {
        (true, true) => bail!("rule `{name}`: a `stop` rule needs an [[rules.until]] block, or nothing the model does settles it"),
        (false, false) => bail!("rule `{name}`: [[rules.until]] belongs to a `stop` rule"),
        _ => {}
    }
    if matches!(spec.action, Action::Redact {}) {
        let blind = spec.blocks.iter().any(|block| {
            block.any.is_some()
                || block.all.is_some()
                || block
                    .conditions
                    .get("output")
                    .is_none_or(|predicate| predicate.matches.is_none())
        });
        if blind {
            bail!("rule `{name}`: every block of a redact rule needs `output = {{ matches = \"...\" }}`, since what that matches is what gets blanked out");
        }
    }
    Ok(())
}

fn compile_blocks(name: &str, blocks: &[MatchBlock]) -> Result<Vec<CompiledBlock>> {
    let mut compiled = Vec::with_capacity(blocks.len());
    for block in blocks {
        let binding = match (&block.any, &block.all) {
            (Some(_), Some(_)) => {
                bail!("rule `{name}`: a match block sets both any and all")
            }
            (Some(p), None) => Binding::Any(parse_path(p)),
            (None, Some(p)) => Binding::All(parse_path(p)),
            (None, None) => Binding::Root,
        };
        if block.conditions.is_empty() {
            bail!("rule `{name}`: a match block has no conditions");
        }
        let mut conditions = Vec::with_capacity(block.conditions.len());
        for (path, pred) in &block.conditions {
            if pred == &Predicate::default() {
                bail!("rule `{name}`: condition `{path}` has no operator");
            }
            let predicate = CompiledPredicate {
                any_of: pred.any_of.clone(),
                none_of: pred.none_of.clone(),
                glob: pred
                    .glob
                    .as_ref()
                    .map(|g| build_globs(g, name, path))
                    .transpose()?,
                none_glob: pred
                    .none_glob
                    .as_ref()
                    .map(|g| build_globs(g, name, path))
                    .transpose()?,
                matches: pred
                    .matches
                    .as_ref()
                    .map(|r| {
                        Regex::new(r)
                            .with_context(|| format!("rule `{name}`: bad regex `{r}` at `{path}`"))
                    })
                    .transpose()?,
                is: pred.is,
            };
            conditions.push((path.clone(), parse_path(path), predicate));
        }
        compiled.push(CompiledBlock {
            binding,
            conditions,
        });
    }
    Ok(compiled)
}

impl Rule {
    pub fn compile(spec: RuleSpec) -> Result<Rule> {
        if spec.name.trim().is_empty() {
            bail!("a rule is missing a name");
        }
        if spec.blocks.is_empty() {
            bail!("rule `{}` has no [[rules.match]] block", spec.name);
        }
        moments(&spec)?;
        gates(&spec)?;
        if let Action::Rewrite {
            replace_head,
            drop_args,
            add_args,
            ..
        } = &spec.action
        {
            if replace_head.is_none() && drop_args.is_empty() && add_args.is_empty() {
                bail!(
                    "rule `{}`: a rewrite edits nothing without replace_head, drop_args, or add_args",
                    spec.name
                );
            }
        }
        Ok(Rule {
            blocks: compile_blocks(&spec.name, &spec.blocks)?,
            until: compile_blocks(&spec.name, &spec.until)?,
            spec,
        })
    }

    pub(super) fn block_holds(block: &CompiledBlock, binding: &Value) -> bool {
        block
            .conditions
            .iter()
            .all(|(_, path, pred)| pred.holds(resolve(binding, path)))
    }

    /// Element indices of `parsed.segments` that satisfy a whole block, which
    /// is what a rewrite needs in order to know where to splice.
    pub(super) fn matching_segments(&self, doc: &Value) -> Vec<usize> {
        let mut hits = Vec::new();
        for block in &self.blocks {
            let Binding::Any(path) = &block.binding else {
                continue;
            };
            let Some(Value::Array(items)) = resolve(doc, path) else {
                continue;
            };
            for (i, item) in items.iter().enumerate() {
                if Self::block_holds(block, item) && !hits.contains(&i) {
                    hits.push(i);
                }
            }
        }
        hits.sort_unstable();
        hits
    }

    /// Whether an example trips this rule on its own. An example is a command
    /// line, or the text the rule reads where it reads a tool's output or a
    /// prompt. Only the rule's own predicates are asked; nothing else in the
    /// stack takes part.
    pub fn fires_on(&self, example: &str, cwd: Option<&Path>) -> bool {
        let (tool, input) = if self.spec.hears(Moment::Prompt) {
            ("", json!({ "prompt": example }))
        } else if self.spec.reads_output() {
            let tool = self.spec.tool.as_deref().unwrap_or("shell");
            (tool, json!({ "output": [example] }))
        } else {
            ("shell", json!({ "command": example }))
        };
        let (_, doc) = document(tool, &input, cwd);
        self.matches(&doc)
    }

    /// Blanks out, in every string of `output`, what the matching blocks look
    /// for. Keys, numbers and nesting stay as they were: Claude Code ignores a
    /// replacement whose shape is not the tool's own.
    pub(super) fn redact(&self, doc: &Value, output: &mut Value) {
        blank(
            output,
            &Self::patterns(
                self.blocks
                    .iter()
                    .filter(|block| Self::block_holds(block, doc)),
            ),
        );
    }

    /// Blanks out what a redact rule looks for wherever it turns up, whatever
    /// call the rule is about: a secret is one in the log too.
    pub fn mask(&self, value: &mut Value) {
        if matches!(self.spec.action, Action::Redact {}) {
            blank(value, &Self::patterns(&self.blocks));
        }
    }

    fn patterns<'a>(blocks: impl IntoIterator<Item = &'a CompiledBlock>) -> Vec<&'a Regex> {
        blocks
            .into_iter()
            .flat_map(|block| &block.conditions)
            .filter(|(path, ..)| path == "output")
            .filter_map(|(_, _, predicate)| predicate.matches.as_ref())
            .collect()
    }

    /// What a rewrite would turn a command into, for an example to show next to
    /// it. No PATH gate: the illustration is true wherever it is read, even
    /// where the replacement binary is missing.
    pub fn preview(&self, command: &str, cwd: Option<&Path>) -> Option<String> {
        let Action::Rewrite {
            replace_head,
            drop_args,
            add_args,
            ..
        } = &self.spec.action
        else {
            return None;
        };
        let input = json!({ "command": command });
        let (segments, doc) = document("shell", &input, cwd);
        let hits = self.matching_segments(&doc);
        splice(
            command,
            &segments,
            &hits,
            replace_head.as_deref(),
            drop_args,
            add_args,
        )
    }

    /// Whether the call is even the kind of thing this rule speaks to. An
    /// ungated rule speaks to every tool.
    pub(super) fn applies_to(&self, doc: &Value) -> bool {
        match &self.spec.tool {
            Some(tool) => doc.get("tool_name").and_then(Value::as_str) == Some(tool.as_str()),
            None => true,
        }
    }

    pub(super) fn matches(&self, doc: &Value) -> bool {
        self.applies_to(doc) && Self::any_holds(&self.blocks, doc)
    }

    /// Whether the call settles a `stop` rule.
    pub(super) fn settles(&self, doc: &Value) -> bool {
        Self::any_holds(&self.until, doc)
    }

    fn any_holds(blocks: &[CompiledBlock], doc: &Value) -> bool {
        blocks.iter().any(|block| match &block.binding {
            Binding::Root => Self::block_holds(block, doc),
            Binding::Any(path) => match resolve(doc, path) {
                Some(Value::Array(items)) => {
                    items.iter().any(|item| Self::block_holds(block, item))
                }
                _ => false,
            },
            Binding::All(path) => match resolve(doc, path) {
                Some(Value::Array(items)) => {
                    !items.is_empty() && items.iter().all(|item| Self::block_holds(block, item))
                }
                _ => false,
            },
        })
    }
}

fn blank(value: &mut Value, patterns: &[&Regex]) {
    match value {
        Value::String(text) => {
            for pattern in patterns {
                if let Cow::Owned(blanked) = pattern.replace_all(text, NoExpand(REDACTED)) {
                    *text = blanked;
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| blank(item, patterns)),
        Value::Object(fields) => fields.values_mut().for_each(|item| blank(item, patterns)),
        _ => {}
    }
}

impl CompiledPredicate {
    /// One entry per operator the condition carries. A missing path fails the
    /// positive operators and passes the negative ones: nothing is there to
    /// match, and nothing is there to violate.
    pub(super) fn checks(&self, value: Option<&Value>) -> Vec<(&'static str, bool)> {
        let candidates = candidates(value);
        let mut checks = Vec::new();
        if let Some(list) = &self.any_of {
            checks.push((
                "any_of",
                candidates.iter().any(|c| list.iter().any(|w| w == c)),
            ));
        }
        if let Some(list) = &self.none_of {
            checks.push((
                "none_of",
                !candidates.iter().any(|c| list.iter().any(|w| w == c)),
            ));
        }
        if let Some(set) = &self.glob {
            checks.push(("glob", candidates.iter().any(|c| set.is_match(c))));
        }
        if let Some(set) = &self.none_glob {
            checks.push(("none_glob", !candidates.iter().any(|c| set.is_match(c))));
        }
        if let Some(re) = &self.matches {
            checks.push(("matches", candidates.iter().any(|c| re.is_match(c))));
        }
        if let Some(expected) = self.is {
            checks.push(("is", value.and_then(Value::as_bool) == Some(expected)));
        }
        checks
    }

    /// Deciding and explaining run the same evaluation, so a report can never
    /// disagree with the decision it is reporting on.
    fn holds(&self, value: Option<&Value>) -> bool {
        self.checks(value).into_iter().all(|(_, held)| held)
    }
}

/// A string value contributes itself; an array contributes each of its string
/// elements, so `args` and `path` read the same way.
fn candidates(value: Option<&Value>) -> Vec<&str> {
    match value {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::document::enrich;
    use super::*;
    use crate::shell;
    use serde::Deserialize;

    fn rule(toml_src: &str) -> Rule {
        #[derive(Deserialize)]
        struct Wrapper {
            rules: Vec<RuleSpec>,
        }
        let w: Wrapper = toml::from_str(toml_src).expect("parse");
        Rule::compile(w.rules.into_iter().next().unwrap()).expect("compile")
    }

    const GREP: &str = r#"
[[rules]]
name = "t"
tool = "shell"
[[rules.match]]
any = "parsed.segments"
head = { any_of = ["grep"] }
pipeline_start = { is = true }
[rules.action]
kind = "deny"
message = "no"
"#;

    fn bash(cmd: &str) -> Value {
        json!({ "command": cmd })
    }

    fn doc(tool_name: &str, tool_input: &Value) -> Value {
        let command = tool_input
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or_default();
        enrich(
            tool_name,
            tool_input,
            &shell::lex(command),
            Some(Path::new("/workspace")),
        )
    }

    #[test]
    fn conditions_in_a_block_bind_to_one_element() {
        let r = rule(GREP);
        assert!(r.matches(&doc("shell", &bash("grep foo x"))));
        // `gh` supplies the pipeline start and `grep` the head; neither segment
        // satisfies both, so the block must not hold.
        assert!(!r.matches(&doc("shell", &bash("gh pr list | grep foo"))));
    }

    #[test]
    fn tool_gate_is_exact() {
        let r = rule(GREP);
        assert!(!r.matches(&doc("edit", &json!({ "path": "grep" }))));
    }

    #[test]
    fn root_bound_block_reads_tool_input_directly() {
        let r = rule(
            r#"
[[rules]]
name = "t"
[[rules.match]]
path = { glob = ["*/secrets/*"] }
[rules.action]
kind = "context"
message = "careful"
"#,
        );
        assert!(r.matches(&doc("edit", &json!({"path": "a/secrets/b"}))));
        assert!(!r.matches(&doc("edit", &json!({"path": "a/b"}))));
    }

    #[test]
    fn missing_path_fails_positive_and_passes_negative() {
        let pred = CompiledPredicate {
            any_of: Some(vec!["x".into()]),
            ..Default::default()
        };
        assert!(!pred.holds(None));
        let pred = CompiledPredicate {
            none_of: Some(vec!["x".into()]),
            ..Default::default()
        };
        assert!(pred.holds(None));
    }
}
