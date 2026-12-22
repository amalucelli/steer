// Lexing and workspace resolution, driven through a rule about shell searches.
// Most spellings here are ones a live session produced.

use crate::sandbox::{bash_payload, decision, is_denied, Sandbox};

#[test]
fn a_search_is_found_wherever_the_command_line_puts_it() {
    let sandbox = Sandbox::with_search_rule("seed");

    let deny: &[&str] = &[
        r#"bash -c 'grep -rn -i "render" src/Widget.tsx | head -20'"#,
        r#"grep -rn "func .*Handler" --include="*.go" pkg/thing 2>/dev/null | head"#,
        r#"rg -n "createWidget" src"#,
        r#"find . -name "*.tsx" -path "*panel*""#,
        "git grep -n RecordStore",
        "cd /repo && grep -rn foo src/",
        "GOFLAGS=-mod=mod grep -rn foo src/",
        // A prefix matcher loose enough to treat `--include="*.go"` as a
        // variable assignment consumes the flag and lets the search through.
        r#"grep -rn foo --include="*.go" pkg"#,
    ];
    let allow: &[&str] = &[
        "gh pr list | grep foo",
        "go test ./... | grep FAIL",
        r#"rg -n "some-lib" node_modules/@scope"#,
        "grep -rn foo /usr/local/include",
        r#"find . -name "*.pyc" -delete"#,
        "find . -type f -exec chmod 644 {} +",
    ];

    for command in deny {
        assert!(
            is_denied(&decision(&sandbox, command)),
            "expected deny: {command}"
        );
    }
    for command in allow {
        let value = decision(&sandbox, command);
        assert!(!is_denied(&value), "expected allow: {command} got {value}");
    }
}

// Claude Code writes absolute paths constantly, so testing the spelling of a
// path rather than where it lands let most real searches through: the same
// search of the same tree was denied relative and allowed absolute.
#[test]
fn an_absolute_path_into_the_workspace_is_still_a_workspace_search() {
    let sandbox = Sandbox::with_search_rule("abspath");
    let w = sandbox.work().display().to_string();

    let deny: &[String] = &[
        format!("grep -rn X {w}/pkg/go/thing/"),
        "grep -rn X pkg/go/thing/".to_string(),
        "grep -rn X".to_string(),
        "cd sub && grep -rn X .".to_string(),
    ];
    let allow: &[String] = &[
        "grep -rn X /home/u/work/other-project/src".to_string(),
        format!("grep -rn X {w}/node_modules/pkg"),
        "grep -rn X ~/Desktop/notes".to_string(),
    ];

    for command in deny {
        assert!(is_denied(&decision(&sandbox, command)), "{command}");
    }
    for command in allow {
        assert!(!is_denied(&decision(&sandbox, command)), "{command}");
    }
}

// Where the workspace is comes from the payload alone. Without it the rule
// declines rather than guessing, which is the fail-open default everywhere.
#[test]
fn a_payload_without_cwd_allows() {
    let sandbox = Sandbox::with_search_rule("nocwd");
    let payload = bash_payload("grep -rn X pkg/go/thing/", None);
    assert!(!is_denied(&sandbox.hook("PreToolUse", &payload)));
}

// `git -C <path>` is the form the model is told to use for other-repo work, so
// it has to reach the same rule a bare `git grep` does.
#[test]
fn git_global_options_do_not_hide_a_search() {
    let sandbox = Sandbox::with_search_rule("gitopts");
    for command in [
        "git grep -n RecordStore",
        "git -C /repo grep -n RecordStore",
        "git --no-pager -c core.pager=cat grep -n RecordStore",
    ] {
        assert!(is_denied(&decision(&sandbox, command)), "{command}");
    }
    // The subcommand still has to be `grep`; git's options must not shift it.
    assert!(!is_denied(&decision(
        &sandbox,
        "git -C /repo commit -m grep"
    )));
}

// With `if` left unpeeled the segment head is `if`, and no search rule ever
// sees the grep.
#[test]
fn shell_keywords_do_not_hide_a_search() {
    let sandbox = Sandbox::with_search_rule("keywords");
    for command in [
        "if grep -q foo file; then echo yes; fi",
        "for f in *.go; do grep -n x $f; done",
        "while grep -q foo file; do sleep 1; done",
    ] {
        assert!(is_denied(&decision(&sandbox, command)), "{command}");
    }
}
