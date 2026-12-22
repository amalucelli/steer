// The seed cases for the built-in rules, most of them a spelling a live
// session produced.

use crate::sandbox::{bash_payload, decision, is_denied, reason, Sandbox};

// Blocking one spelling of "give me a line range from this file" only moves the
// intent to the next, so the rule covers the family. Observed in a live
// session: denied `sed -n`, the model reached for `cat -n`, then a piped
// `head`, then `awk 'NR>=x && NR<=y'`.
#[test]
fn every_spelling_of_a_windowed_read_is_denied() {
    let sandbox = Sandbox::new("pager");

    let deny: &[&str] = &[
        "cat -n app/ts/clients/component.api.ts",
        "awk 'NR>=655 && NR<=710' pkg/go/thing/widget.go",
        "cat apps/web/src/dataFetch.ts | head -120",
        "sed -n 800,900p pkg/thing/widget.go",
        // Reading a file into any filter is still reading a file: the leading
        // `cat` is what the rule claims, whatever comes after the pipe.
        "cat data.json | sed -n 1,5p",
        "cat data.json | grep foo",
        // Read reaches outside the tree, so where the file sits is not a way
        // out. Parking a diff in /tmp and paging it there was the live escape.
        "cat /tmp/review.diff",
    ];
    let allow: &[&str] = &[
        // awk computing over a file rather than paging one.
        "awk '{sum+=$1} END{print sum}' data.csv",
        // A filter on output that already exists: the producer is a command,
        // not a file read.
        "git log | awk '{print $1}'",
        "git log | sed -n 1,5p",
        // No file operand: a heredoc write and a bare pager.
        "cat > clean.sh <<EOF\nx\nEOF\n",
        "head -5",
        // Following a log is not a windowed read.
        "tail -f logs/app.log",
    ];

    for command in deny {
        assert!(is_denied(&decision(&sandbox, command)), "{command:?}");
    }
    for command in allow {
        assert!(!is_denied(&decision(&sandbox, command)), "{command:?}");
    }
}

// A whole program written inline to stdin is file surgery; `-c` is a short
// computation.
#[test]
fn inline_python_programs_are_denied_and_computations_are_not() {
    let sandbox = Sandbox::new("python");

    let deny: &[&str] = &[
        "python3 - <<'PY'\nimport pathlib\npathlib.Path('x').write_text('y')\nPY\n",
        "python - <<EOF\nprint(1)\nEOF\n",
        // Bare `python3` fed by a heredoc reads its program from stdin with no
        // argument at all, so there is no `args.0` to match on.
        "python3 <<'PY'\nopen(p, 'w').write(s)\nPY\n",
        "python <<'EOF'\nprint(1)\nEOF\n",
        // A REPL an agent has no use for, blocked as a side effect and accepted.
        "python3",
    ];
    let allow: &[&str] = &[
        // A filter being fed data, not a program editing files. The producer is
        // a command rather than `cat <file>`, which read-over-shell-pager would
        // claim on its own account.
        "git log | python3 -",
        "python3 -c 'print(1/3)'",
        "python3 -c 'import json; json.load(f)'",
        "python3 script.py",
        "python3 -m pytest",
    ];

    for command in deny {
        assert!(is_denied(&decision(&sandbox, command)), "{command:?}");
    }
    for command in allow {
        assert!(!is_denied(&decision(&sandbox, command)), "{command:?}");
    }
}

// The same intent as the inline program, spelled as a flag. Observed in a live
// session: denied a `grep` of src/main.rs, the model came back a minute later
// with `sed -i '' '/.../d' src/main.rs` and edited the file with nothing in the
// transcript to review.
#[test]
fn in_place_stream_edits_are_denied_and_stream_transforms_are_not() {
    let sandbox = Sandbox::new("inplace");

    let deny: &[&str] = &[
        "sed -i '' '/about = env!(\"CARGO_PKG_DESCRIPTION\"),/d' src/main.rs",
        "sed -i.bak 's/a/b/' src/main.rs",
        "perl -0pi -e 's{a}{b}' Taskfile.yml",
        "perl -Ilib -pi -e 's/a/b/' src/main.rs",
        "gsed --in-place 's/a/b/' src/main.rs",
        "awk -i inplace '{print}' src/main.rs",
        // Uppercase inside the bundle is what `-MList::Util` is held out by, so
        // the one real spelling that carries it has to still land.
        "sed -Ei '' 's/a/b/' src/main.rs",
        // No workspace guard: an unreviewable edit is one wherever it lands.
        "sed -i '' 's/a/b/' /tmp/scratch.txt",
    ];
    let allow: &[&str] = &[
        // The false positives the run's alphabet exists to exclude. The last is
        // a program written tight against its flag, which reaches the rule as
        // `-eprint 1` once the quotes are stripped.
        "perl -MList::Util -e 1",
        "perl -mstrict -e 1",
        "perl -Ilib -pe 'print' f",
        "perl -lane 'print $F[0]' f",
        "perl -e'print 1'",
        // Writing to stdout or into a pipe transforms a stream, and edits
        // nothing.
        "sed -E 's/a/b/' in.txt > out.txt",
        "git diff | perl -pe 's/a/b/'",
        "awk '{print $1}' data.csv",
    ];

    for command in deny {
        assert!(is_denied(&decision(&sandbox, command)), "{command:?}");
    }
    for command in allow {
        assert!(!is_denied(&decision(&sandbox, command)), "{command:?}");
    }
}

#[test]
fn the_in_place_deny_names_each_harnesss_edit_tool() {
    let sandbox = Sandbox::new("inplaceagents");
    let payload = bash_payload("sed -i '' 's/a/b/' src/main.rs", Some(&sandbox.work()));

    let claude = sandbox.hook_as("claude", "PreToolUse", &payload);
    assert!(is_denied(&claude), "{claude}");
    assert!(reason(&claude).contains("Edit tool"), "{claude}");

    let codex = sandbox.hook_as("codex", "PreToolUse", &payload);
    assert!(is_denied(&codex), "{codex}");
    assert!(reason(&codex).contains("apply_patch"), "{codex}");
}

// The producer here is a command, so nothing in the pipeline is a file read and
// the `sed` block's `pipeline_start` gate is the only thing under test.
#[test]
fn sed_after_a_pipe_is_a_filter() {
    let sandbox = Sandbox::new("sedpipe");
    assert!(!is_denied(&decision(&sandbox, "git log | sed -n '1,5p'")));
}
