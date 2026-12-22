#!/bin/sh
# Runs steer for the events 0.6.0 added.
#
# The plugin updates apart from the steer on PATH. An older one answers an event
# it doesn't know with a warning, on every prompt and every stop, so it is asked
# what it knows first, and the session start says what is wrong once.

# The newest event the plugin registers. A plugin that adds one names it here,
# with the release that brought it.
needs=PostToolUseFailure
said='steer: this plugin needs steer 0.6.0 or newer on your PATH. Until then, rules only check calls before and after they run, and /steer:allow does nothing.'

if steer hook -h 2>/dev/null </dev/null | grep -q "$needs"; then
  [ "$1" = SessionStart ] && exit 0
  exec steer hook --event "$1" --agent claude
fi

case $1 in
  SessionStart) printf '{"systemMessage":"%s"}\n' "$said" ;;
  # Let through, the command would tell Claude a rule was lifted.
  UserPromptExpansion) printf '{"decision":"block","reason":"%s"}\n' "$said" ;;
esac
