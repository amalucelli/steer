// Draws steer's denies as one dim line instead of an error.
//
// A deny is steer working, and the model needs to read it as a failed call. The
// person watching does not: in red it looks like something broke. Only the
// drawing changes, and ctrl+o still shows the whole message.

import type { Register } from 'claude-code'

// How Claude Code opens a call a hook refused, then how steer opens its reason
// (`signed` in src/harness.rs). Drift in either brings the red back. Only at the
// start: a command that failed may well print a line like it.
const SIGNED = /^(?:Error: )?PreToolUse:\S+ hook error: steer: (.+?): /

type Call = { tool: string; input: unknown; isErrored: boolean; output?: unknown }

const steeredBy = (call: { isErrored: boolean; output?: unknown }) => {
  if (!call.isErrored || typeof call.output !== 'string') return undefined
  return SIGNED.exec(call.output)?.[1]
}

const label = ({ tool, input }: Call) => {
  const { command, file_path } = (input ?? {}) as { command?: string; file_path?: string }
  const text = (command ?? file_path ?? '').split('\n')[0] ?? ''
  const short = text.length > 80 ? `${text.slice(0, 79)}…` : text
  return command === undefined ? `${tool} ${short}`.trim() : short
}

const summary = (calls: readonly Call[]) => {
  const count = (tool: string) => calls.filter(call => call.tool === tool).length
  const said = (n: number, one: string, many: string) => (n === 0 ? [] : [n === 1 ? one : many])
  const reads = count('Read')
  const commands = count('Bash')
  const others = calls.length - reads - commands
  const text = [
    ...said(reads, 'read 1 file', `read ${reads} files`),
    ...said(commands, 'ran 1 command', `ran ${commands} commands`),
    ...said(others, 'made 1 other call', `made ${others} other calls`),
  ].join(', ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export const register: Register = on => {
  on('ui.render', { component: 'ToolUse' }, ($, e, next) => {
    const rule = steeredBy(e.props)
    if (rule === undefined || e.props.isExpanded) return next(e)
    const { Text } = $.ui.resolve(e)
    return (
      <Text dimColor>
        ○ {label(e.props)} · steer: {rule}
      </Text>
    )
  })

  on('ui.render', { component: 'ToolResult' }, ($, e, next) => {
    if (steeredBy(e.props) === undefined || e.props.isExpanded) return next(e)
    const { Box } = $.ui.resolve(e)
    return <Box />
  })

  // A folded run of calls names the reason of a failed one and cannot be told to
  // leave it out, so the line is drawn whole. Any failure that is not steer's
  // keeps the engine's own line, which says what went wrong.
  on('ui.render', { component: 'ToolGroup' }, ($, e, next) => {
    const { calls, isExpanded } = e.props
    const failed = calls.filter(call => call.isErrored || call.isInterrupted)
    const rules = failed.map(steeredBy)
    if (isExpanded || failed.length === 0 || rules.includes(undefined)) return next(e)
    const { Box, Text } = $.ui.resolve(e)
    const running = calls.filter(call => call.isRunning)
    const ran = calls.filter(call => !call.isRunning && !failed.includes(call))
    return (
      <Box flexDirection="column" paddingLeft={2}>
        {ran.length > 0 && <Text dimColor>{summary(ran)}</Text>}
        {running.map(call => (
          <Text>Running {label(call)}</Text>
        ))}
        <Text dimColor>
          ○ {failed.length === 1 ? label(failed[0]!) : `${failed.length} calls`} · steer:{' '}
          {[...new Set(rules.flatMap(rule => rule!.split(', ')))].join(', ')}
        </Text>
      </Box>
    )
  })
}
