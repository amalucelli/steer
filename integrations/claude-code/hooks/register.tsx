// Draws steer's denies as one dim line instead of an error.
//
// A deny is steer working, and the model needs to read it as a failed call. The
// person watching does not: in red it looks like something broke. Only the
// drawing changes, and ctrl+o shows the whole message, dim too.

import type { Register } from 'claude-code'

// How Claude Code opens a call a hook refused, then how steer opens its reason
// (`signed` in src/harness.rs). Drift in either brings the red back. Only at the
// start: a command that failed may well print a line like it.
const SIGNED = /^(?:Error: )?PreToolUse:\S+ hook error: steer: (.+?): /

type Call = { tool: string; input: unknown; isErrored: boolean; output?: unknown }
type Input = { command?: string; file_path?: string }

const steeredBy = (call: { isErrored: boolean; output?: unknown }) => {
  if (!call.isErrored || typeof call.output !== 'string') return undefined
  return SIGNED.exec(call.output)?.[1]
}

const label = ({ tool, input }: Call) => {
  const { command, file_path } = (input ?? {}) as Input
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
    if (rule === undefined) return next(e)
    const { Box, Text } = $.ui.resolve(e)
    if (!e.props.isExpanded) {
      return (
        <Box marginTop={1}>
          <Text dimColor>
            ↪ steer blocked {label(e.props)}: {rule}
          </Text>
        </Box>
      )
    }
    const { command, file_path } = (e.props.input ?? {}) as Input
    return (
      <Box flexDirection="column" marginTop={1}>
        <Box>
          <Box flexShrink={0}>
            <Text dimColor>{'↪ '}</Text>
          </Box>
          <Text dimColor>{`${e.props.tool}(${command ?? file_path ?? JSON.stringify(e.props.input)})`}</Text>
        </Box>
        <Box paddingLeft={5}>
          <Text dimColor>{String(e.props.output)}</Text>
        </Box>
      </Box>
    )
  })

  // The row above draws the message, since a call in an unfolded group has no
  // result of its own.
  on('ui.render', { component: 'ToolResult' }, ($, e, next) => {
    if (steeredBy(e.props) === undefined) return next(e)
    const { Box } = $.ui.resolve(e)
    return <Box />
  })

  // The engine's line for a folded run quotes a refused call and cannot be told to
  // leave it out, so a run that has one is drawn whole, other failures included.
  on('ui.render', { component: 'ToolGroup' }, ($, e, next) => {
    const { calls, isExpanded } = e.props
    const refused = calls.filter(call => steeredBy(call) !== undefined)
    if (isExpanded || refused.length === 0) return next(e)
    const { Box, Text } = $.ui.resolve(e)
    const rules = refused.flatMap(call => steeredBy(call)!.split(', '))
    const rest = calls.filter(call => !refused.includes(call))
    const running = rest.filter(call => call.isRunning)
    const failed = rest.filter(call => call.isErrored || call.isInterrupted)
    const ran = rest.filter(call => !running.includes(call) && !failed.includes(call))
    return (
      <Box flexDirection="column" marginTop={1} paddingLeft={2}>
        {ran.length > 0 && <Text dimColor>{summary(ran)}</Text>}
        {running.map(call => (
          <Text>Running {label(call)}</Text>
        ))}
        {failed.map(call => (
          <Text color="error">
            ✗ {label(call)} · {call.isInterrupted ? 'interrupted' : 'failed'}
          </Text>
        ))}
        <Text dimColor>
          ↪ steer blocked {refused.length === 1 ? label(refused[0]!) : `${refused.length} calls`}:{' '}
          {[...new Set(rules)].join(', ')}
        </Text>
      </Box>
    )
  })
}
