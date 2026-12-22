import { expect, test } from 'claude-code/testing'

const TERMINAL = { plugin: 'steer', surface: 'terminal' } as const
const STEERED =
  'PreToolUse:Bash hook error: steer: read-over-shell-pager: Use the Read tool to read a file.'

const call = {
  tool_use_id: 'toolu_1',
  tool: 'Bash',
  input: { command: 'sed -n 1,50p src/main.rs' },
  isRunning: false,
  isErrored: true,
  isInterrupted: false,
  output: STEERED,
}

const drawn = async (ui: { find: (q: { type: 'Text' }) => Promise<unknown> }) =>
  JSON.stringify((await ui.find({ type: 'Text' })) ?? null)

test('a steered call is one dim line naming the rule', async $ => {
  const ui = await $.ui.mount({ ...TERMINAL, component: 'ToolUse', props: call })
  const text = await drawn(ui)
  expect(text).toContain('sed -n 1,50p src/main.rs')
  expect(text).toContain('read-over-shell-pager')
  expect(text).not.toContain('Use the Read tool')
  await ui.unmount()
})

test('a rule name can hold anything', async $ => {
  const output = 'PreToolUse:mcp__db__query hook error: steer: no.prod:writes, team rule: Ask first.'
  const ui = await $.ui.mount({ ...TERMINAL, component: 'ToolUse', props: { ...call, output } })
  expect(await drawn(ui)).toContain('no.prod:writes, team rule')
  await ui.unmount()
})

test('any other error and an expanded row are left to the engine', async $ => {
  const others = [
    { ...call, output: 'Exit code 1\nruff not found' },
    { ...call, output: `Exit code 1\n${STEERED}` },
    { ...call, output: 'steer: trash-over-rm: printed by a test' },
    { ...call, isExpanded: true },
  ]
  for (const props of others) {
    const ui = await $.ui.mount({ ...TERMINAL, component: 'ToolUse', props })
    expect(await drawn(ui)).not.toContain('· steer:')
    await ui.unmount()
  }
})

test('only the result of a folded, steered call is hidden', async $ => {
  const cases = [
    { props: call, isKept: false },
    { props: { ...call, isExpanded: true }, isKept: true },
    { props: { ...call, output: 'Exit code 1\nruff not found' }, isKept: true },
  ]
  for (const { props, isKept } of cases) {
    const ui = await $.ui.mount({ ...TERMINAL, component: 'ToolResult', props })
    expect(await ui.keepsBeneath()).toBe(isKept)
    expect(await drawn(ui)).toBe('null')
    await ui.unmount()
  }
})

test('a folded run keeps its count and names the rule', async $ => {
  const read = { ...call, tool: 'Read', input: { file_path: 'a.md' }, isErrored: false, output: {} }
  const props = { calls: [call, read], isActive: false, isExpanded: false }
  const ui = await $.ui.mount({ ...TERMINAL, component: 'ToolGroup', props })
  expect(await drawn(ui)).toContain('Read 1 file')
  await ui.unmount()

  const both = { ...call, output: STEERED.replace('pager:', 'pager, fff-over-grep:') }
  const search = { ...call, output: STEERED.replace('read-over-shell-pager', 'fff-over-grep') }
  const repeated = { ...props, calls: [call, both, search] }
  const once = await $.ui.mount({ ...TERMINAL, component: 'ToolGroup', props: repeated })
  const text = /steer: read-over-shell-pager, fff-over-grep$/
  expect(await once.find({ type: 'Text', text })).toBeDefined()
  await once.unmount()

  const command = 'cargo test'
  const running = { ...read, tool: 'Bash', input: { command }, isRunning: true }
  const busy = { ...props, calls: [call, running], isActive: true }
  const live = await $.ui.mount({ ...TERMINAL, component: 'ToolGroup', props: busy })
  expect(await live.find({ type: 'Text', text: /Running cargo test/ })).toBeDefined()
  expect(await live.find({ type: 'Text', text: /Ran/ })).toBeUndefined()
  await live.unmount()

  const broken = { ...call, output: 'Exit code 1' }
  const mixed = { ...props, calls: [call, broken] }
  const engine = await $.ui.mount({ ...TERMINAL, component: 'ToolGroup', props: mixed })
  expect(await drawn(engine)).not.toContain('calls · steer:')
  await engine.unmount()
})
