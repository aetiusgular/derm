// derm's asks as cards (step S5). Orca 1.4.281 transpiles this file when the
// panel loads (`ui: "components"`, entry `.tsx`, engines >=1.4.246) and draws
// the tree with its own controls; it imports only `orca`. Every text shown
// came from derm's daemon and is shown as text: the worker made controls
// visible and cut it (`src/approver.ts` `cardText`).
import {
  atom,
  Badge,
  Button,
  EmptyState,
  Heading,
  plugin,
  read,
  Row,
  set,
  Stack,
  Text,
  type PanelContext
} from 'orca'

type Ask = {
  id: string
  chat: string
  harness: string
  tool: string
  summary: string
  signin: boolean
  refused?: string
  key: string
  secondsLeft: number
}
type View = { connected: boolean; problem: string | null; asks: Ask[] }

const state = atom<View>({ connected: false, problem: null, asks: [] })
const busy = atom<string | null>(null)

// The worker answers `derm.asks` by posting the asks as `derm.changed`
// (review SR-1: a request's reply never carries a card's key).
async function refresh(): Promise<void> {
  await plugin.request('derm.asks', {})
}

async function answer(a: Ask, yes: boolean): Promise<void> {
  set(busy, a.id)
  try {
    await plugin.request('derm.answer', { id: a.id, chat: a.chat, key: a.key, answer: yes ? 'yes' : 'no' })
  } finally {
    set(busy, null)
    await refresh()
  }
}

export function setup(ctx: PanelContext): void {
  ctx.subscriptions.push(plugin.on('derm.changed', (v) => set(state, v as View)))
  void refresh().catch(() => undefined)
}

function Card({ a }: { a: Ask }) {
  const b = read(busy) === a.id
  return (
    <Stack gap="xs">
      <Row justify="between">
        <Row gap="xs">
          {a.signin ? <Badge tone="warning">sign-in</Badge> : <Badge tone="accent">{a.tool}</Badge>}
          <Text muted size="xs">
            {a.harness} · chat {a.chat}
          </Text>
        </Row>
        <Text muted size="xs">{a.secondsLeft} s left</Text>
      </Row>
      <Text>{a.summary}</Text>
      {a.refused ? <Text tone="danger">{a.refused}</Text> : null}
      <Row gap="xs">
        <Button disabled={b} onPress={() => void answer(a, true)}>
          Yes, this once
        </Button>
        <Button variant="ghost" disabled={b} onPress={() => void answer(a, false)}>
          No
        </Button>
      </Row>
    </Stack>
  )
}

export default function Panel() {
  const v = read(state)
  return (
    <Stack gap="md">
      <Row justify="between">
        <Heading>derm asks</Heading>
        <Badge tone={v.connected ? 'success' : 'neutral'}>
          {v.connected ? 'approver' : 'not connected'}
        </Badge>
      </Row>
      {v.problem ? <Text muted size="xs">{v.problem}</Text> : null}
      {v.asks.length === 0 ? (
        <EmptyState
          icon="check"
          title="Nothing to answer"
          description="derm's asks show here: a tool call your policy asks about, and a sign-in in ask mode. No answer in time is a no."
        />
      ) : (
        v.asks.map((a) => <Card key={`${a.chat}/${a.id}`} a={a} />)
      )}
      <Text muted size="xs">
        A yes that needs your password (when a chat runs as you) is answered with `derm watch approve` in a terminal; this panel never takes it.
      </Text>
    </Stack>
  )
}
