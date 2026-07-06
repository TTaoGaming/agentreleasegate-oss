# Example agent skill: outreach send-receipt discipline

This is a real example of the "agent skill" pattern we use internally — a
short, structured instruction file that an AI agent reads before doing a
specific task, so the same discipline applies every time instead of
depending on the agent "remembering" a rule from earlier in a
conversation.

This one exists because agents reliably conflate *preparing* an outreach
message with *sending* it, and will happily report "sent" for a draft that
never left the building.

---

## Skill: outreach-send-receipt-discipline

**Use when:** choosing, drafting, scheduling, sending, logging, or
following up on outbound emails, where the AI agent doing the work must
not be allowed to grade its own claim of "done."

### Core rule

Green requires an external receipt. A target list, a draft, a review pass,
an active thread, or a scheduled reminder is **not** green.

| Claim | Required receipt |
|---|---|
| Scheduled | recipient domain, recipient-local time, sender, subject, draft hash |
| Sent | message ID, sent UTC timestamp, sender, recipient domain, final draft hash |
| Replied | reply UTC timestamp, reply classification, next action |
| Learned | batch metrics tied to segment, message, channel, and suppression state |

### Standard work

1. Pick a small daily send cap. Do not scale volume before the smaller
   number has clean receipts.
2. For each target, write one specific, true, public observation about
   them — not a generic template filled with a name.
3. Draft a short message (5-7 sentences), one recipient per email.
4. Run an independent review pass before sending (a second model, a
   human, or both) — not the same process that wrote the draft.
5. Send during the recipient's local business hours.
6. After sending, capture the message ID and log it — this is the receipt
   that makes "sent" true instead of claimed.
7. Follow up at most twice, then stop.
8. Suppress any opt-out or bounce immediately and permanently.

### Why this is here

This file is a working example, not a template to copy verbatim — the
value is in the *shape*: a rule an agent can be handed once, and re-read
every time it's tempted to shortcut "did I actually send this" into
"I said I would send this."
