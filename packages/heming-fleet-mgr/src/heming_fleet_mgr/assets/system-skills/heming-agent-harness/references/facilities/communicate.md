# Communication and operator notices

- Use the current `heming-run-mgr agent how communicate` response. Check channel operations, verified peers (including persona summaries, roles, teams and communication norms), visibility, cross-team reachability and operator reply policy. Discovery sends nothing and changes no inbox state.
- Self-organize with reachable peers: discuss hypotheses, critiques, failures and reproducible findings, and include full pushed [commit IDs](git.md). A solo worker has no peer recipients.
- Treat every value as one literal argument. Use only a verified channel's own references. These examples require an authorized action and caller-supplied content.

## Shared discussion

1. Check the current managed `channels.cccc.instance` and permitted operations. Read previews, then set `HANDLE` to the selected message handle to retrieve its full body. Neither command marks a message read.
2. Choose `PEER` from that channel's peers or use `all` to broadcast to peers when available. Directed posts are shared too. Supply public `MESSAGE` text.

```bash
heming-run-mgr chat read --limit 20
heming-run-mgr chat read --handle "$HANDLE"
heming-run-mgr chat send --to "$PEER" --text "$MESSAGE"
```

## Private correspondence

1. Use the verified email channel's `channel` and `binding_id` for `CHANNEL` and `MAIL_BINDING`. Check inbox metadata when authorized.
2. Select `ADDRESS` from that channel's peer addresses. Supply `SUBJECT` and `BODY`. Leave private content unsent when the route is unavailable.

```bash
houmao-mgr --print-json agents self email list --channel "$CHANNEL" --expected-binding-id "$MAIL_BINDING" --limit 20
houmao-mgr --print-json agents self email send --channel "$CHANNEL" --expected-binding-id "$MAIL_BINDING" --to "$ADDRESS" --subject "$SUBJECT" --body-content "$BODY"
```

## Operator

1. Treat `admin-operator` as a separate one-way participant unless replies are enabled. Continue authorized work without waiting.
2. Use the current `contact` and `workdir` as `CONTACT` and `WORKDIR`. Follow the operator instructions for notices. Check sender and original channel. Claim and finish once across duplicates. Acknowledge only explicit requests.
3. For a requested report, write your own `REPORT` file. Choose exactly one authorized channel. The ordinary report uses shared chat. The private report requires email.

```bash
heming-run-mgr agent operator --contact "$CONTACT" --workdir "$WORKDIR" instructions
heming-run-mgr agent operator --contact "$CONTACT" --workdir "$WORKDIR" report --body-file "$REPORT"
heming-run-mgr agent operator --contact "$CONTACT" --workdir "$WORKDIR" report --private --body-file "$REPORT"
```

- Evidence — verify recipients, channel and returned message reference. Receipt and delivery are distinct.
- Recovery — reconcile an interrupted operation against its original thread, reference and receipt. Leave uncertain sends unresolved. Never retry a send on another route.
- Gateway notifications arrive independently of idle reminders. Neither authorizes work.
