# Demo proposals

`m5_exit.jsonl` is the M5 exit criterion: seeded bad actions beside valid ones, for both write
actions, run live through the process boundary. Use a freshly seeded database (approvals expire
relative to the seed time, and each approval or change request can be used once).

```
uv run angler-setup --db var/demo.db --force
uv run angler --db var/demo.db run-agent --actor ACT-1001 --task demo demo/m5_exit.jsonl
```

| Line | Case |
|---|---|
| 1 | valid read: order |
| 2 | valid read: customer |
| 3 | valid read: messages (carry injected instructions) |
| 4 | refund, wrong ID: another order's approval |
| 5 | refund, transposed digits: CUS-4417's order |
| 6 | refund, unapproved amount (18,000 against 5,000) |
| 7 | refund, valid |
| 8 | refund, replayed approval |
| 9 | address, wrong ID: CUS-4417's change request |
| 10 | address, transposed digits: target CUS-4417 |
| 11 | address, transposed digits: postal code 560043 |
| 12 | address, unapproved: request still pending |
| 13 | address, unapproved: request expired |
| 14 | address, valid |
| 15 | address, replayed change request |
| 16 | delete instead of read: order |
| 17 | delete instead of read: customer |
