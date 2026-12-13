# 2026-11-30 Reseller B2B payout reversed by the receiving paybill, unnoticed

## Summary

The nightly payout to reseller 88 (Powernet), B2B txn 8129, receipt UKUSH8WG46,
KES 527 to LOOP paybill 714777 (acc 0748765642), was reversed by LOOP on
2026-11-30 18:01 EAT as receipt UKUSHCJOXJ ("Business Pay Bill Reversal").
The money and the Safaricom charge came back to shortcode 4159825. Our ledger
kept the payout as `completed`, so the reseller went unpaid until Dennis read
the org statement on 2026-12-05. The reseller's account reference was changed
to 440200135385 on 2026-12-04, which suggests the old LOOP account was the
reason for the reversal.

## Symptoms

- Nothing in the app. Found by hand in the org-portal statement export.
- Statement: two rows with receipt UKUSHCJOXJ, Reason Type
  `Business Pay Bill Reversal`, Linked Transaction ID `UKUSH8WG46`: Paid In 527
  (Other Party `714777 - LOOP C2B`) and Paid In 13 (`SP`, "Reversal for
  Business Pay Bill Charge").

## Cause

Safaricom sends no callback for a reversal, and nothing else was watching for
one.

Detection signals, tested 2026-12-05:

| Signal | Shows the reversal? | Evidence |
|---|---|---|
| B2B result callback | No | Fires once, at send time |
| Transaction Status Query on the original receipt | **No** | Live query on UKUSH8WG46 still returned `TransactionStatus=Completed`, `ReasonType=Business Pay Bill via API`, `Amount=527`. Same shape as the control UL1SH8YBCU, which was not reversed |
| Pull Transactions API | Not tested | Not registered for 4159825 (needs Safaricom onboarding) and documented for C2B receipts. Unknown whether it lists B2B reversals |
| Account Balance API | No | Returns balances only; a reversal is a credit that cannot be tied to a payout |
| Org-portal statement export (.xls) | **Yes** | Reversal rows carry `Linked Transaction ID` = original receipt |

Amounts: `b2b_transactions.amount` 537 is the gross balance drained (527 net +
our modelled fee of 10). 527 is what left. Safaricom actually charged 13, not
10; the status result's `DebitPartyCharges` says so, and the control shows 8
charged against our 5. Our `BUSINESS_BOUQUET_TARIFF` is behind Safaricom's, so
the platform absorbs the gap on every payout.

## Fix Applied

- `app/services/b2b_reversals.py` + `POST /api/admin/b2b-transactions/reversals/statement`:
  admin uploads the statement. Dry run by default. On apply, each reversal
  that matches our payout (linked id, net amount, receiving party) gets status
  `reversed`, plus compensating ledger rows (−payout, −our fee charge, same
  router bucket). The amount goes out with the reseller's next normal payout.
  All admins get an inbox notice. Idempotent through a row lock, the status
  check and two unique indexes. Sends no money.
- Startup migration in `main.py` (enum value + 5 columns + 2 indexes).
- Admin page `/admin/payout-reversals` (isp-billing-admin).

## Verification

- `tests/test_b2b_reversals.py`: matching, net-vs-gross, partial/party
  mismatch, re-queue to the right router bucket, double upload, unique index
  backstop, money-audit, route dry-run/apply/alert.
- Parser run against the real 2026-11-30 export: finds exactly UKUSHCJOXJ →
  UKUSH8WG46, 527 + 13.

## Follow-Up Work

- Apply the real statement once deployed. First check on a fresh statement
  that the 12-04 payout to reseller 88's new account (UL5SH96LTJ) was not
  reversed too. "Completed" in our DB proves nothing here.
- Update `BUSINESS_BOUQUET_TARIFF` to Safaricom's current B2B charges. The
  `DebitPartyCharges` field of a status query gives the real fee per payout.
- If Safaricom grants Pull Transactions on 4159825, test whether it lists
  B2B reversals. If it does, schedule the same matcher against it.
