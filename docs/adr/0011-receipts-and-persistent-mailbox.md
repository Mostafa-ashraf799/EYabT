# ADR-0011 — Receipts and a persistent mailbox

Status: accepted (v0.12.0). Closes three limits of ADR-0010.

## Decision
* Every text has an ID; the recipient confirms it inside the encryption.
* No receipt within 4 s of a session send: send once more as offline mail.
* `--mailbox-file` (off by default) keeps the bridge mailbox on disk, owner-only,
  atomically replaced, and re-verified on load.

## Honest limits
* No receipt does not prove non-delivery: the receipt itself may be lost.
* The resend needs the sender to keep running for those 4 s, and a prekey for the peer.
  The text of an unconfirmed message is not saved: a sender that exits earlier never resends it.
* A receipt tells the sender you were online. It cannot be turned off yet.
* A bridge crash can lose up to about 1 s of mailbox changes.
* The mailbox file has sealed bodies but readable headers (who waits for mail from whom).
