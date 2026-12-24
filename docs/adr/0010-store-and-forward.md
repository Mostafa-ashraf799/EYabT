# ADR-0010 — Offline mail (store and forward)

Status: accepted (v0.11.0).

## Decision
* Sessions need both sides online, so offline mail is sealed to a signed, short-lived
  hybrid prekey (X25519 + ML-KEM-768) swapped while both were online.
* Bridges hold the signed, encrypted frames in bounded memory and hand them over on a
  signed, fresh, local-only check-in.
* The recipient records each accepted packet ID on disk before delivering.
* A full mailbox or replay memory refuses new entries instead of forgetting old ones.

## Honest limits
Receipts, resending and an on-disk mailbox were added later: see ADR-0011.

* The bridge mailbox is in memory: a restart loses waiting mail.
* Weaker forward secrecy than sessions: a prekey secret stolen before deletion
  (up to 7 days) opens the mail sealed to it.
* You must have talked to the recipient while both were online, within the last 7 days.
  There is no directory of prekeys.
* No delivery receipt. The sender does not know whether mail arrived.
* A text sent on a live session to a peer that just vanished is lost.
* Someone who can capture a check-in on your local link can replay it within 60 s at
  another bridge and make it drop your waiting mail (they cannot read it).
* Many fake identities can fill a mailbox and block new mail.
* Bridges see who is waiting for mail from whom.
