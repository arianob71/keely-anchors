# Keely evidence format

Records sealed before October 2026 are labelled sayara (`sayara-anchor v1`/`v2`,
`sayara-anchor-…` files, `SY-` refs); later ones are labelled Keely. Both are
accepted for good, and nothing about the older records changed.

How a Keely rental record is sealed, and how anyone can check it without
Keely's cooperation. Everything here is reproducible from the data an operator
can export plus `sha256` and the public OpenTimestamps and Bitcoin networks.

Three layers:

| layer | table | what it fixes |
|---|---|---|
| evidence chain | `booking_evidence` | each photo, note and contract, in the order they were recorded |
| audit chain | `booking_audit_log` | every change to the booking row itself |
| anchor | `anchors`, `anchor_leaves` | both chains, as of a Bitcoin block |

All hashes are SHA-256, written as 64 lower-case hex characters. All pre-images
are UTF-8. `|` is a literal pipe. A genesis `prev_hash` is 64 `0` characters.

---

## 1. Evidence entries

`created_iso` is the hashed timestamp, to microseconds, exactly as stored:
`YYYY-MM-DDTHH:MM:SS.ffffffZ`. Always hash the stored string — never re-render
it from `created_at`, which may print differently.

### v1 (`format = 1`)

```
entry_hash = sha256( prev_hash |booking_id |kind |file_sha256 |created_iso )
```

### v2 (`format = 2`, everything written after migration 0068)

```
entry_hash = sha256( prev_hash |booking_id |kind |label |storage_path
                     |file_sha256 |created_iso )
```

A NULL `label` or `storage_path` is the empty string, so two pipes appear with
nothing between them.

v2 exists because v1 left the label and the path outside the hash: the same
bytes could be relabelled, or pointed at a different object, without breaking
the chain. **A v1 row is always checked with the v1 formula.** It was hashed
that way; re-hashing it under v2 would read as tampering.

### v3 (`format = 3`, everything written after migration 0100)

```
entry_hash = sha256( prev_hash |booking_id |kind |label |storage_path
                     |file_sha256 |btc_block_height |btc_block_hash |phash
                     |created_iso )
```

NULLs are the empty string, as in v2; `btc_block_height` is written in decimal.
The three new fields are filled by the app when the entry is made:

- `btc_block_height`, `btc_block_hash`: the newest Bitcoin block the app could
  see (mempool.space, with blockstream.info as fallback), cached for at most 60
  seconds. Both are NULL when neither explorer could be reached; the entry is
  still made.
- `phash`: for an inspection photo, a 64-bit perceptual hash of the image as
  16 hex characters (pHash: 32×32 greyscale, 2-D DCT, the 8×8 lowest
  frequencies, one bit each for "above their median"). NULL for other kinds.

**Not-before.** A block's hash cannot be known before the block is mined, so an
entry that carries one was made *after* that block. The anchor (section 3)
already gives an upper bound on an entry's age; the block gives a lower bound,
and neither depends on Keely's clock. To check it:

1. Look the block up by hash on mempool.space or blockstream.info
   (`GET /api/block/<btc_block_hash>`). It must exist.
2. Its `height` must equal `btc_block_height`.
3. Its `timestamp` must be no later than `created_iso` plus 10 minutes. Block
   timestamps are set by miners and may run a little ahead of real time.

Read the result as "recorded after block N". A block that does not exist, or one
mined after the entry, means the claim is false. The entry's hash still holds,
because the claim was hashed as written, but it proves nothing about time.

**Perceptual hash.** Near-identical images (re-saved, resized, recompressed) land
a few bits apart, while unrelated scenes differ in about 32 of the 64 bits.
Compare by Hamming distance and never by equality: another decoder may differ by
a bit or two. Keely flags photos within 10 bits of a photo from a different
booking (`similar_photos`). That is a signal to look at, not a finding.

### v4 (`format = 4`, everything written after migration 0181)

```
entry_hash = sha256( prev_hash |booking_id |kind |label |storage_path
                     |file_sha256 |btc_block_height |btc_block_hash |phash
                     |context_sha256 |created_iso )

context_sha256 = sha256( actor_id |captured_iso |source |device_id |geo )
```

NULLs are the empty string, as before. The context fields are set when the entry is made:

- `actor_id`: the signed-in user who made the entry, set by the server. It is empty for
  a server-side entry with no user, such as a renter-side step.
- `captured_iso`: for a photo, the time the device says it was taken, formatted like
  `created_iso`. It is the device's own statement, not Keely's clock.
- `source`: for a photo, `camera` (a frame from the app's own live camera) or `file`
  (an image the device handed over, from the camera input or picked from files).
- `device_id`: the app's random id for the browser that made the entry.
- `geo`: `lat,lng,accuracy` (6 decimals, accuracy in whole metres), `denied` (the
  device refused) or `unavailable`. Only a staff device of the company can record one;
  a renter's entry never carries a location.

The context is hashed separately so a record can be checked without revealing it.
The renter's proof bundle carries `context_sha256` only, with no staff id, device or
coordinates. The operator's data export carries the raw fields, so the digest can be
recomputed from them and must match. v1–v3 rows keep their own formulas.

`staff_location` entries record where the staff device was when a handover or return
started and finished: `label` is `handover start`, `handover done`, `return start` or
`return done`, `storage_path` is empty, and `file_sha256` is `sha256(geo)`. Later photo
entries of the same handover made on that device carry the same `geo` (the location at
the start, not the photo's own).

Payments are recorded as `payment_received`, `deposit_collected`, `deposit_deduction`
and `deposit_refunded`. They are text entries whose `storage_path` is
`booking_payments/<id>/evidence_json`. The JSON holds `payment_id`, `booking_id`,
`kind`, `amount`, `currency`, `method` (`cash`, `card`, `link`, `transfer`, or null for a
deduction or a refund given without one), `reference` and `note`. Who recorded it is
`actor_id`, inside the context.

A payment recorded by mistake is reversed in full by the owner or a manager (0201): a
`payment_reversed` text entry at `booking_payments/<id>/evidence_json`, whose JSON holds
`payment_id` (the reversal), `booking_id`, `kind` (`payment_reversed`), `reverses` (the entry
reversed), `reversed_kind`, `amount` (the amount reversed), `currency`, `method` and `reason`.
The ledger row of a reversal has the reversed entry's kind and the negative amount, so every
total nets it out; an entry is reversed at most once, and a reversal is never reversed.

`kind` is one of `inspection_out_photo`, `inspection_in_photo`, `damage_note`,
`contract`, `invoice_issued`, `renter_confirmation`, `dispute_reply`, `photo_check`,
`documents_submitted`, `identity_verified_in_person`, `handover_completed`, `pass_scanned`, `message`,
`staff_location`, `payment_received`, `deposit_collected`, `deposit_deduction`, `deposit_refunded`,
`documents_deleted`, `office_decision`, `handover_route`, `contract_addendum`, `contract_addendum_pdf`, `payment_reversed`.

`file_sha256` is the SHA-256 of the exact stored bytes. A `damage_note` or an
`invoice_issued` entry has no file. Its `storage_path` is `<table>/<id>/<column>`,
and the hash is of that column's text. For an invoice or credit note, that
column is `invoices/<id>/issued_json`, the JSON it was issued with, and `label`
is the invoice number.

A `renter_confirmation` entry is the renter's own answer to a handover or return
inspection, given from a one-time link on their phone (migration 0101). It has
no file of its own. Its `storage_path` is
`inspection_confirmations/<id>/evidence_json`, and that column holds the exact
text that was hashed:

```
{"ts": "<created, to microseconds, UTC>", "note": <text or null>, "status": "confirmed" | "disputed",
 "client_ts": <the phone's own time for an answer queued offline, or null>,
 "photo_sha256": <sha256 of the renter's photo, or null>, "inspection_id": "<uuid>",
 "disputed_photo_ids": ["<photo id>", …]}
```

When the driver continues without the renter (no phone, no internet, refused,
other), the entry still exists, with `status` `skipped` and its reason:
`{"ts": …, "note": <text or null>, "reason": "no_phone" | "no_internet" | "refused" | "other", "status": "skipped", "inspection_id": …}`,
labelled `Renter did not confirm handover condition`. Answers written before
migration 0102 have no `client_ts` key.

After a dispute the driver can retake the flagged photos (each retake is a new
photo entry; the first photo stays in the chain) and the renter answers again on
the same link (migration 0105). That answer is a new `renter_confirmation` entry,
never an edit of the first one: `storage_path` is
`inspection_reconfirmations/<id>/evidence_json`, holding
`{"ts": …, "note": …, "round": 2, "status": "confirmed" | "disputed", "retaken": ["<photo id>", …], "client_ts": …, "photo_sha256": …, "inspection_id": …, "disputed_photo_ids": […]}`,
with the same label form as the first answer.

Instead of a retake, the driver can add the flagged damage (migration 0107). That
is a `damage_note` entry of its own, never an edit of `inspections.damage_notes`:
`storage_path` is `handover_flag_actions/<id>/evidence_json`, holding
`{"ts": …, "note": "<text>", "angle": "<photo id>", "round": 1, "action": "damage_agreed", "by_role": "owner" | "manager" | "driver", "resolution": "agreed_with_renter", "session_id": …, "inspection_id": …}`,
labelled `Damage agreed with renter: <photo id>`. When every flagged photo is
agreed this way, the flag is resolved with no new answer from the renter.

A `dispute_reply` entry is the driver's later answer to a dispute (migration
0102). It is a new entry and never an edit: `storage_path` is
`dispute_replies/<id>/evidence_json`, holding
`{"ts": …, "reply": "<text>", "by_role": "owner" | "manager" | "driver", "confirmation_id": "<uuid>"}`.

A `photo_check` entry is the result of an AI photo check (migration 0112): an
inspection photo read by the model and compared with what was typed: the
`plate`, the `odometer` (±1%), the `fuel` gauge (±1/8), or a return photo against
the pickup photo of the same angle (`damage_diff`). Only the photo-check function
writes one. `storage_path` is `photo_checks/<id>/evidence_json`, holding
`{"ts": …, "kind": "plate" | "odometer" | "fuel" | "damage_diff", "model": "claude-haiku-5-5", "result": "match" | "mismatch" | "unreadable", "details": {…}, "check_id": "<uuid>", "booking_id": …, "read_value": <text or null>, "evidence_ids": [<photo entry id>, …], "inspection_id": …}`,
labelled `AI photo check: <kind> <result>`. `evidence_ids` names the photo entries
it read, so the result is tied to those exact bytes. A `damage_diff` finding
(`details.findings`: angle, description, confidence) is a prompt for a person to
look, never a charge.

This is Postgres's `jsonb` text form, so the key order is fixed: shortest key
first, then alphabetical. As with the audit log, hash the stored text exactly as
it is. `label` reads `Renter confirmed handover condition`, `Renter disputed
return condition` and so on. When the renter attached a photo, it is stored in
`inspection-photos` under the booking, and `photo_sha256` fixes its bytes.

A `documents_submitted` entry seals the renter's identity documents as sent from
their upload link (migration 0121), without the images. `storage_path` is
`car_passes/<id>/docs_manifest`, holding one `kind|side|sha256` line per document
(`id_front|front|…`, `passport||…`), sorted, joined by `\n`; `file_sha256` is the
SHA-256 of that text, which is also the digest the car pass is bound to. The
document images stay private to the company; a replaced photo adds a new entry.
Labelled `Renter documents · <n> photos`.

An `identity_verified_in_person` entry is a staff answer at pickup: the person
compared with the face crop and the original document. Each answer is its own
entry (a "doesn't match" can be followed by a match, which uses the car pass).
`storage_path` is `identity_checks/<id>/statement`, holding
`{"at": "<UTC>", "by": "<user id>", "type": "identity_verified_in_person", "match": true | false, "reason": <text or null>, "pass_id": …, "booking_id": …, "docs_digest": …, "original_seen": true | false | null}`
(Postgres `jsonb` text), labelled `Identity verified in person` or
`Identity did not match`. Since 0190 the driver's "This is him" on the face-crop screen is also
an `identity_verified_in_person` entry: `storage_path` `face_confirmations/<id>/statement`, holding
`{"at": "<UTC>", "by": "<user id>", "type": "identity_verified_in_person", "match": true, "confirmation": "this_is_him", "route": "pass_scanned" | "pass_code" | "office_id" | "qr_pickup", "face_doc_id": …, "device": …, "booking_id": …}`,
labelled `Identity verified in person · face on file`.

A `documents_deleted` entry (0184) records that the renter's ID images were deleted, under the
company's retention policy or at the renter's request. The images go; their SHA-256 fingerprints
stay in the earlier `documents_submitted` entry, so the record still proves what was sent.
`storage_path` is `privacy_deletions/<id>/statement`, holding
`{"at": "<UTC>", "doc_ids": [...], "files": <n>, "kinds": "<kinds>", "note": …, "reason": "retention" | "erasure", "retention_days": <n or null> (0185; "retention_months" in 0184), "type": "documents_deleted"}`
(Postgres `jsonb` text), labelled `ID images deleted on <day> per retention policy` or
`ID images deleted on <day> at the renter's request`.

An `office_decision` entry (0190) is the office's decision on a held booking or an alert: approve a
hold, allow one handover, fix the renter's name, ask for a new document, reassign or cancel the job,
block the renter, issue or redeem an offline approval code, or act on an alert. A reason is always
given. `storage_path` is `office_decisions/<id>/statement`, holding
`{"action": "<action>", "alert_id": …, "at": "<UTC>", "booking_id": …, "by": "<user id>", "detail": {…}, "device": …, "hold_id": …, "reason": "<text>", "role": "owner" | "manager" | …, "type": "office_decision"}`
(Postgres `jsonb` text), labelled `Office decision · <action>`.

A `handover_route` entry (0190) records how the renter was identified at a handover or a return.
`storage_path` is `handover_routes/<id>/statement`, holding
`{"at": "<UTC>", "booking_id": …, "by": "<user id>", "device": …, "kind": "handover" | "return", "reason": <text or null>, "route": "pass_scanned" | "pass_code" | "office_id" | "qr_pickup" | "manual" | "stopped", "type": "handover_route"}`
(Postgres `jsonb` text), labelled `Keely pass · scanned`, `Keely pass · code entered`, `ID added by the office`,
`Renter added ID at pickup (QR)`, `Manual · driver photos · <reason>` or `Stopped · <reason>`.

A `contract_addendum` entry (0196) is the renter's signature on a change to a signed contract: an extension
(`extend_booking`) or a car swap (`swap_car`). The addendum itself (`changes`, the contract's `signed_fingerprint`) is
hashed as `statement_sha256`; `storage_path` is `contract_addenda/<id>/signed_statement`, holding
`{"addendum_id": …, "at": "<UTC>", "signature_sha256": "<64 hex>", "signer": "<name>", "statement_sha256": "<64 hex>", "type": "contract_addendum", "via": "link" | "in_person"}`
(Postgres `jsonb` text), labelled `Contract addendum · extension · signed` or `Contract addendum · car swap · signed`.
Since 0199 a second entry follows it, kind `contract_addendum_pdf`: the signed addendum PDF the server built (the change,
the signer's name and drawn signature), a file at `contracts/<operator>/<booking>/addendum-<id>-<ms>.pdf` hashed like a
signed contract, labelled `… · signed PDF`. A signed contract's PDF is built by the server too (0198 / 0199): from the
stored agreement data and terms, the client sends only the signatures.
A signed contract itself keeps `signed_fingerprint` = SHA-256 of its terms and data snapshot as signed, and
`received_at`, the server's time the signature arrived (`signed_at` is the device's).

A `handover_completed` entry is the staff's "Hand over the keys" at the end of a
handover started from the car pass: the renter confirmed the condition and signed.
`storage_path` is `handover_sessions/<id>/completion_statement`, holding
`{"at": "<UTC>", "by": "<user id>", "type": "handover_completed", "pass_id": …, "booking_id": …, "session_id": …}`
(Postgres `jsonb` text), labelled `Keys handed over`.

A `pass_scanned` entry is the first scan of the renter's car pass by a staff member
at pickup: it records who scanned it and when, and makes no claim about identity.
`storage_path` is `car_passes/<id>/scan_statement`, holding
`{"at": "<UTC>", "by": "<user id>", "type": "pass_scanned", "pass_id": …, "booking_id": …}`
(Postgres `jsonb` text), labelled `Pass scanned`.

A `message` entry is a WhatsApp message between the company and the renter (Keely Relay).
`storage_path` is `messages/<id>/body`, the text exactly as sent or received, labelled
`Message sent` or `Message received`. The renter's number is not part of the entry.

### Checking one chain

1. Order the booking's rows by `id`. That is the chain order.
2. The first row's `prev_hash` must be 64 zeros; every later row's must equal
   the previous row's `entry_hash`.
3. Recompute each `entry_hash` with the formula for that row's `format`.
4. Download each `storage_path` and confirm it hashes to `file_sha256`. Fetch
   the original object — never a thumbnail or a transformed URL.
5. For a v3 row with a block, run the not-before check above.

`tools/verify_keely_proof.py --entries rows.json` does steps 1–3 and 5 for one
booking's exported rows (a JSON array of `booking_evidence` rows). For a text
entry (`damage_note`, `invoice_issued`, `renter_confirmation`, `dispute_reply`, `photo_check`,
`documents_submitted`, `identity_verified_in_person`, `handover_completed`, `pass_scanned`, `message`,
`documents_deleted`, `office_decision`, `handover_route`, `contract_addendum`, `payment_reversed`), add the
hashed text to the row as `payload` and it is checked against `file_sha256` too; a
renter confirmation is then printed with its answer and time, a photo check with its result.

A break tells you where: the first row whose `prev_hash` does not match is the
earliest point something was removed or reordered.

---

### Record codes

A booking has one evidence chain. A **record code** is the first 12 hex characters of one
entry's `entry_hash`: the rental record as it stood at that moment. Any entry's code finds
the booking (receipt link, `/verify`), and every later seal covers it.

A document carries the code of the moment it was made, so one rental has several codes, by
design. A signed contract cannot carry its own hash (the hash is of the finished file), so it
prints the record **at signing**: the entry just before the contract entry. Receipts and the
certificate, made later, carry later codes. Each code is named by what it seals (migration
0187, `_seal_codes` / `_seal_of`):

| Name | The entry |
| :- | :- |
| Contract seal | the one before the latest `contract` entry (its `prev_hash`); a contract that is the booking's first entry prints none, so its own entry |
| Handover seal | the latest `handover_completed`; before there was one, the last `inspection_out_photo` before the first return entry |
| Return seal | the latest return entry: `inspection_in_photo`, `damage_note`, or a `renter_confirmation` whose label says return |
| Rental seal | the newest entry: the whole rental as it stands (the certificate's code) |

One entry can be several of these (a rental with nothing after the handover: its handover seal
is its rental seal). An entry that is none of them is "the rental record" at that moment. The
certificate lists every code of the rental with its name; `/verify` names the code it was given.

## 2. Audit entries

```
entry_hash = sha256( prev_hash |booking_id |action |actor_id |changed
                     |created_iso )
```

- `action` is `INSERT`, `UPDATE` or `DELETE`.
- `actor_id` is the acting user's uuid, or the empty string for a server-side
  write with no signed-in user.
- `changed` is the `jsonb` column rendered with Postgres's `::text` output.
  **Use the value exactly as the column returns it** — re-serialising the JSON
  yourself will reorder keys or change spacing and the hash will not match.
- `INSERT` records the whole row; `UPDATE` records only the changed keys as
  `{"from": …, "to": …}`; `DELETE` records just the `booking_ref`.
- Personal fields are stored as the literal string `[redacted]`. The log proves
  *that* a field changed without copying renter identity into a second table.
  `updated_at` is excluded, so a touch-only write logs nothing.

Rows written before migration 0068 were chained by its backfill, in `id` order.
Those hashes fix that history in place from the moment the migration ran; they
do not prove anything about the period before it.

---

## 3. Anchor

### Leaves

```
v1   leaf = sha256( booking_id |evidence_head )
v2   leaf = sha256( booking_id |evidence_head |audit_head )
```

A head is that chain's last `entry_hash`, or 64 zeros when the chain is empty —
so "this booking had no audit entries" is itself anchored. The manifest's first
line says which version built the leaves.

From 0150 an anchor may also hold **case leaves**, after the booking leaves:

```
case leaf = sha256( "cases|" operator_id "|" case_chain_head )
```

A company's case chain (its private case files) is never published; the leaf
only fixes its tip in time. It names no booking or renter, and a booking's proof
path is unaffected. `leaves:<count>` and `leaves.txt` include case leaves.

### Merkle tree

- Booking leaves are sorted by `booking_id`, then case leaves by `operator_id`.
- `parent = sha256( left_bytes || right_bytes )` — raw 32-byte concatenation,
  not hex.
- An odd node is **promoted unchanged** to the next level. It is not duplicated:
  duplicating the last leaf is the Bitcoin convention and brings the
  CVE-2012-2459 duplicate-root ambiguity with it.

`anchor_leaves.path` is that leaf's route to the root, bottom-up:
`[{ "side": "L" | "R", "hash": "<hex>" }]`. `side` is where the *sibling* sits.
Replay it:

```
h = leaf
for step in path:
    h = sha256(step.hash || h)  if step.side == "L"
    h = sha256(h || step.hash)  if step.side == "R"
assert h == root
```

### Manifest

Four lines, with a trailing newline, and this is the file that gets timestamped:

```
keely-anchor v3
date:2026-10-15
root:<64 hex>
leaves:<count>
```

The first line is `keely-anchor v3`; v3 follows exactly the v2 rules and only the
name changed. Older anchors start `sayara-anchor v2` (or `v1`, one-chain leaves).

From `keely-anchor v4` (same leaf rules as v2) the manifest is signed by Keely and
is exactly seven lines:

```
keely-anchor v4
date:2026-11-02
root:<64 hex>
leaves:<count>
key_id:<8 hex>
key_sha256:<64 hex>
sig:<88 base64>
```

`key_sha256` is sha256 of Keely's 32-byte public key and `key_id` its first 8 hex.
`sig` is Keely's Ed25519 signature of the canonical JSON (see *Keely signature*
below) of
`{"type": "keely-anchor", "v": 1, "date": …, "root": …, "leaves": <integer>, "key_sha256": …, "key_id": …}`.
The whole file, signature included, is what gets timestamped, so the signing key's
fingerprint and the signature are in Bitcoin together with the root.

From `keely-anchor v5` (same leaf rules) the manifest carries **two signatures of the same
fields** — Ed25519 and ML-DSA-65, the post-quantum signature of FIPS 204 — and is exactly
eleven lines:

```
keely-anchor v5
date:2026-12-12
root:<64 hex>
leaves:<count>
key_id:<8 hex>
key_sha256:<64 hex>
pq_alg:ML-DSA-65
pq_key_id:<8 hex>
pq_key_sha256:<64 hex>
sig:<88 base64>
pq_sig:<4412 base64>
```

Both signatures are of the canonical JSON of
`{"type": "keely-anchor", "v": 2, "date": …, "root": …, "leaves": <integer>, "key_sha256": …, "key_id": …, "pq_key_sha256": …, "pq_key_id": …}`:
`sig` is Ed25519 by the key in `keely-signing-key.json` (as v4), `pq_sig` is ML-DSA-65
(3,309 bytes; FIPS 204 "pure" signing with the context string `keely-anchor`) by the key in
`keely-pq-signing-key.json`. `pq_key_sha256` is sha256 of the 1,952-byte ML-DSA-65 public
key and `pq_key_id` its first 8 hex. **A v5 manifest is signed only if both signatures
verify** against keys that are not revoked (AND, never OR). A v5 manifest missing either
line is bad — it is never read as v4: the version line is inside the timestamped bytes. The
ML-DSA key's fingerprint is also inside the Ed25519-signed text, so the endorsed Ed25519 key
vouches for it on every seal. Anchors made while no ML-DSA key is configured are v4, as before.

From `keely-anchor v6` every manifest **names the previous one**: a
`prev_manifest_sha256:` line, right after `leaves:`, holding the sha256 of the
previous run's manifest bytes — the latest anchor before it, whatever its version
(the first linked manifest names the last v3 / v4 / v5 one; a log's very first
manifest names 64 zeros). The three linked versions differ only in their signatures,
exactly as v3 / v4 / v5 do:

```
keely-anchor v6                     keely-anchor v7                     keely-anchor v8
date:2026-12-23                     date:…                              date:…
root:<64 hex>                       root:…                              root:…
leaves:<count>                      leaves:…                            leaves:…
prev_manifest_sha256:<64 hex>       prev_manifest_sha256:…              prev_manifest_sha256:…
                                    key_id:<8 hex>                      key_id:<8 hex>
                                    key_sha256:<64 hex>                 key_sha256:<64 hex>
                                    sig:<88 base64>                     pq_alg:ML-DSA-65
                                                                        pq_key_id:<8 hex>
                                                                        pq_key_sha256:<64 hex>
                                                                        sig:<88 base64>
                                                                        pq_sig:<4412 base64>
```

v6 is unsigned (signing unavailable that night), v7 is signed as v4, v8 as v5 (both
signatures, AND). The signed payload carries the link too:
`{"type": "keely-anchor", "v": 3, "date": …, "root": …, "leaves": <integer>, "prev_manifest_sha256": …, "key_sha256": …, "key_id": …}`
for v7, and for v8 the same with `"v": 4` plus `pq_key_sha256` and `pq_key_id`. A
linked manifest without its `prev_manifest_sha256` line is bad — never read as
v3 / v4 / v5.

**Every night publishes a manifest**, also when nothing changed: `leaves:0` and
`root:` 64 zeros (once a day; a second run on a day that already has an anchor and
nothing new adds none). So the log has one link per night, and removing a day breaks
it.

**Checking the chain.** Walk the manifests in publishing order (the public log's
folders sort by date and time). For each linked manifest, sha256 the exact bytes of
the one before it and compare with its `prev_manifest_sha256`:

- equal: the link holds;
- different, and the two dates are not consecutive: a **missing** day — a manifest
  between them was removed;
- different, and the dates are consecutive (or the same): an **altered** day — the
  manifest before it is not the one that was linked.

Consecutive manifests whose dates skip a day but whose link holds are a night the
anchor did not run (a gap, not a break). The newest manifest has nothing after it to
vouch for it; its own `.ots` proof does. `python3 verify_keely_proof.py --chain <log
folder>` runs this check; keely.ae/verify checks the link of the record's own anchor
against the manifest before it (`anchor.prev_manifest` in the lookup), and the proof
bundle carries that manifest as `anchor/previous.manifest`.

`digest = sha256( manifest bytes )`. Several anchors may share a date; each is
a separate run covering everything newer than the previous one.

### OpenTimestamps

`digest` is submitted to three independent calendars:

- `https://alice.btc.calendar.opentimestamps.org`
- `https://bob.btc.calendar.opentimestamps.org`
- `https://finney.calendar.eternitywall.com`

Each returns a detached `.ots` proof. Hours later a Bitcoin block commits to it
and the proof is upgraded in place. An upgrade is only stored after the block
header is fetched independently and bytes 36..68 of it — the merkle root — are
confirmed to equal the attested digest. A calendar claiming a block that does
not commit to the digest is logged and discarded.

### Public log

Every anchor is also mirrored to a public GitHub repository, one folder per run:
`manifest.txt` (the exact bytes), `leaves.txt` (every leaf hash, sorted, one per
line, no booking ids), one `.ots` per calendar, and `block.txt` once a Bitcoin
block confirms it. `anchors.public_url` points at the folder.

That matters for a reason the hashes alone cannot cover: it puts the history
somewhere Keely does not control. A proof you only ever receive from the party
it indicts is worth less than the same proof published before the dispute.
Mirroring is best effort — a failed publish is retried on the next run and never
affects the anchor itself.

---

### Keely signature

Keely signs anchor manifests and rental record certificates with one Ed25519 key
(RFC 8032). The private key lives only in Keely's signing function; it is never
logged or returned.

- **Public key**: `https://keely.ae/.well-known/keely-signing-key.json`, also
  `.well-known/keely-signing-key.json` in the public log:
  `{"alg": "Ed25519", "key_id": "<8 hex>", "public_key": "<base64, 32 bytes>", "key_sha256": "<64 hex>", "valid_from": "YYYY-MM-DD", "status": "active"}`.
  `key_id` is the first 8 hex of sha256(public key), so a key id cannot point at a
  different key. A replaced key moves to `"previous"` with `"status": "retired"`
  and still verifies what it signed; `"revoked"` never verifies.
- **Signed text**: the canonical JSON of the payload — object keys sorted, no
  whitespace, UTF-8; strings, integers, booleans, null, arrays and objects only.
  In Python: `json.dumps(p, sort_keys=True, separators=(',', ':'), ensure_ascii=False)`.
  Every payload has a `type` (`keely-anchor`, `keely-certificate` or `keely-record-versions`), a version `v`
  and the `key_id`, so a signature for one kind of document never passes as another.
- **Certificate**: page 2 of a rental record certificate prints the signed text, the
  signature (base64) and the key id. The payload is built by Keely from the booking:
  `{"type": "keely-certificate", "v": 1, "booking_ref": "KY-…", "record_code": "<12 hex>", "head": "<64 hex>", "anchor_root": "<64 hex>" | null, "anchor_date": "YYYY-MM-DD" | null, "issued_at": "YYYY-MM-DDTHH:MM:SSZ", "key_id": …}`
  — `head` is the booking's evidence chain tip, `anchor_root` the root of the newest
  anchor holding the booking.
- **Both versions of a record** (0191, owner only, after a record stops verifying): an export of the record as sealed
  (each entry's chained hashes and the anchor) and as it reads now (each entry's fields, the hash recomputed from them,
  whether it still matches, the text of a text entry), as one JSON text. Keely signs its fingerprint:
  `{"type": "keely-record-versions", "v": 1, "booking_ref": "KY-…", "export_sha256": "<64 hex>", "generated_at": "YYYY-MM-DDTHH:MM:SSZ", "key_id": …}`
  — check that the SHA-256 of the export text you received equals `export_sha256`, then the signature as above.
  The download itself is an `office_decision` entry in the record (`download_both_versions`, with the export's fingerprint).
- **Post-quantum key (v5 manifests)**: `https://keely.ae/.well-known/keely-pq-signing-key.json`, also in
  the public log: `{"alg": "ML-DSA-65", "key_id": "<8 hex>", "public_key": "<base64, 1952 bytes>", "key_sha256": "<64 hex>", "valid_from": "YYYY-MM-DD", "status": "active"}`,
  same `key_id` / `previous` / `revoked` rules. The private half is a 32-byte seed (FIPS 204 ξ) that lives only in
  Keely's signing function. Libraries: signing and the browser check use `@noble/post-quantum` 0.8.0 (self-audited, not
  independently audited — acceptable because a v5 seal needs the Ed25519 signature too); the Python verifier uses
  `cryptography` 51+ (`pip install cryptography`, OpenSSL-backed). Certificates stay Ed25519 (`v: 1`) for now.
- **Check**: `python3 tools/verify_keely_proof.py --sig signed.json` with
  `{"payload": {…}, "sig": "…", "key_id": "…"}` (or `"canonical": "<the printed text>"`);
  anchors with a v4 or v5 manifest are checked as part of the normal anchor run (v5: both signatures). Add
  `--key keely-signing-key.json` (and `--pq-key keely-pq-signing-key.json` for v5) to use saved copies of the
  public keys.

### Root keys (the signing key's endorsement)

Above the online signing key sit Keely's **root keys**: OpenSSH security keys
(`sk-ssh-ed25519@openssh.com`, application `ssh:keely-root`), one per YubiKey,
created with a PIN required. A root key endorses the signing key by signing the
exact bytes of `keely-signing-key.json`.

- **Root keys**: `https://keely.ae/.well-known/keely-root-keys` (and
  `.well-known/keely-root-keys` in the public log), OpenSSH `allowed_signers`
  format: `keely-root-a namespaces="keely-key" sk-ssh-ed25519@openssh.com AAAA… keely-root-a`.
- **Endorsement**: `.well-known/keely-signing-key.json.sig`, an SSHSIG (OpenSSH
  `PROTOCOL.sshsig`): namespace `keely-key`, hash `sha512`, over the key file's bytes.
  For a security key the Ed25519 signature covers
  `sha256(application) ‖ flags ‖ counter (uint32) ‖ sha256(SSHSIG signed data)`
  (`PROTOCOL.u2f`); `flags` must have **user presence (0x01)** and **user
  verification (0x04)**: the YubiKey was touched and unlocked with its PIN.
- **Revoked root keys**: `.well-known/keely-root-keys.revoked`, one public key per
  line (`sk-ssh-ed25519@openssh.com AAAA… comment`). A revoked key's endorsement never counts.
- **Check**: `ssh-keygen -Y verify -f keely-root-keys -I keely-root-a -n keely-key -s keely-signing-key.json.sig -r keely-root-keys.revoked < keely-signing-key.json`
  (OpenSSH 8.2+), or `python3 verify_keely_proof.py --root-keys keely-root-keys keely-signing-key.json.sig --revoked keely-root-keys.revoked --key keely-signing-key.json`,
  which also insists on the two flags.

## 4. Verifying a bundle, start to finish

### A renter's proof bundle (one command)

On the receipt, after the phone check, **Download proof bundle** gives
`KY-<ref>-proof.zip`: `records/evidence.json` (every evidence row of the booking with
exactly the fields its hash covers), `records/files.json` + `files/` (the contract and
the pickup / return photos, the sealed bytes), `records/path.json`, `anchor/` (the
night's manifest, its `.ots` proofs, `signature.json`, from v6 also the manifest
before it as `previous.manifest`), `keys/` (the signing key, the
root keys, the endorsement `.sig`, the revocation list), `README.txt` and
`verify_keely_proof.py`.

```bash
python3 verify_keely_proof.py KY-<ref>-proof.zip
```

It runs sections 1, 3 and the two signature checks and ends with the four checks
of keely.ae/verify — **Unchanged** (files, chain, path to the root; from v6 also the manifest's link to the one before it) · **In Bitcoin** ·
**Signed by Keely** · **Key confirmed by root key**. Exit code 0: all four hold;
2: something is still pending (no Bitcoin block yet, no endorsement); 1: a check
failed. The bundle carries its own copy of the keys: compare the printed root-key
fingerprints with `https://keely.ae/.well-known/keely-root-keys` and this log.

### An operator's anchor download

The downloaded bundle is `keely-anchor-<date>-<HHMM>.txt` (the manifest), one
`.ots` per calendar, and `KY-<ref>-path.json`.

```bash
# 1. The manifest's digest is what was timestamped.
sha256sum keely-anchor-2026-10-15-2300.txt

# 2. Bitcoin confirms the timestamp. Needs the standard client:
#    pip install opentimestamps-client
ots verify -f keely-anchor-2026-10-15-2300.txt \
           keely-anchor-2026-10-15-2300-alice.btc.calendar.opentimestamps.org.ots
# → "Success! Bitcoin block <height> attests existence as of <date>"
```

3. Open `KY-<ref>-path.json`. Recompute the leaf from `booking_id`,
   `evidence_head` and `audit_head` with the v2 formula and check it equals
   `leaf`.
4. Replay `path` as above and check you reach `root`.
5. Check that `root` is the `root:` line of the manifest you just verified.
   The booking is now tied to a Bitcoin block.
6. To go further, ask the operator for the booking's `booking_evidence` and
   `booking_audit_log` rows and the stored files, then run the checks in
   sections 1 and 2. The heads you recompute must equal the ones in the JSON.
   For the evidence rows: `python3 verify_keely_proof.py --entries rows.json
   KY-<ref>-path.json` re-checks the chain and v3 blocks, and confirms that the
   anchored head is in it.

Steps 1–5 need nothing from Keely beyond the files themselves. Step 6 needs
the rows, but it needs no trust: anything altered fails.

---

## 5. What this proves, and what it does not

**Proves.** That the record existed in exactly this form no later than the
Bitcoin block's timestamp, and that it has not changed since. For v3 entries
with a block, also that each entry was made no earlier than that block was
mined: an upper and a lower bound, both from Bitcoin. Every file,
label, path, note and booking-field change is inside a hash committed to that
block. Alter any byte and the chain breaks; remove an entry and the links
either side no longer meet. Nobody — operator, renter or Keely — can
retroactively edit, insert or delete without it showing.

**Does not prove.**

- **That a photo is truthful.** It proves the image was recorded and has not
  been altered since. It cannot say the damage shown is this car's, or that the
  photo was not staged.
- **When a photo was taken.** `created_iso` is when the *server received* the
  entry. A photo taken on Monday and uploaded on Wednesday is anchored
  Wednesday. The anchor is an upper bound on age. A v3 block is a lower bound
  on when the *entry* was made, not on when the photo was taken: an old photo
  can still be uploaded today. The perceptual hash helps here, because a photo
  reused from another booking is flagged as similar.
- **Where something happened, or when a photo was taken.** In v4, `geo`, `captured_iso` and
  `source` are what the staff device reported, sealed as reported. A device can be wrong
  or be made to lie. The record proves what was claimed and when it was recorded, not
  that the claim is true.
- **Who the signer was.** A signature proves a signature was captured on a
  device at a time, and the record proves it has not changed. It does not
  establish that the named person made it. Identity rests on the licence and
  passport the operator collected, not on this chain.
- **Anything before the anchor.** An anchor fixes a moment. Between the last
  anchor and now, records are chained but not yet witnessed by Bitcoin.
- **Anything about the audit log before migration 0068.** Rows older than that
  were chained retroactively by its backfill.
