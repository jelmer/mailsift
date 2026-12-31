# Writing extractors

An extractor is a small, standalone program that turns one incoming
RFC822 email into zero or more structured artifacts: a calendar event,
a receipt, a parcel-tracking record, a bill, a ticket. mailsift ships no
extractors of its own; it discovers yours at startup by scanning the
configured `extractors_dir` for `*.yaml` manifests. A ready-made
collection lives at
[mailsift-extractors](https://github.com/jelmer/mailsift-extractors).

The contract is deliberately small: mailsift feeds your program the raw
message on stdin and reads structured files back out of its working
directory. Everything else - which language you write in, how you parse
the mail, what libraries you pull in - is up to you.

## The two files

Each extractor is a pair living side by side in `extractors_dir`:

- `<name>.yaml` - the manifest: identity, dispatch hints, and a pointer
  to the script.
- `<name>.py` (or whatever the manifest names) - the executable script.

Files whose names begin with `.` or `_` are skipped during discovery, so
a `_lib/` directory of shared helpers or a `_tests/` directory of
fixtures stays invisible to the loader.

## Manifest YAML format

A manifest is named `<name>.yaml`. By default it pairs with a sibling
executable at `<name>.py`; the `script:` field overrides that when the
script lives elsewhere or under a different name.

```yaml
name: my-vendor              # required: unique identifier
order: 50                    # optional: lower runs earlier; default 100
script: my-vendor.py         # optional: defaults to <name>.py next to the manifest
from_domains:                # optional: dispatch hint, case-insensitive
  - vendor.example
  - "*.vendor.example"       # wildcard matches the bare domain and any subdomain
subject_regex: "(?i)..."     # optional: dispatch hint
requires:                    # optional: body-shape requirements (all must hold)
  - html                     #   message has a text/html part
  - text                     #   message has a text/plain part
  - "attachment:text/calendar"            # has a part of this MIME type
  - "attachment:filename:*.ics"           # has a part whose filename matches
require_dkim:                # optional: only run on a passing DKIM signature
  - vendor.example           #   from one of these domains (leading `.` = suffix
  - ".vendor.example"        #   match, subdomains only, not the bare domain)
  - "@from"                  #   or: signed by the From: domain (or a sub/parent)
unsigned_before: "2019-01-01" # optional: also accept unsigned mail received
                             #   before this date (needs require_dkim)
```

### Fields

| Field           | Type            | Required | Notes |
|-----------------|-----------------|----------|-------|
| `name`          | string          | yes      | Unique across all discovered manifests. Used in logs and dedup bookkeeping. |
| `order`         | int             | no       | Default `100`. Lower numbers run earlier; ties break on manifest filename. |
| `script`        | string          | no       | Path to the executable, relative to the manifest's directory. Defaults to `<name>.py`. Must be `chmod +x`. |
| `from_domains`  | list of strings | no       | Case-insensitive match against the lowercased `From:` domain. `*.example.com` matches `example.com` and any subdomain. An empty list means "no `From:` constraint". |
| `subject_regex` | string          | no       | A regex applied to the `Subject:` header. Use `(?i)` for case-insensitive matching. |
| `requires`      | list of strings | no       | Body-shape requirements; every entry must be satisfied. Supported shapes: `html`, `text`, `attachment:<type>/<subtype>`, `attachment:filename:<pattern>`. Filename patterns accept a single leading or trailing `*` (e.g. `*.ics`, `boarding-*`). |
| `require_dkim`  | list of strings | no       | DKIM signing domains that authorise the message. Plain entries are exact matches; entries with a leading `.` are suffix matches against the signing domain (`.myshopify.com` matches `shop42.myshopify.com` but not `myshopify.com`). `@from` matches a signature from the `From:` domain itself, a subdomain of it or a parent of it, for templates many senders share under their own domains (the extractor must then recognise the template itself). It is weaker than listing domains: it only shows that the sender signed for its own domain, not that the mail came from the vendor whose template it is. |
| `unsigned_before` | `YYYY-MM-DD` | no     | When the vendor started signing (midnight UTC). Mail that fails `require_dkim` still runs if it was received before this date. Requires `require_dkim`. |

### Dispatch semantics

The manifest hints are cheap prefilters: they let mailsift decide, from
the headers and the MIME shape alone, whether to bother spawning your
script. Within one category, *at least one* entry must match (except
`requires`, where *every* entry must hold). Across categories, *all*
declared categories must match. An omitted or empty category means "no
constraint".

`from_domains`, `subject_regex` and `requires` are evaluated against the
parsed headers and (for `requires`) the message's MIME structure, so
whole classes of message can be skipped before your process ever starts.
`require_dkim` consults the topmost `Authentication-Results:` header;
messages that lack the header entirely are skipped. The milter
front-end, which sees mail before the MTA has authenticated it, can't
enforce `require_dkim` and opts out of that check at run time - use
`replay` or `imap-scan` for retroactive runs that need DKIM enforcement.

`unsigned_before` is for vendors that only started signing at some
point: their older mail has no signature to check. Whether a message
predates the cutoff is decided by when it reached you, never by its
`Date:` or `Received:` headers, which a forger writes. `imap-scan`
uses the server's INTERNALDATE, `maildir-scan` the delivery timestamp
at the start of the Maildir filename, and `replay` takes
`--received-at`. Live delivery always arrives after the cutoff, and a
message with no known arrival time is treated the same way, so
unsigned mail is refused.

Getting the hints right matters for performance, but they never change
correctness: if a message slips through the prefilter, your script still
gets the final say by writing (or not writing) artifacts.

Validate your manifests before relying on them:

```sh
mailsift check --extractors /path/to/extractors   # bails on the first problem
mailsift lint  --extractors /path/to/extractors   # reports every problem at once
```

Both parse every YAML, compile each `subject_regex`, check the
`requires:` shapes, and confirm each named script exists and is
executable. `lint` additionally flags cross-directory name collisions,
which is handy as a pre-commit check.

## What an extractor must do

mailsift runs your extractor as a subprocess. The full input/output
contract is:

- **stdin**: the raw RFC822 message, unmodified.
- **cwd**: a fresh, empty per-run tempdir. Write whatever artifact files
  you like into it; mailsift reads them back when your process exits.
- **stdout / stderr**: captured to logs. **Not used** for artifact
  discovery - write files, not JSON to stdout.
- **exit code**: `0` for success (an empty cwd is fine and means
  "nothing to extract"); non-zero means "this extractor failed", which
  is logged and does not affect any other extractor or block mail
  delivery.
- **timeout**: per-extractor, default 10s. Your process is killed if it
  runs longer.

So the whole job is: read the message on stdin, decide what (if
anything) it contains, and drop named files into the current directory.

A Python extractor might open like:

```python
#!/usr/bin/env python3
import sys
from email import message_from_binary_file
from pathlib import Path

msg = message_from_binary_file(sys.stdin.buffer)

# ... inspect msg headers and parts, build your artifact ...

Path("flight-fr1234.event.ics").write_bytes(ics_bytes)
```

Nothing about the contract is Python-specific. A shell script, a Go
binary, a Rust program - anything executable that reads stdin and writes
files works equally well. The mailsift-extractors repo ships a small
Python helper (`_lib/mailsift_extractor.py`) that parses the message and
exposes the from-address, subject, decoded bodies, `application/ld+json`
blocks, and attachments; it's a convenience, not a requirement.

### Artifact filenames

mailsift classifies every file in cwd by its suffix. The part before the
suffix - the `<slug>` - is yours to choose and becomes the default
filename when the artifact is filed on disk.

Structure the slug as `<what-it-is>-<date>`: `ryanair-fr1234-2026-04-10`,
not `boarding-pass`. Kinds that carry their own identifying fields
(bills, receipts, reservations, ...) get renamed from those when filed,
so the slug is mostly a fallback there. Tickets are the exception - a
PDF or a pkpass has nothing readable inside it, so the slug is the only
name the blob will ever have, and every ticket called `boarding-pass`
lands on the same path. Use an ISO `YYYY-MM-DD` date so names sort
chronologically.

| Filename                   | Kind           | Required content |
|----------------------------|----------------|------------------|
| `<slug>.event.ics`         | `event`        | A valid iCalendar file. The `UID` inside is the dedup key. Multiple `VEVENT`s in one file are split into separate events. |
| `<slug>.reservation.json`  | `reservation`  | A schema.org-style reservation object (`FlightReservation`, `TrainReservation`, `BusReservation`, `LodgingReservation`, `EventReservation`, `FoodEstablishmentReservation`, `RentalCarReservation`). mailsift converts it into a calendar event. A cancellation mail emits the same record with `reservationStatus: ReservationCancelled`; the event keeps its UID and is marked `STATUS:CANCELLED`. When a mail lists a booking's whole itinerary (a confirmation, or a change confirmation), set `"mailsift:itineraryComplete": true` on each leg: older legs of that booking it no longer lists, such as a flight it was moved off, are then marked cancelled. |
| `<slug>.parcel.json`       | `parcel`       | Loose schema.org `ParcelDelivery` JSON. Must include `trackingNumber` (the dedup key). Merged with any prior record for the same tracking number as the parcel progresses. |
| `<slug>.receipt.json`      | `receipt`      | Loose schema.org `Order` / `Invoice` JSON. Must include `orderNumber` (or `identifier`) and a merchant/seller name. |
| `<slug>.receipt.<ext>`     | `receipt`      | Companion blob (typically `.pdf`) for a receipt. Must ship with a same-slug `.receipt.json`; filed beside it under `<merchant>-<order>.<ext>`. Orphan blobs are dropped. |
| `<slug>.bill.json`         | `bill`         | JSON with `payee`, `amount`, `dueDate`, `invoiceNumber`. |
| `<slug>.bill.<ext>`        | `bill`         | Companion blob (typically `.pdf`) for a bill. Must ship with a same-slug `.bill.json`; filed beside it under `<payee>-<invoice>.<ext>`. Orphan blobs are dropped. |
| `<slug>.subscription.json` | `subscription` | schema.org-ish JSON carrying at least `subscriptionDuration`. Downstream tooling synthesises renewal reminders from it. |
| `<slug>.ticket.<ext>`      | `ticket`       | Any binary blob (PDF, pkpass, image, ...) other than JSON. Dedup is by content hash; `<ext>` is taken literally as the on-disk extension. The slug is the filed name, so make it specific: `ryanair-fr1234-2026-04-10.ticket.pdf`. |
| `<slug>.ticket.json`       | `ticket`       | What the same-slug ticket is for: `reservationNumber`, `underName`, `provider` and `date` (`YYYY-MM-DD`), all optional. Never filed itself. |

Dotfiles and other `_*` files are skipped silently; any other
unrecognised filename in cwd is logged with a warning. Emit as many
artifacts as the message warrants - one boarding-pass email can produce
a `.ticket.pdf` and a `.reservation.json` at once.

A filed ticket gets a `<slug>.meta.json` sidecar beside it recording
the blob's filename and content type, plus the booking reference and
passenger from a `.reservation.json` emitted in the same run. Emitting
both from one message is what makes a ticket traceable back to its
trip.

A ticket mailed apart from its booking - a boarding pass sent after
check-in - has no reservation to go with it, and the mail is too thin
to make one. Name the booking in a same-slug `.ticket.json` instead:

```json
{"reservationNumber": "ABC123", "provider": "KLM", "date": "2030-06-03"}
```

Its fields take precedence over a sibling reservation's, which fill in
any it leaves out, and its `date` decides the year the ticket is filed
under.

Receipts and bills accept the same `<slug>.<kind>.<ext>` form for
companion attachments (typically the vendor's PDF). Pair by using the
same slug for the JSON and the blob (`digitalocean-2026-08.receipt.json`
next to `digitalocean-2026-08.receipt.pdf`); the pipeline files the
blob under the same `<merchant>-<order>` (or `<payee>-<invoice>`) name
as the JSON, so a re-run overwrites in place and the blob is kept or
replaced along with its JSON. A blob with no
same-slug JSON sibling is dropped with a warning: always emit the
structured record too.

Bills, parcels and subscriptions are **not** auto-synthesised into
calendar events. If you want a bill's due date to show on the calendar,
emit both a `.bill.json` *and* a `.event.ics` from the same run -
explicit beats clever.

Give every date-time a timezone: a UTC offset or `Z` in JSON
(`2026-04-10T18:45:00+02:00`), a `TZID` or `Z` in an `.ics`. mailsift
logs a warning naming the field when an event's `DTSTART` / `DTEND` or
one of a reservation's times has none. Whole dates (`2026-04-10`) are
fine.

### Recommended optional fields

The core fields above are the minimum. Everything else is passed through
untouched, but a handful of extra keys light up the downstream tooling
(web dashboard, calendar sinks, tracker registration) without any
kind-specific plumbing:

- `url` (any kind): a link to view or manage the artifact on the
  vendor's site. The web dashboard renders it as an "open" link next
  to the raw JSON. Kind-specific aliases are also honoured:
  `trackingUrl` for parcels, `orderUrl` for receipts, `paymentUrl` /
  `invoice.url` for bills, `managementUrl` for subscriptions.
  Non-`http(s)` URLs are silently dropped.
- For parcels: `trackingUrl` is the carrier's public tracking page.
  Extractors that can extract or synthesise one directly should; if
  they don't, mailsift synthesises one from `provider.@id` +
  `trackingNumber` for the well-known carriers (Royal Mail, DPD,
  Evri, and a few others).

### Dedup is mailsift's job, not yours

Extractors don't deal with duplicate detection, the on-disk layout, or
CalDAV. You just need to produce stable identifiers *inside* the
artifacts - the `UID` in an `.ics`, `trackingNumber` in a parcel,
`orderNumber` in a receipt, `invoiceNumber` in a bill - and mailsift
derives the dedup key from there. The same message replayed twice, or a
follow-up status email for the same parcel, collapses onto the same
record.

When two messages collapse onto one record, the one sent last wins,
whatever order they are processed in: a rescan of older mail doesn't
roll a record back. mailsift takes the date from the message's `Date:`
header, falling back to its newest `Received:` header, and stamps it on
the JSON records it files as `receivedAt`, keeping the header's UTC
offset (e.g. `2026-11-06T00:30:00+01:00`). Records are ordered by the
instant, so offsets don't affect which one wins. Set `receivedAt`
yourself only if the message date is the wrong one to order by.

Calendar events are ordered by their `DTSTAMP`. Leave it out of an
`.event.ics` you build yourself and mailsift fills in the message date;
pass an organiser's `DTSTAMP` through untouched.

### Optional `_manifest.json`

An extractor may drop a `_manifest.json` in cwd with `notes` and
per-file `annotations`. It is purely informational: mailsift still
discovers artifacts by scanning cwd, and the manifest can neither add
nor remove them.

```jsonc
{
  "notes": ["matched ld+json FlightReservation for FR1234"],
  "annotations": {
    "flight-fr1234.reservation.json": { "confidence": "high", "source": "ld+json" }
  }
}
```

## Testing and debugging

Because the contract is "stdin in, files out", running an extractor by
hand is one line:

```sh
mkdir /tmp/run && cd /tmp/run && /path/to/extractors/my-vendor.py < saved-message.eml
ls
```

To exercise the full pipeline - dispatch, dedup, and filing - replay a
saved message through mailsift itself:

```sh
mailsift replay saved-message.eml --extractors /path/to/extractors --dry-run
```

Add `--explain` for a per-extractor dispatch table showing which
extractors matched, which were prefiltered out and why, and what each
producing extractor emitted - the quickest way to work out why your new
extractor did or didn't fire on a given message.

### Golden-file tests

`mailsift test-extractor` checks an extractor against saved messages
without any test code. Each fixture `<stem>.eml` has a
`<stem>.expected.json` next to it naming the extractor and the files it
should write:

```json
{
  "extractor": "my-vendor",
  "artifacts": {
    "my-vendor-ab123-2026-04-10.receipt.json": {"orderNumber": "AB123", "merchant": "My Vendor"},
    "my-vendor-ab123-2026-04-10.event.ics": "BEGIN:VCALENDAR\r\n...",
    "my-vendor-ab123-2026-04-10.receipt.pdf": {"sha256": "3f1a..."}
  }
}
```

`.json` artifacts are stored as parsed JSON, other text files as a
string and binary files by their SHA-256. A message that should produce
nothing has an empty `artifacts` object.

Create or refresh expected files with `--update`, review the result,
and commit it alongside the fixture:

```sh
mailsift test-extractor --extractors extractors --extractor my-vendor \
    --update tests/corpus/my-vendor-receipt.eml
mailsift test-extractor --extractors extractors tests/corpus/*.eml
```

`--extractor` is only needed when creating a file; afterwards the
extractor named in it is used. For each fixture the command first
checks that the manifest's `from_domains`, `subject_regex` and
`requires:` would dispatch the message to the extractor at all, then
runs it and reports every missing, unexpected or changed artifact, with
the differing values for JSON and a line diff for text. Files with an
unrecognised suffix and a non-zero exit count as failures.
`require_dkim` is skipped unless you pass `--check-dkim`, since saved
fixtures rarely carry an `Authentication-Results:` header. The exit
status is non-zero if any fixture fails or has no expected file.
