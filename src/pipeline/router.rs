//! Per-artifact routing: each successful extractor run hands its
//! artifacts here, and the router files them to the appropriate sink
//! (event sink, bills dir, parcels dir, …). The routing decisions
//! (which kind goes where, what fallback year to use for tickets, how
//! to render a multi-artifact rollup line) all live in this module
//! so `pipeline/mod.rs` can stay focused on MIME parsing and
//! extractor dispatch.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use chrono::{DateTime, FixedOffset};
use tracing::{debug, info, warn};

use crate::artifacts::{Artifact, Kind};
use crate::reservation;
use crate::seen::{self, Store as SeenStore};
use crate::targets::{
    EventSink, EventSinkKind, FileOutcome, SingleEvent, bills, floating_times, json_target,
    parcels, receipts, reservations, split_calendar, subscriptions, tickets,
};

/// Per-`pipeline::run` tally of successful artifact filings. Used to
/// emit one compact INFO line per source message instead of one per
/// artifact.
#[derive(Default)]
pub(super) struct Summary {
    /// `extractor name -> per-kind counts` (indexed by `Kind as usize`).
    /// `BTreeMap` so the rendered string is stable across invocations.
    counts: BTreeMap<String, [u32; 7]>,
    /// Kinds filed for this message, each once, in first-filed order,
    /// including ones already filed with the same content
    /// (`FileOutcome::Kept`), which the rendered line doesn't count:
    /// see [`Self::kinds`].
    filed: Vec<Kind>,
    /// When set, the filer functions skip the actual target write
    /// (disk / CalDAV / SMTP / Firefly / trackers) but still bump the
    /// summary as if the write had succeeded. Reports what `--dry-run`
    /// would do.
    pub(super) dry_run: bool,
    /// An extractor or the filing of one of its artifacts failed.
    pub(super) failed: bool,
}

impl Summary {
    pub(super) fn new(dry_run: bool) -> Self {
        Self {
            counts: BTreeMap::new(),
            filed: Vec::new(),
            dry_run,
            failed: false,
        }
    }

    pub(super) fn bump(&mut self, extractor: &str, kind: Kind) {
        self.keep(kind);
        let kind_index = kind as usize;
        // Avoid allocating a new `String` on every bump — only allocate
        // when this is the first sighting of the extractor. `BTreeMap`
        // has no `entry_ref`, so we do the two-lookup dance manually.
        if let Some(counts) = self.counts.get_mut(extractor) {
            counts[kind_index] += 1;
        } else {
            let mut counts = [0u32; 7];
            counts[kind_index] = 1;
            self.counts.insert(extractor.to_string(), counts);
        }
    }

    /// Record that an artifact of this kind was already filed as is.
    pub(super) fn keep(&mut self, kind: Kind) {
        if !self.filed.contains(&kind) {
            self.filed.push(kind);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// The artifact kinds filed for this message, each once, counting
    /// ones already filed unchanged: a message processed a second time
    /// (a retry, a rescan) is still about the same thing.
    pub(super) fn kinds(&self) -> Vec<Kind> {
        self.filed.clone()
    }

    /// Render as e.g. `easyjet=2 events, ns=1 bill + 1 event`.
    pub(super) fn render(&self) -> String {
        let mut out = String::new();
        for (i, (extractor, counts)) in self.counts.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{extractor}=");
            let mut wrote_kind = false;
            for (count, singular, plural) in [
                (counts[Kind::Event as usize], "event", "events"),
                (counts[Kind::Bill as usize], "bill", "bills"),
                (counts[Kind::Parcel as usize], "parcel", "parcels"),
                (counts[Kind::Receipt as usize], "receipt", "receipts"),
                (counts[Kind::Ticket as usize], "ticket", "tickets"),
                (
                    counts[Kind::Subscription as usize],
                    "subscription",
                    "subscriptions",
                ),
                (
                    counts[Kind::Reservation as usize],
                    "reservation",
                    "reservations",
                ),
            ] {
                if count == 0 {
                    continue;
                }
                if wrote_kind {
                    out.push_str(" + ");
                }
                let label = if count == 1 { singular } else { plural };
                let _ = write!(out, "{count} {label}");
                wrote_kind = true;
            }
        }
        out
    }
}

/// Warn about the date-times in an extractor's artifact that have no
/// timezone. Such a time is read in whatever zone its consumer happens
/// to be in, which is rarely where the event is.
fn warn_floating_times<S: AsRef<str>>(
    extractor: &str,
    artifact: &Artifact,
    floating: anyhow::Result<Vec<S>>,
) {
    match floating {
        Ok(fields) if fields.is_empty() => {}
        Ok(fields) => {
            let fields: Vec<&str> = fields.iter().map(AsRef::as_ref).collect();
            warn!(
                extractor,
                path = %artifact.path.display(),
                fields = fields.join(", "),
                "date-time has no timezone"
            );
        }
        Err(e) => warn!(
            extractor,
            path = %artifact.path.display(),
            error = format!("{e:#}"),
            "failed to check artifact for date-times without a timezone"
        ),
    }
}

pub(super) fn file_event_artifact(
    extractor: &str,
    artifact: &Artifact,
    event_sink: &EventSinkKind,
    seen: Option<&SeenStore>,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    let body = match fs::read_to_string(&artifact.path) {
        Ok(b) => b,
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to read event body"
            );
            summary.failed = true;
            return;
        }
    };

    let singles = match split_calendar(&body) {
        Ok(s) => s,
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to parse event body"
            );
            summary.failed = true;
            return;
        }
    };

    if singles.is_empty() {
        warn!(
            extractor,
            path = %artifact.path.display(),
            "no usable VEVENT (missing UID?)"
        );
        return;
    }
    warn_floating_times(extractor, artifact, floating_times(&body));

    for event in &singles {
        file_single(extractor, event, event_sink, seen, message_date, summary);
    }
}

/// File the raw `.reservation.json` payload under `reservations_dir`.
///
/// Separate from the calendar conversion below: the VEVENT keeps only
/// what iCalendar can express, so the booking reference, passenger and
/// price survive only in the JSON. A reservation we can't render as an
/// event is still worth archiving, and vice versa.
pub(super) fn file_reservation_json(
    extractor: &str,
    artifact: &Artifact,
    reservations_dir: &Path,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    if summary.dry_run {
        summary.bump(extractor, Kind::Reservation);
        return;
    }
    match reservations::file_reservation(&artifact.path, reservations_dir, message_date) {
        // One bump per record written, matching the event side, where
        // a multi-leg itinerary counts as several events.
        Ok(outcomes) => {
            for outcome in outcomes {
                if matches!(outcome, FileOutcome::Kept(_)) {
                    summary.keep(Kind::Reservation);
                } else {
                    summary.bump(extractor, Kind::Reservation);
                }
            }
        }
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file reservation"
            );
            summary.failed = true;
        }
    }
}

/// Cancel the archived legs a complete itinerary no longer lists, and
/// mark their calendar events cancelled. See
/// [`reservations::cancel_superseded_legs`].
pub(super) fn cancel_superseded_legs(
    extractor: &str,
    artifact: &Artifact,
    reservations_dir: &Path,
    event_sink: &EventSinkKind,
    seen: Option<&SeenStore>,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    if summary.dry_run {
        return;
    }
    let cancelled = match reservations::cancel_superseded_legs(
        &artifact.path,
        reservations_dir,
        message_date,
    ) {
        Ok(c) => c,
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to cancel superseded legs"
            );
            summary.failed = true;
            return;
        }
    };
    for (path, record) in cancelled {
        info!(extractor, path = %path.display(), "leg no longer in the itinerary; marked cancelled");
        let events = match reservation::convert(&record) {
            Ok(events) => events,
            Err(e) => {
                warn!(
                    extractor,
                    path = %path.display(),
                    error = format!("{e:#}"),
                    "failed to convert cancelled leg"
                );
                summary.failed = true;
                continue;
            }
        };
        for event in &events {
            file_single(extractor, event, event_sink, seen, message_date, summary);
        }
    }
}

pub(super) fn file_reservation_artifact(
    extractor: &str,
    artifact: &Artifact,
    event_sink: &EventSinkKind,
    seen: Option<&SeenStore>,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    let singles = match reservation::convert_file(&artifact.path) {
        Ok(s) => s,
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to convert reservation"
            );
            summary.failed = true;
            return;
        }
    };
    if singles.is_empty() {
        debug!(
            extractor,
            path = %artifact.path.display(),
            "reservation type not supported; ignoring"
        );
        return;
    }
    warn_floating_times(
        extractor,
        artifact,
        reservation::floating_times_file(&artifact.path),
    );
    for single in &singles {
        file_single(extractor, single, event_sink, seen, message_date, summary);
    }
}

pub(super) fn file_bill_artifact(
    extractor: &str,
    artifact: &Artifact,
    bills_dir: &Path,
    firefly: Option<&crate::targets::firefly::FireflySink>,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    if summary.dry_run {
        summary.bump(extractor, Kind::Bill);
        return;
    }
    match bills::file_bill(&artifact.path, bills_dir, firefly, message_date) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Bill);
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Bill),
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file bill"
            );
            summary.failed = true;
        }
    }
}

/// File a bill companion blob (`<slug>.bill.pdf`, etc.) alongside its
/// same-slug `.bill.json` sibling in the same run. An orphan blob (no
/// sibling, or a sibling that fails to yield a paired name) is dropped
/// with a warning: the extractor should have emitted the structured
/// record too.
pub(super) fn file_bill_blob_artifact(
    extractor: &str,
    artifact: &Artifact,
    all_artifacts: &[Artifact],
    bills_dir: &Path,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    let Some((pair, received_at)) = sibling_json_body(all_artifacts, Kind::Bill, &artifact.slug)
        .and_then(|body| {
            let pair = bills::paired_name_from_json(&body)?;
            Some((pair, sibling_received_at(&body, message_date)))
        })
    else {
        warn!(
            extractor,
            path = %artifact.path.display(),
            slug = %artifact.slug,
            "bill blob has no same-slug .bill.json sibling; dropping"
        );
        summary.failed = true;
        return;
    };
    // After the pairing, so a dry run counts only what a live one files.
    if summary.dry_run {
        summary.bump(extractor, Kind::Bill);
        return;
    }
    match bills::file_bill_blob(
        &artifact.path,
        &artifact.ext,
        (pair.0.as_str(), pair.1.as_str(), pair.2),
        bills_dir,
        received_at,
    ) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Bill);
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Bill),
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file bill blob"
            );
            summary.failed = true;
        }
    }
}

pub(super) fn file_parcel_artifact(
    extractor: &str,
    artifact: &Artifact,
    parcels_dir: &Path,
    trackers: Option<&crate::targets::trackers::Trackers>,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    if summary.dry_run {
        summary.bump(extractor, Kind::Parcel);
        return;
    }
    match parcels::file_parcel(&artifact.path, parcels_dir, trackers, message_date) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Parcel);
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Parcel),
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file parcel"
            );
            summary.failed = true;
        }
    }
}

fn file_single(
    extractor: &str,
    event: &SingleEvent,
    event_sink: &EventSinkKind,
    seen: Option<&SeenStore>,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    // The disabled sink drops the event: nothing is filed.
    if matches!(event_sink, EventSinkKind::Disabled) {
        return;
    }
    if summary.dry_run {
        summary.bump(extractor, Kind::Event);
        return;
    }
    // An event whose source didn't say when it was created is dated by
    // the message it arrived in. That lets the sink order it against
    // other takes on the same UID, and makes its body the same every
    // time the message is processed.
    // DTSTAMP is always UTC (RFC 5545 section 3.8.7.2).
    let dated = match message_date
        .map(|date| date.with_timezone(&chrono::Utc))
        .filter(|_| event.dtstamp.is_none())
        .map(|message_date| event.with_dtstamp(message_date))
        .transpose()
    {
        Ok(dated) => dated,
        Err(e) => {
            warn!(
                extractor,
                uid = %event.uid,
                error = format!("{e:#}"),
                "failed to date event by its message"
            );
            summary.failed = true;
            return;
        }
    };
    let event = dated.as_ref().unwrap_or(event);
    // Skip the network round-trip when (a) we have a seen.db, (b) the
    // sink is CalDAV (local-dir rewrites are cheap, no point gating),
    // and (c) we've already PUT this exact body for this UID. Local
    // sinks fall through to the always-rewrite path below.
    let hash = seen.and_then(|_| {
        matches!(event_sink, EventSinkKind::Caldav(_)).then(|| seen::hash(event.body.as_bytes()))
    });
    if let (Some(store), Some(h)) = (seen, hash.as_deref())
        && store.is_seen(seen::Kind::Event, &event.uid, h)
    {
        debug!(extractor, uid = %event.uid, "event already filed at this hash; skipping CalDAV PUT");
        // Count toward the summary anyway; the user-visible "filed N
        // events" line should reflect what arrived, not the network
        // optimisation underneath.
        summary.bump(extractor, Kind::Event);
        return;
    }
    match event_sink.file(event) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Event);
            if let (Some(store), Some(h)) = (seen, hash.as_deref()) {
                store.mark(seen::Kind::Event, &event.uid, h);
            }
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Event),
        Err(e) => {
            warn!(
                extractor,
                uid = %event.uid,
                error = format!("{e:#}"),
                "failed to file event"
            );
            summary.failed = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn file_receipt_artifact(
    extractor: &str,
    artifact: &Artifact,
    raw_message: &[u8],
    sink: &receipts::ReceiptSink,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
    recorder: &crate::stats::Recorder,
    now_ts: i64,
) {
    if summary.dry_run {
        summary.bump(extractor, Kind::Receipt);
        return;
    }
    match sink.file_receipt(&artifact.path, raw_message, message_date) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Receipt);
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Receipt),
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file receipt"
            );
            summary.failed = true;
            // The forward sink is the only receipt variant that talks
            // to the network (SMTP or a sendmail pipe). Its failures
            // are the ones a human might want to see on the dashboard,
            // so we record them under a synthetic extractor name.
            if matches!(sink, receipts::ReceiptSink::Forward(_)) {
                let err_snippet = crate::stats::error_snippet(&format!("{e:#}"));
                recorder.record(&crate::stats::Event {
                    ts: now_ts,
                    extractor: RECEIPTS_FORWARD_SINK_NAME.to_string(),
                    outcome: crate::stats::Outcome::Failed,
                    duration_ms: None,
                    from_domain: None,
                    error: Some(err_snippet),
                });
            }
        }
    }
}

/// Synthetic "extractor" identifier used for sink-side receipts-forward
/// failures so they show up in the aggregated stats alongside real
/// extractor runs. The angle-brackets keep the name from ever
/// colliding with a real extractor slug.
pub(super) const RECEIPTS_FORWARD_SINK_NAME: &str = "<sink:receipts-forward>";

/// File a receipt companion blob (`<slug>.receipt.pdf`, etc.) alongside
/// its same-slug `.receipt.json` sibling in the same run. An orphan
/// blob (no sibling, or a sibling that fails to yield a paired name)
/// is dropped with a warning: the extractor should have emitted the
/// structured record too. The [`receipts::ReceiptSink::Forward`]
/// variant is a no-op here: the original RFC822 was already forwarded
/// on the JSON receipt.
pub(super) fn file_receipt_blob_artifact(
    extractor: &str,
    artifact: &Artifact,
    all_artifacts: &[Artifact],
    sink: &receipts::ReceiptSink,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    let Some((pair, received_at)) = sibling_json_body(all_artifacts, Kind::Receipt, &artifact.slug)
        .and_then(|body| {
            let pair = receipts::paired_name_from_json(&body)?;
            Some((pair, sibling_received_at(&body, message_date)))
        })
    else {
        warn!(
            extractor,
            path = %artifact.path.display(),
            slug = %artifact.slug,
            "receipt blob has no same-slug .receipt.json sibling; dropping"
        );
        summary.failed = true;
        return;
    };
    // After the pairing, so a dry run counts only what a live one files.
    if summary.dry_run {
        summary.bump(extractor, Kind::Receipt);
        return;
    }
    match sink.file_receipt_blob(
        &artifact.path,
        &artifact.ext,
        (pair.0.as_str(), pair.1.as_str(), pair.2),
        received_at,
    ) {
        Ok(Some(FileOutcome::Created(_) | FileOutcome::Updated(_))) => {
            summary.bump(extractor, Kind::Receipt);
        }
        Ok(Some(FileOutcome::Kept(_))) => summary.keep(Kind::Receipt),
        Ok(None) => {
            // Forward-sink no-op: nothing to record.
        }
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file receipt blob"
            );
            summary.failed = true;
        }
    }
}

/// Find a same-slug JSON sibling of `kind` in the extractor run and
/// return its body. Used to look up the merchant/order (or
/// payee/invoice) that a companion blob should be paired under.
fn sibling_json_body(all_artifacts: &[Artifact], kind: Kind, slug: &str) -> Option<String> {
    let sibling = all_artifacts
        .iter()
        .find(|a| a.kind == kind && a.ext == "json" && a.slug == slug)?;
    fs::read_to_string(&sibling.path).ok()
}

/// The date a sibling JSON record is filed under: its own `receivedAt`
/// when the extractor set one, the message date otherwise. Mirrors the
/// stamping the JSON sinks do, so a companion blob is ordered exactly
/// like the record it belongs to.
fn sibling_received_at(
    body: &str,
    message_date: Option<DateTime<FixedOffset>>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    // `body` already parsed as a bill or receipt, so this can't fail.
    json_target::received_at_in(json_target::body_with_received_at(body, message_date).as_bytes())
        .expect("sibling JSON parsed a moment ago")
}

pub(super) fn file_subscription_artifact(
    extractor: &str,
    artifact: &Artifact,
    subscriptions_dir: &Path,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    if summary.dry_run {
        summary.bump(extractor, Kind::Subscription);
        return;
    }
    match subscriptions::file_subscription(&artifact.path, subscriptions_dir, message_date) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Subscription);
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Subscription),
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file subscription"
            );
            summary.failed = true;
        }
    }
}

pub(super) fn file_ticket_artifact(
    extractor: &str,
    artifact: &Artifact,
    year: i32,
    sink: &tickets::TicketSink,
    meta: &tickets::TicketMeta,
    message_date: Option<DateTime<FixedOffset>>,
    summary: &mut Summary,
) {
    if summary.dry_run {
        summary.bump(extractor, Kind::Ticket);
        return;
    }
    match sink.file_ticket(
        &artifact.path,
        &artifact.slug,
        &artifact.ext,
        year,
        meta,
        message_date,
    ) {
        Ok(FileOutcome::Created(_) | FileOutcome::Updated(_)) => {
            summary.bump(extractor, Kind::Ticket);
        }
        Ok(FileOutcome::Kept(_)) => summary.keep(Kind::Ticket),
        Err(e) => {
            warn!(
                extractor,
                path = %artifact.path.display(),
                error = format!("{e:#}"),
                "failed to file ticket"
            );
            summary.failed = true;
        }
    }
}

/// Pull a year out of the leading `YYYY` of a string. Returns `None`
/// if the first four chars don't parse as a four-digit integer in a
/// sensible range.
fn year_from_iso_prefix(s: &str) -> Option<i32> {
    let prefix = s.trim().get(..4)?;
    let y: i32 = prefix.parse().ok()?;
    (1970..=9999).contains(&y).then_some(y)
}

/// Pull the earliest start year we can find from this run's sibling
/// `.event.ics` / `.reservation.json` artifacts. Returns `None` if no
/// sibling is parseable.
pub(super) fn earliest_sibling_year(artifacts: &[Artifact]) -> Option<i32> {
    let mut years: Vec<i32> = Vec::new();
    for a in artifacts {
        match a.kind {
            Kind::Event => {
                if let Some(y) = year_from_event_artifact(&a.path) {
                    years.push(y);
                }
            }
            Kind::Reservation => {
                if let Some(y) = year_from_reservation_artifact(&a.path) {
                    years.push(y);
                }
            }
            _ => {}
        }
    }
    years.into_iter().min()
}

/// Read a `.event.ics` file and return the year of its earliest VEVENT
/// DTSTART.
fn year_from_event_artifact(path: &Path) -> Option<i32> {
    use chrono::Datelike;
    use icalendar::Component;
    let body = fs::read_to_string(path).ok()?;
    let calendar: icalendar::Calendar = body.parse().ok()?;
    let mut years: Vec<i32> = Vec::new();
    for component in &calendar.components {
        let icalendar::CalendarComponent::Event(ev) = component else {
            continue;
        };
        if let Some(start) = ev.get_start() {
            let date: chrono::NaiveDate = start.into();
            years.push(date.year());
        }
    }
    years.into_iter().min()
}

/// Minimal struct for the year-of-earliest-date computation. We need
/// the start date from a reservation but don't want to depend on
/// `crate::reservation`'s full deserialisation succeeding; the date
/// fields here are intentionally `String` rather than parsed
/// date-times so the cheap year-prefix extraction still works against
/// inputs we can't fully understand (e.g. Tebi's `InstantLocalizable`,
/// which the full reservation deserializer handles but which the
/// year-prefix path would also accept after we strip the wrapper).
#[derive(Debug, serde::Deserialize)]
struct ReservationDates {
    #[serde(default, rename = "checkinTime")]
    checkin_time: Option<String>,
    #[serde(default, rename = "checkinDate")]
    checkin_date: Option<String>,
    #[serde(default, rename = "startTime")]
    start_time: Option<String>,
    #[serde(default, rename = "pickupTime")]
    pickup_time: Option<String>,
    #[serde(default, rename = "reservationFor")]
    reservation_for: Option<NestedDates>,
}

#[derive(Debug, serde::Deserialize)]
struct NestedDates {
    #[serde(default, rename = "departureTime")]
    departure_time: Option<String>,
    #[serde(default, rename = "startDate")]
    start_date: Option<String>,
    #[serde(default, rename = "doorTime")]
    door_time: Option<String>,
}

/// One or many reservations: schema-ld extractors sometimes emit a
/// top-level array even for a single trip.
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum ReservationDatesDoc {
    Many(Vec<ReservationDates>),
    One(Box<ReservationDates>),
}

impl ReservationDatesDoc {
    fn into_vec(self) -> Vec<ReservationDates> {
        match self {
            ReservationDatesDoc::One(r) => vec![*r],
            ReservationDatesDoc::Many(rs) => rs,
        }
    }
}

/// What an extractor says about one of its tickets, in a same-slug
/// `<slug>.ticket.json`: the booking it belongs to, for a ticket mailed
/// without one beside it, like a boarding pass after check-in.
#[derive(Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct TicketRecord {
    #[serde(default)]
    reservation_number: Option<String>,
    #[serde(default)]
    under_name: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    /// The day the ticket is for, as `YYYY-MM-DD`; files it under that
    /// year.
    #[serde(default)]
    date: Option<chrono::NaiveDate>,
}

impl TicketRecord {
    pub(super) fn year(&self) -> Option<i32> {
        use chrono::Datelike;
        self.date.map(|d| d.year())
    }

    /// The record's fields, falling back to `sibling`'s for any it
    /// leaves out.
    pub(super) fn meta_over(&self, sibling: &tickets::TicketMeta) -> tickets::TicketMeta {
        tickets::TicketMeta {
            reservation_number: self
                .reservation_number
                .clone()
                .or_else(|| sibling.reservation_number.clone()),
            under_name: self
                .under_name
                .clone()
                .or_else(|| sibling.under_name.clone()),
            provider: self.provider.clone().or_else(|| sibling.provider.clone()),
        }
    }
}

/// The `.ticket.json` record for the ticket with this slug, if the
/// extractor wrote one. One that doesn't parse is warned about and
/// ignored, so the ticket is still filed on what the run's
/// reservations say.
pub(super) fn ticket_record(
    extractor: &str,
    records: &[&Artifact],
    slug: &str,
) -> Option<TicketRecord> {
    let record = records.iter().find(|r| r.slug == slug)?;
    let parsed = fs::read_to_string(&record.path)
        .map_err(anyhow::Error::from)
        .and_then(|body| serde_json::from_str(&body).map_err(anyhow::Error::from));
    match parsed {
        Ok(record) => Some(record),
        Err(e) => {
            warn!(
                extractor,
                path = %record.path.display(),
                error = format!("{e:#}"),
                "unreadable ticket record"
            );
            None
        }
    }
}

/// Collect identifying fields from this run's sibling
/// `.reservation.json` artifacts for the ticket sidecar. A boarding
/// pass carries none of this itself, but the reservation filed in the
/// same extractor run does.
///
/// Takes the first reservation that yields each field; a multi-leg
/// itinerary shares its booking reference and passenger across legs,
/// so the first one is representative.
pub(super) fn sibling_ticket_meta(artifacts: &[Artifact]) -> tickets::TicketMeta {
    let mut meta = tickets::TicketMeta::default();
    for a in artifacts {
        if a.kind != Kind::Reservation {
            continue;
        }
        let Some(fields) = reservations::identifying_fields(&a.path) else {
            continue;
        };
        meta.reservation_number = meta.reservation_number.or(fields.reservation_number);
        meta.under_name = meta.under_name.or(fields.under_name);
        meta.provider = meta.provider.or(fields.provider);
    }
    meta
}

/// Read a `.reservation.json` file and return the year of its earliest
/// schema.org date field we recognise.
fn year_from_reservation_artifact(path: &Path) -> Option<i32> {
    let body = fs::read_to_string(path).ok()?;
    let parsed: ReservationDatesDoc = serde_json::from_str(&body).ok()?;
    parsed
        .into_vec()
        .into_iter()
        .flat_map(|r| {
            let nested = r.reservation_for.unwrap_or(NestedDates {
                departure_time: None,
                start_date: None,
                door_time: None,
            });
            [
                r.checkin_time,
                r.checkin_date,
                r.start_time,
                r.pickup_time,
                nested.departure_time,
                nested.start_date,
                nested.door_time,
            ]
        })
        .filter_map(|opt| opt.as_deref().and_then(year_from_iso_prefix))
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::json_target::date_at;
    use std::path::PathBuf;

    #[test]
    fn summary_empty_renders_to_empty_string() {
        let s = Summary::default();
        assert!(s.is_empty());
        assert_eq!(s.render(), "");
    }

    #[test]
    fn summary_bump_records_one_kind() {
        let mut s = Summary::default();
        s.bump("ns", Kind::Bill);
        assert!(!s.is_empty());
        assert_eq!(s.render(), "ns=1 bill");
    }

    #[test]
    fn summary_bump_pluralises_at_two() {
        let mut s = Summary::default();
        s.bump("easyjet", Kind::Event);
        s.bump("easyjet", Kind::Event);
        assert_eq!(s.render(), "easyjet=2 events");
    }

    #[test]
    fn summary_multiple_kinds_joined_with_plus() {
        let mut s = Summary::default();
        s.bump("ns", Kind::Bill);
        s.bump("ns", Kind::Event);
        assert_eq!(s.render(), "ns=1 event + 1 bill");
    }

    #[test]
    fn summary_multiple_extractors_joined_with_comma() {
        let mut s = Summary::default();
        s.bump("a", Kind::Event);
        s.bump("b", Kind::Bill);
        assert_eq!(s.render(), "a=1 event, b=1 bill");
    }

    #[test]
    fn iso_prefix_extracts_year_from_iso_date() {
        assert_eq!(year_from_iso_prefix("2026-06-27T12:00:00Z"), Some(2026));
    }

    #[test]
    fn iso_prefix_rejects_too_short() {
        assert_eq!(year_from_iso_prefix("202"), None);
    }

    #[test]
    fn iso_prefix_rejects_non_numeric() {
        assert_eq!(year_from_iso_prefix("abcd-01-01"), None);
    }

    #[test]
    fn iso_prefix_rejects_year_out_of_range() {
        assert_eq!(year_from_iso_prefix("1969-12-31"), None);
        assert_eq!(year_from_iso_prefix("9999-01-01"), Some(9999));
    }

    #[test]
    fn iso_prefix_trims_leading_whitespace() {
        assert_eq!(year_from_iso_prefix("  2026-01-01"), Some(2026));
    }

    fn write_temp(contents: &str, ext: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(format!("test{ext}"));
        fs::write(&path, contents).unwrap();
        (dir, path)
    }

    #[test]
    fn event_artifact_year_from_single_vevent() {
        let ics = "\
BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:1@example\r
DTSTART:20260627T090000Z\r
DTEND:20260627T100000Z\r
SUMMARY:t\r
END:VEVENT\r
END:VCALENDAR\r
";
        let (_d, path) = write_temp(ics, ".event.ics");
        assert_eq!(year_from_event_artifact(&path), Some(2026));
    }

    #[test]
    fn event_artifact_picks_earliest_when_multiple() {
        let ics = "\
BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:1@example\r
DTSTART:20271001T090000Z\r
DTEND:20271001T100000Z\r
SUMMARY:later\r
END:VEVENT\r
BEGIN:VEVENT\r
UID:2@example\r
DTSTART:20260101T090000Z\r
DTEND:20260101T100000Z\r
SUMMARY:earlier\r
END:VEVENT\r
END:VCALENDAR\r
";
        let (_d, path) = write_temp(ics, ".event.ics");
        assert_eq!(year_from_event_artifact(&path), Some(2026));
    }

    #[test]
    fn event_artifact_returns_none_for_unreadable_path() {
        assert_eq!(
            year_from_event_artifact(Path::new("/nonexistent/missing.ics")),
            None
        );
    }

    #[test]
    fn reservation_artifact_year_from_lodging_checkin() {
        let json = r#"{"@type":"LodgingReservation","checkinTime":"2026-08-15T15:00:00"}"#;
        let (_d, path) = write_temp(json, ".reservation.json");
        assert_eq!(year_from_reservation_artifact(&path), Some(2026));
    }

    #[test]
    fn reservation_artifact_year_from_checkin_date() {
        let json = r#"{"@type":"LodgingReservation","checkinDate":"2015-08-01T15:00:00+09:00"}"#;
        let (_d, path) = write_temp(json, ".reservation.json");
        assert_eq!(year_from_reservation_artifact(&path), Some(2015));
    }

    #[test]
    fn reservation_artifact_year_from_nested_departure() {
        let json = r#"{
            "@type":"FlightReservation",
            "reservationFor":{"departureTime":"2026-09-01T10:00:00Z"}
        }"#;
        let (_d, path) = write_temp(json, ".reservation.json");
        assert_eq!(year_from_reservation_artifact(&path), Some(2026));
    }

    #[test]
    fn reservation_artifact_year_picks_earliest_from_array() {
        let json = r#"[
            {"@type":"LodgingReservation","checkinTime":"2027-01-01"},
            {"@type":"LodgingReservation","checkinTime":"2026-06-01"}
        ]"#;
        let (_d, path) = write_temp(json, ".reservation.json");
        assert_eq!(year_from_reservation_artifact(&path), Some(2026));
    }

    #[test]
    fn reservation_artifact_year_for_event_reservation() {
        let json = r#"{
            "@type":"EventReservation",
            "reservationFor":{"doorTime":"2026-12-31T19:00:00"}
        }"#;
        let (_d, path) = write_temp(json, ".reservation.json");
        assert_eq!(year_from_reservation_artifact(&path), Some(2026));
    }

    #[test]
    fn reservation_artifact_returns_none_for_bare_scalar() {
        let (_d, path) = write_temp("\"just a string\"", ".reservation.json");
        assert_eq!(year_from_reservation_artifact(&path), None);
    }

    fn artifact(kind: Kind, path: PathBuf) -> Artifact {
        Artifact {
            kind,
            path,
            slug: "t".into(),
            ext: match kind {
                Kind::Event => "ics".into(),
                Kind::Reservation => "json".into(),
                _ => "bin".into(),
            },
        }
    }

    #[test]
    fn earliest_sibling_year_picks_min_across_kinds() {
        let ics = "\
BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:1@example\r
DTSTART:20260101T090000Z\r
DTEND:20260101T100000Z\r
SUMMARY:t\r
END:VEVENT\r
END:VCALENDAR\r
";
        let (_d1, event_path) = write_temp(ics, ".event.ics");
        let json = r#"{"checkinTime":"2027-01-01"}"#;
        let (_d2, res_path) = write_temp(json, ".reservation.json");

        let arts = vec![
            artifact(Kind::Event, event_path),
            artifact(Kind::Reservation, res_path),
        ];
        assert_eq!(earliest_sibling_year(&arts), Some(2026));
    }

    #[test]
    fn earliest_sibling_year_ignores_other_kinds() {
        let arts = vec![artifact(Kind::Ticket, PathBuf::from("ignored"))];
        assert_eq!(earliest_sibling_year(&arts), None);
    }

    fn event_about(summary: &str) -> SingleEvent {
        SingleEvent {
            uid: "evt-1@example.com".to_string(),
            body: format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
                BEGIN:VEVENT\r\nUID:evt-1@example.com\r\n\
                DTSTART:20260201T100000Z\r\n\
                SUMMARY:{summary}\r\n\
                END:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            method: None,
            dtstamp: None,
        }
    }

    fn filed_summary(dir: &Path) -> String {
        let body = fs::read_to_string(dir.join("evt-1@example.com.ics")).unwrap();
        let line = body.lines().find(|l| l.starts_with("SUMMARY:")).unwrap();
        line.to_string()
    }

    /// An event that doesn't say when it was created is ordered by
    /// its message: one from an older message must not replace what a
    /// newer one filed under the same UID.
    #[test]
    fn file_single_keeps_event_from_newer_message() {
        let out_dir = tempfile::TempDir::new().unwrap();
        let sink = EventSinkKind::LocalDir(out_dir.path().to_path_buf());
        let mut summary = Summary::default();

        // Sent 2026-01-28 and 2026-01-20 respectively.
        let rebooked = (event_about("Rebooked"), Some(date_at(1769594400)));
        let original = (event_about("Original"), Some(date_at(1768903200)));

        file_single("ex", &rebooked.0, &sink, None, rebooked.1, &mut summary);
        file_single("ex", &original.0, &sink, None, original.1, &mut summary);
        assert_eq!(filed_summary(out_dir.path()), "SUMMARY:Rebooked");
        assert_eq!(summary.render(), "ex=1 event");

        file_single("ex", &rebooked.0, &sink, None, rebooked.1, &mut summary);
        assert_eq!(filed_summary(out_dir.path()), "SUMMARY:Rebooked");
        assert_eq!(summary.render(), "ex=2 events");
    }

    fn caldav_sink(server: &crate::targets::fake_dav::FakeDav) -> EventSinkKind {
        EventSinkKind::Caldav(
            crate::targets::caldav::CaldavSink::new(
                server.base_url.clone(),
                Some("u".into()),
                Some("p".into()),
                crate::targets::fake_dav::runtime_handle(),
            )
            .unwrap(),
        )
    }

    /// An event the server has a newer take on was not filed, so the
    /// dedup store must not record it as filed, nor the summary count
    /// it.
    #[test]
    fn file_single_does_not_mark_a_kept_event_as_seen() {
        let server = crate::targets::fake_dav::FakeDav::start();
        let sink = caldav_sink(&server);
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = SeenStore::open(&store_dir.path().join("seen.db")).unwrap();
        let mut summary = Summary::default();

        // Sent 2026-01-28, filed without the store; then one sent 2026-01-20.
        file_single(
            "ex",
            &event_about("Rebooked"),
            &sink,
            None,
            Some(date_at(1769594400)),
            &mut summary,
        );
        let mut summary = Summary::default();
        file_single(
            "ex",
            &event_about("Original"),
            &sink,
            Some(&store),
            Some(date_at(1768903200)),
            &mut summary,
        );
        assert_eq!(store.len().unwrap(), 0);
        assert!(summary.is_empty());
    }

    /// A record left alone in favour of a newer one wasn't filed, so
    /// it doesn't show up in the per-message summary.
    #[test]
    fn kept_subscription_is_not_counted() {
        let out = tempfile::TempDir::new().unwrap();
        let (_d, path) = write_temp(r#"{"name":"Fixture Music"}"#, ".subscription.json");
        let art = artifact(Kind::Subscription, path);
        let mut summary = Summary::default();

        file_subscription_artifact(
            "ex",
            &art,
            out.path(),
            Some(date_at(1769594400)),
            &mut summary,
        );
        assert_eq!(summary.render(), "ex=1 subscription");
        file_subscription_artifact(
            "ex",
            &art,
            out.path(),
            Some(date_at(1768903200)),
            &mut summary,
        );
        assert_eq!(summary.render(), "ex=1 subscription");
    }

    /// An extractor may date a bill itself. Its blob has to be ordered
    /// by that same date; ordered by the message date instead, it
    /// would look older than the record just filed and never land.
    #[test]
    fn bill_blob_is_filed_beside_a_bill_dated_by_the_extractor() {
        let out = tempfile::TempDir::new().unwrap();
        let src = tempfile::TempDir::new().unwrap();
        let json = src.path().join("acme.bill.json");
        let pdf = src.path().join("acme.bill.pdf");
        fs::write(
            &json,
            r#"{"payee":"Acme","invoiceNumber":"INV1","dueDate":"2024-12-05",
                "receivedAt":"2030-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        fs::write(&pdf, b"%PDF").unwrap();
        let arts = vec![
            Artifact {
                kind: Kind::Bill,
                path: json,
                slug: "acme".into(),
                ext: "json".into(),
            },
            Artifact {
                kind: Kind::Bill,
                path: pdf,
                slug: "acme".into(),
                ext: "pdf".into(),
            },
        ];
        let mut summary = Summary::default();
        // The message itself was sent 2024-11-01.
        let sent = Some(date_at(1730419200));

        file_bill_artifact("ex", &arts[0], out.path(), None, sent, &mut summary);
        file_bill_blob_artifact("ex", &arts[1], &arts, out.path(), sent, &mut summary);

        assert_eq!(
            fs::read(out.path().join("2024/acme-inv1.pdf")).unwrap(),
            b"%PDF"
        );
        assert_eq!(summary.render(), "ex=2 bills");
    }

    /// An orphan blob is dropped on a live run, so a dry run must not
    /// count it either; the drop marks the message failed, so
    /// imap-scan leaves it where it is.
    #[test]
    fn dry_run_does_not_count_an_orphan_blob() {
        let src = tempfile::TempDir::new().unwrap();
        let pdf = src.path().join("acme.bill.pdf");
        fs::write(&pdf, b"%PDF").unwrap();
        let arts = vec![Artifact {
            kind: Kind::Bill,
            path: pdf,
            slug: "acme".into(),
            ext: "pdf".into(),
        }];
        let mut summary = Summary::new(true);
        file_bill_blob_artifact("ex", &arts[0], &arts, src.path(), None, &mut summary);
        assert!(summary.kinds().is_empty());
        assert!(summary.failed);
    }

    /// A bill that can't be filed marks the message failed.
    #[test]
    fn a_failed_filing_marks_the_message_failed() {
        let out = tempfile::TempDir::new().unwrap();
        let bad = out.path().join("acme.bill.json");
        fs::write(&bad, "not json").unwrap();
        let art = artifact(Kind::Bill, bad);
        let mut summary = Summary::new(false);
        file_bill_artifact("ex", &art, out.path(), None, None, &mut summary);
        assert!(summary.kinds().is_empty());
        assert!(summary.failed);
    }

    /// With a dedup store, an event CalDAV already has unchanged
    /// costs no request at all; a changed one is sent.
    #[test]
    fn file_single_skips_caldav_for_an_event_already_filed() {
        let server = crate::targets::fake_dav::FakeDav::start();
        let sink = caldav_sink(&server);
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = SeenStore::open(&store_dir.path().join("seen.db")).unwrap();
        let mut summary = Summary::default();
        let sent = Some(date_at(1769594400));

        file_single(
            "ex",
            &event_about("Booked"),
            &sink,
            Some(&store),
            sent,
            &mut summary,
        );
        let after_first = server.requests().len();
        file_single(
            "ex",
            &event_about("Booked"),
            &sink,
            Some(&store),
            sent,
            &mut summary,
        );
        assert_eq!(server.requests().len(), after_first);
        assert_eq!(summary.render(), "ex=2 events");

        file_single(
            "ex",
            &event_about("Rebooked"),
            &sink,
            Some(&store),
            sent,
            &mut summary,
        );
        assert_eq!(
            server.requests()[after_first..],
            [
                "GET /calendar/evt-1%40example.com.ics",
                "PUT /calendar/evt-1%40example.com.ics"
            ]
        );
    }

    #[test]
    fn file_single_replaces_event_from_older_message() {
        let out_dir = tempfile::TempDir::new().unwrap();
        let sink = EventSinkKind::LocalDir(out_dir.path().to_path_buf());
        let mut summary = Summary::default();

        file_single(
            "ex",
            &event_about("Original"),
            &sink,
            None,
            Some(date_at(1768903200)),
            &mut summary,
        );
        file_single(
            "ex",
            &event_about("Rebooked"),
            &sink,
            None,
            Some(date_at(1769594400)),
            &mut summary,
        );
        assert_eq!(filed_summary(out_dir.path()), "SUMMARY:Rebooked");
        assert_eq!(summary.render(), "ex=2 events");
    }

    /// LocalDir sinks must NOT consult or update seen.db; rewriting
    /// a tiny .ics file is cheaper than the lookup, and gating it
    /// would mean a deleted file (user reorganising on disk) stays
    /// missing forever.
    #[test]
    fn file_single_localdir_does_not_touch_seen_store() {
        let out_dir = tempfile::TempDir::new().unwrap();
        let sink = EventSinkKind::LocalDir(out_dir.path().to_path_buf());

        let store_dir = tempfile::TempDir::new().unwrap();
        let store = SeenStore::open(&store_dir.path().join("seen.db")).unwrap();

        let event = SingleEvent {
            uid: "evt-1@example.com".to_string(),
            body: "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
                BEGIN:VEVENT\r\nUID:evt-1@example.com\r\n\
                DTSTAMP:20260101T120000Z\r\nDTSTART:20260201T100000Z\r\n\
                DTEND:20260201T110000Z\r\nSUMMARY:t\r\n\
                END:VEVENT\r\nEND:VCALENDAR\r\n"
                .to_string(),
            method: None,
            dtstamp: None,
        };

        let mut summary = Summary::default();
        file_single("ex", &event, &sink, Some(&store), None, &mut summary);

        assert_eq!(store.len().unwrap(), 0, "LocalDir must not mark seen.db");
        // local_events::file_single sanitises the UID into a
        // filename; exact form changes with the sanitiser, so just
        // assert that something landed under the dir.
        let entries: Vec<_> = std::fs::read_dir(out_dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "expected exactly one event file, got {entries:?}"
        );
    }

    /// Point Sendmail at a binary that does not exist; the forward
    /// call must fail and the router must record a Failed stats event
    /// under the synthetic sink name so the dashboard can surface it.
    #[test]
    fn receipts_forward_failure_records_stats_event() {
        use crate::artifacts::{Artifact, Kind};
        use crate::stats::{self, Recorder};
        use crate::targets::mail_forward::MailForwarder;
        use crate::targets::receipts::ReceiptSink;

        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("events.ndjson");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let fwd = MailForwarder::sendmail(
            "mailsift@example.org",
            vec!["receipts@example.org".to_string()],
            Some("/nonexistent/mailsift-test-sendmail".to_string()),
            runtime.handle().clone(),
        )
        .unwrap();
        let sink = ReceiptSink::Forward(fwd);

        // A minimal receipt JSON on disk so file_receipt has something
        // to hand to the forwarder before it tries to spawn sendmail.
        let receipt_path = dir.path().join("dummy.receipt.json");
        std::fs::write(
            &receipt_path,
            r#"{"merchant":{"name":"m"},"orderNumber":"1"}"#,
        )
        .unwrap();
        let artifact = Artifact {
            path: receipt_path,
            kind: Kind::Receipt,
            slug: "dummy".to_string(),
            ext: "json".to_string(),
        };

        let mut summary = Summary::new(false);
        let recorder = Recorder::File(log.clone());

        file_receipt_artifact(
            "test-extractor",
            &artifact,
            b"From: sender@example.com\r\nSubject: t\r\n\r\nbody\r\n",
            &sink,
            None,
            &mut summary,
            &recorder,
            42,
        );

        let contents = std::fs::read_to_string(&log).expect("stats file should exist");
        let event: stats::Event =
            serde_json::from_str(contents.trim()).expect("one event was written");
        assert_eq!(event.extractor, RECEIPTS_FORWARD_SINK_NAME);
        assert_eq!(event.outcome, stats::Outcome::Failed);
        assert_eq!(event.ts, 42);
    }
}
