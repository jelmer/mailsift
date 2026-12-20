use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, FixedOffset};
use serde::Serialize;
use tracing::{debug, info, warn};

use crate::artifacts::{Artifact, Kind};
use crate::dkim;
use crate::extractor;
use crate::seen::Store as SeenStore;
use crate::stats::{self, Recorder};
use crate::targets::EventSinkKind;

mod router;

const DEFAULT_EXTRACTOR_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on message size accepted by [`run`] and on HTML fragments
/// pulled out of inline forwards. 25 MiB comfortably covers personal
/// mail (including PDFs and photo attachments) while keeping a
/// pathological message from ballooning extractor memory or blocking on
/// stdin.
pub const MAX_MESSAGE_BYTES: usize = 25 * 1024 * 1024;

/// Where the pipeline routes each artifact kind for a single message.
///
/// Borrowed so that the milter / imap-scan paths can hold an owned
/// equivalent ([`OwnedTargets`]) once and produce a fresh borrowed view
/// for each message without cloning the underlying directories.
///
/// Add a new artifact-routing option here and the pipeline picks it up;
/// no other call site needs to touch its argument list.
#[derive(Clone, Copy)]
pub struct PipelineTargets<'a> {
    pub event_sink: &'a EventSinkKind,
    pub bills_dir: Option<&'a Path>,
    pub parcels_dir: Option<&'a Path>,
    /// Directory under which to file `subscription` artifacts. When
    /// `None`, subscription artifacts are dropped with a warning.
    pub subscriptions_dir: Option<&'a Path>,
    /// Directory under which to archive the raw `reservation` JSON.
    /// Independent of the event sink: a reservation is always
    /// converted to a calendar event, and additionally archived here
    /// when set. When `None`, only the calendar conversion happens.
    pub reservations_dir: Option<&'a Path>,
    /// Receipt target (local directory, WebDAV collection, or mail
    /// forwarder). When `None`, receipt artifacts are dropped with a
    /// warning.
    pub receipts: Option<&'a crate::targets::receipts::ReceiptSink>,
    /// Ticket target (local directory or WebDAV collection). When
    /// `None`, ticket artifacts are dropped with a warning.
    pub tickets: Option<&'a crate::targets::tickets::TicketSink>,
    /// Firefly III sink. When set, every filed bill is also registered
    /// (update-or-create) with Firefly. Failures are best-effort and
    /// don't affect the on-disk record.
    pub firefly: Option<&'a crate::targets::firefly::FireflySink>,
    /// Tracker-registration sinks (Karrio, 17track, ...). When a new
    /// parcel record is created, each configured sink gets the chance
    /// to register the tracking number with its upstream service.
    pub trackers: Option<&'a crate::targets::trackers::Trackers>,
    /// Email addresses we trust to forward vendor mail to us. When the
    /// outer `From:` matches one of these, the mail is a forward
    /// (`message/rfc822` attachment or inline), and, under
    /// [`DkimPolicy::Enforce`], the outer message passes DKIM for the
    /// forwarder's domain, the pipeline acts on the inner message
    /// instead and skips extractors' `require_dkim` for it.
    pub trusted_forwarders: &'a [String],
    /// Per-run event recorder. Each extractor decision (matched /
    /// produced / skipped / failed) is appended to the recorder for
    /// later aggregation by the `stats` subcommand. Pass
    /// [`Recorder::Disabled`] to turn recording off in tests and one-off
    /// CLI runs that shouldn't pollute the long-term log.
    pub recorder: &'a Recorder,
    /// Dedup store. When set, the router checks `(kind, dedup_key,
    /// content_hash)` before re-issuing expensive upstream calls
    /// (currently: CalDAV PUTs of unchanged events). `None` falls
    /// back to the original "always issue, server figures it out"
    /// behaviour; fine for one-off replays and tests.
    pub seen: Option<&'a SeenStore>,
    /// Where to keep what was extracted from each message, by
    /// Message-ID, for the web UI to look up. Only written for messages
    /// at least one extractor ran on, and never on a dry run.
    pub message_index: Option<&'a SeenStore>,
}

/// Long-lived counterpart to [`PipelineTargets`] for callers that hand
/// the targets out across messages (milter, imap-scan). Holds the
/// `event_sink` behind an `Arc` so it can be shared and cloned cheaply.
#[derive(Clone)]
pub struct OwnedTargets {
    pub event_sink: Arc<EventSinkKind>,
    pub bills_dir: Option<PathBuf>,
    pub parcels_dir: Option<PathBuf>,
    pub subscriptions_dir: Option<PathBuf>,
    /// See [`PipelineTargets::reservations_dir`].
    pub reservations_dir: Option<PathBuf>,
    pub receipts: Option<Arc<crate::targets::receipts::ReceiptSink>>,
    pub tickets: Option<Arc<crate::targets::tickets::TicketSink>>,
    pub firefly: Option<Arc<crate::targets::firefly::FireflySink>>,
    pub trackers: Option<Arc<crate::targets::trackers::Trackers>>,
    /// See [`PipelineTargets::trusted_forwarders`].
    pub trusted_forwarders: Vec<String>,
    /// See [`PipelineTargets::recorder`].
    pub recorder: Recorder,
    /// See [`PipelineTargets::seen`].
    pub seen: Option<SeenStore>,
    /// See [`PipelineTargets::message_index`].
    pub message_index: Option<SeenStore>,
}

impl OwnedTargets {
    pub fn borrowed(&self) -> PipelineTargets<'_> {
        PipelineTargets {
            event_sink: &self.event_sink,
            bills_dir: self.bills_dir.as_deref(),
            parcels_dir: self.parcels_dir.as_deref(),
            subscriptions_dir: self.subscriptions_dir.as_deref(),
            reservations_dir: self.reservations_dir.as_deref(),
            receipts: self.receipts.as_deref(),
            tickets: self.tickets.as_deref(),
            firefly: self.firefly.as_deref(),
            trackers: self.trackers.as_deref(),
            trusted_forwarders: &self.trusted_forwarders,
            recorder: &self.recorder,
            seen: self.seen.as_ref(),
            message_index: self.message_index.as_ref(),
        }
    }
}

/// Whether to enforce `require_dkim` constraints declared in extractor
/// manifests.
#[derive(Clone, Copy, Debug)]
pub enum DkimPolicy {
    /// Honour each extractor's `require_dkim`. Used for replay,
    /// imap-scan, and maildir-watch; modes where the message has
    /// already passed through our MTA's DKIM check and the topmost
    /// `Authentication-Results` header is trustworthy.
    ///
    /// `received_at` is when the message reached us, as a unix
    /// timestamp, taken from the mail source rather than from the
    /// message itself. It decides whether an extractor's
    /// `unsigned_before` lets unsigned mail through; `None` means
    /// unknown, and unsigned mail is refused.
    Enforce { received_at: Option<i64> },
    /// Skip DKIM checks entirely. Used by the milter front-end, which
    /// sees mail before our MTA has authenticated it.
    Skip,
}

/// Per-extractor record emitted while [`run`] iterates the manifest
/// list. Populated only when the caller passes `Some(&mut Vec<_>)` as
/// the `explain` argument; the milter and imap-scan paths leave it
/// `None` and pay nothing for the bookkeeping.
#[derive(Debug)]
pub struct ExplainRecord {
    pub extractor: String,
    pub outcome: ExplainOutcome,
}

#[derive(Debug)]
pub enum ExplainOutcome {
    /// Header prefilter (`from_domains` / `subject_regex`) ruled the
    /// extractor out.
    SkippedHeaders,
    /// `requires:` body shape didn't match.
    SkippedBody,
    /// `require_dkim` wasn't satisfied.
    SkippedDkim,
    /// Extractor was forked but its process failed.
    Failed { error: String },
    /// Extractor produced these per-kind artifact counts. The five
    /// counts mirror the order used in [`router::Summary::render`]:
    /// events, bills, parcels, receipts, tickets.
    Produced {
        events: u32,
        reservations: u32,
        bills: u32,
        parcels: u32,
        receipts: u32,
        tickets: u32,
        subscriptions: u32,
        /// Every artifact among them, with its parsed contents where
        /// it has any.
        records: Vec<ProducedRecord>,
    },
}

/// One artifact an extractor produced, for callers that show what was
/// extracted. An `.event.ics` yields one record per VEVENT in it.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "web", derive(utoipa::ToSchema))]
pub struct ProducedRecord {
    pub kind: Kind,
    /// File name as the extractor wrote it.
    pub filename: String,
    pub content_type: &'static str,
    /// The parsed contents, for JSON and iCalendar artifacts. Absent for
    /// opaque blobs and for files that couldn't be parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<RecordData>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "web", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum RecordData {
    Event(EventSummary),
    /// A JSON artifact as the extractor wrote it.
    #[cfg_attr(feature = "web", schema(value_type = Object))]
    Json(serde_json::Value),
}

/// The main fields of a VEVENT.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "web", derive(utoipa::ToSchema))]
pub struct EventSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<EventTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<EventTime>,
}

/// A DTSTART or DTEND: a whole day, or a date-time in UTC, floating
/// local time, or local time in a named zone.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "web", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum EventTime {
    Date {
        date: chrono::NaiveDate,
    },
    Utc {
        datetime: chrono::DateTime<chrono::Utc>,
    },
    Floating {
        datetime: chrono::NaiveDateTime,
    },
    Zoned {
        datetime: chrono::NaiveDateTime,
        tzid: String,
    },
}

impl From<icalendar::DatePerhapsTime> for EventTime {
    fn from(value: icalendar::DatePerhapsTime) -> Self {
        use icalendar::{CalendarDateTime, DatePerhapsTime};
        match value {
            DatePerhapsTime::Date(date) => EventTime::Date { date },
            DatePerhapsTime::DateTime(CalendarDateTime::Utc(datetime)) => {
                EventTime::Utc { datetime }
            }
            DatePerhapsTime::DateTime(CalendarDateTime::Floating(datetime)) => {
                EventTime::Floating { datetime }
            }
            DatePerhapsTime::DateTime(CalendarDateTime::WithTimezone { date_time, tzid }) => {
                EventTime::Zoned {
                    datetime: date_time,
                    tzid,
                }
            }
        }
    }
}

impl From<&icalendar::Event> for EventSummary {
    fn from(ev: &icalendar::Event) -> Self {
        use icalendar::{Component, EventLike};
        EventSummary {
            uid: ev.get_uid().map(str::to_owned),
            summary: ev.get_summary().map(str::to_owned),
            location: ev.get_location().map(str::to_owned),
            start: ev.get_start().map(EventTime::from),
            end: ev.get_end().map(EventTime::from),
        }
    }
}

/// Describe every artifact in `artifacts` for an [`ExplainRecord`],
/// ordered by file name. One that can't be read or parsed is still
/// listed, without `data`, and logged; filing it fails (and is logged)
/// the same way.
fn produced_records(extractor: &str, artifacts: &[Artifact]) -> Vec<ProducedRecord> {
    let mut sorted: Vec<&Artifact> = artifacts.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    sorted
        .into_iter()
        .flat_map(|a| {
            artifact_records(a).unwrap_or_else(|e| {
                warn!(
                    extractor,
                    path = %a.path.display(),
                    error = format!("{e:#}"),
                    "unreadable artifact"
                );
                vec![artifact_record(a, None)]
            })
        })
        .collect()
}

fn artifact_record(a: &Artifact, data: Option<RecordData>) -> ProducedRecord {
    ProducedRecord {
        kind: a.kind,
        filename: a
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        content_type: crate::artifacts::content_type_for(&a.ext),
        data,
    }
}

fn artifact_records(a: &Artifact) -> Result<Vec<ProducedRecord>> {
    match a.ext.as_str() {
        "json" => {
            let value = serde_json::from_slice(&std::fs::read(&a.path)?)?;
            Ok(vec![artifact_record(a, Some(RecordData::Json(value)))])
        }
        "ics" => {
            let body = std::fs::read_to_string(&a.path)?;
            let calendar: icalendar::Calendar = body.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
            let records: Vec<_> = calendar
                .components
                .iter()
                .filter_map(|c| match c {
                    icalendar::CalendarComponent::Event(ev) => Some(artifact_record(
                        a,
                        Some(RecordData::Event(EventSummary::from(ev))),
                    )),
                    _ => None,
                })
                .collect();
            if records.is_empty() {
                Ok(vec![artifact_record(a, None)])
            } else {
                Ok(records)
            }
        }
        _ => Ok(vec![artifact_record(a, None)]),
    }
}

/// Run every discovered extractor against `raw` and route the artifacts
/// they emit.
///
/// `event` and `reservation` artifacts go to `event_sink`; `bill`,
/// `parcel`, `receipt`, and `ticket` artifacts go to their respective
/// directories. Each `*_dir` is optional and a missing one drops that
/// artifact kind with a warning.
///
/// `source` is a short label naming where this message came from
/// (e.g. `UID 1234`, `replay foo.eml`, `milter`). It appears in the
/// single rollup INFO line emitted when at least one artifact is
/// successfully filed, so the user can correlate output back to a
/// specific message.
///
/// Returns what was filed (or, with `dry_run`, would have been), so a
/// caller can act on the message afterwards.
pub fn run(
    raw: &[u8],
    source: &str,
    extractors: &[extractor::Extractor],
    targets: PipelineTargets<'_>,
    dkim_policy: DkimPolicy,
    dry_run: bool,
    mut explain: Option<&mut Vec<ExplainRecord>>,
) -> Result<Filed> {
    let PipelineTargets {
        event_sink,
        bills_dir,
        parcels_dir,
        subscriptions_dir,
        reservations_dir,
        receipts,
        tickets,
        firefly,
        trackers,
        trusted_forwarders,
        recorder,
        seen,
        message_index,
    } = targets;

    if raw.len() > MAX_MESSAGE_BYTES {
        warn!(
            source,
            bytes = raw.len(),
            limit = MAX_MESSAGE_BYTES,
            "skipping oversized message; exceeds MAX_MESSAGE_BYTES"
        );
        return Ok(Filed::default());
    }

    if extractors.is_empty() {
        warn!("no extractors configured; nothing to do");
        return Ok(Filed::default());
    }

    // The outer message's ID even when a trusted forward is unwrapped
    // below: that is the message the mailbox shows.
    let index_key = message_index
        .filter(|_| !dry_run)
        .and_then(|store| Some((store, message_id_header(raw)?)));
    let mut indexed: Vec<serde_json::Value> = Vec::new();

    // If the message is a forward from a trusted sender (DKIM-verified
    // as such under `Enforce`), swap `raw` for the inner RFC822 bytes so
    // prefilter matching and extractor stdin see the original vendor
    // mail. The `_unwrapped` binding keeps the inner bytes alive for the
    // rest of `run`. The vendor's own signature can't be checked on the
    // inner mail, so also bypass `require_dkim` below: the authenticated
    // forwarder is standing in for it.
    let _unwrapped = crate::unforward::try_unwrap_forwarded(raw, trusted_forwarders, dkim_policy);
    let (raw, dkim_via_forwarder): (&[u8], bool) = match &_unwrapped {
        Some(u) => (u.inner.as_slice(), u.from_trusted_forwarder),
        None => (raw, false),
    };

    // Parse headers once and reuse them for everything we need from
    // header land: the DKIM trust check, the manifest prefilter's
    // `From`/`Subject` lookup, and the year-fallback for receipts.
    // If the raw message fails to parse we treat headers as empty;
    // each downstream lookup degrades gracefully.
    let parsed_headers = mailparse::parse_headers(raw)
        .map(|(headers, _)| headers)
        .unwrap_or_default();

    let dkim_domains = match dkim_policy {
        DkimPolicy::Enforce { .. } => dkim::passing_dkim_domains(&parsed_headers),
        DkimPolicy::Skip => Default::default(),
    };

    let (from_domain, subject) = parse_match_headers_from_parsed(&parsed_headers);

    // When the message was sent, or failing that received. Stamped on
    // every filed artifact (`receivedAt` in the JSON ones) so the web
    // UI can sort by it, and so the sinks can tell which of two
    // messages about the same thing is the newer one.
    let message_date = message_date(&parsed_headers);

    // Stamp every recorded event with the same `ts` so a single
    // message's per-extractor lines cluster in the log. SystemTime
    // failures (clock before 1970) collapse to 0.
    let now_ts: i64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    // Walk the MIME tree once and build a body-shape summary so each
    // extractor's `requires:` can be checked without forking its
    // Python subprocess. If parsing fails (truncated/garbled message)
    // we skip the body-shape check and let the extractor itself
    // decide.
    let body_parts = mailparse::parse_mail(raw).ok().map(body_parts_from_mail);

    debug!(count = extractors.len(), "running extractors");

    let mut summary = router::Summary::new(dry_run);

    for ex in extractors {
        if !ex.matches_headers(from_domain.as_deref(), subject.as_deref()) {
            debug!(
                extractor = %ex.name,
                "skipping: from/subject doesn't match extractor's manifest hints"
            );
            record_skip(
                explain.as_deref_mut(),
                recorder,
                ex,
                now_ts,
                from_domain.as_deref(),
                ExplainOutcome::SkippedHeaders,
                stats::Outcome::SkippedHeaders,
            );
            continue;
        }

        if let Some(parts) = &body_parts
            && !ex.body_could_match(parts)
        {
            debug!(
                extractor = %ex.name,
                "skipping: message body shape doesn't satisfy extractor's `requires:`"
            );
            record_skip(
                explain.as_deref_mut(),
                recorder,
                ex,
                now_ts,
                from_domain.as_deref(),
                ExplainOutcome::SkippedBody,
                stats::Outcome::SkippedBody,
            );
            continue;
        }

        if !ex.require_dkim.is_empty() && !dkim_via_forwarder {
            match dkim_policy {
                DkimPolicy::Skip => {
                    // No-op: caller has chosen to skip DKIM checks. We
                    // still run the extractor.
                }
                DkimPolicy::Enforce { received_at } => {
                    if !dkim::satisfies(&ex.require_dkim, &dkim_domains, from_domain.as_deref())
                        && !received_before(received_at, ex.unsigned_before)
                    {
                        debug!(
                            extractor = %ex.name,
                            required = ?ex.require_dkim,
                            "skipping: message lacks a passing DKIM signature from a required domain"
                        );
                        record_skip(
                            explain.as_deref_mut(),
                            recorder,
                            ex,
                            now_ts,
                            from_domain.as_deref(),
                            ExplainOutcome::SkippedDkim,
                            stats::Outcome::SkippedDkim,
                        );
                        continue;
                    }
                }
            }
        }

        debug!(extractor = %ex.name, "running");
        let started = std::time::Instant::now();
        let run = match extractor::run_one(ex, raw, DEFAULT_EXTRACTOR_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                let elapsed = started.elapsed();
                warn!(extractor = %ex.name, error = format!("{e:#}"), "extractor failed");
                summary.failed = true;
                if let Some(buf) = explain.as_deref_mut() {
                    buf.push(ExplainRecord {
                        extractor: ex.name.clone(),
                        outcome: ExplainOutcome::Failed {
                            error: format!("{e:#}"),
                        },
                    });
                }
                if index_key.is_some() {
                    indexed.push(serde_json::json!({
                        "extractor": ex.name,
                        "error": format!("{e:#}"),
                    }));
                }
                let err_snippet = stats::error_snippet(&format!("{e:#}"));
                recorder.record(&stats::Event {
                    ts: now_ts,
                    extractor: ex.name.clone(),
                    outcome: stats::Outcome::Failed,
                    duration_ms: Some(stats::duration_to_ms(elapsed)),
                    from_domain: from_domain.clone(),
                    error: Some(err_snippet),
                });
                continue;
            }
        };
        let elapsed = started.elapsed();

        if let Some(manifest) = &run.result.manifest {
            for note in &manifest.notes {
                debug!(extractor = %run.extractor, note = %note, "extractor note");
            }
        }

        let mut events: Vec<&Artifact> = Vec::new();
        let mut reservations: Vec<&Artifact> = Vec::new();
        let mut bill_arts: Vec<&Artifact> = Vec::new();
        let mut bill_blob_arts: Vec<&Artifact> = Vec::new();
        let mut parcel_arts: Vec<&Artifact> = Vec::new();
        let mut receipt_arts: Vec<&Artifact> = Vec::new();
        let mut receipt_blob_arts: Vec<&Artifact> = Vec::new();
        let mut ticket_arts: Vec<&Artifact> = Vec::new();
        let mut ticket_records: Vec<&Artifact> = Vec::new();
        let mut subscription_arts: Vec<&Artifact> = Vec::new();
        for artifact in &run.result.artifacts {
            match artifact.kind {
                Kind::Event => events.push(artifact),
                Kind::Reservation => reservations.push(artifact),
                Kind::Bill => {
                    if artifact.ext == "json" {
                        bill_arts.push(artifact);
                    } else {
                        bill_blob_arts.push(artifact);
                    }
                }
                Kind::Parcel => parcel_arts.push(artifact),
                Kind::Receipt => {
                    if artifact.ext == "json" {
                        receipt_arts.push(artifact);
                    } else {
                        receipt_blob_arts.push(artifact);
                    }
                }
                Kind::Ticket => {
                    if artifact.ext == "json" {
                        ticket_records.push(artifact);
                    } else {
                        ticket_arts.push(artifact);
                    }
                }
                Kind::Subscription => subscription_arts.push(artifact),
            }
        }

        let total_artifacts = events.len()
            + reservations.len()
            + bill_arts.len()
            + bill_blob_arts.len()
            + parcel_arts.len()
            + receipt_arts.len()
            + receipt_blob_arts.len()
            + ticket_arts.len()
            + subscription_arts.len();
        let records = if explain.is_some() || index_key.is_some() {
            produced_records(&run.extractor, &run.result.artifacts)
        } else {
            Vec::new()
        };
        if index_key.is_some() {
            indexed.push(serde_json::json!({
                "extractor": run.extractor,
                "records": records,
            }));
        }
        if let Some(buf) = explain.as_deref_mut() {
            buf.push(ExplainRecord {
                extractor: run.extractor.clone(),
                outcome: ExplainOutcome::Produced {
                    events: events.len() as u32,
                    reservations: reservations.len() as u32,
                    bills: (bill_arts.len() + bill_blob_arts.len()) as u32,
                    parcels: parcel_arts.len() as u32,
                    receipts: (receipt_arts.len() + receipt_blob_arts.len()) as u32,
                    tickets: ticket_arts.len() as u32,
                    subscriptions: subscription_arts.len() as u32,
                    records,
                },
            });
        }
        recorder.record(&stats::Event {
            ts: now_ts,
            extractor: run.extractor.clone(),
            outcome: if total_artifacts == 0 {
                stats::Outcome::Empty
            } else {
                stats::Outcome::Produced
            },
            duration_ms: Some(stats::duration_to_ms(elapsed)),
            from_domain: from_domain.clone(),
            error: None,
        });

        for artifact in events {
            router::file_event_artifact(
                &run.extractor,
                artifact,
                event_sink,
                seen,
                message_date,
                &mut summary,
            );
        }

        for artifact in &reservations {
            router::file_reservation_artifact(
                &run.extractor,
                artifact,
                event_sink,
                seen,
                message_date,
                &mut summary,
            );
        }

        // Archiving the raw JSON is additive: the calendar conversion
        // above already ran, so an absent `reservations_dir` costs
        // nothing beyond the fuller record.
        if let Some(dir) = reservations_dir {
            for artifact in &reservations {
                router::file_reservation_json(
                    &run.extractor,
                    artifact,
                    dir,
                    message_date,
                    &mut summary,
                );
            }
            for artifact in &reservations {
                router::cancel_superseded_legs(
                    &run.extractor,
                    artifact,
                    dir,
                    event_sink,
                    seen,
                    message_date,
                    &mut summary,
                );
            }
        }

        file_or_drop(
            "bill",
            &run.extractor,
            bill_arts,
            bills_dir,
            |artifact, dir| {
                router::file_bill_artifact(
                    &run.extractor,
                    artifact,
                    dir,
                    firefly,
                    message_date,
                    &mut summary,
                );
            },
        );

        // Companion blobs (e.g. `<slug>.bill.pdf`) get filed next to
        // their same-slug `.bill.json` sibling under a common
        // `<payee>-<invoice>` name. Orphan blobs (no sibling) are
        // dropped by the router with a warning.
        file_or_drop(
            "bill-blob",
            &run.extractor,
            bill_blob_arts,
            bills_dir,
            |artifact, dir| {
                router::file_bill_blob_artifact(
                    &run.extractor,
                    artifact,
                    &run.result.artifacts,
                    dir,
                    message_date,
                    &mut summary,
                );
            },
        );

        file_or_drop(
            "parcel",
            &run.extractor,
            parcel_arts,
            parcels_dir,
            |artifact, dir| {
                router::file_parcel_artifact(
                    &run.extractor,
                    artifact,
                    dir,
                    trackers,
                    message_date,
                    &mut summary,
                );
            },
        );

        file_or_drop(
            "subscription",
            &run.extractor,
            subscription_arts,
            subscriptions_dir,
            |artifact, dir| {
                router::file_subscription_artifact(
                    &run.extractor,
                    artifact,
                    dir,
                    message_date,
                    &mut summary,
                );
            },
        );

        file_or_drop(
            "receipt",
            &run.extractor,
            receipt_arts,
            receipts,
            |artifact, sink| {
                router::file_receipt_artifact(
                    &run.extractor,
                    artifact,
                    raw,
                    sink,
                    message_date,
                    &mut summary,
                    recorder,
                    now_ts,
                );
            },
        );

        // Companion blobs (e.g. `<slug>.receipt.pdf`) get filed next to
        // their same-slug `.receipt.json` sibling under a common
        // `<merchant>-<order>` name. Orphan blobs (no sibling) are
        // dropped by the router with a warning.
        file_or_drop(
            "receipt-blob",
            &run.extractor,
            receipt_blob_arts,
            receipts,
            |artifact, sink| {
                router::file_receipt_blob_artifact(
                    &run.extractor,
                    artifact,
                    &run.result.artifacts,
                    sink,
                    message_date,
                    &mut summary,
                );
            },
        );

        // A ticket on its own is just a binary blob. What it is for -
        // the booking, the passenger, the date to file it under -
        // comes from a same-slug `.ticket.json` the extractor wrote,
        // which a boarding pass mailed apart from its booking needs,
        // and otherwise from the reservations or events of the same
        // run (departureTime, DTSTART, ...). With neither, the message
        // Date files it, with a warning: the extractor should have
        // said.
        for record in &ticket_records {
            if !ticket_arts.iter().any(|t| t.slug == record.slug) {
                warn!(
                    extractor = %run.extractor,
                    path = %record.path.display(),
                    "ticket record without a ticket beside it"
                );
            }
        }
        let sibling_year = router::earliest_sibling_year(&run.result.artifacts);
        let sibling_meta = router::sibling_ticket_meta(&run.result.artifacts);
        file_or_drop(
            "ticket",
            &run.extractor,
            ticket_arts,
            tickets,
            |artifact, sink| {
                let record = router::ticket_record(&run.extractor, &ticket_records, &artifact.slug);
                let year = record
                    .as_ref()
                    .and_then(|r| r.year())
                    .or(sibling_year)
                    .unwrap_or_else(|| {
                        warn!(
                            extractor = %run.extractor,
                            "ticket emitted without a date of its own or a sibling event/reservation; falling back to message Date"
                        );
                        message_date_year(&parsed_headers).unwrap_or_else(current_year)
                    });
                let meta = match &record {
                    Some(record) => record.meta_over(&sibling_meta),
                    None => sibling_meta.clone(),
                };
                router::file_ticket_artifact(
                    &run.extractor,
                    artifact,
                    year,
                    sink,
                    &meta,
                    message_date,
                    &mut summary,
                );
            },
        );
    }

    if let Some((store, message_id)) = index_key
        && !indexed.is_empty()
        && let Err(e) = store.record_message(&message_id, now_ts, indexed)
    {
        warn!(
            source,
            error = format!("{e:#}"),
            "seen.db: failed to record what was extracted from the message"
        );
    }

    if !summary.is_empty() {
        if dry_run {
            info!(
                "[dry-run] would extract from {source}: {}",
                summary.render()
            );
        } else {
            info!("extracted from {source}: {}", summary.render());
        }
    }

    Ok(Filed {
        kinds: summary.kinds(),
        failed: summary.failed,
    })
}

/// What [`run`] filed for a message.
#[derive(Debug, Default)]
pub struct Filed {
    /// The artifact kinds filed, each once, counting ones already
    /// filed unchanged.
    pub kinds: Vec<Kind>,
    /// An extractor failed, or filing one of its artifacts did: the
    /// message wasn't handled in full, so it shouldn't be moved.
    pub failed: bool,
}

/// The message's `Message-ID`, unless it has none (or an empty one).
fn message_id_header(raw: &[u8]) -> Option<String> {
    use mailparse::MailHeaderMap;
    let (headers, _) = mailparse::parse_headers(raw).ok()?;
    headers
        .get_first_value("Message-ID")
        .filter(|id| !crate::seen::normalize_message_id(id).is_empty())
}

/// Same as [`parse_match_headers_from_parsed`] but accepts raw RFC822
/// header bytes, for callers (the IMAP prefilter) that obtain
/// `BODY[HEADER.FIELDS (From Subject)]` from the server rather than
/// having already parsed the full message.
pub fn match_headers_from_raw(raw: &[u8]) -> (Option<String>, Option<String>) {
    let Ok((headers, _)) = mailparse::parse_headers(raw) else {
        return (None, None);
    };
    parse_match_headers_from_parsed(&headers)
}

/// Extract the `From` domain and the `Subject` from already-parsed
/// headers, for the manifest prefilter check. Both are best-effort;
/// either or both may be `None` when the header is missing or
/// unparseable.
fn parse_match_headers_from_parsed(
    headers: &[mailparse::MailHeader<'_>],
) -> (Option<String>, Option<String>) {
    let from_value = headers
        .iter()
        .find(|h| h.get_key_ref().eq_ignore_ascii_case("from"))
        .map(|h| h.get_value());
    let from_domain = from_value.as_deref().and_then(parse_from_domain);
    let subject = headers
        .iter()
        .find(|h| h.get_key_ref().eq_ignore_ascii_case("subject"))
        .map(|h| h.get_value());
    (from_domain, subject)
}

/// Pull the domain part out of a `From:` header value.
///
/// Handles both `Name <user@example.com>` and bare `user@example.com`.
/// Returns `None` if no `@` is present.
fn parse_from_domain(value: &str) -> Option<String> {
    // Take the content between the last `<` and matching `>` if
    // present; otherwise treat the whole value as the address.
    let addr = if let (Some(start), Some(end)) = (value.rfind('<'), value.rfind('>')) {
        if start < end {
            &value[start + 1..end]
        } else {
            value
        }
    } else {
        value
    };
    let after_at = addr.rsplit_once('@')?.1.trim();
    if after_at.is_empty() {
        None
    } else {
        Some(after_at.to_ascii_lowercase())
    }
}

/// Flatten a parsed MIME tree into the [`BodyParts`] summary the
/// extractor `requires:` check consumes. Mirrors the IMAP-prefilter
/// walker in [`crate::imap_scan`], so a message can be filtered the
/// same way regardless of which path it arrived on.
fn body_parts_from_mail(mail: mailparse::ParsedMail<'_>) -> extractor::BodyParts {
    let mut parts = extractor::BodyParts::default();
    collect_parts(&mail, &mut parts);
    parts
}

fn collect_parts(mail: &mailparse::ParsedMail<'_>, out: &mut extractor::BodyParts) {
    let mimetype = mail.ctype.mimetype.to_ascii_lowercase();
    let (ty, subtype) = mimetype.split_once('/').unwrap_or((mimetype.as_str(), ""));
    let is_multipart = ty == "multipart";

    if !is_multipart {
        // Prefer Content-Disposition's `filename=` (RFC 2183); fall
        // back to the legacy Content-Type `name=` parameter. Case is
        // already normalised by mailparse; keys are lowercased and
        // quotes stripped.
        let disp = mail.get_content_disposition();
        let filename = disp
            .params
            .get("filename")
            .or_else(|| mail.ctype.params.get("name"))
            .map(String::as_str);
        out.push_leaf(ty, subtype, filename);
    }

    // multipart containers don't themselves count as a leaf; only
    // their children do. mailparse exposes message/rfc822 as a leaf
    // with no subparts; the forwarded-mail case is handled upstream
    // by `try_unwrap_forwarded`, which substitutes the inner bytes
    // before we get here.
    for child in &mail.subparts {
        collect_parts(child, out);
    }
}

/// Parse an RFC 5322 date, keeping its UTC offset. chrono handles the
/// common forms; mailparse is more lenient (e.g. a `UTC` zone name or a
/// spelled-out weekday) but only yields an instant, which is then taken
/// as UTC.
fn parse_mail_date(value: &str) -> Option<DateTime<FixedOffset>> {
    let value = value.trim();
    chrono::DateTime::parse_from_rfc2822(value)
        .ok()
        .or_else(|| {
            let epoch = mailparse::dateparse(value).ok()?;
            Some(chrono::DateTime::from_timestamp(epoch, 0)?.fixed_offset())
        })
}

/// Read the message's `Date:` header. Best-effort; returns `None` if
/// the header is missing or unparseable.
fn message_date_header(headers: &[mailparse::MailHeader<'_>]) -> Option<DateTime<FixedOffset>> {
    let date_value = headers
        .iter()
        .find(|h| h.get_key_ref().eq_ignore_ascii_case("date"))?
        .get_value();
    parse_mail_date(&date_value)
}

/// When the newest `Received:` header says the message was handed
/// over. Each hop prepends its own header, so the first one is the
/// final delivery. The timestamp follows the last `;` (RFC 5322
/// section 3.6.7).
fn message_received_header(headers: &[mailparse::MailHeader<'_>]) -> Option<DateTime<FixedOffset>> {
    let received = headers
        .iter()
        .find(|h| h.get_key_ref().eq_ignore_ascii_case("received"))?
        .get_value();
    let (_, stamp) = received.rsplit_once(';')?;
    parse_mail_date(stamp)
}

/// Whether the message reached us before the vendor started signing.
/// Unknown on either side means no.
fn received_before(received_at: Option<i64>, unsigned_before: Option<i64>) -> bool {
    matches!((received_at, unsigned_before), (Some(r), Some(cutoff)) if r < cutoff)
}

/// When the message was sent (`Date:`), or failing that when it was
/// received, in the offset the header gave. This is what orders two
/// messages about the same thing.
pub(crate) fn message_date(headers: &[mailparse::MailHeader<'_>]) -> Option<DateTime<FixedOffset>> {
    message_date_header(headers).or_else(|| message_received_header(headers))
}

/// Read a year from the message's date, as the sender saw it.
/// Best-effort; returns `None` if the message carries no usable date.
fn message_date_year(headers: &[mailparse::MailHeader<'_>]) -> Option<i32> {
    use chrono::Datelike;
    Some(message_date(headers)?.year())
}

fn current_year() -> i32 {
    use chrono::Datelike;
    chrono::Utc::now().year()
}

/// Push a skip outcome to both the `explain` buffer (when set) and
/// the stats recorder. Factored out because the three skip sites
/// (`SkippedHeaders` / `SkippedBody` / `SkippedDkim`) would otherwise
/// each repeat the same six-line block.
fn record_skip(
    explain: Option<&mut Vec<ExplainRecord>>,
    recorder: &Recorder,
    ex: &extractor::Extractor,
    ts: i64,
    from_domain: Option<&str>,
    explain_outcome: ExplainOutcome,
    stats_outcome: stats::Outcome,
) {
    if let Some(buf) = explain {
        buf.push(ExplainRecord {
            extractor: ex.name.clone(),
            outcome: explain_outcome,
        });
    }
    // A header prefilter rejects every extractor a message doesn't
    // match, so recording those grows the log with (messages x
    // extractors) rather than with work actually done -- in practice
    // ~96% of all events. `--explain` still reports them above; only
    // the on-disk log leaves them out.
    if stats_outcome == stats::Outcome::SkippedHeaders {
        return;
    }
    recorder.record(&stats::Event {
        ts,
        extractor: ex.name.clone(),
        outcome: stats_outcome,
        duration_ms: None,
        from_domain: from_domain.map(str::to_string),
        error: None,
    });
}

/// File every artifact in `artifacts` via `file_each`. When the
/// sink/dir is `None`, emit a single WARN summarising what got
/// dropped instead, to avoid the per-artifact spam from messages
/// that produce many artifacts of a kind without a configured target.
fn file_or_drop<S: Copy>(
    kind: &'static str,
    extractor: &str,
    artifacts: Vec<&Artifact>,
    sink: Option<S>,
    mut file_each: impl FnMut(&Artifact, S),
) {
    if artifacts.is_empty() {
        return;
    }
    let Some(sink) = sink else {
        let count = artifacts.len();
        let noun = if count == 1 {
            kind.to_string()
        } else {
            format!("{kind}s")
        };
        warn!(
            extractor,
            "no {kind} target configured; dropping {count} {noun}"
        );
        return;
    };
    for artifact in artifacts {
        file_each(artifact, sink);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact_in(dir: &Path, name: &str, kind: Kind, ext: &str, body: &[u8]) -> Artifact {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        Artifact {
            kind,
            path,
            slug: name.split('.').next().unwrap().to_owned(),
            ext: ext.to_owned(),
        }
    }

    #[test]
    fn produced_records_describe_every_artifact() {
        let tmp = tempfile::tempdir().unwrap();
        let artifacts = vec![
            artifact_in(
                tmp.path(),
                "trip.event.ics",
                Kind::Event,
                "ics",
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n\
                  BEGIN:VEVENT\r\nUID:leg1@example.org\r\nSUMMARY:XY100 AAA-BBB\r\n\
                  LOCATION:Airport A\r\nDTSTAMP:20260101T000000Z\r\n\
                  DTSTART;TZID=Europe/Dublin:20261201T070500\r\n\
                  DTEND:20261201T093000Z\r\nEND:VEVENT\r\n\
                  BEGIN:VEVENT\r\nUID:day@example.org\r\nDTSTAMP:20260101T000000Z\r\n\
                  DTSTART;VALUE=DATE:20261203\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            ),
            artifact_in(
                tmp.path(),
                "x1.parcel.json",
                Kind::Parcel,
                "json",
                br#"{"trackingNumber":"X1"}"#,
            ),
            artifact_in(
                tmp.path(),
                "pass.ticket.PDF",
                Kind::Ticket,
                "PDF",
                b"%PDF-1.4",
            ),
        ];
        let records = serde_json::to_value(produced_records("test", &artifacts)).unwrap();
        assert_eq!(
            records,
            serde_json::json!([
                {"kind": "ticket", "filename": "pass.ticket.PDF", "content_type": "application/pdf"},
                {
                    "kind": "event",
                    "filename": "trip.event.ics",
                    "content_type": "text/calendar",
                    "data": {
                        "uid": "leg1@example.org",
                        "summary": "XY100 AAA-BBB",
                        "location": "Airport A",
                        "start": {"datetime": "2026-12-01T07:05:00", "tzid": "Europe/Dublin"},
                        "end": {"datetime": "2026-12-01T09:30:00Z"},
                    },
                },
                {
                    "kind": "event",
                    "filename": "trip.event.ics",
                    "content_type": "text/calendar",
                    "data": {"uid": "day@example.org", "start": {"date": "2026-12-03"}},
                },
                {
                    "kind": "parcel",
                    "filename": "x1.parcel.json",
                    "content_type": "application/json",
                    "data": {"trackingNumber": "X1"},
                },
            ])
        );
    }

    #[test]
    fn produced_records_keep_unparseable_artifacts_without_data() {
        let tmp = tempfile::tempdir().unwrap();
        let artifacts = vec![artifact_in(
            tmp.path(),
            "broken.bill.json",
            Kind::Bill,
            "json",
            b"{not json",
        )];
        let records = serde_json::to_value(produced_records("test", &artifacts)).unwrap();
        assert_eq!(
            records,
            serde_json::json!([
                {"kind": "bill", "filename": "broken.bill.json", "content_type": "application/json"},
            ])
        );
    }

    #[test]
    fn pipeline_parse_from_domain_bare_address() {
        assert_eq!(
            parse_from_domain("user@Example.com"),
            Some("example.com".into())
        );
    }

    #[test]
    fn pipeline_parse_from_domain_name_with_angles() {
        assert_eq!(
            parse_from_domain("Alice <alice@example.com>"),
            Some("example.com".into())
        );
    }

    #[test]
    fn pipeline_parse_from_domain_returns_none_without_at() {
        assert_eq!(parse_from_domain("not-an-address"), None);
    }

    #[test]
    fn pipeline_parse_from_domain_returns_none_for_empty_after_at() {
        assert_eq!(parse_from_domain("user@"), None);
    }

    #[test]
    fn pipeline_parse_from_domain_handles_inverted_angles() {
        // Pathological `>...<`; the code falls back to treating the
        // whole value as an address. Verifies the `start < end` guard
        // doesn't slice with a bad range.
        assert_eq!(
            parse_from_domain(">x<a@example.com"),
            Some("example.com".into())
        );
    }

    #[test]
    fn match_headers_extracts_from_domain_and_subject() {
        let raw = b"From: Alice <alice@Example.COM>\r\nSubject: Hello there\r\n\r\n";
        let (from, subj) = match_headers_from_raw(raw);
        assert_eq!(from.as_deref(), Some("example.com"));
        assert_eq!(subj.as_deref(), Some("Hello there"));
    }

    #[test]
    fn match_headers_handles_missing_headers() {
        let raw = b"To: nobody@example.com\r\n\r\n";
        let (from, subj) = match_headers_from_raw(raw);
        assert_eq!(from, None);
        assert_eq!(subj, None);
    }

    #[test]
    fn match_headers_returns_subject_without_from() {
        let raw = b"Subject: Lonely\r\n\r\n";
        let (from, subj) = match_headers_from_raw(raw);
        assert_eq!(from, None);
        assert_eq!(subj.as_deref(), Some("Lonely"));
    }

    fn parsed_headers(raw: &[u8]) -> Vec<mailparse::MailHeader<'_>> {
        let (headers, _) = mailparse::parse_headers(raw).unwrap();
        headers
    }

    #[test]
    fn message_date_year_reads_year() {
        let raw = b"Date: Sat, 27 Jun 2026 12:00:00 +0000\r\n\r\n";
        let h = parsed_headers(raw);
        assert_eq!(message_date_year(&h), Some(2026));
    }

    fn rfc3339(date: Option<DateTime<FixedOffset>>) -> Option<String> {
        date.map(|d| d.to_rfc3339())
    }

    #[test]
    fn message_date_prefers_date_header() {
        let raw = b"Received: by mx.example.org; Sun, 28 Jun 2026 08:00:00 +0000\r\n\
Date: Sat, 27 Jun 2026 12:00:00 +0000\r\n\r\n";
        assert_eq!(
            rfc3339(message_date(&parsed_headers(raw))).as_deref(),
            Some("2026-06-27T12:00:00+00:00")
        );
    }

    #[test]
    fn message_date_keeps_the_date_header_offset() {
        let raw = b"Date: Fri, 6 Nov 2026 00:30:00 +0100 (CET)\r\n\r\n";
        assert_eq!(
            rfc3339(message_date(&parsed_headers(raw))).as_deref(),
            Some("2026-11-06T00:30:00+01:00")
        );
    }

    #[test]
    fn message_date_reads_a_date_without_seconds() {
        let raw = b"Date: Fri, 06 Nov 2026 00:30 +0100\r\n\r\n";
        assert_eq!(
            rfc3339(message_date(&parsed_headers(raw))).as_deref(),
            Some("2026-11-06T00:30:00+01:00")
        );
    }

    #[test]
    fn message_date_falls_back_to_utc_for_forms_chrono_rejects() {
        let raw = b"Date: Friday, 06 Nov 2026 00:30:00 UTC\r\n\r\n";
        assert_eq!(
            rfc3339(message_date(&parsed_headers(raw))).as_deref(),
            Some("2026-11-06T00:30:00+00:00")
        );
    }

    #[test]
    fn message_date_year_is_the_senders_year() {
        // 2025-12-31T23:30:00Z, but the first of January where it was sent.
        let raw = b"Date: Thu, 1 Jan 2026 00:30:00 +0100\r\n\r\n";
        assert_eq!(message_date_year(&parsed_headers(raw)), Some(2026));
    }

    #[test]
    fn message_date_falls_back_to_newest_received_header() {
        let raw = b"Received: by 2002:a05:6402:1e8f with SMTP id f15csp123;\r\n\
\x20       Sun, 28 Jun 2026 01:00:00 -0700 (PDT)\r\n\
Received: from mail.example.org by mx.google.com; Sat, 27 Jun 2026 23:59:00 +0000\r\n\
From: x\r\n\r\n";
        assert_eq!(
            rfc3339(message_date(&parsed_headers(raw))).as_deref(),
            Some("2026-06-28T01:00:00-07:00")
        );
    }

    #[test]
    fn message_date_is_none_without_any_date() {
        let raw = b"Received: from somewhere without a timestamp\r\nFrom: x\r\n\r\n";
        assert_eq!(message_date(&parsed_headers(raw)), None);
    }

    #[test]
    fn message_date_year_returns_none_when_missing() {
        let raw = b"From: x\r\n\r\n";
        let h = parsed_headers(raw);
        assert_eq!(message_date_year(&h), None);
    }

    fn parts_from(raw: &[u8]) -> extractor::BodyParts {
        let mail = mailparse::parse_mail(raw).expect("parse_mail");
        body_parts_from_mail(mail)
    }

    #[test]
    fn body_parts_single_text_plain() {
        let raw = b"From: x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n";
        let parts = parts_from(raw);
        assert!(parts.has_text);
        assert!(!parts.has_html);
        assert_eq!(parts.mime_types, vec![("text".into(), "plain".into())]);
        assert!(parts.attachment_filenames.is_empty());
    }

    #[test]
    fn body_parts_multipart_alternative() {
        let raw = b"From: x\r\n\
Content-Type: multipart/alternative; boundary=BOUND\r\n\
\r\n\
--BOUND\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
plain body\r\n\
--BOUND\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>html body</p>\r\n\
--BOUND--\r\n";
        let parts = parts_from(raw);
        assert!(parts.has_text);
        assert!(parts.has_html);
        assert_eq!(parts.mime_types.len(), 2);
    }

    #[test]
    fn body_parts_picks_up_calendar_attachment_with_disposition_filename() {
        let raw = b"From: x\r\n\
Content-Type: multipart/mixed; boundary=BOUND\r\n\
\r\n\
--BOUND\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
plain\r\n\
--BOUND\r\n\
Content-Type: text/calendar; charset=utf-8\r\n\
Content-Disposition: attachment; filename=\"invite.ics\"\r\n\
\r\n\
BEGIN:VCALENDAR\r\n\
END:VCALENDAR\r\n\
--BOUND--\r\n";
        let parts = parts_from(raw);
        assert!(parts.has_text);
        assert!(
            parts
                .mime_types
                .iter()
                .any(|(t, s)| t == "text" && s == "calendar")
        );
        assert_eq!(parts.attachment_filenames, vec!["invite.ics"]);
    }

    #[test]
    fn body_parts_falls_back_to_content_type_name() {
        let raw = b"From: x\r\n\
Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
\r\n\
%PDF-1.4\r\n";
        let parts = parts_from(raw);
        assert_eq!(parts.attachment_filenames, vec!["invoice.pdf"]);
    }

    /// Header-prefilter skips dominate the event log (one per
    /// non-matching extractor per message), so they're deliberately
    /// left out of it while still showing up in `--explain`.
    #[test]
    fn record_skip_keeps_header_skips_out_of_the_log() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let extractors_dir = manifest_dir.join("tests/fixtures/extractors");
        let extractors = extractor::discover(&[extractors_dir]).expect("discover extractors");
        let ex = extractors.first().expect("at least one fixture extractor");

        let stats_dir = tempfile::tempdir().expect("stats tempdir");
        let stats_path = stats_dir.path().join("events.ndjson");
        let recorder = stats::Recorder::File(stats_path.clone());

        let mut explain: Vec<ExplainRecord> = Vec::new();
        record_skip(
            Some(&mut explain),
            &recorder,
            ex,
            1,
            Some("example.com"),
            ExplainOutcome::SkippedHeaders,
            stats::Outcome::SkippedHeaders,
        );
        assert_eq!(explain.len(), 1);
        assert!(
            !stats_path.exists(),
            "header skip must not be written to the event log"
        );

        // The other two skip kinds are bounded by messages that got
        // far enough to be worth reporting on, so they still record.
        record_skip(
            Some(&mut explain),
            &recorder,
            ex,
            2,
            Some("example.com"),
            ExplainOutcome::SkippedBody,
            stats::Outcome::SkippedBody,
        );
        assert_eq!(explain.len(), 2);
        let logged = stats::aggregate(&stats_path).expect("aggregate");
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].skipped_body, 1);
        assert_eq!(logged[0].skipped_headers, 0);
    }

    #[test]
    fn run_short_circuits_oversized_message_without_invoking_extractors() {
        use std::path::PathBuf;

        // Load real fixture extractors so `run` has something it could
        // otherwise dispatch to. The size check must fire first.
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let extractors_dir = manifest_dir.join("tests/fixtures/extractors");
        let extractors = extractor::discover(&[extractors_dir]).expect("discover extractors");
        assert!(!extractors.is_empty(), "fixture extractors present");

        let events_dir = tempfile::tempdir().expect("events tempdir");
        let sink = EventSinkKind::LocalDir(events_dir.path().to_path_buf());

        // File-backed recorder that only creates its path on the first
        // record(). If any extractor ran, this file would exist.
        let stats_dir = tempfile::tempdir().expect("stats tempdir");
        let stats_path = stats_dir.path().join("events.ndjson");
        let recorder = stats::Recorder::File(stats_path.clone());

        let raw = vec![b'x'; MAX_MESSAGE_BYTES + 1];
        let mut explain: Vec<ExplainRecord> = Vec::new();

        let result = run(
            &raw,
            "test oversized",
            &extractors,
            PipelineTargets {
                event_sink: &sink,
                bills_dir: None,
                parcels_dir: None,
                subscriptions_dir: None,
                reservations_dir: None,
                receipts: None,
                tickets: None,
                firefly: None,
                trackers: None,
                trusted_forwarders: &[],
                recorder: &recorder,
                seen: None,
                message_index: None,
            },
            DkimPolicy::Skip,
            false,
            Some(&mut explain),
        );

        assert!(result.is_ok(), "oversized input must not be an error");
        assert!(
            explain.is_empty(),
            "no extractor should have produced an explain record"
        );
        assert!(
            !stats_path.exists(),
            "no extractor should have recorded a stats event"
        );
        let events: Vec<_> = std::fs::read_dir(events_dir.path())
            .expect("read events dir")
            .collect();
        assert!(events.is_empty(), "no artifacts should have been filed");
    }

    /// Write an executable extractor `name` matching mail from
    /// `example.org`, whose script is `body`.
    fn write_extractor(dir: &Path, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            dir.join(format!("{name}.yaml")),
            format!("name: {name}\nfrom_domains:\n  - example.org\n"),
        )
        .unwrap();
        let script = dir.join(format!("{name}.py"));
        std::fs::write(&script, format!("#!/bin/sh\ncat > /dev/null\n{body}")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run_indexed(raw: &[u8], extractors_dir: &Path, index: &SeenStore, dry_run: bool) {
        let extractors = extractor::discover(&[extractors_dir.to_path_buf()]).unwrap();
        let sink = EventSinkKind::Disabled;
        run(
            raw,
            "test",
            &extractors,
            PipelineTargets {
                event_sink: &sink,
                bills_dir: None,
                parcels_dir: None,
                subscriptions_dir: None,
                reservations_dir: None,
                receipts: None,
                tickets: None,
                firefly: None,
                trackers: None,
                trusted_forwarders: &[],
                recorder: &stats::Recorder::Disabled,
                seen: None,
                message_index: Some(index),
            },
            DkimPolicy::Skip,
            dry_run,
            None,
        )
        .unwrap();
    }

    #[test]
    fn run_indexes_what_each_extractor_did_by_message_id() {
        let tmp = tempfile::tempdir().unwrap();
        let ext_dir = tmp.path().join("extractors");
        std::fs::create_dir(&ext_dir).unwrap();
        write_extractor(&ext_dir, "broken", "echo oops >&2\nexit 3\n");
        write_extractor(&ext_dir, "quiet", "");
        let index = SeenStore::open(&tmp.path().join("seen.db")).unwrap();

        run_indexed(
            b"Message-ID: <m1@example.org>\r\nFrom: a@example.org\r\nSubject: hi\r\n\r\nbody\r\n",
            &ext_dir,
            &index,
            false,
        );

        let mut entry = index.message("m1@example.org").unwrap().unwrap();
        let entry = entry.as_object_mut().unwrap();
        assert!(entry.remove("processed_at").unwrap().as_i64().unwrap() > 0);
        let extractors = entry.remove("extractors").unwrap();
        assert!(entry.is_empty(), "unexpected fields: {entry:?}");
        let extractors = extractors.as_array().unwrap();
        assert_eq!(extractors.len(), 2);
        assert_eq!(extractors[0]["extractor"], "broken");
        assert!(
            extractors[0]["error"].as_str().unwrap().contains("oops"),
            "{extractors:?}"
        );
        assert_eq!(
            extractors[1],
            serde_json::json!({"extractor": "quiet", "records": []})
        );
    }

    #[test]
    fn run_indexes_nothing_without_a_run_extractor_or_on_a_dry_run() {
        let tmp = tempfile::tempdir().unwrap();
        let ext_dir = tmp.path().join("extractors");
        std::fs::create_dir(&ext_dir).unwrap();
        write_extractor(&ext_dir, "quiet", "");
        let index = SeenStore::open(&tmp.path().join("seen.db")).unwrap();

        run_indexed(
            b"Message-ID: <m2@elsewhere.example>\r\nFrom: a@elsewhere.example\r\n\r\nbody\r\n",
            &ext_dir,
            &index,
            false,
        );
        assert_eq!(index.message("m2@elsewhere.example").unwrap(), None);

        run_indexed(
            b"Message-ID: <m3@example.org>\r\nFrom: a@example.org\r\n\r\nbody\r\n",
            &ext_dir,
            &index,
            true,
        );
        assert_eq!(index.message("m3@example.org").unwrap(), None);
    }

    /// What `run` returns for a booking: the event alone without a
    /// `reservations_dir`, and the same again when everything is
    /// already filed unchanged (`FileOutcome::Kept`), so a message
    /// processed twice is still moved by `imap-scan`.
    #[test]
    fn run_returns_the_kinds_filed_including_ones_already_there() {
        use std::path::PathBuf;

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let extractors =
            extractor::discover(&[manifest_dir.join("tests/fixtures/extractors")]).unwrap();
        let raw = std::fs::read(manifest_dir.join("tests/fixtures/eml/lodging-confirmation.eml"))
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let local = EventSinkKind::LocalDir(tmp.path().join("events"));
        let reservations = tmp.path().join("reservations");
        let kinds_with = |sink: &EventSinkKind, reservations_dir: Option<&Path>| {
            run(
                &raw,
                "test",
                &extractors,
                PipelineTargets {
                    event_sink: sink,
                    bills_dir: None,
                    parcels_dir: None,
                    subscriptions_dir: None,
                    reservations_dir,
                    receipts: None,
                    tickets: None,
                    firefly: None,
                    trackers: None,
                    trusted_forwarders: &[],
                    recorder: &stats::Recorder::Disabled,
                    seen: None,
                    message_index: None,
                },
                DkimPolicy::Skip,
                false,
                None,
            )
            .unwrap()
            .kinds
        };

        let kinds = |reservations_dir| kinds_with(&local, reservations_dir);

        // With no event sink the event is dropped, so nothing was filed.
        assert_eq!(kinds_with(&EventSinkKind::Disabled, None), []);
        assert_eq!(kinds(None), [Kind::Event]);
        assert_eq!(kinds(Some(&reservations)), [Kind::Event, Kind::Reservation]);
        assert_eq!(kinds(Some(&reservations)), [Kind::Event, Kind::Reservation]);
    }

    #[test]
    fn run_accepts_message_at_the_limit() {
        // A message exactly at MAX_MESSAGE_BYTES must be accepted (the
        // guard only rejects strictly greater). We don't need extractors
        // to prove this; an empty list returns Ok after the size check.
        let events_dir = tempfile::tempdir().expect("events tempdir");
        let sink = EventSinkKind::LocalDir(events_dir.path().to_path_buf());
        let raw = vec![b'x'; MAX_MESSAGE_BYTES];

        let result = run(
            &raw,
            "test at-limit",
            &[],
            PipelineTargets {
                event_sink: &sink,
                bills_dir: None,
                parcels_dir: None,
                subscriptions_dir: None,
                reservations_dir: None,
                receipts: None,
                tickets: None,
                firefly: None,
                trackers: None,
                trusted_forwarders: &[],
                recorder: &stats::Recorder::Disabled,
                seen: None,
                message_index: None,
            },
            DkimPolicy::Skip,
            false,
            None,
        );

        assert!(result.is_ok(), "at-limit input must be accepted");
    }
}
