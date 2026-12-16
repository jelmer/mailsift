//! Local-directory target for `parcel` artifacts.
//!
//! Each `.parcel.json` artifact is parsed for its `trackingNumber` and
//! filed under `<dir>/<trackingNumber>.json`. Unlike bills, parcels
//! merge: if a file already exists at the target path we overlay the
//! incoming fields onto it and append a `history` entry so the on-disk
//! record gets richer as a parcel progresses ("on its way" →
//! "out for delivery" → "delivered").

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, FixedOffset, Utc};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::FileOutcome;
use super::json_target::{read_and_parse, received_at_of};
use super::sink::{slugify, supersedes, update_file};

/// Shape we read out of a `.parcel.json` artifact. Loosely schema.org
/// `ParcelDelivery`-shaped; unknown fields pass through unchanged.
#[derive(Debug, Deserialize)]
struct Parcel {
    #[serde(rename = "trackingNumber")]
    tracking_number: Option<String>,
    identifier: Option<String>,
    provider: Option<Provider>,
}

/// The `provider` sub-object. `@id` carries our canonical carrier
/// identifier (`royal-mail`, `dpd`, ...); each tracker sink translates
/// it to whatever its upstream service expects.
#[derive(Debug, Deserialize)]
struct Provider {
    #[serde(rename = "@id")]
    id: Option<String>,
}

impl Parcel {
    fn tracking(&self) -> Option<&str> {
        for candidate in [&self.tracking_number, &self.identifier] {
            if let Some(s) = candidate.as_deref() {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
        None
    }

    fn carrier_id(&self) -> Option<&str> {
        let id = self.provider.as_ref()?.id.as_deref()?.trim();
        if id.is_empty() { None } else { Some(id) }
    }
}

pub fn file_parcel(
    src: &Path,
    dir: &Path,
    trackers: Option<&super::trackers::Trackers>,
    message_date: Option<DateTime<FixedOffset>>,
) -> Result<FileOutcome> {
    let (body, parcel) = read_and_parse::<Parcel>(src, "parcel")?;
    let tracking = parcel
        .tracking()
        .ok_or_else(|| anyhow!("{}: missing 'trackingNumber'", src.display()))?;

    let tracking_slug = slugify(tracking, true);
    if tracking_slug.is_empty() {
        bail!(
            "{}: empty slug after sanitisation (trackingNumber={tracking:?})",
            src.display()
        );
    }

    let mut incoming: Value = serde_json::from_str(&body)
        .with_context(|| format!("parsing parcel JSON {}", src.display()))?;
    // Stamp incoming with `receivedAt` before merge/init so that the
    // history entry we mint from it inherits the same timestamp.
    if let Some(date) = message_date
        && let Some(obj) = incoming.as_object_mut()
        && !obj.contains_key("receivedAt")
    {
        obj.insert(
            "receivedAt".into(),
            Value::String(super::json_target::format_received_at(date)),
        );
    }
    // Drop any extractor-supplied `trackingUrl` that isn't an absolute
    // `http(s)://` URL. The value comes from parsed mail, so a hostile
    // sender could otherwise hand downstream readers (the web UI,
    // the Home Assistant integration) a `javascript:` or `data:` URL
    // that renders as a clickable link.
    if let Some(obj) = incoming.as_object_mut()
        && let Some(raw) = obj.get("trackingUrl").and_then(Value::as_str)
        && !is_safe_tracking_url(raw)
    {
        obj.remove("trackingUrl");
    }
    // Synthesise a trackingUrl for well-known carriers when the
    // extractor didn't supply one (or supplied one we just rejected).
    // Safe extractor-provided URLs win over synthesis.
    if let Some(obj) = incoming.as_object_mut()
        && !obj.contains_key("trackingUrl")
        && let Some(carrier) = parcel.carrier_id()
        && let Some(url) = tracking_url_for(carrier, tracking)
    {
        obj.insert("trackingUrl".into(), Value::String(url));
    }

    let target = dir.join(format!("{tracking_slug}.json"));
    let outcome = update_file(&target, "parcel", &|existing| {
        let merged = match existing {
            Some(existing) => {
                let existing: Value = serde_json::from_slice(existing)
                    .with_context(|| format!("parsing existing parcel {}", target.display()))?;
                merge(existing, incoming.clone())
            }
            None => with_initial_history(incoming.clone()),
        };
        serde_json::to_vec_pretty(&merged)
            .context("serialising merged parcel")
            .map(Some)
    })?;
    if matches!(outcome, FileOutcome::Created(_)) {
        // First time we've seen this tracking number; fan out to every
        // configured tracker registration sink so they can start
        // polling the carrier. Silently skip parcels with no
        // `provider.@id`; the on-disk record stands on its own.
        if let Some(trackers) = trackers
            && !trackers.is_empty()
            && let Some(carrier) = parcel.carrier_id()
        {
            trackers.register_best_effort(carrier, tracking);
        }
    }
    Ok(outcome)
}

/// Fields describing where a parcel is right now, as opposed to what
/// it is. A stale mail contributes none of these, not even ones the
/// record lacks: an arrival estimate from before the delivery is not
/// worth having.
const STATE_FIELDS: [&str; 5] = [
    "deliveryStatus",
    "expectedArrivalFrom",
    "expectedArrivalUntil",
    "actualDeliveryTime",
    "trackingUrl",
];

/// Recognised values of a parcel's `deliveryStatus` field, folded
/// across the schema.org `OrderStatus` and `DeliveryEvent` spellings
/// extractors emit. Unknown values pass through as `Other`; comparison
/// is case- and separator-insensitive so `OrderDelivered`,
/// `order-delivered` and `Delivered` all fold to the same variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParcelStatus {
    OnItsWay,
    OutForDelivery,
    Delivered,
    Returned,
    Other(String),
}

impl ParcelStatus {
    /// Parse an extractor-supplied `deliveryStatus` string. Never fails:
    /// anything that isn't a recognised variant is preserved verbatim as
    /// `Other`, matching the pipeline's "extractors are pluggable"
    /// contract.
    pub fn from_raw(raw: &str) -> Self {
        let normalised: String = raw
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalised.as_str() {
            "onitsway" | "orderintransit" | "intransit" => Self::OnItsWay,
            "outfordelivery" => Self::OutForDelivery,
            "delivered" | "orderdelivered" => Self::Delivered,
            "returned" | "orderreturned" | "returnedtosender" => Self::Returned,
            _ => Self::Other(raw.to_string()),
        }
    }

    /// Whether the parcel has reached a state it won't leave: delivered
    /// or returned. Used by the merge to refuse to walk a terminal
    /// record backwards when a later-arriving older mail lacks a date.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Delivered | Self::Returned)
    }
}

/// Overlay incoming fields onto existing, appending a history entry.
///
/// A mailbox is not processed in date order -- a rescan, a re-filed
/// folder or an IMAP scan that walks messages by UID can all hand us
/// an older mail after a newer one. Applying every incoming field
/// blindly then rolls the parcel's state backwards, leaving a
/// delivered parcel claiming to be out for delivery. So a mail older
/// than the newest one already merged only fills in fields the record
/// lacks and never replaces one; the history records the mail either
/// way.
fn merge(mut existing: Value, incoming: Value) -> Value {
    let Value::Object(mut existing_obj) = existing.take() else {
        // Existing isn't an object; replace wholesale.
        return with_initial_history(incoming);
    };
    let Value::Object(incoming_obj) = incoming else {
        return Value::Object(existing_obj);
    };

    let history_entry = history_entry_from(&incoming_obj);
    let incoming_date = received_at_of(&incoming_obj);
    let newest_known = newest_received_at(&existing_obj);
    let is_older = supersedes(newest_known, incoming_date);
    // A parcel that has been delivered or returned does not go back to
    // being in transit, unless the mail saying so is dated after it got
    // there. Not every extractor sets `receivedAt`, and a carrier poll
    // records the delivery without a mail date, so the date it got
    // there may be all we can order by.
    let is_stale = is_older
        || (is_final_status(&existing_obj)
            && !is_final_status(&incoming_obj)
            && !matches!(
                (incoming_date, final_since(&existing_obj)),
                (Some(incoming), Some(since)) if incoming > since
            ));

    for (k, v) in incoming_obj {
        if k == "history" {
            continue;
        }
        // Preserve the original top-level receivedAt (when the parcel
        // was first filed) even as later updates flow in; each update's
        // date is captured in the per-history entry.
        if k == "receivedAt" && existing_obj.contains_key("receivedAt") {
            continue;
        }
        if is_stale && STATE_FIELDS.contains(&k.as_str()) {
            continue;
        }
        if is_older && existing_obj.contains_key(&k) {
            continue;
        }
        existing_obj.insert(k, v);
    }

    let history = existing_obj
        .entry("history")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(arr) = history {
        arr.push(history_entry);
        drop_repeated_entries(arr);
    }

    Value::Object(existing_obj)
}

/// Drop every history entry that repeats one before it, keeping the
/// first. Covers the entry just appended as well as repeats left
/// behind by rescans from before they were recognised.
fn drop_repeated_entries(history: &mut Vec<Value>) {
    let mut kept: Vec<Value> = Vec::with_capacity(history.len());
    for entry in history.drain(..) {
        if !is_recorded(&kept, &entry) {
            kept.push(entry);
        }
    }
    *history = kept;
}

/// Whether `history` already records `entry`.
///
/// A dated entry stands for one mail, and a rescan replays a parcel's
/// whole run of mails, so a match anywhere in the history is that mail
/// processed before. An undated entry only repeats the one right
/// before it: a parcel can go back to a status it had earlier, and
/// without a date that is not told apart from a replay.
fn is_recorded(history: &[Value], entry: &Value) -> bool {
    if entry.get("receivedAt").is_some() {
        history
            .iter()
            .any(|earlier| is_same_snapshot(earlier, entry))
    } else {
        history
            .last()
            .is_some_and(|last| is_same_snapshot(last, entry))
    }
}

/// Whether two history entries record the same snapshot of a parcel,
/// ignoring when each was seen.
fn is_same_snapshot(a: &Value, b: &Value) -> bool {
    [
        "receivedAt",
        "deliveryStatus",
        "expectedArrivalUntil",
        "expectedArrivalFrom",
        "actualDeliveryTime",
    ]
    .iter()
    .all(|k| same_value(a.get(*k), b.get(*k)))
}

/// Whether two field values are equal, comparing RFC 3339 timestamps
/// as instants so the same moment written in another offset matches.
fn same_value(a: Option<&Value>, b: Option<&Value>) -> bool {
    let instant = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
    };
    match (instant(a), instant(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// Whether a record's `deliveryStatus` is a terminal one.
fn is_final_status(obj: &Map<String, Value>) -> bool {
    obj.get("deliveryStatus")
        .and_then(Value::as_str)
        .map(ParcelStatus::from_raw)
        .is_some_and(|s| s.is_terminal())
}

/// When a record in a terminal state got there: its delivery time, or
/// else the date of the first mail that reported the terminal status.
/// `None` when nothing dates it, as with a carrier poll that recorded
/// no time.
fn final_since(obj: &Map<String, Value>) -> Option<DateTime<Utc>> {
    let delivered = obj
        .get("actualDeliveryTime")
        .and_then(Value::as_str)
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc));
    delivered.or_else(|| {
        obj.get("history")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter(|entry| is_final_status(entry))
            .filter_map(received_at_of)
            .min()
    })
}

/// The newest mail date already merged into a record: the top-level
/// `receivedAt` and every history entry's, whichever is latest.
fn newest_received_at(obj: &Map<String, Value>) -> Option<DateTime<Utc>> {
    let from_history = obj
        .get("history")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .filter_map(received_at_of);
    received_at_of(obj).into_iter().chain(from_history).max()
}

fn with_initial_history(incoming: Value) -> Value {
    let Value::Object(mut obj) = incoming else {
        return incoming;
    };
    let history_entry = history_entry_from(&obj);
    obj.insert("history".to_string(), Value::Array(vec![history_entry]));
    Value::Object(obj)
}

/// Synthesise a public tracking URL for well-known carriers.
///
/// Returns `None` for carriers we don't have a template for; the
/// extractor is welcome to provide a `trackingUrl` of its own for any
/// carrier, which always wins over this fallback.
///
/// URLs are the ones the carrier hands out to customers on their
/// public tracking page; format changes on their side are the failure
/// mode. Keep the list short and only add carriers with a stable,
/// tracking-number-only URL scheme.
/// Whether a `trackingUrl` string is safe to hand to downstream
/// readers. Must parse as an absolute URL with an `http` or `https`
/// scheme; anything else is a mail-borne attack vector.
fn is_safe_tracking_url(raw: &str) -> bool {
    url::Url::parse(raw.trim())
        .map(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
        .unwrap_or(false)
}

fn tracking_url_for(carrier: &str, tracking: &str) -> Option<String> {
    let enc = percent_encoding::utf8_percent_encode(tracking, percent_encoding::NON_ALPHANUMERIC)
        .to_string();
    let url = match carrier {
        "royal-mail" => {
            format!("https://www.royalmail.com/track-your-item#/tracking-results/{enc}")
        }
        "dpd" => format!("https://www.dpd.co.uk/service/tracking?parcel={enc}"),
        "postnl" => format!("https://jouw.postnl.nl/track-and-trace/{enc}-NL-NL"),
        "evri" | "hermes" => format!("https://www.evri.com/track/parcel/{enc}"),
        "parcelforce" => format!("https://www.parcelforce.com/track-trace?trackNumber={enc}"),
        "yodel" => format!("https://www.yodel.co.uk/tracking/{enc}"),
        "dhl" => format!("https://www.dhl.com/en/express/tracking.html?AWB={enc}"),
        "ups" => format!("https://www.ups.com/track?tracknum={enc}"),
        "fedex" => format!("https://www.fedex.com/fedextrack/?trknbr={enc}"),
        "usps" => format!("https://tools.usps.com/go/TrackConfirmAction?tLabels={enc}"),
        "amazon" => format!("https://www.amazon.co.uk/progress-tracker/package/{enc}"),
        _ => return None,
    };
    Some(url)
}

fn history_entry_from(obj: &Map<String, Value>) -> Value {
    let mut entry = Map::new();
    entry.insert(
        "seen_at".to_string(),
        Value::String(Utc::now().to_rfc3339()),
    );
    for key in [
        "receivedAt",
        "deliveryStatus",
        "expectedArrivalUntil",
        "expectedArrivalFrom",
        "actualDeliveryTime",
    ] {
        if let Some(v) = obj.get(key) {
            entry.insert(key.to_string(), v.clone());
        }
    }
    Value::Object(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::json_target::date_at;

    #[test]
    fn tracking_url_synthesised_for_known_carrier() {
        assert!(
            tracking_url_for("royal-mail", "TQ123GB")
                .unwrap()
                .contains("TQ123GB")
        );
        assert!(
            tracking_url_for("dpd", "15500806388448")
                .unwrap()
                .contains("15500806388448")
        );
    }

    #[test]
    fn tracking_url_none_for_unknown_carrier() {
        assert!(tracking_url_for("moon-post", "X").is_none());
    }

    #[test]
    fn parcel_status_folds_spellings_to_same_variant() {
        assert_eq!(ParcelStatus::from_raw("Delivered"), ParcelStatus::Delivered);
        assert_eq!(
            ParcelStatus::from_raw("OrderDelivered"),
            ParcelStatus::Delivered
        );
        assert_eq!(
            ParcelStatus::from_raw("order-delivered"),
            ParcelStatus::Delivered
        );
        assert_eq!(
            ParcelStatus::from_raw("OrderReturned"),
            ParcelStatus::Returned
        );
        assert_eq!(
            ParcelStatus::from_raw("ReturnedToSender"),
            ParcelStatus::Returned
        );
        assert_eq!(ParcelStatus::from_raw("OnItsWay"), ParcelStatus::OnItsWay);
        assert_eq!(
            ParcelStatus::from_raw("OrderInTransit"),
            ParcelStatus::OnItsWay
        );
        assert_eq!(
            ParcelStatus::from_raw("OutForDelivery"),
            ParcelStatus::OutForDelivery
        );
    }

    #[test]
    fn parcel_status_preserves_unknown_verbatim() {
        assert_eq!(
            ParcelStatus::from_raw("Scheduled"),
            ParcelStatus::Other("Scheduled".to_string())
        );
    }

    #[test]
    fn only_delivered_and_returned_are_terminal() {
        assert!(ParcelStatus::Delivered.is_terminal());
        assert!(ParcelStatus::Returned.is_terminal());
        assert!(!ParcelStatus::OnItsWay.is_terminal());
        assert!(!ParcelStatus::OutForDelivery.is_terminal());
        assert!(!ParcelStatus::Other("Scheduled".into()).is_terminal());
    }

    #[test]
    fn tracking_url_percent_encodes_special_chars() {
        let url = tracking_url_for("royal-mail", "AB 12/34").unwrap();
        assert!(url.contains("AB%2012%2F34"), "got: {url}");
    }

    #[test]
    fn file_parcel_stamps_tracking_url_for_known_carrier() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("in.json");
        std::fs::write(
            &src,
            br#"{"trackingNumber":"TQ123GB","deliveryStatus":"OnItsWay",
                 "provider":{"@id":"royal-mail","name":"Royal Mail"}}"#,
        )
        .unwrap();
        let dir = tmp.path().join("out");
        std::fs::create_dir_all(&dir).unwrap();
        file_parcel(&src, &dir, None, None).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("TQ123GB.json")).unwrap())
                .unwrap();
        assert!(v["trackingUrl"].as_str().unwrap().contains("TQ123GB"));
    }

    #[test]
    fn file_parcel_leaves_extractor_tracking_url_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("in.json");
        std::fs::write(
            &src,
            br#"{"trackingNumber":"TQ123GB","provider":{"@id":"royal-mail"},
                 "trackingUrl":"https://example.org/custom"}"#,
        )
        .unwrap();
        let dir = tmp.path().join("out");
        std::fs::create_dir_all(&dir).unwrap();
        file_parcel(&src, &dir, None, None).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("TQ123GB.json")).unwrap())
                .unwrap();
        assert_eq!(v["trackingUrl"], "https://example.org/custom");
    }

    #[test]
    fn file_parcel_drops_javascript_tracking_url() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("in.json");
        std::fs::write(
            &src,
            br#"{"trackingNumber":"TQ123GB","provider":{"@id":"royal-mail"},
                 "trackingUrl":"javascript:alert(1)"}"#,
        )
        .unwrap();
        let dir = tmp.path().join("out");
        std::fs::create_dir_all(&dir).unwrap();
        file_parcel(&src, &dir, None, None).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("TQ123GB.json")).unwrap())
                .unwrap();
        // The hostile URL is gone; the royal-mail synthesis fills in.
        let url = v["trackingUrl"].as_str().unwrap();
        assert!(url.starts_with("https://www.royalmail.com/"), "got: {url}");
    }

    #[test]
    fn file_parcel_drops_unsafe_tracking_url_without_synthesis() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("in.json");
        std::fs::write(
            &src,
            br#"{"trackingNumber":"X1","trackingUrl":"data:text/html,<script>"}"#,
        )
        .unwrap();
        let dir = tmp.path().join("out");
        std::fs::create_dir_all(&dir).unwrap();
        file_parcel(&src, &dir, None, None).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("X1.json")).unwrap()).unwrap();
        assert!(v.get("trackingUrl").is_none(), "got: {v}");
    }

    #[test]
    fn is_safe_tracking_url_rules() {
        assert!(is_safe_tracking_url("https://example.org/t"));
        assert!(is_safe_tracking_url("http://example.org/t"));
        assert!(!is_safe_tracking_url("javascript:alert(1)"));
        assert!(!is_safe_tracking_url("data:text/html,x"));
        assert!(!is_safe_tracking_url("file:///etc/passwd"));
        assert!(!is_safe_tracking_url("/relative/path"));
        assert!(!is_safe_tracking_url("not a url"));
        assert!(!is_safe_tracking_url("https://"));
    }

    #[test]
    fn tracking_from_serde() {
        let p: Parcel = serde_json::from_value(serde_json::json!({
            "trackingNumber": "TQ123GB"
        }))
        .unwrap();
        assert_eq!(p.tracking(), Some("TQ123GB"));
    }

    #[test]
    fn older_mail_does_not_overwrite_a_newer_status() {
        // Mailboxes are not processed in date order, so a delivery
        // notification can be filed before the "out for delivery" mail
        // that preceded it. The newer mail must win regardless.
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "receivedAt": "2024-12-20T15:00:00Z",
            "history": [
                {"seen_at": "2024-12-21T10:00:00Z", "receivedAt": "2024-12-20T15:00:00Z",
                 "deliveryStatus": "Delivered"}
            ]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OutForDelivery",
            "receivedAt": "2024-12-20T08:00:00Z"
        });
        let merged = merge(existing, incoming);
        let obj = merged.as_object().unwrap();
        assert_eq!(
            obj.get("deliveryStatus").unwrap(),
            "Delivered",
            "an older mail must not un-deliver a parcel"
        );
        // The older mail is still recorded in the history.
        assert_eq!(obj.get("history").unwrap().as_array().unwrap().len(), 2);
    }

    #[test]
    fn newer_mail_updates_the_status() {
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OutForDelivery",
            "receivedAt": "2024-12-20T08:00:00Z",
            "history": [
                {"seen_at": "2024-12-20T09:00:00Z", "receivedAt": "2024-12-20T08:00:00Z",
                 "deliveryStatus": "OutForDelivery"}
            ]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "receivedAt": "2024-12-20T15:00:00Z"
        });
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn a_stale_mail_still_contributes_non_state_fields() {
        // Only the state fields are held back; a description the older
        // mail carries is still worth having.
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "receivedAt": "2024-12-20T15:00:00Z"
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OnItsWay",
            "description": "A book",
            "receivedAt": "2024-12-19T08:00:00Z"
        });
        let obj = merge(existing, incoming);
        let obj = obj.as_object().unwrap();
        assert_eq!(obj.get("deliveryStatus").unwrap(), "Delivered");
        assert_eq!(obj.get("description").unwrap(), "A book");
    }

    #[test]
    fn a_stale_mail_does_not_replace_non_state_fields() {
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "description": "A book, signed for by a neighbour",
            "receivedAt": "2024-12-20T15:00:00Z"
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OnItsWay",
            "description": "A book",
            "receivedAt": "2024-12-19T08:00:00Z"
        });
        let obj = merge(existing, incoming);
        assert_eq!(
            obj.as_object().unwrap().get("description").unwrap(),
            "A book, signed for by a neighbour"
        );
    }

    #[test]
    fn ordering_considers_history_dates_not_just_the_top_level() {
        // The top-level receivedAt stays at the first mail's date, so
        // ordering has to look at the history to find the newest.
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "receivedAt": "2024-12-01T08:00:00Z",
            "history": [
                {"receivedAt": "2024-12-01T08:00:00Z", "deliveryStatus": "OnItsWay"},
                {"receivedAt": "2024-12-20T15:00:00Z", "deliveryStatus": "Delivered"}
            ]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OutForDelivery",
            "receivedAt": "2024-12-20T08:00:00Z"
        });
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn replayed_mail_cannot_undo_a_polled_delivery() {
        // mailroom records a carrier poll without a mail date. A rescan
        // replaying the out-for-delivery mail, which is no older than
        // any dated entry, must not walk the delivery back.
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "actualDeliveryTime": "2026-10-08T09:51:00+00:00",
            "receivedAt": "2026-10-06T15:28:09Z",
            "history": [
                {"receivedAt": "2026-10-06T15:28:09Z", "deliveryStatus": "Scheduled"},
                {"receivedAt": "2026-10-08T06:58:05Z", "deliveryStatus": "OutForDelivery"},
                {"deliveryStatus": "Delivered", "source": "dpd"}
            ]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OutForDelivery",
            "receivedAt": "2026-10-08T06:58:05Z"
        });
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn mail_after_a_delivery_still_applies() {
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "actualDeliveryTime": "2026-10-08T09:51:00+00:00",
            "history": [{"deliveryStatus": "Delivered", "source": "dpd"}]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OutForDelivery",
            "receivedAt": "2026-10-09T07:00:00Z"
        });
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "OutForDelivery"
        );
    }

    #[test]
    fn same_timestamp_still_applies() {
        // Equal dates are not stale: two mails in the same second
        // should behave as before.
        let existing = serde_json::json!({
            "trackingNumber": "X", "deliveryStatus": "OnItsWay",
            "receivedAt": "2024-12-20T08:00:00Z"
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X", "deliveryStatus": "Delivered",
            "receivedAt": "2024-12-20T08:00:00Z"
        });
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn undated_mail_cannot_undeliver_a_parcel() {
        // Not every extractor sets receivedAt. Without dates we still
        // refuse to walk a terminal state backwards.
        let existing = serde_json::json!({"trackingNumber": "X", "deliveryStatus": "Delivered"});
        let incoming = serde_json::json!({"trackingNumber": "X", "deliveryStatus": "OnItsWay"});
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn undated_mail_still_advances_a_parcel() {
        // The guard only blocks moving away from a terminal state; an
        // ordinary progression still applies.
        let existing = serde_json::json!({"trackingNumber": "X", "deliveryStatus": "OnItsWay"});
        let incoming = serde_json::json!({"trackingNumber": "X", "deliveryStatus": "Delivered"});
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn a_returned_parcel_is_also_terminal() {
        let existing =
            serde_json::json!({"trackingNumber": "X", "deliveryStatus": "OrderReturned"});
        let incoming =
            serde_json::json!({"trackingNumber": "X", "deliveryStatus": "OutForDelivery"});
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "OrderReturned"
        );
    }

    #[test]
    fn timezones_are_compared_correctly() {
        // 09:00+02:00 is 07:00Z, older than 08:00Z despite the larger
        // wall-clock time.
        let existing = serde_json::json!({
            "trackingNumber": "X", "deliveryStatus": "Delivered",
            "receivedAt": "2024-12-20T08:00:00Z"
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X", "deliveryStatus": "OnItsWay",
            "receivedAt": "2024-12-20T09:00:00+02:00"
        });
        let merged = merge(existing, incoming);
        assert_eq!(
            merged.as_object().unwrap().get("deliveryStatus").unwrap(),
            "Delivered"
        );
    }

    #[test]
    fn merge_appends_history() {
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OnItsWay",
            "history": [
                {"seen_at": "2024-12-15T10:00:00Z", "deliveryStatus": "OnItsWay"}
            ]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OutForDelivery"
        });
        let merged = merge(existing, incoming);
        let obj = merged.as_object().unwrap();
        assert_eq!(obj.get("deliveryStatus").unwrap(), "OutForDelivery");
        let history = obj.get("history").unwrap().as_array().unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].get("deliveryStatus").unwrap(), "OutForDelivery");
    }

    #[test]
    fn merge_skips_duplicate_history_entry() {
        // A polling tracker that re-emits the same status shouldn't
        // bloat the history: only the first observation is kept.
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OrderDelivered",
            "receivedAt": "2024-11-01T00:00:00Z",
            "history": [
                {
                    "seen_at": "2024-11-01T10:00:00Z",
                    "receivedAt": "2024-11-01T00:00:00Z",
                    "deliveryStatus": "OrderDelivered"
                }
            ]
        });
        let incoming = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "OrderDelivered",
            "receivedAt": "2024-11-01T00:00:00Z"
        });
        let merged = merge(existing, incoming);
        let history = merged.get("history").unwrap().as_array().unwrap();
        assert_eq!(
            history.len(),
            1,
            "duplicate history entry should not be appended"
        );
    }

    fn status_at(status: &str, received_at: &str) -> Value {
        serde_json::json!({
            "trackingNumber": "X", "deliveryStatus": status, "receivedAt": received_at,
        })
    }

    fn history_statuses(parcel: &Value) -> Vec<&str> {
        parcel["history"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["deliveryStatus"].as_str().unwrap())
            .collect()
    }

    /// A rescan hands us every mail about a parcel again, in sequence.
    /// None of them is news.
    #[test]
    fn replaying_a_parcels_mails_adds_no_history() {
        let mails = [
            status_at("OnItsWay", "2025-09-24T12:56:20Z"),
            status_at("OutForDelivery", "2025-09-25T12:05:06Z"),
            status_at("Delivered", "2025-09-27T14:37:31Z"),
        ];
        let mut parcel = with_initial_history(mails[0].clone());
        for mail in mails.iter().skip(1).chain(&mails).chain(&mails) {
            parcel = merge(parcel, mail.clone());
        }
        assert_eq!(
            history_statuses(&parcel),
            vec!["OnItsWay", "OutForDelivery", "Delivered"]
        );
        assert_eq!(parcel["deliveryStatus"], "Delivered");
    }

    /// Records filed before replays were recognised carry the same
    /// run of mails several times over. The next update tidies them.
    #[test]
    fn merge_drops_repeats_already_in_the_history() {
        let entry = |status: &str, received_at: &str, seen_at: &str| {
            serde_json::json!({
                "deliveryStatus": status, "receivedAt": received_at, "seen_at": seen_at,
            })
        };
        let existing = serde_json::json!({
            "trackingNumber": "X",
            "deliveryStatus": "Delivered",
            "receivedAt": "2025-09-24T12:56:20Z",
            "history": [
                entry("OnItsWay", "2025-09-24T12:56:20Z", "2026-08-28T23:11:41Z"),
                entry("Delivered", "2025-09-27T14:37:31Z", "2026-08-28T23:32:37Z"),
                entry("OnItsWay", "2025-09-24T12:56:20Z", "2026-08-29T20:09:11Z"),
                entry("Delivered", "2025-09-27T14:37:31Z", "2026-08-29T20:13:00Z"),
            ]
        });
        let merged = merge(existing, status_at("Delivered", "2025-09-27T14:37:31Z"));
        assert_eq!(history_statuses(&merged), vec!["OnItsWay", "Delivered"]);
        // The first sighting of each mail is the one kept.
        assert_eq!(merged["history"][1]["seen_at"], "2026-08-28T23:32:37Z");
    }

    /// The same mail may be dated in a different offset on a later
    /// scan, e.g. once `receivedAt` keeps the Date header's offset.
    #[test]
    fn replay_dated_in_another_offset_adds_no_history() {
        let mut parcel = with_initial_history(status_at("OnItsWay", "2025-09-24T12:56:20Z"));
        parcel = merge(parcel, status_at("Delivered", "2025-09-27T14:37:31Z"));
        parcel = merge(parcel, status_at("Delivered", "2025-09-27T15:37:31+01:00"));
        assert_eq!(history_statuses(&parcel), vec!["OnItsWay", "Delivered"]);
    }

    /// Without dates a return to an earlier status can't be told from
    /// a replay, so only an immediate repeat is dropped.
    #[test]
    fn undated_return_to_an_earlier_status_is_kept() {
        let undated =
            |status: &str| serde_json::json!({"trackingNumber": "X", "deliveryStatus": status});
        let mut parcel = with_initial_history(undated("OnItsWay"));
        for status in ["OutForDelivery", "OutForDelivery", "OnItsWay"] {
            parcel = merge(parcel, undated(status));
        }
        assert_eq!(
            history_statuses(&parcel),
            vec!["OnItsWay", "OutForDelivery", "OnItsWay"]
        );
    }

    /// Scans process messages on several threads at once. Every
    /// update must make it into the record, and the newest one must
    /// decide its state.
    #[test]
    fn concurrent_filing_keeps_every_update() {
        const STATUSES: [&str; 4] = ["OnItsWay", "OnItsWay", "OutForDelivery", "Delivered"];
        for _ in 0..200 {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("out");
            std::thread::scope(|scope| {
                for (n, status) in STATUSES.iter().enumerate() {
                    let dir = &dir;
                    let src = tmp.path().join(format!("{n}.parcel.json"));
                    scope.spawn(move || {
                        let body = serde_json::json!({
                            "trackingNumber": "X1", "deliveryStatus": status, "step": n,
                        });
                        std::fs::write(&src, body.to_string()).unwrap();
                        file_parcel(&src, dir, None, Some(date_at(1_700_000_000 + n as i64)))
                            .unwrap();
                    });
                }
            });
            let body = std::fs::read_to_string(dir.join("X1.json")).unwrap();
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["deliveryStatus"], "Delivered");
            assert_eq!(v["history"].as_array().unwrap().len(), STATUSES.len());
        }
    }

    #[test]
    fn file_parcel_stamps_received_at_and_preserves_it_on_update() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("in.json");
        std::fs::write(
            &src,
            br#"{"trackingNumber":"XYZ","deliveryStatus":"Scheduled"}"#,
        )
        .unwrap();
        let dir = tmp.path().join("out");
        std::fs::create_dir_all(&dir).unwrap();
        // First filing: 2024-11-01T00:00:00Z
        file_parcel(&src, &dir, None, Some(date_at(1730419200))).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("XYZ.json")).unwrap()).unwrap();
        assert_eq!(v["receivedAt"], "2024-11-01T00:00:00Z");
        let history = v["history"].as_array().unwrap();
        assert_eq!(history[0]["receivedAt"], "2024-11-01T00:00:00Z");

        // Second filing (update): 2024-11-15T00:00:00Z. Top-level
        // receivedAt should stay at the original date; the new history
        // entry should carry the update's date.
        std::fs::write(
            &src,
            br#"{"trackingNumber":"XYZ","deliveryStatus":"OutForDelivery"}"#,
        )
        .unwrap();
        file_parcel(&src, &dir, None, Some(date_at(1731628800))).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("XYZ.json")).unwrap()).unwrap();
        assert_eq!(
            v["receivedAt"], "2024-11-01T00:00:00Z",
            "top-level receivedAt should be preserved"
        );
        let history = v["history"].as_array().unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[1]["receivedAt"], "2024-11-15T00:00:00Z");
    }
}

#[cfg(test)]
mod real_data_tests {
    use super::*;

    /// Replay a record's history through `merge` in the order mailsift
    /// originally processed it (by `seen_at`), and report the status
    /// the record ends up with.
    fn replay(history: &[Value]) -> String {
        let mut record = Value::Object(Map::new());
        let mut first = true;
        for entry in history {
            let obj = entry.as_object().unwrap();
            let mut incoming = Map::new();
            incoming.insert("trackingNumber".into(), Value::String("X".into()));
            for key in ["deliveryStatus", "receivedAt"] {
                if let Some(v) = obj.get(key) {
                    incoming.insert(key.to_string(), v.clone());
                }
            }
            let incoming = Value::Object(incoming);
            record = if first {
                first = false;
                with_initial_history(incoming)
            } else {
                merge(record, incoming)
            };
        }
        record
            .get("deliveryStatus")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string()
    }

    #[test]
    fn undated_delivery_survives_a_later_older_mail() {
        // Shape taken from a real record: mailsift saw the delivery
        // notification first, then the earlier "out for delivery" one,
        // and neither carries a receivedAt.
        let history = vec![
            serde_json::json!({"deliveryStatus": "Delivered"}),
            serde_json::json!({"deliveryStatus": "OutForDelivery"}),
        ];
        assert_eq!(replay(&history), "Delivered");
    }

    #[test]
    fn dated_out_of_order_history_settles_on_the_newest() {
        let history = vec![
            serde_json::json!({"deliveryStatus": "OnItsWay", "receivedAt": "2025-11-20T09:00:00Z"}),
            serde_json::json!({"deliveryStatus": "Delivered", "receivedAt": "2025-11-24T14:00:00Z"}),
            serde_json::json!({"deliveryStatus": "OutForDelivery", "receivedAt": "2025-11-24T08:00:00Z"}),
        ];
        assert_eq!(replay(&history), "Delivered");
    }
}
