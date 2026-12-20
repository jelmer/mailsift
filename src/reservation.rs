//! Convert schema.org reservation JSON into iCalendar `SingleEvent`s.
//!
//! Recognises the same set of reservation types the schema-ld extractor
//! emits: `FlightReservation`, `TrainReservation`, `BusReservation`,
//! `BoatReservation`, `LodgingReservation`, `EventReservation`,
//! `FoodEstablishmentReservation`, `RentalCarReservation`. Unknown /
//! unparseable inputs are
//! skipped silently so the caller can move on without aborting the batch.
//!
//! The UID is derived from the reservation identifier (typically
//! `reservationNumber`); this is what makes "follow-up mail with a
//! delay/change replaces the existing calendar event" work end to end.

use std::fmt;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, Utc};
use icalendar::{Calendar, Component, DatePerhapsTime, Event, EventLike, EventStatus};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::targets::SingleEvent;

/// One reservation as emitted by the schema-ld extractor. The
/// discriminator is the JSON-LD `@type` field; serde dispatches each
/// variant to its own struct, and an `Unknown` catch-all swallows
/// types we don't render so the caller doesn't have to special-case
/// them.
/// `#[serde(rename)]` keeps the JSON-LD `@type` values (`FlightReservation`,
/// ...) while letting the Rust variant names follow the
/// no-redundant-suffix style clippy prefers.
#[derive(Debug, Deserialize)]
#[serde(tag = "@type")]
enum Reservation {
    #[serde(rename = "FlightReservation")]
    Flight(FlightReservation),
    #[serde(rename = "TrainReservation")]
    Train(LineReservation),
    #[serde(rename = "BusReservation")]
    Bus(LineReservation),
    #[serde(rename = "BoatReservation")]
    Boat(LineReservation),
    #[serde(rename = "LodgingReservation")]
    Lodging(LodgingReservation),
    #[serde(rename = "EventReservation")]
    Event(EventReservation),
    #[serde(rename = "FoodEstablishmentReservation")]
    Food(FoodReservation),
    #[serde(rename = "RentalCarReservation")]
    RentalCar(RentalCarReservation),
    #[serde(other)]
    Unknown,
}

/// Identifier fields shared by every reservation. Pulled into its own
/// struct so each variant can `#[serde(flatten)]` them in.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ReservationId {
    #[serde(default)]
    reservation_number: Option<String>,
    #[serde(default)]
    reservation_id: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    /// `ReservationCancelled` and friends; see [`is_cancelled_status`].
    #[serde(default)]
    reservation_status: Option<String>,
}

impl ReservationId {
    /// The booking reference: the first of reservationNumber,
    /// reservationId and identifier that isn't blank.
    fn reference(&self) -> Option<&str> {
        [
            &self.reservation_number,
            &self.reservation_id,
            &self.identifier,
        ]
        .into_iter()
        .filter_map(|v| v.as_deref().map(str::trim))
        .find(|v| !v.is_empty())
    }

    fn is_cancelled(&self) -> bool {
        self.reservation_status
            .as_deref()
            .is_some_and(is_cancelled_status)
    }
}

/// Whether a schema.org `reservationStatus` says the booking is off.
///
/// The value may carry the vocabulary URL (`http://schema.org/Cancelled`
/// in older markup), and vendors write the bare `Cancelled` as often as
/// `ReservationCancelled`.
pub fn is_cancelled_status(status: &str) -> bool {
    let name = status
        .trim()
        .trim_start_matches("https://schema.org/")
        .trim_start_matches("http://schema.org/");
    ["ReservationCancelled", "Cancelled", "Canceled"]
        .iter()
        .any(|c| name.eq_ignore_ascii_case(c))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlightReservation {
    #[serde(flatten)]
    id: ReservationId,
    reservation_for: Flight,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Flight {
    #[serde(default)]
    flight_number: Option<String>,
    #[serde(default)]
    airline: Option<Airline>,
    #[serde(default)]
    departure_airport: Option<Place>,
    #[serde(default)]
    arrival_airport: Option<Place>,
    departure_time: DateTimeField,
    #[serde(default)]
    arrival_time: Option<DateTimeField>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Airline {
    #[serde(default)]
    iata_code: Option<String>,
    /// Exposed in fixtures (`Ryanair`) but not used in the summary
    /// line, which prefers the IATA code.
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
}

/// Train / bus / boat reservation. They share the same shape: a
/// "trip" with departure/arrival times and stations.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LineReservation {
    #[serde(flatten)]
    id: ReservationId,
    reservation_for: Trip,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Trip {
    #[serde(default)]
    train_number: Option<String>,
    #[serde(default)]
    bus_number: Option<String>,
    #[serde(default)]
    vehicle_name: Option<String>,
    /// Departure terminal. Schema.org spells it differently per
    /// transit mode; serde aliases give us a single field that
    /// accepts any of them.
    #[serde(
        default,
        alias = "departureStation",
        alias = "departureBusStop",
        alias = "departureBoatTerminal"
    )]
    departure_terminal: Option<Place>,
    #[serde(
        default,
        alias = "arrivalStation",
        alias = "arrivalBusStop",
        alias = "arrivalBoatTerminal"
    )]
    arrival_terminal: Option<Place>,
    departure_time: DateTimeField,
    #[serde(default)]
    arrival_time: Option<DateTimeField>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LodgingReservation {
    #[serde(flatten)]
    id: ReservationId,
    #[serde(default)]
    reservation_for: Option<Place>,
    /// Schema.org's `checkinTime` / `checkoutTime`. Many senders
    /// (Airbnb) use `checkinDate` / `checkoutDate` as date-only
    /// aliases; serde `alias` accepts either.
    #[serde(default, alias = "checkinDate")]
    checkin_time: Option<DateTimeField>,
    #[serde(default, alias = "checkoutDate")]
    checkout_time: Option<DateTimeField>,
}

/// Car hire. Schema.org models the pickup/dropoff as `pickupTime` /
/// `dropoffTime` with their own locations, and the vehicle itself
/// under `reservationFor`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RentalCarReservation {
    #[serde(flatten)]
    id: ReservationId,
    /// The vehicle. Rental mail quotes a model "or similar", so this
    /// is a class rather than a specific car.
    #[serde(default)]
    reservation_for: Option<Place>,
    #[serde(default)]
    pickup_location: Option<Place>,
    #[serde(default)]
    dropoff_location: Option<Place>,
    pickup_time: DateTimeField,
    #[serde(default)]
    dropoff_time: Option<DateTimeField>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventReservation {
    #[serde(flatten)]
    id: ReservationId,
    reservation_for: EventDetails,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventDetails {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    location: Option<EventLocation>,
    #[serde(default)]
    start_date: Option<DateTimeField>,
    #[serde(default)]
    door_time: Option<DateTimeField>,
    #[serde(default)]
    end_date: Option<DateTimeField>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventLocation {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    address: Option<Address>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FoodReservation {
    #[serde(flatten)]
    id: ReservationId,
    #[serde(default)]
    reservation_for: Option<Place>,
    start_time: DateTimeField,
    #[serde(default)]
    party_size: Option<PartySize>,
}

/// Generic schema.org `Place`-ish; used for airports, stations,
/// hotels, restaurants. We only ever read a few fields.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Place {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    iata_code: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    address: Option<Address>,
}

/// `partySize` is either a plain integer or a textual count (`"two"`,
/// `"4 people"`). Accept both.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PartySize {
    Number(u64),
    Text(String),
}

impl fmt::Display for PartySize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PartySize::Number(n) => write!(f, "{n}"),
            PartySize::Text(s) => write!(f, "{s}"),
        }
    }
}

/// `address` can be a bare string or a `PostalAddress` object.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Address {
    Text(String),
    Postal(PostalAddress),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostalAddress {
    #[serde(default)]
    street_address: Option<String>,
    #[serde(default)]
    address_locality: Option<String>,
    #[serde(default)]
    address_country: Option<String>,
}

impl Address {
    fn render(&self) -> Option<String> {
        match self {
            Address::Text(s) => Some(s.clone()),
            Address::Postal(p) => {
                let parts: Vec<&str> = [
                    p.street_address.as_deref(),
                    p.address_locality.as_deref(),
                    p.address_country.as_deref(),
                ]
                .into_iter()
                .flatten()
                .collect();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join(", "))
                }
            }
        }
    }
}

/// A date-time field that may arrive in one of several flavours:
///
/// - RFC 3339 with explicit offset (`2024-07-12T18:45:00+00:00`,
///   trailing `Z` is also OK)
/// - Naive ISO 8601 (`2024-07-12T18:45:00`), treated as floating
///   local time
/// - Date only (`2024-07-12`), rendered as an all-day component
/// - Tebi's `InstantLocalizable(instant YY-MM-DDTHH:MM:SS[.fff]Z,
///   timeZone=..., style=...)` wrapper; the year is two digits and
///   we treat it as `20YY` (Tebi appeared after the millennium and
///   there's no graceful way to disambiguate)
#[derive(Debug)]
enum DateTimeField {
    Zoned(DateTime<FixedOffset>),
    Floating(NaiveDateTime),
    /// Date without a time. Rendered as an all-day (DATE-valued)
    /// component; lodging reservations in particular often carry only
    /// `checkinDate` / `checkoutDate`.
    Date(NaiveDate),
}

impl<'de> Deserialize<'de> for DateTimeField {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        parse_date_time(&s).ok_or_else(|| {
            serde::de::Error::custom(format!("unrecognised reservation date-time: {s:?}"))
        })
    }
}

fn parse_date_time(raw: &str) -> Option<DateTimeField> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(DateTimeField::Zoned(dt));
    }
    if let Some(trimmed) = s.strip_suffix('Z')
        && let Ok(dt) = DateTime::parse_from_rfc3339(&format!("{trimmed}+00:00"))
    {
        return Some(DateTimeField::Zoned(dt));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S") {
        return Some(DateTimeField::Floating(dt));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M") {
        return Some(DateTimeField::Floating(dt));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return Some(DateTimeField::Floating(dt));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M") {
        return Some(DateTimeField::Floating(dt));
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(DateTimeField::Date(d));
    }
    parse_instant_localizable(s)
}

/// Recognise Tebi's `InstantLocalizable(instant YY-MM-DDTHH:MM:SS[.fff]Z,
/// timeZone=..., style=...)` and pull the inner instant out as a zoned
/// datetime in UTC.
fn parse_instant_localizable(s: &str) -> Option<DateTimeField> {
    let inner = s
        .strip_prefix("InstantLocalizable(instant ")?
        .split_once(',')
        .map(|(head, _)| head)?
        .trim();
    let zless = inner.strip_suffix('Z')?;
    let (date_part, time_part) = zless.split_once('T')?;
    let (year_str, rest) = date_part.split_once('-')?;
    if year_str.len() != 2 || !year_str.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let canonical = format!("20{year_str}-{rest}T{time_part}+00:00");
    DateTime::parse_from_rfc3339(&canonical)
        .ok()
        .map(DateTimeField::Zoned)
}

impl From<&DateTimeField> for DatePerhapsTime {
    fn from(p: &DateTimeField) -> Self {
        match p {
            DateTimeField::Zoned(dt) => dt.with_timezone(&Utc).into(),
            DateTimeField::Floating(dt) => (*dt).into(),
            DateTimeField::Date(d) => (*d).into(),
        }
    }
}

/// Deserialise a reservation document that may be either a single
/// JSON object or a top-level array, into a flat `Vec<Reservation>`.
///
/// Implemented by hand (rather than as an untagged enum) to avoid the
/// `large_enum_variant` lint that would fire on `One(Reservation) |
/// Many(Vec<Reservation>)`; `Reservation` is several hundred bytes
/// while `Vec` is 24, and boxing would just trade one indirection for
/// another with no real benefit.
fn deserialise_one_or_many(json: serde_json::Value) -> Result<Vec<Reservation>> {
    if json.is_array() {
        let rs: Vec<Reservation> = serde_json::from_value(json)
            .context("schema.org reservation array didn't match the expected shape")?;
        Ok(rs)
    } else {
        let r: Reservation = serde_json::from_value(json)
            .context("schema.org reservation JSON didn't match the expected shape")?;
        Ok(vec![r])
    }
}

/// Convert a parsed reservation document into zero or more VEVENT
/// calendar bodies. Each `Reservation` variant maps to at most one
/// event; unknown types and variants whose required fields are
/// missing are skipped.
pub fn convert(json: &serde_json::Value) -> Result<Vec<SingleEvent>> {
    let parsed = deserialise_one_or_many(json.clone())?;
    Ok(parsed.into_iter().filter_map(render).collect())
}

fn read_file(path: &Path) -> Result<Vec<Reservation>> {
    let body =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let json: serde_json::Value = serde_json::from_str(&body)
        .with_context(|| format!("parsing reservation JSON {}", path.display()))?;
    deserialise_one_or_many(json)
}

/// Parse a `.reservation.json` file from disk and convert.
pub fn convert_file(path: &Path) -> Result<Vec<SingleEvent>> {
    Ok(read_file(path)?.into_iter().filter_map(render).collect())
}

impl Reservation {
    /// Every date-time field this reservation carries, by its JSON
    /// path.
    fn date_times(&self) -> Vec<(&'static str, &DateTimeField)> {
        let fields: Vec<(&'static str, Option<&DateTimeField>)> = match self {
            Reservation::Flight(r) => vec![
                (
                    "reservationFor.departureTime",
                    Some(&r.reservation_for.departure_time),
                ),
                (
                    "reservationFor.arrivalTime",
                    r.reservation_for.arrival_time.as_ref(),
                ),
            ],
            Reservation::Train(r) | Reservation::Bus(r) | Reservation::Boat(r) => vec![
                (
                    "reservationFor.departureTime",
                    Some(&r.reservation_for.departure_time),
                ),
                (
                    "reservationFor.arrivalTime",
                    r.reservation_for.arrival_time.as_ref(),
                ),
            ],
            Reservation::Lodging(r) => vec![
                ("checkinTime", r.checkin_time.as_ref()),
                ("checkoutTime", r.checkout_time.as_ref()),
            ],
            Reservation::Event(r) => vec![
                (
                    "reservationFor.startDate",
                    r.reservation_for.start_date.as_ref(),
                ),
                (
                    "reservationFor.doorTime",
                    r.reservation_for.door_time.as_ref(),
                ),
                (
                    "reservationFor.endDate",
                    r.reservation_for.end_date.as_ref(),
                ),
            ],
            Reservation::Food(r) => vec![("startTime", Some(&r.start_time))],
            Reservation::RentalCar(r) => vec![
                ("pickupTime", Some(&r.pickup_time)),
                ("dropoffTime", r.dropoff_time.as_ref()),
            ],
            Reservation::Unknown => vec![],
        };
        fields
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect()
    }
}

fn floating_times(reservations: &[Reservation]) -> Vec<String> {
    let many = reservations.len() > 1;
    let mut out = Vec::new();
    for (i, reservation) in reservations.iter().enumerate() {
        for (name, value) in reservation.date_times() {
            if !matches!(value, DateTimeField::Floating(_)) {
                continue;
            }
            out.push(if many {
                format!("[{i}].{name}")
            } else {
                name.to_owned()
            });
        }
    }
    out
}

/// The JSON paths of the date-time fields in a `.reservation.json`
/// file that have no UTC offset. Whole dates are not date-times. In a
/// file of several reservations each path leads with its index.
pub fn floating_times_file(path: &Path) -> Result<Vec<String>> {
    Ok(floating_times(&read_file(path)?))
}

/// Render one reservation to a `SingleEvent`. Returns `None` for
/// `Unknown` types or for cases where the required date/time isn't
/// parseable.
fn render(r: Reservation) -> Option<SingleEvent> {
    let (prefix, summary, dtstart, dtend, location, id, leg) = match r {
        Reservation::Flight(f) => {
            let leg = flight_leg_code(&f.reservation_for);
            let summary = flight_summary(&f.reservation_for);
            let dep_label = airport_label(f.reservation_for.departure_airport.as_ref());
            (
                "flight",
                summary,
                f.reservation_for.departure_time,
                f.reservation_for.arrival_time,
                dep_label,
                f.id,
                leg,
            )
        }
        Reservation::Train(t) => line_event("Train", t),
        Reservation::Bus(b) => line_event("Bus", b),
        Reservation::Boat(b) => line_event("Sailing", b),
        Reservation::Lodging(l) => {
            let name = l
                .reservation_for
                .as_ref()
                .and_then(|p| p.name.clone())
                .unwrap_or_else(|| "Hotel".to_string());
            let location = l
                .reservation_for
                .as_ref()
                .and_then(|p| p.address.as_ref())
                .and_then(Address::render);
            let dtstart = l.checkin_time?;
            (
                "hotel",
                format!("Stay at {name}"),
                dtstart,
                l.checkout_time,
                location,
                l.id,
                None,
            )
        }
        Reservation::Event(e) => {
            let summary = e
                .reservation_for
                .name
                .clone()
                .unwrap_or_else(|| "Event".to_string());
            let dtstart = e
                .reservation_for
                .start_date
                .or(e.reservation_for.door_time)?;
            let location = event_location_string(e.reservation_for.location.as_ref());
            (
                "event",
                summary,
                dtstart,
                e.reservation_for.end_date,
                location,
                e.id,
                None,
            )
        }
        Reservation::Food(f) => {
            let name = f
                .reservation_for
                .as_ref()
                .and_then(|p| p.name.clone())
                .unwrap_or_else(|| "Restaurant".to_string());
            let summary = match f.party_size.as_ref() {
                Some(p) => format!("{name} ({p})"),
                None => name,
            };
            let location = f
                .reservation_for
                .as_ref()
                .and_then(|p| p.address.as_ref())
                .and_then(Address::render);
            (
                "restaurant",
                summary,
                f.start_time,
                None,
                location,
                f.id,
                None,
            )
        }
        Reservation::RentalCar(r) => {
            // Prefer the pickup branch's name for the summary: "Hire
            // car from Porto Airport" reads better on a calendar than
            // the vehicle class, which the description covers.
            let pickup = r
                .pickup_location
                .as_ref()
                .and_then(|p| p.name.clone())
                .unwrap_or_else(|| "rental".to_string());
            let location = r
                .pickup_location
                .as_ref()
                .and_then(|p| p.address.as_ref())
                .and_then(Address::render);
            let vehicle = r.reservation_for.as_ref().and_then(|p| p.name.clone());
            // One-way hires return the car somewhere else, which is
            // worth saying up front; same-location hires stay terse.
            let dropoff = r.dropoff_location.as_ref().and_then(|p| p.name.clone());
            let route = match dropoff {
                Some(d) if d != pickup => format!("{pickup} to {d}"),
                _ => pickup,
            };
            let summary = match vehicle {
                Some(v) => format!("Hire car ({v}) from {route}"),
                None => format!("Hire car from {route}"),
            };
            (
                "car",
                summary,
                r.pickup_time,
                r.dropoff_time,
                location,
                r.id,
                None,
            )
        }
        Reservation::Unknown => return None,
    };

    let uid = uid_for(prefix, &id, leg.as_deref(), &summary, &dtstart);
    // The event keeps its UID so it replaces the booked one. Not every
    // client shows STATUS, so the summary says it too.
    let cancelled = id.is_cancelled();
    let summary = if cancelled {
        format!("Cancelled: {summary}")
    } else {
        summary
    };
    // The booking reference is what a traveller reads out at check-in, so
    // flights show it. Other kinds are left out: a restaurant's
    // "reservation number" can be an internal UUID (Tebi).
    let description = (prefix == "flight")
        .then(|| id.reference())
        .flatten()
        .map(|code| format!("Confirmation: {code}"));
    let body = render_ics(
        &uid,
        &dtstart,
        dtend.as_ref(),
        &summary,
        location.as_deref(),
        cancelled,
        description.as_deref(),
    );
    Some(SingleEvent {
        uid,
        body,
        method: None,
        dtstamp: None,
    })
}

fn flight_summary(f: &Flight) -> String {
    let code = flight_leg_code(f).unwrap_or_default();
    let dep = airport_label(f.departure_airport.as_ref());
    let arr = airport_label(f.arrival_airport.as_ref());
    if code.is_empty() {
        format!(
            "Flight {} -> {}",
            dep.as_deref().unwrap_or("?"),
            arr.as_deref().unwrap_or("?")
        )
    } else {
        format!(
            "Flight {code}: {} -> {}",
            dep.as_deref().unwrap_or("?"),
            arr.as_deref().unwrap_or("?")
        )
    }
}

/// The airline + flight number pair (`KL1012`) used to keep the legs of
/// one booking apart in both the summary line and the calendar UID. All
/// four legs of a return trip share the booking reference, so without
/// this the UID would collapse and each leg's `.ics` file would clobber
/// the last one written.
/// The flight or train number that tells one leg of a booking from
/// the others, as it appears in the leg's calendar UID. None for
/// bookings that aren't journeys, and for legs without a number.
pub fn leg_number(value: &serde_json::Value) -> Option<String> {
    match serde_json::from_value(value.clone()).ok()? {
        Reservation::Flight(f) => f
            .reservation_for
            .flight_number
            .as_deref()
            .is_some_and(|n| !n.trim().is_empty())
            .then(|| flight_leg_code(&f.reservation_for))
            .flatten(),
        Reservation::Train(t) | Reservation::Bus(t) | Reservation::Boat(t) => t
            .reservation_for
            .train_number
            .or(t.reservation_for.bus_number)
            .or(t.reservation_for.vehicle_name)
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty()),
        _ => None,
    }
}

fn flight_leg_code(f: &Flight) -> Option<String> {
    let flight_no = f.flight_number.as_deref().unwrap_or("").trim();
    let airline_code = f
        .airline
        .as_ref()
        .and_then(|a| a.iata_code.as_deref())
        .unwrap_or("")
        .trim();
    let code = format!("{airline_code}{flight_no}");
    (!code.is_empty()).then_some(code)
}

fn line_event(
    kind: &str,
    r: LineReservation,
) -> (
    &'static str,
    String,
    DateTimeField,
    Option<DateTimeField>,
    Option<String>,
    ReservationId,
    Option<String>,
) {
    let prefix: &'static str = match kind {
        "Train" => "train",
        "Bus" => "bus",
        "Sailing" => "boat",
        _ => "trip",
    };
    let number = r
        .reservation_for
        .train_number
        .as_deref()
        .or(r.reservation_for.bus_number.as_deref())
        .or(r.reservation_for.vehicle_name.as_deref())
        .unwrap_or("");
    let dep_label = station_label(r.reservation_for.departure_terminal.as_ref());
    let arr_label = station_label(r.reservation_for.arrival_terminal.as_ref());
    let lead = if number.is_empty() {
        kind.to_string()
    } else {
        format!("{kind} {number}")
    };
    let summary = format!(
        "{lead}: {} -> {}",
        dep_label.as_deref().unwrap_or("?"),
        arr_label.as_deref().unwrap_or("?")
    );
    let leg = (!number.is_empty()).then(|| number.to_string());
    (
        prefix,
        summary,
        r.reservation_for.departure_time,
        r.reservation_for.arrival_time,
        dep_label,
        r.id,
        leg,
    )
}

fn airport_label(place: Option<&Place>) -> Option<String> {
    let place = place?;
    let code = place.iata_code.as_deref().or(place.identifier.as_deref());
    // Drop the name if it matches the code: some senders repeat the
    // code as the name, which would read "HNL (HNL)".
    let name = place
        .name
        .as_deref()
        .filter(|n| code.is_none_or(|c| !n.trim().eq_ignore_ascii_case(c)));
    match (code, name) {
        (Some(c), Some(n)) => Some(format!("{c} ({n})")),
        (Some(c), None) => Some(c.to_string()),
        (None, Some(n)) => Some(n.to_string()),
        (None, None) => None,
    }
}

fn station_label(place: Option<&Place>) -> Option<String> {
    let place = place?;
    place.name.clone().or_else(|| place.identifier.clone())
}

fn event_location_string(loc: Option<&EventLocation>) -> Option<String> {
    let loc = loc?;
    let venue = loc.name.clone();
    let addr = loc.address.as_ref().and_then(Address::render);
    match (venue, addr) {
        (Some(v), Some(a)) => Some(format!("{v}, {a}")),
        (Some(v), None) => Some(v),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn uid_for(
    prefix: &str,
    id: &ReservationId,
    leg: Option<&str>,
    summary: &str,
    dtstart: &DateTimeField,
) -> String {
    if let Some(value) = id.reference() {
        // Legs of one booking (a return flight, a multi-hop train) all
        // share the reservation reference; append the flight number,
        // train number, ... so each leg gets its own UID and doesn't
        // overwrite its sibling on disk.
        return match leg {
            Some(l) => format!("{prefix}-{value}-{l}@mailsift"),
            None => format!("{prefix}-{value}@mailsift"),
        };
    }
    // Fallback: stable hash of the rendered summary and dtstart. The
    // typed model has already discarded fields we don't read, so we
    // can't hash the source JSON faithfully; summary + start is
    // distinctive enough for dedup within a feed.
    let mut hasher = Sha256::new();
    hasher.update(summary.as_bytes());
    match dtstart {
        DateTimeField::Zoned(dt) => hasher.update(dt.to_rfc3339().as_bytes()),
        DateTimeField::Floating(dt) => hasher.update(dt.to_string().as_bytes()),
        DateTimeField::Date(d) => hasher.update(d.to_string().as_bytes()),
    }
    let digest = hasher.finalize();
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}@mailsift")
}

fn render_ics(
    uid: &str,
    dtstart: &DateTimeField,
    dtend: Option<&DateTimeField>,
    summary: &str,
    location: Option<&str>,
    cancelled: bool,
    description: Option<&str>,
) -> String {
    let mut event = Event::new();
    if cancelled {
        event.status(EventStatus::Cancelled);
    }
    let start: DatePerhapsTime = dtstart.into();
    event
        .uid(uid)
        .timestamp(Utc::now())
        .starts(start)
        .summary(summary);
    if let Some(end) = dtend {
        let end: DatePerhapsTime = end.into();
        event.ends(end);
    }
    if let Some(loc) = location {
        event.location(loc);
    }
    if let Some(text) = description {
        event.description(text);
    }
    let mut calendar = Calendar::new();
    calendar.push(event.done());
    calendar.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn first(events: Vec<SingleEvent>) -> SingleEvent {
        assert_eq!(events.len(), 1, "expected exactly one event");
        events.into_iter().next().unwrap()
    }

    #[test]
    fn flight_basic() {
        let v = json!({
            "@type": "FlightReservation",
            "reservationNumber": "ABCDEFG",
            "reservationFor": {
                "@type": "Flight",
                "flightNumber": "1234",
                "airline": {"iataCode": "FR", "name": "Ryanair"},
                "departureAirport": {"iataCode": "DUB", "name": "Dublin"},
                "arrivalAirport": {"iataCode": "BCN", "name": "Barcelona"},
                "departureTime": "2026-07-20T18:00:00+00:00",
                "arrivalTime": "2026-07-20T22:00:00+02:00"
            }
        });
        let ev = first(convert(&v).unwrap());
        assert_eq!(ev.uid, "flight-ABCDEFG-FR1234@mailsift");
        assert!(
            ev.body
                .contains("SUMMARY:Flight FR1234: DUB (Dublin) -> BCN (Barcelona)")
        );
        assert!(ev.body.contains("DTSTART:20260720T180000Z"));
        assert!(ev.body.contains("DTEND:20260720T200000Z"));
    }

    #[test]
    fn lodging_floating_times() {
        let v = json!({
            "@type": "LodgingReservation",
            "reservationNumber": "9999999999",
            "checkinTime": "2024-12-27T15:00:00",
            "checkoutTime": "2024-12-30T11:00:00",
            "reservationFor": {
                "name": "Ruby Lotti Hotel Hamburg",
                "address": "1-3 Düsternstraße, Hamburg Neustadt, 20355 Hamburg, Germany"
            }
        });
        let ev = first(convert(&v).unwrap());
        assert_eq!(ev.uid, "hotel-9999999999@mailsift");
        assert!(ev.body.contains("DTSTART:20241227T150000"));
        assert!(ev.body.contains("DTEND:20241230T110000"));
        assert!(ev.body.contains("LOCATION:1-3 Düsternstraße"));
        assert!(ev.body.contains("SUMMARY:Stay at Ruby Lotti Hotel Hamburg"));
    }

    #[test]
    fn cancelled_lodging_keeps_its_uid_and_is_marked_cancelled() {
        let v = json!({
            "@type": "LodgingReservation",
            "reservationNumber": "9999999999",
            "reservationStatus": "https://schema.org/ReservationCancelled",
            "checkinTime": "2024-12-27",
            "checkoutTime": "2024-12-30",
            "reservationFor": {"name": "Example Hotel"}
        });
        let ev = first(convert(&v).unwrap());
        assert_eq!(ev.uid, "hotel-9999999999@mailsift");
        let lines: Vec<&str> = ev.body.lines().collect();
        assert!(lines.contains(&"STATUS:CANCELLED"));
        assert!(lines.contains(&"SUMMARY:Cancelled: Stay at Example Hotel"));
    }

    #[test]
    fn confirmed_reservation_has_no_status() {
        let v = json!({
            "@type": "LodgingReservation",
            "reservationNumber": "9999999999",
            "reservationStatus": "ReservationConfirmed",
            "checkinTime": "2024-12-27",
            "reservationFor": {"name": "Example Hotel"}
        });
        let ev = first(convert(&v).unwrap());
        assert!(!ev.body.contains("STATUS:"));
        assert!(ev.body.contains("SUMMARY:Stay at Example Hotel"));
    }

    #[test]
    fn cancelled_status_spellings() {
        for status in [
            "ReservationCancelled",
            "http://schema.org/Cancelled",
            "https://schema.org/ReservationCancelled",
            "canceled",
        ] {
            assert!(is_cancelled_status(status), "{status}");
        }
        for status in ["ReservationConfirmed", "ReservationPending", ""] {
            assert!(!is_cancelled_status(status), "{status}");
        }
    }

    #[test]
    fn unknown_type_returns_empty() {
        let v = json!({"@type": "EmailMessage"});
        assert!(convert(&v).unwrap().is_empty());
    }

    #[test]
    fn tebi_instant_localizable_food_reservation() {
        // Tebi serialises `startTime` as the debug repr of an
        // `InstantLocalizable` rather than as an ISO 8601 string. Our
        // parser should peel the inner instant out and treat the
        // (two-digit) year as 20YY.
        let v = json!({
            "@type": "FoodEstablishmentReservation",
            "reservationNumber": "063e9d6f-0371-4e65-89f0-10c69f9740bf",
            "startTime": "InstantLocalizable(instant 26-03-12T18:00:00Z, timeZone=Europe/Amsterdam, style=ShortDateTime)",
            "partySize": 2,
            "reservationFor": {
                "@type": "FoodEstablishment",
                "name": "BROEI"
            }
        });
        let ev = first(convert(&v).unwrap());
        assert_eq!(
            ev.uid,
            "restaurant-063e9d6f-0371-4e65-89f0-10c69f9740bf@mailsift"
        );
        assert_eq!(
            strip_dtstamp(&ev.body),
            "BEGIN:VCALENDAR\r\n\
             VERSION:2.0\r\n\
             PRODID:ICALENDAR-RS\r\n\
             CALSCALE:GREGORIAN\r\n\
             BEGIN:VEVENT\r\n\
             DTSTART:20260312T180000Z\r\n\
             SUMMARY:BROEI (2)\r\n\
             UID:restaurant-063e9d6f-0371-4e65-89f0-10c69f9740bf@mailsift\r\n\
             END:VEVENT\r\n\
             END:VCALENDAR\r\n",
        );
    }

    #[test]
    fn top_level_array_produces_multiple_events() {
        let v = json!([
            {
                "@type": "FlightReservation",
                "reservationNumber": "AAA",
                "reservationFor": {
                    "flightNumber": "100",
                    "airline": {"iataCode": "BA"},
                    "departureAirport": {"iataCode": "LHR"},
                    "arrivalAirport": {"iataCode": "JFK"},
                    "departureTime": "2026-01-01T10:00:00Z"
                }
            },
            {
                "@type": "FlightReservation",
                "reservationNumber": "BBB",
                "reservationFor": {
                    "flightNumber": "200",
                    "airline": {"iataCode": "BA"},
                    "departureAirport": {"iataCode": "JFK"},
                    "arrivalAirport": {"iataCode": "LHR"},
                    "departureTime": "2026-01-08T22:00:00Z"
                }
            }
        ]);
        let events = convert(&v).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].uid, "flight-AAA-BA100@mailsift");
        assert_eq!(events[1].uid, "flight-BBB-BA200@mailsift");
    }

    /// A four-leg return itinerary: outbound LHR-AMS-TRD, return
    /// TRD-AMS-LHR. All four legs share the booking reference, so the
    /// UID has to include the flight number for each leg to end up in
    /// its own `.ics` file.
    #[test]
    fn multi_leg_itinerary_gets_a_uid_per_leg() {
        let v = json!([
            {
                "@type": "FlightReservation",
                "reservationNumber": "Y9ZO6Z",
                "reservationFor": {
                    "flightNumber": "1012",
                    "airline": {"iataCode": "KL"},
                    "departureAirport": {"iataCode": "LHR"},
                    "arrivalAirport": {"iataCode": "AMS"},
                    "departureTime": "2026-09-21T17:10:00"
                }
            },
            {
                "@type": "FlightReservation",
                "reservationNumber": "Y9ZO6Z",
                "reservationFor": {
                    "flightNumber": "1155",
                    "airline": {"iataCode": "KL"},
                    "departureAirport": {"iataCode": "AMS"},
                    "arrivalAirport": {"iataCode": "TRD"},
                    "departureTime": "2026-09-21T20:40:00"
                }
            },
            {
                "@type": "FlightReservation",
                "reservationNumber": "Y9ZO6Z",
                "reservationFor": {
                    "flightNumber": "1154",
                    "airline": {"iataCode": "KL"},
                    "departureAirport": {"iataCode": "TRD"},
                    "arrivalAirport": {"iataCode": "AMS"},
                    "departureTime": "2026-09-28T17:10:00"
                }
            },
            {
                "@type": "FlightReservation",
                "reservationNumber": "Y9ZO6Z",
                "reservationFor": {
                    "flightNumber": "1017",
                    "airline": {"iataCode": "KL"},
                    "departureAirport": {"iataCode": "AMS"},
                    "arrivalAirport": {"iataCode": "LHR"},
                    "departureTime": "2026-09-28T20:40:00"
                }
            }
        ]);
        let uids: Vec<String> = convert(&v).unwrap().into_iter().map(|e| e.uid).collect();
        assert_eq!(
            uids,
            vec![
                "flight-Y9ZO6Z-KL1012@mailsift",
                "flight-Y9ZO6Z-KL1155@mailsift",
                "flight-Y9ZO6Z-KL1154@mailsift",
                "flight-Y9ZO6Z-KL1017@mailsift",
            ]
        );
    }

    /// Without a flight number the UID stays at the bare reference.
    /// Some extractors (the older KLM ticket mail) don't carry a
    /// flight number per leg; falling back to the reference-only UID
    /// keeps them at the current behaviour rather than inventing a
    /// discriminator from thin air.
    #[test]
    fn flight_without_number_keeps_bare_uid() {
        let v = json!({
            "@type": "FlightReservation",
            "reservationNumber": "AAA",
            "reservationFor": {
                "departureAirport": {"iataCode": "LHR"},
                "arrivalAirport": {"iataCode": "AMS"},
                "departureTime": "2026-01-01T10:00:00Z"
            }
        });
        let ev = first(convert(&v).unwrap());
        assert_eq!(ev.uid, "flight-AAA@mailsift");
    }

    #[test]
    fn party_size_as_text() {
        let v = json!({
            "@type": "FoodEstablishmentReservation",
            "reservationNumber": "x",
            "startTime": "2026-01-01T19:00:00Z",
            "partySize": "four",
            "reservationFor": {"name": "Diner"}
        });
        let ev = first(convert(&v).unwrap());
        assert!(ev.body.contains("SUMMARY:Diner (four)"));
    }

    /// Drop the wall-clock `DTSTAMP:` line so the rendered ICS body
    /// can be compared with `assert_eq!`.
    fn strip_dtstamp(body: &str) -> String {
        body.lines()
            .filter(|l| !l.starts_with("DTSTAMP:"))
            .collect::<Vec<_>>()
            .join("\r\n")
            + "\r\n"
    }

    #[test]
    fn lodging_with_date_only_checkin_is_converted() {
        // Airbnb-style `checkinDate` / `checkoutDate` are date-only.
        // A reservation carrying them must still produce an event.
        let json = serde_json::json!({
            "@type": "LodgingReservation",
            "reservationNumber": "HMABCD",
            "reservationFor": {"@type": "LodgingBusiness", "name": "Some Hotel"},
            "checkinDate": "2026-07-12",
            "checkoutDate": "2026-07-15"
        });
        let events = convert(&json).expect("convert should succeed");
        assert_eq!(events.len(), 1);
        // Date-only input must render as an all-day (DATE-valued)
        // component, not a midnight timestamp.
        assert!(
            events[0].body.contains("DTSTART;VALUE=DATE:20260712"),
            "got: {}",
            events[0].body
        );
        assert!(
            events[0].body.contains("DTEND;VALUE=DATE:20260715"),
            "got: {}",
            events[0].body
        );
    }

    fn floating_in(json: serde_json::Value) -> Vec<String> {
        floating_times(&deserialise_one_or_many(json).unwrap())
    }

    #[test]
    fn floating_times_names_date_times_without_an_offset() {
        assert_eq!(
            floating_in(serde_json::json!({
                "@type": "LodgingReservation",
                "modifiedTime": "2026-06-01T09:00:00",
                "checkinTime": "2026-07-12T15:00:00",
                "checkoutDate": "2026-07-14",
            })),
            vec!["checkinTime"]
        );
        assert_eq!(
            floating_in(serde_json::json!({
                "@type": "EventReservation",
                "reservationFor": {
                    "name": "Concert",
                    "startDate": "2026-07-12T20:00:00+02:00",
                    "doorTime": "2026-07-12 19:00",
                    "endDate": "2026-07-12T23:00",
                },
            })),
            vec!["reservationFor.doorTime", "reservationFor.endDate"]
        );
    }

    #[test]
    fn floating_times_indexes_the_reservations_of_an_array() {
        let flight = |departure: &str, arrival: &str| {
            serde_json::json!({
                "@type": "FlightReservation",
                "reservationFor": {"departureTime": departure, "arrivalTime": arrival},
            })
        };
        assert_eq!(
            floating_in(serde_json::json!([
                flight("2026-07-12T18:45:00Z", "2026-07-12T21:00:00+02:00"),
                flight("2026-07-19T18:45:00", "2026-07-19T21:00:00"),
            ])),
            vec![
                "[1].reservationFor.departureTime",
                "[1].reservationFor.arrivalTime"
            ]
        );
    }

    #[test]
    fn parse_date_time_accepts_date_only() {
        assert!(parse_date_time("2026-07-12").is_some());
    }

    #[test]
    fn parse_date_time_accepts_space_separator() {
        let parsed =
            parse_date_time("2025-08-28 12:00:00").expect("space-separated timestamp parses");
        match parsed {
            DateTimeField::Floating(dt) => {
                assert_eq!(dt.to_string(), "2025-08-28 12:00:00");
            }
            other => panic!("expected Floating, got {other:?}"),
        }
        assert!(parse_date_time("2025-08-28 12:00").is_some());
    }

    #[test]
    fn rental_car_reservation_renders_pickup_to_dropoff() {
        let v = serde_json::json!({
            "@type": "RentalCarReservation",
            "reservationNumber": "H2050421475",
            "pickupTime": "2017-03-10T18:00:00",
            "dropoffTime": "2017-03-19T18:00:00",
            "reservationFor": {"name": "Kia Picanto or similar"},
            "pickupLocation": {
                "name": "Grand Cayman, Georgetown - Cayman Airport",
                "address": "250 Owens Robert Drive, Grand Cayman"
            }
        });
        let ev = first(convert(&v).unwrap());
        assert_eq!(ev.uid, "car-H2050421475@mailsift");
        assert!(ev.body.contains("DTSTART:20170310T180000"));
        assert!(ev.body.contains("DTEND:20170319T180000"));
        assert!(ev.body.contains("LOCATION:250 Owens Robert Drive"));
        assert!(
            ev.body
                .contains("SUMMARY:Hire car (Kia Picanto or similar) from Grand Cayman"),
            "got: {}",
            ev.body
        );
    }

    #[test]
    fn rental_car_one_way_names_both_ends() {
        let v = serde_json::json!({
            "@type": "RentalCarReservation",
            "reservationNumber": "ONEWAY1",
            "pickupTime": "2026-08-09T12:00:00",
            "pickupLocation": {"name": "Porto"},
            "dropoffLocation": {"name": "Lisbon"}
        });
        let ev = first(convert(&v).unwrap());
        assert!(
            ev.body.contains("SUMMARY:Hire car from Porto to Lisbon"),
            "got: {}",
            ev.body
        );
    }

    #[test]
    fn rental_car_same_location_is_not_repeated() {
        // Round trips list the same branch twice; saying "Porto to
        // Porto" would be noise.
        let v = serde_json::json!({
            "@type": "RentalCarReservation",
            "reservationNumber": "ROUND1",
            "pickupTime": "2026-08-09T12:00:00",
            "pickupLocation": {"name": "Porto"},
            "dropoffLocation": {"name": "Porto"}
        });
        let ev = first(convert(&v).unwrap());
        assert!(
            ev.body.contains("SUMMARY:Hire car from Porto\r\n"),
            "got: {}",
            ev.body
        );
    }

    #[test]
    fn airport_label_drops_a_name_that_matches_the_code() {
        let label = |v: serde_json::Value| airport_label(Some(&serde_json::from_value(v).unwrap()));
        assert_eq!(
            label(json!({"iataCode": "HNL", "name": "HNL"})).as_deref(),
            Some("HNL")
        );
        assert_eq!(
            label(json!({"iataCode": "LAX", "name": "lax "})).as_deref(),
            Some("LAX")
        );
        assert_eq!(
            label(json!({"iataCode": "DUB", "name": "Dublin"})).as_deref(),
            Some("DUB (Dublin)")
        );
        assert_eq!(label(json!({"name": "Dublin"})).as_deref(), Some("Dublin"));
    }

    fn flight_with(id: serde_json::Value) -> serde_json::Value {
        let mut v = json!({
            "@type": "FlightReservation",
            "reservationFor": {
                "@type": "Flight",
                "flightNumber": "1",
                "airline": {"iataCode": "XA"},
                "departureAirport": {"iataCode": "LAX"},
                "arrivalAirport": {"iataCode": "JFK"},
                "departureTime": "2026-07-20T08:00:00-07:00"
            }
        });
        for (k, val) in id.as_object().unwrap() {
            v[k] = val.clone();
        }
        v
    }

    #[test]
    fn a_flight_shows_its_booking_reference() {
        let ev = first(convert(&flight_with(json!({"reservationNumber": "ABC123"}))).unwrap());
        assert!(
            ev.body.contains("DESCRIPTION:Confirmation: ABC123\r\n"),
            "{}",
            ev.body
        );
    }

    #[test]
    fn a_blank_reservation_number_falls_through_to_the_id() {
        let v = flight_with(json!({"reservationNumber": " ", "reservationId": "XYZ789"}));
        let ev = first(convert(&v).unwrap());
        assert_eq!(ev.uid, "flight-XYZ789-XA1@mailsift");
        assert!(
            ev.body.contains("DESCRIPTION:Confirmation: XYZ789"),
            "{}",
            ev.body
        );
    }

    #[test]
    fn a_flight_without_a_reference_has_no_description() {
        let ev = first(convert(&flight_with(json!({}))).unwrap());
        assert!(!ev.body.contains("DESCRIPTION"), "{}", ev.body);
    }
}
