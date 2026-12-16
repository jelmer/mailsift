//! IATA airport code to IANA time zone, from `data/airport-timezones.tsv`.

use jiff::tz::TimeZone;

const TABLE: &str = include_str!("../data/airport-timezones.tsv");

/// The time zone of the airport with this IATA code, if it is known.
///
/// The zone's rules come from the system's time zone database, so they
/// stay as current as the system's tzdata package.
pub fn time_zone(iata: &str) -> Option<TimeZone> {
    let iata = iata.trim();
    let (_, zone) = TABLE
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(code, _)| code.eq_ignore_ascii_case(iata))?;
    TimeZone::get(zone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_zone_in_the_table_is_known() {
        for line in TABLE.lines().filter(|line| !line.starts_with('#')) {
            let (code, zone) = line.split_once('\t').expect("code<TAB>zone");
            assert!(TimeZone::get(zone).is_ok(), "{code}: unknown zone {zone}");
        }
    }

    #[test]
    fn looks_up_by_code_in_any_case() {
        let name = |code| time_zone(code).and_then(|tz| tz.iana_name().map(str::to_owned));
        assert_eq!(name("HNL").as_deref(), Some("Pacific/Honolulu"));
        assert_eq!(name(" lax ").as_deref(), Some("America/Los_Angeles"));
        assert_eq!(name("ZZZ"), None);
    }
}
