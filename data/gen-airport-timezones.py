"""Regenerate airport-timezones.tsv: IATA code to IANA time zone.

    uv run --with airportsdata python data/gen-airport-timezones.py > data/airport-timezones.tsv

Source: the airportsdata package (MIT licence), https://github.com/mborsetti/airportsdata
"""

import importlib.metadata

import airportsdata

# Where airportsdata lags the tz database: zones split off since.
OVERRIDES = {
    "CJS": "America/Ciudad_Juarez",  # tzdata 2022g
    "GXQ": "America/Coyhaique",  # tzdata 2025b
    "BBA": "America/Coyhaique",
    "CUU": "America/Chihuahua",  # tzdata 2022g: Chihuahua city back on Central time
}

airports = airportsdata.load("IATA")
print(f"# IATA airport code to IANA time zone, from airportsdata {importlib.metadata.version('airportsdata')} (MIT).")
print("# Regenerate with data/gen-airport-timezones.py.")
for code in sorted(airports):
    tz = OVERRIDES.get(code, airports[code]["tz"])
    if tz:
        print(f"{code}\t{tz}")
