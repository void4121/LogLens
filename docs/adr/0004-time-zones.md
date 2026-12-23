# 0004 - Label how each event's time zone is known

Date: 2026-12-23 · Status: accepted

## Context
Every time without a zone was read as UTC, without saying so. Google's Admin console exports use the time zone of the
browser that made them, so those events could land hours away from CrowdStrike and Purview events of the same incident.
Nothing on screen or in the report showed it.

## Decision
- An event's time zone comes from the first of these that applies:
  1. the time itself, including Unix and Windows file times
  2. the column name, such as `Date (UTC)`
  3. the vendor's documentation (`src/sources.rs`, with links)
  4. another time column in the same file that states its zone, when every row differs by a whole time zone offset
  5. a time zone column
  6. the analyst's choice
- Otherwise the zone is unknown. The time is stored as if it were UTC, because events must sort somewhere.
- The outcome is saved as the field `LogLens time zone`. Unless the log settled the zone, `LogLens time as logged` keeps the
  original wall clock time, so the zone can be set or changed later without importing again.
- These are ordinary event fields rather than new event properties. Filters, columns, exports and older versions of
  LogLens then handle them without changes.
- Abbreviations that mean different zones in different countries, such as IST and BST, are not guessed.
- Setting a zone also moves timeline entries that still have the event's old time. Entries whose time was edited stay.

## Consequences
- Imports from Google and Check Point often warn until the analyst sets a zone. That is intended.
- Events imported by older versions are read again when their zones are listed. They are labelled only once a zone is set.
- The Timeline tab, the report preview and Word reports mark timeline entries whose event has no confirmed time zone, or
  whose logs are gone. That is looked up from the logs each time, so setting a zone clears the mark everywhere.
