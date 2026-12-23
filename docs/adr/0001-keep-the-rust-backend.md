# 0001 - Keep the Rust backend

Date: 2026-12-23 · Status: accepted

## Context
A full rewrite in Python and React was considered. The slow parts of LogLens were its log storage and its single-file
interface, not Rust. The backend is tested, and it builds into one Windows program that needs no installer.

## Decision
Keep Rust and Axum. Improve the log storage and the interface in steps, with a working program after each. The first plan
for both (0002, 0003) was replaced by 0005.
The Windows program and a later Docker image are built from the same code.

## Consequences
- Existing cases, packages and reports keep working throughout.
- Contributors who want to add a parser need Rust. There is no Python plugin system.
- Windows-only features (EVTX import, API key encryption, the folder picker) need replacements before the Docker image.
- Logins must exist before LogLens listens on anything but `127.0.0.1`.
