# 0003 - Move the interface to React, one screen at a time

Date: 2026-12-23 · Status: replaced by [0005](./0005-one-log-view.md)

## Context
The interface is one large HTML file without types or components, which makes changes slow and risky. Replacing all of it
at once would leave a long period without a usable program.

## Decision
- New screens live in `web/`: React, Vite, strict TypeScript and Tailwind 4. The log view is first, at `/next`.
- The current interface stays the default. A screen moves over when it does everything the old one does.
- `web/dist` is committed and embedded in the program, with fixed file names, so building LogLens needs only Rust.
- Nothing is loaded from the internet at run time.

## Consequences
- Every change in `web/src` must include a rebuilt `web/dist`.
- Two interfaces exist for a while. They share addresses, themes and the time setting so that moving between them is easy.
