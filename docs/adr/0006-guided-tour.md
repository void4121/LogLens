# 0006: The guided tour runs in its own workspace

## Decision

The tour opens the normal page at `/tour`. There, every request goes to `/tour/api`, which has the same routes as `/api` but its own `App` state in a temporary folder. The page fills it with made-up cases through those routes. Ending the tour, or starting a new one, deletes the folder.

## Why

- **Real cases are safe.** The tour lets people click, type, merge and delete. No code has to remember not to save, because the tour's requests cannot reach the real folders.
- **The tour shows the real program.** Screens are not copied or faked, so a changed tab changes in the tour too.
- **It needs a full case.** Most tabs have nothing to show in an empty one.

## What follows

- Page code must build addresses from `API_ROOT`, never from `/api` directly.
- API keys, folder choices and lookups are refused under `/tour`, because anything entered there would be lost or would leave the computer.
- Browser settings made in the tour are kept apart, except for the theme, page width and background.
- There is one tour workspace per running program. Starting a second tour in another tab replaces the first.
- A step whose part of the page is missing shows without a highlight. `tests/tour.test.js` finds most of these.
