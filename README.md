# Mount Temple Golf Club app

The members' app (Welcome, Results, Forecast, Course, Social) and its results server, as one Cloudflare Worker.

- `public/` is the app. It's a single page with its icons, install manifest and offline support.
- `src/worker.js` is the results server, which answers `/api/*` and talks to Master Scoreboard.
- `src/teams.js` holds the Winter League teams of three. Edit this when teams change.
- Live address: https://mounttemplegolf.app (bought through Cloudflare, 24 Dec 2026). The old https://app.mounttemplegolf.workers.dev and www.mounttemplegolf.app redirect to it.

## Interclub live matches
Admins open **☰ → Admin area**, log in with the admin code, set up a match (opposing club, competition, date, and our line-up for the home games and the away games, which are played at the same time and count to one score; singles, fourball or foursomes) and score it hole by hole. While a leg is live, the scoreboard shows at the top of the Welcome page and refreshes every 30 seconds. Results are kept under **Results → Interclub**.
- Matches are stored in the Cloudflare D1 database `mounttemple` (binding `DB`, table `ties`).
- Opposition player names are never stored. Only the opposing club's name is kept.
- The admin code is the Cloudflare secret `CAPTAIN_CODE`. Change it in the dashboard (app → Settings → Variables and Secrets) to lock out old codes.

## Notifications
Members turn them on in **Settings → Notifications** and choose what they hear about: new results, Winter League changes (Men's), interclub live scores and club notices. On iPhone the app must be added to the Home Screen first (iOS 16.4 or later); the app shows a short "Add to Home Screen" guide and a banner for that.
- Standard Web Push (VAPID, RFC 8291/8292), sent by the Worker itself. No paid service. Code: `src/push.js`.
- Subscriptions are stored in D1 (`push_subs`), with what each device chose and its section. Devices the push service reports as gone are removed.
- **Automatic messages:** every 15 minutes (7am to 10pm Irish time) the Worker checks Master Scoreboard for newly published competition results (sent to the right section), Winter League changes and the "69R" Qualifier. An interclub message goes out when a match starts, a game finishes and at full time.
- **Club notices:** sent from the Admin area ("Send a club notice"), which also shows how many devices are signed up.
- Keys: `VAPID_PUBLIC_KEY` is in `wrangler.jsonc` (public). The private half is the Cloudflare secret `VAPID_PRIVATE_JWK`. If it's ever replaced, every member has to turn notifications on again.
- Sending is split into batches of 10 (through the `SELF` service binding) to stay inside Cloudflare's free plan limits; this covers about 450 devices per message.

## Deploying
Cloudflare builds and deploys automatically on every push to `main` (Workers Builds, connected to this repository). To deploy by hand, run `npm install`, then `npx wrangler deploy`.

The Master Scoreboard key is a Cloudflare **secret** named `MSB_SECRET_KEY`. It is set in the dashboard (Workers & Pages → app → Settings → Variables and Secrets) and is never stored in this repository.

---

## Results server

A small Cloudflare Worker that fetches results from the Master Scoreboard API for the Mount Temple Golf Club app. It enforces every rule in HandicapMaster's API guide (v14, 27 Nov 2025), so the app can't break them by accident.

## Rules from the API guide, and how this server follows them

| Rule (guide section) | How it's handled |
|---|---|
| Sign every call with a JWT: HS256, aud "msb-api", iss = Club Web ID, iat = now, signed with the Secret Key, sent as `Authorization: Bearer` (3) | `makeToken()` builds the token. The test checks the signature independently. |
| Regenerate the token at least every 30 seconds to avoid timeouts (HandicapMaster support, 22 Dec 2026) | `getToken()` never uses a token more than 20 seconds old. A refused call (401/403) is retried once with a brand-new token. Both are tested. |
| Send a `User-Agent` header naming the app or club on every request (3, change log v9 and v12) | Every call sends `User-Agent: Mount Temple Golf Club App`. |
| Don't show WHS Handicap Indexes on any screen unless the player is logged in with their own login and password (1) | The app has no member login, so every `handicap` field is removed before data reaches the app. |
| Handicap List and Handicap Record have restricted licences (5, 7) | `handicap_list`, `player_hcap_record`, `player_play_record` and `player_scores` are refused (403) until member logins exist. |
| `licenceRestrictions` text is "not for publication" (5, 7) | Removed from every response. |
| Show a plus index as "+2.1", never "-2.1" (1, 4) | No handicaps are shown today. `displayHandicap()` is ready for when logins exist. |
| Show the "Mandatory Notice" above a handicap list, and below a handicap record (1, 5, 7) | Not applicable while those APIs are blocked. It must be added when they're switched on. |
| The club controls who can see its data, at an appropriate level (Web Site Integration guide 2.2) | Optional `APP_ACCESS_CODE` lets only members with the club code load results. The committee decides. |
| "HandicapMaster" and "Master Scoreboard" are registered trademarks (Web Site Integration guide 2.3) | The app credits "Results from Master Scoreboard" in text only, without their logos. |

Also removed, for privacy: `nationalId` (the Golf Ireland member number).

Only the endpoints listed in `ALLOWED` are passed through, and only with their documented parameters, which are checked for format. Answers are reused for 2 minutes (live leader boards), 5 minutes (Winter League), 15 minutes (other results) or 1 hour (fixtures), so Master Scoreboard isn't called on every app visit. If Master Scoreboard is down, the last good copy is served, marked `stale`.

## Winter League
`GET /api/winter_league` builds the league in one call. It reads the two Master Scoreboard "Series & Eclectics" best-of series, **Winter League Front 9 2026** and **Winter League Back 9 2026** (each player's best 4 scores), and combines them with the club's teams of three from `src/teams.js`. Players are linked by HandicapMaster playerId, because names are spelled differently between systems. Players with cards but no team come back in `free`. For a new season, change the series names with the settings `WL_FRONT` and `WL_BACK`, or edit `WL_FRONT` and `WL_BACK` in `worker.js`, and update the teams in `src/teams.js`.

## App address
`GET /api/<endpoint>?<parameters>`. For example:
- `/api/competitions_closed_list?Gender=M&Count=10` lists recent men's competitions
- `/api/competition_closed_result?Comp_ID=195&ReportID=66` gets a result report
- `/api/competitions_leaderboard_list` lists live leader boards
- `/api/fixture_list` gets upcoming fixtures

Each answer looks like `{ source, endpoint, fetchedAt, data }`. The app should show `data.declareDate` (or `lastUpdated`) as "Last updated", and show any `message` field, such as "Results are subject to confirmation by Competition Committee".

## Setting up (once the Secret Key arrives)
1. Create a free Cloudflare account using the club's shared email.
2. In this folder, run `npx wrangler deploy`.
3. Run `npx wrangler secret put MSB_SECRET_KEY` and paste the key when asked. It is stored encrypted and never appears in code or chat.
4. Optionally, run `npx wrangler secret put APP_ACCESS_CODE`.
5. Point the app at the Worker's address.

## Tests
`npm test` (and `node test/push.test.js` for notifications) checks the token signature, the 30-second token refresh, the retry, the stripping of handicaps, the blocked endpoints, the User-Agent header and the parameter checks.
