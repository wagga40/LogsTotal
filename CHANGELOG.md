# Changelog

All notable changes to LogsTotal are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Before upgrading, read [Upgrade and roll back](docs/runbooks/upgrading.md) — it covers the
backup step, migration ordering, and rollback for each deployment path.

## [Unreleased]

## [1.7.0] — 2026-12-13

### Changed

- Explore shows its work in progress. The tab opens on an outline of the pane with a
  spinner instead of a line of grey text. While an event index builds, it shows a spinner,
  a moving bar and the step the build is on, with a running event count, relayed from the
  worker. During a search, a bar runs over the results, the previous results and the
  chart dim, and the Search button reads *Searching…*. Field values and the event panel
  show their own spinners.

### Fixed

- Explore's chart no longer shows an earlier search's results when two searches overlap
  and the earlier answer arrives last.
- An event panel closed with Esc before it finished loading no longer reopens when its
  answer arrives.

## [1.6.0] — 2026-12-13

### Updated

- Hayabusa 4.5.2, RSigma 0.31.0 and Zircolite 4.11.0 (image pinned by digest), with fresh
  rule snapshots for all five engines. Chainsaw 2.18.1 and ChopChopGo 1.1.0 stay, with
  refreshed SigmaHQ rules. Chainsaw, ChopChopGo and RSigma read the same SigmaHQ commit.
- Checked against eight real EVTX uploads and every sample log: every engine reports the
  same findings as before, except Zircolite on one file, where its refreshed rules now match
  *Suspicious Network Command* four times, as the other engines already did.
- Python dependencies, within their current constraints, among them FastAPI 0.168,
  SQLAlchemy 2.1.10 and evtx 0.17. Explore now reads more of an EVTX that ends in a
  truncated record: on a test file cut mid-record, 2,806 events where it read 2,754, with
  the damaged record counted as an error.
- Alpine 3.17.6, Mermaid 12.4.1 and Sigma.js 4.1.0 in the browser; the `./logstotal`
  runner's pinned go-task 3.55.0; Garage built on Alpine 3.25; socat 1.8.1.3 for the port
  forwarders.

### Fixed

- Edge labels in the relationship graph are drawn smaller than node labels again. Sigma.js
  4.0 ignored their size and drew them at 12 px. Since 1.4.0.
- On PostgreSQL, a job's tools are listed in workflow order, with *Computing analytics* and
  *File similarity* always last. They used to appear in the order they finished, which
  changed from one run to the next and could reshuffle while the page refreshed. The same
  order now holds for the findings grouped by severity, the tool filter, `findings.json`
  and the admin Tasks table. SQLite was not affected.

## [1.5.0] — 2026-12-05

### Updated

- Chainsaw 2.18.1, Hayabusa 4.5.1, RSigma 0.29.0 and Zircolite 4.10.2 (image pinned by
  digest for AMD64 and ARM64), with fresh rule snapshots for all five engines. ChopChopGo
  stays at 1.1.0, with refreshed SigmaHQ Linux rules. Chainsaw, ChopChopGo and RSigma read
  the same SigmaHQ commit.
- Checked against eight real EVTX uploads (8 MB to 213 MB) and every sample log: 29 of 32
  engine runs report the same findings as before. The other three are one new SigmaHQ rule,
  *Suspicious Network Command*, matching four events in one file. Zircolite reads a large
  EVTX on several cores and finished the 213 MB file in a third of the time.
- Hayabusa 4.5 no longer skips some valid records at the end of an EVTX chunk, and now
  spells binary GUIDs in braces, as Event Viewer does. The process tree already treated
  both spellings as one process.

### Fixed

- Zircolite 4.10 changed the summary LogsTotal reads. Read as before, a run that found
  nothing would have shown an unknown completion instead of complete, a large EVTX would
  have lost its event count, and a partial scan that found something would have shown as
  complete. The adapter now reads 4.10's own scan status, so a partial, interrupted or
  failed scan is incomplete, and takes the event count from the summary.
- The journald workflow's Zircolite settings follow 4.9 and later: empty values are kept,
  so rules that test for an empty field match as written.

## [1.4.2] — 2026-11-28

### Fixed

- `./logstotal doctor:docker` reported a leftover PostgreSQL 16 volume on every fresh 1.4
  install, and again after you had removed it, because Compose recreates the volume empty.
  It now reports the volume only while it still holds the old database, and the removal
  command it gives works: the stopped `postgres-migrate` container has to go first.
- Once the PostgreSQL 16 volume was removed, a rollback past 1.4 with
  `ROLLBACK_DATA=previous` would have started the older release on an empty database. It
  is now refused on a single host and on a fleet.
- The links in a release's notes led to a missing page on Forgejo. They now point at the
  file as it was in that release.

## [1.4.1] — 2026-11-28

### Fixed

- Opening the Explore or AI Analysis tab left the pointer showing the busy cursor after the
  tab had loaded, until some other request finished. Since 1.4.0.
- The notes on each release page broke every sentence where the changelog wraps its lines.
  They now keep each paragraph and list item on one line.

## [1.4.0] — 2026-11-28

### Updated

- The bundled services: PostgreSQL 19 (from 16), Redis 8 (from 7.4), Garage 2.6 (from
  2.2) on Alpine 3.24, and socat 1.8.1 for the worker relays. The proxy writes Caddy's
  `basic_auth` directive in place of the deprecated `basicauth`.
- The image runs Python 3.15. CI also tests 3.11, 3.12 and 3.14.
- Python dependencies, among them FastAPI 0.165, SQLAlchemy 2.1, huey 3.5, httpx 0.29,
  DuckDB 2.0.1 and evtx 0.15. The fastapi-users SQLAlchemy adapter, which held SQLAlchemy
  at 2.0, is now part of LogsTotal.
- The front end: htmx 4, Tailwind 4, Sigma 4 for the relationship graph, Mermaid 12 and
  Alpine 3.17.5. Pages, graphs and diagrams render as before.
- `./logstotal` runs go-task 3.54.0, which every release archive carries.

### Fixed

- The rule form's match preview refreshed only after the first pause in typing. It now
  refreshes on every pause.

### Upgrade notes

- **The bundled PostgreSQL moves from 16 to 19 on the first start after the upgrade.** The
  `postgres` profile's data is dumped from the 16 volume and restored into a new
  `postgres19_data` volume before PostgreSQL 19 starts. The upgrade takes longer by the
  time a dump and restore of your database take. The 16 volume is left as it was, for
  rollback; once you are satisfied, `./logstotal doctor:docker` gives the command that
  removes it. An external PostgreSQL is not touched. See
  [PostgreSQL 19](docs/runbooks/upgrading.md#postgresql-19).
- **Rolling back to 1.3.0 loses what was written since the upgrade.** PostgreSQL 16,
  Redis 7 and Garage 2.2 cannot read data that 19, 8 and 2.6 wrote, so `upgrade:rollback`
  refuses unless you set `ROLLBACK_DATA=previous`. With it, PostgreSQL returns to the
  database as it was before the upgrade, Redis starts with an empty queue, and Garage
  returns to the metadata copy taken before its upgrade. See
  [Service data](docs/runbooks/upgrading.md#service-data).
- Generate a proxy basic-auth hash with `caddy hash-password --algorithm bcrypt`. The
  fleet deploy accepts bcrypt hashes only. Existing hashes keep working.
- **Supported browsers: Chrome or Edge 117, Firefox 128 and Safari 17.4, or later.**
  Tailwind 4 needs Chrome 111, Firefox 128 and Safari 16.4; Mermaid 12's diagrams need
  Chrome 117 and Safari 17.4.
- Explore stores built from EVTX logs after the upgrade spell GUIDs in lowercase, in
  braces, as the engines' raw output already did. Stores built before the upgrade keep
  the old spelling, so a GUID search across older and newer jobs should allow for both.

## [1.3.0] — 2026-11-26

### Updated

- Chainsaw 2.18.0, Hayabusa 4.4.0, RSigma 0.28.0 and Zircolite 4.8.0 (image pinned by
  digest for AMD64 and ARM64), with fresh rule snapshots for all five engines. ChopChopGo
  stays at 1.1.0, with refreshed SigmaHQ Linux rules. Chainsaw, ChopChopGo and RSigma read
  the same SigmaHQ commit.
- Zircolite's Windows workflows load the `windows_all` rule set: the SigmaHQ Windows rules
  plus fourteen community sources, 7,676 rules where `windows_merged` had 4,529. Expect
  more Zircolite findings on the same log. The new sources are MIT, Apache-2.0, GPL-3.0 and
  CC0 licensed; each licence text ships in `tools/zircolite/rules/licenses/`, and
  THIRD_PARTY_NOTICES.md lists them.

### Fixed

- The process tree links one process across engines that spell its GUID differently.
  Engines built on the new EVTX library write `{0197231e-…}`, the others `0197231E-…`,
  and a job mixing them split the process into two nodes and left its children without a
  parent.
- `tools:update` no longer records macOS `.DS_Store` files in a rule snapshot's checksum,
  which made `tools:check` fail on every other checkout.

### Upgrade notes

- `tools/zircolite/rules/rules_windows_merged.json` is no longer shipped. A custom
  workflow that names it in `rules_path` fails with "Rules path not found"; use
  `profile: windows`, or point it at `rules_windows_all.json`.
- Raw events from Chainsaw, RSigma and Zircolite now spell GUIDs in braces and lowercase,
  and carry seven fractional digits in timestamps. A search over raw events that matches
  a whole GUID should allow for both spellings when it spans older and newer jobs.

## [1.2.2] — 2026-11-01

### Fixed

- The job page's Analytics menu lost its padding in a deployment, so its checkboxes and
  Download button sat flush against the border. Five other panels had the same fault: the
  Intel dashboard's Saved searches menu, the tag manager's colour picker, the Rules page's
  `list:` preview, the graph's hover tooltip and the notification bell's loading state. The
  production stylesheet loads before the app's own styles, so the menu's default padding
  overrode the padding each menu asked for. It now yields in both the development and
  production builds.

## [1.2.1] — 2026-10-31

### Fixed

- Fleet upgrades and `deploy:env` no longer fail on a host whose root login shell is fish.
  The `.env` install was quoted twice, and fish reads a backslash before a quote inside
  single quotes as an escape, so the upgrade stopped after staging the release with
  `-f: -c: line 4: unexpected EOF while looking for matching `''`, leaving the stacks
  stopped. Remote commands are now quoted the same way by POSIX shells and fish.

### Upgrade notes

- An upgrade runs the scripts of the release it starts from. Upgrading a fleet with a
  fish-shelled host **from 1.1.0 or 1.2.0** therefore still hits the bug: run that one
  upgrade as `DEPLOY_KEEPENV=false ./logstotal upgrade`. The overlay never
  touches `.env`, so skipping the extra backup and restore is safe. Do not combine it with
  `DEPLOY_CLEAN=true`.
- A fleet left stopped by this failure already has the new code on every host. Finish it
  with `./logstotal deploy:start`, or re-run the upgrade with `DEPLOY_KEEPENV=false`.

## [1.2.0] — 2026-10-31

### Added

- **Explore**: a new tab on the job page that lists every event of the upload, not only
  the matched ones. It has free-text and field search with a documented syntax, a
  histogram you can drag to zoom, field values with +/- filters, stacking (combinations of
  up to three fields, rarest first), sortable and filterable columns, an event panel with
  the rules that matched it, and CSV/NDJSON export. It is for members, admins and a job's
  own submitter. Cases have it too: every event of every job in the case, as one table
  with a Source column. Exports are audited and rate limited. See
  [Explore and event indexes](docs/reference/explore.md).
- Event indexes, which Explore runs on, **on by default** (`EVENTS_ENABLED`). Every
  upload's events are parsed by LogsTotal itself (EVTX, JSON, winlogbeat, EVTX-XML, Sysmon
  for Linux, auditd, journald, syslog) into Parquet, in a subprocess beside the detection
  tools. An index is built once per file and rebuilt on demand, and can be evicted by
  `EVENTS_RETENTION_DAYS` and `EVENTS_MAX_TOTAL_MB`. A 213 MB EVTX took 6.5 s and became an
  11.5 MB index. Jobs analysed before this get a **Build event index** button, and their
  detections are linked to the indexed events from their raw outputs when Explore opens.
- The process tree on the job page, for Explore users, shows every process the log
  started, with the detected ones marked, instead of the matched ones only.
- Uploads can be stored compressed (`UPLOAD_COMPRESSION=zstd`, **off by default**). EVTX
  compresses about 25x. Analyses, downloads, re-runs and event indexes read a private
  decompressed copy that is removed afterwards, so tools and downloads see the original
  bytes. **Compress Uploads** on the Maintenance tab converts the uploads already stored.
- Stored execution fingerprints for each analysis: input, effective workflow, engine
  binary or container, rules and configuration. Historical runs retain unknown provenance.
- Downloadable analysis reports and comparisons between visible runs of identical file
  content, grouped by engine and rule identity, with counts and severity changes.
- Per-engine completion diagnostics and partial results. Usable findings survive malformed
  output or interrupted engines; incomplete coverage is explicitly labelled.
- A daily database optimisation (04:10 UTC). On SQLite it refreshes planner statistics and
  returns free pages to the filesystem once they pass `DB_VACUUM_FREELIST_PERCENT`
  (default 25). The first reclaim is a full `VACUUM`, run automatically only up to 256 MB,
  that switches the file to incremental auto-vacuum. The development database was 27% free
  pages (42.9 MB, 31.4 MB after `VACUUM`). The storage page now shows free pages, WAL size,
  auto-vacuum mode and the last vacuum.
- **Compress Stored Blobs** on the Maintenance tab (`/admin/backfill-compress-db`) encodes
  the finding events, evidence samples, analytics and rule texts written before they were
  stored compressed. Run it once after upgrading, then Vacuum.

### Fixed

- Missing or unreadable engine output no longer becomes a successful zero-match result.
- Zircolite matches are dated again in the events timeline and the activity histogram.
  Zircolite writes the event time as a root `SystemTime`, which was never read, so every
  match counted as undated. Recalculate analytics, or run the analytics backfill, to
  re-date existing jobs.
- The storage page no longer counts uploads with no database row as reclaimable. Purge
  never deletes them, and its finished task now reports only the bytes it deleted.
- Vacuum checkpoints the SQLite WAL and reports the space freed across the database
  file and its WAL; it read the main file alone and could report nothing reclaimed.
- Regex timeouts cannot consume the budget granted to later events.
- Refreshed Sigma files invalidate cached rule metadata, including `.yaml` files.
- Zero-match reports describe observed results without declaring an input safe.
- Rules-only updates no longer change the engine version recorded for a pinned container.
- Zircolite versions are captured from the engine's startup banner when the image is
  not catalog-pinned; existing reports can recover missing versions from their saved logs.
- A fleet `upgrade:rollback` checks the control plane's database before stopping any host,
  as the single-host rollback always has. It used to restore code that could not start on
  a database at a newer migration.

### Updated

- RSigma 0.25.0 and Zircolite 4.7.0, with refreshed rules and a digest-pinned
  Zircolite image for AMD64 and ARM64.
  Chainsaw 2.17.1 and Hayabusa 4.2.0 have refreshed rule snapshots. ChopChopGo stays at 1.1.0.
- Tool updates accept exact release tags and rule refs for reproducible maintenance.
- Job pages poll lighter: the jobs list, the recent-jobs panel and the job status poll no
  longer load each job's analytics blob (1.3 MB per 20-row page in development) or every
  tool's full log. A failed tool's log is still shown to admins.
- Finding sample events, relationship evidence samples and job analytics are stored
  zstd-compressed (4.8x and 20x on the development data). Rows written before this read
  unchanged and are compressed when rewritten.
- The case timeline's histogram and the Processes tab read results the analytics pass
  stored once per job, instead of re-parsing every raw tool output on each cache miss
  (2.5 s + 0.9 s and about 1 GB of memory for one development job). Both now outlive
  output retention. Jobs analysed earlier fall back to the old path until recalculated.
- Raw tool outputs are stored zstd-compressed once a job's analytics are computed
  (`RAW_OUTPUT_COMPRESSION`, default on): one development job went from 276 MB to 7 MB.
  Readers and the raw ZIP export handle plain and compressed outputs alike; **Compress Tool
  Outputs** on the Maintenance tab compresses existing ones, on local disk or S3.
- Each rule's source text is stored once in a shared `rule_text` table instead of on every
  finding (1,705 findings shared 496 texts in development). With the compression
  backfill and a vacuum, the development database went from 42.9 MB to 14.6 MB.
- Twenty single-column indexes that a composite index already covered are dropped, and
  lists that relied on their order (findings, tags, case links, rule matches) are now
  explicitly ordered. SQLite connections use memory-mapped reads, in-memory temp storage
  and a bounded WAL.
- Job actions use visible buttons, offer comparisons only when an eligible earlier run
  exists, and group Artifact, Raw and JSON downloads in one menu. Analytics export
  sections start unchecked.
- Comparison baselines are selected from eligible earlier runs instead of entering
  a job ID manually.
- Analysis details expand from a button beside Show logs, keeping tool rows compact.
- Run comparisons open before results load, then fetch 100 rules per page with database
  aggregation and asynchronous pagination instead of loading both runs in full.
- Python dependencies, same-major browser libraries, and the pinned GitHub Actions
  updates proposed in PR #10. New: DuckDB 2.0 (Explore's query engine), evtx and, before
  Python 3.14, backports.zstd; all install from wheels on 3.11 to 3.14, AMD64 and ARM64.
- Every "?" help panel uses the dropdown theme, and its syntax column wraps instead of
  pushing the explanations past the panel's edge.

### Upgrade notes

- Event indexes are built for every new upload from the first analysis after the upgrade.
  An index costs about 5% of an EVTX upload on disk, a worker thread and up to 1 GB of
  memory (`EVENTS_BUILD_MEMORY_MB`) while it builds; on a busy worker host, add one to
  `HUEY_WORKERS`. `EVENTS_ENABLED=false` turns indexing and Explore off. See
  [Explore and event indexes](docs/reference/explore.md) and [Scaling](docs/scaling.md).
- Migrations `0c7d4e9a2b61`, `4b8e2f1c9a07` and `9d2e6b1f4c58` add the per-job results
  table, the event index table and the two Explore switches. They are additive; their
  downgrades drop only derived data.
- Migration `b8d46f1e932a` adds the `PARTIAL` task status, which older workers cannot read.
  `./logstotal upgrade` stops every worker before migrating; stop them yourself if you
  upgrade any other way.
- Migration `f3a91c2e7d40` moves every finding's rule text into `rule_text` and drops
  `finding.rule_content`. It is listed with the rollback-unsafe migrations; its own
  downgrade writes the text back, so run it from the new code before installing older code.
- Migration `e064602640a4` drops the twenty redundant indexes, quickly and without data
  changes. Its downgrade recreates them.
- `./logstotal upgrade:rollback` refuses to cross this migration. Restore the pre-upgrade
  backup, or downgrade the schema first to keep newer jobs — see
  [Rolling back the analysis-confidence migration](docs/runbooks/upgrading.md#rolling-back-the-analysis-confidence-migration).

## [1.1.0] — 2026-10-10

A security release. It fixes the nineteen vulnerabilities reported privately against 1.0.0,
listed under **Security**, and adds the RSigma engine and an account menu. Read **Upgrade
notes** before upgrading: everyone is signed out once, and two API behaviours change.

### Upgrade notes

- **Everyone is signed out once.** Browser sessions are now bound to the account's password,
  and cookies issued by 1.0.0 carry no binding. API tokens are unaffected.
- **`PATCH /api/users/me` requires `current_password`** to change the password or the email.
  Updates that change neither are unaffected.
- **`GET /api/v1/jobs` shows a failed job's error detail to administrators only.** Other
  callers, the submitter included, get a generic message, as on the job page.
- **Login refuses a mismatched `Origin` or `Referer`.** A reverse proxy that rewrites `Host`
  without rewriting `Origin` now breaks login too, not only authenticated writes — see
  [CSRF protection](docs/security.md#csrf-protection).
- **Tighten the secret files 1.0.0 wrote.** New and regenerated `.env`, `deploy-envs/*` and
  per-host env files are created owner-only, but existing ones keep their mode until
  something rewrites them. Run `chmod 600 .env deploy-envs/*` where they exist, and on each
  host's installed `.env`. Rotate the secrets if other local users could read them.
- **A fleet record adopted with `FLEET_FROM` or `fleet:pull` is validated** and refused if it
  carries shell syntax, names `local` when it did not come from `local`, or gives an install
  path that is not a plain absolute path.
- **`deploy:smoke` with internal or custom TLS and basic auth** no longer sends the password
  over an unverified certificate. Install the CA on the machine running it or set
  `SMOKE_CACERT`; otherwise the authenticated checks are skipped.
- **`db:to-postgres` reads its target from `POSTGRES_TARGET_URL`.** `--postgres-url` still
  works for a URL without a password.
- **The `.env` administrator is created only while the instance has none.** Changing
  `ADMIN_EMAIL` no longer adds an administrator at the next start; use the
  [lockout-recovery](docs/runbooks/account-recovery.md#lockout-recovery) command.
- **Behavioural heuristics may report themselves incomplete**, with an amber note on the
  Threat Detection card, when crafted input exhausts their time limit. Sigma findings are
  unaffected.

### Security

All nineteen advisories were reported by @elhoim through private vulnerability reporting.

- GHSA-49jf-3jjc-cxjc (high): a fleet record adopted from another machine could inject
  shell commands on the operator's workstation. Records are validated, and only
  allow-listed, shell-safe options are imported.
- GHSA-gvh8-rjm3-x6rh (high): `deploy:start` and `docker:up` ran the offline-bundle marker,
  which the web container can write, as shell code as root. It is parsed as data.
- GHSA-vrm5-j754-mrr8 (high): generated `.env` and fleet secret files were world-readable,
  or made private only after the secrets were written. They are created owner-only and
  replaced atomically.
- GHSA-gh9q-rj4w-gmm4 (high): polynomial backtracking in the shipped threat-detection
  patterns let a crafted upload stall a worker. Each match has a 20 ms timeout, inside a
  per-analysis budget that grows with the events checked and stops at 120 s.
- GHSA-p777-46h6-j6fc (medium): sessions stayed valid for up to 24 hours after a password
  change or an administrator reset. They are now revoked.
- GHSA-jxjh-wvj9-wcjp (medium): `PATCH /api/users/me` changed the password and email
  without the current password.
- GHSA-9xfh-hmrh-4pr2 (medium): deploy scripts staged secrets and release archives, and
  placed the SSH control socket, at predictable `/tmp` paths. They use private temporary
  directories, and the control socket only a directory the operator owns.
- GHSA-4f3q-g376-hcgf (low): a hostile page could sign a visitor into another account
  (login CSRF).
- GHSA-3gjr-wr8j-9vr4 (low): the outbound guard blocked only `169.254.169.254`. Webhooks, AI
  providers, rule-list feeds and live enrichment share one block list covering the other
  cloud metadata endpoints, whatever `*_REQUIRE_PUBLIC_HOST` is set to.
- GHSA-ccp7-crq7-4h9j (low): a Mermaid `init` directive in a note or comment could restyle
  a diagram to cover the whole page for other users.
- GHSA-8x85-vh2h-6r24 (low): log values containing line breaks could forge the structure
  of an AI job brief. Sample events are single-line JSON.
- GHSA-xfr9-gp6v-wj78 (low): `GET /api/v1/jobs` returned raw worker errors to anonymous
  callers.
- GHSA-5cwm-4ph5-hrjw (low): a rule list's feed URL, where an API key may live, and its
  fetch error were shown to every member.
- GHSA-6v2g-qcqc-9h6f (low): the graph's near-clique count included private jobs.
- GHSA-f2wg-286c-56g4 (low): the AI pane named the account that started a run to anonymous
  visitors of a public job.
- GHSA-p4h8-5mhf-8rgv (low): the process-tree and events-timeline endpoints ignored the
  site switches that hide those panels.
- GHSA-6gfg-mgvp-qgx2 (low): `deploy:smoke` sent basic-auth credentials with TLS
  verification turned off.
- GHSA-ffqv-xfpg-6fq9 (low): backup, restore and the deploy configuration review put
  database and basic-auth passwords on process command lines.
- GHSA-qqmc-jwjj-87c9 (low): `test:pg` published a PostgreSQL superuser on every interface,
  and `db:to-postgres` took the password on its command line.

Also fixed:

- An administrator's re-run of another user's private file created a public job, readable
  by anonymous visitors (#8, @elhoim).
- The Compose Redis healthcheck put `REDIS_PASSWORD` on a command line every five seconds.
- An administrator who changed their email address got a second administrator, with the
  `.env` password, at the next start.

### Added

- RSigma 0.23.0 in Windows Full Analysis, with native binaries, an independent Windows
  Sigma snapshot, and mappings for EVTX, EVTX JSON and Winlogbeat. Matches retain raw
  evidence for timelines, entities, relationships and process trees; incomplete scans fail.
- A shared tool catalog and adapter-owned raw readers, used by runtime registration,
  diagnostics, scaling, updates and artifact checks. See the expanded contributor checklist
  for adding engines without changing the analytics parser.
- Typed output mappings shared by finding aggregation and raw-event readers, with explicit
  compatibility policies preserving existing counts, samples, timelines and analytics.
- Optional workflow profiles for shared tool paths, rules and pinned container images.
  Existing explicit workflow tasks retain their behavior and can override profile defaults.
- An account menu under your email address in the navigation: change your own email or
  password, both of which require the current password, and log out.

### Fixed

- Timeline markers use tool and rule ID to link to the correct finding when engines
  report rules with the same title.
- A job or tool result finalised by one process (a cancel, the recovery sweep, a failed
  enqueue) is no longer overwritten by another, and a duplicate queue message no longer
  deletes the running worker's heartbeat or cancel flag (#4, #9, @elhoim).
- A job where no detection engine succeeded is marked failed with a reason, instead of
  completed with no findings. A crashed container run is reported failed even when it left
  partial output, and cancelled or recovered jobs keep correct finding totals.
- Watching a job: losing an insert race no longer loses the comment, tag or AI run that
  raised the event (#7, @elhoim).
- Upload retention ages a file by its newest job, so a re-upload or a resubmit no longer
  takes the new job with it (#6, @elhoim).
- A fleet deployed with an IPv6 control-plane address writes a fleet record that its own
  tooling accepts. An invalid record on the control plane is ignored with a warning
  instead of stopping deploy and upgrade without a message.

### Documentation

- The security model states that the entity list is instance-wide: private jobs hide the
  job, not the observables extracted from it (#5, @elhoim).
- The `show_entities` and timeline settings describe what they actually hide.

## [1.0.0] — 2026-09-27

The first public release. LogsTotal is a self-hosted platform for analysing security logs:
upload a log file, and several detection engines report what each of them found, side by
side, with the context an analyst needs to act on it.

### Highlights

- **Several engines, one report.** Zircolite, Chainsaw, Hayabusa and ChopChopGo run over the
  same file, with SigmaHQ, Hayabusa and Chainsaw rule sets included. Findings are grouped by
  severity, each names its rule and the rule's author, and a detection score shows how many
  engines agreed.
- **Windows and Linux logs.** EVTX, Windows Event XML, Winlogbeat and EVTX JSON, Sysmon for
  Linux, auditd, syslog and journald exports, detected automatically; drop many files at
  once.
- **Context.** MITRE ATT&CK heatmap and timelines, a zoomable events timeline, extracted
  entities (users, hosts, IPs, hashes, executables, domains…) across every analysis, their
  relationships as a graph, and the process tree behind a detection.
- **Investigation.** Cases that gather jobs and entities with notes, a timeline and a graph;
  tags, discussions and watched jobs; rules that tag, alert or call a webhook when an entity
  or a job matches; exports to STIX 2.1, MISP, IOC packs and a TAXII 2.1 feed; an optional
  AI analysis of a job through your own OpenAI-compatible or Anthropic endpoint.
- **Built to be run.** One command to install on a server (`./logstotal quickstart`), HTTPS
  with Caddy, a multi-server fleet with PostgreSQL, S3 storage and a private WireGuard
  network deployed from your workstation, offline bundles for closed networks, verified
  backups, and upgrades that take a rollback point first. Every operation is
  `./logstotal <name>` and needs nothing installed beforehand.
- **Documentation** at <https://wagga40.github.io/LogsTotal/>.

### Changed since the last pre-release

- `./logstotal` replaces `task`: it runs the pinned Task binary that every release archive
  carries, so no host needs Task installed — fleet hosts no longer get it at all. An
  installed Task 3.39 or later still works as `task <name>`.
- The operator documentation is a website, rewritten and reorganised: one page per topic,
  every command checked against the code.
- The vendored SigmaHQ snapshot for Chainsaw keeps only its rule sets and licence (41 MB
  smaller); `./logstotal tools:update` keeps the same subset.
- Findings name their rule's author, on the rule panel and in `findings.json`, as the
  Detection Rule License 1.1 asks of anything that reports Sigma matches.
- The API tokens page warns when the instance sits behind HTTP basic auth, which tokens
  cannot pass.

### Fixed since the last pre-release

- `GARAGE_RPC_SECRET` and `GARAGE_ADMIN_TOKEN` from `.env` now reach the bundled Garage
  service; before, it always ran on the built-in defaults. Garage restarts on the new
  secrets after the upgrade, with its data, bucket and access key unaffected.
- A manual re-run of the release workflow tested the default branch instead of the tag it
  was rebuilding.
- Submitting a single file no longer stops on the browser's "leave this page?" prompt.
- The activity log's pager no longer sticks on page 2: from the second page on, every
  button led back to it.
- `./logstotal doctor:docker`, `./logstotal docker:shell` and a fleet upgrade's migration and
  check steps ran against an empty SQLite file inside the container rather than the real
  database; they now see what the application sees.
- An upgrade or deploy no longer deletes a `docker-compose.override.yml` in the install
  directory.
- `./logstotal deploy:env-scaffold` generates the Garage secrets.

[Unreleased]: https://github.com/wagga40/LogsTotal/compare/v1.7.0...HEAD
[1.7.0]: https://github.com/wagga40/LogsTotal/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/wagga40/LogsTotal/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/wagga40/LogsTotal/compare/v1.4.2...v1.5.0
[1.4.2]: https://github.com/wagga40/LogsTotal/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/wagga40/LogsTotal/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/wagga40/LogsTotal/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/wagga40/LogsTotal/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/wagga40/LogsTotal/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/wagga40/LogsTotal/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/wagga40/LogsTotal/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/wagga40/LogsTotal/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/wagga40/LogsTotal/releases/tag/v1.0.0
