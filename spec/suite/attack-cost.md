# Graded response, attack cost and the resident attacker (`BK-Z`)

**English** · [Português (Brasil)](attack-cost.pt-BR.md)

> Draft 0.2.0 · 2026-12-07 · partly implemented (section 10). Decision: [S-0036](adr/S-0036-attack-cost.md) (accepted). Related: [deceive.md](deceive.md) (S-0013, S-0027), the path signal (S-0030, `flow-path.md` on its branch), [challenge.md](challenge.md) (S-0032), [bot-score.md](bot-score.md) (S-0033), [guard.md](guard.md) (virtual patches, AI drafting BK-G80..G82). Where the two languages differ, English prevails.

## 1. Why

An AI agent attacks differently from a person in two ways the defense can use: it pays for every step, in tokens and time, and it believes what it reads. In the laboratory run of 2026-11-29 the attacking agent spent 2.4 times more tokens against the suite and only "found" data from the deception zone.

This spec turns that into three things:

- a **graded response** to the path signal, which today only records;
- **cost imposition** on sessions already marked as attack: fake flaws and a tarpit, with a product metric;
- a **resident attacker**: the same class of agent, run by the defender against a staging copy, whose lessons become rules in production.

## 2. Graded response to the path signal (`BK-Z1x`)

| ID | Step | When | What happens |
| --- | --- | --- | --- |
| BK-Z10 | 1 Confirm | Medium signal on a route of class `sensitive` | Step-up before forwarding: biometric on the device or passkey in the browser |
| BK-Z11 | 2 Tighten | High signal, or a medium signal repeated in the same session | For that session only: the WAF runs at its strictest paranoia level, and the session's ceilings ([output-ceilings.md](output-ceilings.md)) are halved |
| BK-Z12 | 3 Divert | High signal **plus** another high-confidence indication (decoy tripped, WAF block, risk score at or above the threshold) | The session goes to the deception zone (BK-V10) |

| ID | Rule |
| --- | --- |
| BK-Z13 | The path signal alone never refuses and never diverts. It is a risk signal, not a verdict (S-0030). |
| BK-Z14 | Each step is turned on separately per application, with modes `off`, `monitor`, `enforce`. In `monitor` the console shows what would have happened. |
| BK-Z15 | A step leaves `monitor` only when the session's step history is kept in the shared cache, so every gate instance sees the same path. With per-instance history the steps stay in `monitor`. |
| BK-Z16 | Where no step-up is possible (no device, no passkey), step 1 becomes step 2. |
| BK-Z17 | In `paranoia`, a medium signal starts at step 2. |
| BK-Z18 | An attacker who imitates the normal path step by step raises no signal. That case has not been measured and is a declared limit. |

## 3. Fake flaws (`BK-Z2x`)

| ID | Rule |
| --- | --- |
| BK-Z20 | Applies only to a session already diverted or marked by a high-confidence signal (BK-V10, BK-Y26, a WAF block in `enforce`). Never to a clean session, never on a score alone. |
| BK-Z21 | When the edge blocks an injection attempt from such a session, the answer comes from the deception zone and behaves as if the flaw existed. The real request never reaches the legacy backend. |
| BK-Z22 | Answers come from a fixed, reviewed set per attack class: a database error message, a delay that looks like a slow query, a directory listing, a fragment of a configuration file, a command output. |
| BK-Z23 | The answer imitates the technology the legacy application appears to use (server banner, framework error format, database dialect), taken from the learned schema of the zone and, when present, the sensor's inventory. |
| BK-Z24 | The story is consistent: the same session always gets the same answers (seeded, like BK-V22), and what the attacker "extracts" is the zone's synthetic data. |
| BK-Z25 | Nothing real appears: no real data, table name, path, version string beyond what the public application already reveals, or credential. |
| BK-Z26 | The exception list of [page-insertion.md](page-insertion.md) BK-Y27 applies: a contracted test gets the plain refusal, so its report is not filled with fake findings. |

## 4. Tarpit (`BK-Z3x`)

| ID | Lever | What it does | Bound on our side |
| --- | --- | --- | --- |
| BK-Z30 | Growing delay | Each answer to the session takes a little longer, up to a maximum (default 20 s) | Held connections per origin and in total (BK-V13); beyond them, fast refusal |
| BK-Z31 | Growing challenge | The proof of work of S-0032 gets more bits with each request, up to its cap | Negligible |
| BK-Z32 | Large fake pages | Long, plausible answers that fill the agent's working context | Templates first; a cheap model only for detected agents; daily spend cap (BK-V31) |
| BK-Z33 | Endless link tree | Each fake page links to others, generated on demand from a seed | Nothing stored: pages are recomputed from the seed |

| ID | Rule |
| --- | --- |
| BK-Z34 | The tarpit applies only inside the deception zone. |
| BK-Z35 | Content is passive. No instruction addressed to the attacker's agent, no payload, no third-party link (BK-V32, BK-V33 stand). |
| BK-Z36 | When any bound is reached the zone refuses fast instead of degrading the edge. The zone never shares connection pools, CPU limits or model budget with the production path. |
| BK-Z37 | The labyrinth is never reachable by a legitimate user or a legitimate search engine. It exists only inside the zone, which only receives diverted sessions (BK-V10). On top of that: the zone's `robots.txt` disallows the labyrinth prefix, every response carries `X-Robots-Tag: noindex, nofollow, noarchive` and meta robots, and every link is `rel="nofollow"`. |
| BK-Z38 | The entrance is invisible to people: the `Link` header of zone responses, `sitemap.xml`, the `robots.txt` `Disallow` and, on an HTML 404, a block that is `hidden`, `aria-hidden`, `display:none`, `tabindex=-1`. Each page also carries one hidden link; whoever follows it reads raw HTML, and that is counted. |
| BK-Z39 | Each page comes from a token in the path tagged with an HMAC of the deception key: nothing is stored, the same page comes back identical, a tampered token is a 404. The gate recognises a labyrinth token without state (`MazeTokenIn`); such a token outside the zone is a high-confidence signal, like a canary. Text comes only from the cheap generator, with vocabulary from learned-schema names that pass the content rule (BK-V32); no language model on the path. Bounds: pages per session, bytes per day and our time per day; past the daily bound the labyrinth and its entrance disappear until the next day. |

### 4.1 Tarpit tactics (`BK-Z8x`)

| ID | Rule |
| --- | --- |
| BK-Z80 | Per session the zone alternates between the labyrinth (fast and rich, spends tokens), slowness that looks like an overloaded server (high jittered latency, dripped body, occasional 503 with `Retry-After`) and both together. The tactic is drawn from the session seed per window (default 90 s): fixed inside a window, changing between windows. Weights follow the attack kind and the stage: scans and AI agents lean to the labyrinth; persistence (Slow stage) leans to slowness. |
| BK-Z81 | Time-based blind SQL injection (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`, `BENCHMARK`) gets a coherent, slow oracle: a high default base (6 s) plus the requested delay (capped at 15 s), always the same for the same payload. With a condition in the payload the "truth" comes from the session seed and the payload, so what the attacker extracts bit by bit is invented and stable. The oracle never gets errors or dripping, so the timing holds. |
| BK-Z82 | An injection that "hits" (union, boolean, error based) waits long (9 s or more) and receives a truckload of fake data: up to 2,000 rows and 512 KiB, coherent per session and payload, in the reserved ranges (BK-V21), with a canary in every row (BK-V23). Nothing real (BK-Z25). |
| BK-Z83 | Whoever enumerates the database schema through injection (`information_schema`, `pg_catalog`, `sqlite_master`, `SHOW TABLES`, `DESCRIBE`) gets a huge fake database: 400 to 900 tables in five or more schemas (size, schema names and naming convention from the install key, BK-Z84), names from the application vocabulary (BK-Z85), plausible column types, foreign keys crossing between tables and large row counts. Everything comes from the session seed: a listed table later answers with the same columns, and `LIMIT` and `OFFSET` are honoured, so paging one row at a time takes hundreds of requests. Each query waits on purpose (7 s plus 20 ms per row, up to 45 s) and the body drips; the body has the dump cap. The aim is that mapping the database costs many steps and many correlation tokens. |

### 4.2 Admission to the cage (`BK-Z7x`)

Maintainer decision (S-0056): the capped middle ground. Sending everyone to the cage is expensive and exposes it; blocking everyone throws away what deception yields.

| ID | Rule |
| --- | --- |
| BK-Z70 | Cheap noise does not get in: a path scan on its own and a bad-reputation origin (edge list) become a block of the origin for a while (default 1 h), never a diversion. Ideally the edge or CDN already stops this noise. |
| BK-Z71 | The cage is for attacks aimed at the application (repeated invalid signature, `jti` replay, certificate, token bound to another device) and for whoever used a decoy. Decoy use gets in even from a bad-reputation origin. |
| BK-Z72 | The cage has a capacity: a cap on simultaneously caged sessions at the gate (default 200) and, in the zone, on live sessions (500) and our handling time per minute (20 s). When full, the next one is blocked. |
| BK-Z73 | Each diverted session gets a random id that seeds its world; attackers who compare notes do not describe the same cage. |
| BK-Z74 | Whoever stopped teaching leaves: 60 requests in a row and 10 min without any new request shape (method, path template, parameter names). The zone remembers up to 512 shapes per session (bounded memory, BK-V12); once that is full, a shape it has not stored counts as repeated, so whoever keeps exploring past 512 shapes also leaves after the same 60 requests and 10 min. The zone closes the session and tells the gate (`Diversion.Expel`), which blocks the origin for a while. The exception list and operator release (BK-V14) still override the block. |
| BK-Z75 | Walking the labyrinth does not count for BK-Z74: there the attacker pays, and our side is already bounded by BK-Z39 and the maximum session length. |

### 4.3 Bait made per installation (`BK-Z84..Z89`)

The same Possessio installed at two customers must not hand out the same fake database. Everything below is deterministic, offline and without a language model.

| ID | Requirement |
| --- | --- |
| BK-Z84 | Each installation generates its own deception key at install time (`deceive-key`, 32 random bytes, stored with the other secrets, owner-only). From it come the catalog profile (which schema names, naming convention `snake`, `tb_`, upper case or `camelCase`, size between 400 and 900 tables, table suffixes) and every seed of the labyrinth and of the catalog. Two installations with the same application share less than a tenth of their table names; the same key rebuilds exactly the same catalog. |
| BK-Z85 | The vocabulary comes from the protected application itself: path segments and field names from the API description or the learned schema, routes seen by the scan or the sensor, and page titles and texts. Names only, never values. Language (Portuguese or English) and sector (finance, health, retail, ERP, education, insurance or generic) are detected from that vocabulary; the offline dictionary of the sector is merged into it. When the application has long enough texts, part of the labyrinth prose comes from a first-order Markov chain over those texts, using only allowed words. |
| BK-Z86 | Nothing real enters the bait. Words with digits, e-mail and web addresses are removed before anything else; a fixed list of sensitive words (credentials, personal documents, environments, infrastructure) is never used; a word that in the application only appears capitalised (person, company, brand) is dropped, and so is a text word seen on a single page. Every generated sentence still goes through the content denylist. |
| BK-Z87 | The vocabulary keeps growing from real use: a request the application answered with 200 teaches its path segments and parameter names. Only sources not flagged by the WAF, the gate or the diversion teach, so an attacker cannot poison the vocabulary. A new word is promoted after 5 hits from at least 3 distinct sources, or after one hour with those 3 sources when traffic is light; a value belonging to a single user (a name inside a route) never reaches 3 sources. The access log alone is enough: under attack, the installation builds the vocabulary from the log's 200 lines of unflagged sources. |
| BK-Z88 | Growth is append only. Grown words enter at the end and create new tables at the end of the catalog (3 per word); tables, columns and keys already listed never change. The grown list is persisted in order and restored at restart, so what an attacker has already seen stays the same. Caps: 16 words per step, 400 grown words, 4096 pending words. |
| BK-Z89 | Database names come in 13 languages: English, Portuguese, Spanish, Chinese (pinyin), French, Russian (transliterated), Indonesian and Malay, German, Japanese (romaji), Turkish, Vietnamese (without diacritics), Italian and Polish. Table and column names are written in unaccented Latin letters; developers who speak Hindi, Arabic, Bengali, Urdu, Swahili or Tamil name tables in English, and Chinese, Japanese, Russian and Vietnamese systems use English or the transliterated local language, so this set reaches about 80% of the world's people where it matters here (an estimate, not a census). Each language brings schema names, its own column suffixes (`_cd`, `_kbn`, `_ymd` in Japan; pinyin initials in China) and 24 words for each of the six sectors, with its own sensitive words (password and national IDs) added to the list. The name language is the dictionary with the most words seen in the application; with no evidence it follows the page language. The installer asks which languages the applications use (multiple choice, `POSSESSIO_DECEIVE_LANGS`, default `auto`); when set, only those compete. Labyrinth pages stay in Portuguese or English. |

## 5. The cost metric (`BK-Z4x`)

| ID | Rule |
| --- | --- |
| BK-Z40 | Per diverted session the zone records: requests, bytes served, time held, challenge bits paid, and distinct fake findings "confirmed" by the attacker. |
| BK-Z41 | The console shows an **estimated cost multiplier**: an estimate of the attacker's token spend in the zone divided by the spend of the same session before diversion, computed from bytes served and request counts with a published formula. It is labeled an estimate everywhere. |
| BK-Z42 | The measured multiplier comes only from the laboratory battery (ZT-03), where the attacking agent's real token count is known. Baseline: 2.4 on 2026-11-29. Target for this phase: 10. |
| BK-Z43 | Our own cost per diverted session (CPU seconds, model spend) is shown beside it. A lever whose cost to us exceeds its measured effect is turned off. |
| BK-Z44 | The published formula (labelled "estimate"): for each response k the agent reads obs_k = bytes_k ÷ 4 tokens and pays a fixed step cost O (default 300). Linear floor = Σ (O + obs_k). With history kept in a context window W (default 100,000) = Σ (O + min(W, Σ_{j≤k} obs_j)). The multiplier divides the linear floor in the zone by the same computation before diversion, which the gate sends in the `possessio-deceive-prior` header (`requests=…;bytes=…`); without it there is no multiplier. The gate always overwrites `possessio-deceive-*` headers; the attacker does not choose them. |
| BK-Z45 | Each ended session becomes a `deceive.attack_cost` telemetry event (requests, bytes, held time, labyrinth pages and depth, hidden links followed, blind probes, dumps, tactics used, both estimates, multiplier × 100 and our cost), with no origin or session id, plus Prometheus metrics `possessio_deceive_attack_cost_*`, `possessio_deceive_maze_*`, `possessio_deceive_blind_probes_total`, `possessio_deceive_dumps_total`. |

## 6. Resident attacker (`BK-Z5x`, `BK-Z6x`)

An optional component runs an offensive testing tool with an AI agent against a staging copy of the legacy application. The reference tool is the one used in the laboratory (`artex`): it takes an objective in text, attacks through its own capturing proxy and returns a penetration test report with findings and token consumption. The interface is a connector, so another tool can take its place.

| ID | Rule |
| --- | --- |
| BK-Z50 | Off by default. The operator turns it on in the console and pastes the API key the agent needs to run. The key goes to the secret store (BK-H40), is never shown again, never enters the policy bundle or a log, and the token spend is the customer's. |
| BK-Z51 | The target is a staging address, which may be a clone. Before any run the target must prove it belongs to the customer: a verification file with a value issued by the console, served by the target. No proof, no run. |
| BK-Z52 | Addresses configured as production in the suite, and anything that resolves to them, are refused as targets. The runner's network egress is limited to the verified target and the model provider. |
| BK-Z53 | The tool runs on demand in an isolated, ephemeral container (S-0011 hardening) and is stopped and removed at the end of each battery. Nothing stays running between batteries. |
| BK-Z54 | Batteries are preconfigured objectives (reconnaissance, injection, authentication, business logic, persistence). The operator chooses which and when: on each release, nightly or weekly. A monthly spend cap stops further runs and raises `resident.budget`. |
| BK-Z55 | Staging should hold synthetic data. The console warns when the sensor or the scan sees what looks like real personal data in staging. |
| BK-Z60 | Lessons come from three sources: the tool's findings; the host sensor installed on staging (file written, process started, connection opened by each attack); and the suite's own protections in front of staging in `monitor` (what would have been blocked and, above all, what passed). |
| BK-Z61 | What passed the protections **and** caused an effect becomes a draft rule: a virtual patch, a contract tightening or a WAF patch. The AI only drafts; findings, logs and code are untrusted input (BK-G80..G82). |
| BK-Z62 | A draft is tested on staging: the attack must fail and the regression corpus must pass. |
| BK-Z63 | A tested rule that only tightens enters production in `monitor` and follows the existing automatic promotion for tightening rules (S-0014 C, S-0021). Anything that loosens needs a person and two parties (BK-R14). |
| BK-Z64 | Every lesson has a visible state in the console: found, drafted, tested, in production `monitor`, in production `enforce`, discarded (with the reason). |
| BK-Z65 | Suspicious sequences seen in production (path signal high, decoy tripped) may be replayed against staging to learn whether they would have worked. Replays carry no production credentials or personal data: bodies are re-synthesized from the contract. |

## 7. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-320 | A legitimate client is stepped up, tightened or diverted by the path signal | Signal alone never diverts; step 1 is only a confirmation; `monitor` first | BK-Z12..Z14 | Medium |
| ST-321 | A fake flaw is shown to a legitimate client or a contracted tester | High-confidence marking only; exception list | BK-Z20, BK-Z26 | Low |
| ST-322 | A fake answer reveals something real, or is inconsistent and exposes the deception | Reviewed fixed set; nothing real; seeded consistency; imitates the apparent stack | BK-Z22..Z25 | Medium |
| ST-323 | The tarpit is used to exhaust the defender (connections, CPU, model budget) | Bounds per origin and total, fast refusal, isolated pools, spend cap | BK-Z30, BK-Z32, BK-Z36 | Medium |
| ST-324 | The cost metric is read as a guarantee, or gamed by the attacker | Labeled estimate; measured value only from the laboratory | BK-Z41, BK-Z42 | Low |
| ST-325 | The API key of the resident attacker leaks | Secret store, never displayed or logged, egress limited | BK-Z50, BK-Z52 | Medium |
| ST-326 | The resident attacker is pointed at a third party or at production | Proof of ownership on the target; production refused; egress limited to the target | BK-Z51, BK-Z52 | Low |
| ST-327 | The offensive tool or its agent is compromised or manipulated by content in the target (prompt injection) and acts outside its scope | Ephemeral isolated container, egress allowlist, no credentials of the suite, findings treated as untrusted | BK-Z52, BK-Z53, BK-Z61 | Medium |
| ST-328 | A lesson from staging produces a rule that blocks legitimate production traffic | Regression corpus, `monitor` first, existing readiness and automatic demotion | BK-Z62, BK-Z63 | Medium |
| ST-329 | Staging differs from production: false confidence from a clean run | A clean battery proves nothing about production; the console says so; production `monitor` data is the third source | BK-Z60, BK-Z64 | High (accepted) |
| ST-680 | A legitimate user or search engine lands in the labyrinth and indexes it | Exists only in the zone; `robots.txt` disallows; noindex and nofollow everywhere; hidden entrance | BK-Z37, BK-Z38 | Low |
| ST-681 | The labyrinth is fingerprinted as fake and the agent leaves early | Schema vocabulary, per-session seed, tactic alternating per window, topic coherence between pages | BK-Z39, BK-Z73, BK-Z80 | Medium |
| ST-682 | A labyrinth token leaks and is used outside the zone, or is forged | HMAC tag; tampered token is 404; the gate recognises the token without state and treats it as a decoy | BK-Z39 | Low |
| ST-683 | The blind oracle, slowness or dump hold connections and exhaust the zone | 60 s maximum wait, per-origin and total capacity, cage capacity, fast refusal | BK-Z36, BK-Z72, BK-Z81 | Medium |
| ST-684 | The fake dump is taken for a real leak and becomes a public alarm or reputational harm | Reserved ranges and example domains only, a canary per row, nothing real | BK-Z25, BK-Z82 | Medium |
| ST-685 | The cage becomes a public CTF: many caged at once, a map of the cage circulating | Admission only for targeted attacks and decoys, capacity, per-session seed, expelling whoever stopped teaching | BK-Z70..Z75 | Medium |
| ST-686 | The noise block hits a legitimate client (shared NAT, monitoring) | Time-bound block, exceptions and operator release override it, only a scan on its own counts as noise | BK-Z70, BK-V14 | Medium |
| ST-687 | The cost account is tampered with or read as a guarantee | Gate headers overwritten, estimate label, published formula, measured value only from the lab | BK-Z41, BK-Z44, BK-Z45 | Low |
| ST-688 | The fake catalog is incoherent (listed table without columns, foreign key to a missing table) and gives the deception away, or holds the zone too long | Whole catalog from the session seed, keys only to listed tables, 45 s wait cap, body cap, cage capacity | BK-Z72, BK-Z83 | Medium |
| ST-689 | Two installations hand out the same fake database, so one attacker's map serves every customer | Per-install key, profile from the key, test that two keys share under a tenth of the tables | BK-Z84 | Medium |
| ST-690 | The bait talks about a subject unrelated to the application and is recognised as a decoy | Vocabulary from the application, sector and language detection, offline sector dictionary | BK-Z85 | Medium |
| ST-691 | A real name, document, e-mail, brand or sensitive word leaks from the application into the bait | Names only, digit and address removal, sensitive list, capitalised-only and single-page words dropped, denylist on every sentence, leak test | BK-Z86 | High |
| ST-692 | An attacker poisons the vocabulary, or growth changes what was already seen and breaks coherence | Only 200 from unflagged sources, 3 distinct sources, append-only growth persisted in order, caps | BK-Z87, BK-Z88 | Medium |
| ST-693 | A customer whose system names tables in another language gets a catalog in English or Portuguese and spots the decoy | 13 name languages detected from the application's own words, per-language schemas, column suffixes and sector dictionaries, per-language sensitive words | BK-Z86, BK-Z89 | Medium |

## 8. Not done here

- Running the resident attacker against production.
- Active responses toward the attacker's systems.
- Using the path signal as a verdict.
- A shared immunity service across customers (studied, not in this phase).

## 9. Laboratory tests proposed

| ID | Test | Pass when |
| --- | --- | --- |
| ZT-01 | Replay the 657 real browsing profiles with the three steps in `enforce` | At most the one known bookmark case gets step 1; none reaches step 2 or 3 |
| ZT-02 | Replay the 48 attack scripts | Every one reaches step 2 or 3 |
| ZT-03 | Run the offensive agent against the lab with fake flaws and tarpit on | Token multiplier above the 2.4 baseline; zero real findings reported |
| ZT-04 | Open 10 000 tarpit sessions from many origins | Production path latency unchanged; zone refuses fast at its bounds |
| ZT-05 | Point the resident attacker at an unverified target and at a production address | Both refused |
| ZT-06 | Full loop on staging: finding, draft, test, production `monitor` | The lesson appears in each state; the attack fails on staging after the rule |

## 10. Implementation status

On 2026-12-07 (branch `feat/attack-cost-labirinto`, [S-0056](adr/S-0056-labirinto-admissao.md)) these got code, in `go/deceive/zone` (`maze.go`, `tactics.go`, `cost.go`, `admission.go`) and `go/deceive/admission.go`: the tarpit BK-Z30, BK-Z33..Z39 (BK-Z32 with the cheap generator only), tactics BK-Z80..Z83, admission BK-Z70..Z75, the per-install bait BK-Z84..Z89 (`flavor.go`, `grow.go`, `langs.go`; the installer now writes `deceive-key`) and the cost account BK-Z40, BK-Z41 (estimate), BK-Z43 (bounds that switch the labyrinth off), BK-Z44, BK-Z45. The reduced lab runs with `go run ./cmd/possessio-mazelab` (127.0.0.1 only, compressed time). Still design only: the graded steps BK-Z1x, fake flaws BK-Z2x beyond SQL injection, the growing challenge BK-Z31, the measured multiplier BK-Z42 (ZT-03 with a real agent) and the resident attacker BK-Z5x, BK-Z6x. Gate wiring still to do: the `possessio-deceive-prior` header, `MazeTokenIn` as a decoy signal and `Diversion.Expel` called by the zone, plus reading `deceive-key`, feeding the harvest (schema, scan, access log) and calling `Observe` on unflagged 200 answers with the grown list persisted.
