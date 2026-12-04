# Decision register

> Status: **v0.13.4 — 2026-12-04.** The decision register. D1–D40.

Product decisions that constrain the code, with the reasoning and the rejected
alternatives. Modelled on `maintainability-agent`'s register, which exists
because *a decision that lists only the chosen path is a rationalization*.

A decision belongs here when it settles a question the code alone cannot
answer. Defects belong in [`release-blockers.md`](release-blockers.md);
architecture belongs in [`architecture.md`](architecture.md); intent belongs in
[`product-intent.md`](product-intent.md).

| # | Decision | Date | State |
| --- | --- | --- | --- |
| D1 | The line is at executing what the tree supplies, not at distrusting repositories | 2026-09-08 | Accepted |
| D2 | Unknown configuration keys are rejected, not ignored | 2026-09-08 | Accepted |
| D3 | The MA Security pillar is fed by an artifact, not by MA executing this tool | 2026-09-08 | **Amended 2026-09-13** — MA runs this tool; the artifact contract is unchanged; no package dependency |
| D4 | A failing security audit fails MA's CI | 2026-09-08 | Accepted |
| D5 | The condition scale must be calibrated against a corpus before it is trusted | 2026-09-08 | **Closed** by D16 and D17 |
| D6 | Scanner licences are judged by mechanism, not by name | 2026-09-08 | Accepted |
| D7 | The project declares a minimum tool floor, and defaults to it | 2026-09-08 | Accepted |
| D8 | Floor tools have a cadence; repository-level ones arrive by import | 2026-09-08 | Accepted |
| D9 | Our ruleset is the offline floor, bounded to language primitives | 2026-09-09 | Accepted |
| D10 | Rules ship as a versioned, digest-identified profile | 2026-09-09 | Accepted |
| D11 | Author a rule only where no floor scanner already covers it | 2026-09-09 | Accepted |
| D12 | The coverage check, run for the other four languages | 2026-09-09 | Accepted |
| D13 | Adapters state their outcome; nothing infers it from a finding's name | 2026-09-09 | Accepted |
| D14 | Parsers are tested against real captured output, and the gap is declared | 2026-09-09 | Accepted |
| D15 | A scanner's severity is not a measure of consequence, and nothing may rank on it | 2026-09-11 | Accepted |
| D16 | The grade is a density, and the gate is what catches a vulnerability | 2026-09-11 | Accepted — amended by D17 |
| D17 | Calibrated against both populations; `secrets` is a count, and three bands are unmeasurable | 2026-09-11 | Accepted — closes D5 |
| D18 | Our output is never our input; a variable reference is not a credential | 2026-09-11 | Accepted |
| D19 | `scoring_model`: the instrument says when it changed, and a digest holds it honest | 2026-09-11 | Accepted — schema v2 |
| D20 | A finding's path is repository-relative, set in one place | 2026-09-14 | Accepted — replaces D5's absolute-path convention |
| D21 | A suppression glob means what an exclude pattern means | 2026-09-14 | Accepted |
| D22 | What reaches code scanning is what should become an alert | 2026-09-14 | Accepted |
| D23 | Nothing to scan is not a failure to scan | 2026-09-17 | Accepted |
| D24 | A project may declare what it is, and be reported rather than scored | 2026-09-18 | Accepted |
| D25 | A declared axis states its reason on the page, or it is not a disclosure | 2026-09-18 | Accepted |
| D26 | This tool stands alone; feeding the sibling is an integration, not a purpose | 2026-09-18 | Accepted |
| D27 | The work order is available as facts, not only as prose | 2026-09-19 | Accepted |
| D28 | A declared capability's findings are not patch targets | 2026-09-20 | Accepted — **extended 2026-12-04** to SARIF suppressions |
| D29 | An untrusted config does not choose a scanner's command | 2026-10-02 | Accepted |
| D30 | An adapter judges its own tool's exit codes, and `_exec` judges none | 2026-10-02 | Accepted |
| D31 | An overriding CWE decides the OWASP category derived from it | 2026-10-02 | Accepted |
| D32 | The audited tree does not grade itself | 2026-10-02 | Accepted (amended 2026-10-04) |
| D33 | A run that scanned nothing is ungraded, not perfect | 2026-10-04 | Accepted |
| D34 | An adapter declares whether it honours `exclude_patterns` | 2026-10-04 | Accepted |
| D35 | Coverage names a language nothing read; depth is still open | 2026-10-05 | Accepted, with an open question |
| D36 | Translated READMEs are short pages, not full translations | 2026-10-30 | Accepted |
| D37 | A pull request runs each test once; the Python matrix runs on release tags | 2026-10-31 | Accepted |
| D38 | A release starts from a version bump on main, publishes on approval, then tags | 2026-10-31 | Accepted |
| D39 | A new feature states its material improvement, with evidence, before it is built | 2026-12-04 | Accepted |
| D40 | No new language support without a compelling case put to the product owner first | 2026-12-04 | Accepted |

---

## D1 — The line is at executing what the tree supplies

**Question.** Are audited repositories trusted? `threat-model.md` called
repository content untrusted *and* called the operator the author of the
config, while `secure-code-agent.json` normally lives in the audited tree. Both
could not be true, and the code took the permissive reading — a relative
`scanners.<name>.command` resolved under the audit target and was executed.

This is the same question `maintainability-agent` faced in its security queue,
where eslint executed the tree's own configuration while `SECURITY.md` said the
agent does not execute scanned code.

**Options.**

1. *Repositories are trusted.* Correct the docs to say so. Cheap and honest, but
   narrows who can safely run the tool — and this tool's whole purpose is
   auditing code you have reason to doubt.
2. *Repositories are untrusted.* Refuse all repository-supplied configuration.
   Costs the documented tree-local interpreter workflow, which is a real
   product change for a legitimate use.

**Decision — neither framing; the line moved.** MA drew its line at *executing
code* rather than at trusting repositories, and the same line is correct here.
Configuration is an instruction to execute, so:

- A config **outside** the tree is an operator artifact and may name a
  tree-local interpreter — the documented workflow survives.
- A config **inside** the tree is repository content, and a command it names
  that also resolves inside the tree is refused. The scanner reports
  `unavailable`, which fails required coverage rather than skipping quietly.
- `--trust-target-config` is the operator's explicit opt-in, and is
  **command-line only**: a config file cannot grant itself the trust the flag
  exists to withhold.

**Consequence.** The containment check runs on the resolved path from every
resolution route, not just the relative-path branch, because `PATH` can contain
`.` or a tree-local directory.

## D2 — Unknown configuration keys are rejected, not ignored

**Question.** `secure-code-agent.schema.json` declares
`additionalProperties: false`, but the runtime loader ignored unknown keys. The
schema is not enforced at runtime ([`architecture.md`](architecture.md) §3), so
the two disagreed.

**Decision.** The loader rejects unknown top-level keys. A key this tool does
not read cannot change what it does, so a config that names one is either a
typo that silently disabled a gate, or an assertion of a privilege that was
never granted. Both deserve an error rather than silence. Keys withdrawn on
purpose — `asvs_level` — keep their specific reason instead of the generic
message.

**Consequence.** Two sources of truth remain. Generation was the intended
fix and was rejected on inspection: the schema is nested where `Config` is
flat — `paths.include_extensions` and `paths.exclude_patterns` are one JSON
object and two dataclass fields, and `gates`/`outputs` are free-form dicts with
no dataclass at all — so generating either from the other means a mapping layer
that would itself be a third source of truth. They are held in step by
`tests/unit/test_contract_sync.py` instead, which asserts the loader and the
schema accept the same keys at both the top level and the per-scanner level,
and that no `Config` field is settable only by editing source. Enforcement
rather than generation, and the reason recorded rather than the intent
restated.

## D3 — The MA Security pillar is fed by an artifact

**Question.** `maintainability-agent` declares Security as a `DELEGATED` pillar
naming this tool ([MA ADR 007](https://github.com/marshallguillory86/maintainability-agent/blob/main/docs/adr-007-pillars-and-practice.md)
§1), but has no ingestion path. Should MA execute `secure-code-agent`, or
ingest an artifact it produces?

**Decision.** This tool writes `security-pillar.json`; MA ingests it via
`--security-pillar <path>`.

**Built 2026-09-09.** `--security-pillar <path>` emits it; the contract is
[`ma-integration.md`](ma-integration.md). The document carries MA's own two
axes — practice level from configuration and CI, code condition from the
scanners — and never their mean. Everything structural is reused rather than
re-derived: the scope vocabulary, the posture matrix and its thresholds come
from MA's `_pillars.py`, and the maturity rubric with its `MAX_WITHOUT_CI` cap
from `_practice.py`. Two tools reporting "level 3" or "healthy" about the same
repository must mean the same thing by it.

Copied by value, not imported. A dependency edge between the two packages would
make them releasable only together, which is the property MA's ADR 008 protects
when it refuses a combined MCP server. `test_posture_matches_mas_matrix` is
what keeps the copies honest.

**`condition` is null whenever coverage is incomplete**, and this is the half
that matters most. Our score is a rate over findings, so removing scanners
removes findings and the number rises — measured once at 0.00/F to 5.00/A+.
Handing that to MA would launder an unscanned repository into a pillar report
that looks measured. A perfect practice level with no evidence reports
`unverified`, never `healthy`.

**Why not have MA execute this tool.** MA's P1 keeps analysis free of network
access and tool acquisition opt-in. Shelling out would put a network-capable
scanner orchestrator inside MA's deterministic core and import this tool's
trust boundary — including D1 — into MA's. Artifact ingestion matches MA's
existing adapter rule: *ingest tool output, preserve provenance.*

**Amended 2026-09-13 — MA runs this tool.** Decided by Marshall with MA's
[D177](https://github.com/marshallguillory86/maintainability-agent/blob/main/docs/defect-register-chat-surface.md).
The artifact path left the pillar measured only where some other process had
written the document first. CI did; nothing else did, and an audit through
MA's chat door never could — so the pillar was unmeasured everywhere a person
asked for it. From MA 3.7.0 every MA audit runs `secure-code-agent`. What this
decision protected, and what holds now:

- **The contract is unchanged.** MA still reads `security-pillar.json`,
  schema v2, and still trusts none of its own numbers over it.
- **No dependency edge.** MA 3.7.0 did add one, pinned below this tool's
  current release, and within the day it downgraded a machine's install and put
  this project's `mcp<2` extra beside MA's `mcp>=2`. MA 3.7.2 removed it: MA
  runs whichever release is installed within a supported range and reports a
  missing or out-of-range one. Both tools stay independently releasable, which
  is the property the paragraph above named.
- **This tool's trust boundary stays its own.** MA runs it as a child through
  MA's single runner, passes no configuration of its own — an outside config is
  trusted to name executables in the tree (D1) — and redirects every
  report out of the audited tree. The one write it cannot redirect,
  `.secure-code/history.jsonl`, is declared in MA's MCP write boundary.
- **Network.** The scanners this tool orchestrates may reach the network; MA's
  P1 already states that it does not police child analyzers' sockets and does
  not transmit the audited source. That is the trade accepted here, stated
  rather than assumed.
- **`--security-pillar` is still supported** for pipelines that run this tool
  as its own gated step, as MA's CI does; MA then uses that document and does
  not run the tool again. A document sitting in the audited tree is no longer
  read on its own authority.

## D4 — A failing security audit fails MA's CI

**Decision.** When the Security pillar reports a failure, MA's CI fails.

**This diverges from MA precedent, deliberately.** [MA ADR 002](https://github.com/marshallguillory86/maintainability-agent/blob/main/docs/adr-002-null-verified-grade-in-ci.md)
rejected coupling `verified_grade` to `--fail-on-gate` on the grounds that it
would turn a hard-finding gate into an evidence-completeness gate — *"a new CLI
contract, not a consequence."* That reasoning still holds; the contract is
being changed on purpose rather than by accident, and it is recorded here so
the divergence is visible to whoever implements it.

**Open sub-question.** Whether *insufficient evidence* fails CI, or only
*findings*, is not settled by this decision. D5 bears on it: gating on a scale
nobody has calibrated would fail builds on an arbitrary threshold.

## D5 — The condition scale must be calibrated

**Question.** `_LETTER_GRADE_TABLE` carries the comment *"mirrors
maintainability-agent"*. It borrowed MA's **bands** without MA's **calibration
study**, and the `sqrt(LOC/1000)` dampener is an invented normalizer with no
corpus behind it. Nobody has established that A+ means anything.

MA learned this the expensive way at 0.5.0: absolute finding counts graded
repository *size*, scoring Django, pytest, black, tornado, httpx, lodash,
svelte and fastapi all at 0.0/F while a 53-file toy scored 4.6/A. The fix was
rates, normalized per dimension, calibrated so the corpus median earns a B.

**State: CLOSED — 2026-09-11, by D16 (the normalizer) and D17 (the corpus,
the `secrets` exception, and what the bands can and cannot mean).** The
history below is kept because the route matters: each narrowing was wrong in a
way the next measurement caught, and the register is the record of that.

**State (historical): open, and narrowed to one question.** See
[`calibration.md`](calibration.md) for the study and
[`calibration/`](../calibration/README.md) for the harness and pinned corpus.

**What the study found, in the end: most of the floor was our own bug.** The
corpus median moved **0.00 (F) → 4.37 (A−)**, and every round of that except
the last was a defect in this tool rather than a property of the code it read.

The largest single one: **gitleaks reports repository-relative paths and every
other scanner reports absolute ones**, and every consumer that asked "where is
this?" resolved a relative path against the process working directory. So
`exclude_patterns` silently did not apply to gitleaks findings at all, and
every gitleaks finding scored as primary-tree wherever it lived — four
`tests/certs/*.key` files held `requests` at F, six documentation examples held
`flask` at F. Separately, `**/` did not match at depth zero, so `**/*_test.go`
never matched a root-level `context_test.go` and three of Gin's four
"production" secrets were test fixtures. Gin: **F → A+**. (The fix made every
path absolute. D20 replaces that with repository-relative paths, set once,
after absolute paths turned out to break suppressions and baseline identity.)

**The inputs are now all answered.** The primary tree is scored; the test tree
and documentation are reported beside it and gated where the operator names
the category; dependencies are their own axis, gated but not graded as code
condition. Secrets are no longer force-scored onto the primary axis — nothing
static separates a live credential from a test certificate, so they are gated
from any axis rather than graded from all of them.

**An earlier revision of this entry claimed the residue was all true
positives and that the remaining question was what a grade should mean. That
was wrong.** Checking that a construct is present is not checking that a
defect is present. Django's "hardcoded passwords" are `EMAIL_HOST_PASSWORD =
""` and `SECRET_KEY = ""` — empty defaults. Its "SQL injection" hits include
an `ImproperlyConfigured` error message and a parameterised `cursor.execute`.
Its 56 `mark_safe` hits are the admin rendering its own escaped output.

A tool that grades Django, FastAPI, httpx and Flask all F is measuring how
talkative Bandit is on large Python codebases. That is the failure this
decision exists to prevent, and it was a defect to fix rather than a
judgement call to escalate.

**Fixed: repeats of one rule saturate.** Sorted worst-first, a rule's k-th
hit counts `weight / sqrt(k)`. Repositories at F went from four to two, httpx
F to B-, fastapi F to C, requests B- to B+, and none scored lower. The first
formulation broke P3 — `mean(weight) * sqrt(n)` let nine extra LOW findings
*improve* a grade — and is pinned against by a monotonicity test.

**Open at the time, and now concrete** — closed by D16. Django and Flask remained at F because of
`sqrt(LOC/1000)`, under which the largest repository in the corpus ranks
worst: django 15.53 normalized against flask 9.12, inverting to 1.29 and 3.17
per-kLOC. That is size bias in the normalizer meant to remove it.

**Corpus coverage was the blocker, and fixing it largely answered the
question.** Six of fourteen repositories were scoring near-perfectly because
they were *unexamined* rather than clean. Two causes, and only one was
structural:

*Environment.* `njsscan` and `rubocop` were simply not installed, so
JavaScript and Ruby had no scanner that reads them. Python repositories were
producing 712 to 5,107 real findings each against nought to four for
everything else — three orders of magnitude, none of it about those projects
being cleaner. Installing both moved `axios` 5.00 → 4.38, `lodash`
4.59 → 4.48 and `sinatra` 3.10 → 2.79.

*Structural, and already decided.* D12 records why Go and Java cannot be
read at all: gosec analyses Go by invoking the target's own build tooling,
PMD covers none of the patterns, SpotBugs needs compiled bytecode. Four
repositories stay unreadable.

Those four were still in the median and holding it up — **their own median is
5.00**, four perfect scores for repositories nobody looked at. The study now
applies the product's own rule to itself (P7: score only where enough was
examined) and reports the distribution over the examined set, naming what it
left out.

| set | n | median |
| --- | ---: | --- |
| examined | 10 | **3.38** |
| unexamined | 4 | 5.00 |
| all fourteen | 14 | 4.37 |

**3.38 is in the B band, which is the target.** `maintainability-agent`
calibrates so a mature-OSS corpus medians at a B, this corpus does so
already, and the spread across the examined ten runs 0.00, 0.44, 2.47, 2.58,
2.79, 3.98, 4.38, 4.48, 4.61, 5.00 — a distribution rather than the cliff it
was this morning. No band edge needs moving to achieve that.

**What remains is one repository, not the scale.** Django still reads 0.00
under `sqrt(LOC/1000)`, which ranks the largest repository in the corpus
worst — 15.53 normalized against Flask's 9.12, inverting to 1.29 and 3.17
per-kLOC. That is size bias in the normalizer meant to remove it, and it is
now a single identified defect rather than an uncalibrated scale. It is still
not changed here, because switching to per-kLOC weakens the gate: a synthetic
1,939-line repository carrying SQL injection, command injection,
`pickle.loads`, `yaml.load`, `eval`, MD5 and hardcoded credentials scores
0.00 F today and would land near D.

**Open at the time — band edges** — closed by D17, which found the blocker
was that this corpus had no bad end to place D and F against. The centre was
already defensible: 4.37 (A−) against
MA's 4.0 target. The *distribution* is not — nine repositories at 4.15 or
better, four at 0.15 or worse, almost nothing between. That cliff comes from
clamping a linear slope at zero, not from the inputs.

Two adjustments were measured and neither is adopted. **√n per rule** — one
rule firing 81 times as one strongly-evidenced fact rather than 81 defects —
is the only lever that moves the floored repositories (median 4.56, one at F).
It must not be adopted to hit a target, because the target is already met and
√n overshoots it; the argument has to be that repeated identical findings are
correlated evidence, which is a claim about what a rule count means.

**An earlier version of this study was wrong and is corrected in place.** It
filtered test findings out of the numerator while still dividing by the whole
tree's LOC, and reported a median of 3.10 — a B — that the corrected
measurement does not support. That is the same numerator/denominator mismatch
`exclude_patterns` caused once already, reproduced in the tool built to
measure it. Doing the split inside the product is what makes it unavailable.

Until band edges are chosen the scale is uncalibrated, and anything consuming
it (D3, D4) should treat it as such.

## D6 — Scanner licences are judged by mechanism, not by name

**Question.** `CONTRIBUTING.md` required every scanner to be
*"MIT/Apache-2.0/BSD licensed (no GPL — license-surface contamination)"*. Two
shipped tools violated it — TruffleHog is AGPL-3.0, Hadolint is GPL-3.0 — and
neither caused a problem. A rule that is stated, violated, and harmless is
worse than no rule: it teaches people that the rules are decorative.

**Was the rule right?** No, for this architecture. Copyleft reaches a combined
work through linking, vendoring or bundling. This tool does none of those — it
runs `subprocess.run(args=[...], shell=False)` and reads JSON back. Separate
processes exchanging arguments and output are separate programs. The
"never install anything" principle compounds it: the operator installs the
scanner, so there is no distribution by us at all, and most copyleft
obligations attach at distribution.

**Decision.** Three criteria keyed to mechanism:

1. Any OSI-approved licence is acceptable for a tool invoked as a subprocess
   and never distributed. Linking, vendoring or bundling still requires a
   permissive licence.
2. AGPL tools are optional and off by default — so we do not silently hand a
   hosted-service source-offer obligation to an adopter, and so adopters whose
   policy excludes AGPL are not blocked.
3. Rule content and data are licensed separately from engines and checked
   separately.

**Criterion 3 exists because of a live case the old rule missed entirely.**
Semgrep's engine is LGPL-2.1, but Semgrep-maintained registry rules moved to
the Semgrep Rules Licence in December 2024 — internal, non-competing, non-SaaS
use only. `--config=auto` fetches those. A security tool that is arguably a
competing product, and that someone may run as a service, was pulling rules
under a licence restricting exactly those two uses. A licence rule about
engines could never have caught it. The offline ruleset this project ships is
its own work and is unaffected.

**Consequence.** TruffleHog and Hadolint become documented opt-in choices
rather than silent violations. This is engineering reasoning about how the
licences apply to this architecture, not legal advice; the Semgrep rules
licence in particular is worth confirming with counsel before it is relied on
commercially.

## D7 — The project declares a minimum tool floor, and defaults to it

**Question.** Every registered scanner defaulted to enabled, `require_scanners`
was per-repository config with no floor, and this repository's own audit ran
three of twelve tools. A tool whose purpose is determining whether code is
secure was checking itself with Bandit, pip-audit and a regex pack — and
nothing in the product said that was too few.

**Decision.** `scanners/floor.py` declares the minimum set, the tools
deliberately left out, and the reason for each. Two rules keep it honest:

- **A floor tool that does not apply is not a gap.** Applicability is declared
  per tool and evaluated against what the tree actually contains, so a
  single-language repository is not permanently incomplete. An alarm that is
  always on is not an alarm.
- **Overlap must earn its place.** Four tools reporting one CVE is not four
  times the assurance; it is one finding counted four times in a score that
  normalizes over findings.

The floor: `builtin_rules`, `bandit`, `semgrep`, `pip_audit`, `osv_scanner`,
`gitleaks`, `checkov`, `trivy`, `scorecard`. Opt-in: `trufflehog` (duplicates
gitleaks for detection; AGPL; verification is the genuine gain), `hadolint`
(overlaps checkov and trivy; GPL), `npm_audit` (osv_scanner covers the same
advisories with fewer false positives and without needing Node).

> Membership has changed since: [D12](#d12--the-coverage-check-run-for-the-other-four-languages)
> adds `njsscan` and `rubocop` to the floor and `gosec` to the opt-in set.
> `scanners/floor.py` is the authority; this paragraph is the reasoning at the
> time the floor was declared.

`gates.require_scanners: ["floor"]` requires the declared set without
enumerating it, so the membership stays maintained here rather than copied
into every repository's config and left to rot.

**First run found two defects the old three-scanner setup could not expose.**
Scorecard timed out at the 600s default because it makes dozens of GitHub API
calls, and its version probe printed `Error: unknown flag: --version` into the
version column of a report that otherwise claimed it ran fine. Adapters now
declare their own timeout default, and a nonzero version probe reports no
version rather than an error string. That is the floor doing its job on day
one: more tools running is more of the tool under test.

## D8 — Floor tools have a cadence, and repository-level ones arrive by import

**Question.** The floor's first CI run failed on Scorecard, twice. It timed out
at 600s, and again at 1800s: against this repository it takes over half an
hour, because it makes dozens of GitHub API calls. Raising the timeout again
would have made every pull request wait thirty minutes.

**The timeout was never the problem.** Scorecard answers questions about the
*repository* — branch protection, release signing, token scopes, dependency
pinning. Those answers do not move between commits. Asking them on every change
is asking the wrong question at the wrong rate, and no timeout value fixes a
cadence mismatch.

**Decision.** `ToolPolicy` gains a cadence. `commit` tools answer questions
about the code in front of them and run in the per-change gate. `repository`
tools run on their own schedule and reach the audit as an imported SARIF —
which is D3's rule applied to ourselves rather than only to consumers.

Scorecard is the first repository-cadence tool. It stays **in the floor** —
demoting it to optional would concede the supply-chain domain by default, which
is what the floor exists to prevent. `.github/workflows/supply-chain.yml` runs
it weekly and on pushes to `main`, publishes SARIF to code scanning, and
retains the artifact for `--sarif-import scorecard=…`.

**Deferred is not silent.** A floor tool a run does not evaluate is named in
preflight and in the report — `· scorecard deferred repository cadence` —
because an omission the reader cannot see is indistinguishable from a pass, and
that is the failure this project exists to remove.

**Consequence.** Imported Scorecard coverage is `unverified` per D3: an
artifact we did not watch being produced. That is the correct label, and it is
visible in every output.

## D9 — Our ruleset is the offline floor, bounded to language primitives

**Question.** `product-intent.md` §5 principle 2 said *"no parallel ruleset
competing with Semgrep or Bandit."* We ship two rulesets — the built-in regex
pack and the offline Semgrep profile — so the principle was already violated
the day it was written. Meanwhile `--config=auto` fetches registry rules under
the Semgrep Rules Licence, which permits internal, non-competing, non-SaaS use
only, and this project is arguably a competing security product.

**Marshall's ruling (2026-09-09):** *"Our ruleset is the offline floor, not a
competitor. Its job is: when there is no network and no registry, you still get
the highest-consequence patterns."* Online, the maintained registries do the
job, because online is where they are available.

**Why an escape hatch was not available.** OpenGrep is a healthy LGPL-2.1 fork
of the Semgrep engine, but `opengrep/opengrep-rules` — the permissively
licensed rules fork — has six stars and was last touched in November 2025.
There is no maintained, permissively licensed community ruleset to adopt, so
authoring is the only path that resolves the licence question.

**The bound, and why it is enforceable.** Maintenance cost is driven by rule
*shape*, not rule count:

- **Language primitives** — `shell=True`, `eval`, `pickle.loads`,
  `hashlib.md5`, `verify=False` — are constructs the language itself provides.
  They have not changed in a decade and will not. Sixty of them is an asset.
- **Framework APIs** — Django ORM internals, Express middleware, Spring
  annotations — rot with every framework release. That is where a funded rules
  team earns its keep and where a one-maintainer project bleeds.

So the offline profile takes primitives and **refuses framework rules**, and
`test_the_offline_profile_refuses_framework_rules` fails the build on a rule
that names one. A bound enforced only in review is not a bound.

**What makes a small set worth having.** Not count. Every rule carries a CWE,
an OWASP bucket, a confidence and a version, and every rule has a positive
fixture it must flag *and* a negative fixture it must not. Registry rules
deliver CWEs inconsistently — before this work every Semgrep finding arrived
with no CWE at all — and a fully mapped 26-rule set is worth more to a
standards-anchored tool than a partially mapped 3,000-rule one.

**Parity remains a non-goal.** A stale ruleset claiming to be a standard is
worse than a small one honestly labelled, and `docs/scanners.md` labels it.

## D10 — Rules ship as a versioned, digest-identified profile

**Question.** "Semgrep found three things" is not a claim anyone can check. A
result is only reproducible if you can say which rules produced it, and re-run
against the same baseline later.

**Decision.** The offline rules are a **profile** with an id, a version and a
digest, cited in scanner provenance as `sca-offline@1.0.0 (cff6cb1e5519)`.

This is the STIG benchmark model: a named baseline, a release number, and rules
that each carry their own version, so a finding can be cited and re-checked.

**The digest is the part that is evidence.** A version is an assertion by
whoever edited the file. A digest is computed from the bytes that actually ran.
Someone editing the ruleset inside an installed wheel leaves the version saying
1.0.0; the digest notices, and a test asserts it does.

**Bump the version when rules are added, removed, or change meaning.** A rule
whose pattern is broadened has changed meaning even with an unchanged id, and a
report citing an unchanged version after that claims a comparison it cannot
support.

## D11 — Author a rule only where no floor scanner already covers it

**Question.** `CONTRIBUTING.md` has forbidden "shipping a parallel ruleset to
Semgrep / Bandit / CodeQL" since the first commit. Marshall asked whether that
principle still made sense, since nobody remembered writing it.

**It made more sense than we credited, and it had just been violated.** The
principle's target was never rule-writing as such — it sits in a scope-creep
list beside "writing a new AST analyzer", "SaaS dashboard" and "telemetry". Its
target is **duplicating detection a scanner already does**, because then you
have built a worse version of that scanner and now maintain it.

**Measured, not argued.** Running Bandit against the profile's own fixture:

| | |
| --- | --- |
| Python rules in the profile | 19 |
| Fully or partly covered by Bandit | **17** |
| Genuinely unique | 2 |

Bandit found 23 distinct test types where the profile had 19 rules, including
`B113 request_without_timeout`, which the profile did not cover at all.

**Why the reasoning failed.** The rules were justified as "the offline floor".
That argument does not survive the observation that **Bandit is itself
offline** — Apache-2.0, no network, no registry. The offline/online framing was
imported from the Semgrep Rules Licence problem, which is real, and applied to
a language where a different tool had already solved it.

**Decision.** Author a rule only where no floor scanner already covers it. In
practice that means the profile covers what Bandit cannot read: JavaScript,
TypeScript, Go, Ruby and Java have no offline SAST in the floor at all. Python
is admitted only for gaps Bandit measurably leaves, and each such rule must
declare the gap in a `covers-gap` metadata field.

> **The second sentence was wrong, and D12 is the correction.** "JavaScript,
> TypeScript, Go, Ruby and Java have no offline SAST in the floor at all" was
> asserted without running any of those tools. njsscan and RuboCop both exist,
> both install offline, and both cover rules this decision let stand. The
> principle here survives intact; only the claim about which languages were
> uncovered was false. See
> [D12](#d12--the-coverage-check-run-for-the-other-four-languages).

**Enforced, not remembered.** `test_no_python_rule_duplicates_bandit` runs both
tools over the fixtures and fails on any Python rule flagging a line Bandit
already flags. `test_the_profile_covers_languages_the_floor_cannot_read_offline`
asserts the languages that justify the profile existing. A bound enforced only
in review is not a bound — the same conclusion D9 reached, applied to the
mistake D9 did not prevent.

**Consequence.** The profile went from 26 rules to 23, and became more valuable:
2 Python, 7 JavaScript/TypeScript, 5 Go, 4 Ruby, 5 Java. Smaller, no overlap,
and every rule covering something nothing else in the floor can see.

**A precision defect fell out of the same pass.** The Java command-execution
rule flagged `new ProcessBuilder(new String[]{...})` — the *recommended fix* —
as the defect. A rule that reports the remediation as the problem trains people
to ignore the rule. It is now narrowed to `Runtime.exec`.

## D12 — The coverage check, run for the other four languages

**Status.** Accepted, 2026-09-09.

D11 shrank the Python rules because Bandit already covered seventeen of
nineteen. It then justified the remaining twenty-one rules with a sentence that
was never tested: *"JavaScript, TypeScript, Go, Ruby and Java have no offline
SAST in the floor at all."* That is an assertion about tools that exist, made
without running any of them. The standing rule is that a built-in detector
requires a **proven** gap, and that the evidence is produced before the code,
not after. It was not. This is that check, run late.

**Method.** For each language, install the candidate FOSS tools and run them
against the same positive and negative fixtures the profile's own suite uses.
A rule is a duplicate when the tool flags the same line for the same primitive
with no framework context required. A tool that needs a framework shape, a
build, or a toolchain we do not provision does not count as coverage.

**Result.**

| Language | Tool | Licence | Ran | Covers | Leaves |
| --- | --- | --- | --- | --- | --- |
| JavaScript | njsscan 1.0.0 | LGPL-3.0-or-later | yes | `md5`, `Math.random`, `NODE_TLS_REJECT_UNAUTHORIZED` | `child_process.exec`, `eval`, `new Function`, `innerHTML` |
| Ruby | RuboCop 1.28.2 `--only Security` | MIT | yes | `eval`, `Marshal.load`, `YAML.load` | `system()` interpolation, `Digest::MD5` |
| Ruby | Brakeman | MIT | no | — | Rails-only; does not analyze plain Ruby |
| Go | gosec 2.29.0 | Apache-2.0 | **no** | — | requires the Go toolchain on the host |
| Java | PMD 7.7.0 | BSD-2-Clause | jar read | **none of the five** | all five |
| Java | SpotBugs / find-sec-bugs | LGPL-2.1 | no | — | requires compiled bytecode |

**Two tools cover ground we had written rules for, and both are clean.**
njsscan and RuboCop each produced zero findings on the negative fixtures, so
wiring them costs no precision. Under the standing rule the tool wins, so both
are wired and the rules give way to them: three are deleted outright
(`javascript.weak-hash`, `javascript.weak-random`,
`ruby.unsafe-deserialization`) and two are narrowed to the half the tool leaves
— `ruby.code-injection` drops plain `eval` and keeps `instance_eval` /
`class_eval`, and `javascript.tls-verification-disabled` drops the env-var form
and keeps the per-request `{rejectUnauthorized: false}`.

**Three boundaries are real, and each has a mechanism behind it.**

*njsscan's silence is structural, not incidental.* It has rules for `eval`,
`child_process.exec` and DOM XSS — they did not fire because they are taint
rules gated on an Express handler shape, `function ($REQ, $RES, ...)` with a
`$REQ.$QUERY` source. In a CLI script, a library, a build step or a Lambda
handler there is no such shape and the rules are quiet. Its TLS rule matches
only `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`; the far more common
per-request `{rejectUnauthorized: false}` is not covered, so that rule of ours
stays.

*gosec cannot read Go source on its own.* It loads packages through
`go list` and fails outright without the toolchain — `go command required, not
found`. The distinction that matters is **running the tool versus reading the
target**: every floor tool needs some runtime to execute itself, and that is
unremarkable. gosec is different in that analyzing a target means invoking
*that target's* build tooling. This is precisely the boundary MA's ADR-012
draws for SpotBugs, where needing a build makes a tool unavailable rather than
silently empty. So gosec is wired as an optional tool that declares why it may
not run, and njsscan and RuboCop — which parse source directly and need only
themselves — are in the floor.

*Java has no source-level FOSS SAST worth wiring.* PMD parses source and needs
no bytecode, but its entire Java security category is two rules,
`HardCodedCryptoKey` and `InsecureCryptoIv`, and neither touches
`Runtime.exec`, `readObject`, MD5, ECB or `java.util.Random`. Searching every
PMD Java category for those primitives returns only false leads — a rule about
`gc()`, one about `exit()`, one about JDBC result sets. Java is a proven gap.

**Consequence.** The profile drops from 23 rules to 20 and the floor gains two
tools that are better at their own languages than we would be: 5 Java, 5 Go,
5 JavaScript, 3 Ruby, 2 Python. The gap that remains is now measured rather
than assumed, and every rule in a language a floor tool can read has to name
the gap it covers in a `covers-gap` metadata field or fail the build.

**The lesson is the one D11 already recorded and did not generalize.** D11
caught the Python error and then repeated it in the same paragraph for four
other languages. Running the check on one language and asserting the result for
the rest is not evidence. The check is now automated per language in
`tests/unit/test_offline_ruleset.py`, so the next rule added to a language a
tool covers fails the build instead of surviving to a later audit.

## D13 — Adapters state their outcome; nothing infers it from a name

**Status.** Accepted, 2026-09-09. Closes [`architecture.md`](architecture.md) §2.

**Question.** An adapter used to signal what happened to it by *naming a
finding*: `bandit.tool_error` meant FAILED, `bandit.tool_timeout` meant
TIMED_OUT, and anything starting `pip_audit.no_` meant NOT_APPLICABLE.
`classify_execution` then reverse-engineered the intent by prefix matching, and
counted real findings by *exclusion* — everything not starting `<name>.tool_`.

**Why that was worth changing before adding features.** Nothing enforced the
protocol: no type, no test, no lint. The convention was documented only by
example, and fifteen adapters had been written at four different times. An
adapter naming a control finding wrongly produced a *security* finding
silently; a real finding whose id began with the scanner's name plus `no_`
became a false NOT_APPLICABLE, which a required-scanner gate escalated into a
hard build failure. The architecture audit ranked this first on
defect-elimination per hour, and most defects traded during recent review
cycles were downstream symptoms of it.

**Decision.** `Scanner.scan()` returns a `ScanResult` — outcome, findings,
reason, scope. Outcome constructors (`completed`, `failed`, `timed_out`,
`unavailable`, `not_applicable`) live on the base class and *derive* the
control finding from the outcome, so the two cannot disagree. A non-COMPLETED
result without a reason raises: a failed scanner with no reason reaches a
report as a blank cell, indistinguishable from one nobody asked about.

**`classify_execution` is deleted, not deprecated.** It still worked, and that
was the problem — a functioning string-parser left in the tree is an invitation
to wire the next adapter into it. `execution_from_result` replaces it and does
no decoding at all.

**Scope moved onto the adapter.** `cli.py` carried `if name != "pip_audit":
return None` because there was nowhere on an adapter to declare what it
covered. `Scanner.scope()` is that place; `pip_audit` reports its mode and
inputs, `semgrep` cites the offline rule profile by digest, everything else
returns None.

**Two live defects surfaced during the migration**, both of the predicted kind.
`trufflehog` and `npm_audit` could return real findings *alongside* a control
finding — twenty parsed secrets and three unreadable lines — and the old
classifier's early return recorded `finding_count=0` while those findings still
reached the report. The count and the report disagreed because neither was the
source of truth. `failed()` now takes the partial findings explicitly: they are
reported, and the outcome stays FAILED, because a partial audit is not an
audit. Separately, `pip_audit._parse` returned a control finding from a parsing
helper, making a leaf function the thing that decided the run's outcome; it
raises now, and the caller states the outcome.

**A regression I introduced and caught.** Folding per-input timeouts into the
same failure list cost `npm_audit` and `pip_audit` their TIMED_OUT outcome.
Both fail coverage, so no gate changed — but only one of them tells an operator
to raise the timeout. Timeouts are tracked separately again.

**Enforced, not remembered.** `tests/unit/test_scan_protocol.py` asserts every
registered scanner returns `ScanResult`, that a non-COMPLETED result carries a
reason, that a failed run keeps its findings and loses its count, and — by AST
walk over every adapter — that none of them hand-builds a control finding. The
last one was verified against a synthetic offender rather than assumed to work.

## D14 — Parsers are tested against real captured output, and the gap is declared

**Status.** Accepted, 2026-09-09. Closes [`architecture.md`](architecture.md) §4.

**Question.** This tool's entire job is parsing fifteen other tools' output
formats, and every parser was verified against hand-written mock output — which
means against *the author's belief about the format*, not the format. Two
instances of that class had already bitten: the OSV-Scanner v1→v2 CLI change
and `pip-audit --locked` semantics, both caught by hand during review.
`tests/integration/` was empty, and `CONTRIBUTING.md` had cited a
`test_scoring_drift.py` that never existed.

**Decision.** Commit genuine captured output per scanner under
`tests/fixtures/scanner-output/`, and drive each adapter against it. Captures
are produced by running the real tool against a small deliberately-vulnerable
tree; local paths are rewritten to `/repo` and `/home/user` and nothing else is
edited. On a scanner upgrade, recapture — a fixture hand-edited to make a test
pass is precisely the belief this stops trusting.

**Six of fifteen, and the other nine are named.** Only tools installable on the
capture host could produce real output: njsscan, RuboCop, gitleaks, gosec,
pip-audit and semgrep. Writing plausible-looking output for the rest would
recreate the defect being fixed, so the remainder sit in
`SCANNERS_WITHOUT_A_REAL_CAPTURE` with a reason each, and a test fails if that
list drifts out of step with the fixtures directory. A parser with no real
capture is a known risk; an undocumented one is the same silence this project
rejects everywhere else.

**The gosec capture is the valuable one.** It is that tool's genuine output on
a host with no Go toolchain: exit 1, well-formed JSON, `"Issues": []`,
`"Stats": {"files": 0}`, and the failure recorded only under `Golang errors`.
The test asserts the capture still demonstrates that shape before asserting the
adapter handles it — so if a future gosec stops behaving this way, the fixture
says so rather than the test quietly passing for a new reason.

**Scoring drift is pinned, not calibrated.** The model is a chain of judgement
calls — severity weights, the `sqrt(LOC/1000)` dampener, the grade table, the
letter bands — and changing any of them silently re-grades every repository
ever scanned, including accepted baselines. The new tests pin the output of
that chain, plus the properties that must survive any retuning: severity
ordering is monotonic, informational findings never move the grade, the overall
grade is the worst category rather than the mean, suppressed findings do not
count, and more findings never improve the score. A failure there means the
model changed and should be declared, not that something is broken.

**This is not D5.** Pinning an uncalibrated number does not calibrate it.
These prove the scale is *stable*. What establishes it is *correct* is D17,
which scores the scale against a corpus carrying both well-maintained code and
applications written to be vulnerable. Both are needed, and neither
substitutes for the other: D17 could pass while the scale silently drifted
between releases, and these pins could pass on a scale that ordered the two
populations at random.

## D15 — A scanner's severity is not a measure of consequence

**Status.** Accepted, 2026-09-11.

**Question.** Four separate problems were solved, or attempted, on the
assumption that a finding's `severity` says how dangerous it is. All four
failed the same way, and it took measuring them side by side to see they
were one problem.

| where | symptom |
| --- | --- |
| the score | Django graded F; the number tracked how talkative Bandit is |
| triage tiers | `B105` produced **0** useful hits in 22 across the corpus |
| a proposed severity floor | cannot separate httpx from a planted-vulnerability repo |
| proposed default gates | `critical`-only catches nothing; `critical`+`high` fails half of good code |

**What the field actually encodes.** A scanner's severity answers *"how
confident am I that this pattern is present and matters in general"*, not
*"how bad is this in your code"*. Bandit rates SQL injection **medium** and
`hashlib.md5` **high**. Every mechanism built on top of the field inherits
that, and each rediscovery looked like a fresh problem.

**The evidence, from the examined corpus and four controls.**

Six candidate rules for a severity floor. None separates:

| rule | corpus trips | vulnerable controls caught |
| --- | ---: | ---: |
| `sev>=HIGH` | 5/10 | 2/4 |
| `sev>=HIGH & conf=HIGH` | 3/10 | 2/4 |
| `top25` | 6/10 | 4/4 |
| `top25 & sev>=MEDIUM` | 5/10 | 4/4 |
| `top25 & sev>=HIGH` | 3/10 | 2/4 |

Anything catching SQL injection and `pickle.loads` — both rated *medium* —
also catches django, flask, jekyll, lodash and sinatra. A well-maintained
`httpx` carries one high-confidence HIGH finding; the deliberately
vulnerable 200k-line control carries two. `B324` (`hashlib.md5`) appears in
both: RFC-mandated digest authentication in one, an invented token function
in the other, identical signature.

Two candidate default gates, same wall:

| default | good repos failed | controls caught |
| --- | ---: | ---: |
| `fail_on_severity: ["critical"]` | 1/10 | **0/4** |
| `fail_on_severity: ["critical","high"]` | **5/10** | 2/4 |

**Decision.** Nothing may *rank consequence* by reading a scanner's
severity. Severity stays a weight in the score and a filter an operator can
configure — both are honest uses of "how confident is the tool" — but no
mechanism may claim to identify the dangerous findings from it.

**What works instead, measured.** `fail_on_new` — ratchet on regressions
rather than absolute state — does not read severity at all, and therefore
does not inherit the flaw. Through a full adoption lifecycle on a fixture
with pre-existing debt:

```
first run, no baseline      exit=1   (everything is new)
after --bump-baseline       exit=0   (debt accepted once)
SQL injection introduced    exit=1   <- the case severity gates miss
plus shell=True             exit=1
reverted                    exit=0
```

False positives are baselined once and never asked about again, which is
exactly the property a severity threshold cannot have.

**Not adopted as a default here.** The first run fails for every new
adopter, and choosing what a tool refuses to build on first contact is an
operator's decision rather than this register's. Recorded so the option is
argued from data when it is taken up.

**The consequence for design.** The only consequence-bearing signal in the
data is CWE Top-25 membership, which caught 4/4 controls — too broad alone
at 6/10 corpus trips, but it is the one input that is not the scanner's own
opinion. Anything future that needs to rank danger should start there, and
must be measured against both the corpus and known-vulnerable controls
before it ships.

---

## D16 — The grade is a density, and the gate is what catches a vulnerability

**Status:** Accepted · 2026-09-11 · supersedes the normalizer half of D5

**Context.** D5 recorded that `sqrt(LOC/1000)` was "an invented normalizer
with no corpus behind it", and the calibration study then showed what that
cost. Under it the ranking followed how *big* a repository is rather than how
much is wrong with it:

| repo | kLOC | weighted findings / kLOC | `sqrt` normalized |
| --- | ---: | ---: | ---: |
| django | 144.5 | 1.51 | **18.18** ← ranked worst |
| flask | 7.8 | **3.35** | 9.38 |
| fastapi | 23.8 | 1.60 | 7.81 |

Flask carried 2.2× Django's finding density and normalized at half the value.
Django sat fifth by density and first by penalty. Over the ten examined
repositories, Spearman correlation of grade against size was **−0.37**, while
correlation of density against size was **+0.12** — the number was tracking
size, which is the one thing the dampener exists to remove.

**Decision.** Divide by `LOC/1000` rather than `sqrt(LOC/1000)` — a straight
density, weighted findings per thousand lines of scanned code — and move the
grade slope from 0.5 to 1.5 with it. The two only mean anything together.

**Why 1.5.** It is the slope that holds D5's calibration target across the
examined corpus. Four normalizers were measured on the same pinned run:

```
  sqrt,   slope 0.5    median 3.36 (B)   F=2   spread 5.00
  linear, slope 0.5    median 4.40 (A-)  F=0   spread 1.67
  linear, slope 1.2    median 3.56 (B+)  F=1   spread 4.02
  linear, slope 1.5    median 3.20 (B)   F=1   spread 5.00   <- adopted
```

Linear at 0.5 compresses everything into A− and cannot discriminate. 1.5 keeps
the median in the B band and the full 0-to-5 spread, and fixes the ordering:
Spearman(LOC, grade) moves **−0.37 → +0.02**, and the worst-ranked repository
becomes the densest one rather than the largest one.

**The cost, stated rather than discovered later.** A large repository with a
handful of serious findings scores *better* than it did. Measured on a control
built for this — 135,841 lines of benign Python plus one module carrying SQL
injection, `shell=True`, `pickle.loads`, MD5 and `eval`, seven scored findings
in all:

```
old model (sqrt, slope 0.5)    3.86  B+
new model (linear, slope 1.5)  4.71  A
```

A single HIGH finding in a 100,000-line repository now grades 4.91 — A+. That
is arithmetically correct for a density and useless as an alarm. Note that the
old model called the same control B+, so this is a worsening of a number that
was never safe rather than the loss of one that was.

It is accepted because **the grade was never what catches a vulnerability**,
and pretending otherwise is what made it dangerous. On that same control, all
three of the things that do catch it fire — this is the actual output, not a
description of intent:

- the **work order** puts all seven in §FIX, `B602` first, each with file and
  line;
- the report header reads ``**Worst category:** `code_vulnerabilities` ``;
- the run exits `gate FAIL` on the default `fail_on_new` (D15).

A grade compresses a repository to one number so it can be compared against
another repository and against itself last week. D15 already established that
no severity-derived threshold can rank consequence; this records the
corresponding limit on the score. `docs/scoring.md` now says so in the worked
example, where the repository with a live SQL injection grades A−.

**Consequences.**

- Every grade the tool has ever emitted moves. Nothing in the wild consumes
  them yet, so no migration is provided and `history.jsonl` is left alone.
- `tests/integration/test_scoring_drift.py` passed unchanged through this,
  because every assertion in it was relational — `< 5.0`, `<= one`, "sorted
  descending" — and a relational assertion detects inversion, not drift. The
  model was re-tuned end to end and the drift test said nothing. Pinned
  values were added; that file's own docstring had promised them.
- `calibration/calibrate.py` carried its own `sqrt` divisor, its own `0.5`
  slope, and a flat per-category sum that predated rank-discount saturation.
  Its subtotal for Django read 488.06 against the product's 218.5. The
  divisor and slope are imported now and the saturation is pinned by
  `tests/unit/test_calibration_harness.py`.
- The study's headline line reported the median over all fourteen corpus
  repositories, six of which no scanner can read. That reported 4.58 where
  the examined set sat at 3.20 — P7 broken inside the study that exists to
  check the scale. It now reports the examined median and names the
  exclusion.

**Still open at the time — closed by D17.** The letter bands were still
borrowed from `maintainability-agent` without their own study. D17 gives them
one, and the answer is partly negative: two edges are measured and three bands
hold no observation at all.

---

## D17 — Calibrated against both populations; `secrets` is a count, and three bands are unmeasurable

**Status:** Accepted · 2026-09-11 · amends D16 · **closes D5**

**Context.** D16 fixed size bias and I checked it against the only corpus
there was — fourteen well-maintained OSS projects. `corpus.json` had stated
the flaw in that from its first version: *"these are all well-maintained OSS
projects with their own security processes. The distribution measured here is
cleaner than the population this tool will actually be pointed at."*

A scale with no bad end cannot be calibrated. There is nothing to place D and
F against, and D5's band question had been open for that reason since
2026-09-08.

**Decision, part one: the corpus gets a bad end.** Five applications written
to be vulnerable are pinned alongside the maintained half and tagged
`kind: vulnerable-by-design` — OWASP PyGoat, NodeGoat, railsgoat, WebGoat and
Juice Shop. They are cloned and read; none is ever executed. WebGoat is
included precisely because it stays **unexamined**: D12 records that no
offline SAST in the floor reads Java, and a deliberately-vulnerable Java
application reporting a clean score is the sharpest demonstration available of
why coverage is reported beside the grade and never folded into it.

Two measures come with them. **AUC** is the probability that a maintained
repository outscores a vulnerable-by-design one — 1.00 is perfect ordering,
0.50 is a coin toss. **Separation** is the worst maintained grade minus the
best vulnerable one; negative means the populations overlap and *no* band
table can tell them apart.

**What the anchors immediately showed: D16 had made it worse.**

```
                        AUC    separation
sqrt everywhere         0.91      -0.58
linear everywhere (D16) 0.80      -3.76
```

Juice Shop carries four hardcoded API keys and three private keys and graded
**B+**, while Flask — which has no secrets at all — graded **F**. I had
recommended the density change without this evidence, because the evidence did
not exist. It does now.

**Decision, part two: `secrets` is a count, not a rate.** Seven committed
credentials divided by 115,340 lines is how a training application built to be
insecure outscored a well-run library. A committed private key is one
committed private key whether the repository is a thousand lines or a million.
`secrets` normalizes by `sqrt(LOC/1000)`; every other category keeps the
straight density D16 established. Damped, not exempted — an absolute count
failed Django on two low-confidence hits:

```
variant                     AUC    separation   Spearman(LOC, grade)
linear everywhere (D16)     0.80      -3.76            +0.14
sqrt everywhere (pre-D16)   0.91      -0.58            -0.32
linear; secrets absolute    0.90      +0.00            -0.24
linear; secrets sqrt        1.00      +0.65            -0.01   <- adopted
```

The slope moves 1.5 → 1.3 with it. Slope cannot reorder anything, so it is
chosen on where the median lands and how much of the corpus clamps at 0.0 and
loses its tail. 1.3 is the largest slope keeping the maintained median inside
the B band while the populations stay apart.

**A mapping defect found by the same run.** Flask's F was partly doubles.
Bandit's `B102` (`exec`) was mapped to **CWE-78** — *OS* command injection,
the shell weakness `B602` covers — and `B307` (`eval`) had no curated entry so
it inherited the same wrong CWE from Bandit itself. Corroboration merges
across scanners on a shared CWE, so `B102` and this project's own
`sca.python.eval` never merged and one `exec(compile(...))` line scored twice.
Both are now CWE-95, matching the convention semgrep, RuboCop and the built-in
rules already used. `is_top25` follows the documented ChildOf relationship to
CWE-94 so that describing the weakness accurately is not what removes its
Top-25 weight.

**The result, measured on the pinned corpus.**

| | value |
| --- | ---: |
| AUC (maintained above vulnerable) | **1.00** |
| separation | **+1.26** |
| maintained median | **3.41 (B)** — D5's target |
| vulnerable median | **0.00 (F)** |
| Spearman(LOC, grade) | **−0.05** |

All four examined vulnerable-by-design applications grade F. The maintained
half spans D to A+.

**Decision, part three: three bands cannot be calibrated, and saying so is the
closure.** Testing every edge against the distribution rather than assuming:

- The **D/F edge at 1.00 falls inside the population gap** (0.00 → 1.26). This
  is the one edge that carries a decision, and it is measured.
- The **centre is measured**: well-maintained code medians at 3.41, in B.
- **A−, B and C contain no observation at all.** Nine bands cannot be
  supported by ten maintained repositories, and no larger corpus fixes it,
  because at that end of the scale the difference between two repositories is
  five findings versus eight in twenty thousand lines. No ground truth says
  one of those deserves A and the other A+.

So the band edges above D/F are **presentational granularity, not measured
thresholds**, and this register now says so. A B+ is not meaningfully better
than an A−. Reading the letter as though it resolves that finely is the
failure mode, and it is the same one D15 and D16 describe from other angles:
the score is second class. The work order is the product.

**Consequences.**

- `calibrate.py` reports the two populations apart, with AUC and separation,
  and refuses to print a pooled median — which would describe neither.
- The corpus is 19 repositories; a run is roughly six minutes.
- Cloning deliberately-vulnerable applications is now part of re-running the
  study. They are training material, they are never executed, and
  `calibration/.corpus/` is gitignored and excluded from the self-audit.
- **D5 is closed.**

---

## D18 — Our output is never our input; a variable reference is not a credential

**Status:** Accepted · 2026-09-11 · two precision defects reported from two repositories on one day

### Part one — stored analysis output is not source

`cli._own_artifacts` removes the paths the current run is about to write. That
already fixed the obvious case: an audit had scored the report it produced —
446KB of quoted findings, in which gitleaks duly found a "secret" at line
11,529.

It cannot see a **copy** kept somewhere else, and two independent reports of
that arrived on the same day:

- this repository scanned `calibration/.corpus`: fourteen cloned third-party
  projects, 556,808 LOC, 550 findings, all about code that is not ours;
- `maintainability-agent` scanned `tools/validation/reports/`: 957,219 LOC of
  stored audit output *about other repositories*, 4,929 findings, which
  **diluted five genuine criticals to an A−**.

A stored report is the worst possible input. It quotes findings verbatim —
snippets, redacted secrets and all — so it manufactures findings about
findings, and it inflates the LOC denominator that decides the grade at the
same time. Both halves of the error push in the same direction.

**Decision.** Every default output filename is excluded by default, anywhere
in the tree, plus the `.secure-code/` and `.maintainability/` state
directories. The patterns are *derived from* `DEFAULT_OUTPUTS` rather than
written out, so adding an output cannot leave a file this tool writes readable
by the next run; `tests/unit/test_output_is_never_input.py` enforces that
structurally, per the standing rule that an identified bug class ships a check
that blocks its recurrence.

**The deliberate limit.** `vendor/`, `third_party/` and their kin are **not**
excluded. Vendored code is deployed code, and hiding it by default would
suppress real vulnerabilities in precisely the place nobody is reading.
Stored analysis output is not code at all; that distinction is the whole
basis of this decision, and widening it to "things that are not really ours"
would give away the thing the tool is for.

An operator with reports under a path we cannot guess still has to configure
it — which is what MA did.

### Part two — a variable reference is not a credential

`gitleaks.curl-auth-user` fires CRITICAL on `curl -sS -u "$SONAR_TOKEN:"` in a
GitHub Actions workflow. No credential is present: `$SONAR_TOKEN` is how you
write *not* putting one there, and it is the recommended idiom. Five
occurrences on one repository. Reproduced here from a clean fixture, where
this machine's own pre-commit hook blocked the commit — a third independent
confirmation.

**This became more expensive the same day.** D17 made `secrets` count-like, so
one false critical now costs roughly two grade points on a 100,000-line
repository where it previously cost two tenths. Raising a category's weight
raises the cost of being wrong in it; this is the matching precision work, and
it should be read as part of D17 rather than separately.

**Decision.** A `secrets` finding whose source line holds a variable reference
and no literal credential is demoted to **§REVIEW**, with the reason stated in
the work order.

It reads the file, because gitleaks runs with `--redact` and the variable name
is exactly what got redacted — the message reads `curl -sS -u REDACTED`, so
the distinction is not recoverable from the finding alone. `verify._is_silenced`
already reads source back for a different question.

**Conservative in both directions, deliberately.**

- **REVIEW, never ACCEPT.** The finding stays in the work order, stays in the
  report, and still escalates through `fail_on_category: [secrets]` from any
  axis. Demotion reorders it; it does not silence it.
- **A reference plus a literal is still a leak.** `curl -u "$USER:hunter2Passw0rd"`
  is untouched. Half a line done correctly must not launder the other half.
- **Unreadable means unchanged.** A missing file, a line past the end, a
  directory, or a finding out of git history whose line the working tree no
  longer has — every one of those leaves the finding in §FIX. Absence of
  evidence is not evidence of a reference.

**Known miss, stated.** The literal test is the same dull shape
`_looks_like_a_credential` uses — twelve or more characters with a digit and
an uppercase letter — so an all-lowercase hex token such as `a3f9c2b1d4e5` is
not caught, and a line carrying both it and a variable reference would be
demoted to REVIEW. The error falls in the safe direction and the finding
remains visible.

**One note on how it was nearly shipped broken.** The first literal test was
`[A-Za-z0-9+/_-]{12,}`, which matches `//sonarcloud` inside
`https://sonarcloud.io/api` — `/` and `+` are base64 alphabet and every URL is
full of them. Every `curl` line carries a URL, so the demotion would never
have fired on the one case it was written for. The parametrized test caught it
on the first run.

---

## D19 — `scoring_model`: the instrument says when it changed

**Status:** Accepted · 2026-09-11 · schema v2 · agreed with the `maintainability-agent` maintainer

**Context.** D16 and D17 changed what a `condition` number means without
changing the shape of the document carrying it. MA stores that number in its
scan history, and nothing in the document let it tell the two models apart —
same schema, same fields, a different number for the same repository. MA's
D155 closed it by keying trend comparability on our **release version**.

That works and is far too broad. It opens a new series on *every* release of
this tool, including ones that change no scoring at all, and a signal that
fires constantly teaches people to ignore it. Documenting the noise in a
changelog is documenting a defect rather than closing it.

**Decision.** A top-level `scoring_model` integer, and `schema_version` 2.

- **Top-level, not inside `producer`.** `producer` says *who*; this says *what
  model*. A consumer keying on it should not reach through an identity block.
- **An integer, not a version string.** The only question is "same or
  different". An integer cannot be padded, compared as text, or read as
  ordering that means more than it does.
- **v2 is v1 plus one field.** Every v1 key keeps its name, type and meaning.

**Where the line falls.** Bump when a repository's condition could differ for
a reason that is not the repository: the normalizer, the slope, any weight
table, the letter bands, the rank discount, `COUNT_LIKE_CATEGORIES`, the
scanner floor, or the built-in rule profile (D10). Do not bump for
documentation, adapters, CLI flags, output formats, performance, or a parser
fix that does not change which findings are produced.

**A new rule bumps it, and that was the arguable case.** MA proposed exempting
rules that "only add findings without rescoring existing ones". That resolves
the other way by MA's own criterion: a repository containing
`yaml.unsafe_load` scores lower the day that rule ships, with no change to the
repository. Adding findings *is* rescoring, because the score is a function of
the finding set, and a user must not read "we can see more now" as "your code
got worse". D10 already gives the rule profile an id, a version and a digest,
so this half is identifiable rather than hand-waved.

**1 is reserved and is never emitted.** It denotes every release before the
field existed, and those releases do not share one model — the corroboration
merge, the rank discount and D16 all moved the numbers. A v1 document omits
the field and MA keys it on the release version, which fragments those
correctly. Nothing may back-fill a 1.

**A hand-maintained integer is a defect waiting to happen, so it is
enforced.** This project has already shipped exactly that: `pyproject.toml`
said 0.4.0 while `__version__` said 0.3.0, and the release verified the half
that was right. Here the failure is the invisible kind — every field still
validates while MA splices two models into one line.

`test_scoring_drift.py` therefore digests the weight tables, the bonus, the
slope, the letter bands, the count-like categories **and the output of the
real `score()` over a fixed matrix**, and pins that digest to `SCORING_MODEL`.
Constants are digested for a legible failure; the outputs are digested because
a formula can change with no constant moving — `normalize()` did exactly that
today. Both mutations were tested against the check before it was trusted:
changing `GRADE_SLOPE` and changing the normalizer's exponent each fail it.

Adding a digest row is how a model change is declared. Editing an existing row
is redefining what that number meant, which is a lie a reviewer can see.

**Rollout, and why there is no deadlock.** MA's reader accepts v1 and v2 and
keys on `scoring_model` when present, the producer version when absent. So
MA's reader lands first and nothing breaks while this tool still emits v1;
this tool then ships v2 whenever it is ready. Neither release blocks the
other — which is better than the strict ordering D18 recorded, and D18's rule
still governs any future bump where a consumer cannot fall back.

The v1→v2 transition itself breaks the series once, because the key changes
shape. That break is honest: it is the boundary where the instrument's
self-description changed, and it happens once.

---

## D20 — A finding's path is repository-relative, set in one place

**Status:** Accepted · 2026-09-14 · replaces the absolute-path convention D5 adopted · reported from `maintainability-agent`

**Context.** `maintainability-agent` runs this tool with an absolute scan
root. Its `.scignore.yaml` held a reviewed `gitleaks.curl-auth-user` entry
scoped by `paths:` to two workflow files, and all five findings came back
`suppressed: false` — live criticals behind a suppression someone had
reviewed. Bandit findings did the same. Checkov findings on the same run
matched their `paths:` entries.

The cause was not gitleaks. `Finding.file_path` had no single convention. D5
fixed a fail-open exclusion by making paths absolute in
`Scanner._rooted`, inside the adapter constructor. The two adapters that
build findings through SARIF ingest — Checkov and Trivy — never passed
through it and stayed relative, and so did `--sarif-import`. Consumers then
disagreed about what they were holding:

- `SuppressionRule.matches` ran a repository-relative `paths:` glob against
  `/Users/.../.github/workflows/x.yml`. It cannot match. This repository's own
  `.scignore.yaml` shows the workaround that grew around it: every glob opened
  with `*/` to swallow the checkout prefix.
- `Finding.make_fingerprint` hashed the absolute path. An identical tree at two
  locations produced different fingerprints for every finding, so a baseline or
  a `fingerprint:` suppression recorded on one machine matched nothing on
  another, or in CI.
- SARIF `artifactLocation.uri`, the Markdown report and the baseline's
  `file_path` published one machine's directory layout.
- `--changed-only`, the own-artifact exclusion and `--verify-against` scope
  resolved relative paths — Checkov's and Trivy's — against the process working
  directory, which is D5's defect arriving by the other door.

**Decision.** After intake, `Finding.file_path` is a POSIX path relative to the
repository root (`find_repo_root(target)`, the root `.scignore.yaml`, the
baseline and `--changed-only` already use), or an absolute path for a location
outside it. `findings.anchor` sets it, once, on everything scanners and SARIF
imports return, before any consumer runs. A relative report is taken as
relative to the directory the scanner was pointed at; a `file://` URI is a
path. The fingerprint is recomputed only when it was derived from the path
being replaced, so control ids such as `unavailable.bandit` survive.
`Scanner._rooted` is removed: a second place doing path work is how two
conventions came to coexist.

Every consumer that reads the disk joins the path onto the root: the D18
line read-back, the exclusion and own-artifact check, the test and
documentation classifier (whose patterns are relative to the *target*, not the
root), `--changed-only`, and `--verify-against` scope.

**Nothing users recorded stops meaning what it meant.**

- A `paths:` glob is also tried against the path with a leading `/`, so
  `*/src/app.py` matches `src/app.py`. That keeps every `*/` entry working
  without making a match depend on where the checkout lives — which matching
  against the absolute path would have done, letting `*/tests/*` suppress an
  entire repository cloned under a directory called `tests`.
- An absolute `file:` still matches the file it names.
- A baseline entry or a `fingerprint:` pin recorded under the absolute-path id
  is accepted through `Finding.legacy_fingerprint(root)`. That id only ever
  matched a checkout at the same path, so accepting it matches nothing it did
  not match before. It is read and never written: `--bump-baseline` rewrites
  entries under the portable id and keeps their `first_seen`.

**Rejected: keep paths absolute and relativize at each boundary.** That is
the fingerprint, suppressions, JSON, SARIF, Markdown, the baseline and the
work order — seven places to pass a root through, and the next output added is
the eighth that forgets. One conversion at intake makes the portable form the
only one downstream code can see.

**Rejected: normalize per adapter.** It is what D5 did, and two adapters were
outside it within the same release. The test population is every registered
scanner, through the real CLI pipeline, reporting both path shapes; mutating
`anchor` to cover gitleaks alone fails it.

**Rejected: break old baselines and document it.** An upgrade that reports
every acknowledged finding as new trips `fail_on_new` on a tree nobody
changed. That is a gate failing for a reason that is not the repository, and a
migration note does not make it one.

**Not a `scoring_model` change (D19).** No weight, normalizer, band or rule
changed, and `test_scoring_drift.py` holds its digest. Condition moves only
where an operator's configuration now takes the effect it always claimed — a
suppression that matches, a test pattern that classifies a subdirectory audit
correctly — and where a Checkov or Trivy finding and another scanner's finding
at one line with one CWE now corroborate instead of counting twice, because
their paths finally compare equal.

**Not included.** `paths: ["tests/"]`, the form README, `design.md` and the
skill all document, has never matched anything: `fnmatch` gives a trailing
slash no directory meaning. `exclude_patterns` does, through
`git_tools._matches`. Sharing that matcher would widen what an existing entry
suppresses, so it is a separate decision rather than a side effect of this one.
It was taken the same day as D21.

---

## D21 — A suppression glob means what an exclude pattern means

**Status:** Accepted · 2026-09-14 · closes the item D20 left out

**Context.** One configuration had two path-pattern languages. `exclude_patterns`,
`test_patterns` and `docs_patterns` go through `git_tools._matches`, where a
trailing `/` means "this directory, at any depth", a bare name matches at any
depth, `**/` includes the root, and directory components glob — each of those
found inert once and fixed (`test_exclude_patterns_are_live.py`).
`.scignore.yaml` `paths:` used bare `fnmatch`, which has none of them.

The cost was the documented example. README, `design.md` and the shipped skill
all show `paths: ["tests/"]` for Bandit's `B101`, and it matched no finding
under either path convention: `fnmatch` read `tests/` as a file literally named
`tests/`. Every operator who copied it kept their test tree's `assert`s live. It
is the defect D5 and D20 each closed a layer at a time: a setting that reads as
intent, never errors, and hides nothing.

**Decision.** `paths:` globs are matched by `git_tools.matches_pattern`, the
single public entry to the exclude matcher. D20's leading-slash rule stays, so
`*/src/app.py` entries keep matching; it is the one place a suppression may
match where an exclude would not, and only for an entry already written that
way.

**What widens, measured rather than asserted.** A trailing-slash entry now
matches its directory at any depth, and a bare-name entry such as
`conftest.py` matches that file name at any depth. Every `paths:` entry in this
repository's `.scignore.yaml` and in `maintainability-agent`'s selects exactly
the tracked files it selected before — all of them name one file. The change
reaches entries that did not work.

**Rejected: a suppression-only syntax that is stricter.** Anchoring patterns
to the root would keep `tests/` from reaching `src/tests/`. It would also make a
string mean one thing under `exclude_patterns` and another under `paths:` in the
same repository, which is the defect. An operator who wants the root only
writes the path they mean.

**Rejected: fix the documentation instead.** Rewriting the example as
`tests/*` would make the docs true and leave the language split, and the next
example would find it again.

**Held by** `tests/unit/test_suppression_globs_mean_what_excludes_mean.py`: a
suppression and an exclusion must agree on every case the exclude matcher is
pinned to, every shipped default at three depths, and every `paths:` pattern
the documentation shows — which must also suppress what it names. The
documented entry runs end to end with the real Bandit in
`tests/integration/test_the_documented_suppression_suppresses.py`.

---

## D22 — What reaches code scanning is what should become an alert

**Status:** Accepted · 2026-09-14 · narrows the SARIF-suppression decision in `sarif._suppressions` to the file a person reads

**Context.** `sarif._suppressions` marks every test-tree and documentation
finding, and every `.scignore.yaml` suppression, with the SARIF-standard
`suppressions` array, on the reasoning that it is "the field they honour". For
GitHub code scanning it is not. An upload opens an alert for every result,
suppressed or not, and GitHub's own `advanced-security/dismiss-alerts` action
exists only to dismiss them afterwards.

It went unseen while finding paths were absolute, because GitHub could not
place those results on a pull request's lines. D20 made paths relative. The next
pull request here added two test files and carried fourteen code-scanning review
threads, twelve for `assert` in pytest, and branch protection required every one
resolved before merge. The repository's default branch held over a hundred open
alerts, all under `tests/`. Every repository using this project's action with
SARIF upload gets the same.

**Decision.** Two SARIF files with two readers.

- `--sarif-output` is unchanged: every result, a suppressed one carrying its
  `suppressions` entry and reason. Suppressed, not omitted, in the record.
- `--code-scanning-sarif-output` (`outputs.code_scanning_sarif_path`) is the
  same document without the results that carry `suppressions`, and without rules
  no remaining result uses. The action and this repository's CI upload it; both
  still keep the record as an artifact.

Nothing is hidden. The record, the JSON report, the Markdown report and the work
order all still carry every finding. What changes is which of them becomes
someone's alert.

**What the build fails on stays in the upload.** A secret on the test-tree or
documentation axis is marked suppressed in the record, and the gate still
escalates it from any axis (`scoring.GATED_FROM_ANY_AXIS`). Omitting it would
fail a build on a finding the Security tab does not show. The upload therefore
leaves out a side-axis result only when its category is not escalated, and keeps
an escalated one without the suppression marker. An operator's reviewed
`.scignore.yaml` entry is left out whatever its category: it carries a reason and
an expiry, and returns as a live critical finding when it lapses. Found by asking
the question of the first version of this decision, which omitted them; verified
with gitleaks against a committed secret under `tests/`.

**What this does not settle.** Which files count as test tree or documentation
is `test_patterns` and `docs_patterns`, and their defaults are broad —
`examples/`, `**/*.txt`. A finding filed there by mistake was already unscored
and tiered §ACCEPT; now it is also not an alert. The classification is the thing
to fix if it is wrong, and this decision does not change it.

**The existing alerts close themselves.** Code scanning closes an alert when the
next analysis in its category no longer contains it, so the first upload of the
code-scanning file on the default branch retires the test-tree alerts rather than
leaving them to be dismissed by hand.

**Rejected: dismiss alerts after upload** with `advanced-security/dismiss-alerts`.
The review threads are posted when the upload is processed, before any later step
runs, so pull requests would still block on them, and a second action would need
`security-events: write` to rewrite alert state.

**Rejected: stop marking side-axis findings suppressed.** The field is correct
SARIF and right for the record, and other consumers do read it.

**Rejected: turn off required conversation resolution.** It is how a real
finding's thread stays unmerged, and it would give that up to silence noise.

**Held by** `tests/unit/test_code_scanning_sarif_raises_only_alerts.py`: every
reason `_suppressions` suppresses is omitted from the upload and every live
result is kept, through `emit`, through the CLI with the real Bandit, and in
every upload step the project ships. The upload path is also held to be one of
the run's own artifacts, with every other output, by
`test_every_output_the_cli_writes_is_one_of_its_own_artifacts`.

---

## D23 — Nothing to scan is not a failure to scan

**Status:** Accepted · 2026-09-17 · corrects the osv-scanner adapter's reading of its own exit codes

**Context.** The osv-scanner adapter carried this comment:

```text
# osv-scanner exits 1 on findings, 0 on clean, 127 on bad usage,
# 128 on internal error.
```

and was written to it: anything outside `(0, 1)` became `failed()`. 128 is not
an internal error. It is `No package sources found, --help for usage
information.` — osv-scanner walked the tree and found no lockfile, manifest or
SBOM to resolve. A repository of pure source with its dependencies declared
nowhere osv-scanner reads produces it on every run.

`FAILED` is not a covering outcome, so `evaluate_coverage` held every such
repository at `PARTIAL` permanently, and a partial coverage report is why the
consuming maintainability-agent reported a security posture of `unverified`
rather than a grade. This project is one of those repositories: it has no
lockfile, so it could never grade its own security posture, and neither could
any other repository shaped like it. The failure was silent in the sense that
mattered — the run completed, the report was produced, and the one field that
would have said why was a status nobody reads as an error.

**Decision.** Exit 128 maps to `not_applicable()`, with the reason stating what
was absent. `NOT_APPLICABLE` already means "nothing here for this scanner to
read" and is already excluded from what degrades coverage to `PARTIAL`, so no
change to the coverage model was needed — only an adapter that reports the
outcome the model already has. 127 and every other non-zero code remain
`FAILED`.

**A required scanner is still required.** `NOT_APPLICABLE` is not in
`COVERING_OUTCOMES`, so naming `osv_scanner` in `gates.require_scanners` for a
repository with no package sources still fails the gate. That is correct and
deliberate: an operator who requires dependency scanning of a repository that
declares no dependencies has asserted something the repository does not
support, and should hear about it. What changes is that a repository which
never made that assertion is no longer punished for it.

**Rejected: `--allow-no-lockfiles`.** osv-scanner ships a flag that turns this
case into exit 0. That would report `COMPLETED` over a run that read nothing,
which is the same false assurance in the opposite direction — a clean
dependency scan that scanned no dependencies. An outcome that names the absence
is worth more than one that hides it.

**Rejected: matching on the stderr text.** The message is stable today, but
keying behaviour to a sentence a tool prints makes a cosmetic upstream change
into a silent regression. The exit code is the documented contract; the reason
this adapter reports is its own words.

**Held by** `test_osv_finding_no_package_sources_does_not_degrade_coverage`
(exit 128 is `NOT_APPLICABLE` and coverage stays `COMPLETE`) and
`test_osv_reports_a_genuine_failure_as_a_failure` (127 is still `FAILED` and
still `PARTIAL`), and by
`tests/integration/test_osv_without_package_sources_is_not_applicable.py`,
which runs the installed osv-scanner against a tree with no lockfile. The
integration test exists because the defect was a belief about the tool that no
mock could contradict: a mocked exit code is written from the same assumption
as the code it checks.

---

## D24 — A project may declare what it is, and be reported rather than scored

**Status:** Accepted · 2026-09-18 · adds `capabilities` to the configuration

**Context.** A tool that runs external analyzers imports `subprocess` and
spawns them. Bandit reports that — B404, B603, B607 — and the report is
correct. It is also permanent: every run, forever, on a project whose entire
purpose is to invoke other programs. maintainability-agent carried 62 such
findings on its primary axis, which held its security condition at 3.76 (B+)
and tripped `fail_on_new` with no baseline.

Nothing in this tool could express "yes, that is what this is".

- `exclude_patterns` stops the scan and leaves no trace in the report.
- `scanners.bandit.extra_args: ["--skip", "B404"]` turns the check off, also
  silently.
- `.scignore.yaml` states a reason, which is better, but a suppression
  **expires**. An architectural fact does not stop being true in a year, and
  renewing it annually teaches people to renew rituals. It is also per-finding:
  a subprocess call written next month is a new finding needing a new entry.

The first two are the silence this project counts as a defect when it finds
`NOSONAR` in someone else's tree (`_conformance`). The third is a treadmill.

**Decision.** The configuration may declare what the project does:

```json
"capabilities": {
  "spawns_processes": "Runs the analyzer pool as subprocesses. ADR 006."
}
```

A finding whose rule *is* that capability being exercised is routed to its own
axis — `declared: spawns_processes` — where it is **counted, listed, and not
scored**. Nothing is hidden, nothing expires, and next month's subprocess call
is already accounted for.

**Declared, never inferred.** The tool does not decide that a project looks
like it spawns processes. It is told, in a file a reviewer reads, and the
report names the declaration beside the findings it accounts for. Inference
would make the grade depend on a guess about the codebase, which is a property
this rubric has nowhere else.

**The registry is enumerated and narrow.** `CAPABILITY_RULES` maps a capability
to explicit rule ids, so a reader can see exactly which observations a
declaration accounts for. **B602 (`shell=True`) is deliberately outside every
capability**: spawning a process is architecture, handing a string to a shell
is a decision, and a project that declares the former has not excused the
latter.

**Path axes win.** The declaration is checked *after* the test-tree and
documentation routing. The first cut checked it first, on the reasoning that a
declaration is about what code does rather than where it lives, and it moved
492 test-tree findings onto the declaration — inflating what the declaration
appeared to account for from 62 to 554 while emptying the tree's own axis. A
subprocess call in the test tree is test tree; it was already unscored.

**Declared axes still gate.** They are passed to `gate_set` with the path axes,
so `GATED_FROM_ANY_AXIS` still escalates. Declaring that this project spawns
processes does not excuse a credential sitting next to one.

**A declaration is falsifiable, and its cost is disclosed.** Two guards, because
a mechanism that moves a grade has to be auditable:

- a declaration matching no finding is reported as `unexercised`, so a config
  cannot be padded against findings that have not arrived;
- the summary prints the score the same tree earns **with the declarations
  disregarded**: `without declarations 3.76 (B+)`. A project that declares its
  way up a band has to show that on its own report.

That second guard is the answer to the obvious objection. Declarations move
grades — maintainability-agent's moved a full band. So does `exclude_patterns`,
further, and it has always been able to do so while leaving nothing behind to
read. The difference this decision holds is not that the grade cannot move; it
is that the movement is stated.

**What this does not do.** A declaration asserts an architecture, not its
correctness. `parses_untrusted_xml` says the project reads XML it did not
write; it does not say the parser is hardened, and this tool cannot check that.
The findings stay in the report for exactly that reason.

**Rejected: inferring capabilities from the tree.** Counting subprocess calls
and deciding a project "is a process-spawning tool" would remove the
configuration step and the audit trail with it, and would make the grade a
function of a heuristic.

**Rejected: a `severity_overrides` entry per rule.** It changes what the
finding is called rather than what it is about, and leaves no statement of why.

**Held by** `tests/unit/test_declared_capabilities.py`: the rules a declaration
claims and the ones it does not, `shell=True` outside every capability, an
unexercised declaration named, a misspelled capability refused rather than
silently declaring nothing, and an empty reason refused.

*Mutation:* checking the declaration before the path axes passes every
rule-level test and moves 492 test-tree findings onto the declaration;
admitting B602 into `spawns_processes` passes the routing tests and excuses the
one subprocess finding that is a decision; dropping the `unknown_capabilities`
check makes a typo declare nothing, route nothing, and score the findings the
operator believed were accounted for, with no error anywhere.

## D25 — A declared axis states its reason on the page, or it is not a disclosure

**Status:** Accepted · 2026-09-18 · fixes D24 as shipped in 0.12.6

**Context.** D24 rests on one claim: a declaration moves a grade *in the open*,
where `exclude_patterns` moves it further and leaves nothing to read. The
reason the project wrote is the whole of that openness — it is what a reviewer
reads to decide the declaration is still true.

0.12.6 never printed it. The reason reached `capability_for`, routed the
findings correctly, and stopped there. What a reader got was:

```
## Declared: spawns_processes

- **Findings:** 62 — reported, not scored
- **By severity:** low: 62
```

A grade moved, a count shown, and no statement of why — which is the shape D24
exists to be the opposite of. The JSON was worse: `"note": ""`, an empty string
in the field every other axis fills, so a consumer could not tell a declared
axis from one whose note the tool forgot.

The cause is ordinary. `_AXIS_NOTES` is a dict keyed by axis name, holding the
sentence for `test tree`, `documentation` and `dependencies`. Those sentences
are constants because they are the same for every project. A declared axis's
sentence is not a constant — it belongs to the audited project — and a constant
table has no way to hold it. `_AXIS_NOTES.get("declared: spawns_processes", "")`
returned the default, exactly as written.

**Decision.** `AxisReport` carries its own `note`. Where an axis has one it
wins; where it does not, the renderer's table answers as before. The CLI builds
each declared axis with `cfg.capabilities[name]` verbatim, so the sentence in
the configuration is the sentence in the report — Markdown and JSON both.

The fixed axes are unchanged. Their justification is the tool's to write and
stays where the tool keeps it.

**Held by** `tests/unit/test_declared_capabilities.py`: the axis carries the
note, the Markdown section prints it, the JSON block carries it, a fixed axis
keeps the sentence the tool holds, and — the one that matters — a full run from
a config with `capabilities` to a rendered report finds the reason in it.

*Mutation:* every unit-level piece here passes with the CLI wiring removed.
That is how 0.12.6 shipped: the renderer could print a note, the axis could
hold one, and nothing put the project's reason into the axis. The end-to-end
test is the only one that fails, and it asserts the routing worked first, so
an empty axis cannot pass it by accident.

## D26 — This tool stands alone; feeding the sibling is an integration, not a purpose

**Status:** Accepted · 2026-09-18 · records stated product intent

**Context.** The relationship to `maintainability-agent` was written down in
several places and the independence behind it was not. The README's second
paragraph opened *"The sibling of maintainability-agent"*, `design.md` defined
the tool as *"the security sibling of"* that project, and `product-intent.md`
closed its positioning section the same way. Each sentence is true and none of
them says the thing a reader most needs first: this is a product you install
and run by itself.

The gap surfaced as a dependency question. This project's `[mcp]` extra
requires `mcp>=1.0,<2`; MA's MCP server requires `mcp>=2`. Read as one system
with two halves, that is an unresolvable conflict and a defect. Read as two
products, it is neither — it is two independent things pinning independently,
which is what independent things do. `ma-integration.md` already carried the
operational warning; nothing stated the principle it follows from, so the
warning looked like a workaround.

**Decision.** Stated as product intent: **this tool is designed to be run on
its own.** Feeding MA's Security pillar is one thing it does ([D3](decisions.md)),
not what it is for.

The consequence that settles the dependency question: it owns its environment.
Its constraints are chosen for a tool standing alone, and it is never obliged
to share an interpreter, a virtualenv or a resolved dependency set with
anything it integrates with — including its sibling. The integration is a
**file**, `security-pillar.json`, precisely so that it never becomes a shared
dependency graph.

The asymmetry is worth stating plainly, because it is not symmetric. MA runs
this tool in its own interpreter and reads its installed version, so
`secure-code-agent` does belong in MA's environment. This project's *own* MCP
server does not; it belongs in this project's. One document crosses between two
dependency graphs that never have to agree.

**Recorded in** `product-intent.md` §5 principle 9 and §7 ("Sibling, not
component"), `README.md` (lead and footer), `design.md` §1, and
`ma-integration.md` ("Two products, two environments").

**Not a code change.** Nothing here alters behaviour, so nothing here is held
by a falsifier. It is a statement of intent, and the honest place for it is the
register that records intent rather than a test asserting a sentence exists.

## D27 — The work order is available as facts, not only as prose

**Status:** Accepted · 2026-09-19 · adds `--work-order-json` and `outputs.work_order_json_path`

**Context.** `remediation.generate` writes Markdown. That is right for the two
readers it was built for: the operator, who reads the work order, and the agent,
which reads the prompt. It is the wrong thing to hand a *tool*.

`maintainability-agent` embeds this work order in its HTML report. It had only
prose, so it wrapped the text in `<pre>` — and an operator who chose an HTML
presentation got raw Markdown inside it: `##` headings, asterisks for bold,
backticks around code, in a page where everything else was rendered. The
consumer was not at fault. Prose is the one thing it cannot re-present, and
parsing another tool's Markdown to draw it is worse than the symptom.

**Decision.** The same work order is emitted as data on request.

```
secure-code-agent . --work-order-json secure-code-work-order.json
```

**The same triage, not a second opinion.** `as_data` calls
`triage.partition` exactly as `generate` does, in the same order, with the
same `_MAX_BLOCKS` and `_MAX_REVIEW_LINES` caps and an `omitted` count
carrying the number `_overflow` prints. The two renderings cannot describe
different work, which matters because a consumer's own rule is to reproduce
this work order rather than re-rank it.

**Facts, not the whole record.** A finding carries what a renderer needs —
what it is, where it is, what to do, and the citation that makes it
checkable. The fingerprint, the baseline flag and the suppression note stay
out: they are this tool's bookkeeping, and publishing them would make every
internal field a contract a consumer could depend on.

**Off unless declared**, like the code-scanning SARIF, because the prompt is
the artifact an operator reads and a second copy in JSON is only wanted by a
consumer. The default *name* is still declared so the file this tool writes
is excluded from the next scan — the gate that holds that caught the
omission before release, which is what it is for.

**Markdown is unchanged.** This adds a representation; it replaces nothing.

**Rejected: emitting HTML.** The consumer would embed a second visual
language in its own report — two stylesheets, two idioms, one page. Data lets
it draw the work order in its own house style, for every skin it ships.

**Rejected: putting the work order in `security-pillar.json`.** That document
is the pillar contract, versioned by its own `schema_version` and read for a
practice level and a code condition. Folding a work order into it would make
one document answer two questions.

**Held by** `tests/unit/test_work_order_as_data.py`: the tiers match
`triage.partition`, a finding carries what a renderer needs, bookkeeping is
withheld, the caps and `omitted` match the prose, a demoted finding carries
its reason, an empty work order is data rather than an error, and the schema
version is published.

*Mutation:* building the tiers from a second filter rather than
`triage.partition` passes every field test and lets the data disagree with the
prompt an operator is reading; dropping the caps shows a consumer more work
than the artifact it is reproducing; emitting the whole `Finding` passes the
renderer tests and publishes the fingerprint as a contract.

## D28 — A declared capability's findings are not patch targets

**Status:** Accepted · 2026-09-20 · routes `declared:` axes to §ACCEPT

**Context.** One run of this tool said both of these things about the same
repository, in the same minute:

```
security pillar:     5.00 (A+) — "findings: no findings"
security work order: 68 to fix
```

The same 68. Every one of them a finding the operator had **declared**:
`B404`, `B603` and `B607` — `subprocess` imports and calls in a tool whose
entire purpose is running other programs — plus the XML and URL findings that
project had also declared.

D24 reached the scorer and the renderer and stopped there. `_ACCEPT_AXES` was
a hardcoded pair — `test tree`, `documentation` — written before declared axes
existed, and `tier_of` consulted it before anything else. So a declaration
moved a finding off the code condition and left it sitting under a heading
that says **§FIX — patch these**.

Two costs. A reader of `maintainability-agent`'s HTML report sees a green
pillar beside "68 to fix" and has to decide which half of one tool to believe.
Worse, an agent handed that work order starts rewriting the architecture the
operator explicitly declared — the exact outcome D24 exists to prevent,
arriving through the artifact most likely to be acted on without review.

**Decision.** Every `declared: ` axis is a suppression candidate, for the same
reason the test tree is: where a finding lives outweighs which rule found it.

Fixed at the axis rather than by adding a third literal to the set. A
capability added to `CAPABILITY_RULES` tomorrow is covered without anyone
remembering this, which is the property the hardcoded pair lacked and is why
it was possible to ship D24 with this hole in it.

**The primary axis is unchanged.** An undeclared project gets the same finding
in §FIX, correctly: it has not said this is what it is. The declaration is
what changes the tier, not the rule.

**Held by** `tests/unit/test_declared_findings_are_not_patch_targets.py`: every
declared capability accepts (parametrised over all four), the same finding on
the primary axis still fixes, `partition` keeps it out of the fix tier, the
work order nominates none of them, the pillar and the work order agree as one
asserted property, and the named axes still accept.

*Mutation:* adding `"declared: spawns_processes"` to `_ACCEPT_AXES` as a
literal passes every test that names that capability and fails the
parametrised one the day a fifth capability is declared — which is the shape
that produced this defect; checking the axis *after* the rule and confidence
tests sends a declared low-confidence finding to §REVIEW, where it still asks
an agent to judge architecture the operator already settled.

**Extended 2026-12-04 — the SARIF record and the code-scanning upload.** D28
reached triage and stopped short of `sarif._suppressions`, which kept its own
hardcoded pair (`_SIDE_AXES`). So a declared finding left §FIX and still went
out unsuppressed in `--sarif-output` and uploaded in
`--code-scanning-sarif-output`: 65 of `maintainability-agent`'s 129 open
code-scanning alerts were findings it had declared. `_suppressions` now marks
every `declared: ` axis with the same `external` suppression and justification
style as the test tree, so the upload leaves it out (D22). The same exception
holds: a declared finding in a category the gate escalates from any axis is
still uploaded. Held by
`tests/unit/test_code_scanning_sarif_raises_only_alerts.py`, parametrised over
every capability in `CAPABILITY_RULES`.

## D29 — An untrusted config does not choose a scanner's command

**Status:** Accepted · 2026-10-02 · closes the argument half of threat-model T1
· **extended by [D32](#d32--the-audited-tree-does-not-grade-itself)**, which covers what an in-tree config may claim about the *findings* rather than about the command

**Context.** The T1 ruling refused a command that an in-tree config named
*from the tree*. Nothing refused the arguments. An in-tree
`secure-code-agent.json` could set `scanners.bandit.command` to the system
Python with `-c "<anything>"`, and `binary_version()` ran it during
`--preflight`, before any scanner had audited anything. maintainability-agent's
own audit found it: that tool runs this preflight before its user has said
"run", so asking it about a hostile repository executed the repository's code.

**Decision.** A config the audited tree supplies — inside the containment
root, without `--trust-target-config` — does not choose any scanner's
command. The scanner resolves as it would with no config (its binary on
`PATH`, or its Python module), records `ignored_command`, and the preflight
row says so. A config outside the tree, and `--trust-target-config`, keep the
command as before.

**Consequences.** A repository that set a command for a reason of its own —
a tree-local virtualenv, a wrapper — now gets the default scanner unless its
owner passes `--trust-target-config`. That is the trade T1 already made for
executables, extended to the arguments that made the executable check
decorative.

---

## D30 — An adapter judges its own tool's exit codes, and `_exec` judges none

**Status:** Accepted · 2026-10-02 · answers
[`product-intent.md`](product-intent.md) §8 question 8

**Context.** `Scanner._exec` took an `allowed_exits` tuple and did nothing
with it. Both of its branches returned the `CompletedProcess` unchanged, so
the parameter could not affect any run. Fourteen adapters passed one anyway,
and the knowledge ended up written twice in most of them — `_exec(...,
allowed_exits=(0, 183))` sitting beside `if r.returncode not in (0, 183)` —
with only the second copy doing anything. This is §3 of
[`architecture.md`](architecture.md), two sources of truth, with the unusual
property that one source was inert from the beginning.

The cost was not theoretical. `bandit_scanner.py` declared `(0, 1)` to
`_exec` and then checked no exit code at all beyond the timeout sentinel.
Bandit exits 2 on an internal error and can still emit a JSON envelope, so
that run was parsed, found to contain no results, and reported `COMPLETED`
with zero findings: a clean scan of a tree bandit never finished reading.
A false green, against §4 criterion 1 — *a green gate means something*.
It was found by the first unit tests written directly against
`_execution.py`, not by reading the adapters.

**Decision.** Exit-code policy belongs to the adapter. `_exec` returns what
the process did and judges nothing; `allowed_exits` is deleted rather than
implemented. Each adapter states its own tool's codes once, as a named
constant where it has more than one, and acts on them itself.

**Why not make `_exec` enforce it.** That is the tidier-looking option and it
was rejected on evidence. `_exec` returns a `CompletedProcess` because every
caller needs the stdout; enforcement would need a second channel to say
"this code is unacceptable" that fifteen call sites must then act on, and
each would still need its own branch — 1 means *findings* to bandit, 183 to
trufflehog, and *failure* to hadolint. The result is the same number of
inline checks plus a mechanism. The knowledge is genuinely per-tool, so the
single source of truth is the adapter, not the helper.

**Consequences.** A scanner that fails in a way its adapter does not
recognise now fails its coverage instead of reporting a clean scan. For
bandit specifically, exit 2 becomes `FAILED` carrying bandit's stderr, where
it previously became a passing empty result. Repositories where bandit
errors silently will start reporting failed coverage — which is the point:
coverage says *we do not know* rather than *nothing is there*.

---

## D31 — An overriding CWE decides the OWASP category derived from it

**Status:** Accepted · 2026-10-02 · answers
[`product-intent.md`](product-intent.md) §8 question 9

**Context.** `_resolve_standards` ranks three sources for a finding's CWE:
an adapter's `cwe_override` first, then the curated map, then what the tool
said about its own rule. OWASP was not ranked at all. It read
`entry.owasp_top10 or owasp_for_cwe(canonical_cwe)`, so the curated OWASP id
survived a CWE that had just overruled the curated CWE.

Bandit's `B608` is CWE-89 / A03 in the map. A Semgrep rule asserting CWE-22
produced a finding carrying **CWE-22 with A03** — path traversal filed under
Injection. Two standards in one row disagreeing about what kind of defect it
was, and neither wrong on its own terms. Found by the first unit tests
written directly against `_finding_builder.py`, which had pinned the
behaviour as a documented oddity rather than judging it.

**Decision.** When an adapter overrides the CWE, the OWASP category is
derived from the override. An adapter asserting a more specific CWE is
asserting the weakness, not merely its number, and the category computed
from a weakness must describe that weakness.

There is **no fallback** to the curated id when the override maps to no Top
10 bucket. That id describes the CWE the override replaced, so falling back
would reinstate the same incoherence in the case most likely to be
misread. `None` — "no Top 10 category" — is the honest answer, and the
existing rule that a CWE outside the Top 10 yields no OWASP id already
establishes it.

Without an override the curated id still wins. It is reviewed rather than
computed, and it is the only source that also carries ASVS, SSDF and a fix
hint, so deriving unconditionally would discard reviewed mapping.

**Consequences.** Semgrep is the only adapter that passes `cwe_override` —
verified, not assumed — so this changes the OWASP column for Semgrep
findings whose rule metadata names a CWE the curated map maps differently,
and nothing else.

**No score changes, and no corpus re-measurement.** This was expected to move
D17's published figures and does not: `scoring.py` never reads
`owasp_top10`, the field is not an input to `Finding.make_fingerprint`, and
suppression matching does not use it. So the grade, the baseline identity and
the calibration study are all untouched, and the change is confined to what a
report shows. Checked before concluding it, because the opposite assumption
would have cost a corpus run.

---

## D32 — The audited tree does not grade itself

**Status:** Accepted · 2026-10-02 · extends [D29](#d29--an-untrusted-config-does-not-choose-a-scanners-command)
to policy

**Context.** D29 settled that a config the audited tree supplies does not
choose a scanner's *command*. It said nothing about what that config may
claim about the findings. `severity_overrides` and `category_overrides` were
applied unconditionally, from any config — including one discovered inside
the tree being audited, with no `--trust-target-config`.

Measured, on a file containing one `subprocess.run(cmd, shell=True)`:

| run | overall |
| --- | ---: |
| honest | **0.00 (F)** |
| plus an in-tree `secure-code-agent.json` with `severity_overrides: {B602: informational}` | **5.00 (A+)** |

Same tree, same finding, same scanner. `INFORMATIONAL` is weight 0.0 in
`SEVERITY_WEIGHT`, so re-labelling a finding removes it from the score while
leaving it in the report — the number moves and the evidence still looks
present. The audited party moved its own grade from F to A+.

This is §4 criterion 1 — *a green gate means something* — made falsifiable
by the one actor with a motive to falsify it. It is also promise **P3** from
the other side: P3 refuses *"any input whose removal raises the graded
field"*, and this is an input whose **addition** raises it. The promise was
written about withholding evidence and the hole was in supplying it.

The intent was already recorded, which is the part worth noting.
`tests/integration/test_declared_config_is_live.py` deliberately writes its
fixture config *outside* the tree, with the comment: *"the tree's own config
does not choose a scanner's command (D29) and is not read for policy
either."* The second half of that sentence described no code.

**Decision.** A config inside the containment root, without
`--trust-target-config`, does not supply `severity_overrides` or
`category_overrides`. They are dropped immediately after the config is
loaded — before any consumer reads them, so no later code path can
reintroduce them — and the run warns on stderr naming the file and both
routes to applying it.

**Why not refuse the keys outright.** A repository carrying this config for
its own operator's use is the ordinary case, not the attack. The operator
says so with `--trust-target-config`, or by keeping the config outside the
tree; both already worked, and tests now hold both open. Refusing
unconditionally would delete a real feature to close a hole that has an
owner-shaped escape hatch already built.

**Why a warning rather than a failure.** Failing closed would make this
tool refuse to audit any repository that happens to carry these keys,
including every repository that set them honestly before this release. The
grade is correct either way; what the operator needs is to know their
setting did not apply.

**Consequences.** A repository that set `severity_overrides` honestly, and
audits itself without the flag, will see its grade move to the ungraded
value and a warning saying why. That is the same trade D29 made for
executables, extended to the field those executables were being pointed at.

**Scope note for the standards overlay.** The operator overlay that §8
question 3 asks for may add mapping entries and may **not** restate
`severity`, `confidence` or `category`. Those three are the scoring inputs,
and an overlay that set them would reopen this exact hole through a second
door.

**Amended 2026-10-04: the denominator is a grading key too.** This decision
named two keys, and the implementation listed those two. `loc_for_scoring`
was not among them, and every category except `secrets` is a *density* —
weighted findings per thousand scanned lines — so the tree declaring its own
line count declares its own grade. Measured on the same one-finding fixture:

| run | overall |
| --- | ---: |
| honest | **0.00 (F)** |
| plus an in-tree `loc_for_scoring: {value: 10000000}` | **4.999 (A+)** |

No flag, no warning. The decision above was right and its implementation was
an enumeration of the two routes the attack had been *demonstrated* through,
which is how the third was missed. `loc_for_scoring` is now refused on the
same terms, with the same two escape hatches.

Two further routes were measured and are **not** holes, which is worth
recording so the next reader does not re-close them:

- `scanners.<name>.enabled: false` from inside the tree yields `overall:
  null` — ungraded, not perfect. Disabling the evidence does not buy a
  grade, because measurability is derived from what actually ran.
- `paths.test_patterns`, `docs_patterns` and `exclude_patterns` set to match
  everything now yield `overall: null` as well, via
  [D33](#d33--a-run-that-scanned-nothing-is-ungraded-not-perfect). Before
  D33 all three returned **5.00 (A+)**.

**And the warning and the clearing are now one list.** `_refuse_target_policy`
warned for each key in `_GRADING_KEYS` and then cleared the keys in a
separately written expression. A key added to the tuple would have told the
operator it was ignored and then applied it — a warning stating the opposite
of what happened, which is worse than no warning. The clearing is derived
from the tuple, each key restored to its own dataclass default, and
`test_every_grading_key_is_actually_cleared_not_merely_warned_about` holds
the two together.

---

## D33 — A run that scanned nothing is ungraded, not perfect

**Status:** Accepted · 2026-10-04 · closes the second door of
[architecture.md §5](architecture.md#5-problem-4--the-scores-null-state-is-perfect--closed-2026-09-09)

**Context.** Pointed at an empty directory, this tool reported `overall:
5.00`, letter **A+**, exit 0, and nothing on stderr.

It needs no attacker. A path typo, a failed checkout, a clone that produced
an empty directory, or one `exclude_patterns` entry matching more than its
author meant all end the same way. Measured, on a tree holding a single
shell-injection finding:

| run | overall | `loc_scanned` |
| --- | ---: | ---: |
| honest | **0.00 (F)** | 3 |
| `paths.exclude_patterns: ["**"]` | **5.00 (A+)** | 0 |
| `paths.test_patterns: ["**"]` | **5.00 (A+)** | 0 |
| `paths.docs_patterns: ["**"]` | **5.00 (A+)** | 0 |
| an empty directory | **5.00 (A+)** | 0 |

`normalize` divides the weighted subtotal by `max(loc_scanned, 1) / 1000`.
The `max(..., 1)` avoids a division by zero, and what it does in exchange is
answer *"no denominator"* with *"a denominator of one line"* — so zero
findings over zero lines is a density of zero, and a density of zero is a
perfect grade. Absence read as a value, in the one part of this codebase
where the doctrine against it is written down.

**§5 was closed through one door.** Its *Closed* section covers
measurability: `per_category` grades `None` where no scanner in the run could
read a category, and `overall` is `None` when nothing was measurable. That
is why disabling every scanner already behaved correctly. §5 also listed, as
a *"smaller consequence"*, that "`paths.exclude_patterns` is simultaneously
the scan scope and that denominator" — the mechanism was noted and not
closed. Two doors into one state; one of them was shut.

**Decision.** A category with no findings **and** no scanned lines grades
`None`, exactly as a category no scanner covers does. `overall` and `letter`
follow, as they already do. The condition is a conjunction, and both halves
are load-bearing:

- **A tree that was scanned and is clean still grades 5.00/A+.** Anything
  else would punish the honest case this product exists to reward, and would
  be hiding the defect rather than fixing it.
- **A finding on a tree that counted no lines is still graded.** LOC counts
  only the configured source extensions, so a scanner can legitimately
  report on a file contributing no lines — a credential in a `.env`, a
  misconfiguration in a bare dotfile. A finding is evidence that something
  was examined, which is the opposite of what the ungraded state asserts.
  `score` already reasons this way for the `measurable` set.

**Why not refuse to run.** An empty or fully-excluded tree is not
necessarily an error: `--changed-only` legitimately produces one on a commit
that touched no source, and a monorepo audit of a path with no code is a
normal step in a matrix. The run reports what it found, which is nothing,
and says it is ungraded. What it may not do is call that a pass.

**And no configured gate is satisfied by such a run.** This is the more
dangerous half, because the grade is read by a person and the gate is read by
the build. Measured on an empty directory with a real severity gate supplied
from outside the tree, `--fail-on-gate` passed:

```text
secure-code-agent · no score — nothing measurable was scanned · gate PASS
exit 0
```

The gate was configured, it was enforced, and it was satisfied by there being
nothing to find — because every gate asks *"are there offending findings"* and
zero findings is zero offenders. `_gate_min_score` already refused this for
its own gate and nothing generalised it. A run that measured nothing now
trips `nothing_measured` whenever any gate is configured, which is a property
of the run rather than of a gate, so it sits beside the coverage check.

Conditioned on a gate being configured: with no policy there is nothing to
fail, the run is a report, and `--fail-on-gate` is already refused outright
in that case.

**`--changed-only` is not an exception.** It scopes the *report* and still
scans the whole tree — "scanners read trees rather than diffs" — so a
commit touching no source keeps a real `loc_scanned` and a real grade. There
is no legitimate run with zero scanned lines and a configured gate.

**Amended 2026-10-05: a control finding is not evidence.** This decision
said *"a finding is evidence that something was examined"*, and that is true
of a scanner's findings and false of a scanner's notice about itself.

Found by UAT on the published 0.12.12 wheel rather than by any test here. A
clean `pip install secure-code-agent` ships no scanners, so on an empty tree
every adapter emits its own `{name}.tool_unavailable` control finding —
`POLICY_DOCS`, `INFORMATIONAL`. That counted as evidence, graded the
category, and because `INFORMATIONAL` is 0.0 in `SEVERITY_WEIGHT` the
subtotal was zero and the grade a perfect 5.0. Being the only graded
category it became the overall:

```text
per_category: { ...all null..., "policy_docs": 5.0 }
overall: 5.0   letter: A+   loc_scanned: 0
```

A notice saying *"this tool could not run"* is evidence of the opposite of
examination, and it was buying an A+.

**Only a finding that could move the score is evidence that a score may be
produced.** Expressed as weight rather than as a list of control rule ids:
`scoring` must not know about the scanner layer, the four suffixes would
drift, and the real property is simply "could this have changed the number".
The notice is still *reported* — `per_category_count` counts it, because that
is how a reader finds it — it just no longer grades anything.

**Why the local suite could not catch it.** A development checkout has the
scanner floor installed, so no unavailable notice is ever emitted and the
branch was never reachable. It took installing the published artifact into a
clean virtualenv. That is now the argument for UAT on the artifact rather
than on the branch, and the reproduction is recorded in
`test_nothing_scanned_is_not_a_perfect_score.py`.

**Consequences.** The `min_score` gate trips on such a run, with
*"nothing measurable was scanned"* — a branch that existed, was written for
exactly this, and could not be reached from this direction. An operator with
a `min_score` floor and a broken path was previously shown **PASS**. A
trend history will also show a gap rather than a spike of perfect scores for
any run that scanned nothing: the row records `score: null`, verified against
a first-run history, where the summary correctly reads *"no scored history
yet"* rather than inventing a point.

---

## D34 — An adapter declares whether it honours `exclude_patterns`

**Status:** Accepted · 2026-10-04 · makes good on the claim quoted in
[D24](#d24--a-project-may-declare-what-it-is-and-be-reported-rather-than-scored)

**Context.** This register already says what `exclude_patterns` does:
*"`exclude_patterns` stops the scan and leaves no trace in the report."*
Only the second half was ever implemented. Patterns filtered findings and
LOC *after* the scanners ran, and most adapters were handed the bare target
root.

Four adapters did honour them, in two different ways, and nothing recorded
which: `bandit` passed the tool its own `--exclude`, while `hadolint`,
`npm_audit`, `pip_audit` and `builtin_rules` filter the inputs they discover
so an excluded path never reaches the tool. The other nine did not.

**What it cost, on this repository.** `calibration/.corpus/` holds 342 MB of
cloned third-party repositories — `webgoat`, `gson`, `commons-lang`, ten
`pom.xml` files between them. It is gitignored, untracked, and the first
entry in `paths.exclude_patterns`. Trivy was still given the root, walked
into it, and resolved those Java projects' dependencies against Maven
Central until it was rate-limited:

```text
FATAL  remote Maven repository returned 429 Too Many Requests
       Retry-After: 1313.
```

That is why `trivy` — a **required** scanner — failed, why all sixty
committed rows in `.secure-code/history.jsonl` read
`coverage_complete: false`, and why 26 real dependency findings in `uv.lock`
were never reported, trivy being the only scanner in the floor that reads
it. It is also why the local suite took forty-five minutes: backoff retries
against Maven, invocation after invocation.

Measured, same tree, same command, one flag apart:

| trivy invocation | result |
| --- | --- |
| the repository root, as the adapter gave it | fails after minutes of backoff |
| `--skip-dirs calibration/.corpus` | **exit 0 in 51s**, 147 KB of SARIF |

And through the product, after the fix: the first `coverage: COMPLETE` and
`gate PASS` self-audit in this repository's history, in 48 seconds, on the
sixty-sixth scored run.

**Decision.** An adapter states its position and the statement is checked.
`honours_exclusions` is True and the adapter either emits exclusion flags or
filters its own inputs; or it is False and `exclusion_note` says *why*,
which `test_every_adapter_declares_its_exclusion_support.py` requires. A new
adapter inherits False and an empty note, so the lint fails until somebody
decides.

The reason is mandatory because "this tool cannot express it" and "nobody
got round to it" are identical in code and completely different facts for an
operator staring at a slow, noisy scan.

**The invariant that makes it safe.** Finding-level filtering stays
authoritative. Passing exclusions to a tool is an optimisation — work and
network egress — and is never the only thing excluding a path. A tool that
ignores its flag, or a pattern the translation declines to pass on, changes
nothing in the report.

That asymmetry sets the translation's scope. Under-excluding is the status
quo and costs time; **over-excluding silently stops scanning real code**,
which is the class of silence this project exists to find in other people's
pipelines. So only patterns that unambiguously name a directory subtree
travel — the trailing-slash form of D21, which every tool expresses natively.
Bare names and file globs stay with the post-filter rather than being
guessed at, and a pattern that normalises to nothing is dropped rather than
handed over as "skip your own target".

**Per tool, verified against `--help` rather than assumed:** trivy
`--skip-dirs`, semgrep `--exclude`, bandit `--exclude`, checkov
`--skip-path` — which takes a *regex*, so every literal is escaped;
`calibration/.corpus` unescaped would also skip `calibration/Xcorpus`.

**Declined, with reasons recorded rather than left blank.** `gitleaks` and
`rubocop` express path exclusions only in their own config files;
`njsscan` advertises none; `osv-scanner` offers only
`--experimental-exclude`, and an experimental flag can change between
releases; `scorecard` scores a remote repository through an API and has no
local tree to scope. `gosec` and `trufflehog` are not installed here, so no
flag could be verified against a real binary — and guessing one would make
the tool error out, which is worse than the slow scan it would save.

**Why not use the exclude matcher directly.** `git_tools.matches_pattern` is
the authority on what a pattern means, and no tool accepts a Python
callable. Translation is unavoidable; keeping it conservative, and keeping
the matcher authoritative over the findings, is what stops a translation bug
from becoming a coverage gap.

**Semgrep, specifically.** `_restrict_to_changed` argues the opposite for
`--changed-only` — there the scan stays whole and only the report is scoped,
so Semgrep's cross-file dataflow is not narrowed. That reasoning is about a
*reporting* filter. `exclude_patterns` is a scan-scope control, and a
vendored clone tree is not a dataflow source for the code under audit.

**Scope note: a path exclusion does not delete a dependency advisory.**
`_classify` settled the same argument one layer up and said why — *"a
dependency advisory is about the dependency, not about the file that
happened to declare it. Classified by category before path, because the path
routing gets it wrong: `requirements.txt` matches the documentation pattern
`**/*.txt`, so every CVE in a pip manifest was filed under documentation."*
Nothing applied it to exclusion.

A dependency finding is reported against the manifest or lockfile that pins
the version, because that is the only file there is to point at. So any
pattern matching that path deleted the advisory. `**/*.lock` is in this
repository's own config and is an ordinary thing to write — a lockfile is
generated, enormous, and full of hashes that read like secrets — and the
effect was that nineteen advisories against `uv.lock`, ten of them high,
never reached the report while the `dependencies` category graded **5.0**: a
perfect score for a category whose only evidence source was excluded.

So `DEPENDENCIES` findings survive a path exclusion and everything else in
the same file does not. A secret or a code finding inside an excluded
lockfile stays excluded, which is what the operator asked for; only the
advisory about the *package* survives, because the path was never what it
was about.

**What it surfaced here, and what was *not* done about it.** The nineteen
are all against `uv.lock`, which this repository deliberately gitignores:
pyproject is the one source of dependency truth, and *"committing a lock
nothing enforces would create a second one, free to drift unnoticed"*. CI
installs with `pip install -e`, so no lockfile exists there and this
exemption changes nothing about this project's own CI audit. The advisories
describe a developer's resolved environment, and they will now be reported
in one.

They were briefly suppressed, and that was wrong twice over: nineteen
permanent entries in a committed file, pointing at a path no commit
contains — which this repository's own
`test_no_suppression_path_matches_nothing` lint caught immediately, being
exactly the "suppression that silently stopped covering anything" it exists
to prevent. The suppressions are gone; the chain is recorded here instead.

Every one is held by an upstream pin, read from the installed metadata
rather than inferred: `njsscan==1.0.1` requires `semgrep==1.172.0`, which
requires `mcp==1.23.3` and `pyjwt[crypto]~=2.13.0` — a compatible-release
pin forbidding the 2.14.0 that carries the fix. `checkov 3.3.22` pins
`asteval` and `ecdsa`, and `ecdsa` has no fixed version published at all.
None of it reaches a published install path: this package's only runtime
dependency is `PyYAML`, and none of its exact pins is affected.

**So the exemption matters most for the projects that do commit a
lockfile**, which is nearly all of them. There, excluding it had been
deleting the entire dependency axis while the category reported 5.0.


---

## D35 — Coverage names a language nothing read; depth is still open

**Status:** Accepted, with an open question · 2026-10-05

**Context.** `coverage: COMPLETE` meant "every configured scanner ran". That
is a fact about the scanner list, not about the tree. Audited
`calibration/.corpus/gin` — 7,146 lines of Go:

```text
coverage:             complete
code_vulnerabilities: 5.0
overall:              5.00 (A+)
```

**The first diagnosis of this was wrong, and the error is instructive.** It
said no scanner in the run read Go. Semgrep's offline profile carries five Go
rules — command injection, weak hash, weak cipher, TLS verification disabled,
weak random — and they fire on the shipped Go fixture. Go was read, by five
rules and no dedicated scanner.

The error came from lifting `LANGUAGE_SCANNERS` out of
`calibration/calibrate.py` without asking what it means there. Inside a study
with a fixed scanner set, `python: ("bandit",)` is a proxy for coverage
*depth*. Read as "what reads Python at all" it is false — `builtin_rules` is
Python-only and finds plenty. It broke
`test_a_grade_is_issued_only_when_a_declared_scanner_set_actually_ran`, which
declares `builtin_rules` and nothing else. The test was right.

**Decision.** Coverage knows which languages the **scored** tree contains and
names any that **nothing** in the run read, with the remedy, in the summary
and in the JSON. The map lists every verified reader. Scoped to the primary
tree exactly as the scoring denominator is, so a Go fixture under `tests/`
does not oblige a Python project to install `gosec`.

`PARTIAL`, not `FAILED`: `PARTIAL` withholds the verified grade and leaves
`require_scanners` alone, while `FAILED` would refuse to audit any repository
containing a shell script. An operator wanting the stricter reading of P7 has
`require_scanners`.

**Open question, deliberately unanswered.** Whether five generic rules counts
as *covering* a language. `COMPLETE` and `PARTIAL` cannot express depth, so
answering it needs a third state or a threshold — a statement about what this
tool promises rather than a bug fix. Until it is settled, a thinly-covered
language reports `COMPLETE` and a reader must look at the scanner list to see
how thinly. That is the honest description of the current behaviour, and it is
the question an audit should start from.

**What it does catch.** C, Rust, PHP and shell — nothing in the floor reads
any of them. On this repository the only shell file is
`examples/local-ci.sh`, which matches `docs_patterns` and therefore sits on
the documentation axis, correctly creating no obligation for the scored tree.

## D36 — Translated READMEs are short pages, not full translations

**Status:** Accepted · 2026-10-30

**Context.** The README opens with a language row (Spanish, German, French,
Hindi, Simplified Chinese) and a badge row, matching `maintainability-agent`.
The English README is long and changes with most releases.

**Decision.** Each `README.<code>.md` is a short, machine-translated page: what
the tool is, how to install it, how to run it once, and a link back to the
English README as the only complete copy. Its first line declares it a machine
translation, and it carries no version number, so a release never leaves it
stale. `tests/unit/test_readme_translations.py` holds the language set, each
page's shape, and every badge's package, owner and workflow.

**Rejected: full translations.** Every README change would need five
translations that nobody here can review, and a translation that drifts from
the English is worse than none: it states things the tool no longer does.

## D37 — A pull request runs each test once; the Python matrix runs on release tags

**Status:** Accepted · 2026-10-31

**Context.** CI ran the suite three times on every pull request: a five-leg
Python matrix, an offline-ruleset job, and the required-coverage job, which
ran the whole suite again against the installed scanner floor. Every merge to
`main` then ran all of it once more. The tests were the same tests each time.

**Decision.**

- A pull request runs one job, *Tests and scanner coverage*: on Python 3.12,
  with the scanner floor and RuboCop installed, it runs lint, formatting, the
  full suite once with coverage, a guard that no offline-ruleset test was
  skipped, the wheel build, the toolchain preflight and the repository's own
  required-coverage audit with its code-scanning upload.
- A merge to `main` runs no tests. `self-audit.yml` runs the audit and uploads
  its SARIF, so code scanning describes `main`.
- The Python version matrix (3.10, 3.11, 3.13, 3.14) runs on release tags, in
  `release.yaml`, before the build. 3.12 is left out of the matrix because the
  build runs the full suite on it.
- Branch protection requires *Tests and scanner coverage* and *Commit identity
  and signatures*.

**Rejected: keeping the matrix on every pull request.** A test that passes on
3.12 and fails on another supported version is still caught before it ships,
because the release cannot publish until the matrix is green; what is given up
is finding it on the pull request rather than at the tag, for every pull
request's cost in runner minutes.

## D38 — A release starts from a version bump on main, publishes on approval, then tags

**Status:** Accepted · 2026-10-31

**Context.** A release began with a person pushing a signed `v*` tag from a
laptop. Nothing checked that the tagged commit had reached `main` through its
required checks, the `pypi` environment that publishes through PyPI Trusted
Publishing had no protection rules, and a tag could be moved or deleted after
the fact.

**Decision.**

- A release is a pull request that bumps `__version__`. On the merge,
  `cut-release.yml` sees an untagged version and dispatches `release.yaml` on
  `main`. It runs no tests and cuts no tag.
- `release.yaml` refuses a commit that is not on `main` and a version that is
  already tagged, runs the Python version matrix and the full suite (D37), and
  builds and attests the distributions.
- `publish-pypi` runs in the `pypi` environment, which requires the
  maintainer's approval and deploys only from `main` or a `v*` tag.
- The tag is cut after PyPI accepts the upload, and the GitHub release follows
  the tag. A declined approval or a failed build therefore leaves no tag
  naming a version PyPI does not have.
- A ruleset makes `v*` tags immutable: no update and no deletion, except by an
  administrator.
- No long-lived credential: PyPI publishing stays on OpenID Connect, scoped to
  the publish job.

**Rejected: tagging first.** It was built that way first. A tag cut before
the approval names a version that may never reach PyPI, and the next release
of that version is then refused as already tagged.

**Rejected: restricting who may create a `v*` tag.** On a repository owned by
a user rather than an organization, GitHub does not accept the Actions app as
a ruleset bypass, so restricting creation would stop the release's own tag
job. The way around it, a deploy key, is a stored credential this release
exists to avoid. A stray tag cannot ship anyway: the build refuses a commit
off `main`, and publishing waits for approval.

## D39 — A new feature states its material improvement, with evidence, before it is built

**Status:** Accepted · 2026-12-04 · applies to this repository and to
`maintainability-agent`

**Context.** The product owner's rule for both tools, 2026-12-04: *"all new
features must materially improve MA / SCA"*. A feature that adds surface
without changing what either tool catches, gets right, or costs its user is
maintenance with no return, and every addition here is something the
security pillar and the work order must then stay consistent with.

**Decision.** Before a new feature is built, it states the material
improvement it makes, with evidence. The improvement is one of:

- **a real miss it catches** — a vulnerability or condition the tool did not
  report, shown on a real repository or a captured fixture;
- **a false result it removes** — a finding, grade or gate outcome that was
  wrong, shown with the run that produced it;
- **a user cost it cuts** — time, noise or work the operator or the sibling
  tool spends today, measured (for example, code-scanning alerts nobody
  should act on).

The statement and its evidence are written where the feature is proposed (its
issue, pull request or decision entry) before the code, and a feature that
cannot name one is not built.

**Not affected: defect work.** Fixing a defect restores what the tool already
promises; it needs no case beyond the defect itself.

**Rejected: judging the improvement after the feature ships.** By then the
cost is paid and the surface is permanent; the point is to decide before the
work, on evidence, not to justify it afterwards.

## D40 — No new language support without a compelling case put to the product owner first

**Status:** Accepted · 2026-12-04 · applies to this repository and to
`maintainability-agent`

**Context.** The product owner's rule for both tools, 2026-12-04: *"not
interested in new languages added at this time, unless you have a compelling
case"*. Each language this tool reads carries a floor scanner, its coverage
check (D12, D35), calibration, and the adapters and fixtures that hold them
honest. Breadth added before depth is earned is cost without a measured
return, which is also what D39 refuses.

**Decision.** No new language support is added to secure-code-agent or
maintainability-agent unless a compelling case is put to the product owner
first and accepted. The case names the users or repositories it serves and
the evidence, in the terms of D39: a real miss it catches, a false result it
removes, or a user cost it cuts.

**Not affected:** defect work in a language already supported, and the depth
of an existing language's coverage.

**Rejected: adding a language because a scanner for it is available.** That
a tool exists is not a case for it; the cost lands on every release after.
