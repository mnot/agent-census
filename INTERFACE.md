# Interface Contract

This document says what a person running agent-census can see and rely on, and what the tool does to other hosts on their behalf. Each clause has an ID so that code, tests, issues and bug reports can cite it. It is not a specification and it is not tested.

**Audiences.**

- **Analyst (A).** Runs `analyze` and `inspect` over their own access logs and reads the output.
- **Maintainer (M).** Improves what the tool recognises: runs `calibrate`, `audit` and `wba-check`, and edits the reference data. Everything in the Analyst section holds for them too.

Clauses that hold for both are prefixed E.

**Out of scope.** How a kind or tag is derived ([SPEC.md](SPEC.md)); the numbers behind a threshold; the layout, colours and wording of reports and `--help`; the Python modules; the format of the reference data files (each data directory has its own README).

**Precedence.** [SPEC.md](SPEC.md) and the tests win. Where either disagrees with this document, this document is wrong. For option names and defaults, `--help` wins.

**IDs.** A clause keeps its ID. A retired clause is struck through in place, and its number is not reused.

## Contents

- [Terms](#terms)
- [Everyone (E)](#everyone-e)
- [Analyst (A)](#analyst-a): [Running an analysis](#running-an-analysis) · [Narrowing and grouping](#narrowing-and-grouping) · [Verdicts](#verdicts) · [The report](#the-report) · [Network access](#network-access) · [Inspecting a client](#inspecting-a-client) · [Saved settings](#saved-settings)
- [Maintainer (M)](#maintainer-m)

## Terms

- **Actor group**: a report row that stands for several clients with the same User-Agent and tags, such as one operator's many addresses.
- **AS**: the autonomous system an address belongs to, identified by a number and an organisation name.
- **Cache**: fetched lists, DNS answers and keys kept between runs, under the user's cache directory (`~/.cache/agent-census`, or `$XDG_CACHE_HOME`).
- **Client**: the unit that gets a verdict: all the log lines sharing one identity. By default the identity is the address plus the User-Agent, except that the addresses of a DNS-verified crawler are folded into one client.
- **Confidence**: the strength of a kind verdict, shown as a percentage. It orders verdicts; it is not a probability.
- **Declared identity**: the known crawler or agent a client names in its User-Agent.
- **Digest**: the Markdown output of `calibrate`.
- **Evidence**: the measurement or fact behind a kind or a tag, stated in the report.
- **Kind**: the single primary verdict on a client. The report shows kind names with spaces (`search engine`); Kinds fall into five bands, always shown in this order:
  - Human-like: `browser`, `app`, `feed_reader`, `web_tool`, `ai_user`.
  - Utility bots, which reference or observe content: `search_engine`, `archiver`, `social_preview`, `ads`, `monitor`.
  - Harvesters, which ingest content: `ai_crawler`, `seo_marketing`, `data_harvester`, `crawler`, `scraper`.
  - Suspicious, defined by conduct or a forged identity: `spam_bot`, `vuln_scanner`, `spoofed_browser`, `impersonator`.
  - Unattributed: `automation` (clearly a machine, purpose unidentified) and `unknown`.
- **Origin network**: where a client's address sits: a named hosting provider, a shared-egress network (a privacy relay or Tor), or a residential or unidentified network.
- **Reference data**: the lists of agents, networks, User-Agent and path markers, and the numeric tuning, that ship with the tool.
- **Report**: the output of `analyze`.
- **Saved settings**: options the tool remembers between runs, kept in `~/.config/agent-census/config.json` (or under `$XDG_CONFIG_HOME`).
- **Saved site**: a named set of saved settings and log files for one web site, chosen with `--site`.
- **Tag**: a descriptor of a client that sits alongside its kind rather than competing with it.
- **Trace**: a sample of a client's requests, shown by `inspect`.
- **Verified**: a client whose declared identity was confirmed by reverse DNS, a published IP range, or a Web Bot Auth signature.
- **Web Bot Auth**: a scheme in which a client signs its requests, so that its identity rests on a key its operator publishes in a key directory rather than on a header anyone can write.

## Everyone (E)

**Output and status**

- **E1.** Output goes to standard output. `analyze`, `calibrate` and `inspect` can write it to a file with `-o` instead. Notes and warnings go to standard error, so redirecting output never captures them.
- **E2.** A run that completes exits 0, except `wba-check` (M6). A run that can't proceed prints `error:` and a reason, and exits non-zero: 2 for bad options or configuration, 1 for a log or output file that can't be read or written, 130 when interrupted.
- **E3.** A problem in the tool's own inputs or setup that would otherwise read as a quiet non-result prints a warning. A log format that matches almost nothing and an unreachable network are examples.

**Other hosts**

- **E4.** Every HTTP request the tool makes to another host sends a User-Agent naming `agent-census`, its version, and the project's PyPI page.
- **E5.** Fetched lists and API responses are cached for a week, DNS answers for a day (a non-answer for an hour), and Web Bot Auth keys indefinitely, since a key can't go stale. A range list whose refresh fails falls back to the cached copy, and the report says so.

**Local files**

- **E6.** The saved-settings file is readable only by its owner, because it can hold an API token.

## Analyst (A)

### Running an analysis

- **A1.** `analyze` (also spelt `analyse`) reads one or more logs and produces a report of the clients in them, grouped by kind. The report is HTML unless `--md` asks for Markdown.
- **A2.** Several logs are pooled into one analysis whatever order they are given, and plain and gzip (`.gz`) files can be mixed. A client that spans a log rotation is one client.
- **A3.** Logs are Apache access logs, or Cloudflare Logpush JSON. For Apache the format is `combined` unless a preset or a `LogFormat` directive is given, and a run that assumed `combined` says so.
- **A4.** Lines that can't be parsed are skipped and counted in the report, with the first one shown.
- **A5.** A tag that reports an optional log field, such as the TLS version, is not emitted for a client whose lines lack it. A signed request that covers a component the log lacks, such as the host, method or path, is reported as unverifiable, never as forged.
- **A6.** Reference data comes with the installed version and can't be overridden at run time. Verdicts for the same log can therefore change between versions.

### Narrowing and grouping

- **A7.** `--since` limits an analysis to recent traffic. A log file wholly outside the window is skipped unread, and the report says how many were.
- **A8.** The window ends now, or with `--from-latest` at the newest timestamp in the logs, which suits archives. `--from-latest` without `--since` is an error.
- **A9.** `--vhost` keeps only lines served for a host containing the given text, matched against the logged virtual host or else the Host header. Repeating it keeps a line that matches any of them.
- **A10.** `--identity` chooses what makes a client: the address and User-Agent (the default), the address alone, the subnet and User-Agent, or the left-most `X-Forwarded-For` address and User-Agent for a site behind a proxy.
- **A11.** `--min-requests` drops clients below the given count from the whole report, including the client count in the header.

### Verdicts

- **A12.** A client gets one kind with a confidence, and any number of tags. Where the evidence is thin, neither pole of a two-sided tag appears (`has-cache` and `lacks-cache`, for example): an absent tag means the tool couldn't tell, not that the answer is no.
- **A13.** A client with a declared identity is classed as that crawler unless a check contradicts it. It becomes an `impersonator` when reverse DNS, a published IP range, its origin AS, or a Web Bot Auth signature disagrees with the identity it declared.
- **A14.** A check that couldn't be completed, such as an unreachable range list or a DNS timeout, leaves a client unverified. It never makes one an `impersonator`.
- **A15.** Web Bot Auth outranks the network checks. A failed signature makes a client an `impersonator`, and a valid one clears an impersonator verdict that came from the network checks, unless the User-Agent names a different registered operator than the one that signed.
- **A16.** Conduct is not forgery. A real crawler that ignores `robots.txt` or probes paths gains tags, but is never called an `impersonator` for it.
- **A17.** The report states each kind in one line, so a reader needn't know the kinds in advance.

### The report

- **A18.** The header says what was read and how much of it was used: source file names, line counts, the time range, the identity strategy and client count. It also notes anything that weakens the result, such as unusable range feeds or too few browsers to calibrate site-relative tags.
- **A19.** The summary by kind gives each kind's clients, requests and bandwidth, with their shares, and the share of its requests and bandwidth that came from verified clients. Kinds with no clients are omitted.
- **A20.** An `impersonator` is never counted as verified, even if one check passed. A client confirmed only by AS association isn't counted either, since that is weaker than a DNS, range or signature check.
- **A21.** The kind-by-network table shows which origin network each kind's requests came from. Small hosting providers are folded into a column named "Other datacenters", and addresses on no listed network fall under "Residential / unknown".
- **A22.** Each kind has a table of its busiest clients with requests, bandwidth, confidence, tags and the top evidence. Clients beyond `--top` (five by default) are counted in Markdown, and an HTML report lets the reader expand further.
- **A23.** An actor group's row says how many addresses it folds. The HTML report lists the members under it; the Markdown report points to `inspect` for them.
- **A24.** With a `robots.txt` supplied, each client is marked as respecting it, violating it, or unclear (too few requests, or no rule applied). A `robots.txt` fetched live is noted as fetched on its date, because the live rules may differ from those in force during the log period.
- **A25.** With a MaxMind country database, the busiest clients of each kind other than `browser`, `app` and `feed_reader` get a flag for the country most of their traffic came from, or a neutral globe when no country dominates. A client whose operator was identified, by DNS, IP range, signature or AS, gets none.
- **A26.** With a MaxMind ASN database, each client's AS is looked up from its address, and that answer wins over an AS the log already carries.
- **A27.** A fault of a client or of a bot operator, such as an unreachable key directory, is shown on the client it concerns and not as a warning (E3).
- **A28.** The report names log files and a local `robots.txt` by file name, never by path.
- **A29.** An HTML report written with `-o` lets a reader click a client to see its trace and the reasoning behind its verdict, in the page. That detail is kept in a directory beside the report, named after it (`census.html` has `census.inspect/`), and the two travel together.
- **A30.** Running again to the same report name replaces that directory's per-client files, so disk use follows the latest run. Reports with other names, even in the same folder, keep their own directories.
- **A31.** The in-page detail needs the report served over HTTP; opened from disk, a click reports that the data couldn't be loaded. A report written with `--no-inspect-data` copies the client's id on a click instead.
- **A32.** A Markdown report, or an HTML report sent to standard output, has no per-client detail; `inspect` supplies it.

### Network access

- **A33.** An analysis contacts only: the local DNS resolver, about clients whose User-Agent declares a known crawler; the providers that publish IP-range lists for crawlers, hosting networks and shared-egress networks; the key directory a signed request names in its `Signature-Agent` header; and a `robots.txt`, only when a robots URL or host is given or was saved.
- **A34.** The only log data in an outbound request is a client's address, in a DNS query, and the key-directory URL a signed request names. A URL that comes from a log is fetched only if it is `http` or `https`.
- **A35.** `--no-verify-bots` stops the verification of declared identities: the DNS, IP-range and signature checks. `--no-fetch-ranges` stops fetching range lists and key directories; crawler checks then use any cached list, and hosting and egress attribution use only the ranges shipped with the tool. Neither stops a `robots.txt` fetch.

### Inspecting a client

- **A36.** `inspect` prints Markdown for the selected clients: every signal that fired, including the runners-up, the measured features, the `robots.txt` finding and a trace.
- **A37.** Clients are selected by `--client`, `--kind`, `--actor`, `--network` or `--tag`, and a client must match every selector given. `--network` and `--tag` match on part of the name, so a family prefix such as `wba` selects the whole family. `--actor` takes the id shown on a grouped row of the HTML report.
- **A38.** `--kind` takes the name of a kind, spelt with underscores, spaces or hyphens. Any other value is an error that lists the valid kinds, rather than a selection that matches nothing.
- **A39.** A selection that matches nothing prints "No matching clients." and exits 0.
- **A40.** The analysis keeps detail for the busiest clients of each kind (1000 by default, `--max-per-kind`), with exact totals for the rest. `inspect` can select only clients kept in detail, so a quiet client in a busy log may not match unless `--max-per-kind 0` is passed.

### Saved settings

- **A41.** Some options are remembered once passed: the log format, the identity, the `--robots-file` or `--robots-url` source and the MaxMind database paths. A run that stores something prints a `note:` naming what it stored and whether that was globally or for a saved site.
- **A42.** A setting comes from the command line, else the saved site, else the saved defaults.
- **A43.** A saved site also keeps its log files, its `--vhost` filters and an output path per command, so `analyze --site NAME` alone repeats its analysis. A saved log file that has since gone is skipped with a note.
- **A44.** The MaxMind paths and the API token belong to the machine and are always global.
- **A45.** An output path is remembered only for a saved site. A run without `--site` never writes to a remembered path.
- **A46.** `--no-persist` uses saved settings but writes nothing. `--config PATH` reads and writes a different settings file.
- **A47.** A settings file that can't be read, isn't valid, or comes from a newer version is ignored with a warning and never overwritten. Unrecognised entries are reported and dropped the next time settings are saved.

## Maintainer (M)

- **M1.** `calibrate` takes the same inputs as `analyze` and prints a digest of the traffic most likely to be misclassified: unrecognised networks, declared crawlers that couldn't be verified, flagged spoofs, User-Agents the tool couldn't read a browser version from, singletons, unknowns and conflicting signals. It keeps every client in detail, so it uses more memory than `analyze`; `--top` caps the rows in each section.
- **M2.** `audit` checks the datacentre and egress network ASN lists in the reference data against Cloudflare Radar, RIPEstat and PeeringDB, flags mismatches and dead ASNs, and suggests sibling ASNs. With `--asn` it assesses the given candidates instead, such as the unrecognised ones from the digest.
- **M3.** `audit` needs a Cloudflare Radar API token, taken from `--token`, else `$CF_API_TOKEN` or `$CLOUDFLARE_API_TOKEN`, else the saved settings. A token passed with `--token` is saved; without any token the run exits 2 and says how to get one.
- **M4.** `audit` sends AS numbers to those services, and the token only to Cloudflare. No client addresses or log content leave the machine. `--no-peeringdb` leaves PeeringDB out, and `--refresh` ignores cached responses.
- **M5.** `wba-check HOST` fetches the Web Bot Auth key directory of a host or URL, using only its scheme, host and port, and reports what would keep a signed request from that host from verifying here. It is not a conformance test of the directory specification.
- **M6.** Each `wba-check` finding is marked ok, warn or error. The exit status is 1 if any is an error and 0 otherwise.
- **M7.** When `wba-check` finds usable keys, it prints an operator entry ready to paste into the Web Bot Auth reference data.
- **M8.** Teaching the tool a new agent, network or marker is a change to the reference data, not to code. A data file that doesn't match its expected shape stops the run with an error naming the file.
- **M9.** Reference-data entries say what a network or agent is, such as hosting, datacentre or egress, and don't characterise the operator.
