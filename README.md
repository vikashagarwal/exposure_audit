# exposure_audit

[![test](https://github.com/vikashagarwal/exposure_audit/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/vikashagarwal/exposure_audit/actions/workflows/test.yml?query=branch%3Amain)
[![Gem Version](https://img.shields.io/gem/v/exposure_audit)](https://rubygems.org/gems/exposure_audit)
[![Downloads](https://img.shields.io/gem/dt/exposure_audit)](https://rubygems.org/gems/exposure_audit)
[![Ruby](https://img.shields.io/badge/Ruby-2.3%20to%204.0-CC342D?logo=ruby&logoColor=white)](docs/compatibility.md#every-ruby-version-23-to-40)
[![Rails](https://img.shields.io/badge/Rails-2.3%20to%208.1-D30001?logo=rubyonrails&logoColor=white)](docs/compatibility.md#every-rails-version-23-to-81)
[![Node.js](https://img.shields.io/badge/Node.js-0.10%20to%2026-5FA04E?logo=nodedotjs&logoColor=white)](docs/compatibility.md#every-nodejs-version-010-to-26)
[![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)](docs/compatibility.md#macos-linux-and-windows)
[![GitHub stars](https://img.shields.io/github/stars/vikashagarwal/exposure_audit)](https://github.com/vikashagarwal/exposure_audit/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/vikashagarwal/exposure_audit)](https://github.com/vikashagarwal/exposure_audit/forks)
[![Open issues](https://img.shields.io/github/issues/vikashagarwal/exposure_audit)](https://github.com/vikashagarwal/exposure_audit/issues)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE.txt)

Lists the **open vulnerabilities your application is exposed to**: in every package it installs, every
JavaScript or CSS library it loads, the Ruby and Node.js versions it runs on, the database, cache and web
server images it runs in containers, and its own code. For each one it says **whether the app really uses the
vulnerable part** or only has the package installed, and flags what attackers are **already exploiting** (CISA
KEV, EPSS) and **malicious packages**. Before you install a gem update, it **reviews what the new version
changed** (a native extension, a RubyGems plugin, decode-and-eval code, credential or AI-agent file access) and
**whether it was released like the versions before it** (a stolen rubygems.org key can push a gem, but not a tag to the
project's repository), and flags **new gems whose name does not exist or looks like a well-known gem's**. npm packages that a
lockfile change brings in are **[reviewed too](#reviewing-npm-updates-before-you-install-them)**. It writes a report that says what to
fix first, which you can read, share or feed to CI, plus a CycloneDX SBOM and VEX for other security tools.

**[See a live demo report](https://vikashagarwal.github.io/exposure_audit/demo/)**: a made-up Rails shop with old
packages in it, nothing to install.

Why it exists: [AI is making vulnerabilities arrive faster](https://www.linkedin.com/feed/update/urn:li:activity:7540376365594808320/)
(LinkedIn post).

```
$ exposure_audit
exposure_audit 0.10.0 — /srv/shop (working tree on main (4f2c9a1d0be), with uncommitted changes)
  1842 packages in 7 sources; scans: vendored_js, bundled_js, assets, osv, bundler_audit, npm_audit, runtimes, services, brakeman, gem_diff, npm_diff, exploits, exposure
  Open findings: 11 (critical 0, high 0, moderate 10, low 1)
  Really exposed: 3 · Probably exposed: 4 · Needs review: 2 · Installed only, safe: 2
  Malicious packages: 0 · Known exploited (CISA KEV): 1
  Since the last run: 1 new, 1 fixed
  Support ends soon: Rails 8.0 (2027-01-31)
    CVE-2020-11023       MODERATE  jquery 3.4.1  KNOWN EXPLOITED
    CVE-2020-11022       MODERATE  jquery 3.4.1
    CVE-2019-8331        MODERATE  bootstrap 4.1.3  NEW
  Gem updates: 2 reviewed · high risk 0 · medium 1
    MEDIUM  faraday-retry 2.2.1 -> 2.3.0: now makes network calls
  Fix first:
    jquery 3.4.1                 Upgrade to 3.5.0 (fixes all 2)
                                 $ npm install jquery@3.5.0
    bootstrap 4.1.3              Upgrade to 4.3.1
                                 Change the version in the URL to 4.3.1, and its integrity hash if it has one.
  Report: exposure-audit-report/index.html
```

- [Quick start](#quick-start)
- [New in 0.10](#new-in-010)
- [Reviewing gem updates before you install them](#reviewing-gem-updates-before-you-install-them), and [npm updates](#reviewing-npm-updates-before-you-install-them)
- [What it checks](#what-it-checks)
- [What it does not check](#what-it-does-not-check)
- [Install](#install) and [compatibility](#compatibility)
- [How it works](#how-it-works)
- [Usage](#usage)
- [Is the app really exposed?](#is-the-app-really-exposed)
- [The report](#the-report)
- [Configuration: `.exposure_audit.yml`](#configuration-exposure_audityml)
- [Scheduled runs](#scheduled-runs-off-by-default)
- [CI: GitHub Action, Docker, only new findings](#ci)
- [Privacy: what leaves your machine](#privacy-what-leaves-your-machine)
- [Limits](#limits)

## Quick start

1. **Install** it on its own (or in the app's Gemfile, [below](#install)):

   ```bash
   gem install exposure_audit
   ```

   Or try it without installing, on Ruby 3.2 or newer: `gem exec exposure_audit`.
   On the Ruby that comes with macOS, it takes [three commands](docs/compatibility.md#the-ruby-that-comes-with-macos).

2. **Run** it in the app's folder. It reads files only: it never boots the app or installs anything.

   ```bash
   cd path/to/app
   exposure_audit
   ```

3. **Read the result** in `exposure-audit-report/index.html`:
   - The **banner** at the top says what matters most: what a change adds, a malicious package, a known-exploited advisory,
     a risky gem or npm update, or a scan that did not run. Click it to jump to those findings.
   - **Fix first** lists one action per vulnerable package, in order: what to upgrade to, and why it is that high.
   - **What was checked** shows every scan and whether it ran, so an empty report is never mistaken for a full check.
   - Each finding carries three separate signals: **severity** (how bad the bug is), **exploit activity** (CISA KEV,
     EPSS: are attackers using it) and **exposure** (does this app use the vulnerable part).

4. **Run it on every pull request** (optional). One command writes the file for GitHub Actions or GitLab; you commit it
   ([CI](#ci)):

   ```bash
   exposure_audit init --ci
   ```

## New in 0.10

**npm updates are reviewed before you install them**, as gem updates already were. Every package that a lockfile change adds or
updates is compared with the version before it, by what npm publishes about both: a version that npm took down, a new install
script, a dependency that somebody else published days ago, a missing signature. No package is downloaded or run
([what it flags](#reviewing-npm-updates-before-you-install-them)). A high-risk update fails the run; to only report:

```yaml
# .exposure_audit.yml
npm_diff:
  fail_on: none
```

**pnpm projects: packages that were never checked now are.** Newer pnpm versions write `pnpm-lock.yaml` in two parts, and only the
first, about pnpm itself, was read. Nothing in the report said so. If your project uses pnpm, expect new findings. What only
development dependencies pull in is "Installed only, safe" there too, as it already was for npm and Yarn.

**Also:** packages that Yarn installs under another name are looked up by their real name, and scans that run at the same time no
longer disturb each other. What can fail a CI job that passed before: [CHANGELOG](CHANGELOG.md#0100-2027-01-02).

0.9 corrected the verdicts, after running the gem on 50 public Rails apps and checking its answers against their source: "Really
exposed" now has a real reason. A check with `fail_on` no longer passes because a scan could not run or a finding has no severity.
Fix first no longer suggests npm versions that are marked as deprecated, and a comment on merge requests came to GitLab too.
0.8.0 added the comment on pull requests, `init --ci`, the README badge, and the check of how a gem update was released.
0.7.0 added the GitHub Action, the Docker image, failing only on new findings, the command for each fix, and the end of
life of Rails, Django and Python, and corrected Ruby and Node.js versions that showed 0 CVEs.
0.6.0 corrected GitHub Actions that were reported as clean, Python packages imported under another name, and CVSS 4.0
scores.
0.5.0 added the name checks for new gems (made up, mistyped, lookalike, hardly any downloads), before `bundle lock` too.
0.4.0 added the gem update review, Fix first, What was checked, clickable banners, and checksums, the dependency
graph and evidence in the SBOM and VEX. 0.3.0 added known-exploited and EPSS flags, malicious packages, server and
base OS images, SBOM and VEX output and the HTML report's filters and themes. Full list: [CHANGELOG.md](CHANGELOG.md).

## What it checks

Every source is found anywhere in the project, not only at the root. That includes engines, nested apps,
`vendor/`, `script/` tools and monorepo folders. Every dependency is checked, including transitive ones.

| Scan | What it reads | Checked against |
|---|---|---|
| `gems` | every `Gemfile.lock` (direct and transitive gems, GIT and PATH gems, platform variants; Bundler 1.0 to 2.6 formats). Rails 2.x apps without Bundler: `RAILS_GEM_VERSION` and `config.gem` in `config/environment.rb`, Rails frozen into `vendor/rails`, gems unpacked into `vendor/gems` | OSV.dev (GitHub Advisory Database + RubySec) |
| `npm` | every `package-lock.json` / `npm-shrinkwrap.json` (v1–v3), `yarn.lock` (v1 and Berry), `pnpm-lock.yaml`, `bun.lock` | OSV.dev (GitHub Advisory Database + npm) |
| `python` | `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`. For a `requirements.txt` with unpinned lines (`requests>=2`), `pip install --dry-run --report` works out exactly what would be installed today, transitive packages included, without installing anything | OSV.dev (PyPA + GitHub) |
| `vendored_gems` | gems copied under `vendor/` and gemspec dependencies pinned to one version | OSV.dev |
| `vendored_js` | JavaScript libraries copied into the project (`public/`, `vendor/assets`, `app/assets`, `lib/`, ...), found by the version banner in the file: jQuery, jQuery UI, Bootstrap, Moment, Lodash, Underscore, DOMPurify, CKEditor 4, TinyMCE, Highcharts, DataTables, Select2, pdf.js, Quill, Popper, flatpickr, JSZip, Leaflet, highlight.js, jsPDF, jQuery File Upload and about 40 more, plus Prototype and script.aculo.us (the Rails 1–3.0 defaults) | OSV.dev, as the npm package; Prototype against NVD, which is the only place its advisories are listed |
| `bundled_js` | libraries compiled into built bundles and concatenated files: the license banners kept inside any `.js` file (read whole, not just its first 20 KB), and the library sources inside source maps (`*.js.map`), so a stale build that ships an older version than its lockfile is caught | OSV.dev, as the npm package |
| `github_actions` | `uses: owner/repo@v1.2.3` and `uses: owner/repo@<commit> # v1.2.3` in `.github/workflows/*.yml` and `action.yml` ([details](#github-actions)) | OSV.dev's list of GitHub Actions advisories, compared on your machine |
| `assets` | what a Rails asset pipeline loads without a lockfile: **import map pins** (`config/importmap.rb`, versions from the pin URL or the `# @1.2.3` comment), **CDN tags** (`<script src>`, `<link href>`, `javascript_include_tag` on jsDelivr, unpkg, cdnjs, code.jquery.com, Google Hosted Libraries, BootstrapCDN, esm.sh, jspm), and the **library inside asset gems** (`bootstrap`, `bootstrap-sass`, `jquery-rails`, `jquery-ui-rails`, `select2-rails`, `momentjs-rails`, ...) | OSV.dev, as the npm package |
| `runtimes` | the Ruby, Node.js and Python versions the project pins: `.ruby-version`, `.rvmrc`, `.nvmrc`, `.node-version`, `.tool-versions`, `Gemfile` `ruby`, `Gemfile.lock` `RUBY VERSION`, `package.json` `engines` and `volta`, Dockerfile `FROM ruby:`/`FROM node:`/`ARG RUBY_VERSION=`, compose images; Node.js LTS codenames (`lts/hydrogen`, `node:gallium-alpine`) and lines (`18.x`, `^16.13.0`) too. For Python: `.python-version`, `runtime.txt`, `.tool-versions`, `Pipfile`, `FROM python:`. Also the Rails and Django versions in the lockfiles, for their end of life | CVEs for that exact version: NVD, plus Node.js's own advisory list and, for Ruby, the ruby-advisory-db. endoflife.date (end of support, latest patch) |
| `services` | the servers and base OS images the project runs in containers: `FROM` lines in Dockerfiles and `image:` lines in compose files. PostgreSQL (`postgres`, `postgis/postgis`), MySQL, MariaDB, Redis, Elasticsearch, MongoDB, Memcached, RabbitMQ and nginx, including their `bitnami/` images; Debian, Ubuntu and Alpine, also from the suffix of other images (`ruby:3.3-slim-bookworm`, `node:20-alpine3.19`). Reads `${VAR:-default}` tags; skips untagged and `latest` images | endoflife.date (end of support, latest patch). For an exact server version (`redis:7.2.4`), NVD CVEs too. OS images get end-of-life only: their CVEs are in their packages, which need an image scanner such as `trivy image` |
| `gem_diff` | gems added or updated in each `Gemfile.lock` since a git ref (`--base`; `HEAD` when the working tree is scanned): the old and new `.gem` files, read as data; for new gems (also ones only in the `Gemfile` so far), the name, downloads and age | the version before it, the tags in the gem's source repository, a list of the most downloaded gem names that ships with this gem, and the gem's release history on rubygems.org ([below](#reviewing-gem-updates-before-you-install-them)) |
| `npm_diff` | npm packages added or updated in each `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` and `bun.lock` since the same git ref | what npm's registry says about the version before it, the package's release history and the dependencies it adds ([below](#reviewing-npm-updates-before-you-install-them)) |
| `bundler_audit` | `bundle-audit check --update` on every `Gemfile.lock` | ruby-advisory-db |
| `npm_audit` | `npm audit --package-lock-only` on every `package-lock.json` with whichever npm is on the PATH, 6 or newer (yarn, pnpm and bun lockfiles are covered by OSV only). Also asks whether npm marks a version that [Fix first](#fix-first) suggests as deprecated, for every npm package | npm registry advisories |
| `brakeman` | the app's own Ruby code: every folder with a `config/application.rb`, or `config/environment.rb` for Rails 2.x (so `src/` or `apps/web` in a monorepo too) | Brakeman's checks (SQL injection, XSS, mass assignment, ...) |
| `exploits` | the CVE ids of the findings | **CISA KEV** (the Known Exploited Vulnerabilities catalog: attackers are using it now) and **FIRST EPSS** (the chance it is exploited in the next 30 days). Known-exploited findings are marked and sorted first in each verdict group |
| `exposure` | the app's own code, to decide whether each finding really affects it ([below](#is-the-app-really-exposed)) | — |

When several scanners report the same advisory under different ids (CVE, GHSA, RubySec, npm), the findings
are merged into one, with every id and every scanner listed.

**Malicious packages.** OSV.dev also lists packages that are malware, not packages with a bug (the OpenSSF
malicious-packages database, ids starting `MAL-`, for npm, PyPI and RubyGems). Such a finding is always
reported as **critical** and **Really exposed**, even as a dev dependency, because installing the package
already ran the attacker's code on every machine that installed it. Remove it, and treat those machines
(developer laptops, CI, servers) as compromised: rotate the secrets they hold.

### GitHub Actions

| In the workflow | What happens |
|---|---|
| `actions/cache@v4.0.2` | checked as 4.0.2 |
| `actions/cache@<commit> # v4.0.2` | checked as 4.0.2: the version in the comment, as Dependabot and Renovate write it. The comment is trusted, and the finding says so; the commit itself is not looked up. Only a commit that the advisory names as its fix is known not to be affected, whatever the comment says |
| `actions/cache@<commit>`, or `# v4` beside it | not checked: write the full version in the comment |
| `actions/cache@v4`, `@main` | not checked: the tag moves, so the workflow does not say which version runs |

A note in the report counts the ones not checked, and the HTML report lists them under **Sources read**. A finding here is
always "Needs review": actions run in CI, not in the app, but a bad one can leak the workflow's secrets. To accept
one, add its id under `ignore` in [`.exposure_audit.yml`](#configuration-exposure_audityml).

## What it does not check

So that "no findings" is read correctly:

- **It does not run the app.** It reads files and code; it does no dynamic testing (no requests, no fuzzing,
  no login), so it cannot see misconfigured servers, TLS, headers or cookies.
- **Your own code is checked only by Brakeman**, and only for Ruby on Rails. Other languages in the repository
  are not analysed, and Brakeman finds only the patterns it knows.
- **No secrets scanning.** Use gitleaks or trufflehog for committed keys and passwords.
- **No licenses.** The SBOM lists packages, versions and checksums, not their licenses.
- **Only the ecosystems listed above.** RubyGems, npm (and yarn, pnpm, bun), PyPI and GitHub Actions; no Go, Java,
  PHP, .NET or Rust lockfiles.
- **OS packages inside container images** are not checked (only the image's end of life); use `trivy image`.
- **Unknown vulnerabilities.** Advisories come from OSV.dev, NVD, ruby-advisory-db and npm. A bug nobody has
  reported yet is not found. The reviews of gem and npm updates look for risky *changes*, and for suspicious names of new
  gems, which can catch some new malware, but they are heuristics, not a guarantee.
- **Private registries.** Gems and npm packages from a private server are listed, but no advisory database
  knows about them.

## Install

In the app's Gemfile (the report is a development tool, so keep it out of production):

```ruby
group :development do
  gem "exposure_audit", require: false
end
```

To stay on one release line (new scans arrive in minor versions), pin it: `gem "exposure_audit", "~> 0.10.0"`.

Or on its own, without touching the app:

```bash
gem install exposure_audit
```

On the Ruby that comes with macOS (2.6), use [these three commands](docs/compatibility.md#the-ruby-that-comes-with-macos) instead.

Brakeman and bundler-audit come with the gem, so the app does not need either in its Gemfile. `npm audit`
needs `npm` on the PATH; without it, that one scan is skipped with a note.

### Compatibility

| | Supported |
|---|---|
| Ruby (to run exposure_audit) | 2.3 to 4.0 |
| Rails apps it scans | 2.3 to 8.1 (it reads files, so the app's own Ruby can be older) |
| Node.js / npm | any; `npm audit` needs npm 6 or newer |
| Operating systems | macOS, Linux, Windows |

Details for each version, and installing on older Rubies: [docs/compatibility.md](docs/compatibility.md).

## How it works

```
project files ──► sources ──► packages ──► advisories ──► findings ──► exposure ──► reports
 (or a git ref)   lockfiles,   name,        OSV.dev, NVD,  merged by    does the     HTML, Markdown,
                  copied JS,   version,     bundler-audit, advisory,    app use it?  JSON, SARIF,
                  CDN tags,    where it     npm audit,     KEV/EPSS     (verdict +   CycloneDX SBOM
                  images, ...  came from    Brakeman       added        evidence)    and VEX
```

Every scan reads files only. Lookups send package names, versions and advisory ids, never code. The update
reviews compare each changed gem or npm package with its previous version. [docs/architecture.md](docs/architecture.md) has the
steps, the source files behind each one, and how to add a scan.

## Usage

```bash
exposure_audit                              # scan the current directory
exposure_audit scan path/to/app             # scan another project
exposure_audit scan --ref origin/main       # scan a branch as committed, without checking it out
exposure_audit scan --base origin/main      # also review every gem and npm package changed since origin/main
exposure_audit scan --skip brakeman,npm_audit
exposure_audit scan --only gems,npm         # just these (the exposure check is kept)
exposure_audit scan --fail-on high          # exit 1 if anything high or critical is open
exposure_audit scan --fail-on high --base origin/main --new-only   # only if origin/main did not have it
exposure_audit scan --brakeman-json tmp/brakeman.json   # reuse a Brakeman result instead of running it
exposure_audit scan --ruby 3.2.3 --node 20.20.2         # exact versions, when the project pins only a line
exposure_audit init                          # write a commented .exposure_audit.yml to edit
exposure_audit init --ci                     # write the CI file (GitHub or GitLab) that runs it on every pull request
exposure_audit schedule install|remove|status
exposure_audit help
```

| Option | Meaning |
|---|---|
| `--ref REF` | read the files from a git ref (branch, tag, commit) instead of the working tree |
| `--base REF` | review the gems and npm packages that changed in the lockfiles since this ref (default: `HEAD` when the working tree is scanned); with `--new-only`, the ref to compare findings with |
| `--config FILE` | settings file (default `.exposure_audit.yml` in the project) |
| `-o, --output DIR` | report folder |
| `-f, --format html,md,json,sarif,cyclonedx,vex,summary,comment,badge` | report formats (`sarif` for GitHub code scanning, `cyclonedx` for an SBOM, `vex` for a CycloneDX VEX, `summary` for one short Markdown page, `comment` for what a pull request adds, `badge` for a README) |
| `--skip LIST` / `--only LIST` | turn scans off / run only these |
| `--fail-on SEVERITY` | `none`, `low`, `moderate`, `high`, `critical` |
| `--new-only` | with `--fail-on`: count only [new findings](#fail-only-on-new-findings) |
| `--brakeman-json FILE` | use an existing `brakeman -f json` result |
| `--ruby VERSION`, `--node VERSION` | exact runtime versions |
| `--no-history` | do not read or write `history.json` |
| `-q, --quiet` | only the summary |
| `-v, --version` | print the version |

In a Rails app that has the gem in its Gemfile:

```bash
bin/rails exposure_audit:scan
bin/rails exposure_audit:scan ARGS="--skip brakeman --fail-on high"
bin/rails exposure_audit:init
```

Exit status: `0` when nothing is at or above `fail_on` and no gem or npm update is as risky as `gem_diff.fail_on` or
`npm_diff.fail_on` (high, by default), `1` when something is, `2` on an error (bad option, unknown ref, unreadable config, `--new-only` with nothing to
compare with). With `fail_on` set, it is also `2` when nothing was found but a scan that looks for findings could not run,
such as when OSV.dev cannot be reached: a check must not pass because nothing was checked. The last line names the
scans; run it again, or turn them off with `--skip`. `bundler_audit` counts when it has no list of Ruby advisories at all; an
older copy of the list is used, with a note. `npm_audit` and `exploits` do not count, as they only add to the other scans.

A new advisory often has no severity yet: the report calls it "unrated". `fail_on: low` counts those too. A higher level does
not, and the summary then says how many it left out.

## Is the app really exposed?

An advisory against a package you have installed is not the same as an attack path into your app. Every
finding gets one of four verdicts, with the reason and the lines of code behind it:

| Verdict | Meaning | How it is decided |
|---|---|---|
| **Really exposed** | The app's own code uses the vulnerable package, or the part the advisory names, and it ships | a `require` of the gem, or a gem Rails loads at boot with `Bundler.require` and the app's code names (Puma, Rack and Rails need no name); an `import`/`require` in the app's JavaScript; an `import` in the project's Python code, by the name Python uses (`yaml` for pyyaml); an import-map pin the app imports; a CDN tag in a view or layout; an asset gem's library pulled in by `//= require` or `@import`. When the advisory names the vulnerable function or option (`_.flatten`, `jQuery.extend`, `closeText`, `Foo::Bar`), that name is looked for in the app's code, and the matching lines are shown. It is a text search: read those lines before you rely on them |
| **Probably exposed** | It ships, but no use of the vulnerable part was found in the app's code | a transitive dependency of something the app uses; a package declared but never imported; a gem loaded at boot that the app's code never names; a package the app loads, when its code does not use the part the advisory names |
| **Needs review** | Cannot be told from the code | depends on configuration or how it is deployed; a server image in a Dockerfile or compose file (exposed only if production runs that image, not a managed service) |
| **Installed only, safe** | It is installed, but the running app never loads it | only in the Gemfile's `development`/`test` groups or `devDependencies`; only pulled in by those, or by build, lint or test tools (webpack, eslint, babel, jest, rimraf, ...); only in a maintenance or CI script folder (`script/`, `bin/`, `.github/`, ...); a copied library that no layout, view, asset list or script refers to (the report suggests deleting it) |

Where the code is looked for:

- **Apps in a subfolder.** An app in `src/`, `web/` or `backend/` is read like one at the repository root: its
  own code is searched next to its `Gemfile.lock`, and its `lib/`, `script/` and `bin/` count as server-side
  code. "Runs on the server" is said only for those folders of a Ruby app.
- **Comments don't count.** A line that is only a comment is never taken as the app calling the code.
- **Names that say nothing about the package don't count**: Ruby's and JavaScript's own classes (`File.join`, `Object.keys`),
  another library's, host and file names, error classes, and common words (`public_send`, `Authorization`) when the
  advisory also names the library's own code.
- **A common method counts only with its class.** For `Zip::File#read`, `.read` in a file that never names `Zip::File` is not
  a match, and neither is `File.read`, which is Ruby's own. A JavaScript name counts only in files that import the package.
- **A setting counts with its value.** When an advisory is about `log_requests true`, `log_requests false` in `config/puma.rb`
  is not a match.
- **Tests, stories and the package manager's own files** (`.yarn/`) are not the app's code.
- **Python names count only in files that import the package**, so `json.load` is not taken for `yaml.load`.
  Python's own names (`str.format`) are left out.
- **JRuby only.** Nokogiri, msgpack, Puma and others have a separate Java build for JRuby. An advisory on that build
  alone is "Installed only, safe" when `Gemfile.lock` lists platforms and java is not one of them, and no version file,
  Dockerfile or CI file names JRuby.
- **Libraries that come with Ruby.** A CVE of the pinned Ruby in rexml, uri, erb or another library that is a gem too is
  "Installed only, safe" when every `Gemfile.lock` of the app has a fixed version of that gem, as Bundler loads that one.
- **Namespaces must match exactly.** `Signet::OAuth2::Client` does not count as `OAuth2::Client`.

**"Probably exposed" is not "safe".** Rack, Puma and Rails handle every request before your code sees it, so a hole there can
be reachable although your code never names it. The reason says so for these gems.

**When an advisory names no code**, there is nothing to look for, and the verdict only says how the package is loaded. The
reason says so: read in the advisory what the flaw needs.

The verdict is a static reading of the code. It points you at what to look at first; it does not replace
reading the advisory. A "Really exposed" finding with evidence lines is the place to start.

## Reviewing gem updates before you install them

A malicious gem release usually looks like an ordinary version bump. The `gem_diff` scan looks at what each
changed gem's new version does that its previous version did not, before `bundle install` runs it:

```bash
bundle lock --update faraday      # changes Gemfile.lock only; installs nothing
exposure_audit                    # reviews every gem that changed since HEAD
bundle install                    # once the review looks right
```

In CI, compare a pull request with its target: the [GitHub Action](#github-action) does it on its own; elsewhere,
`exposure_audit scan --base origin/main` (check out with `fetch-depth: 0` so the base ref exists).

For every gem added or moved to another version, both `.gem` files are downloaded from rubygems.org and read as
data: nothing is installed, loaded or run. Each change gets a risk:

| Risk | What changed |
|---|---|
| **high** | a native extension appears (its code runs during `gem install`); a RubyGems plugin appears (runs on every `gem` command); code that decodes text and evals it; new references to credential files and tokens (`~/.ssh`, `~/.aws/credentials`, `~/.gem/credentials`, `GITHUB_TOKEN`, ...); new references to AI coding-agent config files (`.claude/`, `.cursor/`, `mcp.json`, `AGENTS.md`, ...) |
| **medium** | network or shell calls where the old version had none; code that reads every environment variable; a long encoded blob; new executables; new runtime dependencies; the source or homepage moved to another owner; a release after 2+ years without one; a new gem first published less than 30 days ago; [no tag or no signature](#was-it-released-like-the-versions-before-it) when the versions before had one (**high** together with another of these) |
| **low** | a release less than 3 days old (malicious releases are often yanked within days); a major version jump |

A gem new to the lockfile has nothing to compare with, so it gets only the high signals, plus "builds a native
extension" and "first published recently" as medium, and the name checks
[below](#new-gems-made-up-mistyped-and-lookalike-names). Each signal lists the files and lines behind it; comment
lines are not counted. A risk is a reason to read the diff (`gem fetch NAME -v VERSION`, then compare), not proof
of malware: many good gems build native extensions.

A high-risk update makes the run exit with status 1 (`gem_diff.fail_on: high`); set it to `none` to only report.
Downloaded `.gem` files are cached in `~/.cache/exposure_audit/gems`, so the same version is fetched once.

**Read the update, and it is fine?** Accept that one version; the next one is reviewed again:

```yaml
# .exposure_audit.yml
gem_diff:
  allow: ["some_gem 1.2.3"]
```

It is then low risk, and what was found stays in the report. Once the pull request is merged, the line can go.

### Was it released like the versions before it?

Someone who steals a maintainer's rubygems.org key can push a gem. They usually cannot push a tag to the project's
repository, or release through its public build. So for every update two things are compared with the versions before:

- **The tag.** The versions before have one in the public source repository (`v1.2.2`, `my_gem-1.2.2`, ...), and this
  one has none.
- **The signature.** rubygems.org shows that the version before was built and signed by the project's public build
  ([trusted publishing](https://guides.rubygems.org/trusted-publishing/)), and this one was not.

Only a change of habit counts: a gem that never tagged says nothing. On its own each is **medium**, because maintainers
do forget: about 2 in 100 updates of well-known gems have no tag. Both together, or one of them with new network or
shell calls, executables or dependencies, are **high**.

The repository is the one the *old* version names, on github.com, gitlab.com or codeberg.org, so a bad release cannot
point to a copy of its own. A tag shows that the project released that version. It does not show that the gem holds the
same code, or that the code is good. Turn the check off with `gem_diff.release_source: false`.

### New gems: made-up, mistyped and lookalike names

AI assistants sometimes suggest gems that do not exist, and people mistype names. Attackers register such names
and wait. So a gem that is new to the project is also checked from the outside:

| Risk | What it looks like |
|---|---|
| **high** | rubygems.org has no gem by that name, or no such version (yanked); the name is one letter, or one `-`/`_`, away from a well-known gem and it has under 100,000 downloads; it has fewer than `min_downloads` downloads and was first published less than 30 days ago |
| **medium** | fewer than `min_downloads` downloads (1000 by default); the name is one letter away from a gem the project already uses; it is not on rubygems.org, but the project also uses another gem server it may come from |

Add the gem to the `Gemfile` and run `exposure_audit` before `bundle install`: a gem that is not locked yet is
reviewed at its latest version.

"Well-known" is a list of the 2,000 most downloaded gem names that ships with exposure_audit, so no lookup is
needed for it. The rules are fixed; no AI is involved.

**Checked the gem, and it is the right one?** A flagged name can fail the run (exit status 1). Add the gem to
`gem_diff.allow` and it is no longer flagged for its name or downloads:

```yaml
# .exposure_audit.yml
gem_diff:
  allow: ["my-checked-gem"]
```

Its code is still reviewed, so it can still be high risk for what it contains, or for a version that was yanked. An
allowed gem that is not on rubygems.org has no code to read there: it is listed as "could not be reviewed" instead
of high risk, and does not fail the run.

Gems locked to a server other than rubygems.org are not looked up there: the report says how many were left out,
and from which server. If the server is a mirror of rubygems.org, add its host to `gem_diff.mirrors`.

## Reviewing npm updates before you install them

Stolen npm accounts have published bad versions of very common packages. Such a version is usually taken down within
hours, and no advisory knows it while it spreads. The `npm_diff` scan looks at every package that a change to
`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` or `bun.lock` adds or updates, the indirect ones too, before you install them:

```bash
npm update axios --package-lock-only   # changes the lockfile only; installs nothing
exposure_audit                         # reviews every npm package that changed since HEAD
npm ci                                 # once the review looks right
```

It asks npm's registry what is published about the old and the new version. No package is downloaded, unpacked or run.

| Risk | What changed |
|---|---|
| **high** | the version is no longer on npm (npm takes malicious versions down, and authors remove broken ones); it now runs a script during `npm install`; it now installs a dependency from outside npm's registry (git, a URL); it adds a dependency that npm blocked, or one that somebody else first published less than 30 days ago; a package new to the project that is as young and runs an install script |
| **medium** | it adds a dependency that young from the same maintainers; it is not signed by the project's public build ([provenance](https://docs.npmjs.com/generating-provenance-statements)) and the version before was (**high** together with another of these, or when the npm account that published it never published this package before); a package new to the project that is less than 30 days old |
| **low** | a package new to the project that runs an install script; a flagged version less than 3 days old |

Example: in March 2026 a stolen account published axios 1.14.1. Its only change was a new dependency, a day old and from another
account, that ran a script on install. Both are high risk here: by these rules while they were on npm, and now because they are gone.

To see how often it warns for nothing, 2,056 real updates in 21 public Rails apps were reviewed as if on the day after their
release: none was high, 11 were medium.

A high-risk update makes the run exit with status 1 (`npm_diff.fail_on: high`); set it to `none` to only report. **Checked the
package, and it is fine?** Accept that one version, or the name of a package that is new to the project:

```yaml
# .exposure_audit.yml
npm_diff:
  allow: ["some-package 1.2.3", "my-new-package"]
```

Packages from git or from another registry are left out, and the report says how many. If that registry is a mirror of npm's,
add its host to `npm_diff.mirrors`. The review takes 1 to 4 seconds for up to 40 changed packages and about half a minute for
300, the most it reviews in one run (`npm_diff.max_packages`; new packages first). When no lockfile changed, it asks nothing.

## The report

Written to `exposure-audit-report/` (configurable):

| File | Contents |
|---|---|
| `index.html` | one self-contained page: a status banner that says what to fix first (click it to jump to those findings), summary cards with a severity bar, **Fix first** (one action per vulnerable package, [below](#fix-first)), **gem and npm updates to review**, **what was checked** (every scan and whether it ran), **what's new**, every finding (with one-click filters for malicious, known exploited, each verdict, new, not in the base, critical and high, and ignored, plus a search box), Brakeman warnings, runtimes, services and base images, the sources read, and the full package list with a filter box. A **Light / Dark** switch in the header (light by default; the choice is remembered in the browser), and a print layout |
| `report.md` | the same, as Markdown (for a PR comment, a wiki or a ticket) |
| `report.json` | everything, for scripts and dashboards, including `fix_first`, `coverage`, `gem_updates` and `npm_updates` |
| `report.sarif` | with `--format sarif`: SARIF 2.1.0, one result per finding and file, for GitHub code scanning (`github/codeql-action/upload-sarif`); ignored findings are marked suppressed |
| `sbom.cdx.json` | with `--format cyclonedx`: a CycloneDX 1.5 SBOM of every package, runtime, server and base OS image found, with package URLs (purl), dev/runtime scope, the file each came from, each package's checksum from its lockfile (`hashes`: Gemfile.lock `CHECKSUMS`, and the `integrity` of package-lock, yarn v1, pnpm and bun) and the dependency graph (`dependencies`: the project's direct packages, and which package pulls in which) |
| `vex.cdx.json` | with `--format vex`: a CycloneDX 1.5 VEX with each finding's verdict as its analysis state (below), its reason and up to three evidence lines (`detail`, and `exposure_audit:evidence` properties), so tools that read VEX (Dependency-Track, Trivy, Grype) stop re-flagging what is installed but not exposed. Its `affects` refs point into the SBOM written in the same run. Brakeman findings are about the app's own code, not a package, so they are left out |
| `summary.md` | with `--format summary`: one short page for a CI job: counts, what is new, risky gem and npm updates, what to fix first |
| `comment.md` | with `--format comment`: what a pull request adds, one row per package, for a comment on it. With `--base`, every open finding is compared with the base, which takes a second scan |
| `badge.svg` | with `--format badge`: a [README badge](#readme-badge) with the number of really exposed findings |
| `packages.csv` | every package checked: name, version, ecosystem, source, direct/transitive, runtime/dev, vulnerable or not |
| `history.json` | what was open at each run, so the next run can say what is new and what was fixed |

| Verdict | VEX analysis state |
|---|---|
| Really exposed | `exploitable` |
| Probably exposed, Needs review | `in_triage` |
| Installed only, safe: development, test or build tooling | `not_affected`, justification `requires_environment` |
| Installed only, safe: an unused copy, or a script the app never runs | `not_affected`, justification `code_not_reachable` |

An ignored finding keeps its state, with response `will_not_fix` and the reason from the config; one with a
fixed version gets response `update`.

### Fix first

One row per vulnerable package (or runtime), in the order to fix them: malicious first, then known exploited
and really exposed, then by severity. Each row has:

- **the action**: upgrade to the lowest version that fixes every advisory on it (for a library with fixes on
  several release lines, the one above what you have), remove a malicious package, or "no fixed version yet". When npm
  marks that version as deprecated, it is the next one of the same major version that is not: lodash 4.18.1, as 4.18.0
  was a bad release;
- **how to do it**: the command for the lockfile's own tool (Bundler, npm, yarn, pnpm, bun, uv, Poetry, Pipenv), or the
  line to change by hand. When your Gemfile or another package does not allow the fixed version, it says which one
  ("Held back by sockjs 0.3.24 (needs websocket-driver ^0.7.4)"). Nothing is run for you;
- **where it is** (lockfile or file) and **how it is pulled in** (direct, or through which packages);
- **severity**, **exploit activity** (KNOWN EXPLOITED, EPSS) and **exposure** as three separate columns, with the
  reason and evidence lines;
- **the advisories**, each linking to its finding.

Packages only installed for development, test or build are left out of it; they are still in the findings.

### What was checked

Every scan, with its status: checked, nothing to check (no such files), turned off, or **did not run** (a tool
missing, a lookup failed). A scan that did not run puts an amber banner at the top, a "Not checked" line in the
command-line summary and in `report.md`, so no findings from it is never read as nothing found. With `fail_on` set, the
run then exits with status 2 instead of 0.

### Each finding

For each finding the report shows:

- **Every id** (CVE, GHSA, RubySec, ...), severity, and CVSS score.
- **KNOWN EXPLOITED** when the CVE is on CISA's KEV list (with the date it was added, and whether it is used
  in ransomware), and its **EPSS** score. **MALICIOUS** for a malware package.
- **Every place the vulnerable version sits:** package, version and lockfile or file.
- **The fixed versions.**
- **The verdict**, with its reason and evidence lines.
- **Which scanners found it.**
- **When it was published**, and when this project first had it.
- **Links:** NVD, the GitHub advisory, OSV, and the advisory's own references (fix commit, pull request, issue, release notes).

**What's new** at the top of the report lists:

- advisories seen for the first time since the last run, marked NEW;
- advisories open last time and gone now (fixed), struck through;
- advisories published in the last `recent_days` days that affect the project.

## Configuration: `.exposure_audit.yml`

`exposure_audit init` writes this file with every key commented. Every key is optional; anything left out
keeps the default shown. A key that is not a setting does nothing, and the scan says so with the one you probably meant.

```yaml
# Turn any scan off with false.
scans:
  gems: true            # Gemfile.lock (every one in the project) against OSV.dev (GitHub + RubySec advisories)
  npm: true             # package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock
  python: true          # requirements*.txt, poetry.lock, Pipfile.lock, uv.lock
  vendored_gems: true   # gems copied under vendor/ and gemspec dependencies pinned to one version
  vendored_js: true     # JavaScript libraries copied into the project (jQuery, Bootstrap, CKEditor, ...)
  bundled_js: true      # libraries inside built bundles and concatenated files (their license banners, read
                        # whole) and inside source maps (*.js.map): a few seconds on a large app
  assets: true          # Rails asset pipelines without a lockfile: import maps (config/importmap.rb),
                        # CDN <script>/<link> tags, and JS/CSS inside asset gems (jquery-rails, bootstrap, ...)
  github_actions: true  # `uses: owner/repo@v1.2.3` (or `@<commit> # v1.2.3`) in .github/workflows against OSV.dev's
                        # GitHub Actions advisories
  runtimes: true        # pinned Ruby, Node.js and Python versions against NVD, plus end-of-life dates, and the
                        # end of life of the Rails and Django versions in the lockfiles
  services: true        # database, cache, search and web server images (postgres, mysql, redis, nginx, ...)
                        # and base OS images (debian, ubuntu, alpine) in Dockerfiles and compose files:
                        # end-of-life dates, and NVD CVEs when the exact version is pinned
  gem_diff: true        # gems added or updated in Gemfile.lock since gem_diff.base: downloads the old and new
                        # .gem from rubygems.org (read as data, never run) and flags risky changes,
                        # and new gems whose name is unknown there or almost a well-known gem's
  npm_diff: true        # the same for packages added or updated in package-lock.json, yarn.lock, pnpm-lock.yaml and
                        # bun.lock: asks npm's registry about the old and new version; nothing is downloaded
  bundler_audit: true   # `bundle-audit check --update` on every Gemfile.lock (bundled with this gem)
  npm_audit: true       # `npm audit --package-lock-only` on every package-lock.json (needs npm on PATH),
                        # and asks npm's registry whether a version that Fix first suggests is deprecated
  exploits: true        # marks CVEs attackers are using (CISA KEV catalog) and the chance of
                        # exploitation in the next 30 days (FIRST EPSS); sends only CVE ids
  exposure: true        # works out whether the app really uses each vulnerable package
  brakeman: true        # Brakeman static analysis of the app's own code (bundled with this gem)

gem_diff:
  base:                 # git ref to compare Gemfile.lock with (--base), for npm_diff too; empty = HEAD when
                        # the working tree is scanned, nothing when --ref is
  fail_on: high         # exit 1 when a gem update is this risky: none | low | medium | high
  max_gems: 50          # review at most this many changed gems per run
  min_downloads: 1000   # a newly added gem with fewer downloads than this is flagged (0 = never)
  allow: []             # what you have checked: "name" for a new gem (its name and download count are
                        # then not flagged), "name 1.2.3" for one version of a gem, whatever was found
  release_source: true  # was the update released like the versions before it: a tag in its public source
                        # repository (asks github.com, gitlab.com or codeberg.org for the tag names), and
                        # a signature from its public build (rubygems.org)
  mirrors: []           # hosts of your own mirrors of rubygems.org (gems.example.com): gems locked to them
                        # are reviewed like rubygems.org ones. Gems from any other server are not reviewed

npm_diff:
  fail_on: high         # exit 1 when an npm update is this risky: none | low | medium | high
  max_packages: 300     # review at most this many changed packages per run
  allow: []             # what you have checked: "name 1.2.3" for one version of a package, "name" for a package
                        # that is new to the project
  mirrors: []           # hosts of your own mirrors of npm's registry (npm.example.com): packages locked to them
                        # are reviewed like the others. Packages from git or another registry are not reviewed

bundler_audit:
  update: true          # refresh the ruby-advisory-db before checking (`--update`)
  ignore: []            # advisory ids passed to `--ignore`

python:
  resolve: true         # work out what an unpinned requirements*.txt installs (transitive too) with
                        # `pip install --dry-run --report` (installs nothing; needs python3 + pip >= 22.2)
  timeout_minutes: 5

npm_audit:
  omit_dev: false       # true = production dependencies only (`--omit=dev`; `--production` on npm 6)
  timeout_minutes: 5

brakeman:
  timeout_minutes: 60   # large apps can take 30+ minutes
  json_file:            # use an existing `brakeman -f json` result instead of running it
  extra_args: []        # passed to brakeman, e.g. ["--skip-files", "lib/legacy/"]

runtimes:
  ruby:                 # exact versions when the project only pins a line, e.g. "3.2.3"
  node:                 # e.g. "20.20.2"
  python:               # e.g. "3.12.4"
                        # also for services pinned to a line only, e.g. postgresql: "16.4", redis: "7.2.5"

paths:
  exclude: []           # glob patterns to leave out, e.g. ["spec/fixtures/**", "test/**"]

# Advisories accepted for now. They stay in the report, marked ignored, and never fail the run.
ignore: []
#  - id: CVE-2024-12345
#    reason: "Only used in the admin export, which is behind VPN"
#    until: 2027-03-31   # optional; after this date it counts again

report:
  formats: [html, md, json]       # also: sarif (for GitHub code scanning), cyclonedx (SBOM, sbom.cdx.json),
                                  # vex (CycloneDX VEX with each finding's exposure, vex.cdx.json),
                                  # summary (one short Markdown page for a CI job, summary.md), comment (what a pull
                                  # request adds, for a comment on it, comment.md), badge (for a README, badge.svg)
  output: exposure-audit-report   # directory, relative to the project root
  full_package_list: true         # list every package checked, not only the vulnerable ones
  recent_days: 30                 # "newly published": advisories published in the last N days
  history: true                   # keep history.json in the report folder, for "new since last run" / "fixed since last run"

# Exit with status 1 when an open, not-ignored finding is at or above this severity, and with status 2 when
# nothing is but a scan that looks for them could not run (a lookup failed, a tool is missing).
# "low" also counts findings that have no severity yet.
fail_on: none   # none | low | moderate | high | critical

# Count only new findings for fail_on (--new-only): those the --base ref did not have or, without --base,
# those that were not there on the last run (history.json in the report folder).
fail_on_new_only: false

# Scheduled runs. Off by default. Turn on, then run `exposure_audit schedule install`
# (adds one line to your crontab for this project, or Task Scheduler tasks on Windows;
# `schedule remove` takes it out).
schedule:
  enabled: false
  cron: "0 8,18 * * *"            # minute hour day month weekday: 8 AM and 6 PM every day
  log: log/exposure_audit.log     # where scheduled runs write their output
  args: []                        # extra arguments for the scheduled `exposure_audit scan`
```

### Common settings

Skip Brakeman (for example when CI already runs it), and reuse its result instead:

```yaml
scans:
  brakeman: false
# or keep it, but read the JSON your CI produced:
brakeman:
  json_file: tmp/brakeman.json
```

Production dependencies only:

```yaml
npm_audit:
  omit_dev: true
```

Accept an advisory until a date, with the reason recorded in the report:

```yaml
ignore:
  - id: GHSA-qpx9-hpmf-5gmw
    reason: "underscore is only loaded on the legacy mobile layout, being removed in Q1"
    until: 2027-03-31
```

Leave fixtures and sample apps out:

```yaml
paths:
  exclude: ["spec/fixtures/**", "examples/**"]
```

Command-line options override the file for one run.

## Scheduled runs (off by default)

Nothing is scheduled until you turn it on:

```yaml
schedule:
  enabled: true
  cron: "0 8,18 * * *"
  log: log/exposure_audit.log
  args: ["--skip", "brakeman", "--ref", "origin/main"]
```

```bash
exposure_audit schedule install   # adds one line to your crontab for this project (Task Scheduler tasks on Windows)
exposure_audit schedule status    # shows it
exposure_audit schedule remove    # takes it out
```

Each project gets its own crontab line, tagged with the project path, so `install` again replaces it rather
than adding a second one. `install` refuses while `schedule.enabled` is false. Each scheduled run updates the
report and `history.json`, so the report's "What's new" section reads like a daily digest of new and fixed
advisories. To schedule another way (whenever, sidekiq-cron, GitHub Actions `schedule:`), call
`exposure_audit scan` or `bin/rails exposure_audit:scan` from there instead.

## CI

```bash
exposure_audit init --ci            # GitHub, or GitLab when the project is there; --ci=github or --ci=gitlab to choose
```

It writes one file and never replaces one you have (`--force` does). Commit it, and the scan runs on every pull request
and, on GitHub, once a week. A pull request that adds a high or critical finding, or a high-risk gem or npm update, fails; to
only report, set `fail-on` to `none` in that file, and `gem_diff.fail_on` and `npm_diff.fail_on` to `none` in `.exposure_audit.yml`.

**A failed check does not stop a merge by itself.** On GitHub, make it a required status check (Settings > Rules). On GitLab, turn
on Settings > Merge requests > Pipelines must succeed.

### GitHub Action

Or write it yourself:

```yaml
# .github/workflows/exposure-audit.yml
name: exposure audit
on:
  pull_request:
  schedule: [{ cron: "0 6 * * 1" }]
permissions:
  contents: read
  pull-requests: write      # for the comment
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - id: audit
        uses: vikashagarwal/exposure_audit@v0.10.0
        with:
          fail-on: high
          comment: true
      - uses: actions/upload-artifact@v7
        if: always()
        with: { name: exposure-audit-report, path: exposure-audit-report }
```

The job summary shows the counts, what is new, risky gem and npm updates and what to fix first; the findings are also marked on
the changed files. On a pull request the action compares with the commit it goes into: it reviews every gem and npm package the pull
request adds or updates, and only **new** findings at or above `fail-on` fail the job. On other events, every open
finding at or above `fail-on` counts.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | folder to scan |
| `fail-on` | `none` | fail the job at or above this severity (`low` also counts findings without one), and when a scan that looks for findings could not run ([exit status 2](#usage)) |
| `new-only` | `true` | on pull requests, count only what the base does not have |
| `base` | the pull request's base | git ref to compare with |
| `brakeman` | `true` | check the app's own code too. Brakeman is installed from rubygems.org for the run and has [its own license](#third-party-licenses) |
| `skip` | | scans to turn off, separated by commas |
| `comment` | `false` | write what a pull request adds in a comment on it ([below](#the-comment)) |
| `badge` | `false` | keep a [README badge](#readme-badge) up to date |
| `token` | the job's own | used only for the comment and the badge; taken out of the environment before the scan starts |
| `output` | `exposure-audit-report` | report folder, relative to `path` |

Outputs: `report` (the folder), `sarif`, `open`, `really-exposed` and `new`. It runs on Linux runners and builds its
image from the version you name, so pinning it to a commit pins everything of ours it runs:
`vikashagarwal/exposure_audit@<commit> # v0.10.0`.

To list the findings under the repository's **Security** tab (free for public repositories), add
`security-events: write` to `permissions` and this step:

```yaml
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with: { sarif_file: "${{ steps.audit.outputs.sarif }}" }
```

#### The comment

With `comment: true`, a pull request that adds a finding or a risky gem or npm update gets one comment, updated on every push.
One that adds nothing gets none. It needs `pull-requests: write` in `permissions`.

- Every finding is compared with the base for it, not only those at or above `fail-on`, so the base is scanned too.
- GitHub gives a pull request **from a fork** a read-only token, so there is no comment there. The job goes on, says so,
  and shows the same in its summary.
- Only the Action's own comment is ever changed, and names in it (`@someone`) notify nobody.
- On a public repository everyone can read the comment and the job summary, as they can read the lockfile.

### README badge

`[![exposure audit](.../badge.svg)](https://github.com/vikashagarwal/exposure_audit)` shows **exposure audit | 0 really
exposed**: green at 0, red above it, amber when a scan did not run. Everyone who can see the README can read the number.

- **GitHub:** set `badge: true` and `contents: write` in `permissions`. Runs on the default branch then keep `badge.svg`
  on a branch of its own, `exposure-audit-badge` (always one commit; nothing else in the repository changes). The job
  prints the line to paste into the README.
- **GitLab:** the job from `init --ci` keeps it as an artifact, and a weekly schedule keeps it current:
  `https://gitlab.com/GROUP/PROJECT/-/jobs/artifacts/main/raw/exposure-audit-report/badge.svg?job=exposure_audit`
- **Anywhere else:** `--format badge` writes `badge.svg` into the report folder, to publish as you like.

### GitLab

`exposure_audit init --ci=gitlab` writes `.gitlab/exposure-audit.yml`, a job that uses the [Docker image](#docker), and
adds a `.gitlab-ci.yml` that includes it. If you have one already, it prints the two lines to add. The job compares a
merge request with the commit it goes into, fails on what it adds, and links the report from the merge request. For a
weekly run, add a schedule under Build > Pipeline schedules.

**A comment on the merge request**, like [the one on GitHub](#the-comment), needs a token, because GitLab lets a job's own token
read comments but not write them. Without one, everything else works and the job log says that there is no comment.

1. Create the token:
   - **Any plan, GitLab 19.2 or newer:** a fine-grained personal access token. The comment then appears under your name.
     1. Your avatar > Edit profile > Access > Personal access tokens > Generate token > Fine-grained token. Give it a name, a
        description (GitLab asks for one) and an expiry date.
     2. Choose **Only specific groups or projects I have access to** and add this one project.
     3. Under **Group and project**, search for "work item", tick **Work Item** and give it Create, Read and Update. GitLab counts
        the comments on merge requests as part of it, together with issues.
     4. Under **User**, search for "user", tick **User** (in System Access) and give it Read.
   - **GitLab Premium, Ultimate or your own server:** a project access token (Settings > Access tokens) with the role Reporter and
     the scope `api`. The comment then comes from a bot.
2. Add it under Settings > CI/CD > Variables as `EXPOSURE_AUDIT_TOKEN`: choose **Masked and hidden**, and untick **Protect
   variable**, which is on by default, because merge requests run on branches that are not protected.

Anyone who can push a branch to the project can change the job and read this token, so give it no more permissions than these, and a
short expiry date. The scan takes it out of the environment before it starts any other program. A merge request from a fork has no
access to it and gets no comment.

### Docker

```bash
docker run --rm -v "$PWD:/work" ghcr.io/vikashagarwal/exposure_audit
```

It takes the same options as the command: `... ghcr.io/vikashagarwal/exposure_audit scan --fail-on high`. The image has
git, npm and pip, for amd64 and arm64. It leaves out **Brakeman**, whose license does not allow every use, so the app's
own code is not checked. To add it, if its license suits you:

```dockerfile
FROM ghcr.io/vikashagarwal/exposure_audit:0.10.0
RUN gem install --no-document brakeman -v "< 10"
```

### With the gem in your bundle

```yaml
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }          # so --base can read the target branch
      - uses: ruby/setup-ruby@v1
        with: { bundler-cache: true }
      - run: >-
          bundle exec exposure_audit scan --fail-on high
          ${{ github.base_ref && format('--base origin/{0} --new-only', github.base_ref) || '' }}
```

This way it can also read the library versions inside asset gems that it does not know by heart. In any CI,
`--format summary` writes one short page for the job, and `--format comment` the text for a pull request comment.

### Fail only on new findings

An app with old findings cannot turn on `--fail-on high` without failing every run. With `--new-only`, only findings
that were not there before count:

```bash
exposure_audit scan --fail-on high --base origin/main --new-only   # new since origin/main
exposure_audit scan --fail-on high --new-only                      # new since the last run
```

- **With `--base`**, the base ref is scanned too, only for what the comparison needs. A finding is new when the base has
  no advisory with that id on that package, so moving between two affected versions is not new, and an advisory
  published today does not fail every open pull request. Brakeman runs on the base as well when its findings are in
  question.
- **Without `--base`**, it compares with the last run (`history.json` in the report folder). If there is none, the run
  stops with status 2 instead of passing: "nothing to compare with" is not "nothing new".
- Everything stays in the report; what is new is marked. A risky gem or npm update still fails the run on its own
  (`gem_diff.fail_on`, `npm_diff.fail_on`).

## Privacy: what leaves your machine

Your code never leaves the machine. Brakeman, the exposure check and every file read run locally. Only these
requests go out:

| To | What is sent |
|---|---|
| `api.osv.dev` | package names, versions and ecosystems (RubyGems, npm, PyPI); advisory ids |
| `osv-vulnerabilities.storage.googleapis.com` | nothing: OSV.dev's whole list of GitHub Actions advisories is downloaded (about 125 KB), only when the project has workflows with action versions |
| `services.nvd.nist.gov` | the product and version (`ruby 3.2.3`, `node.js 20.20.2`, `redis 7.2.4`) |
| `raw.githubusercontent.com` | nothing: Node.js's own advisory list is downloaded, only when the project pins an exact Node.js version |
| `endoflife.date` | nothing but the product name (`ruby`, `rails`, `nodejs`, `postgresql`, `debian`, ...) |
| `www.cisa.gov` | nothing: the whole KEV catalog is downloaded (about 2 MB) |
| `api.first.org` (EPSS) | the CVE ids of the findings, 100 per request |
| npm registry (`npm audit`) | the lockfile's package names and versions, as `npm audit` always does |
| `registry.npmjs.org` | the names of the vulnerable npm packages and the versions Fix first suggests for them, to see whether npm marks one as deprecated (turn off with `scans.npm_audit: false`, together with `npm audit`) |
| `registry.npmjs.org` (`npm_diff`) | the names and versions of the npm packages that changed since the base ref, and the names of the dependencies they add: what is published about them is read, no package is downloaded. Packages locked to git or another registry are left out (turn off with `scans.npm_diff: false`) |
| GitHub (ruby-advisory-db) | nothing: a `git pull` of the list or, without `git`, a download of it (under 1 MB, from `codeload.github.com`) |
| `rubygems.org` (`gem_diff`) | the names and versions of the gems that changed since the base ref (for new gems, also names that are only in the `Gemfile` so far): their release history, download count, and their old and new `.gem` files are downloaded. Gems locked to another gem server are left out |
| `github.com`, `gitlab.com`, `codeberg.org` (`gem_diff`) | the address of the public repository that a changed gem names as its source, to read its tag names (turn off with `gem_diff.release_source: false`) |
| your own repository on GitHub | only in the Action, and only with `comment` or `badge` turned on: that comment, that badge |
| your own project on GitLab | only in the GitLab job, and only with `EXPOSURE_AUDIT_TOKEN` set: that comment |
| PyPI (`pip install --dry-run`) | the requirement names, to resolve unpinned Python requirements (turn off with `python.resolve: false`) |

Answers are cached in `~/.cache/exposure_audit` (OSV details, the GitHub Actions list, end-of-life data, the KEV catalog,
EPSS scores, npm's deprecation marks and what it publishes about a package for a day, a repository's tag names too; downloaded `.gem` files for good, as a published version never changes). Set
`NVD_API_KEY` to raise NVD's rate limit; it is sent only to NVD.

### No AI needed

exposure_audit does not use AI. It needs no Claude, ChatGPT or other AI account, model or API key, and it sends
nothing to an AI service: the sites above are the only ones it contacts. It is plain Ruby that works by fixed
rules (lockfile parsing, advisory lookups, code searches), so the same project gives the same results every
time, and it runs offline apart from those lookups.

What it needs: Ruby 2.3 or newer (Brakeman and bundler-audit are installed with the gem), and optionally `npm`
for `npm audit`, `python3` with pip for unpinned Python requirements, and `git` for `--ref`, `--base` and the update reviews. A scan
whose tool is missing is skipped with a note.

The only AI-related things in it are checks: the gem update review flags a new gem version that touches AI
coding-agent files (`.claude/`, `CLAUDE.md`, `.cursor/`, `mcp.json`, `AGENTS.md`, ...), and the exposure check
treats a `.claude/` folder as tooling, like `scripts/` or `docs/`.

## Limits

- **The verdict is a heuristic.** It reads code statically. It cannot follow calls built at runtime, and it
  does not know which page loads which copy of a library when there are several. Treat "Probably exposed" as
  "check this".
- **How often "the app's own code uses it" is right.** On 50 public Rails apps, 95 of 97 such findings name code that
  the app does use. The rules were made on these apps, so expect less on others. It also does not mean that the flaw can be
  reached: of the 93 right ones in 0.9.0, 32 use that code in the way the flaw needs. In 53 a condition is missing, such as
  a value that a user controls, and in 8 the code alone can't tell. An AI assistant checked them by reading the advisories
  and the apps' source; the gem itself uses no AI. The evidence lines show what was matched.
- **Copied libraries are found by their version banner.** A file with the banner stripped, or a library
  missing from the list in `lib/exposure_audit/vendored_js.rb`, is not seen.
- **Bundles are read for banners, not unpacked.** Inside a built webpack or esbuild file, a library is seen
  only by the license banner the build kept, or through the source map next to it. A minified build with its
  comments and source maps removed is covered by the lockfile it was built from.
- **Unpinned entries.** An unpinned Python requirement is resolved to what pip installs today, which can
  differ from what an existing server has installed. A gemspec dependency with a range, and a GitHub Action on a
  moving tag, are listed under "Not checked (no exact version)".
- **Python import names.** A package is found in the code by the name Python imports it under: from a built-in list
  of common ones, from `.venv`, `venv` or `env` in the project, or else its own name. A package outside these that is
  imported under another name shows as "not imported directly" (Needs review), never as safe.
- **Runtime CVEs.** Ruby's and Node.js's come from their own advisory lists as well as NVD. Python's and the servers'
  come from NVD only, which leaves many newer CVEs without version data, so a low count there is not a clean bill.
  Once a version line has ended, new advisories no longer say whether it is affected: move off it. The Ruby list
  often gives no severity; those findings are "UNRATED" and count only for `fail_on: low`.
- **Server images are read from the project's files.** A compose file may describe only local development
  while production runs a managed database or cache, so service findings are "Needs review". Images from a
  private registry (`registry.example.com/postgres:16`) are not recognised as the server they hold. A tag that
  names only a line (`postgres:16`) gets an end-of-life check; set `runtimes.postgresql: "16.4"` (and so on)
  for CVEs.
- **Base OS images get end-of-life only.** Their CVEs are in the OS packages inside the image; use an image
  scanner such as `trivy image` for those.
- **The gem update review reads patterns, not intent.** It flags what changed in a gem's files and metadata; it
  does not run the code, follow calls built at runtime, or read compiled extension code. It covers gems from
  rubygems.org only (not git, path or private-registry gems, and not Python packages), reads the plain
  `ruby` build of a gem with platform builds, skips `.gem` files over 25 MB, and reviews at most
  `gem_diff.max_gems` changed gems per run (new gems first). The name checks know the 2,000 most downloaded gems and
  the project's own; a lookalike of any other gem, or one two letters away, shows up only by its low downloads. A
  gem that is in the `Gemfile` but not locked yet is looked up on rubygems.org unless the `Gemfile` gives it a
  `source:`, `git:` or `path:`. It checks that a release has a tag, not that the gem holds the same files as that tag,
  and that a signature is there, not that it is valid (rubygems.org checks that). It does not check owner changes.
- **The npm update review reads what npm publishes about a version, not its files.** Bad code inside a file that the package
  already had is not seen, unless the version also changed one of the things in
  [the table](#reviewing-npm-updates-before-you-install-them). It does not check new packages for made-up or lookalike names, as the
  gem review does. It checks that a version has a signature, not that it is valid. A package that npm's registry does not know
  counts as private: it is named in the report and does not fail the run.
- **Fix first picks versions from the advisories.** The suggested version is the lowest one every advisory
  lists as fixed or, when npm marks that one as deprecated, the next one that is not. Yanked gems and Python releases are
  not looked up. It does not check the version for other advisories: run the scan again after upgrading. What holds a
  package back is read from `Gemfile.lock` and npm's lockfile (npm 7 and newer); for the other lockfiles only the
  command is given. A command may bring a newer version than the lowest fixed one, if your Gemfile allows it.

## Development

```bash
bundle install
bundle exec rake test        # minitest, no network needed
ruby -Ilib exe/exposure_audit scan path/to/app
```

The tests use the sample Rails app in `test/fixtures/rails_assets` (import map, CDN tags, Sprockets asset gems).
CI runs them on Ruby 2.3 to 4.0 (2.3 to 2.5 in the official `ruby` images, which need no bundle: minitest ships
with Ruby), on Linux, macOS and Windows.

Bug reports and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security
problem in exposure_audit itself, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

Released under the [MIT License](https://opensource.org/license/mit). The full text is in
[LICENSE.txt](LICENSE.txt).

### Third-party licenses

exposure_audit's own code is MIT. It installs two tools as dependencies and runs them as separate programs
(none of their code is copied into this gem); they come under their own licenses:

| Tool | License | What it means for you |
|---|---|---|
| [Brakeman](https://github.com/presidentbeef/brakeman) | [Brakeman Public Use License](https://github.com/presidentbeef/brakeman/blob/main/LICENSE.md) | Free for checking your own software and for non-commercial use. Commercial uses, such as a paid scanning service or shipping it in a product you sell, need a commercial license from Brakeman's maintainer. To leave it out, run with `--skip brakeman` or set `scans.brakeman: false`. |
| [bundler-audit](https://github.com/rubysec/bundler-audit) | [GPL-3.0-or-later](https://github.com/rubysec/bundler-audit/blob/master/COPYING.txt) | Free to use; it runs as its own program. |

Advisory data is fetched when you run a scan and is not shipped with the gem: OSV.dev, NVD, CISA KEV, FIRST EPSS,
endoflife.date, ruby-advisory-db and the npm registry each have their own terms of use. The one list that ships with
the gem is `popular_gems.txt`: the names of the 2,000 most downloaded gems, collected from bestgems.org.

The CVSS 4.0 score table and method in `lib/exposure_audit/cvss4.rb` follow
[FIRST's reference calculator](https://github.com/FIRSTdotorg/cvss-v4-calculator) (BSD-2-Clause, © FIRST.ORG, Red Hat
and contributors); its license text is in that file.
