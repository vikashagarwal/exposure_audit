# exposure_audit

[![test](https://github.com/vikashagarwal/exposure_audit/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/vikashagarwal/exposure_audit/actions/workflows/test.yml?query=branch%3Amain)
[![Gem Version](https://img.shields.io/gem/v/exposure_audit)](https://rubygems.org/gems/exposure_audit)
[![Downloads](https://img.shields.io/gem/dt/exposure_audit)](https://rubygems.org/gems/exposure_audit)
[![Ruby](https://img.shields.io/badge/Ruby-2.3%20to%204.0-CC342D?logo=ruby&logoColor=white)](#every-ruby-version-23-to-40)
[![Rails](https://img.shields.io/badge/Rails-2.3%20to%208.1-D30001?logo=rubyonrails&logoColor=white)](#every-rails-version-23-to-81)
[![Node.js](https://img.shields.io/badge/Node.js-0.10%20to%2026-5FA04E?logo=nodedotjs&logoColor=white)](#every-nodejs-version-010-to-26)
[![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)](#macos-linux-and-windows)
[![GitHub stars](https://img.shields.io/github/stars/vikashagarwal/exposure_audit)](https://github.com/vikashagarwal/exposure_audit/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/vikashagarwal/exposure_audit)](https://github.com/vikashagarwal/exposure_audit/forks)
[![Open issues](https://img.shields.io/github/issues/vikashagarwal/exposure_audit)](https://github.com/vikashagarwal/exposure_audit/issues)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE.txt)

Lists the **open vulnerabilities your application is exposed to**: in every package it installs, every
JavaScript or CSS library it loads, the Ruby and Node.js versions it runs on, the database, cache and web
server images it runs in containers, and its own code. For each one it says **whether the app really uses the
vulnerable part** or only has the package installed, and flags what attackers are **already exploiting** (CISA
KEV, EPSS) and **malicious packages**. It writes a report you can read, share or feed to CI, plus a CycloneDX
SBOM and VEX for other security tools.

Why it exists: [AI is making vulnerabilities arrive faster](https://www.linkedin.com/feed/update/urn:li:activity:7540376365594808320/)
(LinkedIn post).

```
$ exposure_audit
exposure_audit 0.3.0 — /srv/shop (working tree on main (4f2c9a1d0be))
  1842 packages in 7 sources; scans: vendored_js, bundled_js, assets, osv, bundler_audit, npm_audit, runtimes, services, brakeman, exploits, exposure
  Open findings: 11 (critical 0, high 0, moderate 10, low 1)
  Really exposed: 3 · Probably exposed: 4 · Needs review: 2 · Installed only, safe: 2
  Malicious packages: 0 · Known exploited (CISA KEV): 1
  Since the last run: 1 new, 1 fixed
    CVE-2020-11023       MODERATE  jquery 3.4.1  KNOWN EXPLOITED
    CVE-2020-11022       MODERATE  jquery 3.4.1
    CVE-2019-8331        MODERATE  bootstrap 4.1.3  NEW
  Report: exposure-audit-report/index.html
```

- [New in 0.3.0](#new-in-030)
- [What it checks](#what-it-checks)
- [Install](#install)
- [Usage](#usage)
- [Is the app really exposed?](#is-the-app-really-exposed)
- [The report](#the-report)
- [Configuration: `.exposure_audit.yml`](#configuration-exposure_audityml)
- [Scheduled runs](#scheduled-runs-off-by-default)
- [CI](#ci)
- [Privacy: what leaves your machine](#privacy-what-leaves-your-machine)
- [Limits](#limits)

## New in 0.3.0

- **Known exploited and EPSS** (`exploits` scan): findings on CISA's Known Exploited Vulnerabilities list are
  marked KNOWN EXPLOITED and sorted first; every CVE gets its EPSS score.
- **Malicious packages**: OSV.dev `MAL-` advisories are reported as critical and Really exposed.
- **Server and base OS images** (`services` scan): PostgreSQL, MySQL, MariaDB, Redis, Elasticsearch, MongoDB,
  Memcached, RabbitMQ, nginx, Debian, Ubuntu and Alpine images in Dockerfiles and compose files, checked for
  end of support and, for exact versions, CVEs.
- **SBOM and VEX**: `--format cyclonedx` and `--format vex` write CycloneDX 1.5 files.
- **A clearer HTML report**: status banner, filters and search, Light / Dark theme, print layout.
- **More accurate verdicts**: apps in a subfolder, comment lines, common words and look-alike namespaces
  ([details](#is-the-app-really-exposed)).
- **Faster**: a large app (52,000 files) scans in 41 s, against 55 s on 0.2.0.

The new scans are on by default, so a project can show more findings than on 0.2.0. To keep 0.2.0's results,
use `--skip exploits,services` or pin `"~> 0.2.0"`. Full list: [CHANGELOG.md](CHANGELOG.md).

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
| `github_actions` | `uses: owner/repo@v1.2.3` in `.github/workflows/*.yml` and `action.yml`. Moving tags (`@v4`) are listed as not pinned | OSV.dev (GitHub Actions advisories) |
| `assets` | what a Rails asset pipeline loads without a lockfile: **import map pins** (`config/importmap.rb`, versions from the pin URL or the `# @1.2.3` comment), **CDN tags** (`<script src>`, `<link href>`, `javascript_include_tag` on jsDelivr, unpkg, cdnjs, code.jquery.com, Google Hosted Libraries, BootstrapCDN, esm.sh, jspm), and the **library inside asset gems** (`bootstrap`, `bootstrap-sass`, `jquery-rails`, `jquery-ui-rails`, `select2-rails`, `momentjs-rails`, ...) | OSV.dev, as the npm package |
| `runtimes` | the Ruby and Node.js versions the project pins: `.ruby-version`, `.rvmrc`, `.nvmrc`, `.node-version`, `.tool-versions`, `Gemfile` `ruby`, `Gemfile.lock` `RUBY VERSION`, `package.json` `engines` and `volta`, Dockerfile `FROM ruby:`/`FROM node:`/`ARG RUBY_VERSION=`, compose images; Node.js LTS codenames (`lts/hydrogen`, `node:gallium-alpine`) and lines (`18.x`, `^16.13.0`) too | NVD (CVEs for that exact version) and endoflife.date (end of support, latest patch) |
| `services` | the servers and base OS images the project runs in containers: `FROM` lines in Dockerfiles and `image:` lines in compose files. PostgreSQL (`postgres`, `postgis/postgis`), MySQL, MariaDB, Redis, Elasticsearch, MongoDB, Memcached, RabbitMQ and nginx, including their `bitnami/` images; Debian, Ubuntu and Alpine, also from the suffix of other images (`ruby:3.3-slim-bookworm`, `node:20-alpine3.19`). Reads `${VAR:-default}` tags; skips untagged and `latest` images | endoflife.date (end of support, latest patch). For an exact server version (`redis:7.2.4`), NVD CVEs too. OS images get end-of-life only: their CVEs are in their packages, which need an image scanner such as `trivy image` |
| `bundler_audit` | `bundle-audit check --update` on every `Gemfile.lock` | ruby-advisory-db |
| `npm_audit` | `npm audit --package-lock-only` on every `package-lock.json` with whichever npm is on the PATH, 6 or newer (yarn, pnpm and bun lockfiles are covered by OSV only) | npm registry advisories |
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

### Every Rails version, 2.3 to 8.1

exposure_audit only reads the project's files: it never boots the app or loads its gems. So it scans a
Rails 2.3 app on Ruby 1.8 as well as a Rails 8.1 app, as long as exposure_audit itself runs on Ruby 2.3 or
newer (see the next section). For an app whose own Ruby is older than 2.3 (Rails 4.1 and earlier, as a rule),
install the gem on its own with any newer Ruby, or run it in a `ruby:3.4` container, and point it at the app;
do not add it to that app's Gemfile. The tests include a small app for each generation
(`test/fixtures/rails_versions`).

| Rails | What changes for a scan | How exposure_audit handles it |
|---|---|---|
| 2.3 | No Bundler: gems in `config.gem`, Rails version in `RAILS_GEM_VERSION`, sometimes Rails frozen into `vendor/rails` and gems in `vendor/gems`; Prototype and script.aculo.us in `public/javascripts`, loaded with `javascript_include_tag :defaults` | reads all of them; each Rails part (actionpack, activerecord, ...) is checked, since advisories are filed against the parts; `vendor/plugins` counts as the app's code; `.rvmrc` gives the Ruby version |
| 3.0 | Bundler 1.0 lockfiles; `:group => :test` / `:require => false` Gemfile syntax; Prototype still the default | both Gemfile syntaxes are read; Prototype is checked against NVD |
| 3.1 – 3.2 | Sprockets arrives; an `assets` group that runs only to build assets | `assets`-group gems count as build-time, not run-time; `//= require name` (no `.js`) counts as loading a copied library |

| Rails | Pipeline | How exposure_audit finds the JS/CSS libraries |
|---|---|---|
| 3.1 – 5.0 | Sprockets (`//= require`, `*= require`) | `assets`: libraries inside asset gems (`jquery-rails`, `bootstrap-sass`, ...), checked against your `//= require` / `@import` lines. `vendored_js`: files in `vendor/assets` and `app/assets` |
| 5.1 | Sprockets + Yarn | as above, plus `npm`: `yarn.lock` |
| 6 | Webpacker (JS) + Sprockets (CSS) | `npm`: `yarn.lock` / `package-lock.json`, with `import` lines in `app/javascript` for the verdict |
| 7 | Import maps (default), or jsbundling-rails / cssbundling-rails (esbuild, rollup, webpack or Bun) | `assets`: `config/importmap.rb` pins and `vendor/javascript`. `npm`: the bundling gems install from `package.json` and a lockfile (`bun.lock` too; the older binary `bun.lockb` is reported with how to get a text one) |
| 8 | Propshaft + import maps | as for Rails 7. Propshaft only serves files, so whatever sits in `app/assets` / `vendor/assets` is covered by `vendored_js`. Bundler 2.5+ lockfiles with a `CHECKSUMS` section are read |
| any | CDN `<script>` / `<link>` tags in layouts | `assets` |

## Install

In the app's Gemfile (the report is a development tool, so keep it out of production):

```ruby
group :development do
  gem "exposure_audit", require: false
end
```

To stay on one release line (new scans arrive in minor versions), pin it: `gem "exposure_audit", "~> 0.3.0"`.

Or on its own, without touching the app:

```bash
gem install exposure_audit
```

Brakeman and bundler-audit come with the gem, so the app does not need either in its Gemfile. `npm audit`
needs `npm` on the PATH; without it, that one scan is skipped with a note.

### Every Node.js version, 0.10 to 26

Node.js matters to exposure_audit in two ways, and neither needs a particular version.

**The project's Node.js.** exposure_audit reads the project's lockfiles and Node version pins as files, so
the app may use any Node.js:

| Node.js (npm) | Lockfile | What exposure_audit reads |
|---|---|---|
| 0.10 – 8 (npm 1–5) | `package-lock.json` / `npm-shrinkwrap.json` v1 | the nested tree, with aliases (`npm:real-name@1.2.3`) resolved; git and file dependencies have no version to look up and are left out |
| 10 – 14 (npm 6) | v1 | as above |
| 15 – 18 (npm 7–8) | v2 | the `packages` section |
| 18 – 26 (npm 9+) | v3 | the `packages` section |

Node.js version pins are read in every form: `v0.12.18`, `18`, `lts/hydrogen` (codenames from Argon, 4, to
Krypton, 24), `18.x`, `^16.13.0` (the 16 line), Volta's `"volta": {"node": "18.19.0"}`, Docker tags such as
`node:20.11.1-bookworm-slim` and `node:gallium-alpine`. `lts/*`, `node`, `current` and `>=14` name no
version and are skipped, and so is io.js. Node.js 0.x, which endoflife.date does not list, is reported as
past its end of life (0.12 ended on 2016-12-31).

**The npm that runs `npm audit`**, the one on the PATH where exposure_audit runs:

| npm (Node.js) | What happens |
|---|---|
| 1 – 5 (Node.js 8 and older) | npm has no `audit` command: the scan is skipped with a note; OSV.dev still checks every lockfile |
| 6 (Node.js 10 – 14) | its older report format is read; `omit_dev` becomes `--production`. npm 6 cannot read a lockfileVersion 3 file and crashes on it, so such a file is left to OSV.dev with a note |
| 7 and newer (Node.js 15 – 26) | the current report format; `omit_dev` is `--omit=dev` |

npm 6, 8 and 11 give the same advisories for the same lockfile. To audit a lockfileVersion 3 project, run
exposure_audit where Node.js 16 or newer (npm 8+) is first on the PATH, for example through nvm.

### Every Ruby version, 2.3 to 4.0

exposure_audit runs on Ruby 2.3 and every newer version, 4.0 included, and needs nothing from the standard
library that later Rubies moved out into separate gems (it writes its own CSV). Each Ruby gets the newest
Brakeman that supports it:

| Ruby | Brakeman | Installing it |
|---|---|---|
| 3.2 – 4.0 | 8.x | `gem install exposure_audit` or the Gemfile |
| 3.1 | 7.x | same |
| 3.0 | 6.x | same |
| 2.6 – 2.7 | 5.4 | Gemfile as is. With `gem install`, install Brakeman first: `gem install brakeman -v 5.4.1` |
| 2.5 | 5.4 | Gemfile as is. With `gem install`, first: `gem install thor -v 1.2.2 && gem install brakeman -v 5.4.1` |
| 2.4 | 5.1 | Gemfile as is. With `gem install`, first: `gem install thor -v 1.2.2 && gem install brakeman -v 5.1.2` |
| 2.3 | 4.10 | Gemfile as is. With `gem install`, first: `gem install thor -v 1.2.2 && gem install brakeman -v 4.10.1` |

Bundler picks those versions by itself; plain `gem install` on Ruby 2.7 and older picks the newest version
and stops with "requires Ruby version >= ...", hence the first step. The older Brakemans have fewer checks
(Brakeman 4.x and 5.x do not warn about an unsupported Rails version, for example), so a result can show a
finding or two less than on Ruby 3.0+. Every other scan gives the same result on every Ruby. Ruby 2.3 to 2.7
are themselves past their end of life: scan with a current Ruby where you can.

### macOS, Linux and Windows

It runs on macOS, Linux and Windows. On macOS and Ubuntu 24.04 the same project gives the same findings;
the parts that work differently on Windows (line endings, finding `npm.cmd` and `py.exe`, unpacking a git
ref, Task Scheduler) have their own tests. It needs `git`, plus `npm`, `python3` with pip and `crontab` only
for the scans or scheduling that use them. Each one that is missing is skipped with a note that says what to
install.

On Ubuntu or Debian, with the system Ruby:

```bash
sudo apt install ruby-full git        # Ruby and git
gem install --user-install exposure_audit
export PATH="$(ruby -e 'print Gem.user_dir')/bin:$PATH"   # add to ~/.bashrc
sudo apt install npm python3-pip cron  # optional: npm audit, unpinned Python requirements, scheduled runs
```

rbenv, rvm, asdf and Docker images such as `ruby:3.4` need no `--user-install` and no PATH change.

On Windows, install Ruby with [RubyInstaller](https://rubyinstaller.org/) (Ruby+Devkit 3.x) and
[Git for Windows](https://git-scm.com/download/win), then in PowerShell or a Command Prompt:

```powershell
gem install exposure_audit
exposure_audit C:\path\to\app
```

- Node.js (for `npm audit`) and Python (for unpinned requirements, found through the `py` launcher) are
  optional, as on the other systems.
- A checkout with Windows line endings (`core.autocrlf`) gives the same results as one without.
- `schedule install` creates Task Scheduler tasks instead of a crontab line: one daily task per hour in
  `schedule.cron`, which on Windows must be daily times such as `"0 8,18 * * *"`. Each task runs a small
  `.cmd` file kept in `%LOCALAPPDATA%\exposure_audit\schedule`; `schedule remove` deletes both.
- Downloaded advisories are cached in `%LOCALAPPDATA%\exposure_audit` (elsewhere, `~/.cache/exposure_audit`).

## Usage

```bash
exposure_audit                              # scan the current directory
exposure_audit scan path/to/app             # scan another project
exposure_audit scan --ref origin/main       # scan a branch as committed, without checking it out
exposure_audit scan --skip brakeman,npm_audit
exposure_audit scan --only gems,npm         # just these (the exposure check is kept)
exposure_audit scan --fail-on high          # exit 1 if anything high or critical is open
exposure_audit scan --brakeman-json tmp/brakeman.json   # reuse a Brakeman result instead of running it
exposure_audit scan --ruby 3.2.3 --node 20.20.2         # exact versions, when the project pins only a line
exposure_audit init                          # write a commented .exposure_audit.yml to edit
exposure_audit schedule install|remove|status
exposure_audit help
```

| Option | Meaning |
|---|---|
| `--ref REF` | read the files from a git ref (branch, tag, commit) instead of the working tree |
| `--config FILE` | settings file (default `.exposure_audit.yml` in the project) |
| `-o, --output DIR` | report folder |
| `-f, --format html,md,json,sarif,cyclonedx,vex` | report formats (`sarif` for GitHub code scanning, `cyclonedx` for an SBOM, `vex` for a CycloneDX VEX) |
| `--skip LIST` / `--only LIST` | turn scans off / run only these |
| `--fail-on SEVERITY` | `none`, `low`, `moderate`, `high`, `critical` |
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

Exit status: `0` when nothing is at or above `fail_on`, `1` when something is, `2` on an error (bad option,
unknown ref, unreadable config).

## Is the app really exposed?

An advisory against a package you have installed is not the same as an attack path into your app. Every
finding gets one of four verdicts, with the reason and the lines of code behind it:

| Verdict | Meaning | How it is decided |
|---|---|---|
| **Really exposed** | The app's own code uses the vulnerable package, or the part the advisory names, and it ships | a `require` of the gem, or a gem Rails loads at boot with `Bundler.require`; an `import`/`require` in the app's JavaScript; an import-map pin the app imports; a CDN tag in a view or layout; an asset gem's library pulled in by `//= require` or `@import`. When the advisory names the vulnerable function or option (`_.flatten`, `jQuery.extend`, `closeText`, `Foo::Bar`), that name is looked for in the app's code, and the matching lines are shown |
| **Probably exposed** | It ships, but the app does not call it directly | a transitive dependency of something the app uses; a package declared but never imported; a copied library that a page loads, when the app does not use the part the advisory names |
| **Needs review** | Cannot be told from the code | depends on configuration or how it is deployed; a server image in a Dockerfile or compose file (exposed only if production runs that image, not a managed service) |
| **Installed only, safe** | It is installed, but the running app never loads it | only in the Gemfile's `development`/`test` groups or `devDependencies`; only pulled in by build, lint or test tools (webpack, eslint, babel, jest, rimraf, ...); only in a maintenance or CI script folder (`script/`, `bin/`, `.github/`, ...); a copied library that no layout, view, asset list or script refers to (the report suggests deleting it) |

Where the code is looked for:

- **Apps in a subfolder.** An app in `src/`, `web/` or `backend/` is read like one at the repository root: its
  own code is searched next to its `Gemfile.lock`, and its `lib/`, `script/` and `bin/` count as server-side
  code. "Runs on the server" is said only for those folders of a Ruby app.
- **Comments don't count.** A line that is only a comment is never taken as the app calling the code.
- **Common words don't count** (`public_send`, `Authorization`) when the advisory also names the library's own
  code.
- **Namespaces must match exactly.** `Signet::OAuth2::Client` does not count as `OAuth2::Client`.

The verdict is a static reading of the code. It points you at what to look at first; it does not replace
reading the advisory. A "Really exposed" finding with evidence lines is the place to start.

## The report

Written to `exposure-audit-report/` (configurable):

| File | Contents |
|---|---|
| `index.html` | one self-contained page: a status banner that says what to fix first, summary cards with a severity bar, **what's new**, every finding (with one-click filters for malicious, known exploited, each verdict, new, critical and high, and ignored, plus a search box), Brakeman warnings, runtimes, services and base images, the sources read, and the full package list with a filter box. A **Light / Dark** switch in the header (light by default; the choice is remembered in the browser), and a print layout |
| `report.md` | the same, as Markdown (for a PR comment, a wiki or a ticket) |
| `report.json` | everything, for scripts and dashboards |
| `report.sarif` | with `--format sarif`: SARIF 2.1.0, one result per finding and file, for GitHub code scanning (`github/codeql-action/upload-sarif`); ignored findings are marked suppressed |
| `sbom.cdx.json` | with `--format cyclonedx`: a CycloneDX 1.5 SBOM of every package, runtime, server and base OS image found, with package URLs (purl), dev/runtime scope and the file each came from |
| `vex.cdx.json` | with `--format vex`: a CycloneDX 1.5 VEX with each finding's verdict as its analysis state (below), so tools that read VEX (Dependency-Track, Trivy, Grype) stop re-flagging what is installed but not exposed. Its `affects` refs point into the SBOM written in the same run. Brakeman findings are about the app's own code, not a package, so they are left out |
| `packages.csv` | every package checked: name, version, ecosystem, source, direct/transitive, runtime/dev, vulnerable or not |
| `history.json` | what was open at each run, so the next run can say what is new and what was fixed |

| Verdict | VEX analysis state |
|---|---|
| Really exposed | `exploitable` |
| Probably exposed, Needs review | `in_triage` |
| Installed only, safe | `not_affected`, justification `code_not_reachable` |

An ignored finding keeps its state, with response `will_not_fix` and the reason from the config; one with a
fixed version gets response `update`.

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
keeps the default shown.

```yaml
# Turn any scan off with false.
scans:
  gems: true            # Gemfile.lock (every one in the project) against OSV.dev (GitHub + RubySec advisories)
  npm: true             # package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml
  python: true          # requirements*.txt (pinned lines), poetry.lock, Pipfile.lock
  vendored_gems: true   # gems copied under vendor/ and gemspec dependencies pinned to one version
  vendored_js: true     # JavaScript libraries copied into the project (jQuery, Bootstrap, CKEditor, ...)
  bundled_js: true      # libraries inside built bundles and concatenated files (their license banners, read
                        # whole) and inside source maps (*.js.map): a few seconds on a large app
  assets: true          # Rails asset pipelines without a lockfile: import maps (config/importmap.rb),
                        # CDN <script>/<link> tags, and JS/CSS inside asset gems (jquery-rails, bootstrap, ...)
  github_actions: true  # `uses: owner/repo@v1.2.3` in .github/workflows against OSV.dev's GitHub Actions advisories
  runtimes: true        # pinned Ruby and Node.js versions against NVD, plus end-of-life dates
  services: true        # database, cache, search and web server images (postgres, mysql, redis, nginx, ...)
                        # and base OS images (debian, ubuntu, alpine) in Dockerfiles and compose files:
                        # end-of-life dates, and NVD CVEs when the exact version is pinned
  bundler_audit: true   # `bundle-audit check --update` on every Gemfile.lock (bundled with this gem)
  npm_audit: true       # `npm audit --package-lock-only` on every package-lock.json (needs npm on PATH)
  exploits: true        # marks CVEs attackers are using (CISA KEV catalog) and the chance of
                        # exploitation in the next 30 days (FIRST EPSS); sends only CVE ids
  exposure: true        # works out whether the app really uses each vulnerable package
  brakeman: true        # Brakeman static analysis of the app's own code (bundled with this gem)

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

paths:
  exclude: []           # glob patterns to leave out, e.g. ["spec/fixtures/**", "test/**"]

# Advisories accepted for now. They stay in the report, marked ignored, and never fail the run.
ignore: []
#  - id: CVE-2024-12345
#    reason: "Only used in the admin export, which is behind VPN"
#    until: 2027-03-31   # optional; after this date it counts again

report:
  formats: [html, md, json]       # also: sarif (for GitHub code scanning), cyclonedx (SBOM, sbom.cdx.json),
                                  # vex (CycloneDX VEX with each finding's exposure, vex.cdx.json)
  output: exposure-audit-report   # directory, relative to the project root
  full_package_list: true         # list every package checked, not only the vulnerable ones
  recent_days: 30                 # "newly published": advisories published in the last N days
  history: true                   # keep history.json in the report folder, for "new since last run" / "fixed since last run"

# Exit with status 1 when an open, not-ignored finding is at or above this severity.
fail_on: none   # none | low | moderate | high | critical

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

```yaml
# .github/workflows/exposure-audit.yml
name: exposure audit
on:
  pull_request:
  schedule: [{ cron: "0 6 * * 1" }]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ruby/setup-ruby@v1
        with: { bundler-cache: true }
      - uses: actions/setup-node@v4
      - run: bundle exec exposure_audit scan --fail-on high --format html,md,json
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: exposure-audit-report, path: exposure-audit-report }
```

Run it under `bundle exec` after `bundle install` so it can read the library versions inside asset gems.

## Privacy: what leaves your machine

Your code never leaves the machine. Brakeman, the exposure check and every file read run locally. Only these
requests go out:

| To | What is sent |
|---|---|
| `api.osv.dev` | package names, versions and ecosystems (GitHub Actions too: `owner/repo` and version); advisory ids |
| `services.nvd.nist.gov` | the product and version (`ruby 3.2.3`, `node.js 20.20.2`, `redis 7.2.4`) |
| `endoflife.date` | nothing but the product name (`ruby`, `nodejs`, `postgresql`, `debian`, ...) |
| `www.cisa.gov` | nothing: the whole KEV catalog is downloaded (about 2 MB) |
| `api.first.org` (EPSS) | the CVE ids of the findings, 100 per request |
| npm registry (`npm audit`) | the lockfile's package names and versions, as `npm audit` always does |
| GitHub (`bundle-audit update`) | a `git pull` of ruby-advisory-db |
| PyPI (`pip install --dry-run`) | the requirement names, to resolve unpinned Python requirements (turn off with `python.resolve: false`) |

Answers are cached in `~/.cache/exposure_audit` (OSV details, end-of-life data, the KEV catalog and EPSS
scores for a day). Set
`NVD_API_KEY` to raise NVD's rate limit; it is sent only to NVD.

## Limits

- **The verdict is a heuristic.** It reads code statically. It cannot follow calls built at runtime, and it
  does not know which page loads which copy of a library when there are several. Treat "Probably exposed" as
  "check this".
- **Copied libraries are found by their version banner.** A file with the banner stripped, or a library
  missing from the list in `lib/exposure_audit/vendored_js.rb`, is not seen.
- **Bundles are read for banners, not unpacked.** Inside a built webpack or esbuild file, a library is seen
  only by the license banner the build kept, or through the source map next to it. A minified build with its
  comments and source maps removed is covered by the lockfile it was built from.
- **Unpinned entries.** An unpinned Python requirement is resolved to what pip installs today, which can
  differ from what an existing server has installed. A gemspec dependency with a range is listed under
  "Not pinned" and not checked.
- **Runtime CVEs depend on NVD.** A runtime CVE only appears once NVD has analysed it (applicability data).
- **Server images are read from the project's files.** A compose file may describe only local development
  while production runs a managed database or cache, so service findings are "Needs review". Images from a
  private registry (`registry.example.com/postgres:16`) are not recognised as the server they hold. A tag that
  names only a line (`postgres:16`) gets an end-of-life check; set `runtimes.postgresql: "16.4"` (and so on)
  for CVEs.
- **Base OS images get end-of-life only.** Their CVEs are in the OS packages inside the image; use an image
  scanner such as `trivy image` for those.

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
