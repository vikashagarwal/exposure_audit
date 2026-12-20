# Changelog

## Unreleased

Clearer exposure reasons (verdicts unchanged):

- When a library is in several copied files or bundles, the reason names the copy a page loads first and lists the unused copies after it, instead of naming whichever file came first.
- A copy that only server-side code uses, outside the folders a web app serves (for example a chart or PDF renderer under `lib/`), is described as running on the server, not as shipping to browsers.
- A bundle a view loads under a build number written in ERB or Ruby (`grid<%= VERSION %>-min.js`, `grid_#{VERSION}.js`), or with the number right after the name (`grid12345678-min.js`), is now found as loaded instead of being reported as unused.

## 0.2.0 (2026-12-20)

Why 0.2.0 and not 0.1.2: this release adds scans (`bundled_js`, `github_actions`, `uv.lock`) and a report format (`sarif`), not only fixes, and the new scans are on by default, so the same project can show more findings than it did on 0.1.1. Nothing is removed and the config, options and report files of 0.1.x still work unchanged. A gem published to rubygems.org cannot be changed, so these changes need a new version; to keep 0.1.1's results, pin `exposure_audit "~> 0.1.1"` or turn the new scans off with `--skip bundled_js,github_actions`.

Faster:

- The exposure check runs each search once per scan and reuses the answer, finds every file name a page loads in one shared search instead of one search per copied library, and skips library, build and tooling folders when it looks for the code an advisory names. On a large Rails app (52,000 files) a scan went from 299 s to 56 s, with the new scans included.
- OSV.dev requests and `npm audit` runs go out four at a time.

Fixed:

- `paths.exclude` now also applies to the exposure check's searches, not only to lockfiles and copied libraries. `**/dir/**` globs exclude a folder at any depth.
- Severity: when GitHub's rating is lower than the advisory's CVSS score (a 7.2 rated "moderate"), the higher rating is reported.
- `moment-timezone` copies were reported as `moment` (both print a `version :` line); each is now read under its own name.
- The search for the code an advisory names stopped after 80 lines, counted before library and test files were thrown away, so a real call could be missed in a project with many copied libraries.

Added:

- `bundled_js` scan: libraries inside built bundles and concatenated files (license banners anywhere in the file) and inside source maps (`*.js.map`), with a "compiled into" verdict.
- More copied libraries: Quill, Popper (`@popperjs/core`), flatpickr, JSZip, UAParser.js, Leaflet, highlight.js, markdown-it, Showdown, jsPDF, Bootstrap-select, jQuery File Upload (`blueimp-file-upload`), jQuery Mobile, moment-timezone.
- `github_actions` scan: `uses:` pins in workflows checked against OSV.dev's GitHub Actions advisories.
- `uv.lock` for Python projects.
- `--format sarif` (`report.sarif`) for GitHub code scanning.

## 0.1.1 (2026-12-20)

- `exposure_audit --version` (and `-v`) prints the version. It printed "version unknown".

## 0.1.0 (2026-12-20)

First version.

- Reads every lockfile in a project: Gemfile.lock, package-lock.json / npm-shrinkwrap.json, yarn.lock (v1 and Berry), pnpm-lock.yaml, requirements*.txt (unpinned lines resolved with `pip install --dry-run`), poetry.lock, Pipfile.lock, and gems copied under vendor/.
- Finds what Rails asset pipelines load without a lockfile: import map pins, CDN script and stylesheet tags, the libraries inside asset gems (jquery-rails, bootstrap-sass, ...), and about 40 JavaScript libraries copied into the project.
- Checks every package against OSV.dev; pinned Ruby and Node.js versions against NVD and endoflife.date; runs bundler-audit, npm audit and Brakeman (bundled).
- Gives each finding a verdict: Really exposed, Probably exposed, Needs review, or Installed only, safe, with the reason and the lines of code behind it.
- HTML, Markdown, JSON and CSV reports with every package checked, links for every advisory, and what is new or fixed since the last run.
- `.exposure_audit.yml` to turn scans off, ignore advisories until a date, exclude paths and set a failure threshold; optional crontab scheduling (off by default); `rake exposure_audit:scan` in Rails apps.
- Works with every Rails version, 2.3 to 8.1: Rails 2.x apps without Bundler (`RAILS_GEM_VERSION`, `config.gem`, `vendor/rails`, `vendor/gems`), old Gemfile syntax (`:group => :test`), the Rails 3.1/3.2 `assets` group, Sprockets `//= require` without `.js`, Prototype and script.aculo.us (Prototype checked against NVD; both flagged as unmaintained), `bun.lock`, Bundler 2.5+ `CHECKSUMS`, Ruby pins from `.rvmrc` and the Rails 7.1+ Dockerfile.
- Works with every Node.js from 0.10 to 26: all three package-lock formats (v1 aliases and git dependencies handled), Node pins as LTS codenames, `18.x` / `^16.13.0` lines, Volta and Docker tags, Node.js 0.x end of life; `npm audit` with npm 6 (older report format, `--production`, lockfileVersion 3 left to OSV) and npm 7+, and a note instead of an error on npm 5 and older.
- Runs on every Ruby from 2.3 to 4.0: no newer-only methods, no csv library (a separate gem from Ruby 3.4), YAML and ERB called the way each Ruby's version takes them; each Ruby gets the newest Brakeman it supports (4.10 on 2.3 up to 8.x on 3.2+).
- Runs on macOS, Linux and Windows: also from cron with no locale set; checkouts with Windows line endings read the same; `git archive` is unpacked without a `tar` command; commands are found through PATHEXT (npm.cmd, py.exe); `schedule install` uses Task Scheduler on Windows. A missing npm, pip or crontab is reported with what to install.
