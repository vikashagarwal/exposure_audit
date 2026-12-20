# Changelog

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
