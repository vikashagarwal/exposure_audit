# Compatibility

exposure_audit runs on Ruby 2.3 to 4.0, on macOS, Linux and Windows, and scans Rails 2.3 to 8.1 apps that use
any Node.js from 0.10 to 26. This page has the details; the [README](../README.md) has the short version.

- [Every Rails version, 2.3 to 8.1](#every-rails-version-23-to-81)
- [Every Node.js version, 0.10 to 26](#every-nodejs-version-010-to-26)
- [Every Ruby version, 2.3 to 4.0](#every-ruby-version-23-to-40)
- [macOS, Linux and Windows](#macos-linux-and-windows)

## Every Rails version, 2.3 to 8.1

exposure_audit only reads the project's files: it never boots the app or loads its gems. So it scans a
Rails 2.3 app on Ruby 1.8 as well as a Rails 8.1 app, as long as exposure_audit itself runs on Ruby 2.3 or
newer (see [Every Ruby version](#every-ruby-version-23-to-40)). For an app whose own Ruby is older than 2.3 (Rails 4.1 and earlier, as a rule),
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

## Every Node.js version, 0.10 to 26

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

## Every Ruby version, 2.3 to 4.0

exposure_audit runs on Ruby 2.3 and every newer version, 4.0 included, and needs nothing from the standard
library that later Rubies moved out into separate gems (it writes its own CSV). Each Ruby gets the newest
Brakeman that supports it:

| Ruby | Brakeman | Installing it |
|---|---|---|
| 3.2 – 4.0 | 8.x | `gem install exposure_audit` or the Gemfile |
| 3.1 | 7.x | same |
| 3.0 | 6.x | same |
| 2.6 – 2.7 | 5.4 | Gemfile as is. With `gem install`, install Brakeman first: `gem install brakeman -v 5.4.1`. On the Ruby that comes with macOS: [three commands](#the-ruby-that-comes-with-macos) |
| 2.5 | 5.4 | Gemfile as is. With `gem install`, first: `gem install thor -v 1.2.2 && gem install brakeman -v 5.4.1` |
| 2.4 | 5.1 | Gemfile as is. With `gem install`, first: `gem install thor -v 1.2.2 && gem install brakeman -v 5.1.2` |
| 2.3 | 4.10 | Gemfile as is. With `gem install`, first: `gem install thor -v 1.2.2 && gem install brakeman -v 4.10.1` |

Bundler picks those versions by itself; plain `gem install` on Ruby 2.7 and older picks the newest version
and stops with "requires Ruby version >= ...", hence the first step. The older Brakemans have fewer checks
(Brakeman 4.x and 5.x do not warn about an unsupported Rails version, for example), so a result can show a
finding or two less than on Ruby 3.0+. Every other scan gives the same result on every Ruby. Ruby 2.3 to 2.7
are themselves past their end of life: scan with a current Ruby where you can.

## macOS, Linux and Windows

It runs on macOS, Linux and Windows. On macOS and Ubuntu 24.04 the same project gives the same findings;
the parts that work differently on Windows (line endings, finding `npm.cmd` and `py.exe`, unpacking a git
ref, Task Scheduler) have their own tests. `git` is needed for `--ref`, `--base` and the gem and npm update
reviews; `npm`, `python3` with pip and `crontab` only for the scans or scheduling that use them. Each one that is missing is skipped with a note that says what to
install.

### The Ruby that comes with macOS

That is Ruby 2.6 with a RubyGems from 2019. It asks for the newest bundler, which needs Ruby 3.2, so `gem install exposure_audit`
alone stops with "bundler requires Ruby version >= 3.2.0". Install the last bundler and Brakeman for Ruby 2.6 first:

```bash
gem install --user-install bundler -v 2.4.22
gem install --user-install brakeman -v 5.4.1
gem install --user-install exposure_audit
export PATH="$(ruby -e 'print Gem.user_dir')/bin:$PATH"   # add to ~/.zshrc
```

The `bundle` command of that Ruby may then be 2.4.22 too. With a newer Ruby from Homebrew, rbenv, rvm or asdf, `gem install exposure_audit` is enough.

### Linux

On Ubuntu or Debian, with the system Ruby:

```bash
sudo apt install ruby-full git        # Ruby and git
gem install --user-install exposure_audit
export PATH="$(ruby -e 'print Gem.user_dir')/bin:$PATH"   # add to ~/.bashrc
sudo apt install npm python3-pip cron  # optional: npm audit, unpinned Python requirements, scheduled runs
```

rbenv, rvm, asdf and Docker images such as `ruby:3.4` need no `--user-install` and no PATH change.

### Windows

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
