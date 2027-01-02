# Changelog

## 0.10.0 (2027-01-02)

Why 0.10.0: a new scan, and it can fail a run. **npm updates are now reviewed before you install them**, as gem updates already were. And the npm packages of some projects that use pnpm were not checked at all.

Added:

- **A review of npm updates (`npm_diff`).** For every package that a change to `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` or `bun.lock` adds or updates, it compares what npm publishes about the old and the new version. High risk: a version that is no longer on npm, a script that now runs during `npm install`, a dependency from outside npm, or one that somebody else first published in the last 30 days. Medium: a missing signature when the version before had one, among others. No package is downloaded or run. [All rules](README.md#reviewing-npm-updates-before-you-install-them).
- It is in every report (`npm_updates` in `report.json`), the job summary, and the comment on a pull or merge request.
- Settings: `npm_diff.fail_on` (default `high`), `allow`, `max_packages` and `mirrors`. Turn it off with `scans.npm_diff: false`.

Fixed:

- **pnpm: packages were not checked when `pnpm-lock.yaml` has two parts.** Newer pnpm versions write a first part about pnpm itself, and only that one was read. The report showed a handful of packages and no findings for the rest, without a warning. On three public Rails apps with such a file, the npm findings went from 0 to 45, 26 and 8.
- **pnpm 9 and newer: packages that only development dependencies pull in are "Installed only, safe" now.** These versions no longer mark such packages in the lockfile, so they were shown as "Probably exposed". The gem now reads from the lockfile which package needs which, for every project of a workspace. Findings, Fix first and the SBOM's dependency graph also say what pulls a package in, and in a workspace the command is `pnpm update -r`.
- **Yarn: a package installed under another name was looked up by that name.** `"string-width-cjs@npm:string-width@^4.2.0"` was checked as `string-width-cjs`, which is a different package on npm. Now the real one is checked.
- **Two scans at the same time could disturb each other.** They share one download cache (`~/.cache/exposure_audit`), and one could read a file that the other was still writing. Depending on the file, a scan then counted as not run, which with `fail_on` means exit status 2, or the report said "The npm registry did not answer". A scan stopped while writing could leave such a file behind for up to a day, and a broken `.gem` file for good. Files now appear in the cache only when they are complete, and one that cannot be read is downloaded again.
- **A cache that cannot be written no longer stops a scan**, for example with a full disk. The answer is used and not kept.

Run time: nothing more when no npm lockfile changed. Otherwise 1 to 4 seconds for up to 40 changed packages, and about half a minute for 300, the limit.

A CI job can fail where it passed before: on a high-risk npm update (to only report, set `npm_diff.fail_on: none`) and, with `fail-on`, on packages from a two-part `pnpm-lock.yaml` that were not checked until now, or with status 2 when npm's registry does not answer.

New requests: the names and versions of the changed npm packages, and the names of the dependencies they add, go to `registry.npmjs.org`. Turn the review off with `scans.npm_diff: false`.

Upgrade: `gem update exposure_audit`. In a Gemfile, `"~> 0.9.0"` stays on 0.9: change it to `"~> 0.10.0"`, then `bundle update exposure_audit`. GitHub Action: `vikashagarwal/exposure_audit@v0.10.0`.

## 0.9.6 (2027-01-02)

Why 0.9.6: fixes only. **A check with `fail_on` could pass although there was something to fail on.** And some "Really exposed" verdicts had no real reason, so the counts, the badge and the VEX can change. The findings are the same, but some list fewer affected versions, and some that had no severity now have one.

Fixed:

- **Findings without a severity never failed a check.** A project with seven new Puma and Crass advisories passed `--fail-on low`, because nobody had rated them where the gem looked. `fail_on: low` now counts unrated findings too. A higher level does not, but the summary says how many it left out. The command line, `report.md` and the job summary now give their number.
- **Fewer findings are unrated.** Newer advisories in the ruby-advisory-db often have only a CVSS 4.0 score, which bundler-audit does not pass on. The gem reads it from the list itself. On four public Rails apps, unrated findings went from 86 to 21.
- **`fail_on` passed when the ruby-advisory-db could not be downloaded.** New Ruby advisories are often there before OSV.dev has them. With no list at all, or when bundler-audit fails on a `Gemfile.lock`, the run now exits with status 2 and names `bundler_audit`. When only the update fails, the older copy counts as checked, with a note, as before.
- **"Really exposed" only because Rails loads the gem at boot.** When an advisory names no code and the app's code never names the gem, the verdict is now "Probably exposed". Puma, Rack, Rails and others that work on every request stay as they were. Either way the reason now says that the advisory names no code, so you know to read it.
- **Settings count with their value.** An advisory on `log_requests true` made every app on Puma "Really exposed". Now the app is, when its code turns that setting on, and the line is shown. Settings that an advisory gives as a workaround are left out.
- **npm audit findings listed installed versions that the advisory does not affect.** With two copies of a package in `package-lock.json`, one affected, both were reported. Now only the copies in the advisory's range are, and "development only" is judged by those. When the range cannot be read, or a pre-release sits right at its edge, the copy stays listed.
- **`File.read` was taken for `Zip::File#read`** in a file that also uses rubyzip, and shown as proof. A call on one of Ruby's own classes no longer counts for a library's class of the same name.

Run time: about 0.4 seconds more on a very large app, for looking up whether its code names a gem.

Upgrade: `gem update exposure_audit`; `~> 0.9.0` in the Gemfile takes it with `bundle update exposure_audit`. GitHub Action: `vikashagarwal/exposure_audit@v0.9.6`. A CI job with `fail-on` can now fail where it passed before:

- With status 1, on findings that had no severity: with `fail-on: low` all of them, with a higher level those that have a CVSS 4.0 score at or above it. Fix them, or list the ones that do not apply to the app under `ignore` in `.exposure_audit.yml`, with the reason.
- With status 2, when there is no list of Ruby advisories and it cannot be downloaded, or bundler-audit cannot read a `Gemfile.lock`. Run the job again, or turn that scan off with `--skip bundler_audit`.

## 0.9.5 (2027-01-02)

Why 0.9.5: one fix, to the version that Fix first suggests for npm packages. The findings, their severities, the verdicts and what fails a run are the same.

Fixed:

- **Fix first no longer suggests an npm version that npm marks as deprecated.** For lodash 4.17.20 it gave `npm install lodash@4.18.0`, the lowest version that fixes its four advisories, which npm calls a "Bad release". It now gives 4.18.1 and says why: "npm marks 4.18.0 as deprecated". The same goes for yarn, pnpm and bun, and for copied and CDN libraries. It takes the next version of the same major version that is not deprecated; when there is none, the suggestion stays and the row says so.

New request: the names of the vulnerable npm packages and the suggested versions go to `registry.npmjs.org`. `--skip npm_audit` turns it off, together with `npm audit`. Without an answer the suggestions are as before, and a note says so.

Run time: one small request for each vulnerable npm package, a few at a time, cached for a day: about 0.2 seconds for four packages.

Upgrade: `gem update exposure_audit`; `~> 0.9.0` in the Gemfile takes it with `bundle update exposure_audit`. GitHub Action: `vikashagarwal/exposure_audit@v0.9.5`.

## 0.9.4 (2027-01-01)

Why 0.9.4: documentation only. The scans, their results and the run time are the same as in 0.9.3, so there is no need to update if 0.9.3 is installed.

Fixed:

- **Installing on the Ruby that comes with macOS (2.6).** `gem install exposure_audit` stopped with "bundler requires Ruby version >= 3.2.0", and the steps for Ruby 2.6 did not say how to get past it. The [compatibility page](docs/compatibility.md#the-ruby-that-comes-with-macos) has the three commands that work. The steps for Ruby 2.3 to 2.7 elsewhere were run again and are right as they were.

## 0.9.3 (2027-01-01)

Why 0.9.3: fixes only. **A check that passed because nothing could be looked up now fails.** And two kinds of findings that cannot affect the app go to "Installed only, safe", so the counts, the badge and the VEX can change. The findings and their severities are the same.

Fixed:

- **`fail_on` no longer passes when nothing was checked.** With OSV.dev out of reach, `--fail-on low` found nothing and exited with status 0. It now exits with status 2 and names the scans that did not run; a finding at or above `fail_on` is still status 1. Without `fail_on` nothing changes. `bundler_audit`, `npm_audit` and `exploits` do not count, as they only add to other scans, and `gem_diff` counts only when `gem_diff.fail_on` is not `none`.
- **"Not checked" was missing for some failed lookups.** The CVE lookup of a pinned Ruby, Node.js, Python or server version, and OSV.dev's answer on copied JavaScript, bundles and CDN libraries, were listed as checked when they had failed.
- **Advisories on JRuby only.** Seven advisories on Nokogiri and msgpack are about their Java build, which only JRuby uses; two of them were "Really exposed" in an app on standard Ruby. They are "Installed only, safe" now, unless `Gemfile.lock` lists java or a version, Docker or CI file names JRuby.
- **CVEs of libraries that come with Ruby and are gems too.** REXML, URI, resolv and ERB CVEs of the pinned Ruby were "Probably exposed" although `Gemfile.lock` had a fixed version, which is the one Bundler loads. They are "Installed only, safe" now.

Run time: no measurable difference.

Upgrade: `gem update exposure_audit`; `~> 0.9.0` in the Gemfile takes it with `bundle update exposure_audit`. GitHub Action: `vikashagarwal/exposure_audit@v0.9.3`. A CI job with `fail-on` can now fail with status 2 when a lookup fails or Brakeman cannot run: run it again, or turn that scan off with `--skip`.

## 0.9.2 (2026-12-31)

Why 0.9.2: fixes only, nothing new to learn or set. A scan that stopped on a file in another encoding now finishes, and can list findings it never got to. A GitHub Actions finding on a commit that is already the fix is gone. 5 of 102 "the app's own code uses it" findings on 50 public Rails apps go from "Really exposed" to "Probably exposed", so the counts, the badge and the VEX can change a little.

Fixed:

- **"The app's own code uses it": two more causes of wrong matches.** Of the 102 such findings of 0.9.1 on 50 public Rails apps, 97 are left; the 5 that are gone were all wrong, and they are "Probably exposed" now. In detail:
  - An advisory about one of Devise's modules (CVE-2026-32700 is about `:confirmable`) counts only when the app turns that module on. The views that Devise generates name `unconfirmed_email` in every app. The report now says "about Devise's `:confirmable`, which the app's own code does not turn on".
  - A list under "Not affected in ...:", "`axios.create()` remains unaffected" and "Applications that always use `axios.create()` are not affected" are read for what they say: `axios.create` is not the vulnerable part of CVE-2026-101902.
- **A file that is not valid UTF-8 no longer stops the scan.** One Latin-1 character in a `Gemfile`, `Dockerfile`, `.ruby-version` or compose file, or a copied JavaScript library with such bytes, ended it with "invalid byte sequence in UTF-8". A lockfile or workflow with one was reported as unreadable, and an updated gem with one was not reviewed. In a folder that is not a git repository, a view or script with one was left out of every search without a word, so a library that only it loads was missed. All are read now. A file whose *name* is not valid UTF-8 stopped the scan too; it is now left out and the rest is scanned.
- **GitHub Actions pinned to a commit: a wrong finding when the comment beside it is out of date.** `pypa/gh-action-pypi-publish@7245906... # v1.14.0` is the commit of 1.14.3, the fixed release. A commit that the advisory names as its fix is not reported any more, whatever the comment says; 11 of the 65 advisories in OSV.dev's list name one. The other findings on a commit now say that the version comes from the comment and that the commit was not looked up.
- **"Fixed in" lists versions only.** Some advisories also name the commit that fixes them, and one whose id starts with a digit was shown as if it were a version.
- **Corrected numbers for 0.9.0 and 0.9.1.** All 126 findings of 0.9.0 were checked a second time, for what each flaw needs. 93 were right and 33 wrong, not 98 and 28. In 0.9.1, 7 of 102 were wrong, not 3; with the two fixes above, 2 of 97. Both checks were done by an AI assistant that read the advisories and the apps' source; "by hand" in the entries below means that. The gem itself uses no AI.

Run time: one more search, only when an open Devise advisory is about a module: less than a second on the largest of the 50 apps. The other fixes: no measurable difference.

Upgrade: `gem update exposure_audit`; `~> 0.9.0` in the Gemfile takes it with `bundle update exposure_audit`. GitHub Action: `vikashagarwal/exposure_audit@v0.9.2`.

## 0.9.1 (2026-12-26)

Why 0.9.1: a correction of 0.9.0's verdicts, nothing new to learn or set. On the same 50 public Rails apps, 27 of 4,192 findings go from "Really exposed" to "Probably exposed" and 3 the other way, so the counts, the badge and the VEX can change a little. The findings and their severities are the same, so `fail_on` fails on what it failed on before.

Fixed:

- **"The app's own code uses it" is wrong less often.** All 126 such findings of 0.9.0 on 50 public Rails apps were checked by hand: 98 were right and 28 wrong. Now there are 102, and 3 of them are wrong. One of the 98 is no longer listed: that app does not meet the advisory's condition. The rules were made on these apps, so expect a smaller gain on others: it is still a text search, and the report shows the lines it found. In detail:
  - A method that the advisory recommends ("Parse it with `Addressable::URI.heuristic_parse`") or calls not affected (`Sanitize.fragment`) is not taken for the vulnerable one.
  - Ruby methods that end in `!`, `?` or `=` are read from an advisory (`Sanitize#node!`, `Addressable::URI#user=`, for which `URI.new` counts too), and so are methods named without backticks. Before, the class or another method stood in for them.
  - A line that only mentions a class is not a use of it: the order of middleware (`insert_before Rack::Sendfile, Mine`), `is_a?`, `when`, `rescue`, `defined?`, a list of classes, or a patch (`Rack::Request.include(Mine)`). Nor are `config/environments/development.rb` and `test.rb`.
  - A common method (`Zip::File#read`, `URI#user=`) counts only on an object that is named like the class or comes from it, `.match` no longer matches `.match?`, `response.redirect_url` is not Devise's `redirect_url`, and words such as `access_token` prove nothing.

Run time: the same as 0.9.0 (two apps, one of them large, two runs of each in turn).

Upgrade: `gem update exposure_audit`; `~> 0.9.0` in the Gemfile takes it with `bundle update exposure_audit`. GitHub Action: `vikashagarwal/exposure_audit@v0.9.1`.

## 0.9.0 (2026-12-26)

Why 0.9.0: verdicts change, and with them the counts, the badge and the VEX states. On 50 public Rails apps with 4,716 findings, "Really exposed" went from 1,186 to 774, "Probably exposed" from 2,642 to 2,412 and "Installed only, safe" from 888 to 1,530; 132 findings moved up, not down. The findings and their severities are the same, so `fail_on` fails on what it failed on before. Nothing is removed. One thing can stop a run that worked: a `--config` file that does not exist, which was ignored without a word.

Fixed:

- **"Really exposed" without a reason.** A name that an advisory mentions in passing counted as proof that the app uses the vulnerable code. On 50 public Rails apps, "the app's own code uses it" went from 731 findings to 154; of a random sample checked by hand, 46 of 54 are right, where almost none of 14 were. In detail:
  - Ruby's and JavaScript's own classes (`File.join`, `Object.keys`), another library's classes, host and file names (`example.com`), error classes and option names used in examples (`config.headers`) no longer count.
  - A common method (`Zip::File#read`) counts only in a file that names its class, a JavaScript name only in a file that imports the package, and `Net::IMAP` no longer matches `Net::IMAP::StringPrep`.
  - `.yarn/` and other dot folders, test files and stories (`a.test.js`, `a.stories.tsx`) are not read as the app's code.
- **Yarn and pnpm: packages that only development dependencies pull in were shown as shipping.** Their lockfiles mark only the direct ones. More build tools are known too (Storybook, Tailwind CSS, Vite plugins, webpack loaders and plugins, Shakapacker).
- **Gems required under another name** (`require "zip"` for rubyzip) with `require: false` were "no require of it found".
- **A wrong setting was ignored without a word**: a misspelt key, one in the wrong place (`exclude:` instead of `paths.exclude`), an `ignore` entry without `id:`, or an `until:` that is not a date. Each is now a note, with the setting you probably meant.
- An empty section (`gem_diff:` with every line commented out) stopped the scan with a Ruby error. It now means the defaults; a list where settings belong is explained.
- **The green banner "Nothing really exposed"** was shown above findings that are probably exposed, and on runs that failed. Green now means that nothing exposed was found; probably exposed findings get an amber one, and what a change adds to its base comes first, in red, with a filter.
- "New since last run: 0" on a first run now says that it is the first run.

Added:

- **A comment on the GitLab merge request**, as on GitHub: one, kept up to date, none when the change adds nothing. It needs a token (`EXPOSURE_AUDIT_TOKEN`), since GitLab does not let a job write comments with its own; the README shows how to make one that can do little else. Files written by an earlier `init --ci=gitlab` keep working; run it again with `--force` to get the comment.
- The reason now says that **"your code does not name it" does not mean safe** for Rack, Puma, Rails and other gems that work on every request.
- `init --ci` says what makes a failed check stop the merge.

Run time: the same, within 2 seconds of 0.8.0 on a large app (three runs of each, in turn).

## 0.8.0 (2026-12-23)

Why 0.8.0: new checks and new ways to run it in CI. Nothing is removed; 0.7 configs, options and reports still work. Two things can make a run fail that passed before: a gem update that was not released like the versions before it *and* does something new (high risk; `gem_diff.release_source: false` turns that check off, `gem_diff.allow: ["name 1.2.3"]` accepts one version), and gem updates that 0.7.0 could not read under cron. As fast: two large Rails apps without Brakeman take the same time (132–135 s and 47–48 s; 0.7.0: 139–141 s and 46–48 s). Reviewing 50 changed gems for the first time takes about 2 s more (14 s; 0.7.0: 12 s), and no more after that.

Added:

- **A comment on the pull request** (Action input `comment: true`, off by default): what the change adds, one row per package with its fix. One comment, updated on every push; none when there is nothing to say. A read-only token (a pull request from a fork) is a warning, not a failure.
- **`exposure_audit init --ci`** writes `.github/workflows/exposure-audit.yml`, or `.gitlab/exposure-audit.yml` for GitLab. It never replaces a file you have.
- **A README badge** with the number of really exposed findings: Action input `badge: true` (kept on its own branch, `exposure-audit-badge`), or `--format badge` anywhere.
- **`gem_diff` checks how an update was released**: medium risk when it has no tag in the gem's source repository, or no signature from its public build on rubygems.org, and the versions before it had one. High when both are missing, or together with new network or shell calls, executables, encoded blobs or dependencies. On its own it is only medium because maintainers forget: the latest version of about 2 in 100 well-known gems has no tag. It asks github.com, gitlab.com or codeberg.org for the tag names, without `git` and without an account.
- **`gem_diff.allow` accepts one version of a gem** (`"some_gem 1.2.3"`), whatever was found in it. The summary says so when an update is flagged.
- `--format comment` (`comment.md`) and `--format badge` (`badge.svg`), for any CI.

Fixed:

- **On a machine without `git`, bundler-audit and the check of the Ruby version did not run**: a small Rails 5.2 app showed 30 findings instead of 50. The ruby-advisory-db is now downloaded without `git`.
- **Gem updates could not be reviewed without a language setting** (`LANG`), as under cron, when the gem's metadata had a letter such as "é": "invalid byte sequence in US-ASCII". It was 25 of 323 updates tried.
- "Checked with the database as last downloaded" was said even when there was none.
- **"npm audit did not run" was reported for apps it has nothing to read in**: with only yarn, pnpm or bun lockfiles, with one of these beside a clean `package-lock.json`, or with no JavaScript packages and no `npm`. A scan that found "0 advisories" is now listed as checked, not as "nothing to check".

Changed:

- The Action's output `new` counts every new finding when `comment` is on, not only those at or above `fail-on`.

## 0.7.0 (2026-12-23)

Why 0.7.0: new ways to run it (a GitHub Action, a Docker image), new options, and corrected answers, so a scan can list Ruby and Node.js findings that 0.6.0 missed, and a run with `fail_on` can fail on them. Nothing is removed; 0.6 configs, options and reports still work. To accept a finding, add its id under `ignore` in `.exposure_audit.yml`. About as fast: on two large Rails apps, without Brakeman and with the day's answers cached, 41–46 s and 37 s (0.6.0: 40 s and 37 s).

Added:

- **GitHub Action** (`uses: vikashagarwal/exposure_audit@v0.7.0`): a job summary, the findings marked on the files, a SARIF file, and on pull requests a comparison with the base commit. No Ruby setup needed.
- **Docker image** (`ghcr.io/vikashagarwal/exposure_audit`, amd64 and arm64), without Brakeman because of its license; the README shows how to add it.
- **`--new-only`** (`fail_on_new_only`): with `--fail-on`, only findings that the `--base` ref does not have fail the run or, without `--base`, those that were not there on the last run. With nothing to compare with, the run stops with status 2.
- **Fix first says how**: the command for Bundler, npm, yarn, pnpm, bun, uv, Poetry or Pipenv, or the line to change, and what holds the package back when the Gemfile or another package does not allow the fixed version. In JSON, `how` in each `fix_first` row.
- **End of life of Rails, Django and Python versions**, and a summary line for everything whose support has ended or ends within 90 days. CVEs for an exact Python version (NVD).
- `--format summary`: one short Markdown page (`summary.md`) for a CI job or pull request.
- A [live demo report](https://vikashagarwal.github.io/exposure_audit/demo/) of a made-up app (`script/demo_report.rb`).

Fixed:

- **Ruby and Node.js versions with known vulnerabilities showed 0 CVEs**, because NVD leaves many newer CVEs without the affected versions: Ruby 3.3.5 now shows 14 and Node.js 22.1.0 shows 52. Node.js's own list and the ruby-advisory-db are read as well as NVD.
- **"No fixed version yet" for packages that had one**, when only bundler-audit or npm audit listed the fix, or when OSV.dev had the advisory without its fix.
- **A second scan read the first one's report as part of the app** when the report folder was not in `.gitignore`, and could raise "Installed only, safe" to "Probably exposed".
- A project that is not a Rails app got a "Not checked: brakeman" warning on every run. It now says there is nothing to check.
- On a phone or a narrow window, wide tables stretched the whole HTML report. They now scroll on their own.
- `scans.npm: false` still read `bun.lock`.
- A second `--skip` replaced the first; now they add up.
- For a Ruby or Node.js line that has ended, Fix first says to move to a supported version, not only to the line's last patch.

## 0.6.0 (2026-12-22)

Why 0.6.0: it corrects answers that were wrong, so a scan can list findings that 0.5.0 missed, and a run with `fail_on` can fail on them. Nothing is removed; 0.5 configs, options and reports still work. To accept a finding, add its id under `ignore` in `.exposure_audit.yml`; to leave workflows out, set `scans.github_actions: false`. About as fast: on two large Rails apps, 47 s and 36 s with the day's answers cached (0.5.0: 44 s and 36 s).

Fixed:

- **Vulnerable GitHub Actions were reported as clean.** OSV.dev's lookup by version answers nothing for an advisory that gives only version ranges, which is most of them (such as CVE-2025-30066 in `tj-actions/changed-files`), and its names are case-sensitive. OSV.dev's whole list for GitHub Actions (about 125 KB, cached for a day) is now downloaded and the ranges are compared on your machine. The names of your actions are no longer sent to OSV.dev. If the list cannot be fetched, "What was checked" says the scan did not run.
- **Actions pinned to a commit were skipped without a word.** The version in the comment beside the commit (`@<commit> # v1.2.3`) is now checked. Actions with no exact version (a commit without one, or a moving tag such as `v4`) are counted in a note and listed under Sources read.
- **Python packages imported under another name** (`import yaml` for pyyaml, `from PIL import Image` for pillow, `from bs4 import ...` for beautifulsoup4) were "not imported directly". The import name now comes from a built-in list, or from `.venv`, `venv` or `env` in the project. `import os, yaml` and `from google.cloud import storage` are recognised too.
- **Python verdicts were lowered by a search of JavaScript files.** The function an advisory names is now looked for in the `.py` files that import the package, including under an alias (`import yaml as y`). Python's own names (`str.format`) no longer lower a verdict.
- **Advisories with only a CVSS 4.0 score** had no score, and showed as UNRATED when they had no rating either. They now get the CVSS 4.0 score and its severity.

Added:

- When a new gem is flagged for its name or downloads, the summary and the reports say how to accept it once checked (`gem_diff.allow` in `.exposure_audit.yml`).
- README: an example of `gem_diff.allow`, and what it does for a gem that is not on rubygems.org; a table of how each way of writing a GitHub Action is checked.

Changed:

- In the report, the Sources read column "Not pinned (not checked)" is now "Not checked (no exact version)".

## 0.5.0 (2026-12-22)

Why 0.5.0: the gem update review also checks the *names* of new gems, and a made-up or lookalike name makes a run fail. Nothing is removed; 0.4 configs, options and reports still work. To turn the name checks off for a gem, add it to `gem_diff.allow`; to only report, set `gem_diff.fail_on: none`. No slower: with an empty cache, on a busy machine, reviewing 13 changed gems took 14 s (0.4.0: 15 s) and 135 changed gems 33 s (0.4.0: 39 s), with the same findings.

Added:

- `gem_diff` checks gems that are new to the project by name, downloads and age. High risk: not on rubygems.org (a name an AI assistant made up, a typo, or a removed gem), a version that is not there (yanked), a name one letter or one separator away from one of the 2,000 most downloaded gems with under 100,000 downloads of its own, or under `gem_diff.min_downloads` (1000) downloads and first published less than 30 days ago. Medium: under `min_downloads` downloads, a name one letter away from a gem the project already uses, or a gem that is not on rubygems.org when the project also uses another gem server. One more rubygems.org request per new gem.
- Gems added to the `Gemfile` since the base ref and not locked yet are reviewed too, at their latest version, so a wrong name is caught before `bundle install`. In JSON they have `pending: true`; every new gem has `downloads`.
- Settings: `gem_diff.min_downloads`, `gem_diff.allow` (names you have checked) and `gem_diff.mirrors` (hosts of your own rubygems.org mirrors).
- `script/update_popular_gems.rb` refreshes the shipped list of names (`lib/exposure_audit/popular_gems.txt`).

Changed:

- When more than `gem_diff.max_gems` gems changed, new gems are reviewed first.
- A version that is not on rubygems.org is a high risk instead of "could not be reviewed".

Fixed:

- Gems locked to a private gem server were looked up on rubygems.org by name. They are now left out, with a note that names the server.
- `--only gem_diff` (or `--skip gems`) read no `Gemfile.lock` and reported "0 changed gems".
- Adding exposure_audit itself to a project was flagged as high risk, because the patterns it searches for matched its own source.
- Ruby warnings with long backtraces on older Rubies (seen on 2.6) when several threads read their first `.gem` file at once.

Docs:

- SECURITY.md named 0.1.x as the supported version; it now says the latest release.
- README: "New gems: made-up, mistyped and lookalike names", and the settings, limits and privacy rows that go with it.
- README: a "Third-party licenses" section. exposure_audit is MIT; Brakeman (Brakeman Public Use License: commercial uses need a license) and bundler-audit (GPL-3.0-or-later) keep their own licenses, and how to leave Brakeman out.
- README: "No AI needed": exposure_audit uses no AI model, account or API key and contacts no AI service.

## 0.4.0 (2026-12-21)

Why 0.4.0: a new scan (`gem_diff`, on by default) can make a run fail when a gem update looks high risk, the reports gain sections, and the SBOM and VEX gain fields. Nothing is removed; 0.3 configs, options and reports still work. To keep 0.3's exit status, set `gem_diff.fail_on: none` or `--skip gem_diff`. No slower: on a large Rails app a scan with an SBOM and VEX took 38–40 s, against 39–47 s on 0.3.1, with the same findings; `gem_diff` costs nothing when no gem changed. With an empty cache, reviewing 13 changed gems (17 MB of `.gem` files) took the scan from 65 s to 76 s, and on an app with a 1.7 GB repository and 135 changed gems the scan went from 311 s to 71 s, thanks to the pip fix below.

Added:

- `gem_diff` scan: reviews every gem added or updated in `Gemfile.lock` since a git ref (`--base REF`, or `HEAD` when the working tree is scanned) before it is installed. The old and new `.gem` files are downloaded from rubygems.org and read as data (never installed or run; cached for good). High risk: a native extension or RubyGems plugin appears, decode-and-eval code, new references to credential files or tokens, or to AI coding-agent config files. Medium: new network or shell calls, reading every environment variable, long encoded blobs, new executables or runtime dependencies, the source or homepage moving to another owner, a release after 2+ years of silence, a new gem first published less than 30 days ago. Low: a release under 3 days old, a major version jump. A high-risk update exits with status 1 (`gem_diff.fail_on`). Shown in the summary, a red banner, a "Gem updates to review" section in HTML and Markdown, and `gem_updates` in JSON.
- **Fix first**: one row per vulnerable package, in the order to fix them, with the action (the lowest version that fixes every advisory on it, remove a malicious package, or no fix yet), where it sits, how it is pulled in, and severity, exploit activity and exposure as separate columns with the evidence. In HTML, Markdown, JSON (`fix_first`) and the top three in the command-line summary.
- **What was checked**: every scan with its status (checked, nothing to check, turned off, did not run). A scan that did not run gets an amber banner, a "Not checked" line in the summary and in Markdown, and `coverage` in JSON, so a report with no findings is not mistaken for a full check.
- Clickable banners: the known-exploited, malicious and really-exposed banners link to the finding when there is one (and name it), and open the findings filtered to them when there are several. Findings have anchors (`#f-CVE-…`).
- SBOM: each package's checksum from its lockfile (`hashes`: Gemfile.lock `CHECKSUMS`, and the `integrity` of package-lock v1–v3, yarn v1, pnpm and bun) and the dependency graph (`dependencies`: the project's direct packages, and which package pulls in which).
- VEX: up to three evidence lines per finding (in `detail` and as `exposure_audit:evidence` properties), and the justification for each kind of "not affected": `requires_environment` for development, test and build tooling, `code_not_reachable` for unused copies and tooling scripts. "Needs review" findings stay `in_triage` with no justification, as CycloneDX allows one only for `not_affected`.

Docs:

- README: a quick start (install, run, read the result), "What it does not check", a short compatibility table, "How it works", reviewing gem updates, Fix first and What was checked. The CI example passes `--base` on pull requests.
- New `docs/architecture.md` (the steps from files to reports, the file behind each, adding a scan) and `docs/compatibility.md` (the Rails, Node.js, Ruby and OS details moved out of the README). Both ship in the gem.

Fixed:

- Reading a file that a git ref does not have no longer prints git's "fatal: path … does not exist" message.
- `--ref` scans no longer export the whole commit to resolve unpinned Python requirements: only the requirements files (and the files they include with `-r` / `-c`) are exported. On a 1.7 GB repository this took minutes and held the archive in memory.
- A scan could stop with "Digest::Base cannot be directly inherited" when several lookup threads started at once (a Ruby race in loading `Digest::SHA256`); it is now loaded up front.

## 0.3.1 (2026-12-20)

Gem page and docs only; the scanner is the same as 0.3.0, so results do not change.

- The gem's summary and description (shown on rubygems.org) now cover everything it checks: known-exploited and malicious packages, server and base OS images, GitHub Actions, built bundles, and the SARIF, CycloneDX SBOM and VEX formats.
- The README packaged in the gem describes the 0.3.0 changes (a "New in 0.3.0" section, the HTML report's filters and Light / Dark theme, the verdict fixes).
- Documentation link added to the gem's metadata.

## 0.3.0 (2026-12-20)

Why 0.3.0: this release adds scans (`exploits`, `services`) and report formats (`cyclonedx`, `vex`) that are on by default or new, and changes some verdicts (below), so the same project can show different results than on 0.2.0. Nothing is removed; 0.2.x configs, options and reports still work. To keep 0.2.0's results, pin `exposure_audit "~> 0.2.0"`, or turn the new scans off with `--skip exploits,services`. No slower: on a large Rails app (52,000 files) a scan took 41 s, against 55 s on 0.2.0, because fewer of the searches for an advisory's code are needed.

Added:

- `exploits` scan: findings whose CVE is on CISA's Known Exploited Vulnerabilities (KEV) list are marked KNOWN EXPLOITED and sorted first within their verdict, and every CVE gets its FIRST EPSS score (chance of exploitation in the next 30 days). Shown in the summary, every report and SARIF tags. Only CVE ids are sent (to api.first.org); the KEV catalog is downloaded whole. Both are cached for a day.
- Malicious packages: OSV.dev `MAL-` advisories (the OpenSSF malicious-packages database) are reported as critical and Really exposed, dev dependencies included, with what to do (remove it, rotate the secrets of every machine that installed it).
- `services` scan: database, cache, search and web server images (PostgreSQL, MySQL, MariaDB, Redis, Elasticsearch, MongoDB, Memcached, RabbitMQ, nginx) and base OS images (Debian, Ubuntu, Alpine, also from tags like `ruby:3.3-slim-bookworm`) in Dockerfiles and compose files, checked against endoflife.date, and against NVD when the exact version is pinned. Verdict: Needs review (production may run a managed service instead).
- `--format cyclonedx` writes a CycloneDX 1.5 SBOM (`sbom.cdx.json`) of every package, runtime, service and base image, with package URLs.
- HTML report: a status banner that says what to fix first (malicious, known exploited, really exposed), a sticky section menu, a severity bar, one-click filters and search over the findings, a severity stripe on each finding, a Light / Dark theme switch (light by default; the choice is remembered in the browser), and a print layout. The same data as before.
- `--format vex` writes a CycloneDX 1.5 VEX (`vex.cdx.json`) with each finding's verdict as its analysis state (`exploitable`, `in_triage`, `not_affected`), linked to the SBOM of the same run.

More accurate verdicts:

- An app in a subfolder of the repository (`src/`, `web/`, `backend/`) gets the same verdicts as one at the root: its own code is searched next to its `Gemfile.lock`, and its `lib/`, `script/` and `bin/` count as server-side code.
- A line that is only a comment no longer counts as calling the code an advisory names, and neither do common words (`public_send`, `Authorization`) when the advisory also names the library's own code.
- A longer namespace no longer counts as the one an advisory names (`Signet::OAuth2::Client` is not `OAuth2::Client`).

Clearer exposure reasons:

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
