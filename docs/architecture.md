# How exposure_audit works

One run, `exposure_audit scan`, goes through these steps. `Scanner#run` (`lib/exposure_audit/scanner.rb`)
calls them in order and returns a `Result`, which the reports are written from.

```
 1 Source        project files, or a git ref read without a checkout
       │
 2 Sources       lockfiles, copied JS, bundles, import maps, CDN tags, asset gems, workflows, pins, images
       │
 3 Packages      name · version · ecosystem · where it came from · direct or transitive · dev or runtime
       │
 4 Advisories    OSV.dev, NVD, Ruby's and Node.js's own lists, bundler-audit, npm audit, Brakeman
       │
 5 Findings      one per advisory, merged across scanners and ids (CVE, GHSA, RubySec, npm)
       │
 6 Signals       malicious (OSV MAL-), known exploited (CISA KEV), EPSS
       │
 7 Exposure      does the app use it? verdict + reason + evidence lines
       │
 8 History       new since the last run, fixed since the last run, ignored
       │
 9 Gem updates   gems changed since a base ref, each compared with its previous version; names of new gems
       │
10 Reports       Fix first · What was checked · HTML · Markdown · JSON · SARIF · CycloneDX SBOM · VEX
```

Every step reads files only. Nothing is installed, loaded or run from the project or from a downloaded gem.
Lookups send package names, versions, advisory ids and the public source addresses of updated gems, never code (see Privacy in the [README](../README.md)).

## The steps and their files

| Step | File | What it does |
|---|---|---|
| 1 | `source.rb` | The project: files on disk, or `--ref` read with `git show` / `git ls-tree`. Lists files (skipping `node_modules` and the like), reads them as UTF-8 with LF line endings (bytes that are not UTF-8 become U+FFFD), and runs the searches the exposure check needs (`git grep`, or a Ruby walk outside git). |
| 2–3 | `lockfiles.rb` | Finds and parses every lockfile: `Gemfile.lock` (with `CHECKSUMS`), Rails 2 `config.gem`, vendored Rails and gems, `package-lock.json` v1–v3, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, Python lockfiles, GitHub Actions workflows. Each package records its parents (who pulls it in) and its checksum. |
| 2–3 | `vendored_js.rb` | JavaScript libraries copied into the project, found by their version banner; libraries inside built bundles and source maps. |
| 2–3 | `assets.rb` | What Rails asset pipelines load without a lockfile: import-map pins, CDN `<script>`/`<link>` tags, the library inside asset gems. |
| 2–3 | `runtimes.rb` | Ruby, Node.js and Python pins, the Rails and Django versions in the lockfiles, and server and base OS images in Dockerfiles and compose files; end of life from endoflife.date, CVEs from NVD. |
| 4 | `runtime_advisories.rb` | CVEs of the pinned Ruby and Node.js from the projects' own lists (the ruby-advisory-db that bundler-audit downloads, and Node.js's security-wg), because NVD leaves many newer ones without version data. |
| 4 | `osv.rb` | One OSV.dev batch query for every gem, npm and PyPI package, then each advisory's details (cached for a day). |
| 4 | `github_actions.rb` | GitHub Actions: OSV.dev's whole advisory list for them (one zip, cached for a day), with the version ranges compared here, because OSV.dev's query by version does not answer for most of them. |
| 4 | `advisory_db.rb` | The ruby-advisory-db: updated with git by bundler-audit or, without git, downloaded as one archive into this gem's own cache. Also says which gem a CVE of Ruby is about (`gems_for`). |
| 4 | `tools.rb` | Brakeman, bundler-audit and npm audit, run as separate processes, their output read as findings. |
| 5 | `cvss.rb`, `cvss4.rb` | The score from a CVSS 3.x or 4.0 vector, for advisories that give no rating or one below their score. |
| 5 | `finding.rb` | A finding: ids, severity, CVSS, what it affects and where, fixed versions. `Scanner#merge` joins the same advisory found under different ids or by several scanners. |
| 6 | `exploits.rb` | CISA KEV catalog and FIRST EPSS scores (cached for a day). OSV `MAL-` advisories are marked malicious in `Scanner#mark_malicious`. |
| 7 | `exposure.rb` | The verdict for each finding: Really exposed, Probably exposed, Needs review, Installed only (with why: development/test/build environment, unused copy, tooling script). Looks for `require`/`import` lines, view and layout tags, and the code an advisory names, leaving out names that do not belong to the package (`own_names`) and lines that only mention a class (`only_mentioned?`). `advisory_names.rb` reads the names from the advisory's text and tells which ones it recommends or calls not affected, and with which value a setting turns the flaw on (`settings`). Without any name, `no_names` checks that the app's code names the gem at all. |
| 7 | `jruby.rb` | Is an advisory about a gem's Java build only, and could the app run on JRuby? |
| 7 | `python_modules.rb` | The names Python code imports a PyPI package by (`yaml` for pyyaml). |
| 8 | `history.rb` | `history.json` in the report folder: what was open last time, so the report can say what is new and what was fixed. Ignores from the config are applied right after, in `Scanner#run`. |
| 9 | `gem_diff.rb` | For each gem added or updated since `--base` (default `HEAD`), downloads the old and new `.gem` from rubygems.org, reads them with RubyGems' tar reader, and compares metadata and files for risky changes. Also takes gems just added to the `Gemfile`; gems locked to another gem server are left out (`from_rubygems`). |
| 9 | `npm_diff.rb` | The same for npm packages in every npm, Yarn, pnpm and Bun lockfile: compares what the registry publishes about the old and new version (install scripts, dependencies, signature, who published it), looks up how old an added dependency is, and reports versions that are gone. Downloads no package. Packages locked to git or another registry are left out (`from_npm`). Gives up after three lookups without an answer. |
| 9 | `gem_names.rb` | For gems new to the project: is the name on rubygems.org, is it almost a well-known gem's (`popular_gems.txt`, refreshed with `script/update_popular_gems.rb`) or one of the project's, and has anyone downloaded it. |
| 9 | `release_source.rb` | For each updated gem: does the version have a tag in its source repository (read over HTTPS as `git ls-remote --tags` does, no git needed) and a signature on rubygems.org, when the versions before it had them. |
| 10 | `base_compare.rb` | `--new-only` or `--format comment` with `--base`: scans the base ref for what is needed and marks which findings it already had. |
| 10 | `fix_commands.rb` | The command or the line to change for each Fix first row, and what holds the package back, from the lockfiles alone. |
| 10 | `npm_releases.rb` | Does npm mark a version that Fix first would suggest as deprecated, and which one to take instead. Asked once, after the scan (`cli.rb`), and kept in the result. |
| 10 | `remediation.rb` | **Fix first** (one action per vulnerable package, in priority order) and **What was checked** (every scan's status), and which scans that did not run make a `fail_on` check worthless (`blind_spots`). |
| 10 | `report.rb` | HTML (one self-contained page), Markdown, JSON, SARIF, `packages.csv`, the CI summary, the pull request comment and the badge. |
| 10 | `cyclonedx.rb` | CycloneDX 1.5 SBOM (components, hashes, dependency graph) and VEX (analysis state, justification, evidence). |
| — | `Dockerfile`, `docker/run.rb`, `docker/action.rb`, `docker/github_api.rb`, `action.yml` | The Docker image and the GitHub Action (inputs, base commit, job summary, annotations; the comment and the badge, the only things it writes to GitHub). Not part of the gem. |
| — | `docker/gitlab.rb`, `docker/gitlab_api.rb` | What the GitLab job runs in that image: the scan and, with a token, the comment on the merge request. Not part of the gem. |
| — | `ci_setup.rb` | `init --ci`: the workflow for GitHub and the job for GitLab. |
| — | `cli.rb`, `config.rb` (defaults, and warnings for keys that do nothing), `http.rb`, `schedule.rb`, `railtie.rb` | The command line, `.exposure_audit.yml`, HTTPS with retries and a cache, scheduled runs, the Rails rake task. |

## The order findings are listed in

Ignored last; then malicious; then by verdict (Really exposed first); then known exploited; then new since the
last run; then severity. **Fix first** groups the same order by package and leaves out packages only installed
for development, test or build.

## Adding a scan

1. Add its name to `Config::SCANS` and a commented line to `Config::TEMPLATE` (the README's configuration block
   is a copy of that template).
2. Produce packages (into `manifests`) or findings in `Scanner#run`, guarded by `@config.scan?(:name)`, and set
   `scans["name"]` to a short result (`"3 library versions"`, `"none found"`, or `"failed"`). That string is what
   **What was checked** shows; `"failed"` or `"not run"` makes it a gap with a warning banner.
3. Write the network calls through `Http` (retries, cache, the user agent) and add a row to the Privacy table.
4. Add a test file under `test/` that needs no network: stub `Http.get_json` as `test/signals_test.rb` does.
5. Keep it working on Ruby 2.3: no `then`, `filter_map`, `sum`, `delete_prefix`, `match?` or `to_h` with a block
   (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
