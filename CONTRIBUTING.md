# Contributing to exposure_audit

Thanks for helping. Bug reports, missed or wrong findings, and pull requests are all welcome.

## Reporting a problem

- **A finding is wrong or missing** (a package is flagged that isn't vulnerable, or a known advisory is not
  reported): open an issue with the package, its version, the lockfile or file it came from, and the advisory
  id you expected.
- **Something crashes or a scan fails**: open an issue with the exposure_audit version (`exposure_audit
  --version`), your Ruby version, your operating system, the command you ran and the error.
- **A security problem in exposure_audit itself**: do not open a public issue. Follow [SECURITY.md](SECURITY.md).

Before you paste a report or a log, remove anything private: project paths, internal package names,
hostnames.

## Setting up

```bash
git clone https://github.com/vikashagarwal/exposure_audit.git
cd exposure_audit
bundle install
bundle exec rake test
```

The tests need no network. On Ruby 2.3 to 2.5 you can run them without Bundler:

```bash
ruby -Ilib -Itest -e 'Dir["test/*_test.rb"].each { |f| require File.expand_path(f) }'
```

To try your change on a real project:

```bash
ruby -Ilib exe/exposure_audit scan path/to/app
```

## Pull requests

- Keep one change per pull request, with a test that fails without it.
- Add a line to `CHANGELOG.md` under the next version for anything a user would notice.
- Match the style of the code around your change: 2-space indent, double-quoted strings, methods under
  `private` indented one more level.
- `docs/demo/index.html` is the public demo report. Rebuild it before a release with
  `ruby script/demo_report.rb OUT`, then copy only `OUT/index.html` over it.
- `lib/exposure_audit/popular_gems.txt` is generated: refresh it with `ruby script/update_popular_gems.rb` before a
  release, do not edit it by hand.
- CI runs every test on Ruby 2.3 to 4.0 on Linux, plus macOS and Windows, and the GitHub Action on a small app. A pull request needs it green.

## Keep it working everywhere

exposure_audit supports Ruby 2.3 to 4.0, Rails 2.3 to 8.1, Node.js 0.10 to 26, and macOS, Linux and
Windows. That rules out a few things:

- **Ruby methods newer than 2.3**: `then`, `to_h` with a block, `casecmp?`, `match?`, `delete_prefix`,
  `sum`, `filter_map`, and `rescue` directly inside a `do` block (wrap it in `begin`). Use the helpers in
  `ExposureAudit::Compat` for `Struct` keyword arguments, `YAML.safe_load` and `ERB.new`.
- **New runtime dependencies**: the gem depends only on Brakeman and bundler-audit. Prefer the standard
  library (no `csv`, which became a separate gem in Ruby 3.4).
- **Shell commands and Unix-only paths**: run commands with an argument list (`Open3.capture2("git",
  ...)`), never a string, and don't assume `/` paths, LF line endings or a `tar` command; Windows has none
  of them.
