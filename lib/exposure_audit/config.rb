# frozen_string_literal: true

require "yaml"
require "date"

module ExposureAudit
  # Settings from .exposure_audit.yml in the project root (or --config FILE), with defaults for
  # everything left out. `exposure_audit init` writes a commented copy of TEMPLATE.
  class Config
    FILE_NAME = ".exposure_audit.yml"

    SCANS = %w[gems npm python vendored_gems vendored_js bundled_js assets github_actions runtimes services gem_diff
               npm_diff bundler_audit npm_audit exploits exposure brakeman].freeze
    UPDATE_RISKS = %w[none low medium high].freeze
    FORMATS = %w[html md json sarif cyclonedx vex summary comment badge].freeze
    SEVERITIES = %w[none low moderate high critical].freeze

    TEMPLATE = <<~YAML
      # exposure_audit settings. Every key is optional; what is left out uses the default shown.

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
    YAML

    DEFAULTS = {
      "scans" => SCANS.map { |s| [s, true] }.to_h,
      "bundler_audit" => { "update" => true, "ignore" => [] },
      "gem_diff" => { "base" => nil, "fail_on" => "high", "max_gems" => 50, "min_downloads" => 1000,
                      "allow" => [], "release_source" => true, "mirrors" => [] },
      "npm_diff" => { "fail_on" => "high", "max_packages" => 300, "allow" => [], "mirrors" => [] },
      "npm_audit" => { "omit_dev" => false, "timeout_minutes" => 5 },
      "brakeman" => { "timeout_minutes" => 60, "json_file" => nil, "extra_args" => [] },
      "runtimes" => { "ruby" => nil, "node" => nil, "python" => nil },
      "paths" => { "exclude" => [] },
      "ignore" => [],
      "report" => { "formats" => %w[html md json], "output" => "exposure-audit-report", "full_package_list" => true,
                    "recent_days" => 30, "history" => true },
      "python" => { "resolve" => true, "timeout_minutes" => 5 },
      "fail_on" => "none",
      "fail_on_new_only" => false,
      "schedule" => { "enabled" => false, "cron" => "0 8,18 * * *", "log" => "log/exposure_audit.log", "args" => [] }
    }.freeze

    # warnings: settings in the file that do nothing, in words. A misspelt key must not look like one that works.
    attr_reader :data, :path, :warnings

    def self.load(root, path = nil)
      file = path || File.join(root, FILE_NAME)
      raise Error, "no such settings file: #{path}" if path && !File.file?(path)

      raw = File.exist?(file) ? Compat.yaml_load(File.read(file, encoding: "UTF-8"), [Date]) || {} : {}
      raise Error, "#{file}: expected a mapping at the top" unless raw.is_a?(Hash)

      new(raw, File.exist?(file) ? file : nil)
    rescue Psych::SyntaxError => e
      raise Error, "#{file}: #{e.message}"
    end

    def initialize(raw = {}, path = nil)
      @path = path
      raw = sections(raw)
      @data = deep_merge(Marshal.load(Marshal.dump(DEFAULTS)), raw)
      validate!
      @warnings = unknown_keys(raw) + unread_ignores
    end

    def scan?(name)
      @data["scans"][name.to_s] ? true : false
    end

    def disable(name)
      raise Error, "unknown scan: #{name} (#{SCANS.join(', ')})" unless SCANS.include?(name.to_s)

      @data["scans"][name.to_s] = false
    end

    def enable(name)
      raise Error, "unknown scan: #{name} (#{SCANS.join(', ')})" unless SCANS.include?(name.to_s)

      @data["scans"][name.to_s] = true
    end

    def [](key)
      @data[key.to_s]
    end

    # A string setting, or nil when blank.
    def dig_s(*keys)
      v = @data.dig(*keys.map(&:to_s))
      v.nil? || v.to_s.strip.empty? ? nil : v.to_s
    end

    def fail_on
      @data["fail_on"].to_s.downcase
    end

    # { "CVE-…" => reason } for ignore entries still in force today.
    def ignores(today = Date.today)
      ignore_entries.each_with_object({}) do |e, out|
        next unless e.is_a?(Hash) && e["id"]

        until_date = e["until"].is_a?(Date) ? e["until"] : (Date.parse(e["until"].to_s) rescue nil)
        next if until_date && until_date < today

        out[e["id"].to_s] = [e["reason"], until_date && "until #{until_date}"].compact.join(" — ")
      end
    end

    def excluded?(path)
      # "dir/**" means everything under dir; other patterns are globs ("**/fixtures/*.lock").
      Array(@data.dig("paths", "exclude")).any? { |g| Source.glob_match?(g, path) }
    end

    private
      def validate!
        unknown = @data["scans"].keys - SCANS
        raise Error, "unknown scan(s) in config: #{unknown.join(', ')} (known: #{SCANS.join(', ')})" if unknown.any?
        raise Error, "fail_on must be one of #{SEVERITIES.join(', ')}" unless SEVERITIES.include?(fail_on)
        %w[gem_diff npm_diff].each do |s|
          raise Error, "#{s}.fail_on must be one of #{UPDATE_RISKS.join(', ')}" unless UPDATE_RISKS.include?(@data[s]["fail_on"].to_s)
        end

        bad = Array(@data.dig("report", "formats")).map(&:to_s) - FORMATS
        raise Error, "unknown report format(s): #{bad.join(', ')} (#{FORMATS.join(', ')})" if bad.any?
      end

      # A section left empty (all its lines commented out) means its defaults.
      def sections(raw)
        raw.each_with_object({}) do |(key, value), out|
          section = DEFAULTS[key.to_s].is_a?(Hash)
          next if section && value.nil?
          raise Error, "#{key} in #{file_name} must hold settings, such as `#{DEFAULTS[key.to_s].keys.first}:`" if section && !value.is_a?(Hash)

          out[key.to_s] = section ? value.map { |k, v| [k.to_s, v] }.to_h : value
        end
      end

      def unknown_keys(raw)
        raw.flat_map do |key, value|
          if !DEFAULTS.key?(key) then [[key, nil]]
          elsif DEFAULTS[key].is_a?(Hash) then (value.keys - known_keys(key)).map { |k| [k, key] }
          else []
          end
        end.map do |key, section|
          meant = suggestion(key, section)
          "#{file_name}: `#{[section, key].compact.join('.')}` is not a setting, so it does nothing#{" (did you mean `#{meant}`?)" if meant}"
        end
      end

      # runtimes takes the servers too (`postgresql: "16.4"`).
      def known_keys(section)
        DEFAULTS[section].keys + (section == "runtimes" ? Runtimes::SERVICES.keys : [])
      end

      # The same name in another section (`exclude` for `paths.exclude`), or one that is a typing mistake away.
      def suggestion(key, section)
        all = DEFAULTS.flat_map { |k, v| [k] + (v.is_a?(Hash) ? known_keys(k).map { |x| "#{k}.#{x}" } : []) }
        near = all.sort_by { |x| x.start_with?("#{section}.") ? 0 : 1 }
        near.find { |x| x.split(".").last == key } || near.find { |x| GemNames.similar?(x.split(".").last, key) }
      end

      def ignore_entries
        @data["ignore"].is_a?(Hash) ? [@data["ignore"]] : Array(@data["ignore"])
      end

      def unread_ignores
        ignore_entries.map do |e|
          if !e.is_a?(Hash) || e["id"].to_s.empty?
            "#{file_name}: an `ignore` entry without `id:` does nothing: #{e.is_a?(Hash) ? e.keys.join(', ') : "write `- id: #{e}`"}"
          elsif e["until"] && !e["until"].is_a?(Date) && (Date.parse(e["until"].to_s) rescue nil).nil?
            "#{file_name}: `until: #{e['until']}` for #{e['id']} is not a date (write 2027-01-31), so #{e['id']} is ignored without an end"
          end
        end.compact
      end

      def file_name
        @path ? File.basename(@path) : FILE_NAME
      end

      def deep_merge(base, over)
        over.each do |k, v|
          base[k.to_s] = base[k.to_s].is_a?(Hash) && v.is_a?(Hash) ? deep_merge(base[k.to_s], v) : v
        end
        base
      end
  end
end
