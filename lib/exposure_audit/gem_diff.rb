# frozen_string_literal: true

require "stringio"
require "zlib"
require "time"
require "rubygems/package"

module ExposureAudit
  # Reviews the gems a Gemfile.lock change brings in before they are installed: for every gem added or moved
  # to another version since a base (a git ref; HEAD when the working tree is scanned), it downloads the old
  # and the new .gem from rubygems.org, reads them as data (nothing is installed, loaded or run) and lists
  # what changed that malicious releases use:
  #
  #   high    a native extension or a RubyGems plugin appears (code that runs at `gem install` / on every
  #           `gem` command); code that decodes text and evals it; new references to credential files and
  #           tokens, or to AI coding-agent config files (.claude/, .cursor/, mcp.json, ...)
  #   medium  new network or shell calls where the old version had none; long encoded blobs; new executables;
  #           new runtime dependencies; the source/homepage moved; a release after 2+ years of silence; a gem
  #           first published less than 30 days ago
  #   low     a release less than 3 days old; a major version jump
  #
  # Nothing here is proof of malware: a "high" means read the diff before installing.
  module GemDiff
    Change = Compat.kw_struct(:name, :from, :to, :lockfile, :risk, :signals, :published, :error) do
      def to_h
        { name: name, from: from, to: to, lockfile: lockfile, risk: risk, signals: Array(signals), published: published, error: error }
      end
    end

    RISK_ORDER = { "high" => 0, "medium" => 1, "low" => 2, "none" => 3 }.freeze
    API = "https://rubygems.org/api/v1/versions/%s.json"
    DOWNLOAD = "https://rubygems.org/downloads/%s-%s.gem"
    MAX_BYTES = 25 * 1_048_576
    TEXT = /\.(rb|rake|gemspec|c|cc|cpp|h|java|js|sh|py|ru)\z|(\A|\/)(Rakefile|Gemfile|extconf\.rb)\z|\Abin\/|\Aexe\//.freeze

    # [level, id, what it means, pattern, mode, hints]. Counted in the old and the new version; reported when
    # the new one has more (for :none_before, only when the old one had none at all). Hints keep it fast on gems
    # with tens of MB of source: a file containing none of those strings is skipped, and :long skips lines too
    # short to hold a match.
    PATTERNS = [
      ["high", :decode_eval, "decodes text and evals it",
       /\b(eval|instance_eval|class_eval|module_eval)\b.*(Base64|decode64|unpack1?\(\s*["']m|Zlib::Inflate|\.pack\(\s*["']H|\.reverse\b)|(Base64|decode64|unpack1?\(\s*["']m|Zlib::Inflate).*\b(eval|instance_eval|class_eval|module_eval)\b/,
       nil, %w[eval]],
      ["high", :credentials, "reads credential files or tokens",
       %r{\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.gem/credentials|\.npmrc|\.netrc|\.docker/config\.json|\.kube/config|\.git-credentials|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|GEM_HOST_API_KEY|RUBYGEMS_API_KEY|NPM_TOKEN},
       nil, %w[.ssh/ id_rsa id_ed25519 .aws/ .gem/ .npmrc .netrc .docker/ .kube/ .git-credentials _TOKEN _KEY]],
      ["high", :agent_config, "touches AI coding-agent config files",
       %r{\.claude/|CLAUDE\.md|\.cursor/|\.cursorrules|\.windsurf|copilot-instructions|\.github/copilot|mcp\.json|\.vscode/settings\.json|\.codex/|AGENTS\.md|\.gemini/},
       nil, %w[.claude/ CLAUDE.md .cursor .windsurf copilot mcp.json .vscode/ .codex/ AGENTS.md .gemini/]],
      ["medium", :network, "makes network calls",
       /\b(Net::HTTP|TCPSocket|UDPSocket|Socket\.tcp|URI\.open|OpenURI|open-uri|HTTParty|Faraday\.new|RestClient|Excon\.|HTTPClient\.new|Resolv::DNS)\b|\b(curl|wget)\s+-/, :none_before,
       %w[Net::HTTP Socket URI.open OpenURI open-uri HTTParty Faraday RestClient Excon HTTPClient Resolv curl wget]],
      ["medium", :shell, "runs shell commands",
       /(?<![.:\w])(?<!def )(system|exec|spawn)\s*\(|\b(Kernel|Process)\.(system|exec|spawn)\b|\bOpen3\.|\bIO\.popen\b|%x[{(\[]|`[^`\n]*\#\{/,
       :none_before, %w[system exec spawn Open3 popen %x `]],
      ["medium", :env_dump, "reads every environment variable",
       /\bENV\.(to_h|to_a|each|keys|inspect|map|select)\b/, nil, %w[ENV.]],
      ["medium", :blob, "carries a long encoded blob",
       %r{[A-Za-z0-9+/]{400,}={0,2}|(\\x[0-9a-fA-F]{2}){100,}}, nil, :long]
    ].freeze

    module_function

    # Changed gems in every Gemfile.lock the scan read, against the same file at `base`.
    def changes(source, manifests, base)
      base_src = Source.new(source.root, ref: base)
      out = []
      manifests.select { |m| m.kind == :gemfile_lock }.each do |m|
        text = base_src.read(m.path)
        old = {}
        if text
          Lockfiles.parse_gemfile_lock(text, m.path, base_src).packages.each { |p| old[p.name] = p.version }
        end
        m.packages.each do |p|
          next if p.note # git and path gems are not on rubygems.org
          next if old[p.name] == p.version

          out << Change.new(name: p.name, from: old[p.name], to: p.version, lockfile: m.path, signals: [])
        end
      end
      out.uniq { |c| [c.name, c.from, c.to] }
    end

    def review(changes, log: nil, threads: 4)
      queue = Queue.new
      changes.each { |c| queue << c }
      Array.new([threads, changes.size].min) do
        Thread.new do
          loop do
            c = begin
              queue.pop(true)
            rescue ThreadError
              break
            end
            begin
              review_one(c)
            rescue Error, Zlib::Error, Gem::Package::Error, Psych::Exception, ArgumentError => e
              c.error = e.message
              c.risk = "unknown"
            end
          end
        end
      end.each(&:join)
      log&.call("Gem updates: #{changes.size} reviewed, #{changes.count { |c| c.risk == 'high' }} high risk")
      changes.sort_by { |c| [RISK_ORDER.fetch(c.risk, 1), c.name] }
    end

    def review_one(c)
      versions = Http.get_json(format(API, c.name), cache_ttl: 3600) || []
      new_info = versions.find { |v| v["number"] == c.to && v["platform"].to_s == "ruby" } || versions.find { |v| v["number"] == c.to }
      c.published = new_info && new_info["created_at"].to_s[0, 10]
      new_gem = read_gem(fetch(c.name, c.to))
      old_gem = c.from ? read_gem(fetch(c.name, c.from)) : nil
      c.signals = signals(old_gem, new_gem, versions, c)
      c.risk = c.signals.map { |s| s[:level] }.min_by { |l| RISK_ORDER[l] } || "none"
    end

    # .gem files never change once pushed, so they are kept in the cache for good.
    def fetch(name, version)
      dir = File.join(Http::CACHE_DIR, "gems")
      file = File.join(dir, "#{name}-#{version}.gem".gsub(/[^A-Za-z0-9._-]/, "_"))
      return File.binread(file) if File.exist?(file)

      bytes = Http.get_bytes(format(DOWNLOAD, name, version), max_bytes: MAX_BYTES)
      raise Error, "#{name} #{version} is not on rubygems.org" unless bytes

      FileUtils.mkdir_p(dir)
      File.binwrite(file, bytes)
      bytes
    end

    # { spec: Gem::Specification, files: { path => text } } from .gem bytes, without installing anything.
    def read_gem(bytes)
      spec = nil
      files = {}
      Gem::Package::TarReader.new(StringIO.new(bytes)).each do |entry|
        case entry.full_name
        when "metadata.gz"
          spec = Gem::Specification.from_yaml(Zlib::GzipReader.new(StringIO.new(entry.read)).read)
        when "data.tar.gz"
          Gem::Package::TarReader.new(Zlib::GzipReader.new(StringIO.new(entry.read))).each do |f|
            next unless f.file?

            path = f.full_name
            data = f.read.to_s
            files[path] = Source.text(data) if path =~ TEXT && data.bytesize < 2_000_000 && !data.include?("\0".b)
          end
        end
      end
      raise Error, "no gem metadata in the .gem file" unless spec

      { spec: spec, files: files }
    end

    def signals(old, new, versions, c)
      out = []
      spec = new[:spec]
      old_spec = old && old[:spec]
      add = ->(level, id, text, where = []) { out << { level: level, id: id, text: text, where: where.first(3) } }

      if Array(spec.extensions).any? && (old_spec.nil? || Array(old_spec.extensions).empty?)
        level = old_spec ? "high" : "medium"
        add.call(level, :extension, "builds a native extension (#{Array(spec.extensions).first(2).join(', ')}): its code runs during `gem install`", Array(spec.extensions))
      end
      plugin = new[:files].keys.grep(%r{(\A|/)rubygems_plugin\.rb\z})
      if plugin.any? && (old.nil? || old[:files].keys.grep(%r{(\A|/)rubygems_plugin\.rb\z}).empty?)
        add.call(old ? "high" : "medium", :plugin, "adds a RubyGems plugin: its code runs on every `gem` command", plugin)
      end

      PATTERNS.each do |level, id, text, regex, mode, hints|
        now = hits(new[:files], regex, hints)
        before = old ? hits(old[:files], regex, hints) : []
        next if now.empty?
        next if old.nil? && level != "high" # a new gem: only the strongest signals, not every HTTP client
        next if mode == :none_before && before.any?
        next unless now.size > before.size

        old_lines = before.map(&:last)
        fresh = now.reject { |_, _, line| old_lines.include?(line) }
        add.call(level, id, "#{old ? 'now ' : ''}#{text}", fresh.map { |f, n, _| "#{f}:#{n}" })
      end

      if old_spec
        added_bins = Array(spec.executables) - Array(old_spec.executables)
        add.call("medium", :executables, "adds executables: #{added_bins.first(4).join(', ')}", added_bins) if added_bins.any?
        deps = spec.runtime_dependencies.map(&:name) - old_spec.runtime_dependencies.map(&:name)
        add.call("medium", :dependencies, "adds runtime dependencies: #{deps.first(5).join(', ')}", deps) if deps.any?
        a = source_of(old_spec)
        b = source_of(spec)
        add.call("medium", :source_moved, "its source or homepage moved from #{a} to #{b}") if a && b && a != b
        if major(c.to) && major(c.from) && major(c.to) > major(c.from)
          add.call("low", :major, "major version jump (#{c.from} to #{c.to}): check its upgrade notes")
        end
      end

      released = versions.map { |v| [v["number"], (Time.parse(v["created_at"].to_s) rescue nil)] }.select(&:last)
      new_time = released.find { |n, _| n == c.to }
      new_time &&= new_time.last
      if new_time
        earlier = released.map(&:last).select { |t| t < new_time - 60 }
        if earlier.any? && (new_time - earlier.max) > 730 * 86_400
          add.call("medium", :dormant, "released after #{((new_time - earlier.max) / 86_400 / 365).floor} years without a release")
        end
        first = released.map(&:last).min
        add.call("medium", :new_gem, "the gem was first published #{((Time.now - first) / 86_400).floor} days ago") if !old && first && Time.now - first < 30 * 86_400
        add.call("low", :fresh, "published #{((Time.now - new_time) / 3600).floor} hours ago: a malicious release is often yanked within days") if Time.now - new_time < 3 * 86_400
      end
      out.sort_by { |s| RISK_ORDER[s[:level]] }
    end

    # A line that is only a comment (Ruby, C, shell, JS): it never runs, so it is not counted.
    COMMENT = %r{\A\s*(#(?!\{)|//|/\*|\*)}.freeze

    # [file, line number, line] for each code line that matches.
    def hits(files, regex, hints = nil)
      out = []
      files.each do |path, text|
        next if hints.is_a?(Array) && hints.none? { |h| text.include?(h) }

        text.each_line.with_index(1) do |line, n|
          next if hints == :long ? line.size < 400 : hints && hints.none? { |h| line.include?(h) }

          out << [path, n, line.strip[0, 300]] if line =~ regex && line !~ COMMENT
        end
      end
      out
    end

    def source_of(spec)
      meta = spec.respond_to?(:metadata) ? spec.metadata || {} : {}
      url = meta["source_code_uri"] || spec.homepage
      return nil if url.to_s.empty?

      url.to_s.sub(%r{\Ahttps?://(www\.)?}, "").split("/").first(3).join("/").downcase
    end

    def major(version)
      version.to_s[/\A\d+/] && version.to_s[/\A\d+/].to_i
    end
  end
end
