# frozen_string_literal: true

require "time"

module ExposureAudit
  # Reviews the npm packages a lockfile change brings in before they are installed: for every package added or moved
  # to another version since the base, it asks npm's registry for what is published about the old and the new version
  # and lists what hijacked releases have in common. No package is downloaded, unpacked or run.
  #
  #   high    the version is no longer on npm; it starts to run a script during `npm install`; it installs a
  #           dependency from outside npm's registry (git, a URL); it adds a dependency that npm blocked, or that was
  #           first published less than 30 days ago by somebody else; a package new to the project that is as young
  #           and runs an install script
  #   medium  it adds a dependency that young from the same maintainers; it was not signed by the project's public
  #           build, and the version before was (high together with another of these, or when the npm account that
  #           published it never published the package before); a package new to the project that is that young
  #   low     a package new to the project that runs an install script; a flagged version less than 3 days old
  #
  # A dependency in the package's own scope (@babel/core adding @babel/x) is not reported: only the owner of a scope
  # can publish there, and large projects add such helpers all the time.
  #
  # Nothing here is proof of malware, and the package's files are not read: a "high" means look before installing.
  module NpmDiff
    # hosts: where the lockfile says it comes from. failed: the registry did not answer, as opposed to an error that
    # says something about the package.
    Change = Compat.kw_struct(:name, :from, :to, :lockfile, :risk, :signals, :published, :error, :failed, :hosts) do
      def to_h
        { name: name, from: from, to: to, lockfile: lockfile, risk: risk, signals: Array(signals), published: published, error: error }
      end

      def from_text
        from || "new package"
      end
    end

    KINDS = %i[npm yarn pnpm bun].freeze
    REGISTRY = /\Aregistry\.(npmjs\.(org|com)|yarnpkg\.com)\z/.freeze
    INSTALL_SCRIPTS = %w[preinstall install postinstall].freeze
    YOUNG = 30 * 86_400
    FRESH = 3 * 86_400
    TTL = 86_400
    NEW_TTL = 3600 # a version that npm takes down should not look fine for a day
    THREADS = 8
    GIVE_UP = 3 # so many lookups without an answer, and the rest are not tried
    MAX_BYTES = 150 * 1_048_576
    PARSE = Mutex.new # some packages' histories are tens of MB: read one at a time
    NO_ANSWER = [Error, JSON::ParserError, SystemCallError, IOError, Timeout::Error, Zlib::Error].freeze

    # A dependency that is not taken from the registry: git+ssh://..., https://.../x.tgz, github:user/repo, user/repo.
    OUTSIDE = %r{\A(?:git|github|gitlab|bitbucket|gist|https?|ssh)[+:]|\A[\w.-]+/[\w.-]+(?:\#.*)?\z}i.freeze

    module_function

    # Changed packages in every npm, Yarn, pnpm and Bun lockfile, against the same file at `base`, and the names the
    # project had there: [changes, known].
    def changes(source, manifests, base)
      base_src = Source.new(source.root, ref: base)
      locks = manifests.select { |m| KINDS.include?(m.kind) && m.error.nil? }
      before = locks.map { |m| old_packages(source, base_src, m) }
      had = before.flatten(1).map { |p| [[p.name, p.version], true] }.to_h
      out = locks.zip(before).flat_map do |m, old|
        now = m.packages.map { |p| [p.name, p.version] }
        old = old.group_by(&:name)
        m.packages.reject { |p| had[[p.name, p.version]] || p.version !~ FixCommands::SAFE_VERSION || p.version.end_with?("-use.local") }.map do |p|
          versions = (old[p.name] || []).map(&:version)
          Change.new(name: p.name, from: closest(versions, versions.reject { |v| now.include?([p.name, v]) }, p.version),
                     to: p.version, lockfile: m.path, signals: [], hosts: p.hosts)
        end
      end
      [out.uniq { |c| [c.name, c.from, c.to] }, had.keys.map(&:first).uniq]
    end

    # What this lockfile held at the base or, when the project came from another package manager, the one that stood
    # in its folder.
    def old_packages(source, base_src, manifest)
      text = base_src.read(manifest.path)
      return manifest.packages if text && text == source.read(manifest.path)
      return Lockfiles.send("parse_#{manifest.kind}", text, manifest.path, base_src).packages if text

      folder = File.dirname(manifest.path)
      Lockfiles.discover(base_src).select { |kind, path| KINDS.include?(kind) && File.dirname(path) == folder }.flat_map do |kind, path|
        Lockfiles.send("parse_#{kind}", base_src.read(path).to_s, path, base_src).packages
      end
    rescue JSON::ParserError, Psych::Exception, NoMethodError, TypeError => e
      raise Error, "#{manifest.path} at #{base_src.ref} could not be read: #{e.message[0, 120]}"
    end

    # The version this one takes the place of: one that is gone, of the same major version if there is one.
    def closest(versions, gone, to)
      list = gone.empty? ? versions : gone
      same = list.select { |v| NpmReleases.major_of(v) == NpmReleases.major_of(to) }
      (same.empty? ? list : same).max_by { |v| Remediation.version(v) || Gem::Version.new("0") }
    end

    # Splits off what npm's registry cannot know: packages from git, a URL or another registry.
    def from_npm(changes, mirrors)
      ours = mirrors.map { |m| m.to_s.downcase }
      changes.partition { |c| Array(c.hosts).empty? || c.hosts.any? { |h| h =~ REGISTRY || ours.include?(h) } }
    end

    # known: names of the packages the project already had. allow: "name" or "name 1.2.3" that someone has checked.
    def review(changes, log: nil, known: [], allow: [], threads: THREADS)
      opts = { known: known.map { |n| [n, true] }.to_h, scopes: known.map { |n| scope(n) }.compact.uniq, allow: allow.map(&:to_s) }
      failed = Queue.new # counted from several threads
      Compat.parallel_map(changes, threads) do |c|
        begin
          raise Error, "not tried, as the lookups before it failed" if failed.size >= GIVE_UP

          review_one(c, opts)
        rescue *NO_ANSWER => e
          failed << c.name
          c.failed = true
          c.error = "npm's registry did not answer (#{e.message[0, 120]})"
          c.risk = c.signals.empty? ? "unknown" : risk_of(c.signals)
        end
      end
      log&.call("npm updates: #{changes.size} reviewed, #{changes.count { |c| c.risk == 'high' }} high risk")
      changes.sort_by { |c| [GemDiff::RISK_ORDER.fetch(c.risk, 1), c.name, c.to] }
    end

    def review_one(c, opts)
      return unknown(c, "its name is not one npm's registry can have") unless c.name =~ FixCommands::SAFE_NAME

      new = version_data(c.name, c.to, NEW_TTL)
      if new.nil?
        gone(c)
      elsif c.from.nil?
        c.signals = first_look(c, new, opts)
      elsif (old = version_data(c.name, c.from, TTL))
        c.signals = compare(c, old, new, opts)
      else
        return unknown(c, "#{c.from} is not on npm any more, so there is nothing to compare #{c.to} with")
      end
      return if c.error

      when_published(c) if c.signals.any? && c.published.nil?
      c.signals = c.signals.sort_by.with_index { |s, i| [GemDiff::RISK_ORDER[s[:level]], i] }
      c.risk = risk_of(c.signals)
      accept(c) if allowed?(c, opts) && !%w[none low].include?(c.risk)
    end

    # What changed between two versions of a package.
    def compare(c, old, new, opts)
      out = []
      scripts = install_scripts(new)
      out << signal("high", :install_script, "now runs a script during `npm install` (#{show(scripts)}), which #{c.from} did not") if scripts.any? && install_scripts(old).empty?
      before = dependencies(old)
      now = dependencies(new)
      out << outside(now.reject { |name, spec| before[name] =~ OUTSIDE || spec !~ OUTSIDE }, "high", "now installs")
      (now.keys - before.keys).each { |name| out << added(c, name, now[name], new, opts) }
      out << unsigned(c, old, new)
      out = out.compact
      out.each { |s| s[:level] = "high" } if out.size > 1 && out.any? { |s| s[:id] == :unsigned }
      out
    end

    # A dependency the version before did not have.
    def added(c, name, spec, new, opts)
      return nil if spec =~ OUTSIDE || opts[:known][name] || name !~ FixCommands::SAFE_NAME || (scope(name) && scope(name) == scope(c.name))

      past = history(name) or return nil
      return signal("high", :blocked_dependency, "adds the dependency #{name}, which npm removed for security reasons") if past["blocked"]

      first = first_published(past)
      return nil unless first && Time.now - first < YOUNG

      same = (accounts(new) & past["maintainers"]).any?
      signal(same ? "medium" : "high", :young_dependency, "adds the dependency #{name}, first published #{ago(first)} by #{same ? 'the same maintainers' : 'somebody else'}")
    end

    # Signed by the project's public build (npm provenance) before, and not now. A version from before the project
    # signed anything says nothing.
    def unsigned(c, old, new)
      return nil unless signed?(old) && !signed?(new) && newer?(c.to, c.from)

      s = signal("medium", :unsigned, "#{c.to} is not signed by the project's public build, and #{c.from} was")
      account = (new["_npmUser"] || {})["name"]
      others = history(c.name, c.to).to_h["publishers"].to_h.reject { |v, _| v == c.to }.values
      if account && others.any? && !others.include?(account)
        s[:level] = "high"
        s[:text] += "; the npm account that published it (#{account}) never published this package before"
      end
      s
    end

    # A package the project did not have.
    def first_look(c, new, opts)
      out = [outside(dependencies(new).select { |_, spec| spec =~ OUTSIDE }, "medium", "installs")].compact
      past = history(c.name, c.to) || {}
      first = first_published(past)
      scripts = install_scripts(new)
      ours = opts[:scopes].include?(scope(c.name))
      if first && Time.now - first < YOUNG && (scripts.any? || !ours)
        out << signal(scripts.any? && !ours ? "high" : "medium", :new_package,
                      "first published #{ago(first)}#{", and it runs a script during `npm install` (#{show(scripts)})" if scripts.any?}")
      elsif scripts.any?
        out << signal("low", :runs_script, "runs a script during `npm install` (#{show(scripts)})")
      end
      out
    end

    # The registry has no such version: it was there and is gone, or it never was.
    def gone(c)
      past = history(c.name, c.to)
      return unknown(c, "npm's registry does not have #{past ? "version #{c.to} of it" : 'it'}: it may come from a private registry") unless past && past["times"].key?(c.to)

      c.published = past["times"][c.to][0, 10]
      why = past["blocked"] ? "npm blocked the whole package for security reasons" : "npm takes malicious versions down, and authors remove broken ones"
      c.signals = [signal("high", :removed, "version #{c.to} is no longer on npm: #{why}. Do not install it, and check where it is installed already")]
    end

    def unknown(c, text)
      c.error = text
      c.risk = "unknown"
    end

    # The date, for what was flagged; without an answer the review stands as it is.
    def when_published(c)
      time = history(c.name, c.to).to_h["times"].to_h[c.to] or return
      c.published = time[0, 10]
      at = Time.parse(time)
      c.signals += [signal("low", :fresh, "published #{ago(at)}: a malicious release is often taken down within days")] if Time.now - at < FRESH
    rescue *NO_ANSWER, ArgumentError
      nil
    end

    def outside(list, level, verb)
      return nil if list.empty?

      signal(level, :outside_dependency, "#{verb} #{list.size == 1 ? 'a dependency' : 'dependencies'} from outside npm's registry: " \
                                         "#{list.first(3).map { |name, spec| "#{name} (#{spec[0, 100]})" }.join(', ')}")
    end

    def signal(level, id, text)
      { level: level, id: id, text: text, where: [] }
    end

    def allowed?(c, opts)
      opts[:allow].include?("#{c.name} #{c.to}") || (c.from.nil? && opts[:allow].include?(c.name))
    end

    # Someone read this one. What was found stays in the report.
    def accept(c)
      c.risk = "low"
      c.signals = [signal("low", :accepted, "accepted: it is in npm_diff.allow")] + c.signals
    end

    def risk_of(signals)
      GemDiff.risk_of(signals)
    end

    # How to go on when one was flagged, else nil. A version that is gone is not one to accept.
    def hint(changes)
      c = changes.find { |x| x.risk == "high" && Array(x.signals).none? { |s| s[:id] == :removed } }
      c && "Looked at it and it is fine? Add \"#{c.name} #{c.to}\" to npm_diff.allow in .exposure_audit.yml: only that version is accepted."
    end

    # ---------------------------------------------------------------- npm's registry

    # What was published as this version's package.json (a few KB), or nil.
    def version_data(name, version, ttl)
      data = Http.get_json("#{NpmReleases.address(name)}/#{version}", cache_ttl: ttl, tries: 3)
      data.is_a?(Hash) ? data : nil
    end

    # When and by whom each version was published: { "times", "publishers", "maintainers", "blocked" }, or nil when npm
    # has no such package. Only this much of the package's history is kept. version: one it has to know about.
    def history(name, version = nil)
      url = NpmReleases.address(name)
      key = "#{url} npm_diff"
      kept = Http.cached(key, TTL)
      return kept if kept && (version.nil? || kept["times"].key?(version))

      bytes = Http.get_bytes(url, max_bytes: MAX_BYTES) or return nil
      short = PARSE.synchronize { shorten(JSON.parse(bytes.force_encoding(Encoding::UTF_8))) }
      Http.store(Http.cache_file(key), JSON.generate(short))
      short
    end

    def shorten(data)
      versions = data["versions"] || {}
      { "times" => (data["time"] || {}).reject { |k, v| %w[created modified unpublished].include?(k) || !v.is_a?(String) },
        "publishers" => versions.map { |v, d| [v, (d["_npmUser"] || {})["name"]] }.select(&:last).to_h,
        "maintainers" => accounts(data),
        # What npm leaves in place of malware, so that nobody can take the name again.
        "blocked" => data["repository"].to_s.include?("npm/security-holder") || data["description"] == "security holding package" }
    end

    def first_published(past)
      time = past["times"].to_h.values.min
      time && Time.parse(time)
    rescue ArgumentError
      nil
    end

    def accounts(data)
      Array(data["maintainers"]).map { |m| m.is_a?(Hash) ? m["name"] : m.to_s[/\A[^\s<]+/] }.compact
    end

    def install_scripts(data)
      scripts = data["scripts"].is_a?(Hash) ? data["scripts"] : {}
      INSTALL_SCRIPTS.map { |k| [k, scripts[k]] }.reject { |_, v| v.to_s.strip.empty? }
    end

    # { real name => range or address }, with optional ones, as both are installed.
    def dependencies(data)
      %w[dependencies optionalDependencies].flat_map { |k| data[k].is_a?(Hash) ? data[k].to_a : [] }.map do |name, spec|
        spec.to_s =~ /\Anpm:(@?[^@]+)(?:@(.*))?\z/ ? [$1, $2.to_s] : [name, spec.to_s]
      end.to_h
    end

    def signed?(data)
      data["dist"].is_a?(Hash) && data["dist"]["attestations"] ? true : false
    end

    def newer?(a, b)
      a = Remediation.version(a)
      b = Remediation.version(b)
      a && b && a > b ? true : false
    end

    def scope(name)
      name[%r{\A@[^/]+(?=/)}]
    end

    def show(scripts)
      scripts.map { |k, v| "#{k}: #{v.to_s[0, 80]}" }.join(", ")
    end

    def ago(time)
      hours = ((Time.now - time) / 3600).floor
      return "#{[hours, 0].max} hour#{hours == 1 ? '' : 's'} ago" if hours < 48

      "#{hours / 24} days ago"
    end
  end
end
