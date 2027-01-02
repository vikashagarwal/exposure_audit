# frozen_string_literal: true

require "time"
require "pathname"

module ExposureAudit
  # Runs every enabled scan over one project and returns a Result.
  class Scanner
    Result = Compat.kw_struct(:project, :source_label, :started_at, :finished_at, :config_path, :scans, :manifests,
                              :packages, :findings, :runtimes, :notes, :history, :gem_changes, :npm_changes, :compared, :npm_releases) do
      def open_findings
        findings.reject(&:ignored)
      end

      def counts
        f = open_findings
        {
          total: f.size,
          by_severity: SEVERITY_ORDER.keys.map { |s| [s, f.count { |x| x.severity == s }] }.to_h,
          by_exposure: EXPOSURE_ORDER.keys.map { |e| [e, f.count { |x| x.exposure && x.exposure[:verdict] == e }] }.to_h,
          by_kind: %i[package runtime code].map { |k| [k, f.count { |x| x.kind == k }] }.to_h,
          ignored: findings.count(&:ignored),
          known_exploited: f.count(&:kev),
          malicious: f.count(&:malicious?),
          packages: packages.size
        }
      end
    end

    def initialize(root, config, ref: nil, log: nil)
      @source = Source.new(root, ref: ref)
      @source.exclude = Array((config["paths"] || {})["exclude"]) + own_report(config)
      @config = config
      @log = log || ->(_msg) { }
    end

    def run
      started = Time.now
      notes = @config.warnings.dup # first, as the terminal shows only the first few
      scans = {}
      @log.call("Project: #{@source.root} — #{@source.label}")

      manifests = Lockfiles.read_all(@source).reject { |m| @config.excluded?(m.path) }
      manifests.each { |m| notes << "#{m.path}: #{m.error}" if m.error }
      gem_locks = manifests.select { |m| m.kind == :gemfile_lock } # gem_diff reads them even when the gems scan is off
      npm_locks = manifests.select { |m| NpmDiff::KINDS.include?(m.kind) }
      manifests = manifests.select { |m| wanted_manifest?(m) }
      if @config.scan?(:python) && @config["python"]["resolve"]
        added, note = Tools.python_resolve(@source, manifests, @config, log: @log)
        notes << note if note
        scans["pip_resolve"] = "#{added} packages" if added.positive?
      end
      packages = manifests.flat_map(&:packages)
      @log.call("Read #{manifests.size} lockfiles/manifests: #{packages.size} packages")

      js = []
      if @config.scan?(:vendored_js)
        js = VendoredJs.find(@source, @config)
        @log.call("Vendored JavaScript: #{js.size} library versions")
        manifests << Manifest.new(path: "(vendored JavaScript files)", kind: :vendored_js, packages: js, unpinned: [], error: nil) unless js.empty?
        packages.concat(js)
        scans["vendored_js"] = "#{js.size} library versions"
      end

      if @config.scan?(:bundled_js)
        bundled = VendoredJs.find_in_bundles(@source, @config, js)
        @log.call("JavaScript inside bundles and source maps: #{bundled.size} library versions")
        manifests << Manifest.new(path: "(JavaScript inside bundles and source maps)", kind: :bundled_js, packages: bundled, unpinned: [], error: nil) unless bundled.empty?
        packages.concat(bundled)
        scans["bundled_js"] = "#{bundled.size} library versions"
      end

      if @config.scan?(:assets)
        extra = Assets.find(@source, manifests, @config)
        extra.each { |m| manifests << m; packages.concat(m.packages) }
        @log.call("Rails assets: #{extra.map { |m| m.packages.size }.inject(0, :+)} libraries from import maps, CDN tags and asset gems")
        found = extra.map { |m| "#{m.kind} #{m.packages.size}" }.join(", ")
        scans["assets"] = found.empty? ? "none found" : found
      end

      findings = []
      osv_packages = packages.select { |p| p.version.to_s =~ /\d/ && Osv::ECOSYSTEMS.include?(p.ecosystem) }
      unless osv_packages.empty?
        begin
          findings.concat(Osv.scan(osv_packages, log: @log))
          scans["osv"] = "#{osv_packages.uniq(&:key).size} package versions"
        rescue Error => e
          notes << "OSV.dev lookup failed: #{e.message}"
          scans["osv"] = "failed"
        end
      end
      github_actions(packages, manifests, scans, notes, findings)

      copied = %i[vendored_js bundled_js]
      if @config.scan?(:vendored_js) || @config.scan?(:bundled_js)
        packages.select { |p| copied.include?(p.origin) && VendoredJs::NOT_IN_OSV[p.name] }.uniq(&:key).each do |p|
          begin
            others = []
            findings.concat(Runtimes.nvd_package_findings(p, VendoredJs::NOT_IN_OSV[p.name], log: @log, others: others))
            unless others.empty?
              notes << "#{p.name} #{p.version} (#{p.lockfile}): NVD lists #{others.uniq.join('; ')} for other #{p.name} versions only; " \
                       "older or newer copies are often affected too, so check them by hand."
            end
          rescue Error => e
            notes << "NVD lookup for #{p.name} #{p.version} failed: #{e.message}"
            scans[p.origin.to_s] = "#{scans[p.origin.to_s]}, but the lookup failed for #{p.name} #{p.version}"
          end
        end
        packages.select { |p| copied.include?(p.origin) && VendoredJs::UNMAINTAINED[p.name] }.uniq(&:key).each do |p|
          notes << "#{p.name} #{p.version} (#{p.lockfile}) is no longer maintained: its last release was #{VendoredJs::UNMAINTAINED[p.name]}, " \
                   "so no fix will come for new advisories. Plan to replace it."
        end
      end

      tool(:bundler_audit, scans, notes, findings) { Tools.bundler_audit(@source, manifests, @config, log: @log) } if @config.scan?(:bundler_audit) && @config.scan?(:gems)
      tool(:npm_audit, scans, notes, findings) { Tools.npm_audit(@source, manifests, @config, log: @log) } if @config.scan?(:npm_audit) && @config.scan?(:npm)

      runtimes = []
      unchecked = Hash.new { |h, k| h[k] = [] }
      if @config.scan?(:runtimes) || @config.scan?(:services)
        pins = @config.scan?(:runtimes) ? Runtimes.detect(@source, manifests) : []
        services = @config.scan?(:services) ? Runtimes.detect_services(@source) : []
        pins = Runtimes.apply_overrides(pins + services, @config)
        frameworks = @config.scan?(:runtimes) ? Runtimes.detect_frameworks(packages) : []
        frameworks.each do |pin|
          prod = Runtimes.product(pin.runtime)
          runtimes << { runtime: pin.runtime, label: prod[:label], kind: "framework", version: pin.version, where: pin.where, exact: false,
                        eol: Runtimes.eol_info(pin), cves: 0, note: "End of life only: its CVEs are in Findings, under its packages." }
        end
        pins.each do |pin|
          prod = Runtimes.product(pin.runtime)
          info = { runtime: pin.runtime, label: prod[:label], kind: Runtimes::SERVICES[pin.runtime] ? (prod[:os] ? "base OS image" : "service") : "runtime",
                   version: pin.version, where: pin.where, exact: pin.exact?, eol: Runtimes.eol_info(pin), cves: 0 }
          if prod[:os]
            info[:exact] = false
            info[:note] = "End of life checked only: an OS image's CVEs are in its packages, which need an image scanner (trivy image)."
          elsif Runtimes.cve_checkable?(pin)
            found = []
            { "NVD" => Runtimes.method(:nvd_findings), "#{prod[:label]}'s own advisory list" => RuntimeAdvisories.method(:findings) }.each do |name, lookup|
              begin
                found.concat(lookup.call(pin, log: @log))
              rescue Error, Psych::Exception => e
                notes << "#{name}: lookup for #{prod[:label]} #{pin.version} failed: #{e.message}"
                info[:error] = e.message
                # Ruby's and Node.js's own lists are the ones to go by; for the rest there is only NVD.
                own_list = RuntimeAdvisories::RUNTIMES.include?(pin.runtime)
                unchecked[info[:kind]] << "#{prod[:label]} #{pin.version}" if own_list ? name != "NVD" : name == "NVD"
              end
            end
            found.each { |f| f.eol = info[:eol] }
            info[:cves] = merge(found).size
            findings.concat(found)
          else
            info[:note] = "Only the #{pin.version} line is pinned, so CVEs were not checked. Set runtimes.#{pin.runtime} in #{Config::FILE_NAME} to the exact version."
          end
          runtimes << info
        end
        if @config.scan?(:runtimes)
          scans["runtimes"] = "#{pins.size - services.size} pinned versions#{frameworks.empty? ? '' : ", #{frameworks.size} framework#{frameworks.size == 1 ? '' : 's'}"}" + lookup_failed(unchecked["runtime"])
        end
        scans["services"] = "#{services.size} image versions#{lookup_failed(unchecked['service'])}" if @config.scan?(:services)
      end

      tool(:brakeman, scans, notes, findings) { Tools.brakeman(@source, @config, log: @log) } if @config.scan?(:brakeman)
      gem_changes = @config.scan?(:gem_diff) ? gem_diff(gem_locks, scans, notes) : []
      npm_changes = @config.scan?(:npm_diff) ? npm_diff(npm_locks, scans, notes) : []

      findings = merge(findings)
      enrich(findings, packages)
      mark_malicious(findings)
      if @config.scan?(:exploits)
        notes.concat(Exploits.annotate(findings, log: @log))
        scans["exploits"] = "#{findings.count(&:kev)} known exploited, #{findings.count(&:epss)} EPSS scores"
      end
      if @config.scan?(:exposure)
        exposure = Exposure.new(@source, manifests)
        findings.each { |f| f.exposure ||= exposure.assess(f) }
        scans["exposure"] = "done"
      else
        findings.each { |f| f.exposure ||= { verdict: "Needs review", reason: "Exposure check turned off.", evidence: [] } }
      end
      history = nil
      if @config["report"]["history"]
        history = History.new(File.expand_path(@config["report"]["output"].to_s, @source.root))
        history.apply(findings, recent_days: @config["report"]["recent_days"].to_i)
      else
        since = Date.today - @config["report"]["recent_days"].to_i
        findings.each do |f|
          d = (Date.parse(f.published.to_s) rescue nil)
          f.recent = d && d >= since
        end
      end
      ignores = @config.ignores
      findings.each { |f| f.ignored = f.all_ids.map { |i| ignores[i] }.compact.first }
      findings.sort_by! { |f| [f.ignored ? 1 : 0, f.malicious? ? 0 : 1, f.exposure_rank, f.kev ? 0 : 1, f.is_new ? 0 : 1, f.severity_rank, f.kind == :code ? 1 : 0, f.primary_id] }

      Result.new(project: @source.root, source_label: @source.label, started_at: started, finished_at: Time.now,
                 config_path: @config.path, scans: scans, manifests: manifests, packages: packages, findings: findings,
                 runtimes: runtimes, notes: notes, history: history, gem_changes: gem_changes, npm_changes: npm_changes)
    end

    # Gems added or updated since the base ref, each reviewed for risky changes (GemDiff).
    def gem_diff(gem_locks, scans, notes)
      if gem_locks.empty?
        scans["gem_diff"] = "none found (no Gemfile.lock)"
        return []
      end
      base = update_base
      unless base
        scans["gem_diff"] = "nothing to compare (set --base to review gem updates on #{@source.ref || 'this folder'})"
        return []
      end
      opts = @config["gem_diff"]
      changes, elsewhere = GemDiff.from_rubygems(GemDiff.changes(@source, gem_locks, base), Array(opts["mirrors"]))
      skipped = ""
      if elsewhere.any?
        servers = elsewhere.flat_map(&:hosts).uniq.sort.first(3).join(", ")
        skipped = ", #{elsewhere.size} from another gem server not reviewed"
        notes << "gem_diff: not reviewed, as #{servers} is not rubygems.org: #{elsewhere.map(&:name).first(5).join(', ')}#{', ...' if elsewhere.size > 5}. If it mirrors rubygems.org, add it to gem_diff.mirrors."
      end
      if changes.empty?
        scans["gem_diff"] = "0 changed gems since #{base}#{skipped}"
        return []
      end
      changed = changes.map(&:name)
      known = gem_locks.flat_map { |m| m.packages.map(&:name) }.uniq - changed
      max = @config["gem_diff"]["max_gems"].to_i
      if max.positive? && changes.size > max
        changes = changes.partition { |c| c.from.nil? }.flatten(1) # new gems first: nobody has vetted them yet
        notes << "gem_diff: #{changes.size} gems changed since #{base}; only the first #{max} were reviewed (gem_diff.max_gems)."
        changes = changes.first(max)
      end
      @log.call("Gem updates: reviewing #{changes.size} changed gems since #{base}")
      changes = GemDiff.review(changes, log: @log, known: known, allow: Array(opts["allow"]), mirrors: Array(opts["mirrors"]),
                                        min_downloads: opts["min_downloads"], release_source: opts["release_source"], notes: notes)
      changes.select(&:error).each { |c| notes << "gem_diff: #{[c.name, c.to].compact.join(" ")} could not be reviewed: #{c.error}" }
      scans["gem_diff"] = "#{changes.size} changed gems since #{base}, #{changes.count { |c| c.risk == 'high' }} high risk#{skipped}"
      changes
    rescue Error => e
      notes << "gem_diff: #{e.message}"
      scans["gem_diff"] = "failed"
      []
    end

    # npm packages added or updated since the base ref, each reviewed for what hijacked releases have in common (NpmDiff).
    def npm_diff(npm_locks, scans, notes)
      if npm_locks.empty?
        scans["npm_diff"] = "none found (no npm, Yarn, pnpm or Bun lockfile)"
        return []
      end
      base = update_base
      unless base
        scans["npm_diff"] = "nothing to compare (set --base to review npm updates on #{@source.ref || 'this folder'})"
        return []
      end
      opts = @config["npm_diff"]
      changes, known = NpmDiff.changes(@source, npm_locks, base)
      changes, elsewhere = NpmDiff.from_npm(changes, Array(opts["mirrors"]))
      skipped = ""
      if elsewhere.any?
        skipped = ", #{elsewhere.size} from elsewhere not reviewed"
        notes << "npm_diff: not reviewed, as #{elsewhere.flat_map(&:hosts).uniq.sort.first(3).join(', ')} is not npm's registry: #{name_some(elsewhere)}. If it mirrors npm, add it to npm_diff.mirrors."
      end
      if changes.empty?
        scans["npm_diff"] = "0 changed npm packages since #{base}#{skipped}"
        return []
      end
      max = opts["max_packages"].to_i
      if max.positive? && changes.size > max
        changes = changes.partition { |c| c.from.nil? }.flatten(1)
        notes << "npm_diff: #{changes.size} npm packages changed since #{base}; only the first #{max} were reviewed (npm_diff.max_packages)."
        changes = changes.first(max)
      end
      @log.call("npm updates: reviewing #{changes.size} changed packages since #{base}")
      changes = NpmDiff.review(changes, log: @log, known: known, allow: Array(opts["allow"]))
      lost, odd = changes.select(&:error).partition(&:failed)
      notes << "npm_diff: #{lost.size} of #{changes.size} changed packages could not be reviewed: #{lost.first.error}" if lost.any?
      notes << "npm_diff: not reviewed, as npm's registry knows no such package or version: #{name_some(odd)}." if odd.any?
      scans["npm_diff"] = "#{changes.size} changed npm packages since #{base}, #{changes.count { |c| c.risk == 'high' }} high risk#{skipped}" \
                          "#{", but the lookup failed for #{lost.size}" if lost.any?}"
      changes
    rescue Error => e
      notes << "npm_diff: #{e.message}"
      scans["npm_diff"] = "failed"
      []
    end

    # What updates are compared with: --base, or the last commit when the working tree is scanned.
    def update_base
      @config.dig_s("gem_diff", "base") || (@source.ref.nil? && @source.git? ? "HEAD" : nil)
    end

    private
      def name_some(changes)
        "#{changes.map { |c| "#{c.name} #{c.to}" }.first(5).join(', ')}#{", and #{changes.size - 5} more" if changes.size > 5}"
      end

      def lookup_failed(names)
        names.empty? ? "" : ", but the CVE lookup failed for #{names.uniq.join(', ')}"
      end

      # The last run's report names every vulnerable package and file: read as the app's code, it would make them look used.
      def own_report(config)
        root = Pathname.new(@source.root)
        folders = [Config::DEFAULTS["report"]["output"], config["report"]["output"]].map { |d| File.expand_path(d.to_s, @source.root) }
        folders.uniq.map { |d| Pathname.new(d).relative_path_from(root).to_s }.reject { |d| d.start_with?("..") }
               .flat_map { |d| Report::FILES.map { |f| d == "." ? f : "#{d}/#{f}" } }
      rescue ArgumentError # another drive on Windows
        []
      end

      def wanted_manifest?(m)
        case m.kind
        when :gemfile_lock then @config.scan?(:gems)
        when :gemspec then @config.scan?(:vendored_gems)
        when :npm, :yarn, :pnpm, :bun then @config.scan?(:npm)
        when :requirements, :poetry, :pipfile, :uv then @config.scan?(:python)
        when :github_actions then @config.scan?(:github_actions)
        else true
        end
      end

      # Workflow actions, compared with OSV.dev's list on this machine; and a line on those with no version to compare.
      def github_actions(packages, manifests, scans, notes, findings)
        actions = packages.select { |p| p.ecosystem == GithubActions::ECOSYSTEM }
        unless actions.empty?
          begin
            findings.concat(GithubActions.scan(actions, log: @log))
            scans["github_actions"] = "#{actions.uniq(&:key).size} action versions"
          rescue Error => e
            notes << "GitHub Actions advisories failed: #{e.message}"
            scans["github_actions"] = "the advisory lookup failed"
          end
        end

        skipped = manifests.select { |m| m.kind == :github_actions }.flat_map { |m| Array(m.unpinned) }.uniq
        shas, tags = skipped.partition { |u| u.end_with?(Lockfiles::NO_VERSION) }
        parts = []
        parts << "#{shas.size} pinned to a commit (write `# v1.2.3` after it)" if shas.any?
        parts << "#{tags.size} on a moving tag or branch (v4, main)" if tags.any?
        notes << "GitHub Actions with no exact version are not checked: #{parts.join(', ')}. The HTML report lists them under Sources read." if parts.any?
      end

      def tool(name, scans, notes, findings)
        found, note, nothing_to_check = yield
        findings.concat(found)
        notes << note if note
        scans[name.to_s] = nothing_to_check if nothing_to_check
        scans[name.to_s] ||= note && found.empty? ? "not run / failed" : "#{found.size} advisories"
      rescue StandardError => e
        notes << "#{name} failed: #{e.class}: #{e.message[0, 200]}"
        scans[name.to_s] = "failed"
      end

      # A malicious package (OSV "MAL-" ids) is malware, not a bug: installing it already ran the attacker's code, on
      # developer machines and CI too, so it is critical and really exposed whatever groups it is in.
      def mark_malicious(findings)
        findings.select(&:malicious?).each do |f|
          f.severity = "CRITICAL"
          f.exposure = { verdict: "Yes", evidence: [],
                         reason: "Malicious package: installing it runs the attacker's code. Remove it, then treat every machine " \
                                 "that installed it (developer laptops, CI, servers) as compromised and rotate the secrets they hold." }
        end
      end

      # bundler-audit and npm audit only name the package: copy direct/dev/parents from the lockfile reading.
      def enrich(findings, packages)
        index = packages.group_by { |p| [p.lockfile, p.name.downcase, p.version] }
        findings.each do |f|
          f.affects.each do |a|
            p = Array(index[[a[:lockfile], a[:package].to_s.downcase, a[:version]]]).first ||
                packages.find { |x| x.lockfile == a[:lockfile] && x.name.downcase == a[:package].to_s.downcase }
            next unless p

            a[:direct] = p.direct if a[:direct].nil?
            a[:dev] = p.dev if a[:dev].nil?
            a[:parents] = p.parents if Array(a[:parents]).empty?
            a[:origin] = p.origin if a[:origin].nil? || a[:origin] == :lockfile
            a[:note] ||= p.note
          end
        end
      end

      # One finding per advisory: merges the same advisory reported by several scanners, lockfiles or ids.
      def merge(findings)
        merged = []
        index = {}
        findings.each do |f|
          keys = f.kind == :code ? [f.id] : f.all_ids
          target = keys.map { |k| index[k] }.compact.first
          if target
            target.merge!(f)
          else
            merged << f
            target = f
          end
          target.all_ids.each { |k| index[k] = target }
        end
        merged
      end
  end
end
