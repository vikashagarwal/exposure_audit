# frozen_string_literal: true

module ExposureAudit
  # What to do first, and what was checked.
  #
  #   plan      one row per vulnerable package version (or runtime), in the order to fix them: the action
  #             (upgrade to the lowest version that fixes every advisory on it, or the next one when npm marks
  #             that as deprecated (NpmReleases), remove a malicious package, or "no fix yet"), where it sits,
  #             how it is pulled in, and the three separate signals behind its place in the list: severity,
  #             exploit activity (CISA KEV, EPSS) and exposure. Its :fixes say how
  #             (FixCommands): the command to run, or what to change by hand. Findings that are
  #             only installed (dev, test, build) are left out; they are in the full list.
  #   coverage  every scan, and whether it ran, was turned off, or failed, so an empty report is never read
  #             as "everything was checked" when a scan did not run.
  module Remediation
    module_function

    # Package scans have no line of their own in Result#scans: they are the lockfiles OSV.dev was asked about
    # (except github_actions, which is compared with a list fetched on its own).
    PACKAGE_KINDS = {
      "gems" => %i[gemfile_lock rails2_environment vendored_rails unpacked_gem],
      "vendored_gems" => %i[gemspec],
      "npm" => %i[npm yarn pnpm bun],
      "python" => %i[requirements poetry uv pipfile],
      "github_actions" => %i[github_actions]
    }.freeze
    # Libraries found without a lockfile: a scan finds them, OSV.dev says what is wrong with them.
    FOUND_LIBRARIES = %w[vendored_js bundled_js assets].freeze
    # Scans that only add to another one, which counts by itself: npm audit reads GitHub's list, which OSV.dev has too, and the others
    # give details on findings. Not bundler_audit: the ruby-advisory-db often has an advisory before OSV.dev does.
    EXTRA = %w[npm_audit exploits exposure].freeze

    def plan(result)
      rows = {}
      result.findings.each_with_index do |f, rank|
        next if f.ignored || f.kind == :code
        next if f.exposure && f.exposure[:verdict] == "Unlikely"

        f.affects.each do |a|
          key = [a[:ecosystem], a[:package], a[:version]]
          r = rows[key] ||= { rank: rank, package: a[:package].to_s, version: a[:version].to_s, ecosystem: a[:ecosystem].to_s,
                              where: [], places: [], path: nil, advisories: [], targets: [], listed: [], unfixed: 0, other_fix: [],
                              malicious: false, kev: nil, epss: nil, severity: f.severity, exposure: verdict(f),
                              reason: f.exposure ? f.exposure[:reason].to_s : "", evidence: [] }
          r[:where] << a[:lockfile].to_s unless a[:lockfile].to_s.empty?
          r[:places] << a unless r[:places].any? { |x| x[:lockfile] == a[:lockfile] }
          r[:path] ||= path(a)
          next if r[:advisories].include?(f.primary_id)

          r[:advisories] << f.primary_id
          r[:listed].concat(Array(a[:fixed_in]).map { |x| fix_version(x, a[:package]) }.compact)
          target = lowest_fix(a[:version], a[:fixed_in], a[:package])
          if target then r[:targets] << target
          elsif (other = other_fix(a)) then r[:other_fix] << other
          else r[:unfixed] += 1
          end
          r[:malicious] ||= f.malicious?
          r[:kev] ||= f.kev
          r[:epss] = f.epss[:score] if f.epss && (r[:epss].nil? || f.epss[:score].to_f > r[:epss].to_f)
          r[:severity] = f.severity if SEVERITY_ORDER.fetch(f.severity, 4) < SEVERITY_ORDER.fetch(r[:severity], 4)
          if EXPOSURE_ORDER.fetch(verdict(f), 2) < EXPOSURE_ORDER.fetch(r[:exposure], 2)
            r[:exposure] = verdict(f)
            r[:reason] = f.exposure[:reason].to_s
          end
          r[:evidence].concat(Array(f.exposure && f.exposure[:evidence]).map { |p, l, _| "#{p}:#{l}" })
        end
      end
      rows.values.sort_by { |r| r[:rank] }.map do |r|
        r[:where].uniq!
        r[:evidence] = r[:evidence].uniq.first(3)
        r[:target], r[:npm_mark] = target(r, result)
        r[:action] = action(r, result)
        r[:fixes] = FixCommands.for_row(r, result.manifests)
        r
      end
    end

    def coverage(result, config)
      kinds = Hash.new(0)
      result.manifests.each { |m| kinds[m.kind] += 1 }
      osv = result.scans["osv"].to_s
      Config::SCANS.map do |name|
        value = result.scans[name]
        state, detail =
          if !config.scan?(name.to_sym)
            [:off, "turned off"]
          elsif PACKAGE_KINDS.key?(name)
            n = PACKAGE_KINDS[name].inject(0) { |sum, k| sum + kinds[k] }
            if n.zero? then [:none, "none in the project"]
            elsif value.to_s =~ /fail/ then [:failed, "#{n} found, but #{value}"]
            elsif osv =~ /fail/ && name != "github_actions" then [:failed, "#{n} found, but the OSV.dev lookup failed"]
            else [:ran, "#{n} #{n == 1 ? 'file' : 'files'} checked"]
            end
          elsif value.nil?
            [:failed, "did not run"]
          elsif value.to_s =~ /fail|not run/
            [:failed, value.to_s]
          elsif value.to_s =~ /\A(none found|0 (?!advisories)[a-z]|nothing to compare)/
            [:none, value.to_s]
          elsif osv =~ /fail/ && FOUND_LIBRARIES.include?(name)
            [:failed, "#{value}, but the OSV.dev lookup failed"]
          else
            [:ran, value.to_s]
          end
        note = result.notes.find { |n| n.to_s.downcase.include?(name.tr("_", "-")) || n.to_s.downcase.include?(name.tr("_", " ")) }
        { scan: name, state: state, detail: detail, note: state == :failed ? note : nil }
      end
    end

    # The scans that should have run and did not.
    def gaps(result, config)
      coverage(result, config).select { |c| c[:state] == :failed }
    end

    # Of those, the ones that make a run with fail_on worthless: it would pass because nothing was looked up.
    def blind_spots(result, config)
      gaps(result, config).map { |g| g[:scan] }.reject { |s| EXTRA.include?(s) || (%w[gem_diff npm_diff].include?(s) && config[s]["fail_on"].to_s == "none") }
    end

    # "End of life: PostgreSQL 13 (2025-11-13) · ends soon: Rails 8.0 (2027-01-31)", nil when neither applies.
    def end_of_life(result)
      name = ->(rt) { "#{rt[:label]} #{rt[:eol][:line]}#{rt[:eol][:eol] =~ /\d/ ? " (#{rt[:eol][:eol]})" : ''}" }
      known = Array(result.runtimes).select { |rt| rt[:eol] && rt[:eol][:known] }
      over = known.select { |rt| rt[:eol][:ended] }.map(&name).uniq
      soon = known.select { |rt| ends_soon?(rt[:eol]) }.map(&name).uniq
      return nil if over.empty? && soon.empty?

      [over.empty? ? nil : "End of life, no more security fixes: #{over.join(', ')}",
       soon.empty? ? nil : "#{over.empty? ? 'Support ends' : 'support ends'} soon: #{soon.join(', ')}"].compact.join(" · ")
    end

    def ends_soon?(eol)
      eol[:days_left] && eol[:days_left] <= Runtimes::ENDS_SOON_DAYS ? true : false
    end

    def verdict(f)
      f.exposure ? f.exposure[:verdict] : "Needs review"
    end

    def path(a)
      return "direct dependency" if a[:direct]

      parents = Array(a[:parents]).first(2)
      return nil if parents.empty?

      "via #{parents.join(', ')}#{Array(a[:parents]).size > 2 ? ', ...' : ''}"
    end

    def version(v)
      Gem::Version.new(v.to_s.sub(/\Av/, "").tr("-", "."))
    rescue ArgumentError
      nil
    end

    # The lowest listed fixed version above the installed one (fixes on several release lines: 11.4.9, 12.6.1).
    # The scanners write a fix in different ways: "3.3.1" (OSV.dev), ">= 3.3.1" or "~> 2.10.3" (bundler-audit),
    # "lodash >=4.17.21" (npm 6) and "lodash@4.17.21" (npm 7 and newer).
    def lowest_fix(current, fixed, package = nil)
      list = Array(fixed).map { |x| fix_version(x, package) }.compact
      return nil if list.empty?

      cur = version(current)
      above = list.map { |x| [version(x), x] }.select { |v, _| v && (cur.nil? || v > cur) }
      return list.first if above.empty? && cur.nil?

      above.empty? ? nil : above.min_by(&:first).last
    end

    # The version to upgrade to, and what npm's deprecation mark has to do with it (nil: nothing).
    def target(r, result)
      lowest = r[:targets].max_by { |x| version(x) || Gem::Version.new("0") }
      marked = (r[:ecosystem] == "npm" && result.npm_releases) || {}
      key = [r[:package], r[:version], lowest]
      return [lowest, nil] unless marked.key?(key)

      better = marked[key]
      return [better, "npm marks #{lowest} as deprecated"] if better

      [lowest, "npm marks it as deprecated, with no newer #{NpmReleases.major_of(lowest)}.x to take instead"]
    end

    # A listed fix that is not a version of this package to upgrade to: npm audit names the package to upgrade
    # instead ("react-scripts@5.0.1"), or only says there is one.
    def other_fix(a)
      listed = Array(a[:fixed_in]).map(&:to_s).reject(&:empty?)
      return a[:npm_audit_fix] ? "run npm audit fix" : nil if listed.empty?
      return nil if listed.any? { |x| fix_version(x, a[:package]) } # below the installed version: not a fix for it

      name, version = listed.first.match(/\A(@?[^@\s<>=~^]+)@(\S+)\z/)&.captures
      name ? "upgrade #{name} to #{version}" : "take a version #{listed.first}"
    end

    # The version one listed fix starts at; nil when it names none, or names another package's version.
    def fix_version(text, package = nil)
      t = text.to_s.strip
      if (m = t.match(/\A(@?[^@\s<>=~^]+)(?:@|\s+(?=[<>=~^\d]))(.+)\z/)) && m[1] !~ /\Av?\d/
        return nil if package && m[1].casecmp(package.to_s) != 0

        t = m[2].strip
      end
      floors = t.split(",").map { |part| part[/\A\s*(?:>=|~>|==?|\^|~)?\s*v?(\d[\w.+-]*)\s*\z/, 1] }.compact
      floors.max_by { |v| version(v) || Gem::Version.new("0") }
    end

    def action(r, result)
      return "Remove it: this package is malware. Then rotate the secrets of every machine that installed it." if r[:malicious]

      if r[:ecosystem] == "runtime"
        rt = Array(result.runtimes).find { |x| (x[:label] || x[:runtime]).to_s == r[:package] }
        latest = rt && rt[:eol] && rt[:eol][:latest]
        if latest && rt[:eol][:ended]
          return "Move to a supported version: #{rt[:eol][:line]} gets no more fixes (its last patch is #{latest})"
        end
        return latest ? "Upgrade to #{latest} (the latest patch of its line)" : "Upgrade to a supported, patched release"
      end
      target = r[:target]
      total = r[:advisories].size
      others = r[:other_fix].uniq.first(2).join(", ")
      if target && r[:unfixed].zero? && others.empty?
        extra = [total > 1 ? "fixes all #{total}" : nil, r[:npm_mark]].compact
        "Upgrade to #{target}#{extra.empty? ? '' : " (#{extra.join('; ')})"}"
      elsif target
        "Upgrade to #{target} (#{["fixes #{r[:targets].size} of #{total}", r[:npm_mark]].compact.join('; ')}); " +
          [others.empty? ? nil : "for the others, #{others}", r[:unfixed].zero? ? nil : "no fix yet for the rest"].compact.join("; ")
      elsif !others.empty?
        "#{others[0].upcase}#{others[1..-1]}#{r[:unfixed].zero? ? '' : '; no fix yet for the rest'}"
      else
        "No fixed version yet: replace it, or limit how the app uses it"
      end
    end
  end
end
