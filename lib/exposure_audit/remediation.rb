# frozen_string_literal: true

module ExposureAudit
  # What to do first, and what was checked.
  #
  #   plan      one row per vulnerable package version (or runtime), in the order to fix them: the action
  #             (upgrade to the lowest version that fixes every advisory on it, remove a malicious package, or
  #             "no fix yet"), where it sits, how it is pulled in, and the three separate signals behind its
  #             place in the list: severity, exploit activity (CISA KEV, EPSS) and exposure. Findings that are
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

    def plan(result)
      rows = {}
      result.findings.each_with_index do |f, rank|
        next if f.ignored || f.kind == :code
        next if f.exposure && f.exposure[:verdict] == "Unlikely"

        f.affects.each do |a|
          key = [a[:ecosystem], a[:package], a[:version]]
          r = rows[key] ||= { rank: rank, package: a[:package].to_s, version: a[:version].to_s, ecosystem: a[:ecosystem].to_s,
                              where: [], path: nil, advisories: [], targets: [], unfixed: 0,
                              malicious: false, kev: nil, epss: nil, severity: f.severity, exposure: verdict(f),
                              reason: f.exposure ? f.exposure[:reason].to_s : "", evidence: [] }
          r[:where] << a[:lockfile].to_s unless a[:lockfile].to_s.empty?
          r[:path] ||= path(a)
          next if r[:advisories].include?(f.primary_id)

          r[:advisories] << f.primary_id
          target = lowest_fix(a[:version], a[:fixed_in])
          target ? r[:targets] << target : r[:unfixed] += 1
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
        r[:action] = action(r, result)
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
          elsif value.to_s =~ /\A(none found|0 [a-z]|nothing to compare)/
            [:none, value.to_s]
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
    def lowest_fix(current, fixed)
      list = Array(fixed).map(&:to_s).reject(&:empty?)
      return nil if list.empty?

      cur = version(current)
      above = list.map { |x| [version(x), x] }.select { |v, _| v && (cur.nil? || v > cur) }
      return list.first if above.empty? && cur.nil?

      above.empty? ? nil : above.min_by(&:first).last
    end

    def action(r, result)
      return "Remove it: this package is malware. Then rotate the secrets of every machine that installed it." if r[:malicious]

      if r[:ecosystem] == "runtime"
        rt = Array(result.runtimes).find { |x| (x[:label] || x[:runtime]).to_s == r[:package] }
        latest = rt && rt[:eol] && rt[:eol][:latest]
        return latest ? "Upgrade to #{latest} (the latest patch of its line)" : "Upgrade to a supported, patched release"
      end
      target = r[:targets].max_by { |x| version(x) || Gem::Version.new("0") }
      total = r[:advisories].size
      if target && r[:unfixed].zero?
        "Upgrade to #{target}#{total > 1 ? " (fixes all #{total})" : ''}"
      elsif target
        "Upgrade to #{target} (fixes #{total - r[:unfixed]} of #{total}); no fix yet for the rest"
      else
        "No fixed version yet: replace it, or limit how the app uses it"
      end
    end
  end
end
