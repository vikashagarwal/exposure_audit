# frozen_string_literal: true

require "yaml"
require "date"

module ExposureAudit
  # CVEs of the pinned Ruby and Node.js versions from the projects' own lists, next to NVD: NVD leaves many newer
  # CVEs without the affected versions, so on its own it can say 0 for a version with known holes.
  #   Node.js  github.com/nodejs/security-wg, vuln/core/index.json (a public file; nothing is sent)
  #   Ruby     rubies/ruby in the ruby-advisory-db that bundler-audit uses too (AdvisoryDb)
  # Neither lists a version line any more once its support has ended.
  module RuntimeAdvisories
    NODE_URL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
    RUNTIMES = %w[ruby node].freeze

    module_function

    def findings(pin, log: nil)
      found = case pin.runtime
              when "node" then node(pin, (Http.get_json(NODE_URL, cache_ttl: 86_400) || {}).values)
              when "ruby" then ruby(pin, ruby_entries)
              else return []
              end
      log&.call("#{pin.runtime == 'node' ? "Node.js's own list" : 'ruby-advisory-db'}: #{Runtimes.product(pin.runtime)[:label]} #{pin.version}: #{found.size} CVEs")
      found
    end

    def node(pin, entries)
      entries.select { |e| NpmRange.allows?(e["vulnerable"].to_s, pin.version) && !e["vulnerable"].to_s.empty? }
             .reject { |e| !e["patched"].to_s.empty? && NpmRange.allows?(e["patched"], pin.version) }.map do |e|
        ids = Array(e["cve"])
        only = Array(e["affectedEnvironments"]) - ["all"]
        text = "#{e['overview'] || e['description']}#{only.empty? ? '' : " Affects only: #{only.join(', ')}."}"
        severity = e["severity"].to_s.upcase
        severity = "MODERATE" if severity == "MEDIUM"
        fixed = e["patched"].to_s.scan(/\d+\.\d+\.\d+/).select { |v| Runtimes.node_line(v) == Runtimes.node_line(pin.version) }
        build(pin, ids, title: (e["description"] || e["overview"]).to_s, text: text, severity: SEVERITY_ORDER.key?(severity) ? severity : "UNRATED",
                        fixed: fixed, references: [e["ref"]], by: "nodejs")
      end.compact
    end

    def ruby(pin, entries)
      mine = Version.parse(pin.version) or return []
      entries.map do |e|
        safe = Array(e["patched_versions"]) + Array(e["unaffected_versions"])
        next if safe.any? { |req| satisfied?(req, mine) }
        # "~> 1.9.3.392" is a patch level of 1.9.3, which a pin does not always say: no answer rather than a wrong one.
        next if safe.any? { |req| req.to_s.include?("#{pin.version}.") }

        score = [e["cvss_v4"], e["cvss_v3"], e["cvss_v2"]].compact.first
        fixed = Array(e["patched_versions"]).map { |req| Remediation.fix_version(req) }.compact.select { |v| Version.parse(v) > mine }
        build(pin, [e["cve"] && "CVE-#{e['cve']}", e["ghsa"] && "GHSA-#{e['ghsa']}"].compact, title: e["title"].to_s, text: e["description"].to_s,
                   severity: Cvss.rating(score && score.to_f) || "UNRATED", score: score && score.to_f, published: e["date"].to_s[0, 10],
                   fixed: fixed, references: [e["url"]], by: "ruby-advisory-db")
      end.compact
    end

    def satisfied?(req, version)
      Gem::Requirement.new(req.to_s.split(",").map(&:strip)).satisfied_by?(version)
    rescue ArgumentError
      false
    end

    def ruby_entries
      problem = AdvisoryDb.there?(AdvisoryDb.path) ? nil : AdvisoryDb.download # bundler_audit is turned off, or found no Gemfile.lock
      dir = File.join(AdvisoryDb.path, "rubies", "ruby")
      raise Error, problem || "no Ruby advisories in #{AdvisoryDb.path}" unless File.directory?(dir)

      AdvisoryDb.inside(dir).select { |f| f.end_with?(".yml") }.map { |f| Compat.yaml_load(File.read(f, encoding: "UTF-8"), [Date]) }.select { |e| e.is_a?(Hash) }
    end

    def build(pin, ids, title:, text:, severity:, fixed:, references:, by:, score: nil, published: nil)
      return nil if ids.empty?

      label = Runtimes.product(pin.runtime)[:label]
      Finding.new(
        id: ids.first, aliases: ids.drop(1), kind: :runtime, title: "#{label} #{pin.version}: #{title.tr("\n", ' ')[0, 120]}",
        summary: text.tr("\n", " ").strip[0, 300], details: text[0, 1500], severity: severity, score: score, published: published,
        references: references.compact,
        affects: [{ package: label, version: pin.version, ecosystem: "runtime", lockfile: pin.where.join(", "), origin: :runtime, fixed_in: fixed }],
        found_by: [by]
      )
    end
  end
end
