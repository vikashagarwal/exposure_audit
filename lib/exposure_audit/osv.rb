# frozen_string_literal: true

module ExposureAudit
  # OSV.dev: one batch query for every package, then each advisory's details (cached for a day).
  # Covers GitHub Security Advisories, RubySec, npm and PyPI in one database.
  module Osv
    BATCH_URL = "https://api.osv.dev/v1/querybatch"
    VULN_URL = "https://api.osv.dev/v1/vulns/"
    BATCH_SIZE = 500
    # The ecosystems this gem sends to OSV.dev; packages listed under any other are never sent.
    # (GitHub Actions are compared on this machine: see GithubActions.)
    ECOSYSTEMS = %w[RubyGems npm PyPI].freeze
    # Requests to OSV.dev at the same time.
    THREADS = 4

    module_function

    def scan(packages, log: nil)
      unique = packages.uniq(&:key)
      ids_for = Hash.new { |h, k| h[k] = [] }
      slices = unique.each_slice(BATCH_SIZE).to_a
      log&.call("OSV.dev: #{unique.size} packages in #{slices.size} batches")
      # The batches go out a few at a time; their answers are read in order, so the result is the same.
      answers = Compat.parallel_map(slices, THREADS) do |slice|
        queries = slice.map { |p| { package: { name: p.name, ecosystem: p.ecosystem }, version: p.version } }
        res = Http.post_json(BATCH_URL, { queries: queries }) || {}
        Array(res["results"]).each_with_index.map do |r, j|
          ids = Array(r["vulns"]).map { |v| v["id"] }
          ids.concat(query_rest(slice[j], r["next_page_token"])) if r["next_page_token"]
          [slice[j].key, ids]
        end
      end
      answers.each { |list| list.each { |key, ids| ids_for[key].concat(ids) unless ids.empty? } }
      all_ids = ids_for.values.flatten.uniq
      log&.call("OSV.dev: #{all_ids.size} advisories for #{ids_for.size} package versions; reading details")
      details = all_ids.zip(Compat.parallel_map(all_ids, THREADS) { |id| Http.get_json(VULN_URL + id, cache_ttl: 86_400) }).to_h
      by_key = packages.group_by(&:key)
      ids_for.flat_map do |key, ids|
        ids.uniq.map do |id|
          vuln = details[id] or next
          next if vuln["withdrawn"]

          build(vuln, by_key[key])
        end.compact
      end
    end

    def query_rest(pkg, token)
      ids = []
      while token
        r = Http.post_json("https://api.osv.dev/v1/query",
                           { package: { name: pkg.name, ecosystem: pkg.ecosystem }, version: pkg.version, page_token: token }) || {}
        ids.concat(Array(r["vulns"]).map { |v| v["id"] })
        token = r["next_page_token"]
      end
      ids
    end

    def build(vuln, pkgs)
      pkg = pkgs.first
      severity, score, vector = severity_of(vuln)
      Finding.new(
        id: vuln["id"], aliases: Array(vuln["aliases"]), kind: :package,
        title: vuln["summary"].to_s.empty? ? "#{pkg.name} advisory" : vuln["summary"],
        summary: vuln["summary"].to_s, details: vuln["details"].to_s[0, 1500], more: vuln["details"].to_s[1500, 20_000],
        severity: severity, score: score, vector: vector,
        published: vuln["published"].to_s[0, 10], modified: vuln["modified"].to_s[0, 10],
        references: Array(vuln["references"]).map { |r| r["url"] }.compact.uniq.first(8),
        affects: pkgs.map do |p|
          { package: p.name, version: p.version, ecosystem: p.ecosystem, lockfile: p.lockfile, origin: p.origin,
            fixed_in: fixed_versions(vuln, p), direct: p.direct, dev: p.dev, note: p.note, parents: p.parents }
        end,
        found_by: ["osv"]
      )
    end

    def severity_of(vuln)
      label = vuln.dig("database_specific", "severity").to_s.upcase
      label = "MODERATE" if label == "MEDIUM"
      v3 = Array(vuln["severity"]).find { |s| s["type"].to_s.start_with?("CVSS_V3") }
      v4 = Array(vuln["severity"]).find { |s| s["type"] == "CVSS_V4" }
      vector = (v3 || v4 || {})["score"]
      score = v3 ? Cvss.score(vector) : Cvss4.score(vector)
      # GitHub's own rating can sit below the CVSS score's (7.2 rated "moderate"): report the higher one.
      rated = Cvss.rating(score)
      label = rated if rated && rated != "NONE" && (label.empty? || SEVERITY_ORDER.fetch(rated, 4) < SEVERITY_ORDER.fetch(label, 4))
      label = "UNRATED" if label.empty? || label == "NONE"
      [label, score, vector || Array(vuln["severity"]).first&.dig("score")]
    end

    # Versions that fix this package, lowest first; only those above the installed version. A GIT range names
    # commits, not versions.
    def fixed_versions(vuln, pkg)
      entries = if pkg.ecosystem == GithubActions::ECOSYSTEM
                  GithubActions.entries(vuln, pkg)
                else
                  Array(vuln["affected"]).select do |a|
                    a.dig("package", "name").to_s.downcase == pkg.name.to_s.downcase && a.dig("package", "ecosystem") == pkg.ecosystem
                  end
                end
      fixes = entries.flat_map { |a| Array(a["ranges"]).reject { |r| r["type"] == "GIT" }.flat_map { |r| Array(r["events"]).map { |e| e["fixed"] } } }.compact.uniq
      mine = Version.parse(pkg.version)
      fixes.select { |f| (v = Version.parse(f)) && (mine.nil? || v > mine) }.sort_by { |f| Version.parse(f) }
    end
  end

  # Lenient version comparison for gem, npm and PyPI versions.
  module Version
    module_function

    def parse(text)
      t = text.to_s.strip.sub(/\Av/, "").sub(/\+.*\z/, "").tr("-", ".").sub(/\A(\d+(\.\d+)*)([a-z])/i, '\1.\3')
      Gem::Version.new(t)
    rescue ArgumentError
      nil
    end
  end
end
