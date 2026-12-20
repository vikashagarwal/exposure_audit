# frozen_string_literal: true

require "date"

module ExposureAudit
  # The Ruby and Node.js versions the project pins, checked against NVD (CVEs whose affected version
  # ranges include the exact version) and endoflife.date (end of security support, latest patch).
  module Runtimes
    NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    EOL_URL = "https://endoflife.date/api/%s.json"
    PRODUCTS = {
      "ruby" => { label: "Ruby", cpe: "cpe:2.3:a:ruby-lang:ruby", eol: "ruby", line: ->(v) { v.split(".")[0, 2].join(".") } },
      "node" => { label: "Node.js", cpe: "cpe:2.3:a:nodejs:node.js", eol: "nodejs", line: ->(v) { Runtimes.node_line(v) } }
    }.freeze

    # LTS codenames, as .nvmrc ("lts/hydrogen") and Docker tags ("node:gallium-alpine") name them.
    NODE_CODENAMES = { "argon" => "4", "boron" => "6", "carbon" => "8", "dubnium" => "10", "erbium" => "12", "fermium" => "14",
                       "gallium" => "16", "hydrogen" => "18", "iron" => "20", "jod" => "22", "krypton" => "24" }.freeze
    # Lines endoflife.date does not list: Node.js before 4 (0.x; 1 to 3 were io.js).
    OLD_LINES = { "node" => { "0.12" => "2016-12-31", "0.10" => "2016-10-31", "0.8" => "2014-07-31" } }.freeze

    Pin = Compat.kw_struct(:runtime, :version, :where) do
      def exact?
        version =~ /\A\d+\.\d+\.\d+\z/ ? true : false
      end
    end

    module_function

    # "0.12.18" -> "0.12", "18.19.0" -> "18".
    def node_line(version)
      parts = version.to_s.split(".")
      parts.first == "0" ? parts[0, 2].join(".") : parts.first.to_s
    end

    # A Node.js version as a project writes it -> "18.19.0", "18" or nil when it names no version:
    # "v18.19.0", "lts/hydrogen", "hydrogen-alpine", "18.x", "^16.13.0", "~14.17". Not: "lts/*", "node", "current",
    # ">=14" (a minimum, not what runs), io.js.
    def node_version(raw)
      v = raw.to_s.strip.downcase
      return nil if v.empty? || v.start_with?("iojs")

      v = v.sub(%r{\Alts[/-]}, "")
      name = v[/\A([a-z]+)(?:[-.]|\z)/, 1]
      return NODE_CODENAMES[name] if name && NODE_CODENAMES[name]

      range = v =~ /\A[\^~]/ # "^16.13.0" allows any 16.x from 16.13.0 on: only the line is known
      v = v.sub(/\A[\^~=]\s*/, "").sub(/\Av/, "")
      if range then v[/\A(\d+)(?:\.[\dx*]+){0,2}\z/, 1]
      elsif v =~ /\A(\d+)(?:\.(?:x|\*))+\z/ then Regexp.last_match(1)
      elsif v =~ /\A(\d+(?:\.\d+){0,2})(?:[-+][\w.-]*)?\z/ then Regexp.last_match(1)
      end
    end

    # Every pin found, e.g. [Pin(runtime: "ruby", version: "3.2.3", where: [".ruby-version"])]
    def detect(source, manifests)
      pins = []
      # "ruby-1.9.3-p551" / "2.0.0p648" -> "1.9.3" / "2.0.0"; JRuby, TruffleRuby and Rubinius pins are not MRI and are left out.
      add = lambda do |rt, v, where|
        ver = v.to_s.strip.sub(/\A(ruby-|v)/, "").sub(/-?p\d+\z/, "")
        pins << Pin.new(runtime: rt, version: ver, where: where) if ver =~ /\A\d/
      end
      source.files.each do |f|
        base = File.basename(f)
        case base
        when ".ruby-version" then add.call("ruby", source.read(f).to_s.lines.first, f)
        when ".rvmrc" # Rails 2/3-era projects: `rvm use 1.9.3-p551@app --create`
          add.call("ruby", source.read(f).to_s[/(?:\brvm\b.*?\s|environment_id=["']?)(?:ruby-)?(\d+\.\d+\.\d+(?:-?p\d+)?)/, 1], f)
        when ".nvmrc", ".node-version" then add.call("node", node_version(source.read(f).to_s.lines.first), f)
        when ".tool-versions" # asdf names it nodejs, mise node
          text = source.read(f).to_s
          add.call("ruby", text[/^ruby\s+(\S+)/, 1], f)
          add.call("node", node_version(text[/^node(?:js)?\s+(\S+)/, 1]), f)
        when "Gemfile"
          add.call("ruby", source.read(f).to_s[/^\s*ruby\s+["']([\d.]+)["']/, 1], f)
        when "package.json"
          data = begin
            JSON.parse(source.read(f).to_s)
          rescue StandardError
            {}
          end
          data = {} unless data.is_a?(Hash)
          # Volta pins the exact version; engines often gives a line ("18.x", "^18.12.0") or only a minimum (skipped).
          add.call("node", node_version(data.dig("volta", "node")), f) if data["volta"].is_a?(Hash)
          add.call("node", node_version(data["engines"]["node"]), f) if data["engines"].is_a?(Hash)
        when /\ADockerfile/, /\.dockerfile\z/i
          text = source.read(f).to_s
          text.scan(/^FROM\s+(?:--\S+\s+)?(?:docker\.io\/)?(?:library\/)?ruby:(\d+(?:\.\d+){0,2})/i).each { |(v)| add.call("ruby", v, f) }
          text.scan(/^FROM\s+(?:--\S+\s+)?(?:docker\.io\/)?(?:library\/)?node:([\w.-]+)/i).each { |(v)| add.call("node", node_tag(v), f) }
          text.scan(/setup_(\d+)\.x/).each { |(v)| add.call("node", v, f) }
          text.scan(/^(?:ENV|ARG)\s+NODE_VERSION[= ]v?(\d+(?:\.\d+){0,2})/).each { |(v)| add.call("node", v, f) }
          # Rails 7.1+ generated Dockerfile: ARG RUBY_VERSION=3.3.0 / FROM ruby:$RUBY_VERSION-slim
          text.scan(/^ARG\s+RUBY_VERSION=v?(\d+(?:\.\d+){0,2})/).each { |(v)| add.call("ruby", v, f) }
        when /\A(docker-)?compose.*\.ya?ml\z/
          source.read(f).to_s.scan(/image:\s*["']?(?:docker\.io\/)?(?:library\/)?(ruby|node):([\w.-]+)/).each do |rt, v|
            add.call(rt, rt == "node" ? node_tag(v) : v[/\A\d+(?:\.\d+){0,2}/], f)
          end
        end
      end
      manifests.each { |m| add.call("ruby", m.ruby_version, m.path) if m.respond_to?(:ruby_version) && m.ruby_version }
      pins.group_by { |p| [p.runtime, p.version] }.map do |(rt, v), list|
        Pin.new(runtime: rt, version: v, where: list.map(&:where).uniq)
      end
    end

    # A node image tag -> version: "18.19.0-bookworm-slim" -> "18.19.0", "hydrogen-alpine" -> "18", "lts" -> nil.
    def node_tag(tag)
      tag.to_s =~ /\A(\d+(?:\.\d+){0,2})/ ? Regexp.last_match(1) : node_version(tag)
    end

    # Applies config overrides: an exact version for a pinned line ("20" -> "20.20.2").
    def apply_overrides(pins, config)
      pins.map do |p|
        exact = config["runtimes"][p.runtime].to_s.strip
        if !p.exact? && !exact.empty? && (exact == p.version || exact.start_with?("#{p.version}."))
          Pin.new(runtime: p.runtime, version: exact, where: p.where + ["(exact version from config)"])
        else
          p
        end
      end.uniq { |p| [p.runtime, p.version] }
    end

    def eol_info(pin)
      prod = PRODUCTS[pin.runtime]
      line = pin.runtime == "ruby" ? pin.version.split(".")[0, 2].join(".") : prod[:line].call(pin.version)
      old = OLD_LINES.fetch(pin.runtime, {})
      if line.start_with?("0.") && pin.runtime == "node"
        return { line: line, known: true, eol: old[line] || "yes", ended: true, latest: nil, behind: false }
      end

      cycles = Http.get_json(format(EOL_URL, prod[:eol]), cache_ttl: 86_400) || []
      c = cycles.find { |x| x["cycle"].to_s == line }
      return { line: line, known: false } unless c

      eol = c["eol"]
      eol_date = eol.is_a?(String) ? (Date.parse(eol) rescue nil) : nil
      ended = eol == true || (eol_date && eol_date <= Date.today)
      { line: line, known: true, eol: eol_date&.to_s || (eol == true ? "yes" : "not announced"), ended: ended ? true : false,
        latest: c["latest"], behind: pin.exact? && c["latest"] && Version.parse(c["latest"]) &&
          Version.parse(pin.version) && Version.parse(c["latest"]) > Version.parse(pin.version) }
    rescue Error
      { line: line, known: false }
    end

    # CVEs whose NVD configurations include this exact version.
    def nvd_findings(pin, api_key: ENV["NVD_API_KEY"], log: nil)
      prod = PRODUCTS[pin.runtime]
      found = nvd_cves(prod[:cpe], pin.version, api_key: api_key).map { |cve| build(cve, pin, prod) }
      log&.call("NVD: #{prod[:label]} #{pin.version}: #{found.size} CVEs")
      found
    end

    # The same for a library copied into the project whose advisories exist only in NVD (no OSV package entry),
    # e.g. Prototype, which Rails 1.x-3.0 shipped in public/javascripts.
    # others: filled with "CVE-x (versions)" for CVEs NVD lists for other versions of the library only.
    def nvd_package_findings(pkg, cpe, api_key: ENV["NVD_API_KEY"], log: nil, others: nil)
      found = nvd_cves(cpe, pkg.version, api_key: api_key, others: others).map do |cve|
        f = cve_fields(cve)
        Finding.new(
          id: cve["id"], kind: :package, title: "#{pkg.name} #{pkg.version}: #{f[:desc][0, 120]}", summary: f[:desc][0, 300],
          details: f[:desc][0, 1500], severity: f[:severity], score: f[:score], vector: f[:vector], published: f[:published],
          references: f[:references],
          affects: [{ package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem, lockfile: pkg.lockfile, origin: pkg.origin,
                      fixed_in: [], direct: pkg.direct, dev: pkg.dev, note: pkg.note, parents: [] }],
          found_by: ["nvd"]
        )
      end
      log&.call("NVD: #{pkg.name} #{pkg.version}: #{found.size} CVEs")
      found
    end

    def nvd_cves(cpe, version, api_key: ENV["NVD_API_KEY"], others: nil)
      headers = api_key ? { "apiKey" => api_key } : {}
      out = []
      start = 0
      loop do
        url = "#{NVD_URL}?virtualMatchString=#{cpe}:#{version}:*:*:*:*:*:*:*&resultsPerPage=2000&startIndex=#{start}"
        data = Http.get_json(url, headers: headers, cache_ttl: 21_600) or break
        Array(data["vulnerabilities"]).each do |v|
          cve = v["cve"]
          next if cve["vulnStatus"].to_s =~ /reject/i

          if affected?(cve, cpe, version)
            out << cve
          elsif others
            others << "#{cve['id']} (#{listed_versions(cve, cpe).join(', ')})"
          end
        end
        start += data["resultsPerPage"].to_i
        break if start >= data["totalResults"].to_i || data["resultsPerPage"].to_i.zero?

        sleep(api_key ? 1 : 6)
      end
      out
    end

    # True when a configuration node lists this product with a range or exact version covering `version`.
    def affected?(cve, cpe_prefix, version)
      mine = Version.parse(version) or return false
      Array(cve["configurations"]).flat_map { |c| Array(c["nodes"]) }.flat_map { |n| Array(n["cpeMatch"]) }.any? do |m|
        next false unless m["vulnerable"] && m["criteria"].to_s.start_with?("#{cpe_prefix}:")

        crit_version = m["criteria"].split(":")[5]
        if crit_version && crit_version != "*" && crit_version != "-"
          Version.parse(crit_version) == mine
        else
          bounds = %w[versionStartIncluding versionStartExcluding versionEndIncluding versionEndExcluding]
          next false if bounds.none? { |b| m[b] }

          ok = true
          ok &&= mine >= Version.parse(m["versionStartIncluding"]) if m["versionStartIncluding"]
          ok &&= mine > Version.parse(m["versionStartExcluding"]) if m["versionStartExcluding"]
          ok &&= mine <= Version.parse(m["versionEndIncluding"]) if m["versionEndIncluding"]
          ok &&= mine < Version.parse(m["versionEndExcluding"]) if m["versionEndExcluding"]
          ok
        end
      end
    end

    # The versions or ranges a CVE's NVD configurations name for one product, e.g. ["1.7.3", "< 2.0.1"].
    def listed_versions(cve, cpe_prefix)
      Array(cve["configurations"]).flat_map { |c| Array(c["nodes"]) }.flat_map { |n| Array(n["cpeMatch"]) }.map do |m|
        next unless m["vulnerable"] && m["criteria"].to_s.start_with?("#{cpe_prefix}:")

        v = m["criteria"].split(":")[5]
        next v if v && v != "*" && v != "-"

        [m["versionStartIncluding"] && ">= #{m['versionStartIncluding']}", m["versionStartExcluding"] && "> #{m['versionStartExcluding']}",
         m["versionEndIncluding"] && "<= #{m['versionEndIncluding']}", m["versionEndExcluding"] && "< #{m['versionEndExcluding']}"].compact.join(" ")
      end.compact.reject(&:empty?).uniq
    end

    def cve_fields(cve)
      metric = %w[cvssMetricV31 cvssMetricV30 cvssMetricV40 cvssMetricV2].map { |k| Array(cve.dig("metrics", k)).first }.compact.first
      data = metric && metric["cvssData"]
      sev = (data && (data["baseSeverity"] || metric["baseSeverity"])).to_s.upcase
      sev = "MODERATE" if sev == "MEDIUM"
      { desc: Array(cve["descriptions"]).find { |d| d["lang"] == "en" }&.dig("value").to_s,
        severity: sev.empty? ? "UNRATED" : sev, score: data && data["baseScore"], vector: data && data["vectorString"],
        published: cve["published"].to_s[0, 10],
        references: ["https://nvd.nist.gov/vuln/detail/#{cve['id']}"] + Array(cve["references"]).map { |r| r["url"] }.first(5) }
    end

    def build(cve, pin, prod)
      f = cve_fields(cve)
      desc = f[:desc]
      Finding.new(
        id: cve["id"], kind: :runtime, title: "#{prod[:label]} #{pin.version}: #{desc[0, 120]}",
        summary: desc[0, 300], details: desc[0, 1500], severity: f[:severity],
        score: f[:score], vector: f[:vector], published: f[:published],
        references: f[:references],
        affects: [{ package: prod[:label], version: pin.version, ecosystem: "runtime", lockfile: pin.where.join(", "),
                    origin: :runtime, fixed_in: [] }],
        found_by: ["nvd"]
      )
    end
  end
end
