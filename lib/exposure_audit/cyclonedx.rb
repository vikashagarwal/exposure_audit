# frozen_string_literal: true

require "securerandom"
require "time"

module ExposureAudit
  # CycloneDX 1.5 JSON:
  #   sbom  every package, runtime, service and base image found (sbom.cdx.json), with the lockfile's checksum
  #         of each package and the dependency graph (which package pulls in which)
  #   vex   each open advisory with exposure_audit's verdict as its VEX analysis state (vex.cdx.json), so other
  #         scanners that read VEX stop re-flagging what is installed but not exposed. Its `affects` refs point
  #         into the SBOM of the same run (urn:cdx:<serial>/1#<purl>).
  # Brakeman findings are about the app's own code, not a component, so they are left out of the VEX.
  class CycloneDx
    SPEC = "1.5"
    PURL_TYPE = { "RubyGems" => "gem", "npm" => "npm", "PyPI" => "pypi", "GitHub Actions" => "github" }.freeze
    SEVERITY = { "CRITICAL" => "critical", "HIGH" => "high", "MODERATE" => "medium", "LOW" => "low" }.freeze
    # exposure_audit verdict -> CycloneDX impact analysis state
    STATE = { "Yes" => "exploitable", "Likely" => "in_triage", "Needs review" => "in_triage", "Unlikely" => "not_affected" }.freeze
    # Why a finding is not affected (the exposure check's :why) -> CycloneDX justification. CycloneDX allows a
    # justification only with state not_affected.
    JUSTIFICATION = { environment: "requires_environment", tooling: "code_not_reachable", unused: "code_not_reachable" }.freeze
    HASH_ALG = { "sha1" => "SHA-1", "sha256" => "SHA-256", "sha384" => "SHA-384", "sha512" => "SHA-512" }.freeze

    def initialize(result)
      @r = result
      @serial = SecureRandom.uuid
      @time = (result.finished_at || Time.now).utc.iso8601
    end

    def sbom
      {
        bomFormat: "CycloneDX", specVersion: SPEC, serialNumber: "urn:uuid:#{@serial}", version: 1,
        metadata: metadata,
        components: components,
        dependencies: dependencies
      }
    end

    # CycloneDX hashes from a lockfile checksum: "sha512-<base64>" (npm, yarn v1, pnpm, bun; several may be
    # listed, space-separated) or "sha256=<hex>" (Gemfile.lock CHECKSUMS).
    def self.hashes(integrity)
      integrity.to_s.split(/\s+/).map do |item|
        if item =~ /\A(sha\d+)=([0-9a-f]+)\z/
          alg, hex = Regexp.last_match(1), Regexp.last_match(2)
        elsif item =~ %r{\A(sha\d+)-([A-Za-z0-9+/]+=*)\z}
          alg = Regexp.last_match(1)
          hex = begin
            Regexp.last_match(2).unpack("m0").first.unpack("H*").first
          rescue ArgumentError
            nil
          end
        end
        next unless alg && hex && HASH_ALG[alg] && valid_len?(alg, hex)

        { alg: HASH_ALG[alg], content: hex }
      end.compact.uniq
    end

    def self.valid_len?(alg, hex)
      bits = { "sha1" => 160, "sha256" => 256, "sha384" => 384, "sha512" => 512 }[alg]
      bits && hex.length == bits / 4
    end

    def vex
      {
        bomFormat: "CycloneDX", specVersion: SPEC, serialNumber: "urn:uuid:#{SecureRandom.uuid}", version: 1,
        metadata: metadata,
        vulnerabilities: @r.findings.reject { |f| f.kind == :code }.map { |f| vulnerability(f) }
      }
    end

    # Package URL (purl) for one package; runtimes and services are pkg:generic.
    def self.purl(name, version, ecosystem, label: nil)
      type = PURL_TYPE[ecosystem] || "generic"
      n = (label || name).to_s
      path =
        case type
        when "npm"
          n.start_with?("@") ? "%40" + n[1..-1].split("/", 2).map { |x| enc(x) }.join("/") : enc(n)
        when "pypi" then enc(n.downcase.tr("_", "-"))
        when "github"
          parts = n.split("/")
          sub = parts.size > 2 ? "#" + parts[2..-1].join("/") : ""
          return "pkg:github/#{parts[0, 2].map { |x| enc(x) }.join('/')}#{version.to_s.empty? ? '' : "@#{enc(version)}"}#{sub}"
        when "generic" then enc(n.downcase.gsub(/[^a-z0-9.]+/, "-"))
        else enc(n)
        end
      "pkg:#{type}/#{path}#{version.to_s.empty? ? '' : "@#{enc(version)}"}"
    end

    def self.enc(text)
      text.to_s.gsub(/[^A-Za-z0-9.\-_~]/) { |c| c.bytes.map { |b| format("%%%02X", b) }.join }
    end

    private
      def metadata
        { timestamp: @time,
          tools: { components: [{ type: "application", name: "exposure_audit", version: VERSION }] },
          component: { type: "application", "bom-ref": "project", name: File.basename(@r.project.to_s) } }
      end

      def components
        list = {}
        @r.packages.each do |p|
          ref = self.class.purl(p.name, p.version, p.ecosystem)
          c = list[ref] ||= { type: "library", "bom-ref": ref, name: p.name, version: p.version.to_s, purl: ref,
                              scope: scope(p.dev), properties: [] }.reject { |_, v| v.nil? || v == "" }
          if !c[:hashes] && p.integrity
            h = self.class.hashes(p.integrity)
            c[:hashes] = h unless h.empty?
          end
          c[:properties] << { name: "exposure_audit:source", value: p.lockfile.to_s } unless p.lockfile.to_s.empty?
          c[:properties] << { name: "exposure_audit:origin", value: p.origin.to_s } if p.origin && p.origin != :lockfile
          c[:properties] << { name: "exposure_audit:dependency", value: p.direct ? "direct" : "transitive" } unless p.direct.nil?
        end
        Array(@r.runtimes).each do |rt|
          next if rt[:kind] == "framework" # already there, as a package

          label = rt[:label] || rt[:runtime]
          ref = self.class.purl(label, rt[:version], "runtime", label: label)
          type = rt[:kind] == "base OS image" ? "operating-system" : (rt[:kind] == "service" ? "application" : "platform")
          c = list[ref] ||= { type: type, "bom-ref": ref, name: label, version: rt[:version].to_s, purl: ref, properties: [] }
          Array(rt[:where]).each { |w| c[:properties] << { name: "exposure_audit:source", value: w.to_s } }
          e = rt[:eol] || {}
          c[:properties] << { name: "exposure_audit:end_of_life", value: e[:eol].to_s } if e[:known]
        end
        list.values.each { |c| c[:properties].uniq!; c.delete(:properties) if c[:properties].empty? }
      end

      # Which component pulls in which, from each lockfile's parent lists; the project depends on its direct
      # packages. Parents are names, so a name with several versions in one lockfile links to each of them.
      def dependencies
        refs = Hash.new { |h, k| h[k] = [] } # [lockfile, name] => purls
        @r.packages.each { |p| refs[[p.lockfile, p.name]] << self.class.purl(p.name, p.version, p.ecosystem) }
        graph = Hash.new { |h, k| h[k] = [] }
        @r.packages.each do |p|
          ref = self.class.purl(p.name, p.version, p.ecosystem)
          graph[ref] # every package gets an entry, even with nothing below it
          graph["project"] << ref if p.direct
          Array(p.parents).each do |parent|
            refs.fetch([p.lockfile, parent], []).each { |pr| graph[pr] << ref unless pr == ref }
          end
        end
        graph["project"]
        graph.map { |ref, deps| { ref: ref, dependsOn: deps.uniq.sort } }.sort_by { |d| d[:ref] == "project" ? "" : d[:ref] }
      end

      def scope(dev)
        return nil if dev.nil?

        dev ? "excluded" : "required"
      end

      def vulnerability(f)
        verdict = f.exposure ? f.exposure[:verdict] : "Needs review"
        state = STATE.fetch(verdict, "in_triage")
        evidence = f.exposure ? Array(f.exposure[:evidence]).first(3) : []
        seen = evidence.map { |path, line, text| "#{path}:#{line} #{text.to_s.strip[0, 120]}".strip }
        analysis = { state: state,
                     detail: [f.exposure && f.exposure[:reason],
                              seen.empty? ? nil : "Evidence: #{seen.join(' | ')}",
                              f.ignored ? "Ignored in .exposure_audit.yml: #{f.ignored}" : nil].compact.join(" ") }
        # Only installed for development, test or build -> requires_environment; an unused copy or a tooling
        # script the app never runs -> code_not_reachable.
        if state == "not_affected"
          analysis[:justification] = JUSTIFICATION.fetch(f.exposure && f.exposure[:why], "code_not_reachable")
        end
        fixed = f.affects.flat_map { |a| Array(a[:fixed_in]) }.uniq
        responses = []
        responses << "will_not_fix" if f.ignored
        responses << "update" if !f.ignored && !fixed.empty? && state != "not_affected"
        analysis[:response] = responses unless responses.empty?
        props = []
        props << { name: "exposure_audit:exposure", value: EXPOSURE_LABEL.fetch(verdict, verdict) }
        props << { name: "exposure_audit:malicious", value: "true" } if f.malicious?
        props << { name: "exposure_audit:cisa_kev_added", value: f.kev[:added].to_s } if f.kev
        props << { name: "exposure_audit:epss", value: f.epss[:score].to_s } if f.epss
        props << { name: "exposure_audit:fixed_in", value: fixed.first(5).join(", ") } unless fixed.empty?
        evidence.each { |path, line, _| props << { name: "exposure_audit:evidence", value: "#{path}:#{line}" } }
        {
          "bom-ref": "vuln-#{f.primary_id}", id: f.primary_id, source: source(f.primary_id),
          references: (f.all_ids - [f.primary_id]).map { |i| { id: i, source: source(i) } },
          ratings: [rating(f)].compact,
          description: (f.summary.to_s.empty? ? f.title : f.summary).to_s[0, 1000],
          published: f.published.to_s.empty? ? nil : "#{f.published}T00:00:00Z",
          analysis: analysis,
          affects: f.affects.map { |a| { ref: "urn:cdx:#{@serial}/1##{self.class.purl(a[:package], a[:version], a[:ecosystem], label: a[:ecosystem] == 'runtime' ? a[:package] : nil)}" } }.uniq,
          properties: props
        }.reject { |_, v| v.nil? || (v.respond_to?(:empty?) && v.empty?) }
      end

      def rating(f)
        sev = SEVERITY[f.severity.to_s.upcase]
        return nil unless sev || f.score

        method = case f.vector.to_s
                 when /\ACVSS:3\.1/ then "CVSSv31"
                 when /\ACVSS:3\.0/ then "CVSSv3"
                 when /\ACVSS:4/ then "CVSSv4"
                 else "other"
                 end
        { score: f.score, severity: sev || "unknown", method: method, vector: f.vector.to_s.empty? ? nil : f.vector }.reject { |_, v| v.nil? }
      end

      def source(id)
        case id.to_s
        when /\ACVE-/ then { name: "NVD", url: "https://nvd.nist.gov/vuln/detail/#{id}" }
        when /\AGHSA-/ then { name: "GitHub", url: "https://github.com/advisories/#{id}" }
        else { name: "OSV", url: "https://osv.dev/vulnerability/#{id}" }
        end
      end
  end
end
