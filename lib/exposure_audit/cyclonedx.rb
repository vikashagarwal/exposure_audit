# frozen_string_literal: true

require "securerandom"
require "time"

module ExposureAudit
  # CycloneDX 1.5 JSON:
  #   sbom  every package, runtime, service and base image found (sbom.cdx.json)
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

    def initialize(result)
      @r = result
      @serial = SecureRandom.uuid
      @time = (result.finished_at || Time.now).utc.iso8601
    end

    def sbom
      {
        bomFormat: "CycloneDX", specVersion: SPEC, serialNumber: "urn:uuid:#{@serial}", version: 1,
        metadata: metadata,
        components: components
      }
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
          c[:properties] << { name: "exposure_audit:source", value: p.lockfile.to_s } unless p.lockfile.to_s.empty?
          c[:properties] << { name: "exposure_audit:origin", value: p.origin.to_s } if p.origin && p.origin != :lockfile
          c[:properties] << { name: "exposure_audit:dependency", value: p.direct ? "direct" : "transitive" } unless p.direct.nil?
        end
        Array(@r.runtimes).each do |rt|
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

      def scope(dev)
        return nil if dev.nil?

        dev ? "excluded" : "required"
      end

      def vulnerability(f)
        verdict = f.exposure ? f.exposure[:verdict] : "Needs review"
        state = STATE.fetch(verdict, "in_triage")
        analysis = { state: state, detail: [f.exposure && f.exposure[:reason], f.ignored ? "Ignored in .exposure_audit.yml: #{f.ignored}" : nil].compact.join(" ") }
        # Installed only for development, test or build: the running app cannot reach it.
        analysis[:justification] = "code_not_reachable" if state == "not_affected"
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
