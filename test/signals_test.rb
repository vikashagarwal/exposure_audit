# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "json"

# Added in 0.3.0: known-exploited (CISA KEV) and EPSS flags, malicious packages, server and base OS images in
# Dockerfiles and compose files, and the CycloneDX SBOM and VEX reports. No test touches the network: Http is stubbed.
class SignalsTest < Minitest::Test
  R = ExposureAudit::Runtimes
  Http = ExposureAudit::Http

  def with_files(files)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      yield dir
    end
  end

  # Answers Http.get_json / post_json from a block (url, body) instead of the network; unknown URLs fail the test.
  def with_http(get:, post: ->(_url, _body) { flunk "unexpected POST" })
    sc = Http.singleton_class
    sc.send(:alias_method, :__real_get_json, :get_json)
    sc.send(:alias_method, :__real_post_json, :post_json)
    sc.send(:define_method, :get_json) { |url, **_kw| get.call(url) }
    sc.send(:define_method, :post_json) { |url, body, **_kw| post.call(url, body) }
    yield
  ensure
    sc.send(:alias_method, :get_json, :__real_get_json)
    sc.send(:alias_method, :post_json, :__real_post_json)
    sc.send(:remove_method, :__real_get_json)
    sc.send(:remove_method, :__real_post_json)
  end

  def finding(id, aliases: [], **kw)
    ExposureAudit::Finding.new(id: id, aliases: aliases, kind: :package, title: "t", severity: "HIGH",
                               affects: [{ package: "x", version: "1.0.0", ecosystem: "npm", lockfile: "package-lock.json", fixed_in: ["1.0.1"] }],
                               exposure: { verdict: "Likely", reason: "Ships.", evidence: [] }, **kw)
  end

  # ---------------------------------------------------------------- images

  def test_image_references
    assert_equal [["postgresql", "16.4"], ["alpine", "3.20"]], R.image_pins("postgres:16.4-alpine3.20")
    assert_equal [["mysql", "8.0.36"]], R.image_pins("docker.io/library/mysql:8.0.36@sha256:#{'a' * 64}")
    assert_equal [["redis", "7"]], R.image_pins("redis:${REDIS_VERSION:-7}")
    assert_equal [["elasticsearch", "8.13.4"]], R.image_pins("docker.elastic.co/elasticsearch/elasticsearch:8.13.4")
    assert_equal [["debian", "12"]], R.image_pins("ruby:3.3.1-slim-bookworm")
    assert_equal [["debian", "11"]], R.image_pins("debian:bullseye-slim")
    assert_equal [["ubuntu", "22.04"]], R.image_pins("ubuntu:jammy-20240101")
    assert_equal [["alpine", "3.19.1"]], R.image_pins("alpine:3.19.1")
    assert_equal [["postgresql", "16"]], R.image_pins("postgres:16")
    assert_equal [], R.image_pins("localhost:5000/postgres:16"), "private registries are not Docker Hub images"
    assert_equal [], R.image_pins("postgres")
    assert_equal [], R.image_pins("postgres:latest")
    assert_equal [], R.image_pins("redis:$TAG")
    assert_equal [], R.image_pins("myorg/app:1.2.3")
  end

  def test_services_found_in_dockerfiles_and_compose_files
    files = {
      "Dockerfile" => "FROM ruby:3.3.1-slim-bookworm AS build\nFROM --platform=linux/amd64 nginx:1.25.3-alpine3.18\n",
      "docker-compose.yml" => "services:\n  db:\n    image: postgres:15\n  cache:\n    image: \"redis:7.2.4\"\n  app:\n    build: .\n",
      "README.md" => "image: mysql:5.7\n"
    }
    with_files(files) do |dir|
      pins = R.detect_services(ExposureAudit::Source.new(dir)).map { |p| [p.runtime, p.version, p.where] }.sort
      assert_equal [["alpine", "3.18", ["Dockerfile"]], ["debian", "12", ["Dockerfile"]], ["nginx", "1.25.3", ["Dockerfile"]],
                    ["postgresql", "15", ["docker-compose.yml"]], ["redis", "7.2.4", ["docker-compose.yml"]]], pins
    end
  end

  def test_service_support_line
    cycles = [{ "cycle" => "8.4", "latest" => "8.4.3", "eol" => "2032-04-30" },
              { "cycle" => "8.0", "latest" => "8.0.40", "eol" => "2026-04-30" },
              { "cycle" => "5.7", "latest" => "5.7.44", "eol" => "2023-10-31" }]
    with_http(get: ->(url) { assert_includes url, "/mysql.json"; cycles }) do
      e = R.service_eol(R::Pin.new(runtime: "mysql", version: "8.0.36", where: ["x"]))
      assert_equal "8.0", e[:line]
      assert e[:ended]
      assert e[:behind]
      e = R.service_eol(R::Pin.new(runtime: "mysql", version: "8", where: ["x"]))
      assert_equal "8.4", e[:line], "a major-only tag pulls the newest line in it"
      refute e[:ended]
      refute R.service_eol(R::Pin.new(runtime: "mysql", version: "9.1", where: ["x"]))[:known]
    end
    es = [{ "cycle" => "9.0", "latest" => "9.0.4", "eol" => false }, { "cycle" => "8.19", "latest" => "8.19.2", "eol" => false },
          { "cycle" => "8.16", "latest" => "8.16.6", "eol" => "2025-06-30" }, { "cycle" => "7", "latest" => "7.17.29", "eol" => "2026-01-15" }]
    with_http(get: ->(_url) { es }) do
      e = R.service_eol(R::Pin.new(runtime: "elasticsearch", version: "8.5.2", where: ["x"]))
      assert e[:known], "older than every listed 8.x line, and the oldest listed one has ended"
      assert e[:ended]
      assert_equal "8.5", e[:line]
      assert_includes e[:eol], "2025-06-30"
      refute R.service_eol(R::Pin.new(runtime: "elasticsearch", version: "8.17.0", where: ["x"]))[:known]
      assert_equal "7", R.service_eol(R::Pin.new(runtime: "elasticsearch", version: "7.10.2", where: ["x"]))[:line]
    end
    assert R.cve_checkable?(R::Pin.new(runtime: "redis", version: "7.2.4", where: []))
    refute R.cve_checkable?(R::Pin.new(runtime: "redis", version: "7.2", where: []))
    refute R.cve_checkable?(R::Pin.new(runtime: "alpine", version: "3.19.1", where: []))
  end

  def test_service_cves_from_every_cpe_once
    cve = { "id" => "CVE-2023-1", "descriptions" => [{ "lang" => "en", "value" => "nginx bug" }],
            "configurations" => [{ "nodes" => [{ "cpeMatch" => [{ "vulnerable" => true, "criteria" => "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                                                  "versionEndExcluding" => "1.25.4" }] }] }] }
    seen = []
    nvd = lambda do |url|
      seen << url[/virtualMatchString=([^&]+)/, 1]
      { "vulnerabilities" => url.include?(":f5:") ? [{ "cve" => cve }] : [], "resultsPerPage" => 1, "totalResults" => 1 }
    end
    with_http(get: nvd) do
      found = R.nvd_findings(R::Pin.new(runtime: "nginx", version: "1.25.3", where: ["Dockerfile"]))
      assert_equal ["CVE-2023-1"], found.map(&:id)
      assert_equal :service, found.first.affects.first[:origin]
      assert_equal "nginx", found.first.affects.first[:package]
    end
    assert_equal 2, seen.size
    verdict = ExposureAudit::Exposure.new(ExposureAudit::Source.new(Dir.pwd), []).assess(
      ExposureAudit::Finding.new(id: "CVE-2023-1", kind: :runtime, affects: [{ package: "nginx", version: "1.25.3", origin: :service }])
    )
    assert_equal "Needs review", verdict[:verdict]
  end

  # ---------------------------------------------------------------- KEV and EPSS

  def test_known_exploited_and_epss
    kev = { "vulnerabilities" => [{ "cveID" => "CVE-2021-44228", "dateAdded" => "2021-12-10", "dueDate" => "2021-12-24",
                                    "knownRansomwareCampaignUse" => "Known", "vulnerabilityName" => "Log4j" }] }
    asked = []
    get = lambda do |url|
      if url.include?("cisa.gov") then kev
      else
        asked << url
        { "data" => [{ "cve" => "CVE-2021-44228", "epss" => "0.97", "percentile" => "0.9999" },
                     { "cve" => "CVE-2020-11022", "epss" => "0.0123", "percentile" => "0.85" }] }
      end
    end
    a = finding("GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"])
    b = finding("CVE-2020-11022")
    c = finding("GHSA-only-1111-2222")
    notes = with_http(get: get) { ExposureAudit::Exploits.annotate([a, b, c]) }
    assert_empty notes
    assert_equal 1, asked.size, "one EPSS request for up to 100 CVEs"
    assert_includes asked.first, "CVE-2020-11022,CVE-2021-44228"
    refute_includes asked.first, "GHSA"
    assert_equal "2021-12-10", a.kev[:added]
    assert a.kev[:ransomware]
    assert_equal 0.97, a.epss[:score]
    assert_nil b.kev
    assert_equal 0.0123, b.epss[:score]
    assert_nil c.kev
    assert_nil c.epss
    assert_includes ExposureAudit::Exploits.label(a), "KNOWN EXPLOITED"
    assert_includes ExposureAudit::Exploits.label(a), "EPSS 97.0%"
  end

  def test_exploit_lookup_failure_is_a_note_not_an_error
    notes = with_http(get: ->(_url) { raise ExposureAudit::Error, "offline" }) do
      ExposureAudit::Exploits.annotate([finding("CVE-2020-11022")])
    end
    assert_equal 2, notes.size
    assert notes.all? { |n| n.include?("offline") }
  end

  def test_merge_keeps_kev_and_epss
    a = finding("GHSA-1")
    b = finding("GHSA-1", kev: { added: "2024-01-01" }, epss: { score: 0.5, percentile: 0.9 })
    a.merge!(b)
    assert_equal "2024-01-01", a.kev[:added]
    assert_equal 0.5, a.epss[:score]
  end

  # ---------------------------------------------------------------- full scan: malicious, services, exploits

  def test_scan_reports_malicious_package_kev_and_services
    lock = { "name" => "app", "lockfileVersion" => 3, "packages" => {
      "" => { "name" => "app", "devDependencies" => { "evil-pkg" => "1.0.0" } },
      "node_modules/evil-pkg" => { "version" => "1.0.0", "dev" => true }
    } }
    files = { "package-lock.json" => JSON.generate(lock), "package.json" => '{"devDependencies":{"evil-pkg":"1.0.0"}}',
              "docker-compose.yml" => "services:\n  db:\n    image: postgres:16\n" }
    mal = { "id" => "MAL-2025-1234", "summary" => "Malicious code in evil-pkg (npm)", "details" => "Steals tokens.",
            "affected" => [{ "package" => { "name" => "evil-pkg", "ecosystem" => "npm" }, "versions" => ["1.0.0"] }] }
    get = lambda do |url|
      case url
      when %r{osv\.dev/v1/vulns/MAL-2025-1234} then mal
      when /endoflife\.date/ then [{ "cycle" => "16", "latest" => "16.6", "eol" => "2028-11-09" }]
      when /cisa\.gov/ then { "vulnerabilities" => [] }
      else flunk "unexpected GET #{url}"
      end
    end
    post = ->(_url, _body) { { "results" => [{ "vulns" => [{ "id" => "MAL-2025-1234" }] }] } }
    with_files(files) do |dir|
      config = ExposureAudit::Config.new("scans" => { "bundler_audit" => false, "npm_audit" => false, "brakeman" => false })
      result = with_http(get: get, post: post) { ExposureAudit::Scanner.new(dir, config).run }
      f = result.findings.find(&:malicious?)
      assert f, "the MAL- advisory is reported"
      assert_equal "CRITICAL", f.severity
      assert_equal "Yes", f.exposure[:verdict], "malware is exposed even as a dev dependency"
      assert_includes f.exposure[:reason], "compromised"
      assert_equal 1, result.counts[:malicious]
      assert_equal 0, result.counts[:known_exploited]
      pg = result.runtimes.find { |r| r[:runtime] == "postgresql" }
      assert_equal "PostgreSQL", pg[:label]
      assert_equal "service", pg[:kind]
      assert_equal "16", pg[:eol][:line]
      assert_includes pg[:note], "Only the 16 line is pinned"
      assert_equal "1 image versions", result.scans["services"]
      assert result.scans.key?("exploits")

      out = File.join(dir, "out")
      written = ExposureAudit::Report.new(result, config).write(out, %w[html md json sarif cyclonedx vex])
      assert_equal %w[index.html report.md report.json report.sarif sbom.cdx.json vex.cdx.json packages.csv].sort,
                   written.map { |w| File.basename(w) }.sort
      md = File.read(File.join(out, "report.md"))
      assert_includes md, "**Malicious packages: 1**"
      assert_includes md, "**MALICIOUS**"
      assert_includes md, "| PostgreSQL | 16 |"
      html = File.read(File.join(out, "index.html"))
      assert_includes html, "MALICIOUS"
      assert_includes html, "Known exploited"
      sarif = JSON.parse(File.read(File.join(out, "report.sarif")))
      assert_includes sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"], "malicious"
      assert JSON.parse(File.read(File.join(out, "report.json")))["findings"].first["malicious"]

      sbom = JSON.parse(File.read(File.join(out, "sbom.cdx.json")))
      vex = JSON.parse(File.read(File.join(out, "vex.cdx.json")))
      assert_equal "CycloneDX", sbom["bomFormat"]
      assert_equal "1.5", sbom["specVersion"]
      refs = sbom["components"].map { |c| c["bom-ref"] }
      assert_includes refs, "pkg:npm/evil-pkg@1.0.0"
      assert_includes refs, "pkg:generic/postgresql@16"
      evil = sbom["components"].find { |c| c["name"] == "evil-pkg" }
      assert_equal "excluded", evil["scope"]
      assert_equal "application", sbom["components"].find { |c| c["name"] == "PostgreSQL" }["type"]
      v = vex["vulnerabilities"].first
      assert_equal "MAL-2025-1234", v["id"]
      assert_equal "exploitable", v["analysis"]["state"]
      serial = sbom["serialNumber"].sub("urn:uuid:", "")
      assert_equal ["urn:cdx:#{serial}/1#pkg:npm/evil-pkg@1.0.0"], v["affects"].map { |x| x["ref"] }
    end
  end

  # ---------------------------------------------------------------- CycloneDX details

  def test_purls
    cdx = ExposureAudit::CycloneDx
    assert_equal "pkg:gem/rails@7.1.3", cdx.purl("rails", "7.1.3", "RubyGems")
    assert_equal "pkg:npm/%40babel/core@7.24.0", cdx.purl("@babel/core", "7.24.0", "npm")
    assert_equal "pkg:pypi/django-rest-framework@3.15.1", cdx.purl("Django_Rest_Framework", "3.15.1", "PyPI")
    assert_equal "pkg:github/actions/checkout@v4.1.1", cdx.purl("actions/checkout", "v4.1.1", "GitHub Actions")
    assert_equal "pkg:github/github/codeql-action@v3.25.0#upload-sarif", cdx.purl("github/codeql-action/upload-sarif", "v3.25.0", "GitHub Actions")
    assert_equal "pkg:generic/node.js@20.11.1", cdx.purl("Node.js", "20.11.1", "runtime", label: "Node.js")
    assert_equal "pkg:npm/left-pad", cdx.purl("left-pad", "", "npm")
  end

  def test_vex_states
    yes = finding("CVE-1", exposure: { verdict: "Yes", reason: "Loaded.", evidence: [] })
    safe = finding("CVE-2", exposure: { verdict: "Unlikely", reason: "Dev only.", evidence: [] })
    review = finding("CVE-3", exposure: { verdict: "Needs review", reason: "Config.", evidence: [] })
    ignored = finding("CVE-4", exposure: { verdict: "Likely", reason: "Ships.", evidence: [] })
    ignored.ignored = "behind VPN"
    code = ExposureAudit::Finding.new(id: "BRAKEMAN-1", kind: :code, title: "SQL", severity: "HIGH", affects: [],
                                      exposure: { verdict: "Yes", reason: "r", evidence: [] })
    result = ExposureAudit::Scanner::Result.new(project: "/p", source_label: "x", started_at: Time.now, finished_at: Time.now, config_path: nil,
                                                scans: {}, manifests: [], packages: [], findings: [yes, safe, review, ignored, code],
                                                runtimes: [], notes: [], history: nil)
    vex = JSON.parse(JSON.generate(ExposureAudit::CycloneDx.new(result).vex))["vulnerabilities"]
    by = vex.map { |v| [v["id"], v["analysis"]] }.to_h
    assert_equal 4, vex.size, "Brakeman findings are not components, so they stay out of the VEX"
    assert_equal "exploitable", by["CVE-1"]["state"]
    assert_equal ["update"], by["CVE-1"]["response"]
    assert_equal "not_affected", by["CVE-2"]["state"]
    assert_equal "code_not_reachable", by["CVE-2"]["justification"]
    assert_nil by["CVE-2"]["response"]
    assert_equal "in_triage", by["CVE-3"]["state"]
    assert_equal ["will_not_fix"], by["CVE-4"]["response"]
    assert_includes by["CVE-4"]["detail"], "behind VPN"
    assert_equal "high", vex.first["ratings"].first["severity"]
  end

  def test_new_scans_and_formats_are_known
    %w[services exploits].each { |s| assert_includes ExposureAudit::Config::SCANS, s }
    %w[cyclonedx vex].each { |f| assert_includes ExposureAudit::Config::FORMATS, f }
    config = ExposureAudit::Config.new("scans" => { "services" => false, "exploits" => false })
    refute config.scan?(:services)
    refute config.scan?(:exploits)
  end
end
