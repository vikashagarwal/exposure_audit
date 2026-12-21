# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "json"
require "digest"

# Added in 0.4.0: package checksums and the dependency graph in the CycloneDX SBOM, and the evidence lines and a
# justification for each kind of "not affected" in the VEX. Everything comes from the lockfiles; no network.
class SbomTest < Minitest::Test
  L = ExposureAudit::Lockfiles
  CDX = ExposureAudit::CycloneDx

  SHA512_A = Digest::SHA512.digest("a")
  SRI_A = "sha512-" + [SHA512_A].pack("m0")
  HEX_A = SHA512_A.unpack("H*").first
  SHA256_RACK = Digest::SHA256.hexdigest("rack")

  def with_files(files)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      yield ExposureAudit::Source.new(dir)
    end
  end

  def by_name(manifest)
    out = {}
    manifest.packages.each { |p| out[p.name] = p }
    out
  end

  GEMFILE_LOCK = <<~LOCK
    GEM
      remote: https://rubygems.org/
      specs:
        nokogiri (1.16.0-arm64-darwin)
          racc (~> 1.4)
        racc (1.8.1)
        rack (3.1.8)
        rails (8.0.1)
          rack (>= 2.2.4)

    PLATFORMS
      arm64-darwin

    DEPENDENCIES
      nokogiri
      rails

    CHECKSUMS
      nokogiri (1.16.0-arm64-darwin) sha256=#{'1' * 64}
      racc (1.8.1)
      rack (3.1.8) sha256=#{Digest::SHA256.hexdigest('rack')}
      rails (8.0.1) sha256=#{'2' * 64}

    BUNDLED WITH
       2.6.2
  LOCK

  def test_gemfile_lock_checksums
    with_files("Gemfile.lock" => GEMFILE_LOCK, "Gemfile" => "gem 'rails'\ngem 'nokogiri'\n") do |src|
      pk = by_name(L.parse_gemfile_lock(src.read("Gemfile.lock"), "Gemfile.lock", src))
      assert_equal "sha256=#{SHA256_RACK}", pk["rack"].integrity
      assert_equal "sha256=#{'2' * 64}", pk["rails"].integrity
      assert_nil pk["racc"].integrity, "no checksum listed"
      assert_nil pk["nokogiri"].integrity, "a platform build's checksum is not the plain gem's"
      assert_equal [{ alg: "SHA-256", content: SHA256_RACK }], CDX.hashes(pk["rack"].integrity)
    end
  end

  def test_npm_lockfile_v3_and_v1_integrity
    v3 = { "lockfileVersion" => 3, "packages" => {
      "" => { "dependencies" => { "a" => "^1" } },
      "node_modules/a" => { "version" => "1.0.0", "integrity" => SRI_A, "dependencies" => { "b" => "^2" } },
      "node_modules/b" => { "version" => "2.0.0" }
    } }
    v1 = { "lockfileVersion" => 1, "dependencies" => { "a" => { "version" => "1.0.0", "integrity" => SRI_A } } }
    with_files("package-lock.json" => JSON.generate(v3), "old/package-lock.json" => JSON.generate(v1)) do |src|
      pk = by_name(L.parse_npm(src.read("package-lock.json"), "package-lock.json", src))
      assert_equal SRI_A, pk["a"].integrity
      assert_nil pk["b"].integrity
      assert_equal SRI_A, by_name(L.parse_npm(src.read("old/package-lock.json"), "old/package-lock.json", src))["a"].integrity
    end
  end

  def test_yarn_pnpm_and_bun_integrity
    yarn = <<~YARN
      # yarn lockfile v1

      a@^1.0.0:
        version "1.0.0"
        resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"
        integrity #{SRI_A}
        dependencies:
          b "^2.0.0"

      b@^2.0.0:
        version "2.0.0"
        resolved "https://registry.yarnpkg.com/b/-/b-2.0.0.tgz"
    YARN
    pnpm = "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    resolution: {integrity: #{SRI_A}}\n    dev: false\n"
    bun = %({"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "^1"}}},
             "packages": {"a": ["a@1.0.0", "", {}, "#{SRI_A}"],}})
    files = { "y/yarn.lock" => yarn, "y/package.json" => '{"dependencies":{"a":"^1"}}',
              "p/pnpm-lock.yaml" => pnpm, "p/package.json" => '{"dependencies":{"a":"1.0.0"}}',
              "b/bun.lock" => bun }
    with_files(files) do |src|
      y = by_name(L.parse_yarn(src.read("y/yarn.lock"), "y/yarn.lock", src))
      assert_equal SRI_A, y["a"].integrity
      assert_nil y["b"].integrity, "the checksum belongs to its own entry only"
      assert_equal SRI_A, by_name(L.parse_pnpm(src.read("p/pnpm-lock.yaml"), "p/pnpm-lock.yaml", src))["a"].integrity
      assert_equal SRI_A, by_name(L.parse_bun(src.read("b/bun.lock"), "b/bun.lock", src))["a"].integrity
    end
  end

  def test_hash_decoding
    assert_equal [{ alg: "SHA-512", content: HEX_A }], CDX.hashes(SRI_A)
    sha1 = Digest::SHA1.digest("a")
    two = CDX.hashes("sha1-#{[sha1].pack('m0')} #{SRI_A}")
    assert_equal ["SHA-1", "SHA-512"], two.map { |h| h[:alg] }
    assert_equal [], CDX.hashes("sha512-not*base64")
    assert_equal [], CDX.hashes("sha512-#{['short'].pack('m0')}"), "a digest of the wrong length is dropped"
    assert_equal [], CDX.hashes("md5-abc")
    assert_equal [], CDX.hashes(nil)
  end

  def pkg(name, version, lockfile: "package-lock.json", direct: false, parents: [], integrity: nil, ecosystem: "npm")
    ExposureAudit::Package.new(name: name, version: version, ecosystem: ecosystem, lockfile: lockfile, direct: direct,
                               dev: false, parents: parents, origin: :lockfile, integrity: integrity)
  end

  def result(packages: [], findings: [])
    ExposureAudit::Scanner::Result.new(project: "/srv/shop", source_label: "x", started_at: Time.now, finished_at: Time.now,
                                       config_path: nil, scans: {}, manifests: [], packages: packages, findings: findings,
                                       runtimes: [], notes: [], history: nil)
  end

  def test_sbom_hashes_and_dependency_graph
    packages = [
      pkg("a", "1.0.0", direct: true, integrity: SRI_A),
      pkg("b", "2.0.0", parents: ["a"]),
      pkg("b", "3.0.0", parents: ["a"]),
      pkg("c", "1.0.0", parents: %w[b missing]),
      pkg("rack", "3.1.8", lockfile: "Gemfile.lock", direct: true, ecosystem: "RubyGems", integrity: "sha256=#{SHA256_RACK}"),
      pkg("a", "1.0.0", lockfile: "web/package-lock.json", direct: true)
    ]
    sbom = JSON.parse(JSON.generate(CDX.new(result(packages: packages)).sbom))
    comps = {}
    sbom["components"].each { |c| comps[c["bom-ref"]] = c }
    assert_equal [{ "alg" => "SHA-512", "content" => HEX_A }], comps["pkg:npm/a@1.0.0"]["hashes"],
                 "the checksum is kept when another lockfile lists the same package without one"
    assert_equal "SHA-256", comps["pkg:gem/rack@3.1.8"]["hashes"].first["alg"]
    refute comps["pkg:npm/b@2.0.0"].key?("hashes")

    deps = {}
    sbom["dependencies"].each { |d| deps[d["ref"]] = d["dependsOn"] }
    assert_equal "project", sbom["dependencies"].first["ref"]
    assert_equal %w[pkg:gem/rack@3.1.8 pkg:npm/a@1.0.0], deps["project"]
    assert_equal %w[pkg:npm/b@2.0.0 pkg:npm/b@3.0.0], deps["pkg:npm/a@1.0.0"], "a parent name links to each version"
    assert_equal ["pkg:npm/c@1.0.0"], deps["pkg:npm/b@2.0.0"]
    assert_equal [], deps["pkg:npm/c@1.0.0"]
    refs = comps.keys + ["project"]
    sbom["dependencies"].each do |d|
      assert_includes refs, d["ref"]
      d["dependsOn"].each { |x| assert_includes refs, x, "every graph ref is a component" }
    end
  end

  def finding(id, exposure)
    ExposureAudit::Finding.new(id: id, aliases: [], kind: :package, title: "t", severity: "HIGH",
                               affects: [{ package: "a", version: "1.0.0", ecosystem: "npm", lockfile: "package-lock.json", fixed_in: [] }],
                               exposure: exposure)
  end

  def test_vex_evidence_and_justifications
    used = finding("CVE-1", verdict: "Yes", reason: "The app calls `_.template`.",
                            evidence: [["app/javascript/a.js", 12, "  _.template(x)  "], ["app/views/x.html.erb", 3, "t"],
                                       ["lib/b.js", 4, "y"], ["lib/c.js", 5, "z"]])
    dev = finding("CVE-2", verdict: "Unlikely", why: :environment, reason: "Only a development dependency.", evidence: [])
    unused = finding("CVE-3", verdict: "Unlikely", why: :unused, reason: "No page loads the copy.", evidence: [])
    tooling = finding("CVE-4", verdict: "Unlikely", why: :tooling, reason: "Only in script/.", evidence: [])
    old = finding("CVE-5", verdict: "Unlikely", reason: "From an older report.", evidence: [])
    review = finding("CVE-6", verdict: "Needs review", reason: "A server image.", evidence: [])
    vex = JSON.parse(JSON.generate(CDX.new(result(findings: [used, dev, unused, tooling, old, review])).vex))["vulnerabilities"]
    by = {}
    vex.each { |v| by[v["id"]] = v }

    detail = by["CVE-1"]["analysis"]["detail"]
    assert_includes detail, "Evidence: app/javascript/a.js:12 _.template(x) | app/views/x.html.erb:3 t | lib/b.js:4 y"
    refute_includes detail, "lib/c.js", "at most three lines"
    ev = by["CVE-1"]["properties"].select { |p| p["name"] == "exposure_audit:evidence" }.map { |p| p["value"] }
    assert_equal ["app/javascript/a.js:12", "app/views/x.html.erb:3", "lib/b.js:4"], ev

    assert_equal "requires_environment", by["CVE-2"]["analysis"]["justification"]
    assert_equal "code_not_reachable", by["CVE-3"]["analysis"]["justification"]
    assert_equal "code_not_reachable", by["CVE-4"]["analysis"]["justification"]
    assert_equal "code_not_reachable", by["CVE-5"]["analysis"]["justification"], "no reason recorded: the old default"
    assert_equal "in_triage", by["CVE-6"]["analysis"]["state"]
    refute by["CVE-6"]["analysis"].key?("justification"), "CycloneDX allows a justification only for not_affected"
    refute_includes by["CVE-2"]["analysis"]["detail"], "Evidence:"
  end

  def test_every_not_affected_verdict_says_why
    text = File.read(File.expand_path("../lib/exposure_audit/exposure.rb", __dir__))
    lines = text.lines.grep(/verdict: "Unlikely"/)
    refute_empty lines
    lines.each { |l| assert_match(/why: :(environment|tooling|unused)\b/, l, "missing why: #{l.strip[0, 100]}") }
  end

  def test_package_json_output_leaves_the_checksum_out
    h = pkg("a", "1.0.0", integrity: SRI_A).to_h
    refute h.key?(:integrity), "report.json stays the same size"
    assert_equal "a", h[:name]
  end
end
