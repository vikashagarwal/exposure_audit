# frozen_string_literal: true

require_relative "test_helper"
require "json"
require "tmpdir"
require "fileutils"
require "minitest/mock"

# Node.js from 0.x to the newest: the three package-lock formats (npm 5-6, 7-8, 9+), every way a project
# pins its Node version, and npm audit from npm 5 (no audit) through npm 6 (old JSON) to npm 7+.
class NodeVersionsTest < Minitest::Test
  R = ExposureAudit::Runtimes
  T = ExposureAudit::Tools
  L = ExposureAudit::Lockfiles

  # The same tree in each lockfile format: example-lib (direct) -> example-dep, a dev tool, an alias
  # (old-lib = example-old@2.0.0) and a git dependency.
  V1 = {
    "name" => "app", "version" => "1.0.0", "lockfileVersion" => 1, "requires" => true,
    "dependencies" => {
      "example-lib" => { "version" => "1.0.0", "requires" => { "example-dep" => "^3.0.0" },
                         "dependencies" => { "example-dep" => { "version" => "3.1.0" } } },
      "example-dev" => { "version" => "5.0.0", "dev" => true },
      "old-lib" => { "version" => "npm:example-old@2.0.0" },
      "git-lib" => { "version" => "git+https://example.com/git-lib.git#0123abc" }
    }
  }.freeze
  PACKAGES = {
    "" => { "name" => "app", "dependencies" => { "example-lib" => "^1.0.0", "old-lib" => "npm:example-old@^2.0.0",
                                                 "git-lib" => "git+https://example.com/git-lib.git" },
            "devDependencies" => { "example-dev" => "^5.0.0" } },
    "node_modules/example-lib" => { "version" => "1.0.0", "dependencies" => { "example-dep" => "^3.0.0" } },
    "node_modules/example-lib/node_modules/example-dep" => { "version" => "3.1.0" },
    "node_modules/example-dev" => { "version" => "5.0.0", "dev" => true },
    "node_modules/old-lib" => { "name" => "example-old", "version" => "2.0.0" },
    "node_modules/git-lib" => { "version" => "1.4.0", "resolved" => "git+ssh://git@example.com/git-lib.git#0123abc" }
  }.freeze

  def parse(data)
    L.parse_npm(JSON.generate(data), "package-lock.json", nil)
  end

  def test_all_three_lockfile_formats_give_the_same_packages
    v1 = parse(V1)
    v2 = parse("lockfileVersion" => 2, "packages" => PACKAGES, "dependencies" => V1["dependencies"])
    v3 = parse("lockfileVersion" => 3, "packages" => PACKAGES)
    expected = [%w[example-dep 3.1.0], %w[example-dev 5.0.0], %w[example-lib 1.0.0], %w[example-old 2.0.0]]
    assert_equal expected, v1.packages.map { |p| [p.name, p.version] }.sort, "lockfileVersion 1: alias resolved, git dep left out"
    [v2, v3].each do |m|
      assert_equal expected + [%w[git-lib 1.4.0]], m.packages.map { |p| [p.name, p.version] }.sort
    end
    [v1, v3].each do |m|
      by = {}
      m.packages.each { |p| by[p.name] = p }
      assert by["example-lib"].direct
      refute by["example-dep"].direct
      assert_equal ["example-lib"], by["example-dep"].parents
      assert_equal true, by["example-dev"].dev
    end
  end

  def with_files(files)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      yield ExposureAudit::Source.new(dir)
    end
  end

  def node_pins(files)
    with_files(files) { |src| R.detect(src, []).select { |p| p.runtime == "node" }.map { |p| [p.version, p.where] }.sort }
  end

  def test_every_way_a_project_pins_node
    assert_equal [["0.12.18", [".nvmrc"]]], node_pins(".nvmrc" => "v0.12.18\n")
    assert_equal [["18", [".nvmrc"]]], node_pins(".nvmrc" => "lts/hydrogen\n")
    assert_equal [], node_pins(".nvmrc" => "lts/*\n")
    assert_equal [], node_pins(".nvmrc" => "node\n")
    assert_equal [], node_pins(".nvmrc" => "iojs-v3.3.1\n"), "io.js is not Node.js"
    assert_equal [["20.11.1", [".node-version"]]], node_pins(".node-version" => "20.11.1")
    assert_equal [["22.12.0", [".tool-versions"]]], node_pins(".tool-versions" => "ruby 3.3.6\nnodejs 22.12.0\n")
    assert_equal [["24.1.0", [".tool-versions"]]], node_pins(".tool-versions" => "node 24.1.0\n"), "mise names it node"
    assert_equal [["14", ["package.json"]]], node_pins("package.json" => '{"engines": {"node": "14.x"}}')
    assert_equal [["16", ["package.json"]]], node_pins("package.json" => '{"engines": {"node": "^16.13.0"}}')
    assert_equal [], node_pins("package.json" => '{"engines": {"node": ">=14"}}'), "a minimum is not what runs"
    assert_equal [["18.19.0", ["package.json"]]], node_pins("package.json" => '{"volta": {"node": "18.19.0"}}')
    assert_equal [["10", ["Dockerfile"]], ["20.11.1", ["Dockerfile"]]],
                 node_pins("Dockerfile" => "FROM node:dubnium-alpine AS assets\nFROM node:20.11.1-bookworm-slim\n")
    assert_equal [], node_pins("Dockerfile" => "FROM node:lts-alpine\n")
    assert_equal [["16", ["docker-compose.yml"]]], node_pins("docker-compose.yml" => "services:\n  js:\n    image: node:gallium\n")
  end

  def test_end_of_life_for_node_0x_without_endoflife_date
    pin = R::Pin.new(runtime: "node", version: "0.12.18", where: [".nvmrc"])
    info = R.eol_info(pin)
    assert_equal "0.12", info[:line]
    assert info[:ended]
    assert_equal "2016-12-31", info[:eol]
  end

  def test_end_of_life_line_for_a_current_node
    cycles = [{ "cycle" => "18", "eol" => "2025-04-30", "latest" => "18.20.8" }]
    ExposureAudit::Http.stub(:get_json, cycles) do
      info = R.eol_info(R::Pin.new(runtime: "node", version: "18.19.0", where: [".nvmrc"]))
      assert_equal "18", info[:line]
      assert info[:ended]
      assert info[:behind]
    end
  end

  NPM6 = {
    "actions" => [], "metadata" => {},
    "advisories" => { "1001" => {
      "id" => 1001, "module_name" => "example-lib", "severity" => "high", "title" => "Example flaw",
      "url" => "https://github.com/advisories/GHSA-test-0000-0001", "github_advisory_id" => "GHSA-test-0000-0001",
      "cves" => [], "vulnerable_versions" => "<1.2.0", "patched_versions" => ">=1.2.0", "overview" => "Details.",
      "findings" => [{ "version" => "1.0.0", "paths" => ["example-lib"], "dev" => false }],
      "cvss" => { "score" => 7.5, "vectorString" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }
    } }
  }.freeze
  NPM7 = {
    "auditReportVersion" => 2,
    "vulnerabilities" => { "example-lib" => {
      "name" => "example-lib", "severity" => "high", "range" => "<1.2.0",
      "via" => [{ "source" => 1001, "name" => "example-lib", "title" => "Example flaw", "severity" => "high",
                  "url" => "https://github.com/advisories/GHSA-test-0000-0001", "range" => "<1.2.0",
                  "cvss" => { "score" => 7.5, "vectorString" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" } }],
      "fixAvailable" => { "name" => "example-lib", "version" => "1.2.0" }
    } }
  }.freeze

  def test_npm_6_and_npm_7_reports_give_the_same_finding
    m = parse(V1)
    [T.npm6_findings(NPM6, m), T.npm_findings(NPM7, m)].each do |findings|
      assert_equal 1, findings.size
      f = findings.first
      assert_equal "GHSA-test-0000-0001", f.id
      assert_equal "HIGH", f.severity
      assert_equal 7.5, f.score
      assert_equal [["example-lib", "1.0.0"]], f.affects.map { |a| [a[:package], a[:version]] }
      refute_empty f.affects.first[:fixed_in]
    end
  end

  def test_npm_6_dev_flag_comes_from_the_lockfile_when_the_report_has_none
    m = parse(V1)
    report = { "advisories" => { "7" => { "id" => 7, "module_name" => "example-dev", "severity" => "moderate", "title" => "Dev flaw",
                                          "url" => "https://github.com/advisories/GHSA-test-0000-0002",
                                          "findings" => [{ "version" => "5.0.0", "paths" => ["example-dev"] }] } } }
    assert_equal true, T.npm6_findings(report, m).first.affects.first[:dev]
  end

  # One advisory on example-lib, and its installed copies: [version, dev].
  def affected(range, copies, npm6: false)
    packages = { "" => { "name" => "app" } }
    copies.each_with_index do |(version, dev), i|
      packages[i.zero? ? "node_modules/example-lib" : "node_modules/parent-#{i}/node_modules/example-lib"] = { "version" => version, "dev" => dev }
    end
    report = Marshal.load(Marshal.dump(npm6 ? NPM6 : NPM7))
    if npm6 then report["advisories"]["1001"].merge!("vulnerable_versions" => range, "findings" => [])
    else report["vulnerabilities"]["example-lib"]["via"][0]["range"] = range
    end
    findings = T.public_send(npm6 ? :npm6_findings : :npm_findings, report, parse("lockfileVersion" => 3, "packages" => packages))
    assert_equal 1, findings.size
    findings.first.affects.map { |a| [a[:version], a[:dev]] }
  end

  def test_only_the_copies_in_the_advisorys_range_are_affected
    [false, true].each do |npm6|
      assert_equal [["11.0.13", nil]], affected(">=11.0.0 <11.0.14", [["11.0.13", false], ["3.1.5", false]], npm6: npm6)
      assert_equal [["11.0.13", nil], ["3.1.5", nil]], affected("<3.1.6 || >=11.0.0 <11.0.14", [["11.0.13", false], ["3.1.5", false], ["5.0.0", false]], npm6: npm6)
      assert_equal [["11.0.13", true]], affected(">=11.0.0 <11.0.14", [["11.0.13", true], ["3.1.5", false]], npm6: npm6), "only the development copy"
      assert_equal [["11.0.13", nil]], affected(">=11.0.0 <11.0.14", [["11.0.13", false], ["3.1.5", true]], npm6: npm6)
    end
  end

  def test_a_copy_is_left_out_only_when_that_is_certain
    both = [["2.0.0", false], ["1.0.0", false]]
    all = [["2.0.0", nil], ["1.0.0", nil]]
    assert_equal all, affected("github:example/lib", both), "a range it cannot read"
    assert_equal all, affected(nil, both), "no range"
    assert_equal all, affected(">=3.0.0", both), "npm found one, so the finding stays"
  end

  def test_a_pre_release_at_the_edge_of_the_range_stays
    ["<2.0.0-beta.3", "<2.0.0", "<2", "1.0.0 - 2.0.0-beta.3"].each do |range|
      assert_equal [["2.0.0-beta.1", nil], ["1.0.0", nil]], affected(range, [["2.0.0-beta.1", false], ["1.0.0", false]]), range
    end
    # Elsewhere the numbers alone decide.
    assert_equal [["11.0.1", nil]], affected(">=11.0.0-alpha.1 <11.0.2", [["11.0.1", false], ["3.1.5", false]])
    assert_equal [["1.0.0", nil]], affected("<2.0.0", [["3.0.0-rc.1", false], ["1.0.0", false]])
  end

  # A stand-in npm on PATH that answers --version and prints a canned audit report, and logs its arguments.
  def with_fake_npm(version, report)
    skip "uses a POSIX shell script as npm" if Gem.win_platform?
    Dir.mktmpdir do |bin|
      File.write(File.join(bin, "report.json"), JSON.generate(report))
      File.write(File.join(bin, "npm"), <<-SH)
#!/bin/sh
echo "$@" >> "#{bin}/args.log"
if [ "$1" = "--version" ]; then echo "#{version}"; exit 0; fi
cat "#{bin}/report.json"
exit 1
      SH
      File.chmod(0o755, File.join(bin, "npm"))
      path = ENV["PATH"]
      ENV["PATH"] = "#{bin}#{File::PATH_SEPARATOR}#{path}"
      begin
        yield File.join(bin, "args.log")
      ensure
        ENV["PATH"] = path
      end
    end
  end

  def audit(lock, omit_dev: true)
    config = ExposureAudit::Config.new
    config["npm_audit"]["omit_dev"] = omit_dev
    findings = note = nil
    with_files("package.json" => '{"name": "app"}', "package-lock.json" => JSON.generate(lock)) do |src|
      findings, note = T.npm_audit(src, [L.parse_npm(JSON.generate(lock), "package-lock.json", nil)], config)
    end
    [findings, note]
  end

  def lockfile(kind)
    ExposureAudit::Manifest.new(path: "x", kind: kind, packages: [], unpinned: [], error: nil)
  end

  def test_without_a_package_lock_there_is_nothing_to_check
    path = ENV["PATH"]
    ENV["PATH"] = "" # no npm either: it is not needed
    config = ExposureAudit::Config.new
    assert_equal [[], nil, "none found: no package-lock.json"], T.npm_audit(nil, [lockfile(:gemfile_lock)], config)
    findings, note, status = T.npm_audit(nil, [lockfile(:yarn)], config)
    assert_empty findings
    assert_match(%r{1 yarn/pnpm/bun lockfile\(s\) were checked through OSV\.dev only}, note)
    assert_equal "none found: no package-lock.json", status, "a yarn app's badge must not say partly checked"
  ensure
    ENV["PATH"] = path
  end

  def test_a_yarn_lock_beside_a_clean_package_lock_is_no_failure
    with_fake_npm("6.14.18", { "advisories" => {} }) do
      with_files("package.json" => "{}", "package-lock.json" => JSON.generate(V1)) do |src|
        locks = [L.parse_npm(JSON.generate(V1), "package-lock.json", nil), lockfile(:yarn)]
        findings, note, status = T.npm_audit(src, locks, ExposureAudit::Config.new)
        assert_empty findings
        assert_match(/OSV\.dev only/, note)
        assert_equal "0 advisories", status
      end
    end
  end

  def test_npm_5_has_no_audit
    with_fake_npm("5.6.0", {}) do |args|
      findings, note = audit(V1)
      assert_empty findings
      assert_match(/npm 5\.6\.0 has no audit command/, note)
      refute_match(/audit/, File.read(args))
    end
  end

  def test_npm_6_reads_the_old_report_and_takes_production
    with_fake_npm("6.14.18", NPM6) do |args|
      findings, note = audit(V1)
      assert_nil note
      assert_equal ["GHSA-test-0000-0001"], findings.map(&:id)
      assert_match(/audit --json --package-lock-only --production/, File.read(args))
    end
  end

  def test_npm_6_cannot_read_lockfile_version_3
    with_fake_npm("6.14.18", NPM6) do |args|
      findings, note = audit({ "lockfileVersion" => 3, "packages" => PACKAGES })
      assert_empty findings
      assert_match(/npm 6 cannot read lockfileVersion 3/, note)
      refute_match(/audit/, File.read(args))
    end
  end

  def test_npm_7_and_newer_take_omit_dev
    with_fake_npm("10.9.2", NPM7) do |args|
      findings, note = audit({ "lockfileVersion" => 3, "packages" => PACKAGES })
      assert_nil note
      assert_equal ["GHSA-test-0000-0001"], findings.map(&:id)
      assert_match(/audit --json --package-lock-only --omit=dev/, File.read(args))
    end
  end
end
