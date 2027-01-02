# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "json"

# Added in 0.4.0: the "Fix first" plan (one action per vulnerable package) and "What was checked" (every scan,
# and whether it ran), in the reports and the command-line summary.
class RemediationTest < Minitest::Test
  RM = ExposureAudit::Remediation

  def finding(id, pkg: "jquery", version: "3.4.1", fixed: ["3.5.0"], verdict: "Likely", severity: "MODERATE", **kw)
    ExposureAudit::Finding.new(
      id: id, aliases: [], kind: :package, title: "t", severity: severity,
      affects: [{ package: pkg, version: version, ecosystem: "npm", lockfile: "package-lock.json", fixed_in: fixed,
                  direct: kw.delete(:direct) || false, parents: kw.delete(:parents) || ["app-shell"] }],
      exposure: { verdict: verdict, reason: "Because.", evidence: kw.delete(:evidence) || [] }, **kw
    )
  end

  def result(findings, scans: {}, manifests: [], notes: [], runtimes: [])
    ExposureAudit::Scanner::Result.new(project: "/srv/shop", source_label: "files on disk", started_at: Time.now,
                                       finished_at: Time.now, config_path: nil, scans: scans, manifests: manifests,
                                       packages: [], findings: findings, runtimes: runtimes, notes: notes, history: nil)
  end

  def test_lowest_fix_picks_the_release_line_above_the_installed_version
    assert_equal "3.5.0", RM.lowest_fix("3.4.1", ["3.5.0"])
    assert_equal "12.6.1", RM.lowest_fix("12.1.0", ["11.4.9", "12.6.1", "13.1.0"])
    assert_equal "11.4.9", RM.lowest_fix("10.2.0", ["13.1.0", "11.4.9", "12.6.1"])
    assert_nil RM.lowest_fix("3.4.1", [])
    assert_nil RM.lowest_fix("4.0.0", ["3.5.0"]), "nothing above the installed version"
    assert_equal "1.0.0", RM.lowest_fix("", ["1.0.0"]), "unknown installed version: the listed fix"
    assert_equal "2.0.0", RM.lowest_fix("v1.2.0", ["v2.0.0".sub("v", "")])
  end

  def test_plan_groups_by_package_and_orders_by_priority
    kev = finding("CVE-2020-11023", fixed: ["3.5.0"], verdict: "Likely", kev: { added: "2025-01-23" }, epss: { score: 0.02, percentile: 0.8 })
    same = finding("CVE-2020-11022", fixed: ["3.5.0"], verdict: "Yes", evidence: [["app/views/l.html.erb", 4, "x"]])
    later = finding("CVE-2019-11358", fixed: ["3.4.0"], verdict: "Likely") # already past: no target from it
    bootstrap = finding("CVE-2019-8331", pkg: "bootstrap", version: "4.1.3", fixed: ["4.3.1", "3.4.1"], verdict: "Yes",
                                         direct: true, severity: "HIGH")
    nofix = finding("GHSA-x", pkg: "abandoned", version: "1.0.0", fixed: [], verdict: "Needs review")
    dev = finding("CVE-9", pkg: "webpack", version: "4.0.0", verdict: "Unlikely")
    ignored = finding("CVE-8", pkg: "lodash", version: "4.17.15")
    ignored.ignored = "accepted"
    mal = finding("MAL-2026-1", pkg: "evil", version: "1.0.0", fixed: [], verdict: "Yes", severity: "CRITICAL")
    plan = RM.plan(result([mal, same, bootstrap, kev, later, nofix, dev, ignored]))

    assert_equal %w[evil jquery bootstrap abandoned], plan.map { |r| r[:package] }, "the findings' order; installed-only and ignored left out"
    evil, jq, bs, ab = plan
    assert_match(/\ARemove it: this package is malware/, evil[:action])
    assert evil[:malicious]
    assert_equal "Upgrade to 3.5.0 (fixes 2 of 3); no fix yet for the rest", jq[:action]
    assert_equal %w[CVE-2020-11022 CVE-2020-11023 CVE-2019-11358], jq[:advisories]
    assert_equal "Yes", jq[:exposure], "the strongest verdict of its advisories"
    assert_equal({ added: "2025-01-23" }, jq[:kev])
    assert_in_delta 0.02, jq[:epss]
    assert_equal ["app/views/l.html.erb:4"], jq[:evidence]
    assert_equal "via app-shell", jq[:path]
    assert_equal "Upgrade to 4.3.1", bs[:action]
    assert_equal "direct dependency", bs[:path]
    assert_equal "HIGH", bs[:severity]
    assert_equal "No fixed version yet: replace it, or limit how the app uses it", ab[:action]
  end

  def test_plan_for_a_runtime_uses_its_latest_patch
    f = ExposureAudit::Finding.new(id: "CVE-2025-1", aliases: [], kind: :runtime, title: "t", severity: "HIGH",
                                   affects: [{ package: "Ruby", version: "3.2.3", ecosystem: "runtime", lockfile: ".ruby-version", fixed_in: [] }],
                                   exposure: { verdict: "Needs review", reason: "r", evidence: [] })
    rt = [{ runtime: "ruby", label: "Ruby", version: "3.2.3", where: [".ruby-version"], eol: { latest: "3.2.9", known: true } }]
    assert_equal "Upgrade to 3.2.9 (the latest patch of its line)", RM.plan(result([f], runtimes: rt)).first[:action]
  end

  def with_config(yaml)
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, ".exposure_audit.yml"), yaml)
      yield ExposureAudit::Config.load(dir)
    end
  end

  def manifest(kind)
    ExposureAudit::Manifest.new(path: "x", kind: kind, packages: [], unpinned: [], error: nil)
  end

  def test_coverage_says_what_ran_what_was_off_and_what_failed
    with_config("scans:\n  brakeman: false\n  python: false\n") do |config|
      r = result([], scans: { "osv" => "12 package versions", "vendored_js" => "3 library versions", "bundled_js" => "0 library versions",
                              "assets" => "none found", "bundler_audit" => "9 advisories", "npm_audit" => "not run / failed",
                              "runtimes" => "2 pinned versions", "services" => "0 image versions", "exploits" => "failed",
                              "gem_diff" => "0 changed gems since HEAD", "npm_diff" => "0 changed npm packages since HEAD",
                              "exposure" => "done" },
                 manifests: [manifest(:gemfile_lock), manifest(:yarn), manifest(:npm)],
                 notes: ["npm-audit: npm was not found on the PATH; install Node.js"])
      cov = {}
      RM.coverage(r, config).each { |c| cov[c[:scan]] = c }
      assert_equal ExposureAudit::Config::SCANS, RM.coverage(r, config).map { |c| c[:scan] }, "every scan, in order"
      assert_equal [:ran, "1 file checked"], [cov["gems"][:state], cov["gems"][:detail]]
      assert_equal [:ran, "2 files checked"], [cov["npm"][:state], cov["npm"][:detail]]
      assert_equal :off, cov["python"][:state]
      assert_equal :off, cov["brakeman"][:state]
      assert_equal :none, cov["github_actions"][:state]
      assert_equal :none, cov["assets"][:state]
      assert_equal :none, cov["bundled_js"][:state]
      assert_equal :failed, cov["npm_audit"][:state]
      assert_match(/npm was not found/, cov["npm_audit"][:note])
      assert_equal :failed, cov["exploits"][:state]
      assert_equal %w[npm_audit exploits], RM.gaps(r, config).map { |g| g[:scan] }

      r.scans["bundler_audit"] = "0 advisories"
      assert_equal :ran, RM.coverage(r, config).find { |c| c[:scan] == "bundler_audit" }[:state], "it ran and found nothing"

      r.scans["osv"] = "failed"
      assert_equal :failed, RM.coverage(r, config).find { |c| c[:scan] == "gems" }[:state], "a lockfile counts as unchecked when OSV.dev failed"
    end
  end

  def test_reports_show_fix_first_and_what_was_checked
    with_config("scans:\n  brakeman: false\n") do |config|
      f = finding("CVE-2020-11023", kev: { added: "2025-01-23" })
      r = result([f], scans: { "osv" => "1 package versions", "npm_audit" => "not run / failed", "exposure" => "done" },
                      manifests: [manifest(:npm)])
      Dir.mktmpdir do |out|
        ExposureAudit::Report.new(r, config).write(out, %w[html md json])
        html = File.read(File.join(out, "index.html"), encoding: "UTF-8")
        md = File.read(File.join(out, "report.md"), encoding: "UTF-8")
        json = JSON.parse(File.read(File.join(out, "report.json"), encoding: "UTF-8"))
        assert_includes html, %(id="fix-first")
        assert_includes html, "Upgrade to 3.5.0"
        assert_includes html, %(href="#f-CVE-2020-11023")
        assert_includes html, %(id="f-CVE-2020-11023")
        assert_includes html, %(id="coverage")
        assert_match(/scans? did not run: [^<]*npm_audit/, html)
        assert_includes md, "## Fix first"
        assert_includes md, "**Not checked: "
        assert_includes md, "| npm_audit | **DID NOT RUN** |"
        assert_equal "Upgrade to 3.5.0", json["fix_first"].first["action"]
        assert_equal true, json["fix_first"].first["known_exploited"]
        assert_equal "failed", json["coverage"].find { |c| c["scan"] == "npm_audit" }["state"]
      end
    end
  end

  def test_nothing_failed_means_no_warning
    with_config("") do |config|
      r = result([], scans: Hash[ExposureAudit::Config::SCANS.map { |s| [s, "done"] }].merge("osv" => "1 package versions"),
                     manifests: [manifest(:gemfile_lock)])
      assert_empty RM.gaps(r, config)
      Dir.mktmpdir do |out|
        ExposureAudit::Report.new(r, config).write(out, %w[html md])
        refute_match(/did not run/, File.read(File.join(out, "index.html"), encoding: "UTF-8"))
        refute_includes File.read(File.join(out, "report.md"), encoding: "UTF-8"), "Not checked"
      end
    end
  end
end
