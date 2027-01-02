# frozen_string_literal: true

require_relative "test_helper"
require "json"
require "stringio"
require "tmpdir"

# Fix first must not suggest an npm version that npm itself marks as deprecated: lodash 4.18.0 is the lowest version
# that fixes its advisories, and "Bad release"; 4.18.1 is the repaired one. No test touches the network.
class NpmReleasesTest < Minitest::Test
  E = ExposureAudit
  BAD = "Bad release. Please use lodash@4.17.21 instead."

  # Answers Http.get_json from a registry: { "lodash" => { "4.18.0" => "deprecation text", "4.18.1" => nil } }.
  def with_registry(packages)
    asked = []
    answer = lambda do |url, **_kw|
      asked << url
      raise packages if packages.is_a?(Exception)

      name, version = url.sub("https://registry.npmjs.org/", "").split("/")
      versions = packages[name.sub("%2F", "/")] or next nil
      entry = ->(v) { { "version" => v, "deprecated" => versions[v] }.reject { |_, x| x.nil? } }
      next versions.key?(version) ? entry.call(version) : nil if version

      { "versions" => versions.keys.map { |v| [v, entry.call(v)] }.to_h }
    end
    stub(E::Http, :get_json, answer) { yield asked }
  end

  def stub(object, name, value)
    sc = object.singleton_class
    sc.send(:alias_method, :__real, name)
    sc.send(:define_method, name) { |*a, **kw, &b| value.respond_to?(:call) ? value.call(*a, **kw, &b) : value }
    yield
  ensure
    sc.send(:alias_method, name, :__real)
    sc.send(:remove_method, :__real)
  end

  def finding(id, fixed, pkg: "lodash", version: "4.17.20", ecosystem: "npm", direct: true, verdict: "Yes")
    E::Finding.new(id: id, aliases: [], kind: :package, title: "t", severity: "HIGH",
                   affects: [{ package: pkg, version: version, ecosystem: ecosystem, lockfile: "package-lock.json", fixed_in: fixed, direct: direct }],
                   exposure: { verdict: verdict, reason: "Because.", evidence: [] })
  end

  def result(*findings)
    manifest = E::Manifest.new(path: "package-lock.json", kind: :npm, packages: [], unpinned: [], error: nil)
    E::Scanner::Result.new(project: "/srv/shop", source_label: "files on disk", started_at: Time.now, finished_at: Time.now,
                           scans: {}, manifests: [manifest], packages: [], findings: findings, runtimes: [], notes: [])
  end

  # The first Fix first row after the registry was asked.
  def row(res, registry)
    with_registry(registry) { res.npm_releases = E::NpmReleases.check(res) }
    E::Remediation.plan(res).first
  end

  def test_a_deprecated_version_is_replaced_by_the_next_good_one
    res = result(finding("CVE-1", ["4.17.21"]), finding("CVE-2", ["4.18.0"]))
    r = row(res, "lodash" => { "4.17.21" => nil, "4.18.0" => BAD, "4.18.1" => nil, "4.18.2" => nil })
    assert_equal "Upgrade to 4.18.1 (fixes all 2; npm marks 4.18.0 as deprecated)", r[:action]
    assert_equal "npm install lodash@4.18.1", r[:fixes].first[:command]
    assert_empty res.notes
  end

  def test_a_good_version_stays_and_costs_one_small_request
    res = result(finding("CVE-2", ["4.18.1"]))
    with_registry("lodash" => { "4.18.1" => nil, "4.18.2" => nil }) do |asked|
      res.npm_releases = E::NpmReleases.check(res)
      assert_equal ["https://registry.npmjs.org/lodash/4.18.1"], asked
    end
    assert_equal "Upgrade to 4.18.1", E::Remediation.plan(res).first[:action]
  end

  def test_no_good_version_in_the_same_major_keeps_the_suggestion_and_says_so
    r = row(result(finding("CVE-1", ["2.88.2"], pkg: "request", version: "2.80.0")),
            "request" => { "2.88.2" => "gone", "2.88.3" => "gone", "2.89.0-beta.1" => nil, "3.0.0" => nil })
    assert_equal "Upgrade to 2.88.2 (npm marks it as deprecated, with no newer 2.x to take instead)", r[:action]
    assert_equal "npm install request@2.88.2", r[:fixes].first[:command]
  end

  def test_the_replacement_is_not_on_a_line_that_is_fixed_later
    # 1.3.0 to 1.3.3 are vulnerable too: the advisory is fixed in 1.2.3 and again in 1.3.4.
    r = row(result(finding("CVE-1", ["1.2.3", "1.3.4", "2.0.1"], version: "1.2.0")),
            "lodash" => { "1.2.3" => BAD, "1.3.0" => nil, "1.3.4" => nil, "2.0.1" => nil })
    assert_equal "npm install lodash@1.3.4", r[:fixes].first[:command]
  end

  def test_two_installed_versions_of_a_package_each_get_their_own_answer
    registry = { "lodash" => { "1.2.3" => BAD, "1.2.4" => nil, "1.3.4" => nil } }
    res = result(finding("CVE-1", ["1.2.3"], version: "1.2.0"), finding("CVE-2", ["1.2.3", "1.3.4"], version: "1.1.0"))
    row(res, registry)
    assert_equal({ "1.2.0" => "1.2.4", "1.1.0" => "1.3.4" }, E::Remediation.plan(res).map { |r| [r[:version], r[:target]] }.to_h)
  end

  def test_without_the_registry_the_suggestion_stays_and_a_note_says_so
    findings = (1..9).map { |i| finding("CVE-#{i}", ["4.18.0"], pkg: "pkg#{i}") }
    [E::Error.new("registry.npmjs.org: timed out"), Errno::ENETUNREACH.new].each do |error|
      res = result(*findings)
      with_registry(error) do |asked|
        res.npm_releases = E::NpmReleases.check(res)
        assert_operator asked.size, :<=, E::NpmReleases::THREADS, "gives up after the first failure"
      end
      assert_equal "Upgrade to 4.18.0", E::Remediation.plan(res).first[:action]
      assert_equal 1, res.notes.size
      assert_match(/deprecated/, res.notes.first)
    end
  end

  def test_what_is_sent_to_the_registry
    res = result(finding("CVE-1", ["7.1.0"], pkg: "@babel/core", version: "7.0.0"),
                 finding("CVE-2", ["1.2.0"], pkg: "rack", version: "1.0.0", ecosystem: "RubyGems"),
                 finding("CVE-3", ["1.2.0"], pkg: "../secret?x=", version: "1.0.0"),
                 finding("CVE-4", [], pkg: "nofix", version: "1.0.0"),
                 finding("CVE-5", ["2.0.0"], pkg: "webpack", version: "1.0.0", verdict: "Unlikely"))
    with_registry("@babel/core" => { "7.1.0" => nil }) do |asked|
      E::NpmReleases.check(res)
      assert_equal ["https://registry.npmjs.org/@babel%2Fcore/7.1.0"], asked, "only npm packages with a fix to suggest"
    end
  end

  def test_a_scan_asks_unless_npm_audit_is_off
    osv = [finding("CVE-2", ["4.18.0"])]
    [[[], "4.18.1"], [%w[--skip npm_audit], "4.18.0"]].each do |options, version|
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, "package-lock.json"), JSON.generate("lockfileVersion" => 3, "packages" => {
          "" => { "dependencies" => { "lodash" => "4.17.20" } }, "node_modules/lodash" => { "version" => "4.17.20" }
        }))
        out = StringIO.new
        with_registry("lodash" => { "4.18.0" => BAD, "4.18.1" => nil }) do
          stub(E::Osv, :scan, osv) do
            stub(E::Tools, :npm_audit, [[], nil, "0 advisories"]) do
              E::CLI.new([dir, "--only", "npm,npm_audit", "--no-history", "--quiet", "--format", "json", *options], out: out, err: out).run
            end
          end
        end
        assert_includes out.string, "npm install lodash@#{version}"
      end
    end
  end
end
