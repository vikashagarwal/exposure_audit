# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "stringio"

# What 0.9.3 corrects.
class Release093Test < Minitest::Test
  E = ExposureAudit
  NOKOGIRI = ["Unbounded entity expansion on JRuby in `XML::Document.parse`", "`Nokogiri::XML::Document.parse` did not limit entities on JRuby."].freeze

  def setup
    @db = Dir.mktmpdir
    FileUtils.mkdir_p(File.join(@db, "gems"))
    @env = ENV["BUNDLER_AUDIT_DB"]
    ENV["BUNDLER_AUDIT_DB"] = @db # never the list on this machine
    ExposureAudit::AdvisoryDb.instance_variable_set(:@index, nil) # old Rubies can give two tests the same folder name
  end

  def teardown
    ENV["BUNDLER_AUDIT_DB"] = @env
    FileUtils.rm_rf(@db)
  end

  def project(files)
    Dir.mktmpdir do |dir|
      write(dir, files)
      yield dir
    end
  end

  def write(dir, files)
    files.each do |name, body|
      FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
      File.binwrite(File.join(dir, name), body)
    end
  end

  def stub(object, name, value)
    original = object.method(name)
    object.define_singleton_method(name) { |*args, **kw| value.respond_to?(:call) ? value.call(*args, **kw) : value }
    yield
  ensure
    object.define_singleton_method(name, original)
  end

  def lock(gems, platforms = ["aarch64-linux"], ruby: nil)
    "GEM\n  remote: https://rubygems.org/\n  specs:\n#{gems.map { |n, v| "    #{n} (#{v})\n" }.join}\n" \
      "#{platforms.empty? ? '' : "PLATFORMS\n#{platforms.map { |p| "  #{p}\n" }.join}\n"}DEPENDENCIES\n#{gems.keys.map { |n| "  #{n}\n" }.join}\n" \
      "#{ruby ? "RUBY VERSION\n   #{ruby}\n\n" : ''}BUNDLED WITH\n   2.4.19\n"
  end

  def app(gems, files = {}, **lock_options)
    platforms = lock_options.delete(:platforms) || ["aarch64-linux"]
    { "Gemfile" => gems.keys.map { |g| "gem '#{g}'\n" }.join, "Gemfile.lock" => lock(gems, platforms, **lock_options),
      "config/application.rb" => "Bundler.require(*Rails.groups)\n", "app/models/a.rb" => "Nokogiri::XML::Document.parse(x)\n" }.merge(files)
  end

  def verdict(files, finding)
    project(files) do |dir|
      src = E::Source.new(dir)
      E::Exposure.new(src, E::Lockfiles.read_all(src)).assess(finding)
    end
  end

  # --- advisories on JRuby only -----------------------------------------------------------------------------------

  def advisory(title, details, gem: "nokogiri", id: "GHSA-j", lockfile: "Gemfile.lock")
    E::Finding.new(id: id, kind: :package, severity: "HIGH", title: title, summary: title, details: details,
                   affects: [{ package: gem, version: "1.18.8", ecosystem: "RubyGems", lockfile: lockfile, origin: :lockfile, direct: true, fixed_in: [] }])
  end

  def jruby_verdict(files = {}, text = NOKOGIRI, **options)
    verdict(app({ "nokogiri" => "1.18.8" }, files, **options), advisory(*text))
  end

  def test_an_advisory_on_jruby_only_does_not_reach_standard_ruby
    v = jruby_verdict
    assert_equal ["Unlikely", :environment], [v[:verdict], v[:why]], v[:reason]
    assert_includes v[:reason], "aarch64-linux, not java"
  end

  def test_it_stays_when_the_app_may_run_on_jruby
    { "a java platform" => [{}, { platforms: %w[ruby universal-java-17] }],
      "no platforms in the lockfile" => [{}, { platforms: [] }],
      "the lockfile's Ruby" => [{}, { ruby: "ruby 3.1.4p0 (jruby 9.4.8.0)" }],
      "its version file" => [{ ".ruby-version" => "jruby-9.4.8.0\n" }, {}],
      "a Dockerfile" => [{ "docker/Dockerfile.prod" => "FROM jruby:9.4\n" }, {}],
      "a CI job" => [{ ".github/workflows/ci.yml" => "ruby: [3.4, jruby-9.4]\n" }, {}],
      "the Gemfile's ruby line" => [{ "Gemfile" => "ruby '3.1.4', engine: 'jruby', engine_version: '9.4.8.0'\ngem 'nokogiri'\n" }, {}] }.each do |why, (files, options)|
      v = jruby_verdict(files, **options)
      assert_equal "Yes", v[:verdict], "#{why}: #{v[:reason]}"
    end
  end

  def test_the_gemfile_line_of_every_rails_app_does_not_mean_jruby
    v = jruby_verdict({ "Gemfile" => "gem 'nokogiri'\ngem 'tzinfo-data', platforms: %i[ windows jruby ]\n" })
    assert_equal "Unlikely", v[:verdict], v[:reason]
  end

  def test_the_ci_file_of_a_copied_gem_does_not_mean_jruby
    v = jruby_verdict({ "vendor/custom_gems/activerecord-import/.travis.yml" => "rvm:\n  - jruby-9.1.14.0\n" })
    assert_equal "Unlikely", v[:verdict], v[:reason]
  end

  def test_what_an_advisory_says_about_jruby
    only = [["JRuby: NONET is bypassed for external DTDs", "On JRuby, NONET did not block it."],
            ["msgpack JRuby decoder - nested array32 headers bypass the clamp", "The **JRuby (java-platform) decoder** preallocates."],
            ["JRuby decoder has no nesting-depth limit (MRI caps at 128 with MessagePack::StackError)", "Unbounded recursion."],
            ["XML Injection in Xerces Java affects Nokogiri", "Please note that this advisory only applies to the **JRuby**\nimplementation of Nokogiri."],
            ["XML::Schema on JRuby allows network requests", "Only the JRuby implementation is affected. CRuby is not affected, because of libxml2."]]
    others = [["Use-After-Free in Nokogiri", "JRuby is not affected."],
              ["Regular expression denial of service", "CRuby 3.1 and earlier, and JRuby, are affected."],
              ["Denial of service on CRuby and JRuby", "Parsing is slow."],
              ["Denial of service on JRuby and TruffleRuby", "Parsing is slow."],
              ["Out-of-bounds read", "On CRuby this crashes the process; on JRuby it returns an incorrect node."],
              ["Wrong result on JRuby", "MRI is affected too, with a crash."],
              ["Slow templates", "The vulnerability is more exploitable on all versions of JRuby."]]
    only.each { |t| assert E::JRuby.only?(advisory(*t)), t.first }
    others.each { |t| refute E::JRuby.only?(advisory(*t)), t.first }
    refute E::JRuby.only?(advisory("JRuby-OpenSSL has hostname verification disabled on JRuby", "", gem: "jruby-openssl"))
  end

  def test_the_ruby_advisory_db_marks_jruby_advisories
    write(@db, "gems/nokogiri/CVE-2013-6460.yml" => "gem: nokogiri\nplatform: jruby\n", "gems/nokogiri/CVE-2013-1.yml" => "gem: nokogiri\n")
    files = app({ "nokogiri" => "1.18.8" })
    assert_equal "Unlikely", verdict(files, advisory("DoS while parsing XML", "Slow.", id: "CVE-2013-6460"))[:verdict]
    assert_equal "Yes", verdict(files, advisory("DoS while parsing XML", "Slow.", id: "CVE-2013-1"))[:verdict]
  end

  # --- libraries that come with Ruby ------------------------------------------------------------------------------

  def ruby_cve(id = "CVE-2025-58767")
    E::Finding.new(id: id, kind: :runtime, severity: "UNRATED", title: "Ruby 3.2.3: DoS in REXML", summary: "",
                   affects: [{ package: "Ruby", version: "3.2.3", ecosystem: "runtime", lockfile: ".ruby-version", origin: :runtime, fixed_in: ["3.2.10"] }])
  end

  def rexml_verdict(files, id = "CVE-2025-58767")
    write(@db, "gems/rexml/CVE-2025-58767.yml" => "gem: rexml\ndate: 2025-09-17\nunaffected_versions:\n  - \"< 3.3.3\"\npatched_versions:\n  - \">= 3.4.2\"\n")
    verdict(files, ruby_cve(id))
  end

  def test_a_fixed_gem_in_the_lockfile_replaces_rubys_copy
    v = rexml_verdict(app({ "rexml" => "3.4.4" }))
    assert_equal ["Unlikely", :unused], [v[:verdict], v[:why]], v[:reason]
    assert_includes v[:reason], "rexml 3.4.4 from Gemfile.lock"
    assert_equal "Unlikely", rexml_verdict(app({ "rexml" => "3.2.6" }))[:verdict], "older than the flaw"
  end

  def test_rubys_copy_counts_when_nothing_replaces_it
    { "no such gem" => app({ "rake" => "13.0.0" }),
      "a vulnerable gem" => app({ "rexml" => "3.4.1" }),
      "no lockfile" => { ".ruby-version" => "3.2.3\n" },
      "a gem for tests only" => app({ "rexml" => "3.4.4" }, { "Gemfile" => "group :test do\n  gem 'rexml'\nend\n" }),
      "a second app without it" => app({ "rexml" => "3.4.4" }, { "api/Gemfile.lock" => lock({ "rake" => "13.0.0" }) }) }.each do |why, files|
      assert_equal "Likely", rexml_verdict(files)[:verdict], why
    end
    assert_equal "Likely", rexml_verdict(app({ "rexml" => "3.4.4" }), "CVE-2024-27282")[:verdict], "a flaw in Ruby itself"
  end

  # --- exit status when nothing could be looked up ----------------------------------------------------------------

  def run_cli(files, *options, osv: ->(*) { raise ExposureAudit::Error, "api.osv.dev: no route" }, ruby: ->(*) { [] }, nvd: ->(*) { [] })
    out = StringIO.new
    status = nil
    project(files) do |dir|
      stub(E::Osv, :scan, osv) do
        stub(E::RuntimeAdvisories, :findings, ruby) do
          stub(E::Runtimes, :nvd_findings, nvd) do
            stub(E::Runtimes, :eol_info, nil) do
              status = E::CLI.new([dir, "--no-history", "--quiet", "--format", "json", *options], out: out, err: out).run
            end
          end
        end
      end
    end
    [status, out.string]
  end

  def high(*)
    [advisory("Bad", "Bad.", gem: "rake")]
  end

  def test_a_failed_lookup_does_not_pass_the_check
    files = app({ "rake" => "13.0.0" })
    status, out = run_cli(files, "--only", "gems", "--fail-on", "low")
    assert_equal 2, status, out
    assert_match(/Exit status 2: .*gems could not be checked.*--skip gems/, out)
    assert_equal 0, run_cli(files, "--only", "gems").first, "without fail_on nothing changes"
    assert_equal 0, run_cli(files, "--only", "gems", "--fail-on", "low", osv: []).first, "looked up, and nothing found"
    assert_equal 1, run_cli(files, "--only", "gems", "--fail-on", "low", osv: method(:high)).first
  end

  def test_a_failed_runtime_lookup_is_not_listed_as_checked
    files = { ".ruby-version" => "3.2.3\n", ".python-version" => "3.12.4\n" }
    down = ->(*) { raise ExposureAudit::Error, "no route" }
    status, out = run_cli(files, "--only", "runtimes", "--fail-on", "low", ruby: down)
    assert_equal 2, status, out
    assert_match(/Not checked: runtimes \(.*failed for Ruby 3\.2\.3/, out)
    # Ruby has its own list; for Python there is only NVD.
    status, out = run_cli(files, "--only", "runtimes", "--fail-on", "low", nvd: down)
    assert_equal 2, status, out
    assert_match(/failed for Python 3\.12\.4\)/, out)
    status, out = run_cli({ ".ruby-version" => "3.2.3\n" }, "--only", "runtimes", "--fail-on", "low", nvd: down)
    assert_equal 0, status, out
  end

  def test_copied_libraries_need_osv_too
    files = { "public/jquery.js" => "/*! jQuery v1.12.4 | (c) jQuery Foundation */\n" }
    status, out = run_cli(files, "--only", "vendored_js", "--fail-on", "low")
    assert_equal 2, status, out
    assert_match(/vendored_js \(1 library versions, but the OSV\.dev lookup failed\)/, out)
  end

  def test_a_second_opinion_that_did_not_run_does_not_count
    files = app({ "rake" => "13.0.0" })
    npm = files.merge("package.json" => "{}", "package-lock.json" => '{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}')
    stub(E::Tools, :npm_audit, [[], "npm is not installed"]) do
      status, out = run_cli(npm, "--only", "gems,npm,npm_audit", "--fail-on", "low", osv: [])
      assert_equal 0, status, out
      assert_includes out, "Not checked: npm_audit"
    end
    stub(E::Tools, :brakeman, [[], "Brakeman is not installed"]) do
      assert_equal 2, run_cli(files, "--only", "gems,brakeman", "--fail-on", "low", osv: []).first
    end
  end

  def test_gem_diff_counts_only_when_it_can_fail_the_run
    files = app({ "rake" => "13.0.0" })
    broken = ->(*) { raise ExposureAudit::Error, "no such ref" }
    stub(E::GemDiff, :changes, broken) do
      assert_equal 2, run_cli(files, "--only", "gem_diff", "--base", "HEAD", "--fail-on", "low").first
      assert_equal 0, run_cli(files.merge(".exposure_audit.yml" => "gem_diff:\n  fail_on: none\n"), "--only", "gem_diff", "--base", "HEAD", "--fail-on", "low").first
    end
  end
end
