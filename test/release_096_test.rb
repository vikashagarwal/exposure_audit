# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "stringio"
require "json"

# What 0.9.6 corrects: unrated findings, the ruby-advisory-db out of reach, and two verdicts.
class Release096Test < Minitest::Test
  E = ExposureAudit
  # The text before it is longer than what a report keeps of an advisory.
  LOG_SETTING = "#{'The request log can be forged. ' * 60}\n\nAffected when request logging is on, with `log_requests true` in the config file.\n" \
                "The default configuration is not affected.\n\n### Workarounds\n\nSet `queue_requests false`.\n".freeze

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
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.binwrite(File.join(dir, name), body)
      end
      yield dir
    end
  end

  def stub(object, name, value)
    original = object.method(name)
    object.define_singleton_method(name) { |*args, **kw| value.respond_to?(:call) ? value.call(*args, **kw) : value }
    yield
  ensure
    object.define_singleton_method(name, original)
  end

  def app(gem, files = {})
    { "Gemfile" => "gem '#{gem}'\n",
      "Gemfile.lock" => "GEM\n  remote: https://rubygems.org/\n  specs:\n    #{gem} (1.0.0)\n    rack (3.2.0)\n\nPLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  #{gem}\n",
      "config/application.rb" => "Bundler.require(*Rails.groups)\n" }.merge(files)
  end

  def finding(gem, title, details = "", severity: "MODERATE", id: "GHSA-aaaa-bbbb-cccc")
    E::Finding.new(id: id, kind: :package, title: title, summary: title, details: details[0, 1500], more: details[1500, 20_000], severity: severity,
                   found_by: ["osv"], affects: [{ package: gem, version: "1.0.0", ecosystem: "RubyGems", lockfile: "Gemfile.lock",
                                                  origin: :lockfile, direct: true, dev: false, fixed_in: ["1.0.1"] }])
  end

  def verdict(finding, files)
    project(files) do |dir|
      source = E::Source.new(dir)
      E::Exposure.new(source, E::Lockfiles.read_all(source)).assess(finding)
    end
  end

  def run_cli(files, *options, found: [])
    out = StringIO.new
    status = nil
    project(files) do |dir|
      stub(E::Osv, :scan, ->(*) { Marshal.load(Marshal.dump(found)) }) do
        status = E::CLI.new([dir, "--no-history", "--quiet", "--format", "json,md,summary", *options], out: out, err: out).run
      end
      @reports = Dir[File.join(dir, "exposure-audit-report", "*")].map { |f| [File.basename(f), File.read(f, encoding: "UTF-8")] }.to_h
    end
    [status, out.string]
  end

  # --- no severity yet --------------------------------------------------------------------------------------------

  def test_fail_on_low_counts_what_has_no_rating_yet
    unrated = [finding("carrierwave", "A flaw", severity: "UNRATED")]
    status, out = run_cli(app("carrierwave"), "--only", "gems", "--fail-on", "low", found: unrated)
    assert_equal 1, status, out
    assert_includes out, "low 0, unrated 1)"
    refute_includes out, "no severity yet"
  end

  def test_a_higher_level_says_what_it_leaves_out
    unrated = [finding("carrierwave", "A flaw", severity: "UNRATED"), finding("carrierwave", "Another", severity: "UNRATED", id: "GHSA-dddd-eeee-ffff")]
    status, out = run_cli(app("carrierwave"), "--only", "gems", "--fail-on", "moderate", found: unrated)
    assert_equal 0, status, out
    assert_includes out, "2 open findings have no severity yet, so fail_on: moderate does not count them"
    assert_match(/0 low, 2 unrated/, @reports.values.join)
    status, out = run_cli(app("carrierwave"), "--only", "gems", found: unrated)
    assert_equal 0, status, out
    refute_includes out, "no severity yet", "without fail_on there is nothing to explain"
    status, out = run_cli(app("carrierwave"), "--only", "gems", "--fail-on", "moderate", found: [finding("carrierwave", "A flaw")])
    assert_equal 1, status, out
    refute_includes out, "unrated"
  end

  def test_levels
    levels = ->(severity) { %w[none critical high moderate low].select { |l| finding("x", "y", severity: severity).counts_at?(l) } }
    assert_equal %w[critical high moderate low], levels.call("CRITICAL")
    assert_equal %w[moderate low], levels.call("MODERATE")
    assert_equal %w[low], levels.call("LOW")
    assert_equal %w[low], levels.call("UNRATED")
  end

  def test_the_newer_score_rates_a_finding
    file = File.join(@db, "gems", "a.yml")
    rate = lambda do |yml, answer = {}|
      File.write(file, yml)
      f = E::Tools.bundler_audit_finding({ "gem" => { "name" => "a", "version" => "1.0.0" }, "advisory" => { "ghsa" => "x", "path" => file }.merge(answer) }, "Gemfile.lock")
      [f.severity, f.score]
    end
    assert_equal ["HIGH", 8.9], rate.call("gem: a\ncvss_v4: 8.9\n")
    assert_equal ["MODERATE", 6.3], rate.call("gem: a\ncvss_v4: \"6.3\"\n")
    assert_equal ["UNRATED", nil], rate.call("gem: a\ndescription: |\n  cvss_v4: 9.9\n")
    assert_equal ["MODERATE", 5.3], rate.call("gem: a\ncvss_v3: 5.3\ncvss_v4: 8.9\n", "cvss_v3" => 5.3, "criticality" => "medium"), "bundler-audit's own answer first"
    assert_nil E::AdvisoryDb.cvss_v4(nil)
  end

  # --- the ruby-advisory-db out of reach --------------------------------------------------------------------------

  # bin: where bundler-audit is. It need not be installed to run these tests.
  def with_database(problem, bin: "/gems/bundle-audit")
    stub(E::Tools, :gem_bin, bin) { stub(E::AdvisoryDb, :update, problem) { yield } }
  end

  def test_without_bundler_audit_only_a_gemfile_lock_makes_a_difference
    with_database(nil, bin: nil) do
      status, out = run_cli(app("carrierwave"), "--only", "gems,bundler_audit", "--fail-on", "low")
      assert_equal 2, status, out
      assert_includes out, "bundler-audit is not installed"
      status, out = run_cli({ "package.json" => "{}" }, "--only", "gems,bundler_audit", "--fail-on", "low")
      assert_equal 0, status, out
      refute_match(/bundler-audit is not installed|Not checked/, out)
    end
  end

  def test_no_ruby_advisories_at_all_does_not_pass_the_check
    FileUtils.rm_rf(@db)
    with_database("the ruby-advisory-db could not be downloaded: no route") do
      status, out = run_cli(app("carrierwave"), "--only", "gems,bundler_audit", "--fail-on", "low")
      assert_equal 2, status, out
      assert_match(/Exit status 2: .*bundler_audit could not be checked.*--skip bundler_audit/, out)
      assert_equal 0, run_cli(app("carrierwave"), "--only", "gems,bundler_audit").first, "without fail_on nothing changes"
      assert_equal 0, run_cli(app("carrierwave"), "--only", "gems", "--fail-on", "low").first, "turned off"
      status, out = run_cli({ "package.json" => "{}" }, "--only", "gems,bundler_audit", "--fail-on", "low")
      assert_equal 0, status, "no Gemfile.lock, nothing to look up: #{out}"
      refute_includes out, "Not checked"
    end
  end

  def test_an_older_list_still_counts_as_checked
    stub(E::Tools, :run, ['{"results":[]}', "", 0]) do
      with_database("could not update the ruby-advisory-db") do
        status, out = run_cli(app("carrierwave"), "--only", "gems,bundler_audit", "--fail-on", "low")
        assert_equal 0, status, out
        refute_includes out, "Not checked"
        assert_includes out, "could not update the ruby-advisory-db"
      end
    end
  end

  def test_a_lockfile_it_could_not_read_is_not_checked
    stub(E::Tools, :run, ["", "cannot parse", 1]) do
      with_database(nil) do
        status, out = run_cli(app("carrierwave"), "--only", "gems,bundler_audit", "--fail-on", "low")
        assert_equal 2, status, out
        assert_match(/Not checked: bundler_audit \(0 advisories, but it failed on Gemfile\.lock\)/, out)
      end
    end
  end

  # --- an advisory that names no code -----------------------------------------------------------------------------

  def test_loaded_at_boot_is_not_used
    f = finding("carrierwave", "Uploads can be read by others")
    v = verdict(f, app("carrierwave"))
    assert_equal "Likely", v[:verdict]
    assert_match(/own code never names the gem.*names no code to look for/, v[:reason])
    { "a class" => "class AUploader < CarrierWave::Uploader::Base\nend\n", "a method" => "carrierwave_it\n" }.each do |why, code|
      v = verdict(f, app("carrierwave", "app/uploaders/a.rb" => code))
      assert_equal "Yes", v[:verdict], why
      assert_includes v[:reason], "names no code to look for"
    end
    assert_equal "Likely", verdict(f, app("carrierwave", "app/a.rb" => "# CarrierWave is gone\n", "test/a.rb" => "CarrierWave.clean\n"))[:verdict]
  end

  def test_a_gem_whose_code_has_another_name
    { "rubyzip" => "Zip::File.open(x)", "css_parser" => "CssParser::Parser.new", "psych" => "YAML.load(x)", "concurrent-ruby" => "Concurrent::Map.new",
      "jwt" => "JWT.decode(x)", "aws-sdk-s3" => "Aws::S3::Client.new" }.each do |gem, code|
      assert_equal "Yes", verdict(finding(gem, "A flaw"), app(gem, "lib/a.rb" => "#{code}\n"))[:verdict], gem
      assert_equal "Likely", verdict(finding(gem, "A flaw"), app(gem, "lib/a.rb" => "jwts = gzip\n"))[:verdict], gem
    end
  end

  def test_a_gem_that_works_on_every_request_needs_no_name
    v = verdict(finding("puma", "Error log takes unescaped text"), app("puma"))
    assert_equal "Yes", v[:verdict]
    assert_includes v[:reason], "works on every request"
  end

  # --- a setting written with its value ---------------------------------------------------------------------------

  def test_a_setting_decides_by_its_value
    f = finding("puma", "Log entries can be forged", LOG_SETTING)
    { "log_requests true" => "Yes", "log_requests" => "Yes", "log_requests false" => "Likely", "# log_requests true" => "Likely", "workers 2" => "Likely" }.each do |line, expected|
      v = verdict(f, app("puma", "config/puma.rb" => "threads 1, 5\n#{line}\n"))
      assert_equal expected, v[:verdict], "#{line}: #{v[:reason]}"
      assert_equal ["log_requests"], v[:named], "not the setting that the workaround names"
      assert_equal [["config/puma.rb", 2, line]], v[:evidence] if expected == "Yes"
    end
  end

  def test_a_setting_that_a_workaround_names_is_not_the_flaw
    settings = ->(text) { E::AdvisoryNames.settings(text) }
    assert_equal({ "log_requests" => ["true"] }, settings.call(LOG_SETTING))
    assert_equal({ "check_size" => %w[false nil] }, settings.call("Affected with `check_size = false`, or `check_size: nil` in a file."))
    ["Set `log_requests false`.", "As a workaround, `log_requests false` is enough.", "## Mitigation\n\nStart with `log_requests false`.",
     "`log_requests false` is not affected.", "```\nlog_requests false\n```", "With `log_requests` on.", "`Foo.bar true`"].each { |text| assert_empty settings.call(text), text }
    f = finding("puma", "Log entries can be forged", "Anyone can forge one.\n\n## Workarounds\n\nSet `log_requests false`.\n")
    assert_nil verdict(f, app("puma", "config/puma.rb" => "log_requests false\n"))[:named]
  end

  def test_the_rest_of_a_long_advisory_gives_settings_only
    text = "#{'The parser fails. ' * 100}\n\nThe flaw is in `parser_execute`, called by `Puma::Client#try_to_finish`.\n"
    v = verdict(finding("puma", "Parser flaw", text), app("puma"))
    assert_equal ["Yes", nil], [v[:verdict], v[:named]], "internal names must not make it look unused"
    refute_includes JSON.generate(finding("puma", "Parser flaw", text).to_h), "parser_execute"
  end

  # --- a call on Ruby's own class ---------------------------------------------------------------------------------

  def test_rubys_own_class_is_not_the_librarys
    f = finding("rubyzip", "`Zip::File#read` does not check sizes")
    read = ->(code) { verdict(f, app("rubyzip", "app/models/a.rb" => "#{code}\n")) }
    v = read.call("Zip::File.open(path) { |z| z.entries }\nText = File.read(tmp_file)")
    assert_equal "Likely", v[:verdict], v.inspect
    { "zip_file = Zip::File.open(path)\nzip_file.read(name)" => 2, "Zip::File.open(path) do |z|\n  z.read(name)\nend" => 2, "Zip::File.open(path).read(name)" => 1 }.each do |code, line|
      v = read.call(code)
      assert_equal ["Yes", line], [v[:verdict], v[:evidence].dig(0, 1)], code
    end
  end
end
