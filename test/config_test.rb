# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "yaml"

class ConfigTest < Minitest::Test
  C = ExposureAudit::Config

  def with_config(yaml)
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, C::FILE_NAME), yaml)
      yield C.load(dir)
    end
  end

  def test_defaults_run_everything_and_schedule_is_off
    c = C.new
    C::SCANS.each { |s| assert c.scan?(s), "#{s} is on by default" }
    refute c["schedule"]["enabled"]
    assert_equal "none", c.fail_on
  end

  def test_turning_a_scan_off_keeps_the_rest
    with_config("scans:\n  brakeman: false\n") do |c|
      refute c.scan?(:brakeman)
      assert c.scan?(:gems)
      assert_equal 60, c["brakeman"]["timeout_minutes"]
    end
  end

  def test_unknown_scan_is_an_error
    assert_raises(ExposureAudit::Error) { with_config("scans:\n  brakemen: false\n") { |_| nil } }
  end

  def test_ignores_expire
    yaml = "ignore:\n  - id: CVE-1\n    reason: accepted\n    until: 2026-01-31\n  - id: CVE-2\n    reason: forever\n"
    with_config(yaml) do |c|
      assert_equal %w[CVE-1 CVE-2], c.ignores(Date.new(2026, 1, 1)).keys.sort
      assert_equal %w[CVE-2], c.ignores(Date.new(2026, 2, 1)).keys
    end
  end

  def test_excluded_paths
    with_config("paths:\n  exclude: [\"spec/fixtures/**\"]\n") do |c|
      assert c.excluded?("spec/fixtures/app/Gemfile.lock")
      refute c.excluded?("Gemfile.lock")
    end
  end

  def test_template_parses_to_the_defaults
    data = ExposureAudit::Compat.yaml_load(C::TEMPLATE, [Date])
    assert_equal C::SCANS.sort, data["scans"].keys.sort
    refute data["schedule"]["enabled"]
  end
end
