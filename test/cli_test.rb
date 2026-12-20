# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class CLITest < Minitest::Test
  def run_cli(*argv)
    out = StringIO.new
    err = StringIO.new
    status = ExposureAudit::CLI.new(argv, out: out, err: err).run
    [status, out.string, err.string]
  end

  def test_version_flag_prints_the_version
    ["--version", "-v", "version"].each do |arg|
      status, out, err = run_cli(arg)
      assert_equal 0, status, arg
      assert_equal "exposure_audit #{ExposureAudit::VERSION}\n", out, arg
      assert_empty err, arg
    end
  end

  def test_version_flag_after_a_path_does_not_scan
    status, out, = run_cli(".", "--version")
    assert_equal 0, status
    assert_equal "exposure_audit #{ExposureAudit::VERSION}\n", out
  end

  def test_help_lists_the_version_flag
    status, out, = run_cli("--help")
    assert_equal 0, status
    assert_includes out, "--version"
  end
end
