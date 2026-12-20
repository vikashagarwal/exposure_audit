# frozen_string_literal: true

require_relative "test_helper"

class ScheduleTest < Minitest::Test
  def test_install_refuses_while_disabled
    s = ExposureAudit::Schedule.new("/srv/app", ExposureAudit::Config.new)
    e = assert_raises(ExposureAudit::Error) { s.install }
    assert_match(/schedule.enabled/, e.message)
  end

  def test_command_runs_a_quiet_scan_of_the_project_into_the_log
    cmd = ExposureAudit::Schedule.new("/srv/app", ExposureAudit::Config.new).command
    root = Regexp.escape(File.expand_path("/srv/app")) # "D:/srv/app" on Windows
    assert_match(/cd #{root} && /, cmd)
    assert_match(/exposure_audit scan #{root} --quiet/, cmd)
    assert_match(%r{>> #{root}/log/exposure_audit.log 2>&1\z}, cmd)
  end
end
