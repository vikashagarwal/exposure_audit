# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"

# Added in 0.4.0: for a --ref scan, pip gets only the requirements files it reads, not the whole commit.
class RequirementFilesTest < Minitest::Test
  def test_follows_includes_and_stays_inside_the_project
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "api/reqs"))
      File.write(File.join(dir, "api/requirements.txt"), "requests>=2\n-r reqs/base.txt\n--constraint=../constraints.txt\n-r missing.txt\n")
      File.write(File.join(dir, "api/reqs/base.txt"), "flask\n-r ../requirements.txt\n-c ../../../../outside.txt\n")
      File.write(File.join(dir, "constraints.txt"), "flask<4\n")
      src = ExposureAudit::Source.new(dir)
      assert_equal %w[api/requirements.txt api/reqs/base.txt constraints.txt],
                   ExposureAudit::Tools.requirement_files(src, ["api/requirements.txt"])
    end
  end

  def test_project_paths_are_plain_strings_on_every_os
    t = ExposureAudit::Tools
    assert_equal "api/reqs/base.txt", t.project_path("api", "reqs/base.txt")
    assert_equal "constraints.txt", t.project_path("api", "../constraints.txt")
    assert_equal "base.txt", t.project_path(".", "./base.txt")
    assert_equal "api/base.txt", t.project_path("api", "reqs\\..\\base.txt")
    assert_nil t.project_path("api", "../../outside.txt")
    assert_nil t.project_path("api", "/etc/passwd")
    assert_nil t.project_path("api", "C:/x.txt")
  end
end
