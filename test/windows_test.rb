# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "open3"

# What differs on Windows, tested on any OS: CRLF checkouts, commands with extensions on PATH,
# no tar command, Task Scheduler instead of crontab.
class WindowsTest < Minitest::Test
  include Fixtures

  def test_text_turns_crlf_into_lf_even_with_invalid_utf8
    t = ExposureAudit::Source.text("a\r\nb\xff\r\nc".b)
    assert_equal Encoding::UTF_8, t.encoding
    assert_equal "a\nb\xFF\nc".b, t.b
  end

  def test_a_crlf_checkout_gives_the_same_packages_as_lf
    Dir.mktmpdir do |dir|
      lf = File.join(dir, "lf")
      crlf = File.join(dir, "crlf")
      FileUtils.cp_r(File.join(DIR, "rails_assets"), lf)
      File.binwrite(File.join(lf, "requirements.txt"), "flask==0.12\nrequests==2.19.0\n")
      # Git on Windows may have checked the fixtures out with CRLF already: make the first copy LF.
      files = ->(root) { Dir.glob(File.join(root, "**", "*"), File::FNM_DOTMATCH).select { |f| File.file?(f) } }
      files.call(lf).each { |f| File.binwrite(f, File.binread(f).gsub("\r\n", "\n")) }
      FileUtils.cp_r(lf, crlf)
      files.call(crlf).each { |f| File.binwrite(f, File.binread(f).gsub("\n", "\r\n")) }
      a = inventory(lf)
      refute_empty a
      assert_equal a, inventory(crlf)
      # bundler-audit gets the lockfile without BUNDLED WITH; with CRLF that line was left in.
      lock = ExposureAudit::Source.new(crlf).read("Gemfile.lock")
      refute_includes lock, "\r"
      File.binwrite(File.join(crlf, "Gemfile.lock"), "GEM\r\n  specs:\r\n\r\nBUNDLED WITH\r\n   2.6.9\r\n")
      refute_includes ExposureAudit::Source.new(crlf).read("Gemfile.lock").sub(/^BUNDLED WITH\n.*\n?/, ""), "BUNDLED"
    end
  end

  def test_which_finds_windows_commands_by_pathext
    Dir.mktmpdir do |dir|
      bin = File.join(dir, "Program Files", "nodejs")
      FileUtils.mkdir_p(bin)
      File.write(File.join(bin, "npm.cmd"), "@echo off\r\n")
      File.write(File.join(bin, "py.exe"), "")
      path = "C:\\nothing;\"#{bin}\""
      found = ExposureAudit::Tools.which("npm", windows: true, path: path, pathext: ".COM;.EXE;.BAT;.CMD")
      assert_equal File.join(bin, "npm.cmd").downcase, found.downcase
      assert ExposureAudit::Tools.which("py", windows: true, path: path, pathext: ".EXE")
      assert_nil ExposureAudit::Tools.which("npm", windows: true, path: path, pathext: ".EXE")
    end
  end

  # The path is over 260 characters: on Windows the temp folder cannot then be deleted the usual way.
  def test_untar_unpacks_git_archive_with_long_paths_and_skips_symlinks
    dir = Dir.mktmpdir
    begin
      repo = File.join(dir, "repo")
      long = Array.new(5) { "d" * 60 }.join("/")
      FileUtils.mkdir_p(File.join(repo, long))
      # binwrite: a text-mode write on Windows would turn "\r\n" into "\r\r\n".
      File.binwrite(File.join(repo, long, "deep_file.txt"), "deep")
      File.binwrite(File.join(repo, "Gemfile.lock"), "GEM\r\n")
      # Git for Windows leaves paths over 260 characters out unless core.longpaths is on; others ignore it.
      git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false",
             "-c", "core.longpaths=true"]
      system(*git, "init", "-q") or skip("git is not installed")
      File.symlink("Gemfile.lock", File.join(repo, "link.lock")) rescue nil
      system(*git, "add", "-A") && system(*git, "commit", "-qm", "x") or flunk("git commit failed")
      committed, = Open3.capture2(*git, "ls-files")
      assert_includes committed.split("\n"), "#{long}/deep_file.txt", "git did not commit the long path"
      archive, = Open3.capture2("git", "-C", repo, "archive", "--format=tar", "HEAD", binmode: true)
      out = File.join(dir, "out")
      FileUtils.mkdir_p(out)
      ExposureAudit::Tools.untar(archive, out)
      assert_equal "deep", File.read(File.join(out, long, "deep_file.txt"))
      assert_equal "GEM\r\n", File.binread(File.join(out, "Gemfile.lock"))
      refute File.exist?(File.join(out, "link.lock"))
      # A scan of a git ref unpacks, reads and deletes the same tree; deleting must not fail the scan.
      seen = ExposureAudit::Tools.with_tree(ExposureAudit::Source.new(repo, ref: "HEAD")) do |tree|
        File.read(File.join(tree, long, "deep_file.txt"))
      end
      assert_equal "deep", seen
    ensure
      ExposureAudit::Tools.remove_tree(dir)
    end
  end

  def test_untar_never_writes_outside_the_folder
    io = StringIO.new
    Gem::Package::TarWriter.new(io) do |t|
      t.add_file_simple("../escaped.txt", 0o644, 1) { |f| f.write("x") }
      t.add_file_simple("ok.txt", 0o644, 1) { |f| f.write("y") }
    end
    Dir.mktmpdir do |dir|
      out = File.join(dir, "out")
      FileUtils.mkdir_p(out)
      ExposureAudit::Tools.untar(io.string, out)
      refute File.exist?(File.join(dir, "escaped.txt"))
      assert_equal "y", File.read(File.join(out, "ok.txt"))
    end
  end

  def test_task_scheduler_gets_daily_times_only
    assert_equal %w[08:00 18:00], ExposureAudit::Schedule.daily_times("0 8,18 * * *")
    assert_equal %w[06:30], ExposureAudit::Schedule.daily_times("30 6 * * *")
    ["*/5 * * * *", "0 8 * * 1", "0 25 * * *", "0 8"].each do |cron|
      assert_raises(ExposureAudit::Error) { ExposureAudit::Schedule.daily_times(cron) }
    end
  end

  def test_windows_task_runs_a_cmd_file_with_quoted_paths
    config = ExposureAudit::Config.new
    s = ExposureAudit::Schedule.new("/srv/my app", config, windows: true)
    body = s.windows_script_body
    assert_includes body, "\r\n"
    assert_match(/^cd \/d ".*\\srv\\my app"\r$/, body)
    assert_match(/" scan ".*\\srv\\my app" --quiet >> ".*\\srv\\my app\\log\\exposure_audit\.log" 2>&1\r$/, body)
    cmds = s.windows_create_commands(%w[08:00 18:00])
    assert_equal 2, cmds.size
    assert_equal ["schtasks", "/Create", "/F", "/SC", "DAILY", "/ST", "08:00", "/TN", "#{s.task_prefix}-0800"], cmds.first.first(9)
    assert_match(/\A"[^"]+\.cmd"\z/, cmds.first.last)
    other = ExposureAudit::Schedule.new("/srv/other", config, windows: true)
    refute_equal s.task_prefix, other.task_prefix
  end

  private
    def inventory(dir)
      src = ExposureAudit::Source.new(dir)
      config = ExposureAudit::Config.new
      manifests = ExposureAudit::Lockfiles.read_all(src)
      packages = (Array(manifests) + Array(ExposureAudit::Assets.find(src, manifests, config))).flat_map(&:packages) +
                 Array(ExposureAudit::VendoredJs.find(src, config))
      packages.map { |p| [p.lockfile, p.name, p.version, p.origin.to_s, p.direct.inspect, p.parents.to_a.sort] }.sort
    end
end
