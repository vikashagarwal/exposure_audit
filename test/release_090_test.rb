# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "stringio"
require "socket"
require "json"
require "yaml"
require_relative "../docker/gitlab"

# What 0.9.0 adds or corrects.
class Release090Test < Minitest::Test
  # --- "the app uses the vulnerable code" -------------------------------------------------------------------------

  def project(files)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.binwrite(File.join(dir, name), body)
      end
      yield dir
    end
  end

  def gem_lock(gems)
    "GEM\n  remote: https://rubygems.org/\n  specs:\n#{gems.map { |g| "    #{g} (1.0.0)\n" }.join}\nPLATFORMS\n  ruby\n\n" \
      "DEPENDENCIES\n#{gems.map { |g| "  #{g}\n" }.join}\nBUNDLED WITH\n   2.1.4\n"
  end

  # The verdict on an advisory with this text for a gem of a small Rails app.
  def ruby_verdict(gem, details, files = {}, others: [], gemfile: nil)
    base = { "Gemfile" => gemfile || ([gem] + others).map { |g| "gem '#{g}'\n" }.join, "Gemfile.lock" => gem_lock([gem] + others),
             "config/application.rb" => "require 'rails/all'\nBundler.require(*Rails.groups)\n" }
    project(base.merge(files)) do |dir|
      src = ExposureAudit::Source.new(dir)
      lock = ExposureAudit::Lockfiles.parse_gemfile_lock(src.read("Gemfile.lock"), "Gemfile.lock", src)
      assess(src, [lock], gem, "RubyGems", details)
    end
  end

  def npm_verdict(package, details, files)
    project(files) do |dir|
      src = ExposureAudit::Source.new(dir)
      assess(src, ExposureAudit::Lockfiles.read_all(src), package, "npm", details)
    end
  end

  def assess(src, manifests, package, ecosystem, details)
    p = manifests.flat_map(&:packages).find { |x| x.name == package }
    refute_nil p, "#{package} is not in the lockfile"
    f = ExposureAudit::Finding.new(id: "GHSA-n", kind: :package, severity: "HIGH", details: details,
                                   affects: [{ package: p.name, version: p.version, ecosystem: ecosystem, lockfile: p.lockfile, origin: p.origin,
                                               direct: p.direct, dev: p.dev, note: p.note, parents: p.parents, fixed_in: [] }])
    ExposureAudit::Exposure.new(src, manifests).assess(f)
  end

  def test_rubys_own_classes_and_host_names_prove_nothing
    app = { "app/models/a.rb" => "File.join(a, b)\nURI.parse(x)\nputs 'https://example.com'\nNokogiri::HTML5(x)\nJSON.parse(y)\n" }
    v = ruby_verdict("imgkit", "Uses `File.join` and `URI.parse` on input from `example.com`, then `Nokogiri::HTML5`, as `JSON.parse` does.",
                     app, others: ["nokogiri"])
    assert_equal "Likely", v[:verdict]
    assert_nil v[:named], "none of these names belongs to the gem: #{v[:reason]}"
    refute_match(/own code uses/, v[:reason])
  end

  def test_a_gem_inside_rubys_own_namespace_is_still_found
    v = ruby_verdict("net-imap", "`Net::IMAP` does not check a command.", { "app/models/m.rb" => "Net::IMAP.new(host)\n" })
    assert_match(/own code uses `Net::IMAP`/, v[:reason])
    v = ruby_verdict("net-imap", "`Net::IMAP` does not check a command.", { "app/models/m.rb" => "Net::IMAP::StringPrep.x\n" })
    assert_match(/does not call `Net::IMAP`/, v[:reason])
  end

  def test_a_common_method_counts_only_with_its_class
    advisory = "`Zip::File#read` and `Zip::File` do not limit the size."
    v = ruby_verdict("rubyzip", advisory, { "app/models/a.rb" => "text = file.read(path)\n" })
    assert_equal "Likely", v[:verdict], v[:reason]
    v = ruby_verdict("rubyzip", advisory, { "app/models/a.rb" => "Zip::File.open(p) { |z| z.read('a') }\n" })
    assert_equal ["Yes", ["Zip::File#read"]], [v[:verdict], v[:named]], v[:reason]
  end

  def test_an_error_class_or_a_constructor_is_not_the_vulnerable_part
    v = ruby_verdict("imgkit", "`Imgkit.new` then `Imgkit.resize` raises `Imgkit::SizeError`.", { "app/a.rb" => "Imgkit.new(1)\nrescue Imgkit::SizeError\n" })
    assert_equal ["Likely", ["Imgkit.resize"]], [v[:verdict], v[:named]], v[:reason]
  end

  def test_require_false_gem_loaded_under_another_name
    v = ruby_verdict("rubyzip", "Reads too much.", { "lib/a.rb" => "require 'zip'\n" }, gemfile: "gem 'rubyzip', require: false\n")
    assert_equal "Yes", v[:verdict], v[:reason]
  end

  # Rack::Multipart::Parser reads every upload, whether or not the app ever names it.
  def test_code_that_runs_on_every_request_is_not_called_safe
    v = ruby_verdict("rack", "`Rack::Multipart::Parser` reads without a limit.", { "app/models/a.rb" => "class A; end\n" })
    assert_equal "Likely", v[:verdict]
    assert_match(/works on every request, so that does not make it safe/, v[:reason])
    v = ruby_verdict("imgkit", "`Imgkit::Resizer` reads without a limit.", { "app/models/a.rb" => "class A; end\n" })
    refute_match(/every request/, v[:reason])
  end

  YARN = <<~LOCK
    # yarn lockfile v1


    left-runner@^1.0.0:
      version "1.0.0"
      dependencies:
        tiny-glob-x "^1.0.0"

    dayjs-like@^1.0.0:
      version "1.0.0"

    tiny-glob-x@^1.0.0:
      version "1.0.0"
  LOCK
  PACKAGE = %({"dependencies":{"dayjs-like":"^1.0.0"},"devDependencies":{"left-runner":"^1.0.0"}}\n)

  def test_yarn_packages_that_only_development_dependencies_pull_in_do_not_ship
    v = npm_verdict("tiny-glob-x", "Slow pattern.", "yarn.lock" => YARN, "package.json" => PACKAGE)
    assert_equal "Unlikely", v[:verdict], v[:reason]
    assert_match(/left-runner/, v[:reason])
    both = YARN.sub(%(dayjs-like@^1.0.0:\n  version "1.0.0"\n), %(dayjs-like@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    tiny-glob-x "^1.0.0"\n))
    v = npm_verdict("tiny-glob-x", "Slow pattern.", "yarn.lock" => both, "package.json" => PACKAGE)
    assert_equal "Likely", v[:verdict], v[:reason]
    assert_match(/Ships inside dayjs-like/, v[:reason])
  end

  def test_javascripts_own_objects_and_example_options_prove_nothing
    code = "import d from 'dayjs-like'\nObject.keys(a)\npath.resolve(b)\nconst x = { headers: 1 }\n"
    v = npm_verdict("dayjs-like", "After `Object.keys` and `path.resolve`, `config.headers` is merged.",
                    "yarn.lock" => YARN, "package.json" => PACKAGE, "app/javascript/a.js" => code)
    assert_nil v[:named], v[:reason]
    assert_equal "Yes", v[:verdict]
  end

  def test_a_javascript_name_counts_only_where_the_package_is_imported
    files = { "yarn.lock" => YARN, "package.json" => PACKAGE }
    advisory = "`DayjsLike.locale` loads any file."
    v = npm_verdict("dayjs-like", advisory, files.merge("app/javascript/a.js" => "DayjsLike.locale(x)\n"))
    refute_match(/own code uses/, v[:reason])
    v = npm_verdict("dayjs-like", advisory, files.merge("app/javascript/a.js" => "import DayjsLike from 'dayjs-like'\nDayjsLike.locale(x)\n"))
    assert_match(/own code uses `DayjsLike.locale`/, v[:reason])
  end

  def test_package_manager_copies_tests_and_stories_are_not_the_apps_code
    call = "import DayjsLike from 'dayjs-like'\nDayjsLike.locale(x)\n"
    %w[.yarn/releases/yarn-4.cjs .storybook/main.js app/javascript/a.test.js app/javascript/a.stories.tsx].each do |file|
      v = npm_verdict("dayjs-like", "`DayjsLike.locale` loads any file.", "yarn.lock" => YARN, "package.json" => PACKAGE, file => call)
      refute_match(/own code uses/, v[:reason], file)
    end
  end

  def test_build_tools
    %w[storybook @storybook/react tailwindcss @tailwindcss/forms file-loader @vitejs/plugin-react shakapacker standard].each do |n|
      assert_match ExposureAudit::Exposure::BUILD_TOOL, n
    end
    %w[standardized-audio-context loader-utils-x axios moment daisyui-theme-x].each { |n| refute_match ExposureAudit::Exposure::BUILD_TOOL, n }
  end

  # --- settings that do nothing -----------------------------------------------------------------------------------

  def warnings(yaml)
    project(".exposure_audit.yml" => yaml) { |dir| ExposureAudit::Config.load(dir).warnings }
  end

  def test_a_setting_that_does_not_exist_is_said
    assert_equal [".exposure_audit.yml: `exclude` is not a setting, so it does nothing (did you mean `paths.exclude`?)"], warnings("exclude:\n  - vendor/**\n")
    assert_match(/`gem_diff.failon` .*did you mean `gem_diff.fail_on`/, warnings("gem_diff:\n  failon: none\n").first)
    assert_match(/`report.formts` .*did you mean `report.formats`/, warnings("report:\n  formts: [html]\n").first)
    assert_match(/`colour` is not a setting, so it does nothing\z/, warnings("colour: red\n").first)
  end

  def test_every_documented_runtime_is_a_setting
    assert_empty warnings("runtimes:\n" + (%w[ruby node python] + ExposureAudit::Runtimes::SERVICES.keys).map { |k| "  #{k}: '1.2.3'\n" }.join)
    assert_match(/did you mean `runtimes.postgresql`/, warnings("runtimes:\n  postgresq: '16.4'\n").first)
  end

  def test_an_ignore_entry_that_does_nothing_is_said
    assert_match(/without `id:` does nothing: write `- id: CVE-2024-1`/, warnings("ignore:\n  - CVE-2024-1\n").first)
    assert_match(/is not a date/, warnings("ignore:\n  - id: CVE-2024-1\n    until: someday\n").first)
    assert_empty warnings("ignore:\n  - id: CVE-2024-1\n    until: 2099-01-31\n  - { id: CVE-2024-2, reason: x, until: '2099-01-31' }\n")
  end

  def test_the_written_settings_file_and_an_empty_one_have_no_warnings
    assert_empty warnings(ExposureAudit::Config::TEMPLATE)
    assert_empty warnings("")
    assert_empty ExposureAudit::Config.new.warnings
  end

  def test_an_empty_section_means_its_defaults_and_a_list_in_its_place_is_an_error
    c = project(".exposure_audit.yml" => "gem_diff:\npaths:\nscans:\n") { |dir| ExposureAudit::Config.load(dir) }
    assert_equal ["high", [], true], [c["gem_diff"]["fail_on"], c["paths"]["exclude"], c.scan?(:gems)]
    e = assert_raises(ExposureAudit::Error) { warnings("paths:\n  - vendor/**\n") }
    assert_match(/paths in .exposure_audit.yml must hold settings, such as `exclude:`/, e.message)
  end

  def test_a_settings_file_that_is_not_there_is_an_error
    project("Gemfile" => "") do |dir|
      e = assert_raises(ExposureAudit::Error) { ExposureAudit::Config.load(dir, File.join(dir, "nope.yml")) }
      assert_match(/no such settings file/, e.message)
      ExposureAudit::Config.load(dir)
    end
  end

  # --- the banner -------------------------------------------------------------------------------------------------

  def finding(id, verdict, severity: "HIGH", in_base: nil)
    f = ExposureAudit::Finding.new(id: id, kind: :package, severity: severity, title: "t", summary: "s", details: "",
                                   affects: [{ package: "imgkit", version: "1.0.0", ecosystem: "RubyGems", lockfile: "Gemfile.lock", origin: :lockfile,
                                               direct: true, dev: false, note: nil, parents: [], fixed_in: [] }])
    f.exposure = { verdict: verdict, reason: "r", evidence: [] }
    f.in_base = in_base
    f
  end

  def banners(findings, compared: nil, fail_on: "none")
    config = ExposureAudit::Config.new("fail_on" => fail_on)
    now = Time.now
    result = ExposureAudit::Scanner::Result.new(project: "/srv/shop", source_label: "working tree", started_at: now, finished_at: now, config_path: nil,
                                                scans: {}, manifests: [], packages: [], findings: findings, runtimes: [], notes: [], history: nil,
                                                gem_changes: [], compared: compared)
    html = ExposureAudit::Report.new(result, config).html
    [html.scan(/<div class="banner (\w+)">(.*?)<\/div>/m).map { |c, t| [c, t.gsub(/<[^>]+>/, "").gsub(/\s+/, " ").strip] }, html]
  end

  def test_green_only_when_nothing_exposed_was_found
    list, = banners([finding("CVE-2024-1", "Likely"), finding("CVE-2024-2", "Likely")])
    assert_equal "amber", list.first.first
    assert_match(/2 findings are probably exposed/, list.first.last)
    list, = banners([finding("CVE-2024-1", "Unlikely"), finding("CVE-2024-2", "Needs review")])
    assert_equal ["green", "✓ Nothing exposed was found. 2 open findings left: 1 to review, 1 only installed."], [list.first[0], list.first[1].sub(" in what was checked", "")]
    list, = banners([])
    assert_match(/✓ No open findings/, list.first.last)
  end

  def test_what_a_change_adds_comes_first
    found = [finding("CVE-2024-1", "Unlikely", in_base: false), finding("CVE-2024-2", "Unlikely", in_base: true)]
    list, html = banners(found, compared: { base: "main", new: 1, known: 1, all: true, gaps: [] }, fail_on: "high")
    assert_equal ["red", "⚠ 1 new finding since main: CVE-2024-1 → It fails the run (high severity or above)."], list.first
    refute(list.any? { |c, _| c == "green" })
    assert_includes html, %(data-f="added")
    found << finding("CVE-2024-3", "Unlikely", severity: "LOW", in_base: false)
    list, = banners(found, compared: { base: "main", new: 2, known: 1, all: true, gaps: [] }, fail_on: "high")
    assert_equal "⚠ 2 new findings since main → 1 fails the run (high severity or above).", list.first.last
    list, = banners(found, compared: { base: "main", new: 2, known: 1, all: true, gaps: [] })
    assert_match(/This change adds them/, list.first.last)
  end

  def test_the_first_run_does_not_claim_that_nothing_is_new
    _, html = banners([finding("CVE-2024-1", "Yes")])
    assert_match(%r{New since last run</div><div class="v">–</div><div class="s">first run}, html)
  end

  # --- the comment on a GitLab merge request ------------------------------------------------------------------------

  # Answers as GitLab's API does, for merge request 7 of project 5, whose token belongs to user 1.
  class FakeGitlab
    # As gitlab.com answers.
    REFUSALS = { 403 => { "message" => "403 Forbidden" },
                 401 => { "error" => "invalid_token", "error_description" => "Token was revoked. You have to re-authorize from the user." } }.freeze

    attr_reader :asked, :notes, :url, :tokens

    def initialize(notes: [], refuse: nil)
      @notes = notes
      @refuse = refuse
      @asked = []
      @tokens = []
      @server = TCPServer.new("127.0.0.1", 0)
      @url = "http://127.0.0.1:#{@server.addr[1]}/api/v4"
      @thread = Thread.new { loop { serve(@server.accept) } }
    end

    def stop
      @thread.kill
      @server.close
    end

    def serve(io)
      verb, path = io.gets.split
      size = 0
      while (line = io.gets) && line != "\r\n"
        size = line.split.last.to_i if line =~ /\Acontent-length:/i
        @tokens << line.split.last if line =~ /\Aprivate-token:/i
      end
      body = size.zero? ? nil : JSON.parse(io.read(size))
      @asked << [verb, path, body]
      code, data = @refuse ? [@refuse, REFUSALS.fetch(@refuse)] : answer(verb, path.sub("/api/v4/", ""), body)
      text = JSON.generate(data)
      io.write "HTTP/1.1 #{code} X\r\nContent-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}"
      io.close
    end

    def answer(verb, path, body)
      base = "projects/5/merge_requests/7/notes"
      return [200, { "id" => 1 }] if path == "user"
      return [201, @notes.push("id" => 99, "body" => body["body"], "author" => { "id" => 1 }).last] if verb == "POST" && path == base
      return [200, @notes.find { |n| n["id"] == path.split("/").last.to_i }.update("body" => body["body"])] if verb == "PUT"
      return [200, @notes.each_slice(100).to_a[path[/page=(\d+)\z/, 1].to_i - 1] || []] if path.start_with?("#{base}?")

      [404, { "message" => "404 Not found" }]
    end
  end

  def gitlab(**kw)
    fake = FakeGitlab.new(**kw)
    yield fake, ExposureAudit::GitlabApi.new("t0ken", "5", fake.url)
  ensure
    fake.stop
  end

  MARK = "<!-- exposure_audit job -->"

  def test_a_gitlab_comment_is_added_once_then_updated
    gitlab do |fake, api|
      assert_nil api.comment(7, MARK, "nothing", create: false)
      assert_equal :added, api.comment(7, MARK, "one")
      assert_equal :updated, api.comment(7, MARK, "two")
      assert_equal ["#{MARK}\ntwo"], fake.notes.map { |n| n["body"] }
      api.comment(7, MARK, "two")
      assert_equal 1, fake.asked.count { |verb, _, _| verb == "PUT" }, "not written again when nothing changed"
      assert_equal ["t0ken"], fake.tokens.uniq
    end
  end

  def test_someone_elses_gitlab_comment_is_never_touched
    theirs = Array.new(100) { |i| { "id" => i, "body" => "hello", "author" => { "id" => 2 } } } + [{ "id" => 100, "body" => "#{MARK}\nmine", "author" => { "id" => 2 } }]
    gitlab(notes: theirs) do |fake, api|
      assert_equal :added, api.comment(7, MARK, "one")
      assert_equal "#{MARK}\nmine", fake.notes[100]["body"]
      assert_equal :updated, api.comment(7, MARK, "two"), "found on the second page"
    end
  end

  def test_no_line_of_a_gitlab_comment_is_a_command
    gitlab do |fake, api|
      api.comment(7, MARK, "a\n/merge\n  /approve\nsee a/b")
      assert_equal "#{MARK}\na\n&#47;merge\n  &#47;approve\nsee a/b", fake.notes.last["body"]
    end
  end

  def gitlab_job(fake, dir, env, args = %w[--base HEAD --only gems])
    out = StringIO.new
    env = { "CI_MERGE_REQUEST_IID" => "7", "CI_MERGE_REQUEST_PROJECT_ID" => "5", "CI_API_V4_URL" => fake.url, "CI_JOB_NAME" => "exposure_audit",
            "CI_JOB_URL" => "https://gitlab.example.com/j/1", "EXPOSURE_AUDIT_TOKEN" => "t0ken" }.merge(env)
    job = ExposureAudit::GitlabJob.new([dir, "--format", "html,json"] + args, env, out: out, err: StringIO.new)
    refute env.key?("EXPOSURE_AUDIT_TOKEN"), "programs the scan starts must not get it"
    [job, out]
  end

  def test_the_gitlab_job_adds_the_comment_format_only_for_a_merge_request_with_a_token
    gitlab do |fake, _|
      assert_equal "html,json,comment", gitlab_job(fake, ".", {})[0].send(:arguments)[2]
      assert_equal "html,json", gitlab_job(fake, ".", "EXPOSURE_AUDIT_TOKEN" => "")[0].send(:arguments)[2]
      assert_equal "html,json", gitlab_job(fake, ".", "CI_MERGE_REQUEST_IID" => nil)[0].send(:arguments)[2]
      assert_equal "7366cf2f81db", gitlab_job(fake, ".", {}, ["--base", "7366cf2f81db19eb428be1274d0e6954f96c9491"])[0].send(:arguments).last
      assert_equal "html,json", gitlab_job(fake, ".", {}, [])[0].send(:arguments)[2], "nothing to compare with"
    end
  end

  def write_report(dir, new)
    FileUtils.mkdir_p(File.join(dir, "exposure-audit-report"))
    File.write(File.join(dir, "exposure-audit-report", "comment.md"), "### Exposure audit: #{new} new\n")
    File.write(File.join(dir, "exposure-audit-report", "report.json"), JSON.generate("compared_with_base" => { "new" => new }, "gem_updates" => []))
  end

  def test_the_gitlab_job_comments_only_when_the_change_adds_something
    project("Gemfile" => "") do |dir|
      gitlab do |fake, _|
        job, out = gitlab_job(fake, dir, {})
        write_report(dir, 0)
        job.send(:comment)
        assert_empty fake.notes
        write_report(dir, 2)
        job.send(:comment)
        assert_equal "Merge request comment added.\n", out.string
        assert_equal "<!-- exposure_audit exposure_audit -->\n### Exposure audit: 2 new\n\n[Full results](https://gitlab.example.com/j/1)\n", fake.notes.last["body"]
        write_report(dir, 0)
        job.send(:comment)
        assert_includes fake.notes.last["body"], "0 new", "the comment does not stay wrong"
      end
    end
  end

  def test_a_refused_or_missing_gitlab_token_is_said_and_does_not_fail_the_job
    project("Gemfile" => "") do |dir|
      write_report(dir, 1)
      gitlab(refuse: 403) do |fake, _|
        job, out = gitlab_job(fake, dir, {})
        job.send(:comment)
        assert_match(/WARNING: no comment on the merge request: GitLab answered 403 Forbidden\. Check the permissions/, out.string)
        refute_includes out.string, "t0ken"
        job, out = gitlab_job(fake, dir, "EXPOSURE_AUDIT_TOKEN" => "")
        job.send(:comment)
        assert_match(/the job has no EXPOSURE_AUDIT_TOKEN/, out.string)
      end
    end
  end

  def test_a_revoked_gitlab_token
    project("Gemfile" => "") do |dir|
      write_report(dir, 1)
      gitlab(refuse: 401) do |fake, _|
        job, out = gitlab_job(fake, dir, {})
        job.send(:comment)
        assert_match(/GitLab answered 401 Token was revoked\. You have to re-authorize from the user\. Check the/, out.string)
      end
    end
  end

  def test_the_gitlab_file_runs_the_job_that_comments
    script = YAML.load(ExposureAudit::CiSetup.new(".", "gitlab").text)["exposure_audit"]["script"].join
    assert_includes script, "/docker/gitlab.rb ."
    assert File.file?(File.expand_path("../docker/gitlab.rb", __dir__))
  end
end
