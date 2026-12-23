# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "json"
require "stringio"
require "fileutils"
require "socket"
require "yaml"
require "zlib"
require "rubygems/package"
require_relative "../docker/action"

# Added in 0.8.0: how a gem update was released, the ruby-advisory-db without git, the comment and the badge, and
# `init --ci`. GitHub is a small server in this process; nothing touches the network.
class Release080Test < Minitest::Test
  EA = ExposureAudit
  RS = EA::ReleaseSource

  # Answers as GitHub's API does, for one repository, and remembers what was asked.
  class FakeGithub
    attr_reader :asked, :comments, :refs, :commits, :url

    def initialize(comments: [], refuse: nil)
      @comments = comments
      @refuse = refuse
      @refs = {}
      @commits = {}
      @asked = []
      @server = TCPServer.new("127.0.0.1", 0)
      @url = "http://127.0.0.1:#{@server.addr[1]}"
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
      end
      body = size.zero? ? nil : JSON.parse(io.read(size))
      @asked << [verb, path, body]
      code, data = @refuse ? [@refuse, { "message" => "Resource not accessible by integration" }] : answer(verb, path.sub("/repos/acme/shop/", ""), body)
      text = JSON.generate(data)
      io.write "HTTP/1.1 #{code} X\r\nContent-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}"
      io.close
    end

    def answer(verb, path, body)
      case [verb, path]
      when ["GET", "git/ref/heads/exposure-audit-badge"] then @refs["badge"] ? [200, { "object" => { "sha" => @refs["badge"] } }] : [404, {}]
      when ["POST", "git/trees"] then [201, { "sha" => "tree-#{body['tree'][0]['content'].hash}" }]
      when ["POST", "git/commits"]
        sha = "c#{@commits.size}"
        @commits[sha] = { "message" => body["message"], "tree" => { "sha" => body["tree"] } }
        [201, { "sha" => sha }]
      when ["POST", "git/refs"], ["PATCH", "git/refs/heads/exposure-audit-badge"] then [201, { "ok" => @refs["badge"] = body["sha"] }]
      else
        case path
        when %r{\Agit/commits/(.+)} then [200, @commits.fetch($1)]
        when %r{\Aissues/7/comments\?per_page=100&page=(\d+)} then [200, @comments.each_slice(100).to_a[$1.to_i - 1] || []]
        when "issues/7/comments" then [201, @comments.push("id" => 99, "body" => body["body"], "user" => { "type" => "Bot" }).last]
        when %r{\Aissues/comments/(\d+)} then [200, @comments.find { |c| c["id"] == $1.to_i }.update("body" => body["body"])]
        else [404, {}]
        end
      end
    end
  end

  def github(**kw)
    fake = FakeGithub.new(**kw)
    yield fake, EA::GithubApi.new("t0ken", "acme/shop", api: fake.url)
  ensure
    fake.stop
  end

  # Replaces module functions for the block.
  def stub(mod, methods)
    old = methods.keys.map { |m| [m, mod.method(m)] }
    methods.each { |m, body| silent { mod.define_singleton_method(m, &body) } }
    yield
  ensure
    old.each { |m, original| silent { mod.define_singleton_method(m, original) } }
  end

  def silent
    verbose = $VERBOSE
    $VERBOSE = nil
    yield
  ensure
    $VERBOSE = verbose
  end

  def spec(version, source: "https://github.com/acme/acme", home: nil)
    Gem::Specification.new do |s|
      s.name = "acme"
      s.version = version
      s.homepage = home
      s.metadata = source ? { "source_code_uri" => source } : {}
    end
  end

  VERSIONS = %w[1.0.0 1.1.0 1.2.0 1.3.0].each_with_index.map { |v, i| { "number" => v, "created_at" => "2026-0#{i + 1}-01T00:00:00Z" } }.freeze

  # tags: { repository url => [tag, ...] }; signed: versions with an attestation.
  def released(tags: {}, signed: [], found: [], from: "1.2.0", to: "1.3.0", old: spec("1.2.0"), new: spec("1.3.0"))
    stub(RS, tags: ->(url, fresh: false) { fresh && tags["fresh"] || tags.fetch(url, []) }, signed?: ->(_n, v) { signed.include?(v) }) do
      RS.signals("acme", from, to, old, new, VERSIONS, found)
    end
  end

  REPO = "https://github.com/acme/acme.git"

  # ---------------------------------------------------------------- how an update was released

  def test_no_tag_is_reported_only_when_the_versions_before_had_one
    s = released(tags: { REPO => %w[v1.0.0 v1.1.0 v1.2.0] })
    assert_equal [["medium", :no_tag]], s.map { |x| [x[:level], x[:id]] }
    assert_includes s[0][:text], "version 1.3.0 has no tag in github.com/acme/acme, and 1.2.0, 1.1.0 have one"
    assert_empty released(tags: { REPO => %w[v1.0.0 v1.1.0 v1.2.0 v1.3.0] })
    assert_empty released(tags: { REPO => %w[v1.0.0 v1.2.0] }), "1.1.0 had none either: no habit"
    assert_empty released(tags: {}), "a project that does not tag"
    assert_empty released(tags: { REPO => %w[v1.1.0 v1.2.0], "fresh" => %w[v1.1.0 v1.2.0 v1.3.0] }), "tagged after the kept list"
    assert_empty released(tags: { REPO => %w[v1.1.0 v1.2.0] }, to: "1.3.0.rc1")
    assert_empty released(tags: { REPO => %w[v1.1.0 v1.2.0] }, old: spec("1.2.0", source: "https://example.com/acme"))
  end

  def test_the_new_version_cannot_choose_where_its_tags_are_looked_for
    fork = "https://github.com/evil/acme"
    tags = { REPO => %w[v1.1.0 v1.2.0] }
    assert_equal [:no_tag], released(tags: tags, new: spec("1.3.0", source: fork)).map { |s| s[:id] }
    # The project really moved: source_moved says so, and there is a tag.
    assert_empty released(tags: tags.merge("#{fork}.git" => %w[v1.3.0]), new: spec("1.3.0", source: fork))
  end

  def test_a_missing_signature_and_two_signs_together
    all = { REPO => %w[v1.1.0 v1.2.0 v1.3.0] }
    s = released(tags: all, signed: %w[1.2.0])
    assert_equal [["medium", :unsigned]], s.map { |x| [x[:level], x[:id]] }
    assert_empty released(tags: all, signed: %w[1.2.0 1.3.0])
    assert_empty released(tags: all)
    s = released(tags: { REPO => %w[v1.1.0 v1.2.0] }, signed: %w[1.2.0])
    assert_equal %w[high high], s.map { |x| x[:level] }
    s = released(tags: { REPO => %w[v1.1.0 v1.2.0] }, found: [{ level: "medium", id: :dependencies, text: "adds runtime dependencies: x" }])
    assert_equal ["high"], s.map { |x| x[:level] }
    assert_includes s[0][:text], "it may not come from the project, and it now adds dependencies"
    s = released(tags: { REPO => %w[v1.1.0 v1.2.0] }, found: [{ level: "low", id: :major, text: "major" }])
    assert_equal ["medium"], s.map { |x| x[:level] }, "a major version alone says nothing about who released it"
  end

  def test_tag_names
    %w[v1.2.3 1.2.3 V1_2_3 release-1.2.3 acme-1.2.3 acme/v1.2.3 acme-v1.2.3 rel_1_2_3].each { |t| assert RS.tag_of?(t, "acme", "1.2.3", false), t }
    %w[v11.2.3 other/v1.2.3 v1.2.3.1 1.2].each { |t| refute RS.tag_of?(t, "acme", "1.2.3", false), t }
    refute RS.tag_of?("v1.2.3", "acme", "1.2.3", true), "in a repository of many gems this can be another gem's tag"
    assert RS.tag_of?("acme/v1.2.3", "acme", "1.2.3", true)
    assert RS.tagged?(%w[whatever-1.2.3], "1.2.3")
    assert RS.tagged?(%w[v1.2], "1.2.0")
    refute RS.tagged?(%w[v11.2.3 v1.2.3.4 v0.1.2.3], "1.2.3")
  end

  def test_which_repository
    assert_equal({ url: REPO, shared: false }, RS.repository(spec("1.0.0", source: "https://github.com/acme/acme/tree/v1.0.0/sub")))
    assert_equal({ url: REPO, shared: true }, RS.repository(spec("1.0.0", source: "https://github.com/acme/acme/tree/version-3/gems/acme")))
    assert_equal REPO, RS.repository(spec("1.0.0", source: nil, home: "https://github.com/acme/acme.git"))[:url]
    ["https://evil.example/github.com/acme/acme", "https://github.com.evil.example/acme/acme", "file:///etc/passwd", "https://github.com/acme"].each do |u|
      assert_nil RS.repository(spec("1.0.0", source: u)), u
    end
  end

  def test_reading_gits_answer
    lines = ["#{'a' * 40} refs/tags/v1.0.0\n", "#{'b' * 40} refs/tags/v1.1.0 peeled:#{'c' * 40}\n"]
    assert_equal %w[v1.0.0 v1.1.0], RS.parse("#{lines.map { |l| RS.packet(l) }.join}0000")
    assert_equal [], RS.parse("0000")
    assert_equal [], RS.parse("not a git answer")
    assert_equal ["v1"], RS.parse("0001#{RS.packet("#{'a' * 40} refs/tags/v1\n")}00ff"), "cut off"
  end

  def test_a_repository_that_cannot_be_read_is_a_note
    c = EA::GemDiff::Change.new(name: "acme", from: "1.2.0", to: "1.3.0", signals: [])
    notes = []
    stub(RS, signals: ->(*) { raise EA::Error, "github.com: HTTP 503" }) do
      assert_empty EA::GemDiff.release_signals(c, { spec: spec("1.2.0") }, { spec: spec("1.3.0") }, VERSIONS, notes: notes)
    end
    assert_equal ["gem_diff: how acme 1.3.0 was released could not be checked: github.com: HTTP 503"], notes
  end

  def test_accepting_one_update
    c = EA::GemDiff::Change.new(name: "acme", from: "1.2.0", to: "1.3.0", risk: "high", signals: [{ level: "high", id: :no_tag, text: "no tag", where: [] }])
    assert_includes EA::GemNames.hint([c]), "Add \"acme 1.3.0\" to gem_diff.allow"
    EA::GemDiff.accept(c)
    assert_equal ["low", %i[accepted no_tag]], [c.risk, c.signals.map { |s| s[:id] }]
    assert_nil EA::GemNames.hint([c])
  end

  # ---------------------------------------------------------------- the ruby-advisory-db without git

  def archive(files)
    tar = StringIO.new(+"".b)
    Gem::Package::TarWriter.new(tar) { |t| files.each { |n, b| t.add_file_simple(n, 0o644, b.bytesize) { |f| f.write(b) } } }
    io = StringIO.new(+"".b)
    z = Zlib::GzipWriter.new(io)
    z.write(tar.string)
    z.close
    io.string
  end

  def test_advisory_list_without_git
    Dir.mktmpdir do |dir|
      own = File.join(dir, "ruby-advisory-db")
      asked = 0
      good = archive("ruby-advisory-db-master/gems/rack/CVE-1.yml" => "---\n", "ruby-advisory-db-master/rubies/ruby/CVE-2.yml" => "---\n")
      answer = good
      env = ENV.delete("BUNDLER_AUDIT_DB")
      stub(EA::AdvisoryDb, own: -> { own }, shared: -> { File.join(dir, "none") }, git?: -> { false }) do
        stub(EA::Http, get_bytes: ->(*, **) { asked += 1; answer.is_a?(String) ? answer : raise(EA::Error, "no network") }) do
          assert_nil EA::AdvisoryDb.update("bundle-audit")
          assert_equal own, EA::AdvisoryDb.path
          assert File.file?(File.join(own, "rubies/ruby/CVE-2.yml"))
          assert_nil EA::AdvisoryDb.update("bundle-audit")
          assert_equal 1, asked, "kept for some hours"
          File.utime(Time.now - 90_000, Time.now - 90_000, own)
          answer = nil
          assert_equal "the ruby-advisory-db could not be downloaded (no network); checked with the one last downloaded", EA::AdvisoryDb.update("bundle-audit")
          answer = archive("x/readme" => "no advisories")
          assert_includes EA::AdvisoryDb.update("bundle-audit"), "the archive holds no advisories"
          assert EA::AdvisoryDb.there?(own), "a bad download leaves the old list"
          FileUtils.rm_rf(own)
          answer = nil
          assert_equal "the ruby-advisory-db could not be downloaded (no network)", EA::AdvisoryDb.update("bundle-audit")
        end
      end
      ENV["BUNDLER_AUDIT_DB"] = env if env
    end
  end

  def test_a_folder_name_is_not_a_pattern
    Dir.mktmpdir do |dir|
      odd = File.join(dir, "a[b]{c}")
      FileUtils.mkdir_p(File.join(odd, "gems"))
      FileUtils.mkdir_p(File.join(odd, "rubies", "ruby"))
      File.write(File.join(odd, "rubies", "ruby", "CVE-1.yml"), "---\ncve: 2026-1\n")
      assert_equal [File.join(odd, "gems"), File.join(odd, "rubies")], EA::AdvisoryDb.inside(odd)
      stub(EA::AdvisoryDb, path: -> { odd }) { assert_equal [{ "cve" => "2026-1" }], EA::RuntimeAdvisories.ruby_entries }
    end
  end

  def test_an_advisory_list_someone_else_keeps
    env = ENV["BUNDLER_AUDIT_DB"]
    Dir.mktmpdir do |dir|
      ENV["BUNDLER_AUDIT_DB"] = dir
      stub(EA::AdvisoryDb, git?: -> { false }) do
        assert_equal dir, EA::AdvisoryDb.path
        assert_includes EA::AdvisoryDb.update("bundle-audit"), "there is no ruby-advisory-db in #{dir}"
        FileUtils.mkdir_p(File.join(dir, "gems"))
        assert_nil EA::AdvisoryDb.update("bundle-audit")
      end
    end
  ensure
    ENV["BUNDLER_AUDIT_DB"] = env
  end

  # ---------------------------------------------------------------- comment and badge

  def finding(id, title: "t", severity: "HIGH", verdict: "Yes", new: nil, pkg: "rack")
    f = EA::Finding.new(id: id, kind: :package, title: title, severity: severity, found_by: ["osv"],
                        affects: [{ package: pkg, version: "3.2.8", ecosystem: "RubyGems", lockfile: "Gemfile.lock", fixed_in: ["3.2.9"], parents: [] }],
                        exposure: { verdict: verdict, reason: "r", evidence: [] })
    f.in_base = !new unless new.nil?
    f
  end

  def report(findings, compared: nil, changes: [], scans: {}, config: {})
    r = EA::Scanner::Result.new(project: "/srv/shop", source_label: "files on disk", started_at: Time.now, finished_at: Time.now, scans: scans,
                                manifests: [], packages: [], findings: findings, runtimes: [], notes: [], gem_changes: changes)
    r.compared = compared
    EA::Report.new(r, EA::Config.new(config))
  end

  def test_comment
    risky = EA::GemDiff::Change.new(name: "acme", from: "1.0", to: "1.1", risk: "high", signals: [{ level: "high", id: :no_tag, text: "no tag", where: [] }])
    fresh = finding("CVE-1", title: "ping @octocat | <img src=x> `x`", new: true)
    md = report([fresh, finding("CVE-2", new: false)], compared: { base: "main", new: 1, known: 1, all: true, gaps: ["npm_audit"] }, changes: [risky]).comment_markdown
    assert_includes md, "### Exposure audit: 1 new finding, 1 gem update to check"
    assert_includes md, "| `rack 3.2.8` | 1 high<br>[CVE-1](https://nvd.nist.gov/vuln/detail/CVE-1) ping @<!-- -->octocat \\| &lt;img src=x>"
    refute_includes md, "CVE-2", "it was there before"
    assert_includes md, "| **Really exposed** | Upgrade to 3.2.9"
    assert_includes md, "| **HIGH** | `acme 1.0 → 1.1` | no tag |"
    assert_includes md, "npm_audit did not run on main, so what only it finds counts as new here."
    assert_includes md, "**2 really exposed**, 2 open findings"
    assert_includes report([finding("CVE-2", new: false)], compared: { base: "main", new: 0, known: 1, all: true, gaps: [] }).comment_markdown, "nothing new in this change"
    assert_includes report([finding("CVE-2")]).comment_markdown, "### Exposure audit: 1 really exposed, 1 open findings"
  end

  def test_badge
    ran = Hash[EA::Config::SCANS.map { |s| [s, "ran"] }]
    svg = report([finding("CVE-1"), finding("CVE-2", verdict: "Unlikely")], scans: ran).badge_svg
    assert_includes svg, "exposure audit: 1 really exposed</title>"
    assert_includes svg, "#C0392B"
    assert_includes report([], scans: ran).badge_svg, "#2E7D32"
    svg = report([], scans: ran.merge("npm_audit" => "failed")).badge_svg
    assert_includes svg, "0 really exposed (partly checked)", "a scan that did not run is not a zero"
    refute_includes svg, "#2E7D32"
  end

  def test_every_format_is_known_to_the_scan_as_its_own_file
    Dir.mktmpdir do |dir|
      files = report([finding("CVE-1")]).write(dir, EA::Config::FORMATS)
      assert_empty files.map { |f| File.basename(f) } - EA::Report::FILES
      assert_equal EA::Config::FORMATS.size + 1, files.size
    end
  end

  def test_a_comment_is_added_once_then_updated
    github(comments: [{ "id" => 1, "body" => "<!-- exposure_audit  -->\nmine? no", "user" => { "type" => "User" } }]) do |fake, api|
      assert_nil api.comment(7, "<!-- exposure_audit  -->", "nothing", create: false)
      assert_equal :added, api.comment(7, "<!-- exposure_audit  -->", "one")
      assert_equal :updated, api.comment(7, "<!-- exposure_audit  -->", "two", create: false)
      assert_equal :added, api.comment(7, "<!-- exposure_audit web -->", "another app")
      assert_equal ["<!-- exposure_audit  -->\nmine? no", "<!-- exposure_audit  -->\ntwo", "<!-- exposure_audit web -->\nanother app"], fake.comments.map { |c| c["body"] }
      writes = fake.asked.reject { |v, *| v == "GET" }.size
      api.comment(7, "<!-- exposure_audit  -->", "two")
      assert_equal writes, fake.asked.reject { |v, *| v == "GET" }.size, "the same text is not sent again"
    end
  end

  def test_a_comment_far_down_is_found
    many = Array.new(150) { |i| { "id" => i, "body" => "hello", "user" => { "type" => "User" } } } + [{ "id" => 900, "body" => "<!-- m -->\nold", "user" => { "type" => "Bot" } }]
    github(comments: many) { |_, api| assert_equal :updated, api.comment(7, "<!-- m -->", "new") }
  end

  def test_the_badge_branch
    github do |fake, api|
      api.badge("badge.svg", "<svg>1</svg>")
      first = fake.refs["badge"]
      assert first
      api.badge("badge.svg", "<svg>1</svg>")
      assert_equal first, fake.refs["badge"], "no commit when nothing changed"
      api.badge("badge.svg", "<svg>0</svg>")
      refute_equal first, fake.refs["badge"]
      assert(fake.asked.select { |_, path, _| path.end_with?("git/commits") }.all? { |_, _, body| body["parents"] == [] })
      fake.commits[fake.refs["badge"]]["message"] = "my own work"
      mine = fake.refs["badge"]
      assert_raises(EA::Error) { api.badge("badge.svg", "<svg>2</svg>") }
      assert_equal mine, fake.refs["badge"], "a branch that is not ours is left alone"
    end
  end

  # What the Action does with a finished report. Returns its output.
  def action(fake, dir, event, env = {})
    File.write(File.join(dir, "event.json"), JSON.generate(event))
    out = StringIO.new
    env = { "INPUT_TOKEN" => "t0ken", "INPUT_COMMENT" => "true", "INPUT_BADGE" => "true", "GITHUB_REPOSITORY" => "acme/shop", "GITHUB_API_URL" => fake.url,
            "GITHUB_SERVER_URL" => "https://github.com", "GITHUB_RUN_ID" => "5", "GITHUB_EVENT_PATH" => File.join(dir, "event.json"), "GITHUB_REF" => "refs/heads/main" }.merge(env)
    a = EA::Action.new(env, out: out)
    refute env.key?("INPUT_TOKEN"), "no program the scan starts may see it"
    report([finding("CVE-1", new: true)], compared: { base: "abc", new: 1, known: 0, all: true, gaps: [] }).write(dir, %w[json comment badge])
    a.send(:comment, dir, "") if a.send(:comment?)
    a.send(:badge, dir, "")
    out.string
  end

  def test_the_action_comments_on_pull_requests_and_keeps_the_badge_on_the_default_branch
    Dir.mktmpdir do |dir|
      github do |fake, _|
        assert_equal "Pull request comment added.\n", action(fake, dir, "pull_request" => { "number" => 7 }, "repository" => { "default_branch" => "main" })
        assert_includes fake.comments[0]["body"], "[Full results](https://github.com/acme/shop/actions/runs/5)"
        assert_empty fake.refs, "a pull request never changes the badge"
        assert_includes action(fake, dir, "repository" => { "default_branch" => "main" }), "(https://github.com/acme/shop/raw/exposure-audit-badge/badge.svg)](https://github.com/vikashagarwal/exposure_audit)"
        fake.refs.clear
        assert_equal "", action(fake, dir, "repository" => { "default_branch" => "trunk" })
        assert_empty fake.refs
      end
    end
  end

  def test_a_read_only_token_is_a_warning_not_a_failure
    Dir.mktmpdir do |dir|
      github(refuse: 403) do |fake, _|
        out = action(fake, dir, "pull_request" => { "number" => 7 })
        assert_includes out, "::warning::exposure_audit: no comment on the pull request: GitHub answered 403 Resource not accessible by integration."
        assert_includes out, "from a fork"
        refute_includes out, "t0ken"
        assert_includes action(fake, dir, "repository" => { "default_branch" => "main" }), "contents: write"
      end
      github { |fake, _| assert_includes action(fake, dir, { "pull_request" => { "number" => 7 } }, "INPUT_TOKEN" => ""), "there is no token" }
    end
  end

  # ---------------------------------------------------------------- init --ci

  def init(*args)
    out = StringIO.new
    err = StringIO.new
    [EA::CLI.new(["init"] + args, out: out, err: err).run, out.string + err.string]
  end

  def test_init_ci_for_github
    Dir.mktmpdir do |dir|
      file = File.join(dir, ".github/workflows/exposure-audit.yml")
      assert_equal 0, init("--ci", dir)[0]
      yml = YAML.load(File.read(file))
      assert_equal %w[contents pull-requests], yml["permissions"].keys
      step = yml["jobs"]["exposure-audit"]["steps"][1]
      assert_equal "vikashagarwal/exposure_audit@v#{EA::VERSION}", step["uses"]
      inputs = YAML.load(File.read(File.expand_path("../action.yml", __dir__)))["inputs"].keys
      assert_empty step["with"].keys - inputs, "the Action has no such input"
      File.write(file, "mine")
      status, text = init("--ci", dir)
      assert_equal 2, status
      assert_includes text, "already exists"
      assert_equal "mine", File.read(file)
      assert_equal 0, init("--ci", "--force", dir)[0]
      refute File.exist?(File.join(dir, ".exposure_audit.yml")), "that is what init without --ci writes"
    end
  end

  def test_init_ci_for_gitlab
    Dir.mktmpdir do |dir|
      assert_equal 0, init("--ci", "gitlab", dir)[0]
      job = YAML.load(File.read(File.join(dir, ".gitlab/exposure-audit.yml")))["exposure_audit"]
      assert_equal "ghcr.io/vikashagarwal/exposure_audit:#{EA::VERSION}", job["image"]["name"]
      assert_equal [{ "local" => ".gitlab/exposure-audit.yml" }], YAML.load(File.read(File.join(dir, ".gitlab-ci.yml")))["include"]
    end
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, ".gitlab-ci.yml"), "test:\n  script: x\n")
      status, text = init("--ci", dir)
      assert_equal 0, status
      assert_includes text, "Add it to .gitlab-ci.yml"
      assert_equal "test:\n  script: x\n", File.read(File.join(dir, ".gitlab-ci.yml")), "never edited"
    end
    Dir.mktmpdir { |dir| assert_equal 2, init("--ci=jenkins", dir)[0] }
  end

  def test_init_still_writes_the_settings
    Dir.mktmpdir do |dir|
      assert_equal 0, init(dir)[0]
      assert_equal 2, init(dir)[0]
      assert_equal 0, init(dir, "--force")[0]
      assert File.exist?(File.join(dir, ".exposure_audit.yml"))
    end
  end
end
