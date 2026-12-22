# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "json"

# Speed-ups (saved searches, shared searches, excludes, threads), the severity fix, and the scans added in
# 0.2.0: bundled_js, github_actions, uv.lock and the SARIF report.
class AdditionsTest < Minitest::Test
  V = ExposureAudit::VendoredJs
  L = ExposureAudit::Lockfiles

  def with_files(files, git: false)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      if git
        ok = system("git", "-C", dir, "init", "-q", out: File::NULL, err: File::NULL) &&
             system("git", "-C", dir, "add", "-A", out: File::NULL, err: File::NULL)
        skip "git is not available" unless ok
      end
      yield ExposureAudit::Source.new(dir)
    end
  end

  # ---------------------------------------------------------------- speed

  def test_grep_within_returns_what_grep_returns
    files = { "app/views/a.html.erb" => "<%= javascript_include_tag 'jquery-1.8.2.min.js' %>\nplain line\n",
              "app/views/b.html.erb" => "<script src=\"/js/jquery-1.8.2.js\"></script>\n<script src=\"/js/other.js\"></script>\n" }
    [false, true].each do |git|
      with_files(files, git: git) do |src|
        re = "(^|[/'\"= ])jquery-1\\.8\\.2([._-]min)?\\.js"
        assert_equal src.grep(re, globs: ["*.erb"], limit: 10), src.grep_within("\\.js", re, globs: ["*.erb"], limit: 10)
        assert_equal 2, src.grep_within("\\.js", re, globs: ["*.erb"], limit: 10).size
        assert_equal 1, src.grep_within("\\.js", re, globs: ["*.erb"], limit: 1).size
      end
    end
  end

  def test_grep_within_plain_strings_and_needle
    files = { "app/javascript/a.js" => "picker.datepicker({ closeText: 'x' })\n_.flatten(list)\nnothing here\n",
              "app/javascript/b.js" => "var opts = { altField: '#d' };\n" }
    [false, true].each do |git|
      with_files(files, git: git) do |src|
        needles = %w[_.flatten altField closeText]
        opt = "(^|[^A-Za-z0-9_$])['\"]?closeText['\"]?[[:space:]]*:"
        assert_equal src.grep(opt, globs: ["*.js"]), src.grep_within(needles, opt, globs: ["*.js"], needle: "closeText")
        call = "(^|[^A-Za-z0-9_$.])_\\.flatten[[:space:]]*\\("
        assert_equal [["app/javascript/a.js", 2, "_.flatten(list)"]], src.grep_within(needles, call, globs: ["*.js"], needle: "_.flatten")
        assert_equal ["app/javascript/b.js"], src.grep_within(needles, "altField", globs: ["*.js"], needle: "altField").map(&:first)
      end
    end
  end

  def test_grep_answers_are_saved_and_excludes_apply
    with_files({ "app/a.rb" => "needle\n", "spec/a_spec.rb" => "needle\n" }, git: true) do |src|
      first = src.grep("needle", globs: ["*.rb"], limit: nil)
      assert_equal %w[app/a.rb spec/a_spec.rb], first.map(&:first)
      File.write(File.join(src.root, "app/b.rb"), "needle\n")
      assert_equal first, src.grep("needle", globs: ["*.rb"], limit: nil), "the same search is answered from the saved result"
      assert_equal %w[app/a.rb], src.grep("needle", globs: ["*.rb"], limit: nil, exclude: ["**/spec/**"]).map(&:first) - ["app/b.rb"]
      src.exclude = ["spec/**"]
      refute_includes src.grep("needle", globs: ["*.rb"], limit: nil).map(&:first), "spec/a_spec.rb"
    end
  end

  def test_paths_exclude_reaches_the_exposure_searches
    config = ExposureAudit::Config.new("paths" => { "exclude" => ["legacy/**"] })
    assert config.excluded?("legacy/x.js")
    refute config.excluded?("app/x.js")
    assert ExposureAudit::Source.glob_match?("**/fixtures/*.lock", "a/fixtures/x.lock")
    assert ExposureAudit::Source.glob_match?("**/spec/**", "spec/a_spec.rb")
    assert ExposureAudit::Source.glob_match?("**/spec/**", "engines/x/spec/models/a_spec.rb")
    refute ExposureAudit::Source.glob_match?("**/spec/**", "app/spec.rb")
  end

  def test_parallel_map_keeps_order_and_raises_the_first_error
    assert_equal (1..20).map { |i| i * 2 }, ExposureAudit::Compat.parallel_map((1..20).to_a, 4) { |i| sleep(0.001 * (20 - i)); i * 2 }
    err = assert_raises(RuntimeError) { ExposureAudit::Compat.parallel_map([1, 2, 3], 3) { |i| raise "boom #{i}" if i > 1; i } }
    assert_equal "boom 2", err.message
  end

  # ---------------------------------------------------------------- severity

  def test_severity_takes_the_cvss_rating_when_it_is_higher
    vuln = { "database_specific" => { "severity" => "MODERATE" },
             "severity" => [{ "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N" }] }
    sev, score, = ExposureAudit::Osv.severity_of(vuln)
    assert_equal ["HIGH", 7.2], [sev, score]
    vuln["database_specific"]["severity"] = "CRITICAL"
    assert_equal "CRITICAL", ExposureAudit::Osv.severity_of(vuln).first
  end

  # ---------------------------------------------------------------- library banners

  def test_new_banners
    assert_equal "1.3.7", V.version_in("/*!\n * Quill Editor v1.3.7\n * https://quilljs.com/", "quill")
    assert_equal "2.11.8", V.version_in("/**\n * @popperjs/core v2.11.8 - MIT License\n */", "@popperjs/core")
    assert_equal "4.6.13", V.version_in("/* flatpickr v4.6.13, @license MIT */", "flatpickr")
    assert_equal "3.10.1", V.version_in("/*!\n\nJSZip v3.10.1 - A JavaScript class for generating and reading zip files", "jszip")
    assert_equal "1.0.41", V.version_in("/* UAParser.js v1.0.41\n   Copyright", "ua-parser-js")
    assert_equal "5.32.1", V.version_in("/*\n * jQuery File Upload Plugin 5.32.1\n", "blueimp-file-upload")
  end

  def test_moment_timezone_is_not_read_as_moment
    tz = "//! moment-timezone.js\n//! version : 0.5.48\n"
    assert_nil V.version_in(tz, "moment")
    assert_equal "0.5.48", V.version_in(tz, "moment-timezone")
    assert_equal "2.29.4", V.version_in("//! moment.js\n//! version : 2.29.4\n", "moment")
  end

  def test_libraries_inside_bundles_and_source_maps
    filler = "var x = 1;\n" * 3000
    map = { "version" => 3, "sources" => ["webpack:///./node_modules/moment/moment.js", "webpack:///./src/app.js"],
            "sourcesContent" => ["//! moment.js\n//! version : 2.29.1\n", "import moment from 'moment'"] }
    files = { "public/build/static/js/main.4f2a.chunk.js" => "#{filler}/*!\n * Quill Editor v1.3.7\n */\n#{filler}",
              "public/build/static/js/app.js" => "console.log(1)\n",
              "public/build/static/js/app.js.map" => JSON.generate(map),
              "public/js/jquery.js" => "/*! jQuery v3.4.1 | (c) JS Foundation */\n#{filler}" }
    with_files(files) do |src|
      config = ExposureAudit::Config.new
      known = V.find(src, config)
      found = V.find_in_bundles(src, config, known)
      by = found.map { |p| ["#{p.name}@#{p.version}", p] }.to_h
      assert_equal %w[moment@2.29.1 quill@1.3.7], by.keys.sort, "jQuery's own file is already listed by vendored_js"
      assert_equal :bundled_js, by["quill@1.3.7"].origin
      assert_equal "found in public/build/static/js/main.4f2a.chunk.js", by["quill@1.3.7"].note
      assert_equal "found in public/build/static/js/app.js", by["moment@2.29.1"].note
    end
  end

  # ---------------------------------------------------------------- lockfiles

  def test_uv_lock
    text = <<~TOML
      version = 1

      [[package]]
      name = "app"
      version = "0.1.0"
      source = { virtual = "." }
      dependencies = [
          { name = "requests" },
      ]

      [package.dev-dependencies]
      dev = [
          { name = "pytest" },
      ]

      [[package]]
      name = "requests"
      version = "2.31.0"
      source = { registry = "https://pypi.org/simple" }
      dependencies = [
          { name = "urllib3" },
      ]

      [[package]]
      name = "urllib3"
      version = "2.0.7"
      source = { registry = "https://pypi.org/simple" }

      [[package]]
      name = "pytest"
      version = "8.0.0"
      source = { registry = "https://pypi.org/simple" }
    TOML
    m = L.parse_uv(text, "uv.lock", nil)
    by = m.packages.map { |p| [p.name, p] }.to_h
    assert_equal %w[pytest requests urllib3], by.keys.sort
    assert by["requests"].direct
    refute by["urllib3"].direct
    assert_equal ["requests"], by["urllib3"].parents
    assert_equal true, by["pytest"].dev
    assert_equal "PyPI", by["urllib3"].ecosystem
    assert_equal :uv, L.discover(Struct.new(:files).new(["py/uv.lock"])).first.first
  end

  def test_github_actions
    text = <<~YAML
      jobs:
        test:
          steps:
            - uses: actions/checkout@v4
            - uses: actions/setup-node@v4.0.2
            - uses: "EndBug/add-and-commit@v9.1.4"
            - uses: tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567
            - uses: github/codeql-action/init@v3.25.1 # comment
            - uses: ./local-action
            - uses: docker://alpine:3.19
    YAML
    m = L.parse_github_actions(text, ".github/workflows/ci.yml", nil)
    assert_equal [["EndBug/add-and-commit", "9.1.4"], ["actions/setup-node", "4.0.2"], ["github/codeql-action", "3.25.1"]],
                 m.packages.map { |p| [p.name, p.version] }.sort
    assert_equal "GitHub Actions", m.packages.first.ecosystem
    assert_equal ["actions/checkout@v4", "tj-actions/changed-files@0123456789ab (commit, no version comment)"], m.unpinned
  end

  # ---------------------------------------------------------------- report and verdicts

  def test_sarif_report
    f = ExposureAudit::Finding.new(id: "GHSA-aaaa-bbbb-cccc", aliases: ["CVE-2024-1"], kind: :package, title: "XSS in x",
                                   severity: "MODERATE", score: 7.2,
                                   affects: [{ package: "x", version: "1.0.0", ecosystem: "npm", lockfile: "web/package-lock.json", fixed_in: ["1.0.1"] }],
                                   exposure: { verdict: "Likely", reason: "Ships.", evidence: [] })
    code = ExposureAudit::Finding.new(id: "BRAKEMAN-SQL-1", kind: :code, title: "SQL Injection", severity: "HIGH", location: "app/a.rb:7",
                                      affects: [], references: ["https://brakemanscanner.org/docs/warning_types/sql_injection/"],
                                      exposure: { verdict: "Yes", reason: "r", evidence: [] })
    code.ignored = "accepted"
    result = ExposureAudit::Scanner::Result.new(project: "/p", source_label: "x", started_at: Time.now, finished_at: Time.now, config_path: nil,
                                                scans: {}, manifests: [], packages: [], findings: [f, code], runtimes: [], notes: [], history: nil)
    sarif = ExposureAudit::Report.new(result, ExposureAudit::Config.new).sarif
    run = JSON.parse(JSON.generate(sarif))["runs"].first
    assert_equal "CVE-2024-1", run["tool"]["driver"]["rules"][0]["id"]
    assert_equal "BRAKEMAN-SQL-1", run["tool"]["driver"]["rules"][1]["id"]
    assert_equal "7.2", run["tool"]["driver"]["rules"].first["properties"]["security-severity"]
    res = run["results"]
    assert_equal "warning", res[0]["level"]
    assert_equal "web/package-lock.json", res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert_includes res[0]["message"]["text"], "Fixed in: 1.0.1."
    assert_equal 7, res[1]["locations"][0]["physicalLocation"]["region"]["startLine"]
    assert_equal "accepted", res[1]["suppressions"][0]["justification"]
    assert_raises(ExposureAudit::Error) { ExposureAudit::Config.new("report" => { "formats" => %w[pdf] }) }
    ExposureAudit::Config.new("report" => { "formats" => %w[sarif] })
  end

  def test_verdicts_for_bundles_and_actions
    with_files({ "public/build/main.chunk.js" => "x", "app/views/layouts/app.html.erb" => "<script src='/build/main.chunk.js'></script>\n" }) do |src|
      exp = ExposureAudit::Exposure.new(src, [])
      a = { package: "quill", version: "1.3.7", ecosystem: "npm", lockfile: "public/build/main.chunk.js", origin: :bundled_js,
            note: "found in public/build/main.chunk.js", fixed_in: [] }
      f = ExposureAudit::Finding.new(id: "GHSA-x", kind: :package, severity: "HIGH", affects: [a])
      assert_equal "Likely", exp.assess(f)[:verdict]
      a2 = a.merge(lockfile: "public/build/other.js", note: "found in public/build/other.js")
      assert_equal "Needs review", exp.assess(ExposureAudit::Finding.new(id: "GHSA-y", kind: :package, severity: "HIGH", affects: [a2]))[:verdict]
      gha = { package: "EndBug/add-and-commit", version: "9.1.4", ecosystem: "GitHub Actions", lockfile: ".github/workflows/ci.yml",
              origin: :github_action, fixed_in: [] }
      assert_equal "Needs review", exp.assess(ExposureAudit::Finding.new(id: "GHSA-z", kind: :package, severity: "HIGH", affects: [gha]))[:verdict]
    end
  end
  # The reason names the copy a page loads, not an unused one listed before it.
  def test_reason_names_the_loaded_copy_first
    files = { "public/js/archive/grid_123456-min.js" => "x", "public/js/grid/grid.full.min.js" => "x",
              "app/views/layouts/app.html.erb" => "<script src='/js/grid/grid.full.min.js'></script>\n" }
    with_files(files) do |src|
      exp = ExposureAudit::Exposure.new(src, [])
      a = { package: "dompurify", version: "2.0.7", ecosystem: "npm", lockfile: "public/js/archive/grid_123456-min.js", origin: :bundled_js,
            note: "found in public/js/archive/grid_123456-min.js, public/js/grid/grid.full.min.js", fixed_in: [] }
      r = exp.assess(ExposureAudit::Finding.new(id: "GHSA-a", kind: :package, severity: "HIGH", affects: [a]))
      assert_equal "Likely", r[:verdict]
      assert_match %r{\Adompurify 2\.0\.7 is compiled into public/js/grid/grid\.full\.min\.js, which app/views/layouts/app\.html\.erb:1 loads}, r[:reason]
      assert_includes r[:reason], "An unused copy (public/js/archive/grid_123456-min.js) also contains it."
    end
  end

  # A copy only a server-side tool uses (outside the served folders) is not described as shipping to browsers.
  def test_server_only_copy_is_not_said_to_ship_to_browsers
    files = { "lib/charts/chartlib.js" => "x", "lib/charts/render.js" => "var lib = 'lib/charts/chartlib.js';\n",
              "lib/charts/image.rb" => "system('phantomjs', 'lib/charts/render.js')\n", "Gemfile" => "source 'https://rubygems.org'\n" }
    with_files(files) do |src|
      exp = ExposureAudit::Exposure.new(src, [])
      a = { package: "highcharts", version: "4.0.4", ecosystem: "npm", lockfile: "lib/charts/chartlib.js", origin: :vendored_js,
            note: "found in lib/charts/chartlib.js", fixed_in: [] }
      r = exp.assess(ExposureAudit::Finding.new(id: "GHSA-b", kind: :package, severity: "HIGH", affects: [a]))
      assert_equal "Likely", r[:verdict]
      assert_includes r[:reason], "run on the server"
      refute_includes r[:reason], "ships to browsers"
      # The same copy under public/ is served to browsers.
      a2 = a.merge(lockfile: "public/charts/chartlib.js", note: "found in public/charts/chartlib.js")
      File.write(File.join(src.root, "public/charts/chartlib.js").tap { |f| FileUtils.mkdir_p(File.dirname(f)) }, "x")
      File.write(File.join(src.root, "app/views/c.html.erb").tap { |f| FileUtils.mkdir_p(File.dirname(f)) }, "<script src='/charts/chartlib.js'></script>\n")
      r2 = ExposureAudit::Exposure.new(ExposureAudit::Source.new(src.root), []).assess(ExposureAudit::Finding.new(id: "GHSA-c", kind: :package, severity: "HIGH", affects: [a2]))
      assert_includes r2[:reason], "ships to browsers"
    end
  end
  # A bundle whose build number the view writes as ERB or Ruby interpolation, with or without "_", is loaded.
  def test_bundle_loaded_under_a_build_number_written_in_erb
    files = { "public/js/pkg/grid12345678-min.js" => "x", "public/js/pkg/tools_12345678-min.js" => "x",
              "public/js/pkg/other12345678-min.js" => "x",
              "app/views/layouts/app.html.erb" => "<script src=\"/js/pkg/grid<%=APP_VERSION-%>-min.js\"></script>\n" \
                                                  "<script src=\"/js/pkg/tools_<%= APP_VERSION %>-min.js\"></script>\n",
              "app/helpers/pkg_helper.rb" => "def other; \"/js/pkg/other\#{APP_VERSION}-min.js\"; end\n" }
    with_files(files) do |src|
      exp = ExposureAudit::Exposure.new(src, [])
      %w[grid12345678 tools_12345678 other12345678].each do |name|
        a = { package: "dompurify", version: "2.0.7", ecosystem: "npm", lockfile: "public/js/pkg/#{name}-min.js", origin: :bundled_js,
              note: "found in public/js/pkg/#{name}-min.js", fixed_in: [] }
        r = exp.assess(ExposureAudit::Finding.new(id: "GHSA-#{name}", kind: :package, severity: "HIGH", affects: [a]))
        assert_equal "Likely", r[:verdict], name
        refute_includes r[:reason], "unused", name
      end
      # A name that only starts the same ("panelbar" for "panel") is not a reference to the file.
      File.write(File.join(src.root, "public/js/pkg/panel12345678-min.js"), "x")
      File.write(File.join(src.root, "app/views/layouts/bar.html.erb"), "<script src=\"/js/pkg/panelbar<%=APP_VERSION-%>-min.js\"></script>\n")
      a = { package: "dompurify", version: "2.0.7", ecosystem: "npm", lockfile: "public/js/pkg/panel12345678-min.js", origin: :bundled_js,
            note: "found in public/js/pkg/panel12345678-min.js", fixed_in: [] }
      r = ExposureAudit::Exposure.new(ExposureAudit::Source.new(src.root), []).assess(ExposureAudit::Finding.new(id: "GHSA-panel", kind: :package, severity: "HIGH", affects: [a]))
      assert_equal "Needs review", r[:verdict]
    end
  end
end
