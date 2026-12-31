# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require "exposure_audit"

# Which advisories apply (GitHub Actions ranges), how bad they are (CVSS 4.0) and whether Python code uses the part.
class AdvisoryMatchingTest < Minitest::Test
  A = ExposureAudit::GithubActions
  SHA = "d6e91a2266cdb9d62096cebf1e8546899c6aa18f"

  def with_files(files)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      yield ExposureAudit::Source.new(dir)
    end
  end

  def stub(object, name, value)
    original = object.method(name)
    object.define_singleton_method(name) { |*args, **kw| value.respond_to?(:call) ? value.call(*args, **kw) : value }
    yield
  ensure
    object.define_singleton_method(name, original)
  end

  def action(name, version, note = nil)
    ExposureAudit::Package.new(name: name, version: version, ecosystem: "GitHub Actions", lockfile: ".github/workflows/ci.yml",
                               direct: true, parents: [], origin: :github_action, note: note || "#{name}@v#{version}")
  end

  def advisory(name, events, extra = {})
    { "id" => "GHSA-#{name.downcase.tr('/', '-')}", "summary" => "Bad action", "database_specific" => { "severity" => "HIGH" },
      "affected" => [{ "package" => { "name" => name, "ecosystem" => "GitHub Actions" },
                       "ranges" => [{ "type" => "ECOSYSTEM", "events" => events }] }.merge(extra)] }
  end

  # A zip with one file per text, as OSV.dev publishes its lists. store: leave them uncompressed.
  def zip(texts, store: false)
    body = "".b
    central = "".b
    texts.each_with_index do |text, i|
      name = "GHSA-#{i}.json"
      raw = text.b
      data = store ? raw : Zlib::Deflate.new(Zlib::BEST_COMPRESSION, -Zlib::MAX_WBITS).deflate(raw, Zlib::FINISH)
      sizes = [Zlib.crc32(raw), data.bytesize, raw.bytesize].pack("VVV")
      at = body.bytesize
      body << "PK\x03\x04".b << [20, 0, store ? 0 : 8, 0, 0].pack("v5") << sizes << [name.size, 0].pack("vv") << name.b << data
      central << "PK\x01\x02".b << [20, 20, 0, store ? 0 : 8, 0, 0].pack("v6") << sizes << [name.size, 0, 0, 0, 0].pack("v5") << [0, at].pack("VV") << name.b
    end
    body + central + "PK\x05\x06".b + [0, 0, texts.size, texts.size].pack("v4") + [central.bytesize, body.bytesize].pack("VV") + [0].pack("v")
  end

  # ---------------------------------------------------------------- GitHub Actions

  def test_versions_are_compared_with_the_advisory_ranges
    fixed = [{ "introduced" => "0" }, { "fixed" => "46.0.1" }]
    v = advisory("tj-actions/changed-files", fixed)
    assert A.affects?(v, action("tj-actions/changed-files", "45.0.6"))
    refute A.affects?(v, action("tj-actions/changed-files", "46.0.1"))
    refute A.affects?(v, action("tj-actions/branch-names", "1.0.0"))

    two = advisory("a/b", [{ "introduced" => "1.0.0" }, { "fixed" => "1.2.0" }, { "introduced" => "2.0.0" }, { "last_affected" => "2.1.0" }])
    hit = %w[0.9.0 1.0.0 1.1.9 1.2.0 2.0.0 2.1.0 2.1.1].select { |x| A.affects?(two, action("a/b", x)) }
    assert_equal %w[1.0.0 1.1.9 2.0.0 2.1.0], hit
  end

  def test_action_names_match_in_any_case_and_by_path
    v = advisory("Azure/setup-kubectl", [{ "introduced" => "0" }, { "fixed" => "3" }])
    assert A.affects?(v, action("azure/setup-kubectl", "2.0.1"))

    slim = advisory("super-linter/super-linter/slim", [{ "introduced" => "6.0.0" }, { "fixed" => "8.3.1" }])
    refute A.affects?(slim, action("super-linter/super-linter", "7.0.0"))
    assert A.affects?(slim, action("super-linter/super-linter", "7.0.0", "super-linter/super-linter@v7.0.0, super-linter/super-linter/slim@v7.0.0"))
    url = advisory("https://github.com/a/b/.github/actions/x", [{ "introduced" => "0" }, { "fixed" => "2.0.1" }])
    assert A.affects?(url, action("a/b", "1.0.0", "a/b/.github/actions/x@v1.0.0"))
    whole = advisory("github/codeql-action", [{ "introduced" => "3.26.11" }, { "fixed" => "3.28.3" }])
    assert A.affects?(whole, action("github/codeql-action", "3.27.0", "github/codeql-action/init@v3.27.0"))
  end

  # github/codeql-action's advisory: a range with no end, and "< 3.0.0" written beside it.
  def test_a_range_with_no_end_stops_at_the_last_known_version
    v = advisory("github/codeql-action", [{ "introduced" => "2.26.11" }],
                 "database_specific" => { "last_known_affected_version_range" => "< 3.0.0" })
    assert A.affects?(v, action("github/codeql-action", "2.27.0"))
    refute A.affects?(v, action("github/codeql-action", "3.30.0"))
    open_ended = advisory("a/b", [{ "introduced" => "1.0.0" }])
    assert A.affects?(open_ended, action("a/b", "9.0.0"))
  end

  # A listed "1" is the moving tag v1 (reviewdog/action-setup), not the release 1.0.0.
  def test_listed_versions_match_as_written
    v = advisory("reviewdog/action-setup", [], "versions" => ["1"])
    refute A.affects?(v, action("reviewdog/action-setup", "1.0.0"))
    assert A.affects?(v, action("reviewdog/action-setup", "1"))
  end

  def test_the_list_is_read_from_a_zip_and_kept_for_a_day
    bad = advisory("a/b", [{ "introduced" => "0" }, { "fixed" => "2.0.0" }])
    gone = bad.merge("id" => "GHSA-gone", "withdrawn" => "2026-01-01T00:00:00Z")
    [false, true].each do |store|
      bytes = zip([bad, gone].map { |v| JSON.generate(v) }, store: store)
      Dir.mktmpdir do |dir|
        calls = 0
        stub(ExposureAudit::Http, :cache_file, File.join(dir, "list.json")) do
          stub(ExposureAudit::Http, :get_bytes, ->(*, **) { calls += 1; bytes }) do
            2.times do
              found = A.scan([action("A/B", "1.0.0"), action("c/d", "1.0.0")])
              assert_equal ["GHSA-a-b"], found.map(&:id)
              assert_equal ["2.0.0"], found.first.affects.first[:fixed_in]
            end
          end
        end
        assert_equal 1, calls
      end
    end
  end

  def test_a_list_that_cannot_be_read_is_an_error
    [nil, "not a zip".b, zip(["{ broken"]), zip([])].each do |bytes|
      Dir.mktmpdir do |dir|
        stub(ExposureAudit::Http, :cache_file, File.join(dir, "list.json")) do
          stub(ExposureAudit::Http, :get_bytes, bytes) { assert_raises(ExposureAudit::Error) { A.advisories } }
        end
        assert_empty Dir.children(dir) if Dir.respond_to?(:children)
      end
    end
  end

  def test_a_commit_takes_its_version_from_the_comment
    text = <<-YAML
      - uses: tj-actions/changed-files@#{SHA} # v45.0.6
      - uses: "actions/cache@#{SHA}" # tag=v4.0.2
      - uses: actions/checkout@#{SHA} # ratchet:actions/checkout@v4.1.1
      - uses: actions/setup-node@#{SHA} # v4
      - uses: actions/stale@#{SHA}
      - uses: actions/labeler@v5.0.0 # was v4.0.0
      - uses: github/codeql-action/init@v3.27.0
      - uses: github/codeql-action/analyze@v3.27.0
    YAML
    [text, text.gsub("\n", "\r\n")].each do |t|
      m = ExposureAudit::Lockfiles.parse_github_actions(t, ".github/workflows/ci.yml", nil)
      assert_equal [["actions/cache", "4.0.2"], ["actions/checkout", "4.1.1"], ["actions/labeler", "5.0.0"],
                    ["github/codeql-action", "3.27.0"], ["tj-actions/changed-files", "45.0.6"]],
                   m.packages.map { |p| [p.name, p.version] }.sort
      assert_equal ["actions/setup-node@d6e91a2266cd (commit, no version comment)", "actions/stale@d6e91a2266cd (commit, no version comment)"], m.unpinned
      assert_equal "github/codeql-action/init@v3.27.0, github/codeql-action/analyze@v3.27.0", m.packages.find { |p| p.name =~ /codeql/ }.note
    end
  end

  # pypa/gh-action-pypi-publish: a comment can still say v1.14.0 beside the commit of v1.14.3, which the advisory names as its fix.
  def test_a_commit_the_advisory_names_as_its_fix_is_not_reported
    old = "c" * 40
    vuln = advisory("a/b", [{ "introduced" => "0" }, { "fixed" => "1.14.3" }])
    vuln["affected"].first["ranges"] << { "type" => "GIT", "repo" => "https://github.com/a/b", "events" => [{ "introduced" => "0" }, { "fixed" => SHA }] }
    found = lambda do |*refs|
      m = ExposureAudit::Lockfiles.parse_github_actions(refs.map { |r| "  - uses: #{r}\n" }.join, ".github/workflows/ci.yml", nil)
      stub(A, :advisories, [vuln]) { A.scan(m.packages) }.map(&:id)
    end
    assert_equal [], found.call("a/b@#{SHA} # v1.14.0")
    assert_equal [], found.call("a/b/sub@#{SHA.upcase} # v1.14.0")
    assert_equal ["GHSA-a-b"], found.call("a/b@#{old} # v1.14.0"), "another commit"
    number = Marshal.load(Marshal.dump(vuln)) # a commit id that starts with digits reads like a version
    number["affected"].first["ranges"].last["events"].last["fixed"] = "7" * 40
    assert_equal ["1.14.3"], ExposureAudit::Osv.build(number, [action("a/b", "1.14.0")]).affects.first[:fixed_in], "a commit is not a version"
    assert_equal ["GHSA-a-b"], found.call("a/b@v1.14.0"), "a tag"
    assert_equal ["GHSA-a-b"], found.call("a/b@#{SHA} # v1.14.0", "a/b@v1.14.0"), "one use is the fix, the other is not"
  end

  def test_a_finding_says_when_the_version_comes_from_a_comment
    config = ExposureAudit::Config.new("scans" => ExposureAudit::Config::SCANS.map { |s| [s, %w[github_actions exposure].include?(s)] }.to_h)
    reason = lambda do |ref|
      with_files(".github/workflows/ci.yml" => "steps:\n  - uses: #{ref}\n") do |src|
        stub(A, :advisories, [advisory("a/b", [{ "introduced" => "0" }, { "fixed" => "2.0.0" }])]) do
          ExposureAudit::Scanner.new(src.root, config).run.findings.first.exposure[:reason]
        end
      end
    end
    assert_includes reason.call("a/b@#{SHA} # v1.0.0"), "1.0.0 is what the comment beside commit #{SHA[0, 12]} says; the commit itself was not looked up"
    refute_includes reason.call("a/b@v1.0.0"), "comment"
  end

  def test_actions_that_were_not_checked_are_said_so
    config = ExposureAudit::Config.new("scans" => ExposureAudit::Config::SCANS.map { |s| [s, s == "github_actions"] }.to_h)
    text = "steps:\n  - uses: a/b@v1.0.0\n  - uses: actions/checkout@v4\n  - uses: actions/stale@#{SHA}\n"
    with_files(".github/workflows/ci.yml" => text) do |src|
      result = stub(A, :advisories, [advisory("a/b", [{ "introduced" => "0" }, { "fixed" => "2.0.0" }])]) do
        ExposureAudit::Scanner.new(src.root, config).run
      end
      assert_equal ["GHSA-a-b"], result.findings.map(&:id)
      note = result.notes.find { |n| n.start_with?("GitHub Actions with no exact version") }
      assert_includes note, "1 pinned to a commit"
      assert_includes note, "1 on a moving tag or branch"
      assert_equal :ran, ExposureAudit::Remediation.coverage(result, config).find { |c| c[:scan] == "github_actions" }[:state]

      failed = stub(A, :advisories, ->(*, **) { raise ExposureAudit::Error, "HTTP 503" }) { ExposureAudit::Scanner.new(src.root, config).run }
      assert_equal ["github_actions"], ExposureAudit::Remediation.gaps(failed, config).map { |c| c[:scan] }
      assert failed.notes.any? { |n| n.include?("HTTP 503") }
    end
  end

  # ---------------------------------------------------------------- CVSS 4.0

  # Scores from FIRST's reference calculator.
  def test_cvss4_scores
    {
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H" => 10.0,
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" => 9.3,
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N" => 0.0,
      "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" => 7.3,
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N/E:X" => 5.3,
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:U" => 6.6
    }.each { |vector, score| assert_equal score, ExposureAudit::Cvss4.score(vector), vector }
    ["", nil, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N", "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"]
      .each { |bad| assert_nil ExposureAudit::Cvss4.score(bad) }
  end

  def test_a_cvss4_score_gives_the_severity_when_there_is_no_cvss3_one
    v4 = { "type" => "CVSS_V4", "score" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }
    v3 = { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N" }
    assert_equal ["CRITICAL", 9.3, v4["score"]], ExposureAudit::Osv.severity_of("severity" => [v4])
    assert_equal ["HIGH", 7.2, v3["score"]], ExposureAudit::Osv.severity_of("severity" => [v4, v3])
    assert_equal ["UNRATED", nil, nil], ExposureAudit::Osv.severity_of({})
    assert_equal ["UNRATED", nil, "bad"], ExposureAudit::Osv.severity_of("severity" => [{ "type" => "CVSS_V4", "score" => "bad" }])
  end

  # ---------------------------------------------------------------- Python verdicts

  def python_verdict(files, package, summary = "", details = "")
    with_files(files) do |src|
      f = ExposureAudit::Finding.new(id: "X", kind: :package, summary: summary, details: details,
                                     affects: [{ package: package, version: "1.0", ecosystem: "PyPI", lockfile: "requirements.txt", origin: :lockfile, dev: false }])
      return ExposureAudit::Exposure.new(src, []).assess(f)
    end
  end

  def test_python_packages_are_found_by_the_name_code_imports
    { "PyYAML" => "import yaml", "pyyaml" => "import os, yaml", "Pillow" => "from PIL import Image", "beautifulsoup4" => "from bs4 import BeautifulSoup",
      "python-dateutil" => "    import dateutil.parser", "google-cloud-storage" => "from google.cloud import storage", "azure-identity" => "from azure.identity import X",
      "ruamel.yaml" => "import ruamel.yaml as ry", "typing_extensions" => "from typing_extensions import Self", "requests" => "import requests; requests.get(1)" }.each do |pkg, line|
      assert_equal "Yes", python_verdict({ "app.py" => "#{line}\n" }, pkg)[:verdict], "#{pkg}: #{line}"
    end
    ["import yamllint", "# import yaml", "from google.cloud import bigquery", "yaml = 1"].each do |line|
      assert_equal "Needs review", python_verdict({ "app.py" => "#{line}\n" }, "pyyaml")[:verdict], line
    end
    assert_equal "Needs review", python_verdict({ "app.py" => "from google.cloud import bigquery\n" }, "google-cloud-storage")[:verdict]
  end

  def test_python_import_names_come_from_an_environment_in_the_project
    site = ".venv/lib/python3.12/site-packages"
    files = { "app.py" => "import oddname\nimport other\n",
              "#{site}/some_dist-1.0.dist-info/top_level.txt" => "oddname\ntests\n",
              "#{site}/second-2.0.dist-info/RECORD" => "other/__init__.py,sha256=x,1\nsecond-2.0.dist-info/METADATA,,\n" }
    assert_equal "Yes", python_verdict(files, "some-dist")[:verdict]
    assert_equal "Yes", python_verdict(files, "second")[:verdict]
    assert_equal "Needs review", python_verdict(files, "third")[:verdict]
  end

  def test_the_named_function_is_looked_for_in_python_files
    text = "Unsafe loading through `yaml.full_load` and `yaml.load`."
    used = python_verdict({ "app.py" => "import yaml as y\n\ny.load(x)\n" }, "pyyaml", text)
    assert_equal "Yes", used[:verdict]
    assert_includes used[:reason], "`yaml.load`"
    assert_equal [["app.py", 3, "y.load(x)"]], used[:evidence]
    assert_equal ["app.py"], python_verdict({ "app.py" => "from yaml import load\n" }, "pyyaml", text)[:evidence].map(&:first).uniq

    # Imported, but only another library's load is called, or only in a comment, or in a file without the import.
    other = python_verdict({ "app.py" => "import yaml, json\njson.load(x)\n# yaml.load(x)\n", "b.py" => "yaml.load(x)\n" }, "pyyaml", text)
    assert_equal "Likely", other[:verdict]
    assert_includes other[:reason], "does not call `yaml.full_load`, `yaml.load`"
  end

  # `str.format` is Python's own: its absence says nothing about whether the app is exposed.
  def test_python_builtins_and_file_names_do_not_lower_a_verdict
    app = { "app.py" => "from jinja2 import Template\n" }
    assert_equal "Yes", python_verdict(app, "jinja2", "Sandbox escape through `str.format`, `is_safe_attribute`")[:verdict]
    assert_equal "Yes", python_verdict(app, "jinja2", "A bug in `sandbox.py`")[:verdict]
    assert_equal "Likely", python_verdict(app, "jinja2", "Escape from `SandboxedEnvironment`")[:verdict]
  end
end
