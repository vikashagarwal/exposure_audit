# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"
require "stringio"
require "json"
require "open3"
require_relative "../docker/gitlab"

# npm_diff reviews the npm packages a lockfile change brings in. The registry here is a hash; nothing touches the network.
class NpmDiffTest < Minitest::Test
  E = ExposureAudit
  ND = E::NpmDiff
  DAY = 86_400

  def stub(object, name, value)
    original = object.method(name)
    object.define_singleton_method(name) do |*args, **opts|
      next value unless value.respond_to?(:call)

      opts.empty? ? value.call(*args) : value.call(*args, **opts) # Ruby 2.3 passes an empty **opts on as a hash
    end
    yield
  ensure
    object.define_singleton_method(name, original)
  end

  def ago(days)
    (Time.now - days * DAY).utc.iso8601
  end

  # One version as the registry has it. age: days since it was published.
  def version(age, deps: {}, optional: {}, scripts: {}, signed: false, by: "ann", maintainers: %w[ann])
    { age: age, "dependencies" => deps, "optionalDependencies" => optional, "scripts" => { "test" => "jest" }.merge(scripts),
      "dist" => signed ? { "attestations" => { "url" => "x" } } : {}, "_npmUser" => { "name" => by }, "maintainers" => maintainers.map { |m| { "name" => m } } }
  end

  # packages: { "axios" => { "1.0.0" => version(90), "1.0.1" => 2 } }; a number is a version that is gone, with its age.
  def registry(packages, blocked: [])
    json = lambda do |url, **_|
      name, v = url.sub("https://registry.npmjs.org/", "").split("/")
      data = (packages[name.sub("%2F", "/")] || {})[v]
      data.is_a?(Hash) ? data : nil
    end
    bytes = lambda do |url, **_|
      name = url.sub("https://registry.npmjs.org/", "").sub("%2F", "/")
      list = packages[name] or next nil
      there = list.select { |_, d| d.is_a?(Hash) }
      JSON.generate("name" => name, "versions" => there, "maintainers" => there.empty? ? [] : there.values.last["maintainers"],
                    "repository" => blocked.include?(name) ? "npm/security-holder" : { "url" => "git+https://github.com/a/b.git" },
                    "time" => { "created" => ago(0), "modified" => ago(0) }.merge(list.map { |k, d| [k, ago(d.is_a?(Hash) ? d[:age] : d)] }.to_h))
    end
    stub(E::Http, :get_json, json) { stub(E::Http, :get_bytes, bytes) { stub(E::Http, :cached, nil) { stub(E::Http, :store, nil) { yield } } } }
  end

  def change(name, from, to, hosts: [])
    ND::Change.new(name: name, from: from, to: to, lockfile: "yarn.lock", signals: [], hosts: hosts)
  end

  def review(packages, *changes, blocked: [], **opts)
    registry(packages, blocked: blocked) { ND.review(changes, **opts) }
  end

  def one(packages, from, to, **opts)
    review(packages, change("lib", from, to), **opts).first
  end

  def found(change)
    change.signals.map { |s| [s[:level], s[:id]] }
  end

  # --- what it finds ----------------------------------------------------------------------------------------------

  # March 2026: a stolen npm account published axios 1.14.1, whose only change was a dependency a day old, by another
  # account, with a postinstall script.
  ATTACK = { "axios" => [["1.14.0", 4], ["1.14.1", 0]], "plain-crypto-js" => [["4.2.0", 1], ["4.2.1", 0]] }.freeze

  def test_a_hijacked_release_while_it_is_still_on_npm
    packages = { "axios" => { "1.14.0" => version(4, signed: true, by: "GitHub Actions", maintainers: %w[jason]),
                              "1.14.1" => version(0, by: "jason", maintainers: %w[jason], deps: { "plain-crypto-js" => "^4.2.1" }) },
                 "plain-crypto-js" => { "4.2.0" => version(1, maintainers: %w[nrwise]), "4.2.1" => version(0, maintainers: %w[nrwise], scripts: { "postinstall" => "node setup.js" }) } }
    axios, dropper = review(packages, change("axios", "1.14.0", "1.14.1"), change("plain-crypto-js", nil, "4.2.1"))
    assert_equal ["axios", "high"], [axios.name, axios.risk]
    assert_equal [["high", :young_dependency], ["high", :unsigned], ["low", :fresh]], found(axios)
    assert_includes axios.signals[0][:text], "adds the dependency plain-crypto-js, first published 24 hours ago by somebody else"
    assert_includes axios.signals[1][:text], "1.14.1 is not signed by the project's public build, and 1.14.0 was; the npm account that published it (jason) never published"
    assert_equal ["high", "first published 24 hours ago, and it runs a script during `npm install` (postinstall: node setup.js)"],
                 dropper.signals.first.values_at(:level, :text)
  end

  def test_a_version_that_is_gone_from_npm
    gone = ATTACK.map { |n, list| [n, list.map { |v, age| [v, v == "1.14.0" ? version(age) : age] }.to_h] }.to_h
    axios, dropper = review(gone, change("axios", "1.14.0", "1.14.1"), change("plain-crypto-js", nil, "4.2.1"), blocked: ["plain-crypto-js"])
    assert_equal [%w[high high], [["high", :removed]]], [[axios.risk, dropper.risk], found(axios)]
    assert_includes axios.signals.first[:text], "version 1.14.1 is no longer on npm: npm takes malicious versions down, and authors remove broken ones"
    assert_includes dropper.signals.first[:text], "npm blocked the whole package for security reasons"
    assert_equal ago(0)[0, 10], axios.published
    assert_nil ND.hint([axios, dropper]), "nobody should be told how to accept it"
  end

  def test_an_ordinary_update_says_nothing
    c = one({ "lib" => { "1.0.0" => version(400, deps: { "a" => "1" }), "1.1.0" => version(20, deps: { "a" => "2", "old" => "1" }, by: "bob") },
              "old" => { "1.0.0" => version(900, maintainers: %w[else]) } }, "1.0.0", "1.1.0")
    assert_equal ["none", [], nil], [c.risk, c.signals, c.error]
  end

  def test_an_install_script_that_was_not_there_before
    %w[preinstall install postinstall].each do |kind|
      c = one({ "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, scripts: { kind => "node x.js" }) } }, "1.0.0", "1.0.1")
      assert_equal ["high", "now runs a script during `npm install` (#{kind}: node x.js), which 1.0.0 did not"], [c.risk, c.signals.first[:text]]
    end
    both = version(9, scripts: { "install" => "node-gyp rebuild" })
    assert_equal "none", one({ "lib" => { "1.0.0" => both, "1.0.1" => both } }, "1.0.0", "1.0.1").risk, "it always had one"
    assert_equal "none", one({ "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, scripts: { "prepare" => "husky", "install" => " " }) } }, "1.0.0", "1.0.1").risk
  end

  def test_a_dependency_from_outside_the_registry
    ["github:evil/x#abc", "git+ssh://git@github.com/evil/x.git", "https://evil.example/x.tgz", "evil/x", "git://evil.example/x"].each do |spec|
      %i[deps optional].each do |where|
        c = one({ "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, where => { "x" => spec }) } }, "1.0.0", "1.0.1")
        assert_equal ["high", "now installs a dependency from outside npm's registry: x (#{spec})"], [c.risk, c.signals.first[:text]]
      end
    end
    same = { "x" => "github:own/x#1" }
    assert_equal "none", one({ "lib" => { "1.0.0" => version(90, deps: same), "1.0.1" => version(9, deps: { "x" => "github:own/x#2" }) } }, "1.0.0", "1.0.1").risk
    ["^1.0.0", "1.x || >=2", "latest", "*", "workspace:*", "file:../x"].each { |ok| refute_match ND::OUTSIDE, ok }
  end

  def young(dependency, maintainers: %w[else], name: "lib", **opts)
    review({ name => { "1.0.0" => version(90), "1.0.1" => version(9, deps: { dependency => "^1.0.0" }) },
             dependency => { "1.0.0" => version(10, maintainers: maintainers) } }, change(name, "1.0.0", "1.0.1"), **opts).first
  end

  def test_who_published_a_young_dependency
    assert_equal [["high", :young_dependency]], found(young("dep"))
    assert_equal [["medium", :young_dependency]], found(young("dep", maintainers: %w[bob ann]))
    assert_includes young("dep", maintainers: %w[ann]).signals.first[:text], "first published 10 days ago by the same maintainers"
    assert_empty found(young("@acme/new", name: "@acme/lib")), "only the owner of a scope can publish in it"
    assert_equal "high", young("@other/new", name: "@acme/lib").risk
    assert_empty found(young("dep", known: %w[dep])), "the project had it already"
  end

  def test_a_dependency_that_npm_blocked_and_one_it_does_not_have
    lib = { "1.0.0" => version(90), "1.0.1" => version(9, deps: { "dep" => "1.0.0" }) }
    c = review({ "lib" => lib, "dep" => { "1.0.0" => 400, "0.0.1-security" => version(300) } }, change("lib", "1.0.0", "1.0.1"), blocked: %w[dep]).first
    assert_equal [["high", :blocked_dependency]], found(c)
    assert_equal "none", one({ "lib" => lib }, "1.0.0", "1.0.1").risk
  end

  def test_a_renamed_dependency_is_looked_up_by_its_real_name
    c = review({ "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, deps: { "harmless" => "npm:dep@^1.0.0" }) },
                 "harmless" => { "1.0.0" => version(900) }, "dep" => { "1.0.0" => version(2, maintainers: %w[else]) } }, change("lib", "1.0.0", "1.0.1")).first
    assert_includes c.signals.first[:text], "adds the dependency dep,"
  end

  def test_a_signature_that_is_missing
    signed = version(90, signed: true, by: "GitHub Actions")
    lib = ->(new) { { "lib" => { "0.9.0" => version(200, by: "ann"), "1.0.0" => signed, "1.0.1" => new } } }
    assert_equal [["medium", :unsigned]], found(one(lib.call(version(9, by: "ann")), "1.0.0", "1.0.1")), "a maintainer who published before"
    assert_equal [["high", :unsigned]], found(one(lib.call(version(9, by: "eve")), "1.0.0", "1.0.1")), "an account nobody has seen"
    assert_equal [["high", :young_dependency], ["high", :unsigned]].sort,
                 found(one(lib.call(version(9, by: "ann", deps: { "dep" => "1" })).merge("dep" => { "1.0.0" => version(9, maintainers: %w[ann]) }), "1.0.0", "1.0.1")).sort,
                 "two at once"
    assert_empty found(one(lib.call(version(9, signed: true)), "1.0.0", "1.0.1"))
    assert_empty found(one({ "lib" => { "2.0.0" => signed, "1.9.0" => version(200) } }, "2.0.0", "1.9.0")), "going back to a version from before it signed"
  end

  def test_a_package_new_to_the_project
    at = ->(age, **v) { one({ "lib" => { "1.0.0" => version(age, **v) } }, nil, "1.0.0") }
    script = { "postinstall" => "node x.js" }
    assert_empty found(at.call(400))
    assert_equal [["low", :runs_script]], found(at.call(400, scripts: script))
    assert_equal [["medium", :new_package]], found(at.call(10))
    assert_equal [["high", :new_package]], found(at.call(10, scripts: script))
    assert_equal [["high", :new_package], ["low", :fresh]], found(at.call(1, scripts: script))
    helper = ->(**v) { review({ "@acme/new" => { "1.0.0" => version(10, **v) } }, change("@acme/new", nil, "1.0.0"), known: %w[@acme/lib]).first }
    assert_empty found(helper.call), "from a scope the project already uses"
    assert_equal [["medium", :new_package]], found(helper.call(scripts: script))
  end

  # --- what it cannot say -----------------------------------------------------------------------------------------

  def test_packages_npm_does_not_know_are_no_risk_and_no_failure
    c = one({}, "1.0.0", "1.0.1")
    assert_equal ["unknown", "npm's registry does not have it: it may come from a private registry", nil], [c.risk, c.error, c.failed]
    c = one({ "lib" => { "9.9.9" => version(90) } }, "1.0.0", "1.0.1")
    assert_includes c.error, "does not have version 1.0.1 of it"
    c = one({ "lib" => { "1.0.0" => 90, "1.0.1" => version(50) } }, "1.0.0", "1.0.1")
    assert_equal ["unknown", "1.0.0 is not on npm any more, so there is nothing to compare 1.0.1 with"], [c.risk, c.error]
    asked = []
    stub(E::Http, :get_json, ->(url, **_) { asked << url; nil }) { ND.review([change("../../x y", nil, "1.0.0")]) }
    assert_empty asked, "a name from a lockfile never becomes another address"
  end

  def test_a_registry_that_does_not_answer_is_not_asked_forever
    asked = 0
    changes = (1..40).map { |n| change("lib#{n}", "1.0.0", "1.0.1") }
    down = ->(*, **_) { asked += 1; raise E::Error, "registry.npmjs.org: timed out" }
    stub(E::Http, :get_json, down) { ND.review(changes, threads: 1) }
    assert_equal ND::GIVE_UP, asked
    assert changes.all?(&:failed), "none of them was reviewed"
    assert_equal %w[unknown], changes.map(&:risk).uniq
    half = ->(*, **_) { raise JSON::ParserError, "unexpected token at ''" }
    stub(E::Http, :get_json, half) { assert ND.review([change("lib", "1.0.0", "1.0.1")]).first.failed }
  end

  # The history is only needed to say who published it before: without it, what is known stays.
  def test_what_was_found_stays_when_a_later_lookup_fails
    packages = { "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, scripts: { "install" => "x" }) } }
    registry(packages) do
      stub(E::Http, :get_bytes, ->(*, **_) { raise E::Error, "timed out" }) do
        c = ND.review([change("lib", "1.0.0", "1.0.1")]).first
        assert_equal ["high", nil, nil], [c.risk, c.published, c.error]
      end
    end
  end

  def test_the_history_is_kept_short_and_read_again_for_a_version_it_lacks
    Dir.mktmpdir do |dir|
      asked = 0
      full = JSON.generate("versions" => { "1.0.0" => { "_npmUser" => { "name" => "ann" }, "readme" => "x" * 9000 } }, "maintainers" => ["ann <a@b.c>"],
                           "time" => { "created" => "2020-01-01T00:00:00Z", "1.0.0" => "2020-01-02T00:00:00Z", "unpublished" => { "versions" => ["0.1.0"] } })
      stub(E::Http, :cache_file, ->(key) { File.join(dir, Digest::SHA256.hexdigest(key)) }) do
        stub(E::Http, :get_bytes, ->(*, **_) { asked += 1; full.dup.force_encoding("BINARY") }) do
          2.times { assert_equal({ "times" => { "1.0.0" => "2020-01-02T00:00:00Z" }, "publishers" => { "1.0.0" => "ann" }, "maintainers" => ["ann"], "blocked" => false }, ND.history("lib", "1.0.0")) }
          assert_equal 1, asked
          ND.history("lib", "1.0.1")
          assert_equal 2, asked, "published after the list was kept"
        end
      end
      assert_operator File.size(Dir[File.join(dir, "*")].first), :<, 500
    end
  end

  def test_accepting_what_someone_has_checked
    packages = { "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, scripts: { "install" => "x" }) } }
    c = one(packages, "1.0.0", "1.0.1", allow: ["lib 1.0.1"])
    assert_equal ["low", %i[accepted install_script]], [c.risk, c.signals.map { |s| s[:id] }]
    assert_equal "high", one(packages, "1.0.0", "1.0.1", allow: ["lib", "lib 1.0.0"]).risk, "a name alone accepts no update"
    new = { "lib" => { "1.0.0" => version(3, scripts: { "install" => "x" }) } }
    assert_equal %w[low high], [one(new, nil, "1.0.0", allow: %w[lib]).risk, one(new, nil, "1.0.0").risk]
    assert_includes ND.hint([one(packages, "1.0.0", "1.0.1")]), %(Add "lib 1.0.1" to npm_diff.allow)
  end

  # --- which packages changed -------------------------------------------------------------------------------------

  def yarn(packages)
    "# yarn lockfile v1\n\n\n" + packages.map { |n, v| "#{n =~ /\A@/ ? "\"#{n}@^1.0.0\"" : "#{n}@^1.0.0"}:\n  version \"#{v}\"\n  resolved \"https://registry.yarnpkg.com/#{n}/-/x-#{v}.tgz#a\"\n\n" }.join
  end

  def npm(packages)
    JSON.generate("lockfileVersion" => 3, "packages" => packages.map { |n, v| ["node_modules/#{n}", { "version" => v }] }.to_h)
  end

  # before is committed, after is the working tree (nil: the file is gone).
  def repo(before, after = {})
    Dir.mktmpdir do |dir|
      write = ->(files) { files.each { |n, t| FileUtils.mkdir_p(File.dirname(File.join(dir, n))); t ? File.binwrite(File.join(dir, n), t) : FileUtils.rm_f(File.join(dir, n)) } }
      git = ->(*a) { out, st = Open3.capture2e("git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a); assert st.success?, out }
      git.call("init", "-q")
      write.call(before)
      git.call("add", "-A")
      git.call("commit", "-qm", "x")
      write.call(after)
      yield dir
    end
  end

  def changed(before, after)
    repo(before, after) do |dir|
      src = E::Source.new(dir)
      list, known = ND.changes(src, E::Lockfiles.read_all(src), "HEAD")
      return list.map { |c| [c.name, c.from, c.to, c.lockfile] }.sort_by(&:to_s), known.sort
    end
  end

  def test_changed_packages_of_every_lockfile
    list, known = changed({ "yarn.lock" => yarn("a" => "1.0.0", "b" => "1.0.0"), "web/package-lock.json" => npm("c" => "1.0.0") },
                          { "yarn.lock" => yarn("a" => "1.1.0", "b" => "1.0.0", "@x/new" => "1.0.0"), "web/package-lock.json" => npm("c" => "1.0.1") })
    assert_equal [["@x/new", nil, "1.0.0", "yarn.lock"], ["a", "1.0.0", "1.1.0", "yarn.lock"], ["c", "1.0.0", "1.0.1", "web/package-lock.json"]], list
    assert_equal %w[a b c], known
  end

  def test_moving_to_another_package_manager_or_folder_is_no_change
    assert_empty changed({ "yarn.lock" => yarn("a" => "1.0.0") }, { "yarn.lock" => nil, "package-lock.json" => npm("a" => "1.0.0") }).first
    assert_equal [["a", "1.0.0", "1.0.2", "package-lock.json"]],
                 changed({ "yarn.lock" => yarn("a" => "1.0.0") }, { "yarn.lock" => nil, "package-lock.json" => npm("a" => "1.0.2") }).first
    assert_empty changed({ "yarn.lock" => yarn("a" => "1.0.0") }, { "web/package-lock.json" => npm("a" => "1.0.0") }).first, "the project had that version"
  end

  def test_the_version_it_is_compared_with
    assert_equal "4.17.20", ND.closest(%w[3.10.1 4.17.20], %w[4.17.20], "4.17.21")
    assert_equal "3.10.1", ND.closest(%w[3.10.1 4.17.20], %w[3.10.1 4.17.20], "3.10.2")
    assert_equal "4.9.0", ND.closest(%w[4.9.0 4.10.0], %w[4.9.0], "5.0.0")
    assert_equal "4.10.0", ND.closest(%w[4.9.0 4.10.0], [], "5.0.0")
    assert_nil ND.closest([], [], "1.0.0")
  end

  def test_packages_from_elsewhere_are_left_out
    list = [change("a", nil, "1.0.0"), change("b", nil, "1.0.0", hosts: %w[registry.yarnpkg.com]), change("c", nil, "1.0.0", hosts: %w[npm.pkg.github.com]),
            change("d", nil, "1.0.0", hosts: %w[npm.example.com])]
    assert_equal [%w[a b], %w[c d]], ND.from_npm(list, []).map { |l| l.map(&:name) }
    assert_equal [%w[a b d], %w[c]], ND.from_npm(list, %w[NPM.example.com]).map { |l| l.map(&:name) }
  end

  # --- the whole run ----------------------------------------------------------------------------------------------

  def risky
    { "lib" => { "1.0.0" => version(90), "1.0.1" => version(9, scripts: { "postinstall" => "node x.js" }) }, "calm" => { "1.0.0" => version(90), "1.0.1" => version(9) } }
  end

  def run_cli(dir, *args)
    out = StringIO.new
    status = E::CLI.new(["scan", dir, "--only", "npm_diff"] + args, out: out, err: StringIO.new).run
    [status, out.string, File.file?(json = File.join(dir, "exposure-audit-report", "report.json")) ? JSON.parse(File.read(json, encoding: "UTF-8")) : nil]
  end

  def update(config = nil)
    repo({ "package-lock.json" => npm("lib" => "1.0.0", "calm" => "1.0.0") }.merge(config ? { ".exposure_audit.yml" => config } : {}),
         { "package-lock.json" => npm("lib" => "1.0.1", "calm" => "1.0.1") }) { |dir| yield dir }
  end

  def test_a_risky_update_fails_the_run_unless_turned_off
    registry(risky) do
      update do |dir|
        status, out, json = run_cli(dir)
        assert_equal 1, status
        assert_includes out, "  npm updates: 2 reviewed · high risk 1 · medium 0\n    HIGH    lib 1.0.0 -> 1.0.1: now runs a script during `npm install`"
        assert_includes out, %(Add "lib 1.0.1" to npm_diff.allow)
        assert_equal [%w[lib high], %w[calm none]], json["npm_updates"].map { |u| u.values_at("name", "risk") }
        assert_equal "2 changed npm packages since HEAD, 1 high risk", json["scans"]["npm_diff"]
        page = File.read(File.join(dir, "exposure-audit-report", "index.html"), encoding: "UTF-8")
        assert_match(/1 npm update looks risky: lib 1\.0\.1/, page)
        assert_includes page, "https://www.npmjs.com/package/lib/v/1.0.1"
        assert_includes page, "1 more reviewed, nothing risky found."
        md = File.read(File.join(dir, "exposure-audit-report", "report.md"), encoding: "UTF-8")
        assert_includes md, "| **HIGH** | lib | 1.0.0 | 1.0.1 |"
        refute_includes md, "| calm |", "only what there is to say"
      end
      update("npm_diff:\n  fail_on: none\n") { |dir| assert_equal 0, run_cli(dir).first }
      update("npm_diff:\n  allow: [\"lib 1.0.1\"]\n") { |dir| assert_equal 0, run_cli(dir).first }
      update("npm_diff:\n  fail_on: severe\n") { |dir| assert_equal 2, run_cli(dir).first }
    end
  end

  def test_a_lookup_that_failed_is_not_a_pass
    stub(E::Http, :get_json, ->(*, **_) { raise E::Error, "registry.npmjs.org: timed out" }) do
      update do |dir|
        status, out, json = run_cli(dir, "--fail-on", "high")
        assert_equal 2, status, out
        assert_includes out, "Not checked: npm_diff (2 changed npm packages since HEAD, 0 high risk, but the lookup failed for 2)"
        assert(json["notes"].any? { |n| n =~ /npm_diff: 2 of 2 changed packages could not be reviewed: npm's registry did not answer \(registry\.npmjs\.org: timed out\)/ })
        assert_equal 0, run_cli(dir).first, "without fail_on it only says so"
      end
      update("npm_diff:\n  fail_on: none\n") { |dir| assert_equal 0, run_cli(dir, "--fail-on", "high").first }
    end
  end

  def test_nothing_to_compare_is_no_failure
    registry({}) do
      repo({ "package-lock.json" => npm("a" => "1.0.0") }) { |dir| assert_equal [0, "0 changed npm packages since HEAD"], run_cli(dir, "--fail-on", "low").values_at(0, 2).tap { |r| r[1] = r[1]["scans"]["npm_diff"] } }
      repo({ "Gemfile" => "" }) { |dir| assert_match(/\Anone found/, run_cli(dir, "--fail-on", "low")[2]["scans"]["npm_diff"]) }
      repo({ "package-lock.json" => npm("a" => "1.0.0") }) { |dir| assert_match(/\Anothing to compare/, run_cli(dir, "--ref", "HEAD")[2]["scans"]["npm_diff"]) }
      update do |dir| # both are unknown to this registry
        status, _, json = run_cli(dir, "--fail-on", "low")
        assert_equal 0, status
        assert(json["notes"].any? { |n| n.include?("npm's registry knows no such package or version: calm 1.0.1, lib 1.0.1.") }, json["notes"].inspect)
      end
    end
  end

  def test_the_limit_takes_new_packages_first
    registry(risky.merge("new" => { "1.0.0" => version(5) })) do
      repo({ "package-lock.json" => npm("lib" => "1.0.0"), ".exposure_audit.yml" => "npm_diff:\n  max_packages: 1\n" },
           { "package-lock.json" => npm("lib" => "1.0.1", "new" => "1.0.0") }) do |dir|
        _, _, json = run_cli(dir)
        assert_equal %w[new], json["npm_updates"].map { |u| u["name"] }
        assert(json["notes"].any? { |n| n.include?("2 npm packages changed since HEAD; only the first 1 were reviewed (npm_diff.max_packages)") })
      end
    end
  end

  def test_the_pull_request_comment_and_the_summary
    c = change("lib", "1.0.0", "1.0.1")
    c.risk = "high"
    c.signals = [ND.signal("high", :install_script, "now runs a script")]
    result = E::Scanner::Result.new(project: "/srv/shop", source_label: "x", started_at: Time.now, finished_at: Time.now, scans: {}, manifests: [], packages: [],
                                    findings: [], runtimes: [], notes: [], gem_changes: [], npm_changes: [c])
    result.compared = { base: "main", new: 0, known: 0, all: true, gaps: [] }
    report = E::Report.new(result, E::Config.new)
    assert_includes report.comment_markdown, "### Exposure audit: 1 npm update to check\n\n**npm updates to check before installing**\n\n| Risk | Package | Why |"
    assert_includes report.comment_markdown, "| **HIGH** | `lib 1.0.0 → 1.0.1` | now runs a script |"
    assert_includes report.summary_markdown, "### npm updates to check before installing"
    refute_includes report.comment_markdown, "Gem updates"
  end

  # An npm update alone is worth a comment.
  def test_the_gitlab_job_comments_on_a_risky_npm_update
    { "high" => true, "medium" => true, "low" => false, "none" => false }.each do |risk, create|
      Dir.mktmpdir do |dir|
        FileUtils.mkdir_p(File.join(dir, "exposure-audit-report"))
        File.write(File.join(dir, "exposure-audit-report", "comment.md"), "x\n")
        File.write(File.join(dir, "exposure-audit-report", "report.json"), JSON.generate("gem_updates" => [], "npm_updates" => [{ "risk" => risk }]))
        asked = nil
        api = Object.new
        api.define_singleton_method(:comment) { |*_, **o| asked = o[:create]; nil }
        stub(E::GitlabApi, :new, api) do
          E::GitlabJob.new([dir], { "EXPOSURE_AUDIT_TOKEN" => "t", "CI_MERGE_REQUEST_IID" => "1" }, out: StringIO.new, err: StringIO.new).send(:comment)
        end
        assert_equal create, asked, risk
      end
    end
  end
end

# Lockfiles that were read wrongly until now, and where their packages come from.
class NpmLockfilesTest < Minitest::Test
  L = ExposureAudit::Lockfiles

  PNPM = <<-YAML.gsub(/^ {4}/, "")
    ---
    lockfileVersion: '9.0'

    importers:

      .:
        configDependencies: {}
        packageManagerDependencies:
          pnpm:
            specifier: 12.16.0
            version: 12.16.0

    packages:

      pnpm@12.16.0:
        resolution: {integrity: sha512-aaaa}

    ---
    lockfileVersion: '9.0'

    importers:

      .:
        dependencies:
          lodash:
            specifier: ^4.17.0
            version: 4.17.20

    packages:

      lodash@4.17.20:
        resolution: {integrity: sha512-bbbb}

      forked@1.0.0:
        resolution: {tarball: 'https://codeload.github.com/a/forked/tar.gz/abc'}
  YAML

  def test_a_pnpm_lockfile_with_two_documents
    m = L.parse_pnpm(PNPM, "pnpm-lock.yaml", nil)
    assert_equal [["pnpm", "12.16.0", true], ["lodash", "4.17.20", nil], ["forked", "1.0.0", nil]], m.packages.map { |p| [p.name, p.version, p.dev] },
                 "the project's packages are in the second one; pnpm itself never ships"
    assert_equal [[], [], ["codeload.github.com"]], m.packages.map { |p| Array(p.hosts) }
    one = L.parse_pnpm(PNPM.split("---\n").last, "pnpm-lock.yaml", nil)
    assert_equal %w[lodash forked], one.packages.map(&:name), "and the usual kind, with one"
    assert_empty L.parse_pnpm("", "pnpm-lock.yaml", nil).packages
  end

  Json = Struct.new(:text) do
    def read(_path)
      text
    end
  end

  # pnpm 9 and newer do not mark what is for development only; they write who needs what, per exact version.
  PNPM_GRAPH = <<-YAML.gsub(/^ {4}/, "")
    lockfileVersion: '9.0'
    importers:
      .:
        devDependencies:
          tester: {specifier: ^1.0.0, version: 1.0.0(peer@1.0.0)}
      web:
        dependencies:
          old-ms: {specifier: 'npm:ms@^1.0.0', version: ms@1.0.0}
          shop: {specifier: ^1.0.0, version: 1.0.0}
          sibling: {specifier: 'workspace:*', version: 'link:../sibling'}
    packages:
      shop@1.0.0: {resolution: {integrity: sha512-a}}
      tester@1.0.0: {resolution: {integrity: sha512-b}}
      peer@1.0.0: {resolution: {integrity: sha512-c}}
      ms@1.0.0: {resolution: {integrity: sha512-d}}
      ms@2.0.0: {resolution: {integrity: sha512-e}}
      ms@3.0.0: {resolution: {integrity: sha512-f}}
      both@1.0.0: {resolution: {integrity: sha512-g}}
      loose@1.0.0: {resolution: {integrity: sha512-h}}
    snapshots:
      shop@1.0.0:
        dependencies: {both: 1.0.0}
        optionalDependencies: {renamed: ms@3.0.0}
      tester@1.0.0(peer@1.0.0):
        dependencies: {both: 1.0.0, ms: 2.0.0, peer: 1.0.0}
      peer@1.0.0: {dependencies: {tester: 1.0.0(peer@1.0.0)}}
      ms@1.0.0: {}
      ms@2.0.0: {}
      ms@3.0.0: {}
      both@1.0.0: {}
      loose@1.0.0: {}
  YAML

  def test_what_only_development_needs_in_a_pnpm_lockfile
    m = L.parse_pnpm(PNPM_GRAPH, "pnpm-lock.yaml", nil)
    assert_equal({ "shop 1.0.0" => [true, false, []], "tester 1.0.0" => [true, true, %w[peer]], "peer 1.0.0" => [false, true, %w[tester]],
                   "ms 1.0.0" => [true, false, []], "ms 2.0.0" => [false, true, %w[tester]], "ms 3.0.0" => [false, false, %w[shop]],
                   "both 1.0.0" => [false, false, %w[shop tester]], "loose 1.0.0" => [false, nil, []] },
                 m.packages.map { |p| ["#{p.name} #{p.version}", [p.direct, p.dev, p.parents]] }.to_h)
    assert m.workspaces
    old = "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    dev: true\n  /b@1.0.0:\n    dev: false\n"
    assert_equal [true, nil], L.parse_pnpm(old, "pnpm-lock.yaml", nil).packages.map(&:dev), "the versions before mark it"
  end

  def test_the_command_for_a_pnpm_workspace
    { PNPM_GRAPH => "pnpm update -r shop@1.0.1", PNPM => "pnpm update shop@1.0.1" }.each do |text, command|
      m = L.parse_pnpm(text, "pnpm-lock.yaml", nil)
      assert_equal [command, nil], ExposureAudit::FixCommands.js_fix(:pnpm, m, "shop", "1.0.1", { direct: true })
    end
  end

  YARN1 = <<-LOCK.gsub(/^ {4}/, "")
    # yarn lockfile v1


    "old-lodash@npm:lodash@^3.0.0":
      version "3.10.1"
      resolved "https://registry.yarnpkg.com/lodash/-/lodash-3.10.1.tgz#a"

    wrap@^1.0.0:
      version "1.0.0"
      resolved "https://npm.example.com/wrap/-/wrap-1.0.0.tgz#a"
      dependencies:
        old-lodash "npm:lodash@^3.0.0"

    "mine@git+ssh://git@github.com/a/mine.git":
      version "2.0.0"
      resolved "git+ssh://git@github.com/a/mine.git#abc"
  LOCK

  BERRY = <<-LOCK.gsub(/^ {4}/, "")
    __metadata:
      version: 8

    "old-lodash@npm:lodash@^3.0.0":
      version: 3.10.1
      resolution: "lodash@npm:3.10.1"
      checksum: 10c0/aa
      languageName: node
      linkType: hard

    "@a/mine@https://github.com/a/mine.git":
      version: 2.0.0
      resolution: "@a/mine@https://github.com/a/mine.git#commit=abc"
      dependencies:
        old-lodash: "npm:lodash@^3.0.0"
      languageName: node
      linkType: hard

    "dates@npm:moment":
      version: 2.30.1
      resolution: "moment@npm:2.30.1"
      languageName: node
      linkType: hard
  LOCK

  def test_a_package_installed_under_another_name_is_the_real_one
    manifest = Json.new('{"dependencies":{"old-lodash":"npm:lodash@^3.0.0"}}')
    v1 = L.parse_yarn(YARN1, "yarn.lock", manifest).packages
    assert_equal [["lodash", "3.10.1", true, %w[wrap]], ["wrap", "1.0.0", false, []], ["mine", "2.0.0", false, []]],
                 v1.map { |p| [p.name, p.version, p.direct, p.parents] }
    assert_equal [["registry.yarnpkg.com"], ["npm.example.com"], ["github.com"]], v1.map(&:hosts)
    berry = L.parse_yarn(BERRY, "yarn.lock", manifest).packages
    assert_equal [["lodash", "3.10.1", true, %w[@a/mine]], ["@a/mine", "2.0.0", false, []], ["moment", "2.30.1", false, []]], berry.map { |p| [p.name, p.version, p.direct, p.parents] }
    assert_equal [[], ["github.com"], []], berry.map(&:hosts)
  end

  def test_where_npm_and_bun_packages_come_from
    npm = L.parse_npm(JSON.generate("packages" => { "node_modules/a" => { "version" => "1.0.0", "resolved" => "https://registry.npmjs.org/a/-/a-1.0.0.tgz" },
                                                    "node_modules/b" => { "version" => "1.0.0", "resolved" => "git+ssh://git@github.com/a/b.git#abc" },
                                                    "node_modules/c" => { "version" => "1.0.0" } }), "package-lock.json", nil)
    assert_equal [["registry.npmjs.org"], ["github.com"], []], npm.packages.map(&:hosts)
    bun = L.parse_bun('{"workspaces":{"":{}},"packages":{"a":["a@1.0.0","",{},"sha512-a"],"b":["b@1.0.0","https://npm.example.com/b/-/b-1.0.0.tgz",{},"sha512-b"],}}', "bun.lock", nil)
    assert_equal [[], ["npm.example.com"]], bun.packages.map(&:hosts)
    refute_includes npm.packages.first.to_h.keys, :hosts
  end
end
