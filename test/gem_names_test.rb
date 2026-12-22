# frozen_string_literal: true

require_relative "gem_diff_test"

# Added in 0.5.0: is a gem new to the project the one that was meant? (made-up, mistyped, brand-new names)
class GemNamesTest < Minitest::Test
  GN = ExposureAudit::GemNames
  GD = ExposureAudit::GemDiff
  DAY = 86_400

  def test_the_shipped_list_is_there_and_clean
    assert_operator GN.popular.size, :>, 1000
    %w[rails devise nokogiri sidekiq rspec-rails].each { |n| assert_includes GN.popular, n }
    assert(GN.popular.all? { |n| n =~ /\A[A-Za-z0-9._-]+\z/ })
  end

  def test_lookalikes
    { "nokogirl" => "nokogiri", "devlse" => "devise", "devsie" => "devise", "sidekik" => "sidekiq", "rspec_rails" => "rspec-rails",
      "active-record" => "activerecord", "devisee" => "devise" }.each do |name, meant|
      assert_equal [meant, :popular], GN.lookalike(name), name
    end
    ["devise", "nokogiri", "my-own-gem", "rakes", "invoice-builder"].each { |n| assert_nil GN.lookalike(n), n }
    assert_equal ["shop-billing", :project], GN.lookalike("shop-biling", %w[shop-billing])
    assert_nil GN.lookalike("aws-sdk-pcs", %w[aws-sdk-ecs]), "acronyms are siblings"
    assert_equal ["rack-cors", :popular], GN.lookalike("rack-cros")
    assert_nil GN.lookalike("google-apis-drive_v7", %w[google-apis-drive_v3]), "versions of one family are siblings"
  end

  def ids(list)
    list.map { |s| [s[:level], s[:id]] }
  end

  def test_name_signals
    old = Time.now - (900 * DAY)
    assert_equal [["high", :lookalike]], ids(GN.signals("nokogirl", [], 22_111, old, 1000))
    assert_empty GN.signals("nokogirl", [], 5_000_000, old, 1000), "a gem that many use is a gem in its own right"
    assert_equal [["medium", :few_downloads]], ids(GN.signals("invoice-builder", [], 400, old, 1000))
    assert_equal [["high", :few_downloads]], ids(GN.signals("invoice-builder", [], 400, Time.now - (3 * DAY), 1000))
    assert_empty GN.signals("invoice-builder", [], 400, old, 0)
    assert_equal [["medium", :lookalike]], ids(GN.signals("shop-biling", %w[shop-billing], 5000, old, 1000))
    assert_match(/22,111 downloads/, GN.signals("nokogirl", [], 22_111, old, 1000).first[:text])
  end

  def test_missing_names
    s = GN.missing("devlse", [], [])
    assert_equal ["high", :missing], [s[:level], s[:id]]
    assert_match(/Did you mean devise\?/, s[:text])
    s = GN.missing("acme-billing", [], ["gems.example.com"])
    assert_equal "medium", s[:level], "it may come from the project's own server"
    assert_includes s[:text], "gems.example.com"
  end

  def test_gemfile_names
    names, hosts = GN.gemfile(<<~GEMFILE)
      source "https://rubygems.org"
      source "https://user:secret@gems.example.com:8443/private"
      gem "rails", "~> 8.0" # gem "commented"
      # gem "off"
      gem 'forked', git: "https://github.com/acme/forked"
      gem "hub", :github => "acme/hub"
      gem "local", path: "../local"
      gem("paren")
      source "https://gems.example.com" do
        gem "private-one"
      end
      group :development do
        gem "pry", require: false
        if ENV["X"]
          gem "conditional"
        end
      end
      git "https://github.com/acme/mono.git" do
        gem "mono-a"
      end
      gem "last", "1.0", require: "last/path"
    GEMFILE
    assert_equal %w[rails paren pry conditional last], names
    assert_equal ["gems.example.com"], hosts, "the host only, never the password"
  end

  def review(list, gems, **kw)
    helper = GemDiffTest.new("x")
    opts = { downloads: kw.delete(:downloads) || {}, published: kw.delete(:published) || Time.now - (900 * DAY) }
    helper.with_stubs(gems, **opts) { GD.review(list, **kw) }
  end

  def gem_file(name, version = "1.0.0")
    GemDiffTest.new("x").build_gem(name, version, files: { "lib/x.rb" => "x\n" })
  end

  def added(name, version = "1.0.0", **kw)
    GD::Change.new(**{ name: name, to: version, lockfile: "Gemfile.lock", signals: [] }.merge(kw))
  end

  def test_review_of_new_gems
    gems = { "nokogirl-1.0.0" => gem_file("nokogirl"), "solid-one-1.0.0" => gem_file("solid-one"), "solid-one-1.1.0" => gem_file("solid-one", "1.1.0") }
    out = review([added("nokogirl"), added("made-up-gem"), added("solid-one"), added("solid-one", "6.6.6"), added("solid-one", nil, pending: true)],
                 gems, downloads: { "nokogirl" => 300 })
    by = out.map { |c| [[c.name, c.to], c] }
    find = ->(n, v) { by.find { |k, _| k == [n, v] }.last }
    assert_equal %i[lookalike few_downloads], find.call("nokogirl", "1.0.0").signals.map { |s| s[:id] }
    assert_equal 300, find.call("nokogirl", "1.0.0").downloads
    assert_equal ["high", [:missing]], [find.call("made-up-gem", "1.0.0").risk, find.call("made-up-gem", "1.0.0").signals.map { |s| s[:id] }]
    assert_equal "none", find.call("solid-one", "1.0.0").risk
    assert_equal ["high", [:yanked]], [find.call("solid-one", "6.6.6").risk, find.call("solid-one", "6.6.6").signals.map { |s| s[:id] }]
    assert_equal "none", find.call("solid-one", "1.1.0").risk, "a gem not locked yet is reviewed at its latest version"
  end

  def test_allow_silences_names_only
    out = review([added("nokogirl"), added("acme-internal")], { "nokogirl-1.0.0" => gem_file("nokogirl") },
                 downloads: { "nokogirl" => 3 }, allow: %w[nokogirl acme-internal])
    assert_equal %w[none unknown], out.sort_by(&:name).reverse.map(&:risk)
  end

  def test_the_hint_names_the_allow_setting_only_for_name_signals
    flagged = added("made-up", signals: [GN.missing("made-up", [], [])])
    yanked = added("solid-one", signals: [GN.signal("high", :yanked, "yanked")])
    assert_match(/gem_diff\.allow in \.exposure_audit\.yml/, GN.hint([yanked, flagged]))
    assert_nil GN.hint([yanked, added("fine")]), "allow does not silence a yanked version"
  end

  # What the README promises: allowed and missing = "could not be reviewed", and the run does not fail.
  def test_an_allowed_gem_missing_from_rubygems_does_not_fail_the_run
    c = review([added("acme-internal")], {}, allow: %w[acme-internal]).first
    assert_equal "unknown", c.risk
    assert_match(/not on rubygems\.org/, c.error)
    assert_operator GD::RISK_ORDER.fetch(c.risk, 3), :>, GD::RISK_ORDER["high"]
  end

  def test_an_update_gets_no_name_checks
    gems = { "nokogirl-1.0.0" => gem_file("nokogirl"), "nokogirl-1.1.0" => gem_file("nokogirl", "1.1.0") }
    assert_empty review([added("nokogirl", "1.1.0", from: "1.0.0")], gems, downloads: { "nokogirl" => 3 }).first.signals
  end

  def test_a_name_signal_stays_when_the_gem_cannot_be_read
    out = review([added("nokogirl")], { "nokogirl-1.0.0" => nil }, downloads: { "nokogirl" => 3 }).first
    assert_equal ["high", "download failed"], [out.risk, out.error]
  end

  # 0.4.0 read no lockfile here and reported "0 changed gems".
  def test_works_as_the_only_scan
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "Gemfile.lock"), LOCK)
      File.write(File.join(dir, ".exposure_audit.yml"), "")
      config = ExposureAudit::Config.load(dir)
      config.data["scans"].each_key { |k| config.data["scans"][k] = k == "gem_diff" }
      locks = nil
      scanner = ExposureAudit::Scanner.new(dir, config)
      scanner.define_singleton_method(:gem_diff) { |l, *_| locks = l; [] }
      scanner.run
      assert_equal ["Gemfile.lock"], locks.map(&:path)
    end
  end

  LOCK = <<~LOCK
    GEM
      remote: https://user:secret@gems.example.com/
      specs:
        acme-pro (2.0.0)

    GEM
      remote: https://rubygems.org/
      specs:
        rack (3.1.0)

    DEPENDENCIES
      acme-pro!
      rack
  LOCK

  def test_gems_from_another_server_are_not_looked_up_on_rubygems
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "Gemfile.lock"), "GEM\n  remote: https://rubygems.org/\n  specs:\n\nDEPENDENCIES\n")
      File.write(File.join(dir, "Gemfile"), "source \"https://rubygems.org\"\n")
      ok = system("git", "-C", dir, "init", "-q", out: File::NULL, err: File::NULL) &&
           system("git", "-C", dir, "add", "-A", out: File::NULL, err: File::NULL) &&
           system("git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "base", out: File::NULL, err: File::NULL)
      skip "git is not available" unless ok
      File.write(File.join(dir, "Gemfile.lock"), LOCK)
      File.write(File.join(dir, "Gemfile"), "source \"https://rubygems.org\"\ngem \"rack\"\ngem \"rails-magic-login\"\n")
      src = ExposureAudit::Source.new(dir)
      lock = ExposureAudit::Lockfiles.parse_gemfile_lock(LOCK, "Gemfile.lock", src)
      changes = GD.changes(src, [lock], "HEAD")
      ours, others = GD.from_rubygems(changes, [])
      assert_equal %w[rack rails-magic-login], ours.map(&:name)
      assert_equal [false, true], ours.map { |c| c.pending ? true : false }, "in the Gemfile, not locked yet"
      assert_equal [["acme-pro", ["gems.example.com"]]], others.map { |c| [c.name, c.hosts] }
      assert_empty GD.from_rubygems(changes, ["gems.example.com"]).last, "a mirror of rubygems.org is reviewed"
      refute_includes lock.packages.map(&:to_h).to_s, "gems.example.com", "the report does not list servers"
    end
  end
end
