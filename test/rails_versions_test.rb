# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"

# One small app per Rails generation (test/fixtures/rails_versions): what each one declares must be found,
# and the verdicts must follow how that generation loads code.
class RailsVersionsTest < Minitest::Test
  include Fixtures

  def test_rails_2_3_without_bundler
    src, ms = read("rails23")
    got = packages(ms)
    %w[rails actionpack activerecord activesupport actionmailer activeresource].each { |n| assert_includes got, [n, "2.3.18"] }
    assert_includes got, %w[will_paginate 2.3.16]
    assert_includes got, %w[hpricot 0.8.6]
    assert_includes got, %w[paperclip 2.3.11]
    assert_includes got, %w[prototype 1.6.0.3]
    assert_includes got, %w[scriptaculous 1.8.2]
    assert_includes ms.flat_map(&:unpinned), "nokogiri >= 1.4.0"
    assert_equal "JavaScript", find(ms, "prototype").ecosystem

    assert_equal "Yes", verdict(src, ms, "actionpack")
    assert_equal "Yes", verdict(src, ms, "will_paginate")
    assert_equal "Likely", verdict(src, ms, "hpricot")
    assert_equal "Likely", verdict(src, ms, "prototype") # javascript_include_tag :defaults
    assert_equal "Likely", verdict(src, ms, "scriptaculous")
    assert_equal [%w[ruby 1.8.7]], pins(src, ms)
    assert_equal ["."], ExposureAudit::Tools.rails_apps(src)
  end

  def test_rails_2_3_frozen_into_vendor_rails
    _src, ms = read("rails23_frozen")
    got = packages(ms)
    assert_includes got, %w[rails 2.3.8]
    assert_includes got, %w[actionpack 2.3.8]
    assert_includes got, %w[activerecord 2.3.8]
    refute(got.any? { |_, v| v == "2.3.5" }, "the frozen copy wins over RAILS_GEM_VERSION")
  end

  def test_rails_3_0_hash_rocket_gemfile_and_prototype
    src, ms = read("rails30")
    assert_equal true, find(ms, "rspec").dev
    assert_equal true, find(ms, "ruby-debug").dev
    assert_equal false, find(ms, "rails").dev
    assert_equal "1.7", find(ms, "prototype").version
    assert_equal "Unlikely", verdict(src, ms, "rspec")
    assert_equal "Yes", verdict(src, ms, "rails")
    assert_equal "Likely", verdict(src, ms, "prototype")
    refute(ms.any? { |m| m.kind == :rails2_environment }, "a Rails 3 environment.rb is not read as Rails 2")
  end

  def test_rails_3_2_assets_group_and_sprockets_require
    src, ms = read("rails32")
    assert_equal true, find(ms, "uglifier").dev
    assert_equal true, find(ms, "execjs").dev
    assert_match(/assets group/, verdict(src, ms, "uglifier", reason: true))
    assert_equal "1.8.24", find(ms, "jquery-ui").version
    assert_equal "Likely", verdict(src, ms, "jquery-ui") # `//= require jquery-ui`, no ".js"
    assert_equal [%w[ruby 1.9.3]], pins(src, ms)
  end

  def test_rails_5_2_webpacker
    src, ms = read("rails52")
    assert_includes packages(ms), %w[axios 0.18.0]
    assert_equal ["axios"], find(ms, "follow-redirects").parents
    assert_equal "Yes", verdict(src, ms, "axios")
    assert_equal [%w[ruby 2.5.9]], pins(src, ms)
  end

  def test_rails_7_1_bun
    src, ms = read("rails71")
    lodash = find(ms, "lodash")
    assert_equal ["4.17.15", true, false], [lodash.version, lodash.direct, lodash.dev]
    assert_equal true, find(ms, "esbuild").dev
    turbo = find(ms, "@hotwired/turbo")
    assert_equal [false, ["@hotwired/turbo-rails"]], [turbo.direct, turbo.parents]
    assert_equal "Yes", verdict(src, ms, "lodash")
    assert_equal [%w[ruby 3.3.0]], pins(src, ms)
  end

  def test_rails_8_0_checksums_platform_gems_and_import_map
    src, ms = read("rails80")
    lock = ms.find { |m| m.kind == :gemfile_lock }
    assert_equal 1, lock.packages.count { |p| p.name == "nokogiri" }
    assert_equal "1.18.1", find(ms, "nokogiri").version
    assert_equal 1, lock.packages.count { |p| p.name == "rails" }
    assert_equal "Yes", verdict(src, ms, "dompurify")
    assert_equal [%w[ruby 3.4.1]], pins(src, ms)
  end

  def test_bun_lockb_is_reported_not_skipped_silently
    m = ExposureAudit::Lockfiles.parse_bun("\x00\x01binary".b, "bun.lockb", nil)
    assert_match(/bun\.lockb is a binary file/, m.error)
  end

  def test_old_ruby_version_strings
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, ".ruby-version"), "ruby-2.0.0-p648\n")
      File.write(File.join(dir, ".tool-versions"), "ruby jruby-9.4.5.0\n")
      pins = ExposureAudit::Runtimes.detect(ExposureAudit::Source.new(dir), []).map { |p| [p.runtime, p.version] }
      assert_equal [%w[ruby 2.0.0]], pins
    end
  end

  private
    def read(app)
      src = ExposureAudit::Source.new(File.join(DIR, "rails_versions", app))
      config = ExposureAudit::Config.new
      ms = ExposureAudit::Lockfiles.read_all(src)
      js = ExposureAudit::VendoredJs.find(src, config)
      ms << ExposureAudit::Manifest.new(path: "(vendored JavaScript files)", kind: :vendored_js, packages: js, unpinned: [], error: nil) unless js.empty?
      ms.concat(ExposureAudit::Assets.find(src, ms, config))
      [src, ms]
    end

    def packages(ms)
      ms.flat_map(&:packages).map { |p| [p.name, p.version] }
    end

    def find(ms, name)
      ms.flat_map(&:packages).find { |p| p.name == name } || flunk("#{name} not found")
    end

    def pins(src, ms)
      ExposureAudit::Runtimes.detect(src, ms).map { |p| [p.runtime, p.version] }
    end

    def verdict(src, ms, name, reason: false)
      p = find(ms, name)
      affect = { package: p.name, version: p.version, ecosystem: p.ecosystem, lockfile: p.lockfile, origin: p.origin,
                 direct: p.direct, dev: p.dev, parents: p.parents, note: p.note, fixed_in: [] }
      out = ExposureAudit::Exposure.new(src, ms).send(:assess_one, affect)
      reason ? out[:reason] : out[:verdict]
    end
end
