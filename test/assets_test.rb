# frozen_string_literal: true

require_relative "test_helper"

class AssetsTest < Minitest::Test
  include Fixtures
  A = ExposureAudit::Assets

  def setup
    @src = fixture_source("rails_assets")
    @config = ExposureAudit::Config.new
  end

  def test_import_map_pins_with_versions_from_url_and_comment
    m = A.importmap(@src)
    got = m.packages.map { |p| [p.name, p.version] }.sort
    assert_equal [%w[dompurify 2.0.7], %w[lodash 4.17.15], %w[marked 0.3.6]], got
    assert(m.packages.all? { |p| p.origin == :importmap })
  end

  def test_local_pins_are_not_packages
    names = A.importmap(@src).packages.map(&:name)
    refute_includes names, "application"
    refute_includes names, "@hotwired/stimulus"
  end

  def test_cdn_tags
    m = A.cdn(@src, @config)
    assert_equal [%w[bootstrap 4.1.3], %w[jquery 3.4.1]], m.packages.map { |p| [p.name, p.version] }.sort
    assert_match %r{app/views/layouts/application.html.erb:2}, m.packages.find { |p| p.name == "jquery" }.note
  end

  def test_asset_gem_with_the_library_version
    lock = ExposureAudit::Lockfiles.parse_gemfile_lock(@src.read("Gemfile.lock"), "Gemfile.lock", @src)
    m = A.asset_gems([lock])
    bs = m.packages.find { |p| p.name == "bootstrap" }
    assert_equal "3.3.7", bs.version
    assert_equal ["bootstrap-sass"], bs.parents
  end

  def test_npm_root
    assert_equal "lodash", A.npm_root("lodash/debounce")
    assert_equal "@hotwired/stimulus", A.npm_root("@hotwired/stimulus/dist/x")
  end
end
