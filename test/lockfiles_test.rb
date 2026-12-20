# frozen_string_literal: true

require_relative "test_helper"

class LockfilesTest < Minitest::Test
  include Fixtures
  L = ExposureAudit::Lockfiles

  def test_gemfile_lock_lists_every_gem_with_direct_flags_and_parents
    src = fixture_source("rails_assets")
    m = L.parse_gemfile_lock(src.read("Gemfile.lock"), "Gemfile.lock", src)
    by = {}
    m.packages.each { |p| by[p.name] = p }
    assert_equal %w[bootstrap-sass importmap-rails jquery-rails rails sassc thor], by.keys.sort
    assert by["rails"].direct
    refute by["sassc"].direct
    assert_includes by["sassc"].parents, "bootstrap-sass"
    assert_equal "RubyGems", by["thor"].ecosystem
  end

  def test_package_lock_v3_marks_dev_and_parents
    text = <<~JSON
      { "lockfileVersion": 3, "packages": {
          "": { "dependencies": { "a": "^1" }, "devDependencies": { "eslint": "^8" } },
          "node_modules/a": { "version": "1.0.0", "dependencies": { "b": "^2" } },
          "node_modules/b": { "version": "2.1.0" },
          "node_modules/eslint": { "version": "8.0.0", "dev": true },
          "node_modules/a/node_modules/b": { "version": "2.0.0" } } }
    JSON
    m = L.parse_npm(text, "package-lock.json", nil)
    pk = m.packages.map { |p| [p.name, p.version] }.sort
    assert_equal [%w[a 1.0.0], %w[b 2.0.0], %w[b 2.1.0], %w[eslint 8.0.0]], pk
    assert m.packages.find { |p| p.name == "eslint" }.dev
    assert m.packages.find { |p| p.name == "a" }.direct
    refute m.packages.find { |p| p.name == "b" && p.version == "2.1.0" }.direct
  end

  def test_yarn_v1
    text = <<~YARN
      # yarn lockfile v1

      "lodash@^4.17.0", lodash@^4.17.15:
        version "4.17.15"
        resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz"

      "@babel/core@^7.0.0":
        version "7.12.3"
    YARN
    m = L.parse_yarn(text, "yarn.lock", nil)
    assert_equal [["@babel/core", "7.12.3"], ["lodash", "4.17.15"]], m.packages.map { |p| [p.name, p.version] }.sort
  end

  def test_requirements_pins_only_exact_versions
    m = L.parse_requirements("requests==2.19.0\nflask>=1.0\n# comment\nurllib3 == 1.24.1 ; python_version > '3'\n", "requirements.txt", nil)
    assert_equal [%w[requests 2.19.0], %w[urllib3 1.24.1]], m.packages.map { |p| [p.name, p.version] }.sort
    assert_equal 1, m.unpinned.size
  end
end
