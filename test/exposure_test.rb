# frozen_string_literal: true

require_relative "test_helper"

class ExposureTest < Minitest::Test
  include Fixtures
  P = ExposureAudit::Package

  def setup
    @src = fixture_source("rails_assets")
    @lock = ExposureAudit::Lockfiles.parse_gemfile_lock(@src.read("Gemfile.lock"), "Gemfile.lock", @src)
    @manifests = [@lock] + ExposureAudit::Assets.find(@src, [@lock], ExposureAudit::Config.new)
    @exposure = ExposureAudit::Exposure.new(@src, @manifests)
  end

  def finding(pkg, summary: "", details: "")
    ExposureAudit::Finding.new(id: "GHSA-test", kind: :package, severity: "HIGH", summary: summary, details: details,
                               affects: [{ package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem, lockfile: pkg.lockfile,
                                           origin: pkg.origin, direct: pkg.direct, dev: pkg.dev, note: pkg.note, parents: pkg.parents, fixed_in: [] }])
  end

  def pkg(name)
    @manifests.flat_map(&:packages).find { |p| p.name == name }
  end

  def test_import_map_pin_imported_by_the_app_is_really_exposed
    v = @exposure.assess(finding(pkg("lodash")))
    assert_equal "Yes", v[:verdict]
    assert_equal "app/javascript/application.js", v[:evidence].first[0]
  end

  def test_pin_not_imported_is_probably_exposed
    assert_equal "Likely", @exposure.assess(finding(pkg("dompurify")))[:verdict]
  end

  def test_cdn_tag_in_a_layout_is_really_exposed
    assert_equal "Yes", @exposure.assess(finding(pkg("jquery")))[:verdict]
  end

  def test_asset_gem_library_loaded_by_an_import
    v = @exposure.assess(finding(@manifests.flat_map(&:packages).find { |p| p.name == "bootstrap" && p.origin == :asset_gem }))
    assert_equal "Yes", v[:verdict]
    assert_match(/bootstrap-sass/, v[:reason])
  end

  def test_named_function_the_app_does_not_call_lowers_the_verdict
    v = @exposure.assess(finding(pkg("lodash"), details: "Prototype pollution in `_.zipObjectDeep`."))
    assert_equal "Likely", v[:verdict]
    assert_match(/does not call/, v[:reason])
  end

  def test_script_folders_are_installed_only
    p = P.new(name: "node-fetch", version: "2.6.0", ecosystem: "npm", lockfile: "scripts/importer/package-lock.json", direct: true,
              dev: false, parents: [], origin: nil, note: nil)
    assert_equal "Unlikely", @exposure.assess(finding(p))[:verdict]
  end

  def test_dev_dependency_is_installed_only
    p = P.new(name: "x", version: "1.0.0", ecosystem: "npm", lockfile: "package-lock.json", direct: false, dev: true,
              parents: [], origin: nil, note: nil)
    assert_equal "Unlikely", @exposure.assess(finding(p))[:verdict]
  end

  def test_generic_words_are_not_treated_as_the_vulnerable_part
    f = finding(pkg("lodash"), details: "Pollutes `Object.prototype` via `__proto__`.")
    assert_empty @exposure.named_symbols(f)
  end
end
