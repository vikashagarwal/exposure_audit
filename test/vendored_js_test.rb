# frozen_string_literal: true

require_relative "test_helper"

class VendoredJsTest < Minitest::Test
  V = ExposureAudit::VendoredJs

  def test_banners
    assert_equal "3.4.1", V.version_in("/*! jQuery v3.4.1 | (c) JS Foundation */", "jquery")
    assert_equal "1.12.1", V.version_in("/*! jQuery UI - v1.12.1 - 2016-09-14", "jquery-ui")
    assert_equal "3.3.7", V.version_in("/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)", "bootstrap")
    assert_equal "2.0.7", V.version_in("/*! @license DOMPurify 2.0.7 */", "dompurify")
    assert_nil V.version_in("// no banner", "jquery")
  end
end
