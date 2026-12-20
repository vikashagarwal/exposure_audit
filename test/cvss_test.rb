# frozen_string_literal: true

require_relative "test_helper"

class CvssTest < Minitest::Test
  def test_scores_match_the_nvd_calculator
    assert_equal 9.8, ExposureAudit::Cvss.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert_equal 6.1, ExposureAudit::Cvss.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert_equal 5.5, ExposureAudit::Cvss.score("CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H")
    assert_nil ExposureAudit::Cvss.score("not a vector")
  end

  def test_rating
    assert_equal "CRITICAL", ExposureAudit::Cvss.rating(9.8)
    assert_equal "MODERATE", ExposureAudit::Cvss.rating(6.1)
    assert_equal "LOW", ExposureAudit::Cvss.rating(3.1)
  end
end
