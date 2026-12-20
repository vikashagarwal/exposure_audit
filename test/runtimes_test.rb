# frozen_string_literal: true

require_relative "test_helper"

class RuntimesTest < Minitest::Test
  R = ExposureAudit::Runtimes
  CPE = "cpe:2.3:a:ruby-lang:ruby"

  def cve(*matches)
    { "configurations" => [{ "nodes" => [{ "cpeMatch" => matches.map { |m| { "vulnerable" => true }.merge(m) } }] }] }
  end

  def test_version_ranges
    c = cve("criteria" => "#{CPE}:*:*:*:*:*:*:*:*", "versionStartIncluding" => "3.2.0", "versionEndExcluding" => "3.2.4")
    assert R.affected?(c, CPE, "3.2.3")
    refute R.affected?(c, CPE, "3.2.4")
    refute R.affected?(c, CPE, "3.1.9")
  end

  def test_exact_version_and_unbounded_wildcards
    assert R.affected?(cve("criteria" => "#{CPE}:3.2.3:*:*:*:*:*:*:*"), CPE, "3.2.3")
    refute R.affected?(cve("criteria" => "#{CPE}:3.2.2:*:*:*:*:*:*:*"), CPE, "3.2.3")
    # a 2007 CVE listing every version with no bounds must not match
    refute R.affected?(cve("criteria" => "#{CPE}:*:*:*:*:*:*:*:*"), CPE, "3.2.3")
  end

  def test_other_products_do_not_match
    refute R.affected?(cve("criteria" => "cpe:2.3:a:nodejs:node.js:20.1.0:*:*:*:*:*:*:*"), CPE, "20.1.0")
  end
end
