# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "exposure_audit"
require "minitest/autorun"
require "date"

module Fixtures
  DIR = File.expand_path("fixtures", __dir__)

  def fixture_source(name)
    ExposureAudit::Source.new(File.join(DIR, name))
  end
end
