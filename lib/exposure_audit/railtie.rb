# frozen_string_literal: true

module ExposureAudit
  # Adds `rake exposure_audit:scan` to Rails apps that have the gem in their Gemfile.
  class Railtie < Rails::Railtie
    rake_tasks do
      load File.expand_path("tasks/exposure_audit.rake", __dir__)
    end
  end
end
