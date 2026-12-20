# frozen_string_literal: true

namespace :exposure_audit do
  desc "List the open vulnerabilities this app is exposed to and write the report " \
       "(ARGS=\"--skip brakeman --fail-on high\" passes options; settings in .exposure_audit.yml)"
  task :scan do
    require "shellwords"
    args = ["scan", Rails.root.to_s] + Shellwords.split(ENV["ARGS"].to_s)
    status = ExposureAudit::CLI.new(args).run
    exit(status) unless status.zero?
  end

  desc "Write a commented .exposure_audit.yml in the app root"
  task :init do
    ExposureAudit::CLI.new(["init", Rails.root.to_s]).run
  end
end
