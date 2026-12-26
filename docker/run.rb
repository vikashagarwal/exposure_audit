# frozen_string_literal: true

# What the Docker image runs: exposure_audit on the mounted folder.
$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "exposure_audit"

# As exe/exposure_audit does: without a language setting, reading a file with a letter such as "é" would fail.
Encoding.default_external = Encoding::UTF_8

# The mounted folder belongs to another user than the container's, which git refuses to read by default.
# Told to the git commands of this run only: no file is written, so it works without a home folder too.
def trust(dir)
  n = ENV["GIT_CONFIG_COUNT"].to_i
  ENV["GIT_CONFIG_KEY_#{n}"] = "safe.directory"
  ENV["GIT_CONFIG_VALUE_#{n}"] = dir
  ENV["GIT_CONFIG_COUNT"] = (n + 1).to_s
end

# Brakeman is not in the image. Someone who added it, or passes its results, gets that scan too.
def without_brakeman(argv)
  return argv if %w[init schedule version help].include?(argv.first) || argv.any? { |a| a.start_with?("--brakeman-json") }
  return argv if Gem::Specification.any? { |s| s.name == "brakeman" }

  argv + ["--skip", "brakeman"]
end

if $PROGRAM_NAME == __FILE__
  trust(Dir.pwd)
  exit ExposureAudit::CLI.new(without_brakeman(ARGV)).run
end
