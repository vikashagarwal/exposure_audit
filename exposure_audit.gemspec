# frozen_string_literal: true

require_relative "lib/exposure_audit/version"

Gem::Specification.new do |s|
  s.name        = "exposure_audit"
  s.version     = ExposureAudit::VERSION
  s.summary     = "Lists the open vulnerabilities an app's dependencies, runtimes and code are exposed to, with a report"
  s.description = <<~DESC
    Reads every lockfile in a project (Gemfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml,
    requirements*.txt, poetry.lock, Pipfile.lock), checks each package against OSV.dev (GitHub advisories,
    RubySec, npm, PyPI), checks the pinned Ruby and Node.js versions against NVD and endoflife.date, works out
    whether the app really uses each vulnerable package, also covers what Rails asset pipelines load without a
    lockfile (import maps, CDN tags, asset gems such as jquery-rails and bootstrap-sass, JavaScript libraries
    copied into the project), runs bundler-audit, npm audit and Brakeman, and writes an HTML, Markdown and
    JSON report with what is new and what was fixed since the last run.
  DESC
  s.authors     = ["Vikash Agarwal"]
  s.license     = "MIT"
  s.homepage    = "https://github.com/vikashagarwal/exposure_audit"
  s.files       = Dir["lib/**/*.rb", "lib/**/*.rake", "exe/*", "README.md", "LICENSE.txt", "CHANGELOG.md"]
  s.bindir      = "exe"
  s.executables = ["exposure_audit"]
  s.required_ruby_version = ">= 2.3"
  s.metadata["rubygems_mfa_required"] = "true"
  s.metadata["source_code_uri"] = s.homepage
  s.metadata["bug_tracker_uri"] = "#{s.homepage}/issues"
  s.metadata["changelog_uri"] = "#{s.homepage}/blob/main/CHANGELOG.md"

  # Bundled so the app's Gemfile needs neither; each scan can be turned off in .exposure_audit.yml.
  # The wide Brakeman range lets each Ruby get the newest Brakeman it supports: 4.10 on Ruby 2.3, 5.1 on 2.4,
  # 5.4 on 2.5-2.7, 6.x on 3.0, 7.x on 3.1, 8.x on 3.2 and newer.
  s.add_dependency "brakeman", ">= 4.10", "< 10"
  s.add_dependency "bundler-audit", "~> 0.9"
end
