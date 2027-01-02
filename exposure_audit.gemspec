# frozen_string_literal: true

require_relative "lib/exposure_audit/version"

Gem::Specification.new do |s|
  s.name        = "exposure_audit"
  s.version     = ExposureAudit::VERSION
  s.summary     = "Lists the vulnerabilities a Rails app is really exposed to, says what to fix first, and reviews gem and npm updates before install"
  s.description = <<~DESC
    Finds every open vulnerability a Rails app is exposed to and says whether the app really uses the
    vulnerable part (in its Ruby, JavaScript or Python code, with the lines that show it) or only has it installed. Reads every lockfile in
    the project (Gemfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock, requirements*.txt,
    poetry.lock, Pipfile.lock, uv.lock) and what Rails asset pipelines load without one (import maps, CDN tags, asset gems, JavaScript
    libraries copied into the project or compiled into bundles), plus the GitHub Actions in its workflows (by
    version tag, or by commit with the version in a comment), the pinned Ruby, Node.js and Python versions, the
    Rails and Django versions' end of life, and the database, cache, web server and base OS images in Dockerfiles
    and compose files.
    Checks them against OSV.dev, NVD, Ruby's and Node.js's own advisories and endoflife.date, runs bundler-audit, npm audit and Brakeman, and marks
    what attackers already exploit (CISA KEV, EPSS) and malicious packages. Before a gem update is installed,
    compares the new version with the one before and flags risky changes: a native extension or RubyGems plugin
    appearing, decode-and-eval code, access to credential or AI-agent config files, new network or shell calls, or
    no tag or signature when the versions before had one, as when a maintainer's rubygems.org key is stolen.
    A gem new to the project is flagged when its name is not on rubygems.org (made up by an AI assistant, or
    mistyped), is almost a well-known gem's, or has hardly any downloads. npm updates are reviewed from what npm's
    registry publishes: a new install script, a dependency a few days old, a missing signature, a version taken down.
    Writes a report that says what to fix first, with the command for each fix and what holds a package back, and
    which scans ran (HTML, Markdown, JSON, SARIF). In CI, as a GitHub Action, Docker image or command, it can fail
    only on what a pull or merge request adds, and says so in one comment on it; `exposure_audit init --ci` writes the
    GitHub or GitLab file. Also writes a README badge, a
    CycloneDX SBOM with checksums and the dependency graph, and a VEX with evidence.
    Rails 2.3 to 8.1, Ruby 2.3 to 4.0, macOS, Linux and Windows; your code never leaves the machine.
  DESC
  s.authors     = ["Vikash Agarwal"]
  s.license     = "MIT"
  s.homepage    = "https://github.com/vikashagarwal/exposure_audit"
  s.files       = Dir["lib/**/*.rb", "lib/**/*.rake", "lib/**/*.txt", "exe/*", "README.md", "LICENSE.txt", "CHANGELOG.md",
                       "docs/*.md"]
  s.bindir      = "exe"
  s.executables = ["exposure_audit"]
  s.required_ruby_version = ">= 2.3"
  s.metadata["rubygems_mfa_required"] = "true"
  s.metadata["source_code_uri"] = s.homepage
  s.metadata["bug_tracker_uri"] = "#{s.homepage}/issues"
  s.metadata["changelog_uri"] = "#{s.homepage}/blob/main/CHANGELOG.md"
  s.metadata["documentation_uri"] = "#{s.homepage}#readme"

  # Bundled so the app's Gemfile needs neither; each scan can be turned off in .exposure_audit.yml.
  # The wide Brakeman range lets each Ruby get the newest Brakeman it supports: 4.10 on Ruby 2.3, 5.1 on 2.4,
  # 5.4 on 2.5-2.7, 6.x on 3.0, 7.x on 3.1, 8.x on 3.2 and newer.
  s.add_dependency "brakeman", ">= 4.10", "< 10"
  s.add_dependency "bundler-audit", "~> 0.9"
end
