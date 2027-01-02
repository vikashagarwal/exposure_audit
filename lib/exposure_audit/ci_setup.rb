# frozen_string_literal: true

module ExposureAudit
  # `exposure_audit init --ci`: writes the file that runs the scan on every pull or merge request and once a week.
  # Neither service needs Ruby or this gem set up in the job: they use the Action or the Docker image.
  class CiSetup
    SERVICES = %w[github gitlab].freeze
    FILES = { "github" => ".github/workflows/exposure-audit.yml", "gitlab" => ".gitlab/exposure-audit.yml" }.freeze
    GITLAB_MAIN = ".gitlab-ci.yml"

    GITHUB = <<~'YAML'
      # Written by `exposure_audit init --ci`. Inputs: https://github.com/vikashagarwal/exposure_audit#github-action
      name: Exposure audit
      on:
        pull_request:
        schedule:
          - cron: "@CRON@" # once a week: new advisories appear for code that did not change
        workflow_dispatch:

      permissions:
        contents: read # "write" if you turn the badge on
        pull-requests: write # for the comment

      jobs:
        exposure-audit:
          runs-on: ubuntu-latest
          steps:
            - uses: actions/checkout@v7
            - uses: vikashagarwal/exposure_audit@v@VERSION@
              with:
                # One comment on the pull request, only when it adds a finding or a risky gem update.
                comment: "true"
                # A pull request fails on what it adds at this severity or above; the weekly run only reports.
                fail-on: ${{ github.event_name == 'pull_request' && 'high' || 'none' }}
                # A README badge with the number of really exposed findings, which anyone who sees the README can read.
                badge: "false"
    YAML

    GITLAB = <<~'YAML'
      # Written by `exposure_audit init --ci=gitlab`. Options: https://github.com/vikashagarwal/exposure_audit#usage
      # For a weekly run, add a schedule under Build > Pipeline schedules.
      # For one comment on the merge request with what it adds, give the job a token: a CI/CD variable named
      # EXPOSURE_AUDIT_TOKEN. How to make one that can do little else: https://github.com/vikashagarwal/exposure_audit#gitlab
      exposure_audit:
        image:
          name: ghcr.io/vikashagarwal/exposure_audit:@VERSION@
          entrypoint: [""]
        rules:
          - if: $CI_PIPELINE_SOURCE == "merge_request_event"
          - if: $CI_PIPELINE_SOURCE == "schedule"
          - if: $CI_PIPELINE_SOURCE == "web"
        variables:
          GIT_DEPTH: "0" # the merge request is compared with the commit it goes into
        script:
          - |
            set --
            if [ -n "$CI_MERGE_REQUEST_DIFF_BASE_SHA" ]; then
              set -- --base "$CI_MERGE_REQUEST_DIFF_BASE_SHA" --new-only --fail-on high
            fi
            ruby /opt/exposure_audit/docker/gitlab.rb . --format html,md,json,sarif,badge "$@"
        artifacts:
          when: always
          expose_as: Exposure audit
          paths: [exposure-audit-report/]
          expire_in: 30 days
    YAML

    GITLAB_NOTES = ["A failed job stops the merge only when Settings > Merge requests > Pipelines must succeed is on.",
                    "For a comment on the merge request, see https://github.com/vikashagarwal/exposure_audit#gitlab"].freeze

    def initialize(root, service = nil)
      @root = root
      @service = service || detect
      raise Error, "--ci knows #{SERVICES.join(' and ')}, not #{@service}" unless SERVICES.include?(@service)
    end

    # Writes the file and returns what to tell the user.
    def write(force: false)
      file = FILES[@service]
      path = File.join(@root, file)
      raise Error, "#{path} already exists (use --force to overwrite)" if File.exist?(path) && !force

      FileUtils.mkdir_p(File.dirname(path))
      File.binwrite(path, text)
      ["Wrote #{path}."] + (@service == "github" ? github_next(file) : gitlab_next(file))
    end

    def text
      (@service == "github" ? GITHUB : GITLAB).sub("@VERSION@", VERSION).sub("@CRON@", cron)
    end

    private
      # Not every project at the same minute: GitHub delays or drops runs at busy times.
      def cron
        n = File.basename(@root).each_byte.inject(7) { |a, b| (a * 31 + b) % 10_007 }
        "#{n % 59 + 1} #{n % 24} * * #{n % 5 + 1}"
      end

      def detect
        return "gitlab" if File.exist?(File.join(@root, GITLAB_MAIN)) && !File.directory?(File.join(@root, ".github", "workflows"))

        config = File.join(@root, ".git", "config")
        remote = File.file?(config) ? File.read(config, encoding: "UTF-8").scrub[/^\s*url\s*=\s*(.+)$/, 1].to_s : ""
        remote =~ %r{(@|//|\.)gitlab\.} ? "gitlab" : "github"
      end

      def github_next(file)
        ["Commit it: the scan then runs on every pull request and once a week. A pull request that adds a finding, or a risky gem",
         "or npm update, gets one comment, and fails when it is high or critical. To only report, set fail-on to none in #{file}",
         "and the fail_on of gem_diff and npm_diff to none in #{Config::FILE_NAME}.",
         "A failed check stops the merge only when it is a required status check (Settings > Rules)."]
      end

      def gitlab_next(file)
        main = File.join(@root, GITLAB_MAIN)
        lines = "include:\n  - local: #{file}\n"
        unless File.exist?(main)
          File.binwrite(main, lines)
          return ["Wrote #{main}, which includes it. Commit both: the scan then runs on every merge request."] + GITLAB_NOTES
        end
        return ["#{GITLAB_MAIN} includes it already. Commit it."] + GITLAB_NOTES if File.read(main, encoding: "UTF-8").scrub.include?(file)

        ["Add it to #{GITLAB_MAIN}, then commit both:", "", lines] + GITLAB_NOTES
      end
  end
end
