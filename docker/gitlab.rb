#!/usr/bin/env ruby
# frozen_string_literal: true

# What the GitLab job runs, inside the image: exposure_audit with the job's options and, when the project has a
# token for it, one comment on the merge request.
require_relative "run"
require_relative "gitlab_api"

module ExposureAudit
  class GitlabJob
    TOKEN = "EXPOSURE_AUDIT_TOKEN"
    HELP = "#{Report::HOME}#gitlab"

    def initialize(argv, env = ENV, out: $stdout, err: $stderr)
      @argv = argv.first == "scan" ? argv.drop(1) : argv
      @env = env
      @out = out
      @err = err
      # Out of the environment before any other program (npm, pip, git) is started.
      @token = env.delete(TOKEN).to_s.strip
    end

    def run
      trust(Dir.pwd)
      status = CLI.new(without_brakeman(arguments), out: @out, err: @err).run
      comment if merge_request?
      status
    end

    private
      def merge_request?
        !@env["CI_MERGE_REQUEST_IID"].to_s.empty? && @argv.any? { |a| a == "--base" || a.start_with?("--base=") }
      end

      # The comment is one more report format. It needs every finding compared with the base, which takes a second
      # scan: only where it is used.
      def arguments
        argv = @argv.map { |a| a.sub(/\A(--base=)?(\h{12})\h{28}\z/, '\1\2') } # a full commit id is hard to read in a report
        return argv if @token.empty? || !merge_request?

        at = argv.index { |a| a == "--format" || a == "-f" }
        return argv + ["--format", "html,md,json,comment"] unless at

        argv.each_with_index.map { |a, i| i == at + 1 ? (a.split(",") + %w[json comment]).uniq.join(",") : a }
      end

      def report_dir
        at = @argv.index { |a| a == "--output" || a == "-o" }
        root = @argv.first.to_s.start_with?("-") ? "." : @argv.first.to_s
        File.expand_path(at ? @argv[at + 1] : Config.load(File.expand_path(root))["report"]["output"].to_s, root)
      end

      # A merge request that adds nothing gets no comment; one that no longer adds anything gets its comment updated.
      def comment
        return @out.puts("No comment on the merge request: the job has no #{TOKEN} (#{HELP}).") if @token.empty?

        file = File.join(report_dir, "comment.md")
        return unless File.file?(file)

        data = JSON.parse(File.read(File.join(report_dir, "report.json"), encoding: "UTF-8"))
        adds = (data["compared_with_base"] || {})["new"].to_i.positive? || %w[gem_updates npm_updates].any? { |k| Array(data[k]).any? { |g| %w[high medium].include?(g["risk"]) } }
        text = File.read(file, encoding: "UTF-8")
        text += "\n[Full results](#{@env['CI_JOB_URL']})\n" unless @env["CI_JOB_URL"].to_s.empty?
        api = GitlabApi.new(@token, @env["CI_MERGE_REQUEST_PROJECT_ID"], @env["CI_API_V4_URL"], ca_file: @env["CI_SERVER_TLS_CA_FILE"])
        done = api.comment(@env["CI_MERGE_REQUEST_IID"].to_i, "<!-- exposure_audit #{@env['CI_JOB_NAME'].to_s.delete('<>')} -->", text, create: adds)
        @out.puts "Merge request comment #{done}." if done
      rescue GitlabApi::Refused => e
        @out.puts "WARNING: no comment on the merge request: #{e.message}. Check the permissions and the expiry date of #{TOKEN} (#{HELP}). The findings are in the report."
      rescue Error => e
        @out.puts "WARNING: no comment on the merge request: #{e.message}. The findings are in the report."
      end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    exit ExposureAudit::GitlabJob.new(ARGV).run
  rescue ExposureAudit::Error => e
    warn "exposure_audit: #{e.message}"
    exit 2
  end
end
