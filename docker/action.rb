#!/usr/bin/env ruby
# frozen_string_literal: true

# What the GitHub Action runs, inside the image: turns the action's inputs into options, picks the pull request's
# base to compare with, and shows the result in the job summary and as annotations.
require_relative "run"
require "json"
require "securerandom"

module ExposureAudit
  class Action
    MAX_ANNOTATIONS = 10 # GitHub shows no more per step

    def initialize(env = ENV, out: $stdout, err: $stderr)
      @env = env
      @out = out
      @err = err
    end

    def run
      root = File.expand_path(input("path", "."), @env["GITHUB_WORKSPACE"] || Dir.pwd)
      report = File.expand_path(input("output", "exposure-audit-report"), root)
      top = @env["GITHUB_WORKSPACE"] || root
      [top, root].uniq.each { |dir| trust(dir) }
      base = base_ref(top)
      add_brakeman
      argv = [root, "--output", report, "--format", "html,md,json,sarif,summary", "--fail-on", input("fail-on", "none")]
      argv += ["--base", base] if base
      argv << "--new-only" if input("new-only", "false") == "true" && base && input("fail-on", "none") != "none"
      argv += ["--skip", input("skip")] unless input("skip").empty?
      # Nothing the scan prints (file names from the repository among it) may be read as a workflow command.
      token = SecureRandom.hex(16)
      @out.puts "::stop-commands::#{token}"
      @out.flush
      status = CLI.new(without_brakeman(argv), out: @out, err: @err).run
      @out.puts "::#{token}::"
      publish(report, root, top)
      status
    end

    private
      def input(name, default = "")
        value = @env["INPUT_#{name.upcase}"].to_s.strip
        value.empty? ? default : value
      end

      # The base input or, on a pull request, the commit it goes into. A shallow checkout does not have that commit.
      def base_ref(top)
        ref = input("base")
        ref = event.dig("pull_request", "base", "sha").to_s if ref.empty?
        return nil if ref.empty?
        raise Error, "not a git ref: #{ref}" if ref.start_with?("-")
        return short(ref) if commit?(top, ref)

        system("git", "-C", top, "fetch", "--quiet", "--no-tags", "--depth=1", "origin", ref, out: File::NULL, err: File::NULL)
        return short(ref) if commit?(top, ref)

        # Going on without it would count nothing as new, or everything.
        raise Error, "the base commit #{ref} is not in the checkout: set `fetch-depth: 0` on actions/checkout"
      end

      # A full commit id is hard to read in a report.
      def short(ref)
        ref =~ /\A\h{40}\z/ ? ref[0, 12] : ref
      end

      # Fetched for this run from rubygems.org, as installing the gem does; the image itself does not carry it.
      def add_brakeman
        return if input("brakeman", "true") != "true" || Gem::Specification.any? { |s| s.name == "brakeman" }

        ok = system("gem", "install", "--no-document", "--silent", "brakeman", "--version", ">= 4.10, < 10", out: @err, err: @err)
        Gem::Specification.reset
        @out.puts "::warning::exposure_audit: Brakeman could not be installed, so the app's own code was not checked" unless ok
      end

      def commit?(top, ref)
        system("git", "-C", top, "rev-parse", "--verify", "--quiet", "#{ref}^{commit}", out: File::NULL, err: File::NULL)
      end

      def event
        path = @env["GITHUB_EVENT_PATH"].to_s
        File.file?(path) ? JSON.parse(File.read(path, encoding: "UTF-8")) : {}
      rescue JSON::ParserError
        {}
      end

      def publish(report, root, top)
        file = File.join(report, "report.json")
        return unless File.file?(file)

        data = JSON.parse(File.read(file, encoding: "UTF-8"))
        summary = File.join(report, "summary.md")
        append("GITHUB_STEP_SUMMARY", File.read(summary, encoding: "UTF-8")) if File.file?(summary)
        inside = report.sub(%r{\A#{Regexp.escape(top)}/}, "")
        counts = data["counts"]
        append("GITHUB_OUTPUT", { "report" => inside, "sarif" => File.join(inside, "report.sarif"), "open" => counts["total"],
                                  "really-exposed" => counts["by_exposure"]["Yes"], "new" => (data["compared_with_base"] || {})["new"] }
                                .map { |k, v| "#{k}=#{v.to_s.tr("\r\n", ' ')}\n" }.join)
        annotate(data, root.sub(%r{\A#{Regexp.escape(top)}/?}, ""))
      end

      def append(name, text)
        path = @env[name].to_s
        File.open(path, "a:UTF-8") { |f| f.write(text) } unless path.empty?
      end

      # With a base: what the change adds. Without: what the app really uses.
      def annotate(data, folder)
        open = data["findings"].reject { |f| f["ignored"] }
        list = data["compared_with_base"] ? open.select { |f| f["in_base"] == false } : open.select { |f| f["exposure_label"] == EXPOSURE_LABEL["Yes"] }
        list.first(MAX_ANNOTATIONS).each do |f|
          place = f["kind"] == "code" ? f["location"].to_s : (f["affects"].first || {})["lockfile"].to_s
          file, line = place.split(":", 2)
          what = f["kind"] == "code" ? nil : f["affects"].map { |a| "#{a['package']} #{a['version']}" }.uniq.first(3).join(", ")
          level = %w[CRITICAL HIGH].include?(f["severity"]) ? "error" : "warning"
          props = { "file" => folder.empty? ? file : File.join(folder, file.to_s), "line" => [line.to_i, 1].max, "title" => [f["severity"], f["primary_id"], what].compact.join(" ") }
          @out.puts "::#{level} #{props.map { |k, v| "#{k}=#{property(v)}" }.join(',')}::#{message("#{f['title']} (#{f['exposure_label']})")}"
        end
      end

      def message(text)
        text.to_s.gsub("%", "%25").gsub("\r", "%0D").gsub("\n", "%0A")
      end

      def property(text)
        message(text).gsub(":", "%3A").gsub(",", "%2C")
      end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    exit ExposureAudit::Action.new.run
  rescue ExposureAudit::Error => e
    puts "::error::exposure_audit: #{e.message.gsub('%', '%25').tr("\r\n", ' ')}"
    exit 2
  end
end
