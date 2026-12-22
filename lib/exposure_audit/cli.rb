# frozen_string_literal: true

require "optparse"

module ExposureAudit
  # exposure_audit [scan] [PATH] [options] | init [PATH] | schedule install|remove|status [PATH] | version
  class CLI
    def initialize(argv, out: $stdout, err: $stderr)
      @argv = argv.dup
      @out = out
      @err = err
    end

    def run
      command = %w[scan init schedule version help].include?(@argv.first) ? @argv.shift : "scan"
      send("cmd_#{command}")
    rescue Error, OptionParser::ParseError => e
      @err.puts "exposure_audit: #{e.message}"
      2
    end

    private
      def cmd_version
        @out.puts "exposure_audit #{VERSION}"
        0
      end

      def cmd_help
        @out.puts scan_parser({}).help
        @out.puts <<~TXT

        Other commands:
          exposure_audit init [PATH]                     write a commented #{Config::FILE_NAME} to edit
          exposure_audit schedule install|remove|status [PATH]   scheduled runs (turn on schedule.enabled first)
          exposure_audit version
        TXT
        0
      end

      def cmd_init
        force = @argv.delete("--force")
        root = File.expand_path(@argv.shift || ".")
        path = File.join(root, Config::FILE_NAME)
        raise Error, "#{path} already exists (use --force to overwrite)" if File.exist?(path) && !force

        File.write(path, Config::TEMPLATE)
        @out.puts "Wrote #{path}. Edit it to turn scans off, ignore advisories, set the report folder or turn on scheduling."
        0
      end

      def cmd_schedule
        action = @argv.shift
        opts = {}
        OptionParser.new { |o| o.on("--config FILE") { |v| opts[:config] = v } }.parse!(@argv)
        root = File.expand_path(@argv.shift || ".")
        config = Config.load(root, opts[:config])
        sched = Schedule.new(root, config, config_path: config.path)
        case action
        when "install"
          line = sched.install
          @out.puts "Scheduled (#{config['schedule']['cron']}):\n  #{line}"
        when "remove"
          n = sched.remove
          @out.puts n.zero? ? "No exposure_audit schedule for #{root}." : "Removed the schedule for #{root}."
        when "status"
          line = sched.status
          @out.puts line ? "Scheduled:\n  #{line}" : "Not scheduled. #{config['schedule']['enabled'] ? 'Run `exposure_audit schedule install`.' : 'Turn on schedule.enabled in the config, then run `exposure_audit schedule install`.'}"
        else
          raise Error, "usage: exposure_audit schedule install|remove|status [PATH]"
        end
        0
      end

      def scan_parser(o)
        OptionParser.new do |p|
          p.banner = "Usage: exposure_audit [scan] [PATH] [options]\n\n" \
                     "Lists the open vulnerabilities the project's packages, runtimes and code are exposed to, and writes a report.\n\n"
          p.on("--ref REF", "Scan a git ref (e.g. origin/main) without checking it out") { |v| o[:ref] = v }
          p.on("--base REF", "Review gems added or changed since this git ref (default: HEAD for the working tree)") { |v| o[:base] = v }
          p.on("--config FILE", "Settings file (default: PATH/#{Config::FILE_NAME})") { |v| o[:config] = v }
          p.on("-o", "--output DIR", "Report folder (default: report.output from the config)") { |v| o[:output] = v }
          p.on("-f", "--format LIST", Array, "Report formats: html,md,json,sarif,cyclonedx,vex") { |v| o[:formats] = v }
          p.on("--skip LIST", Array, "Turn scans off: #{Config::SCANS.join(',')}") { |v| o[:skip] = v }
          p.on("--only LIST", Array, "Run only these scans") { |v| o[:only] = v }
          p.on("--fail-on SEVERITY", Config::SEVERITIES, "Exit 1 at or above: #{Config::SEVERITIES.join('|')}") { |v| o[:fail_on] = v }
          p.on("--brakeman-json FILE", "Use an existing Brakeman JSON result instead of running Brakeman") { |v| o[:brakeman_json] = v }
          p.on("--ruby VERSION", "Exact Ruby version, when the project pins only a line") { |v| o[:ruby] = v }
          p.on("--node VERSION", "Exact Node.js version, when the project pins only a line") { |v| o[:node] = v }
          p.on("--no-history", "Do not read or update history.json (no new/fixed since last run)") { o[:no_history] = true }
          p.on("-q", "--quiet", "Only the summary") { o[:quiet] = true }
          p.on("-v", "--version", "Print the version") { o[:version] = true }
          p.on("-h", "--help") { o[:help] = true }
        end
      end

      def cmd_scan
        o = {}
        scan_parser(o).parse!(@argv)
        return cmd_version if o[:version]
        return cmd_help if o[:help]

        root = File.expand_path(@argv.shift || ".")
        raise Error, "no such directory: #{root}" unless File.directory?(root)

        config = Config.load(root, o[:config])
        apply_options(config, o)
        log = o[:quiet] ? nil : ->(msg) { @err.puts "  #{msg}" }
        result = Scanner.new(root, config, ref: o[:ref], log: log).run
        dir = File.expand_path(config["report"]["output"].to_s, root)
        files = Report.new(result, config).write(dir, Array(config["report"]["formats"]))
        result.history&.save(run_summary(result, o))
        summary(result, files, config)
        exit_status(result, config)
      end

      def apply_options(config, o)
        if o[:only]
          Config::SCANS.each { |s| config.disable(s) }
          o[:only].each { |s| config.enable(s) }
          config.enable(:exposure) unless o[:only].include?("exposure") || o[:skip]&.include?("exposure")
        end
        Array(o[:skip]).each { |s| config.disable(s) }
        config.data["report"]["output"] = o[:output] if o[:output]
        if o[:formats]
          bad = o[:formats] - Config::FORMATS
          raise Error, "unknown report format(s): #{bad.join(', ')} (#{Config::FORMATS.join(', ')})" if bad.any?

          config.data["report"]["formats"] = o[:formats]
        end
        config.data["fail_on"] = o[:fail_on] if o[:fail_on]
        config.data["brakeman"]["json_file"] = o[:brakeman_json] if o[:brakeman_json]
        config.data["runtimes"]["ruby"] = o[:ruby] if o[:ruby]
        config.data["runtimes"]["node"] = o[:node] if o[:node]
        config.data["report"]["history"] = false if o[:no_history]
        config.data["gem_diff"]["base"] = o[:base] if o[:base]
      end

      def run_summary(result, o)
        c = result.counts
        { "finished_at" => result.finished_at.strftime("%Y-%m-%d %H:%M"), "source" => result.source_label, "ref" => o[:ref],
          "open" => c[:total], "really_exposed" => c[:by_exposure]["Yes"], "critical" => c[:by_severity]["CRITICAL"],
          "high" => c[:by_severity]["HIGH"], "new" => result.findings.count(&:is_new),
          "fixed" => result.history ? result.history.fixed.size : 0 }
      end

      def summary(result, files, config = nil)
        c = result.counts
        s = c[:by_severity]
        e = c[:by_exposure]
        @out.puts "exposure_audit #{VERSION} — #{result.project} (#{result.source_label})"
        @out.puts "  #{c[:packages]} packages in #{result.manifests.size} sources; scans: #{result.scans.keys.join(', ')}"
        @out.puts "  Open findings: #{c[:total]} (critical #{s['CRITICAL']}, high #{s['HIGH']}, moderate #{s['MODERATE']}, low #{s['LOW']})" \
                  "#{c[:ignored].positive? ? ", #{c[:ignored]} ignored" : ''}"
        @out.puts "  #{EXPOSURE_LABEL['Yes']}: #{e['Yes']} · #{EXPOSURE_LABEL['Likely']}: #{e['Likely']} · " \
                  "#{EXPOSURE_LABEL['Needs review']}: #{e['Needs review']} · #{EXPOSURE_LABEL['Unlikely']}: #{e['Unlikely']}"
        if c[:malicious].positive? || c[:known_exploited].positive?
          @out.puts "  Malicious packages: #{c[:malicious]} · Known exploited (CISA KEV): #{c[:known_exploited]}"
        end
        if result.history && !result.history.first_run?
          @out.puts "  Since the last run: #{result.findings.count(&:is_new)} new, #{result.history.fixed.size} fixed"
        end
        result.findings.reject(&:ignored).select { |f| f.malicious? || f.kev || (f.exposure && f.exposure[:verdict] == "Yes") }.first(10).each do |f|
          aff = f.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(2).join(", ")
          @out.puts "    #{f.primary_id.ljust(20)} #{f.severity.ljust(9)} #{aff}#{f.malicious? ? '  MALICIOUS' : ''}#{f.kev ? '  KNOWN EXPLOITED' : ''}#{f.is_new ? '  NEW' : ''}"
        end
        changes = Array(result.gem_changes)
        unless changes.empty?
          risky = changes.select { |g| %w[high medium].include?(g.risk) }
          @out.puts "  Gem updates: #{changes.size} reviewed · high risk #{changes.count { |g| g.risk == 'high' }} · medium #{changes.count { |g| g.risk == 'medium' }}"
          risky.first(5).each do |g|
            @out.puts "    #{g.risk.upcase.ljust(7)} #{g.name} #{g.from || (g.pending ? '(in the Gemfile)' : '(new)')}#{g.to ? " -> #{g.to}" : ''}: #{g.signals.first[:text]}"
          end
          hint = GemNames.hint(changes)
          @out.puts "    #{hint}" if hint
        end
        if config
          gaps = Remediation.gaps(result, config)
          @out.puts "  Not checked: #{gaps.map { |g| "#{g[:scan]} (#{g[:detail]})" }.join(', ')}" unless gaps.empty?
          plan = Remediation.plan(result)
          unless plan.empty?
            @out.puts "  Fix first:"
            plan.first(3).each { |r| @out.puts "    #{"#{r[:package]} #{r[:version]}".ljust(28)} #{r[:action]}" }
          end
        end
        result.notes.first(5).each { |n| @out.puts "  note: #{n[0, 200]}" }
        @out.puts "  Report: #{files.first}" unless files.empty?
      end

      def exit_status(result, config)
        risk = config["gem_diff"]["fail_on"].to_s
        if risk != "none"
          limit = GemDiff::RISK_ORDER.fetch(risk, 0)
          return 1 if Array(result.gem_changes).any? { |g| GemDiff::RISK_ORDER.fetch(g.risk, 3) <= limit }
        end
        threshold = config.fail_on
        return 0 if threshold == "none"

        limit = SEVERITY_ORDER.fetch(threshold.upcase, 4)
        result.open_findings.any? { |f| f.severity_rank <= limit } ? 1 : 0
      end
  end
end
