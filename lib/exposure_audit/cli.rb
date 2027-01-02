# frozen_string_literal: true

require "optparse"

module ExposureAudit
  # exposure_audit [scan] [PATH] [options] | init [--ci] [PATH] | schedule install|remove|status [PATH] | version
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
          exposure_audit init --ci[=github|gitlab] [PATH]   write the CI file that runs the scan on every pull request
          exposure_audit schedule install|remove|status [PATH]   scheduled runs (turn on schedule.enabled first)
          exposure_audit version
        TXT
        0
      end

      def cmd_init
        opts = {}
        OptionParser.new do |o|
          o.on("--force") { opts[:force] = true }
          o.on("--ci[=SERVICE]") { |v| opts[:ci] = v || true }
        end.parse!(@argv)
        # `init --ci gitlab`: a service's name, unless there is a folder of that name.
        opts[:ci] = @argv.shift if opts[:ci] == true && CiSetup::SERVICES.include?(@argv.first) && !File.directory?(@argv.first)
        force = opts[:force]
        root = File.expand_path(@argv.shift || ".")
        raise Error, "no such directory: #{root}" unless File.directory?(root)

        if opts[:ci]
          CiSetup.new(root, opts[:ci] == true ? nil : opts[:ci]).write(force: force).each { |line| @out.puts line }
          return 0
        end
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
          p.on("--base REF", "Compare with this git ref: gems added or changed since it are reviewed (default: HEAD for the working tree), and --new-only counts what it did not have") { |v| o[:base] = v }
          p.on("--config FILE", "Settings file (default: PATH/#{Config::FILE_NAME})") { |v| o[:config] = v }
          p.on("-o", "--output DIR", "Report folder (default: report.output from the config)") { |v| o[:output] = v }
          p.on("-f", "--format LIST", Array, "Report formats: #{Config::FORMATS.join(',')}") { |v| o[:formats] = v }
          p.on("--skip LIST", Array, "Turn scans off: #{Config::SCANS.join(',')}") { |v| o[:skip] = Array(o[:skip]) + v }
          p.on("--only LIST", Array, "Run only these scans") { |v| o[:only] = v }
          p.on("--fail-on SEVERITY", Config::SEVERITIES, "Exit 1 at or above: #{Config::SEVERITIES.join('|')}") { |v| o[:fail_on] = v }
          p.on("--new-only", "With --fail-on: count only findings the --base ref did not have (without --base: not there on the last run)") { o[:new_only] = true }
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
        raise Error, "--new-only needs --fail-on SEVERITY (or fail_on in the config)" if config["fail_on_new_only"] && config.fail_on == "none"

        log = o[:quiet] ? nil : ->(msg) { @err.puts "  #{msg}" }
        result = Scanner.new(root, config, ref: o[:ref], log: log).run
        compare_with_base(result, root, config, log)
        result.npm_releases = NpmReleases.check(result, log: log) if config.scan?(:npm_audit)
        dir = File.expand_path(config["report"]["output"].to_s, root)
        files = Report.new(result, config).write(dir, Array(config["report"]["formats"]))
        result.history&.save(run_summary(result, o))
        summary(result, files, config)
        status = exit_status(result, config)
        status.zero? ? blind_status(result, config) : status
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
        config.data["fail_on_new_only"] = true if o[:new_only]
        config.data["brakeman"]["json_file"] = o[:brakeman_json] if o[:brakeman_json]
        config.data["runtimes"]["ruby"] = o[:ruby] if o[:ruby]
        config.data["runtimes"]["node"] = o[:node] if o[:node]
        config.data["report"]["history"] = false if o[:no_history]
        config.data["gem_diff"]["base"] = o[:base] if o[:base]
      end

      # Marks which findings the base ref already had: of those that would fail the run or, for a comment, of all.
      def compare_with_base(result, root, config, log)
        base = config.dig_s("gem_diff", "base")
        all = Array(config["report"]["formats"]).include?("comment")
        return unless base && (config["fail_on_new_only"] || all)

        result.compared = BaseCompare.mark(all ? result.open_findings : failing(result, config), root, config, base, result.notes, log: log, all: all)
      end

      # Open findings at or above fail_on.
      def failing(result, config)
        return [] if config.fail_on == "none"

        result.open_findings.select { |f| f.counts_at?(config.fail_on) }
      end

      # What fail_on leaves out because nobody has rated it yet, which is not the same as harmless.
      def unrated_line(result, config)
        return nil if config.nil? || config.fail_on == "none"

        n = result.open_findings.count { |f| f.severity == "UNRATED" && !f.counts_at?(config.fail_on) }
        return nil if n.zero?

        "#{n} open finding#{n == 1 ? ' has' : 's have'} no severity yet, so fail_on: #{config.fail_on} does not count #{n == 1 ? 'it' : 'them'}: " \
          "read #{n == 1 ? 'it' : 'them'} in the report. fail_on: low counts every open finding."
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
        @out.puts "  Open findings: #{c[:total]} (critical #{s['CRITICAL']}, high #{s['HIGH']}, moderate #{s['MODERATE']}, low #{s['LOW']}#{", unrated #{s['UNRATED']}" if s['UNRATED'].positive?})" \
                  "#{c[:ignored].positive? ? ", #{c[:ignored]} ignored" : ''}"
        @out.puts "  #{EXPOSURE_LABEL['Yes']}: #{e['Yes']} · #{EXPOSURE_LABEL['Likely']}: #{e['Likely']} · " \
                  "#{EXPOSURE_LABEL['Needs review']}: #{e['Needs review']} · #{EXPOSURE_LABEL['Unlikely']}: #{e['Unlikely']}"
        if c[:malicious].positive? || c[:known_exploited].positive?
          @out.puts "  Malicious packages: #{c[:malicious]} · Known exploited (CISA KEV): #{c[:known_exploited]}"
        end
        if result.history && !result.history.first_run?
          @out.puts "  Since the last run: #{result.findings.count(&:is_new)} new, #{result.history.fixed.size} fixed"
        end
        if (cmp = result.compared)
          @out.puts "  Compared with #{cmp[:base]}: #{cmp[:new]} new, #{cmp[:known]} already there#{" (#{cmp[:all] ? 'only new ones at ' : ''}#{config.fail_on} or above#{cmp[:all] ? '' : '; only new ones'} fail the run)" if config['fail_on_new_only']}"
        end
        if (line = Remediation.end_of_life(result))
          @out.puts "  #{line}"
        end
        result.findings.reject(&:ignored).select { |f| f.malicious? || f.kev || (f.exposure && f.exposure[:verdict] == "Yes") }.first(10).each do |f|
          aff = f.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(2).join(", ")
          @out.puts "    #{f.primary_id.ljust(20)} #{f.severity.ljust(9)} #{aff}#{f.malicious? ? '  MALICIOUS' : ''}#{f.kev ? '  KNOWN EXPLOITED' : ''}#{f.is_new ? '  NEW' : ''}#{f.in_base == false ? "  NOT IN #{result.compared[:base]}" : ''}"
        end
        update_lines("Gem updates", Array(result.gem_changes), GemNames)
        update_lines("npm updates", Array(result.npm_changes), NpmDiff)
        if config
          line = unrated_line(result, config)
          @out.puts "  #{line}" if line
          gaps = Remediation.gaps(result, config)
          @out.puts "  Not checked: #{gaps.map { |g| "#{g[:scan]} (#{g[:detail]})" }.join(', ')}" unless gaps.empty?
          plan = Remediation.plan(result)
          unless plan.empty?
            @out.puts "  Fix first:"
            plan.first(3).each do |r|
              @out.puts "    #{"#{r[:package]} #{r[:version]}".ljust(28)} #{r[:action]}"
              how = r[:fixes].first
              @out.puts "    #{' ' * 28} #{how[:command] ? "$ #{how[:command]}" : how[:note]}" if how
              @out.puts "    #{' ' * 28} #{how[:note]}" if how && how[:command] && how[:note]
            end
          end
        end
        result.notes.first(5).each { |n| @out.puts "  note: #{n[0, 200]}" }
        @out.puts "  Report: #{files.first}" unless files.empty?
      end

      # The gem or npm updates that were reviewed: how many, and the risky ones.
      def update_lines(title, changes, hints)
        return if changes.empty?

        @out.puts "  #{title}: #{changes.size} reviewed · high risk #{changes.count { |g| g.risk == 'high' }} · medium #{changes.count { |g| g.risk == 'medium' }}"
        changes.select { |g| %w[high medium].include?(g.risk) }.first(5).each do |g|
          from = g.from || (g.respond_to?(:pending) && g.pending ? "(in the Gemfile)" : "(new)")
          @out.puts "    #{g.risk.upcase.ljust(7)} #{g.name} #{from}#{g.to ? " -> #{g.to}" : ''}: #{g.signals.first[:text]}"
        end
        hint = hints.hint(changes)
        @out.puts "    #{hint}" if hint
      end

      # Nothing found by a scan that did not run must not pass a check.
      def blind_status(result, config)
        return 0 if config.fail_on == "none"

        blind = Remediation.blind_spots(result, config)
        return 0 if blind.empty?

        @out.puts "  Exit status 2: fail_on is set, but #{blind.join(', ')} could not be checked, so nothing found there proves nothing. " \
                  "Run it again, or turn #{blind.size == 1 ? 'that scan' : 'those scans'} off with --skip #{blind.join(',')}."
        2
      end

      def exit_status(result, config)
        { "gem_diff" => result.gem_changes, "npm_diff" => result.npm_changes }.each do |scan, changes|
          risk = config[scan]["fail_on"].to_s
          next if risk == "none"

          limit = GemDiff::RISK_ORDER.fetch(risk, 0)
          return 1 if Array(changes).any? { |g| GemDiff::RISK_ORDER.fetch(g.risk, 3) <= limit }
        end
        found = failing(result, config)
        return found.empty? ? 0 : 1 unless config["fail_on_new_only"]
        return found.any? { |f| f.in_base == false } ? 1 : 0 if result.compared
        # Nothing to compare with must not look like "nothing new".
        raise Error, "--new-only has nothing to compare with: give --base REF, or keep the report folder between runs (this run is now saved there)" if result.history.nil? || result.history.first_run?

        found.any?(&:is_new) ? 1 : 0
      end
  end
end
