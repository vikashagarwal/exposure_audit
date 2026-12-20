# frozen_string_literal: true

require "open3"
require "shellwords"
require "rbconfig"
require "fileutils"
require "digest"

module ExposureAudit
  # Optional scheduled runs, off by default. With `schedule.enabled: true` in .exposure_audit.yml,
  # `exposure_audit schedule install` adds one line to the current user's crontab for this project
  # (tagged so it can be found and removed again); `remove` takes it out; `status` shows it.
  # On Windows it creates Task Scheduler tasks instead (one per daily time), which run a small .cmd file.
  # Apps that schedule jobs another way (whenever, sidekiq-cron, CI) can call `rake exposure_audit:scan`.
  class Schedule
    def initialize(root, config, config_path: nil, windows: Gem.win_platform?)
      @root = File.expand_path(root)
      @config = config
      @config_path = config_path
      @windows = windows
      @tag = "# exposure_audit: #{@root}"
    end

    def install
      s = @config["schedule"]
      raise Error, "Scheduling is off. Set schedule.enabled: true in #{Config::FILE_NAME} first." unless s["enabled"]

      cron = s["cron"].to_s.strip
      raise Error, "schedule.cron must have five crontab fields, e.g. \"0 8,18 * * *\"" unless cron.split(/\s+/).size == 5

      FileUtils.mkdir_p(File.dirname(log_file))
      return install_windows(cron) if @windows

      line = "#{cron} #{command} #{@tag}"
      lines = current.reject { |l| l.include?(@tag) } + [line]
      write(lines)
      line
    end

    def remove
      return remove_windows if @windows

      before = current
      after = before.reject { |l| l.include?(@tag) }
      write(after) if after.size != before.size
      before.size - after.size
    end

    def status
      if @windows
        tasks = windows_tasks
        return tasks.empty? ? nil : "Task Scheduler: #{tasks.join(', ')} running #{windows_script}"
      end
      current.find { |l| l.include?(@tag) }
    end

    def command
      exe = File.expand_path("../../exe/exposure_audit", __dir__)
      env = "PATH=#{Shellwords.escape(ENV['PATH'].to_s)}"
      "cd #{Shellwords.escape(@root)} && #{env} #{Shellwords.escape(RbConfig.ruby)} #{Shellwords.escape(exe)} " \
        "#{scan_args.map { |a| Shellwords.escape(a) }.join(' ')} >> #{Shellwords.escape(log_file)} 2>&1"
    end

    # ---------------------------------------------------------------- Windows (Task Scheduler)

    # Task Scheduler gets daily times only: "M H[,H...] * * *" -> ["08:00", "18:00"].
    def self.daily_times(cron)
      min, hours, *rest = cron.split(/\s+/)
      ok = min.to_s =~ /\A\d{1,2}\z/ && min.to_i < 60 && hours.to_s =~ /\A\d{1,2}(,\d{1,2})*\z/ &&
           hours.split(",").all? { |h| h.to_i < 24 } && rest == %w[* * *]
      unless ok
        raise Error, "On Windows only daily times can be scheduled, like \"0 8,18 * * *\" (minute, hours, then * * *). " \
                     "For other patterns, create a task in Task Scheduler that runs `exposure_audit scan`."
      end
      hours.split(",").map { |h| format("%02d:%02d", h.to_i, min.to_i) }.uniq
    end

    # One name per project, so `install` again replaces the tasks rather than adding more.
    def task_prefix
      "exposure_audit-#{Digest::SHA256.hexdigest(@root.downcase)[0, 8]}"
    end

    def windows_script
      base = ENV["LOCALAPPDATA"] || File.join(Dir.home, "AppData", "Local")
      File.join(base, "exposure_audit", "schedule", "#{task_prefix}.cmd")
    end

    # The .cmd file a task runs (Task Scheduler limits the command itself to 261 characters).
    def windows_script_body
      args = scan_args.map do |a|
        raise Error, "schedule arguments cannot contain double quotes on Windows: #{a}" if a.include?('"')

        a == @root || a == @config_path ? win_quote(a) : (a =~ /[\s&|<>^()]/ ? "\"#{a.gsub('%', '%%')}\"" : a.gsub("%", "%%"))
      end
      exe = File.expand_path("../../exe/exposure_audit", __dir__)
      ["@echo off", "rem exposure_audit scheduled scan of #{@root}", "cd /d #{win_quote(@root)}",
       "#{win_quote(RbConfig.ruby)} #{win_quote(exe)} #{args.join(' ')} >> #{win_quote(log_file)} 2>&1", ""].join("\r\n")
    end

    def windows_create_commands(times)
      times.map do |t|
        ["schtasks", "/Create", "/F", "/SC", "DAILY", "/ST", t, "/TN", "#{task_prefix}-#{t.delete(':')}",
         "/TR", "\"#{windows_script.tr('/', '\\')}\""]
      end
    end

    private
      def scan_args
        args = ["scan", @root, "--quiet"]
        args += ["--config", @config_path] if @config_path
        args + Array(@config["schedule"]["args"]).map(&:to_s)
      end

      def log_file
        s = @config["schedule"]
        File.expand_path(s["log"].to_s.empty? ? "log/exposure_audit.log" : s["log"], @root)
      end

      def win_quote(path)
        "\"#{path.to_s.tr('/', '\\').gsub('%', '%%')}\""
      end

      def install_windows(cron)
        times = Schedule.daily_times(cron)
        remove_windows
        FileUtils.mkdir_p(File.dirname(windows_script))
        File.binwrite(windows_script, windows_script_body)
        windows_create_commands(times).each { |cmd| schtasks!(*cmd.drop(1)) }
        "Task Scheduler: #{times.map { |t| "#{task_prefix}-#{t.delete(':')}" }.join(', ')} (daily at #{times.join(', ')}) " \
          "running #{windows_script}"
      end

      def remove_windows
        tasks = windows_tasks
        tasks.each { |t| schtasks!("/Delete", "/TN", t, "/F") }
        File.delete(windows_script) if File.exist?(windows_script)
        tasks.size
      end

      def windows_tasks
        out, _err, st = Open3.capture3("schtasks", "/Query", "/FO", "CSV", "/NH")
        return [] unless st.success?

        out.b.lines.map { |l| l[/\A"\\?([^"\\]+)"/, 1] }.compact.select { |n| n.start_with?(task_prefix) }.uniq
      rescue Errno::ENOENT
        raise Error, "schtasks (Task Scheduler) is not available on this machine; run `exposure_audit scan` from your own scheduler."
      end

      def schtasks!(*args)
        _out, err, st = Open3.capture3("schtasks", *args)
        raise Error, "schtasks #{args.first} failed: #{err.b.strip[0, 200]}" unless st.success?
      end

      # ---------------------------------------------------------------- crontab

      def current
        out, _err, st = Open3.capture3("crontab", "-l")
        st.success? ? out.lines.map(&:chomp) : []
      rescue Errno::ENOENT
        raise Error, "crontab is not available on this machine (on Debian/Ubuntu: sudo apt install cron); " \
                     "or schedule with your own tool and run `exposure_audit scan`."
      end

      def write(lines)
        _out, err, st = Open3.capture3("crontab", "-", stdin_data: lines.join("\n") + "\n")
        raise Error, "crontab update failed: #{err.strip}" unless st.success?
      end
  end
end
