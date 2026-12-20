# frozen_string_literal: true

require "json"
require "date"
require "fileutils"

module ExposureAudit
  # What changed since the last run, like a daily CVE report: findings seen for the first time, findings
  # gone since last time (fixed), and advisories published recently. Kept in <report dir>/history.json.
  class History
    FILE = "history.json"

    attr_reader :previous_run, :fixed

    def initialize(dir)
      @path = File.join(dir, FILE)
      @data = File.exist?(@path) ? (JSON.parse(File.read(@path, encoding: "UTF-8")) rescue {}) : {}
      @data["open"] ||= {}
      @data["runs"] ||= []
      @previous_run = @data["runs"].last
      @fixed = []
    end

    def first_run?
      @previous_run.nil?
    end

    # Marks each finding's first_seen and is_new; collects what was open last time and is gone now.
    def apply(findings, today: Date.today, recent_days: 30)
      seen_now = {}
      findings.each do |f|
        key = key_for(f)
        prev = @data["open"][key]
        f.first_seen = prev ? prev["first_seen"] : today.to_s
        f.is_new = !first_run? && prev.nil?
        published = (Date.parse(f.published.to_s) rescue nil)
        f.recent = published && published >= today - recent_days ? true : false
        seen_now[key] = { "first_seen" => f.first_seen, "id" => f.primary_id, "severity" => f.severity,
                          "title" => f.title.to_s[0, 160], "affects" => f.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(4),
                          "kind" => f.kind.to_s }
      end
      @fixed = @data["open"].reject { |k, _| seen_now.key?(k) }.map { |_, v| v.merge("fixed_on" => today.to_s) }
      @seen_now = seen_now
      self
    end

    def save(summary)
      FileUtils.mkdir_p(File.dirname(@path))
      @data["open"] = @seen_now || {}
      @data["fixed"] = ((@data["fixed"] || []) + @fixed).last(500)
      @data["runs"] = (@data["runs"] + [summary]).last(200)
      File.binwrite(@path, JSON.pretty_generate(@data))
    end

    private
      def key_for(f)
        f.kind == :code ? f.id : "#{f.kind}|#{f.primary_id}"
      end
  end
end
