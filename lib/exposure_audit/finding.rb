# frozen_string_literal: true

module ExposureAudit
  SEVERITY_ORDER = { "CRITICAL" => 0, "HIGH" => 1, "MODERATE" => 2, "LOW" => 3, "UNRATED" => 4 }.freeze
  EXPOSURE_ORDER = { "Yes" => 0, "Likely" => 1, "Needs review" => 2, "Unlikely" => 3 }.freeze
  # What each verdict means, in the words the report uses.
  EXPOSURE_LABEL = {
    "Yes" => "Really exposed",
    "Likely" => "Probably exposed",
    "Needs review" => "Needs review",
    "Unlikely" => "Installed only, safe"
  }.freeze
  EXPOSURE_MEANING = {
    "Yes" => "The app's own code uses the vulnerable package (or the code the advisory names) and it ships.",
    "Likely" => "The package ships with the app, but no use of the vulnerable part was found in the app's own code (it comes in underneath another package, the app's code never names it, or the part the advisory names is not called). Not proof that it is safe.",
    "Needs review" => "Cannot be told from the code: depends on how it is configured or deployed.",
    "Unlikely" => "The package is installed but only development, test or build tooling uses it: the running app is not exposed."
  }.freeze

  # One advisory the project is affected by, merged across lockfiles and scanners.
  #   kind        :package, :runtime or :code (Brakeman)
  #   affects     [{ package:, version:, ecosystem:, lockfile:, fixed_in:, origin: }]
  #   found_by    scanners that reported it: osv, bundler-audit, npm-audit, nvd, brakeman
  #   in_base     true / false when it was compared with a base ref (BaseCompare), nil when it was not
  #   exposure    { verdict:, reason:, evidence: [[path, line, text]] }
  class Finding
    ATTRS = %i[id aliases kind title summary details severity score vector published modified references
               affects found_by exposure ignored eol location confidence first_seen is_new recent kev epss in_base].freeze
    attr_accessor(*ATTRS)
    # What `details` cuts off, read for the verdict only and not written to the reports.
    attr_accessor :more

    def initialize(**kw)
      kw.each { |k, v| public_send("#{k}=", v) }
      @aliases ||= []
      @references ||= []
      @affects ||= []
      @found_by ||= []
    end

    # The id people search for: the CVE when there is one.
    def primary_id
      ([id] + Array(aliases)).find { |a| a.to_s.start_with?("CVE-") } || id
    end

    def all_ids
      ([id] + Array(aliases)).compact.uniq
    end

    def severity_rank
      SEVERITY_ORDER.fetch(severity.to_s.upcase, 4)
    end

    # Whether it is at this fail_on level or above. "low" is the lowest level, so it takes in what has no rating yet.
    def counts_at?(level)
      limit = SEVERITY_ORDER[level.to_s.upcase]
      limit ? severity_rank <= limit || limit == SEVERITY_ORDER["LOW"] : false
    end

    def exposure_rank
      EXPOSURE_ORDER.fetch(exposure && exposure[:verdict], 2)
    end

    # A malicious-package report (OSV "MAL-" ids, from the OpenSSF malicious-packages database): the package
    # itself is malware, not a package with a bug.
    def malicious?
      all_ids.any? { |i| i.to_s.start_with?("MAL-") }
    end

    def merge!(other)
      self.aliases = (all_ids + other.all_ids - [id]).uniq
      other.affects.each do |a|
        same = affects.find { |b| b.values_at(:package, :version, :lockfile) == a.values_at(:package, :version, :lockfile) }
        next affects << a unless same

        # One database may know a fix the other does not list yet.
        same[:fixed_in] = a[:fixed_in] if Array(same[:fixed_in]).empty?
        same[:npm_audit_fix] ||= true if a[:npm_audit_fix]
      end
      self.found_by = (found_by + other.found_by).uniq
      self.references = (references + other.references).uniq
      if other.severity_rank < severity_rank
        self.severity = other.severity
        self.score ||= other.score
      end
      self.summary = other.summary if summary.to_s.empty?
      self.details = other.details if details.to_s.empty?
      self.more = other.more if more.to_s.empty?
      self.published ||= other.published
      self.kev ||= other.kev
      self.epss ||= other.epss
      self
    end

    def to_h
      ATTRS.each_with_object({ primary_id: primary_id, malicious: malicious? }) { |a, h| h[a] = public_send(a) }
    end
  end
end
