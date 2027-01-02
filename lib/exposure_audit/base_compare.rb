# frozen_string_literal: true

module ExposureAudit
  # "Fail only on new findings": scans the base ref too and marks which findings it already had (Finding#in_base),
  # so a pull request answers for what it adds, not for what was open before it. An advisory published today shows
  # on both sides, so it does not fail every open pull request either.
  module BaseCompare
    module_function

    # Scans that only describe findings, or compare with a base themselves.
    NOT_NEEDED = %w[gem_diff npm_diff exploits exposure].freeze

    # findings: the ones that would fail the run or, for a comment on a pull request, all (all: true).
    # Returns { base:, new:, known:, all:, gaps: }.
    def mark(findings, root, config, base, notes, log: nil, all: false)
      return { base: base, new: 0, known: 0, all: all, gaps: [] } if findings.empty?

      log&.call("Compared with #{base}: scanning it too, for #{findings.size} finding#{findings.size == 1 ? '' : 's'}#{all ? '' : ' that would fail the run'}")
      settings = base_config(findings, config)
      result = Scanner.new(root, settings, ref: base).run
      gaps = Remediation.gaps(result, settings).map { |g| g[:scan] }
      notes << "#{gaps.join(', ')} did not run on #{base}, so findings only #{gaps.size == 1 ? 'it reports' : 'they report'} count as new." if gaps.any?
      had = {}
      result.findings.each { |f| keys(f).each { |k| had[k] = true } }
      findings.each { |f| f.in_base = keys(f).any? { |k| had[k] } }
      { base: base, new: findings.count { |f| !f.in_base }, known: findings.count(&:in_base), all: all, gaps: gaps }
    end

    # The same settings, without what the comparison does not need (Brakeman above all, unless its findings are in question).
    def base_config(findings, config)
      c = Config.new(Marshal.load(Marshal.dump(config.data)), config.path)
      NOT_NEEDED.each { |s| c.disable(s) }
      c.disable("brakeman") if findings.none? { |f| f.kind == :code }
      %w[runtimes services].each { |s| c.disable(s) } if findings.none? { |f| f.kind == :runtime }
      { "bundler_audit" => "bundler-audit", "npm_audit" => "npm-audit" }.each do |scan, name|
        c.disable(scan) if findings.none? { |f| f.found_by == [name] }
      end
      c.data["bundler_audit"]["update"] = false # just done
      c.data["brakeman"]["json_file"] = nil     # that result is for the new code
      c.data["report"]["history"] = false
      c
    end

    # An advisory on a package, whatever its version or lockfile: moving from one affected version to another, or
    # a second copy, is not a new finding.
    def keys(finding)
      return [finding.id] if finding.kind == :code

      finding.all_ids.flat_map { |id| finding.affects.map { |a| [id, a[:ecosystem].to_s, a[:package].to_s.downcase] } }.uniq
    end
  end
end
