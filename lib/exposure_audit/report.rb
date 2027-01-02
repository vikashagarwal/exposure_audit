# frozen_string_literal: true

require "erb"
require "json"
require "fileutils"

module ExposureAudit
  # Writes the report files: index.html, report.md, report.json and (with the full list) packages.csv.
  class Report
    include ERB::Util

    # Every file a run can leave in the report folder.
    FILES = %w[index.html report.md report.json report.sarif sbom.cdx.json vex.cdx.json summary.md comment.md badge.svg packages.csv history.json].freeze

    SEV_COLOR = { "CRITICAL" => "#8E0B0B", "HIGH" => "#C0392B", "MODERATE" => "#B9770E", "LOW" => "#2874A6", "UNRATED" => "#5A6473" }.freeze
    EXP_COLOR = { "Yes" => "#C0392B", "Likely" => "#B9770E", "Needs review" => "#7D3C98", "Unlikely" => "#2874A6" }.freeze

    ORIGIN_LABEL = { vendored_js: "copied file", bundled_js: "inside a built bundle", vendored_gem: "vendored gem",
                     importmap: "import map pin", cdn: "CDN tag", asset_gem: "inside an asset gem",
                     github_action: "GitHub Actions workflow" }.freeze
    SARIF_LEVEL = { "CRITICAL" => "error", "HIGH" => "error", "MODERATE" => "warning" }.freeze
    SARIF_SCORE = { "CRITICAL" => 9.5, "HIGH" => 8.0, "MODERATE" => 5.5, "LOW" => 2.0 }.freeze

    def initialize(result, config)
      @r = result
      @config = config
      @counts = result.counts
      @vuln_by_pkg = Hash.new { |h, k| h[k] = [] }
      result.findings.each do |f|
        f.affects.each { |a| @vuln_by_pkg["#{a[:ecosystem]}|#{a[:package]}|#{a[:version]}"] << f.primary_id }
      end
    end

    def write(dir, formats)
      FileUtils.mkdir_p(dir)
      written = []
      formats.each do |fmt|
        case fmt
        when "html" then written << out(dir, "index.html", html)
        when "md" then written << out(dir, "report.md", markdown)
        when "json" then written << out(dir, "report.json", JSON.pretty_generate(json))
        when "sarif" then written << out(dir, "report.sarif", JSON.pretty_generate(sarif))
        when "cyclonedx" then written << out(dir, "sbom.cdx.json", JSON.pretty_generate(cyclonedx.sbom))
        when "summary" then written << out(dir, "summary.md", summary_markdown)
        when "comment" then written << out(dir, "comment.md", comment_markdown)
        when "badge" then written << out(dir, "badge.svg", badge_svg)
        when "vex" then written << out(dir, "vex.cdx.json", JSON.pretty_generate(cyclonedx.vex))
        end
      end
      written << out(dir, "packages.csv", csv) if full_list?
      written
    end

    # SARIF 2.1.0, for GitHub code scanning and other viewers: one result per finding and file. Ignored
    # findings are kept, marked as suppressed with the reason.
    def sarif
      rules = {}
      results = []
      @r.findings.each do |f|
        rule = f.primary_id.to_s
        rules[rule] ||= {
          id: rule, name: rule, shortDescription: { text: f.title.to_s[0, 300] },
          fullDescription: { text: (f.summary.to_s.empty? ? f.title : f.summary).to_s[0, 1000] },
          helpUri: link(f), help: { text: "#{f.title}\n#{link(f)}" },
          properties: { tags: ["security", f.kind.to_s, f.kev ? "known-exploited" : nil, f.malicious? ? "malicious" : nil].compact, "security-severity" => format("%.1f", f.score || SARIF_SCORE.fetch(f.severity.to_s.upcase, 0.0)) }
        }
        places = f.kind == :code && f.location ? [f.location.to_s] : f.affects.map { |a| a[:lockfile].to_s }.reject(&:empty?).uniq
        places = ["."] if places.empty?
        places.each do |place|
          path, line = place.split(":", 2)
          what = f.affects.select { |a| a[:lockfile].to_s == path }.map { |a| "#{a[:package]} #{a[:version]}".strip }.uniq.join(", ")
          fixed = fixed_text(f)
          text = [f.malicious? ? "MALICIOUS PACKAGE." : nil, what.empty? || f.kind == :code ? nil : "#{what}:", f.title.to_s.sub(/\.?\s*\z/, "."),
                  Exploits.label(f).empty? ? nil : "#{Exploits.label(f)}.",
                  "Exposure: #{exposure_label(f)}. #{f.exposure && f.exposure[:reason]}".strip,
                  fixed == "—" ? nil : "Fixed in: #{fixed}."].compact.join(" ")
          res = { ruleId: rule, level: SARIF_LEVEL.fetch(f.severity.to_s.upcase, "note"), message: { text: text[0, 2000] },
                  locations: [{ physicalLocation: { artifactLocation: { uri: path.to_s.sub(%r{\A\./}, "") },
                                                    region: { startLine: [line.to_i, 1].max } } }] }
          res[:suppressions] = [{ kind: "external", justification: f.ignored.to_s }] if f.ignored
          results << res
        end
      end
      { "$schema" => "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
        runs: [{ tool: { driver: { name: "exposure_audit", version: VERSION, informationUri: "https://github.com/vikashagarwal/exposure_audit",
                                   rules: rules.values } },
                 results: results }] }
    end

    # One per report, so the VEX refs point at the SBOM written in the same run.
    def cyclonedx
      @cyclonedx ||= CycloneDx.new(@r)
    end

    def plan
      @plan ||= Remediation.plan(@r)
    end

    def coverage
      @coverage ||= Remediation.coverage(@r, @config)
    end

    def gaps
      coverage.select { |c| c[:state] == :failed }
    end

    PLAN_ROWS = 25
    FIX_ROWS = 3 # files to show a fix command for, per package
    RISK_COLOR = { "high" => "var(--t-high)", "medium" => "var(--t-mod)", "low" => "var(--t-low)", "none" => "var(--t-ok)", "unknown" => "var(--review)" }.freeze

    def gem_changes
      Array(@r.gem_changes)
    end

    def npm_changes
      Array(@r.npm_changes)
    end

    # An npm update brings hundreds of packages at once, so the pages list only those with something to say.
    def npm_rows
      npm_changes.select { |c| c.error || Array(c.signals).any? }
    end

    def npm_quiet
      n = npm_changes.size - npm_rows.size
      n.zero? ? nil : "#{n}#{npm_rows.empty? ? '' : ' more'} reviewed, nothing risky found."
    end

    NPM_INTRO = "Packages added or updated in the npm, Yarn, pnpm or Bun lockfile, each compared with the version before by what npm's registry " \
                "says about them; no package is downloaded or run. A high risk is not proof of malware: look at the release before installing."

    # Gem and npm updates a person should look at: [[title, column, changes], ...].
    def risky_updates
      [["Gem updates", "Gem", gem_changes], ["npm updates", "Package", npm_changes]].map do |title, column, changes|
        [title, column, changes.select { |g| %w[high medium].include?(g.risk) }]
      end.reject { |_, _, changes| changes.empty? }
    end
    COVERAGE_LABEL = { ran: "checked", none: "nothing to check", off: "turned off", failed: "DID NOT RUN" }.freeze

    def plan_json
      plan.map do |r|
        { action: r[:action], how: r[:fixes], package: r[:package], version: r[:version], ecosystem: r[:ecosystem], where: r[:where],
          dependency_path: r[:path], severity: r[:severity], known_exploited: r[:kev] ? true : false,
          cisa_kev_added: r[:kev] && r[:kev][:added], epss: r[:epss], malicious: r[:malicious],
          exposure: r[:exposure], exposure_label: EXPOSURE_LABEL.fetch(r[:exposure], r[:exposure]),
          reason: r[:reason], advisories: r[:advisories], evidence: r[:evidence] }
      end
    end

    # One finding: a link to it. Several: Findings filtered to them.
    def banner_href(list, filter)
      return %(href="#f-#{h list.first.primary_id}") if list.size == 1

      %(href="#findings" onclick="return showFiltered('#{filter}')")
    end

    def exploit_text(r)
      parts = []
      parts << "KNOWN EXPLOITED" if r[:kev]
      parts << "EPSS #{format('%.1f', r[:epss].to_f * 100)}%" if r[:epss]
      parts.empty? ? "—" : parts.join(" · ")
    end

    def full_list?
      @config["report"]["full_package_list"] ? true : false
    end

    def json
      {
        tool: "exposure_audit #{VERSION}", project: @r.project, source: @r.source_label,
        started_at: @r.started_at.iso8601, finished_at: @r.finished_at.iso8601, config: @r.config_path,
        scans: @r.scans, coverage: coverage, counts: @counts, fix_first: plan_json, gem_updates: gem_changes.map(&:to_h),
        npm_updates: npm_changes.map(&:to_h), runtimes: @r.runtimes, notes: @r.notes,
        manifests: @r.manifests.map(&:to_h),
        compared_with_base: @r.compared,
        whats_new: whats_new_h,
        findings: @r.findings.map { |f| f.to_h.merge(exposure_label: exposure_label(f), links: links_for(f).map { |u, l| { url: u, label: l } }) },
        packages: full_list? ? package_rows : nil
      }
    end

    def whats_new_h
      { first_run: @r.history.nil? || @r.history.first_run?,
        previous_run: @r.history&.previous_run,
        new_since_last_run: @r.findings.select(&:is_new).map(&:primary_id),
        recently_published: @r.findings.select(&:recent).map(&:primary_id),
        fixed_since_last_run: @r.history ? @r.history.fixed : [] }
    end

    def package_rows
      @package_rows ||= @r.packages.uniq { |p| [p.key, p.lockfile] }.sort_by { |p| [p.lockfile.to_s, p.name.downcase] }.map do |p|
        ids = @vuln_by_pkg["#{p.ecosystem}|#{p.name}|#{p.version}"].uniq
        { name: p.name, version: p.version, ecosystem: p.ecosystem, source: p.lockfile,
          dependency: ORIGIN_LABEL.fetch(p.origin, p.direct ? "direct" : "transitive"),
          scope: p.dev == true ? "dev/test" : (p.dev == false ? "runtime" : "unknown"),
          status: ids.empty? ? "no known advisories" : "vulnerable", advisories: ids, note: p.note }
      end
    end

    def fixed_text(finding)
      text = finding.affects.flat_map { |a| Array(a[:fixed_in]) }.uniq.first(3).join(", ")
      text.empty? ? "—" : text
    end

    # Written by hand: the csv library is a separate gem from Ruby 3.4 on, which an app's bundle may not include.
    def csv
      rows = [%w[package version ecosystem source dependency scope status advisories]]
      package_rows.each { |r| rows << [r[:name], r[:version], r[:ecosystem], r[:source], r[:dependency], r[:scope], r[:status], r[:advisories].join(" ")] }
      rows.map { |row| row.map { |v| csv_cell(v) }.join(",") + "\n" }.join
    end

    def csv_cell(value)
      s = value.to_s
      s =~ /[",\r\n]/ ? "\"#{s.gsub('"', '""')}\"" : s
    end

    # ------------------------------------------------------------------ Markdown

    def markdown
      c = @counts
      md = +"# Exposure audit — #{File.basename(@r.project)}\n\n"
      md << "Checked #{@r.source_label} on #{@r.finished_at.strftime('%d %b %Y %H:%M')} with exposure_audit #{VERSION}.\n\n"
      md << "| Open findings | Critical | High | Moderate | Low | Unrated | Really exposed (Yes) | Likely | Packages checked | Ignored |\n"
      md << "|---|---|---|---|---|---|---|---|---|---|\n"
      s = c[:by_severity]
      md << "| #{c[:total]} | #{s['CRITICAL']} | #{s['HIGH']} | #{s['MODERATE']} | #{s['LOW']} | #{s['UNRATED']} | #{c[:by_exposure]['Yes']} | #{c[:by_exposure]['Likely']} | #{c[:packages]} | #{c[:ignored]} |\n\n"
      md << "**Malicious packages: #{c[:malicious]}** — remove them and treat the machines that installed them as compromised.\n\n" if c[:malicious].positive?
      md << "**Known exploited (CISA KEV): #{c[:known_exploited]}** — attackers are using these now: fix them first.\n\n" if c[:known_exploited].positive?
      unless gaps.empty?
        md << "**Not checked: #{gaps.map { |g| "#{g[:scan]} (#{g[:detail]})" }.join(', ')}.** No findings from these does not mean nothing is there.\n\n"
      end
      unless gem_changes.empty?
        md << "## Gem updates to review\n\nGems added or updated in the lockfile (or just added to the Gemfile), compared with the version before; a new gem's name, age and downloads are checked too. The .gem files are read as data, nothing is run. A high risk is not proof of malware: read the diff before installing.\n\n"
        md << "| Risk | Gem | From | To | Published | What changed |\n|---|---|---|---|---|---|\n"
        gem_changes.each { |g| md << update_row(g) }
        md << "\n"
        name_hint = GemNames.hint(gem_changes)
        md << "#{name_hint}\n\n" if name_hint
      end
      unless npm_changes.empty?
        md << "## npm updates to review\n\n#{NPM_INTRO}\n\n"
        unless npm_rows.empty?
          md << "| Risk | Package | From | To | Published | What changed |\n|---|---|---|---|---|---|\n"
          npm_rows.each { |c| md << update_row(c) }
          md << "\n"
        end
        md << [npm_quiet, NpmDiff.hint(npm_changes)].compact.map { |t| "#{t}\n\n" }.join
      end
      unless plan.empty?
        md << "## Fix first\n\nOne row per vulnerable package, in the order to fix them. Severity, exploit activity and exposure are separate signals. Packages that are only installed for development, test or build are left out.\n\n"
        md << "| # | Action | Package | Where, and how it is pulled in | Severity | Exploited | Is the app exposed? | Advisories | Evidence |\n|---|---|---|---|---|---|---|---|---|\n"
        plan.first(PLAN_ROWS).each_with_index do |r, i|
          how = r[:fixes].first(FIX_ROWS).map { |x| "<br>#{x[:command] ? "`#{md_cell(x[:command])}`" : ''}#{x[:command] && x[:note] ? ' ' : ''}#{md_cell(x[:note])}" }.join
          md << "| #{i + 1} | #{md_cell(r[:action])}#{how} | #{md_cell("#{r[:package]} #{r[:version]}")}#{r[:malicious] ? ' **MALICIOUS**' : ''} | #{md_cell([r[:where].first(2).join(', '), r[:path]].compact.join(' — '))} | #{r[:severity]} | #{exploit_text(r)} | #{EXPOSURE_LABEL.fetch(r[:exposure], r[:exposure])} | #{r[:advisories].first(6).join(', ')}#{r[:advisories].size > 6 ? ", +#{r[:advisories].size - 6}" : ''} | #{md_cell(r[:evidence].join(', '))} |\n"
        end
        md << "\n#{plan.size - PLAN_ROWS} more in the findings below.\n" if plan.size > PLAN_ROWS
        md << "\n"
      end
      md << "## What was checked\n\n| Scan | Status | Detail |\n|---|---|---|\n"
      coverage.each { |c| md << "| #{c[:scan]} | #{c[:state] == :failed ? '**DID NOT RUN**' : COVERAGE_LABEL[c[:state]]} | #{md_cell([c[:detail], c[:note]].compact.join(' — '))} |\n" }
      md << "\n"
      unless @r.runtimes.empty?
        md << "## Runtimes, services and base images\n\n| Runtime | Version | Pinned in | Support | CVEs |\n|---|---|---|---|---|\n"
        @r.runtimes.each { |rt| md << "| #{rt[:label] || rt[:runtime]} | #{rt[:version]} | #{rt[:where].join(', ')} | #{eol_text(rt)} | #{rt[:exact] ? cve_count(rt) : { 'base OS image' => 'not checked (OS image)', 'framework' => 'see Findings' }.fetch(rt[:kind], 'not checked (line only)')} |\n" }
        md << "\n"
      end
      md << "## What's new\n\n"
      md << "#{compared_text}\n\n" if @r.compared
      w = whats_new_h
      if w[:first_run]
        md << "First run: everything below is open today. The next run lists what is new and what was fixed since this one.\n\n"
      else
        md << "Since the last run (#{w[:previous_run] && w[:previous_run]['finished_at']}): #{w[:new_since_last_run].size} new, #{w[:fixed_since_last_run].size} fixed.\n\n"
        @r.findings.select(&:is_new).each { |f| md << "- **New:** [#{f.primary_id}](#{link(f)}) #{f.severity} — #{md_cell(f.title.to_s[0, 120])} — **#{exposure_label(f)}**\n" }
        w[:fixed_since_last_run].each { |x| md << "- **Fixed:** ~~#{x['id']}~~ #{x['severity']} — #{md_cell(x['affects'].join(', '))}\n" }
        md << "\n"
      end
      recent = @r.findings.select(&:recent)
      unless recent.empty?
        md << "Published in the last #{@config['report']['recent_days']} days and open here:\n\n"
        recent.each { |f| md << "- [#{f.primary_id}](#{link(f)}) #{f.severity} (published #{f.published}) — **#{exposure_label(f)}**\n" }
        md << "\n"
      end
      md << "## Findings\n\n"
      md << EXPOSURE_LABEL.map { |k, v| "**#{v}**: #{EXPOSURE_MEANING[k]}" }.join("  \n") + "\n\n"
      if @r.findings.empty?
        md << "No known vulnerabilities found.\n\n"
      else
        md << "| ID | Severity | Affects | Fixed in | Is the app exposed? | Found by | Links |\n|---|---|---|---|---|---|---|\n"
        @r.findings.each do |f|
          aff = f.affects.map { |a| "#{a[:package]} #{a[:version]} (#{a[:lockfile]})" }.uniq.first(4).join("<br>")
          fixed = f.affects.flat_map { |a| Array(a[:fixed_in]) }.uniq.first(3).join(", ")
          verdict = f.ignored ? "ignored: #{f.ignored}" : "**#{exposure_label(f)}** — #{f.exposure[:reason]}"
          links = links_for(f).map { |u, l| "[#{md_cell(l)}](#{u})" }.join("<br>")
          tags = [f.malicious? ? "**MALICIOUS**" : nil, f.kev ? "**KNOWN EXPLOITED**" : nil, f.epss ? "EPSS #{format('%.1f', f.epss[:score] * 100)}%" : nil,
                  f.is_new ? "**NEW**" : nil, f.in_base == false ? "**NOT IN #{@r.compared[:base]}**" : nil, f.recent ? "published #{f.published}" : nil].compact.join(" ")
          md << "| [#{f.primary_id}](#{link(f)}) #{tags} | #{f.severity}#{f.score ? " #{f.score}" : ''} | #{md_cell(aff)} | #{md_cell(fixed.empty? ? '—' : fixed)} | #{md_cell(verdict)} | #{f.found_by.join(', ')} | #{links} |\n"
        end
        md << "\n"
      end
      unless @r.notes.empty?
        md << "## Notes\n\n" + @r.notes.map { |n| "- #{n}\n" }.join + "\n"
      end
      if full_list?
        md << "## All packages (#{package_rows.size})\n\n| Package | Version | Ecosystem | Source | Dependency | Scope | Status |\n|---|---|---|---|---|---|---|\n"
        package_rows.each { |p| md << "| #{md_cell(p[:name])} | #{md_cell(p[:version])} | #{p[:ecosystem]} | #{md_cell(p[:source])} | #{p[:dependency]} | #{p[:scope]} | #{p[:status] == 'vulnerable' ? "**vulnerable** (#{p[:advisories].join(', ')})" : p[:status]} |\n" }
      end
      md
    end

    def update_row(g)
      what = g.signals.map { |x| "#{x[:level]}: #{x[:text]}#{x[:where].empty? ? '' : " (#{x[:where].join(', ')})"}" }
      what << "could not be reviewed: #{g.error}" if g.error
      what = what.empty? ? "nothing risky found" : what.join("<br>")
      "| #{g.risk == 'high' ? '**HIGH**' : g.risk} | #{md_cell(g.name)} | #{g.from_text} | #{g.to || '—'} | #{g.published || '—'} | #{md_cell(what)} |\n"
    end

    SUMMARY_ROWS = 10

    # One short page for a CI job summary or a pull request comment: the counts, what is new, what to fix first.
    def summary_markdown
      c = @counts
      s = c[:by_severity]
      e = c[:by_exposure]
      md = +"## Exposure audit\n\n"
      md << "**#{e['Yes']} really exposed** · #{e['Likely']} probably exposed · #{e['Needs review']} to review · #{e['Unlikely']} installed only, safe\n\n"
      md << "#{c[:total]} open findings: #{s['CRITICAL']} critical, #{s['HIGH']} high, #{s['MODERATE']} moderate, #{s['LOW']} low#{", #{s['UNRATED']} unrated" if s['UNRATED'].positive?}#{c[:ignored].positive? ? " (#{c[:ignored]} ignored)" : ''}. " \
            "#{c[:packages]} packages checked.\n\n"
      md << "🔴 **#{c[:malicious]} malicious package#{c[:malicious] == 1 ? '' : 's'}:** remove, and rotate the secrets of every machine that installed it.\n\n" if c[:malicious].positive?
      md << "🔴 **#{c[:known_exploited]} known exploited** (CISA KEV): fix first.\n\n" if c[:known_exploited].positive?
      md << "#{compared_text}\n\n" if @r.compared
      eol = Remediation.end_of_life(@r)
      md << "🟠 #{md_cell(eol)}\n\n" if eol
      md << "🟠 **Not checked:** #{md_cell(gaps.map { |g| "#{g[:scan]} (#{g[:detail]})" }.join(', '))}\n\n" unless gaps.empty?
      fresh = @r.findings.select { |f| !f.ignored && f.in_base == false }
      unless fresh.empty?
        md << "### New in this change\n\n| Finding | Severity | Affects | Is the app exposed? |\n|---|---|---|---|\n"
        fresh.first(SUMMARY_ROWS).each do |f|
          md << "| [#{f.primary_id}](#{link(f)}) #{md_cell(f.title.to_s[0, 100])} | #{f.severity} | #{md_cell(f.kind == :code ? f.location.to_s : f.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(3).join(', '))} | #{exposure_label(f)} |\n"
        end
        md << "\n#{fresh.size - SUMMARY_ROWS} more in the report.\n" if fresh.size > SUMMARY_ROWS
        md << "\n"
      end
      risky_updates.each do |title, column, risky|
        md << "### #{title} to check before installing\n\n| Risk | #{column} | Why |\n|---|---|---|\n"
        risky.first(SUMMARY_ROWS).each do |g|
          md << "| #{g.risk == 'high' ? '**HIGH**' : g.risk} | #{md_cell([g.name, g.from, g.from && g.to ? '→' : nil, g.to].compact.join(' '))} | #{md_cell(g.signals.first(2).map { |x| x[:text] }.join('; '))} |\n"
        end
        md << "\n"
      end
      unless plan.empty?
        md << "### Fix first\n\n| Package | Do this | Severity | Is the app exposed? |\n|---|---|---|---|\n"
        plan.first(SUMMARY_ROWS).each do |r|
          how = r[:fixes].first
          how = how && (how[:command] ? "<br>`#{md_cell(how[:command])}`" : "<br>#{md_cell(how[:note])}")
          md << "| #{md_cell("#{r[:package]} #{r[:version]}")}#{r[:kev] ? ' **KNOWN EXPLOITED**' : ''} | #{md_cell(r[:action])}#{how} | #{r[:severity]} | #{EXPOSURE_LABEL.fetch(r[:exposure], r[:exposure])} |\n"
        end
        md << "\n#{plan.size - SUMMARY_ROWS} more in the report.\n" if plan.size > SUMMARY_ROWS
        md << "\n"
      end
      md << "#{FOOTER}\n"
    end

    HOME = "https://github.com/vikashagarwal/exposure_audit"
    FOOTER = "Checked by [exposure_audit #{VERSION}](#{HOME})"
    COMMENT_ROWS = 10

    # What a pull request adds, for a comment on it: shorter than the summary, and it pings nobody.
    def comment_markdown
      fresh = @r.findings.select { |f| !f.ignored && f.in_base == false }
      md = +"### Exposure audit: #{comment_title(fresh)}\n\n"
      unless fresh.empty?
        # One row per package (an old version brings dozens at once), or per place in the code; they are sorted, worst first.
        rows = fresh.group_by { |f| f.kind == :code ? f.id : f.affects.first.values_at(:package, :version) }.values
        md << "| New in | Findings | Is the app exposed? | Fix |\n|---|---|---|---|\n"
        rows.first(COMMENT_ROWS).each do |list|
          f = list.first
          where = f.kind == :code ? f.location : "#{f.affects.first[:package]} #{f.affects.first[:version]}"
          exposed = exposure_label(f)
          exposed = "**#{exposed}**" if exposed == EXPOSURE_LABEL["Yes"]
          marks = "#{' **MALICIOUS**' if list.any?(&:malicious?)}#{' **KNOWN EXPLOITED**' if list.any?(&:kev)}"
          count = SEVERITY_ORDER.keys.map { |s| [list.count { |x| x.severity == s }, s.downcase] }.reject { |n, _| n.zero? }.map { |n, s| "#{n} #{s}" }.join(", ")
          md << "| #{code(where)} | #{count}#{marks}<br>#{'First: ' if list.size > 1}[#{f.primary_id}](#{link(f)}) #{quiet(f.title.to_s[0, 100])} | #{exposed} | #{comment_fix(f)} |\n"
        end
        md << "\n#{rows.size - COMMENT_ROWS} more in the full results.\n" if rows.size > COMMENT_ROWS
        md << "\n"
      end
      risky_updates.each do |title, column, risky|
        md << "**#{title} to check before installing**\n\n| Risk | #{column} | Why |\n|---|---|---|\n"
        risky.first(COMMENT_ROWS).each do |g|
          md << "| #{g.risk == 'high' ? '**HIGH**' : g.risk} | #{code([g.name, g.from, g.from && g.to ? '→' : nil, g.to].compact.join(' '))} | #{quiet(g.signals.first(2).map { |x| x[:text] }.join('; '))} |\n"
        end
        md << "\n#{risky.size - COMMENT_ROWS} more in the full results.\n" if risky.size > COMMENT_ROWS
        md << "\n"
      end
      missing = Array((@r.compared || {})[:gaps])
      md << "#{missing.join(', ')} did not run on #{@r.compared[:base]}, so what only #{missing.size == 1 ? 'it finds' : 'they find'} counts as new here.\n\n" unless missing.empty?
      md << "Not checked: #{quiet(gaps.map { |g| g[:scan] }.join(', '))}.\n\n" unless gaps.empty?
      md << "The whole app: **#{@counts[:by_exposure]['Yes']} really exposed**, #{@counts[:total]} open findings. #{FOOTER}.\n"
    end

    # For a README: the number of findings in code the app really uses.
    def badge_svg
      n = @counts[:by_exposure]["Yes"]
      partly = gaps.any?
      label = "exposure audit"
      value = "#{n} really exposed#{partly ? ' (partly checked)' : ''}"
      color = n.positive? || @counts[:malicious].positive? ? "#C0392B" : (partly ? "#9A6700" : "#2E7D32")
      left, right = [label, value].map { |t| (t.size * 6.3).round + 12 }
      text = lambda do |t, x, width|
        %(<text x="#{x}" y="14" textLength="#{width - 12}" lengthAdjust="spacingAndGlyphs">#{h t}</text>)
      end
      <<~SVG
        <svg xmlns="http://www.w3.org/2000/svg" width="#{left + right}" height="20" role="img" aria-label="#{h label}: #{h value}">
          <title>#{h label}: #{h value}</title>
          <clipPath id="r"><rect width="#{left + right}" height="20" rx="3"/></clipPath>
          <g clip-path="url(#r)"><rect width="#{left}" height="20" fill="#444"/><rect x="#{left}" width="#{right}" height="20" fill="#{color}"/></g>
          <g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">#{text.call(label, left / 2.0, left)}#{text.call(value, left + right / 2.0, right)}</g>
        </svg>
      SVG
    end

    # ------------------------------------------------------------------ HTML

    def html
      Compat.erb(TEMPLATE).result(binding)
    end

    private
      def out(dir, name, content)
        path = File.join(dir, name)
        File.binwrite(path, content)
        path
      end

      def comment_title(fresh)
        return "#{@counts[:by_exposure]['Yes']} really exposed, #{@counts[:total]} open findings" unless @r.compared || risky_updates.any?

        parts = []
        parts << "#{fresh.size} new finding#{fresh.size == 1 ? '' : 's'}" if fresh.any?
        risky_updates.each { |title, _, risky| parts << "#{risky.size} #{title.sub(/s\z/, '').sub('Gem', 'gem')}#{risky.size == 1 ? '' : 's'} to check" }
        parts.empty? ? "nothing new in this change" : parts.join(", ")
      end

      # The Fix first row of the finding's package; a development-only package has none there.
      def comment_fix(f)
        return "" if f.kind == :code

        row = plan.find { |r| f.affects.any? { |a| a[:package] == r[:package] && a[:version] == r[:version] } }
        return fixed_text(f) == "—" ? "no fixed version yet" : "fixed in #{quiet(fixed_text(f))}" unless row

        how = row[:fixes].first
        "#{quiet(row[:action])}#{how && how[:command] ? "<br>#{code(how[:command])}" : ''}"
      end

      # Text from an advisory, a file or a package, inside a comment: no HTML, and "@name" must not notify anyone.
      def quiet(text)
        md_cell(text).gsub("<", "&lt;").gsub(/@(?=\w)/, "@<!-- -->")
      end

      def code(text)
        "`#{md_cell(text.to_s.delete('`'))}`"
      end

      def md_cell(text)
        text.to_s.gsub("|", "\\|").tr("\r\n", " ")
      end

      def link(f)
        id = f.primary_id.to_s
        return f.references.first.to_s if f.kind == :code
        return "https://nvd.nist.gov/vuln/detail/#{id}" if id.start_with?("CVE-")
        return "https://github.com/advisories/#{id}" if id.start_with?("GHSA-")

        "https://osv.dev/vulnerability/#{id}"
      end

      # Every public link for an advisory: NVD, GitHub advisory, OSV, then the advisory's own references.
      def links_for(f)
        return f.references.map { |u| [u, "Brakeman: #{File.basename(u.to_s)}"] } if f.kind == :code

        out = []
        f.all_ids.each do |id|
          out << ["https://nvd.nist.gov/vuln/detail/#{id}", "NVD #{id}"] if id.start_with?("CVE-")
          out << ["https://github.com/advisories/#{id}", "GitHub advisory #{id}"] if id.start_with?("GHSA-")
        end
        out << ["https://osv.dev/vulnerability/#{f.id}", "OSV #{f.id}"] unless f.kind == :runtime
        f.references.each do |u|
          next if u.to_s.empty? || out.any? { |x, _| x == u } || u.include?("nvd.nist.gov/vuln/detail") || u.include?("github.com/advisories/GHSA")

          host = u.sub(%r{\Ahttps?://}, "").split("/").first.to_s.sub(/\Awww\./, "")
          label = if u.include?("/commit/") then "fix commit (#{host})"
          elsif u =~ %r{/pull/\d+} then "fix pull request (#{host})"
          elsif u =~ %r{/issues/\d+} then "issue (#{host})"
          elsif u =~ %r{/releases?/} then "release notes (#{host})"
          else host
          end
          out << [u, label]
        end
        out.uniq { |u, _| u }.first(8)
      end

      def exposure_label(f)
        EXPOSURE_LABEL.fetch(f.exposure ? f.exposure[:verdict] : "Needs review", "Needs review")
      end

      def added_text(added)
        failing = added.count { |f| f.counts_at?(@config.fail_on) }
        return "This change adds #{added.size == 1 ? 'it' : 'them'}." if failing.zero?

        "#{failing == added.size ? (added.size == 1 ? 'It' : 'They') : failing} fail#{failing == 1 ? 's' : ''} the run (#{@config.fail_on} severity or above)."
      end

      def compared_text
        c = @r.compared
        return "Compared with #{c[:base]}, at #{@config.fail_on} severity or above: #{c[:new]} new, #{c[:known]} already there. Only new ones fail the run." unless c[:all]

        "Compared with #{c[:base]}: #{c[:new]} new, #{c[:known]} already there.#{" Only new ones at #{@config.fail_on} severity or above fail the run." if @config['fail_on_new_only']}"
      end

      # An ended line is no longer listed in new advisories, so its count must not read as "all clear".
      def cve_count(rt)
        "#{rt[:cves]}#{rt[:eol] && rt[:eol][:ended] ? ' listed; new ones no longer say whether this ended line is affected' : ''}"
      end

      def eol_text(rt)
        e = rt[:eol] || {}
        return "unknown" unless e[:known]
        return "END OF LIFE (#{e[:eol]}), latest #{e[:latest]}" if e[:ended]

        "supported until #{e[:eol]}#{Remediation.ends_soon?(e) ? " (#{e[:days_left]} day#{e[:days_left] == 1 ? '' : 's'} left)" : ''}#{e[:behind] ? ", latest patch #{e[:latest]}" : ''}"
      end

      def sev(f)
        "<span class='sev' style='background:#{SEV_COLOR.fetch(f.severity.to_s, '#5A6473')}'>#{h(f.severity)}</span>#{f.score ? " <small>#{h(f.score)}</small>" : ''}"
      end

      def verdict(f)
        v = f.exposure ? f.exposure[:verdict] : "Needs review"
        "<strong style='color:#{EXP_COLOR.fetch(v, '#333')}'>#{h(EXPOSURE_LABEL.fetch(v, v))}</strong>"
      end

      TEMPLATE = <<~'HTML'
      <!DOCTYPE html>
      <html lang="en" data-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Exposure audit — <%= h File.basename(@r.project) %></title>
      <style>
        :root { --ink:#18202B; --muted:#5A6473; --line:#E1E5EB; --bg:#F4F6F9; --panel:#fff; --head:#EEF1F5; --soft:#FAFBFC; --link:#1F5FBF;
                --crit:#8E0B0B; --high:#C0392B; --mod:#B9770E; --low:#2874A6; --unr:#5A6473; --ok:#1E8449; --review:#7D3C98; }
        :root[data-theme="dark"] { --ink:#E6EAF0; --muted:#9AA4B2; --line:#2C3542; --bg:#11161D; --panel:#181F28; --head:#1E2631; --soft:#1B232D; --link:#7FB0FF; color-scheme: dark; }
        .theme { float: right; display: flex; border: 1px solid #3A4554; border-radius: 16px; overflow: hidden; margin-top: 2px; }
        .theme button { background: transparent; color: #B8C1CE; border: 0; padding: 3px 10px; font-size: 12px; cursor: pointer; }
        .theme button.on { background: #fff; color: #18202B; }
        * { box-sizing: border-box; }
        html { scroll-behavior: smooth; scroll-padding-top: 56px; }
        body { font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: var(--ink); margin: 0; background: var(--bg); }
        a { color: var(--link); text-decoration: none; } a:hover { text-decoration: underline; }
        header.top { background: #18202B; color: #fff; padding: 22px 0 18px; }
        header.top .wrap, main, nav .wrap { max-width: 1280px; margin: 0 auto; padding-left: 24px; padding-right: 24px; }
        header.top h1 { font-size: 22px; margin: 0 0 4px; } header.top .meta { color: #B8C1CE; font-size: 13px; }
        .banner { margin-top: 14px; border-radius: 8px; padding: 10px 14px; font-weight: 600; display: flex; gap: 10px; align-items: center; }
        .banner.red { background: #5C1010; } .banner.amber { background: #5A4310; } .banner.green { background: #14432A; }
        .banner small { font-weight: 400; color: #E3E7EC; }
        .banner a.banner-link { color: inherit; text-decoration: underline; text-underline-offset: 3px; cursor: pointer; }
        tbody.f:target td, tbody.f.flash td { background: var(--flash, #FFF4CC); transition: background 1.5s; }
        :root { --t-crit:#8E0B0B; --t-high:#C0392B; --t-mod:#B9770E; --t-low:#2874A6; --t-ok:#1E8449; }
        :root[data-theme="dark"] { --flash: #4A3F12; --t-crit:#FF7B72; --t-high:#FF7B72; --t-mod:#E3B341; --t-low:#79C0FF; --t-ok:#56D364; }
        nav { position: sticky; top: 0; z-index: 5; background: var(--panel); border-bottom: 1px solid var(--line); }
        nav .wrap { display: flex; gap: 4px; overflow-x: auto; padding-top: 6px; padding-bottom: 6px; }
        nav a { color: var(--muted); padding: 5px 10px; border-radius: 6px; font-size: 13px; white-space: nowrap; }
        nav a:hover { background: var(--head); color: var(--ink); text-decoration: none; }
        main { padding-top: 20px; padding-bottom: 60px; }
        h2 { font-size: 18px; margin: 34px 0 10px; } h2 .count { color: var(--muted); font-weight: 400; }
        .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
        .card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; }
        .card.zero .v { color: var(--muted) !important; opacity: .7; }
        .card .k { font-size: 11px; letter-spacing: .06em; color: var(--muted); text-transform: uppercase; }
        .card .v { font-size: 28px; font-weight: 700; } .card .s { font-size: 12px; color: var(--muted); }
        .card.wide { grid-column: span 2; }
        .bar { display: flex; height: 8px; border-radius: 4px; overflow: hidden; margin: 6px 0 4px; background: var(--head); }
        .bar span { display: block; height: 100%; }
        table { width: 100%; border-collapse: separate; border-spacing: 0; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
        th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }
        th { background: var(--head); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); white-space: nowrap; }
        tbody.f tr:first-child td:first-child { border-left: 4px solid var(--unr); }
        tbody.f.s-CRITICAL tr:first-child td:first-child { border-left-color: var(--crit); }
        tbody.f.s-HIGH tr:first-child td:first-child { border-left-color: var(--high); }
        tbody.f.s-MODERATE tr:first-child td:first-child { border-left-color: var(--mod); }
        tbody.f.s-LOW tr:first-child td:first-child { border-left-color: var(--low); }
        tbody.f:hover td { background: var(--soft); }
        tr.detail td { background: var(--soft); font-size: 13px; padding-top: 6px; padding-left: 14px; }
        tr.detail .why { margin: 4px 0; } tr.detail .ev { margin: 2px 0 2px 12px; }
        .ignored td { opacity: .55; }
        .sev { color: #fff; border-radius: 4px; padding: 1px 6px; font-size: 11px; font-weight: 700; white-space: nowrap; }
        .small { font-size: 11px; }
        .nowrap { white-space: nowrap; }
        .scroll-x { overflow-x: auto; } table.plan td { vertical-align: top; } table.plan .act { min-width: 210px; max-width: 300px; } code.cmd { display: block; margin-top: 4px; padding: 3px 6px; border-radius: 4px; background: var(--head); overflow-wrap: anywhere; user-select: all; } table.plan .where { min-width: 150px; max-width: 215px; overflow-wrap: anywhere; } table.plan .exp { min-width: 190px; max-width: 260px; overflow-wrap: anywhere; }
        code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
        .muted { color: var(--muted); }
        .chip { display: inline-block; border: 1px solid var(--line); border-radius: 10px; padding: 0 7px; font-size: 11px; margin: 2px 3px 0 0; background: var(--panel); white-space: nowrap; }
        .chip.red { background: var(--crit); border-color: var(--crit); color: #fff; font-weight: 700; }
        .chip.new { background: #FDEDEC; border-color: #F5B7B1; color: #922B21; font-weight: 700; }
        .chip.fixed { background: #E9F7EF; border-color: #A9DFBF; color: #1D6B3F; font-weight: 700; }
        .legend { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 6px 18px; font-size: 13px; color: var(--muted); margin: 0 0 10px; }
        .toolbar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 8px 0 10px; }
        .toolbar input { padding: 6px 10px; border: 1px solid var(--line); border-radius: 6px; width: 280px; background: var(--panel); color: var(--ink); }
        .toolbar button { border: 1px solid var(--line); background: var(--panel); color: var(--ink); border-radius: 14px; padding: 3px 11px; font-size: 12px; cursor: pointer; }
        .toolbar button.on { background: var(--ink); color: var(--panel); border-color: var(--ink); }
        .toolbar .shown { margin-left: auto; color: var(--muted); font-size: 12px; }
        .ok { color: var(--ok); font-weight: 600; } .bad { color: var(--high); font-weight: 600; }
        .empty { background: var(--panel); border: 1px dashed var(--line); border-radius: 8px; padding: 18px; text-align: center; }
        .top-link { position: fixed; right: 18px; bottom: 18px; background: var(--ink); color: var(--panel); border-radius: 18px; padding: 6px 12px; font-size: 12px; opacity: .8; }
        @media print { nav, .toolbar, .top-link, .theme { display: none; } body { background: #fff; } tbody.f { break-inside: avoid; } }
        @media screen and (max-width: 1000px) { main table { display: block; overflow-x: auto; } }
        @media (max-width: 700px) { .card.wide { grid-column: auto; } .toolbar input { width: 100%; } }
      </style>
      <script>
        (function () { var t = null; try { t = localStorage.getItem("exposure_audit_theme"); } catch (e) {} document.documentElement.setAttribute("data-theme", t === "dark" ? "dark" : "light"); })();
      </script></head><body>
      <% c = @counts; s = c[:by_severity]; pkg = @r.findings.reject { |f| f.kind == :code }; code = @r.findings.select { |f| f.kind == :code } -%>
      <header class="top"><div class="wrap">
        <div class="theme" role="group" aria-label="Theme"><button data-theme="light">Light</button><button data-theme="dark">Dark</button></div>
        <h1>Exposure audit — <%= h File.basename(@r.project) %></h1>
        <div class="meta">Checked <%= h @r.source_label %> · <%= h @r.finished_at.strftime("%d %b %Y %H:%M") %> · took <%= (@r.finished_at - @r.started_at).round %> s · exposure_audit <%= h VERSION %><%= @r.config_path ? " · config #{h @r.config_path}" : " · default settings" %></div>
        <% added = @r.compared ? @r.findings.select { |f| !f.ignored && f.in_base == false } : []; added_pkg = added.reject { |f| f.kind == :code } -%>
        <% unless added.empty? -%>
          <div class="banner red"><a class="banner-link" <%= added_pkg.empty? ? %(href="#code") : banner_href(added_pkg, "added") %>>⚠ <%= added.size %> new finding<%= added.size == 1 ? "" : "s" %> since <%= h @r.compared[:base] %><%= added.size == 1 ? ": #{h added.first.primary_id}" : "" %> →</a> <small><%= h added_text(added) %></small></div>
        <% end -%>
        <% if c[:malicious].positive? -%>
          <% bad = pkg.select { |f| !f.ignored && f.malicious? } -%>
          <div class="banner red"><a class="banner-link" <%= banner_href(bad, "mal") %>>⚠ <%= c[:malicious] %> malicious package<%= c[:malicious] == 1 ? "" : "s" %> installed<%= bad.size == 1 ? ": #{h bad.first.affects.first[:package]} #{h bad.first.affects.first[:version]}" : "" %> →</a> <small>Remove <%= c[:malicious] == 1 ? "it" : "them" %>, then rotate the secrets of every machine that installed <%= c[:malicious] == 1 ? "it" : "them" %>.</small></div>
        <% elsif c[:known_exploited].positive? -%>
          <% kev = @r.findings.select { |f| !f.ignored && f.kev } -%>
          <div class="banner red"><a class="banner-link" <%= banner_href(kev, "kev") %>>⚠ <%= c[:known_exploited] %> finding<%= c[:known_exploited] == 1 ? " is" : "s are" %> on CISA's Known Exploited list<%= kev.size == 1 ? ": #{h kev.first.primary_id} (#{h kev.first.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(2).join(', ')})" : "" %> →</a> <small>Attackers are using <%= c[:known_exploited] == 1 ? "it" : "them" %> now: fix <%= c[:known_exploited] == 1 ? "it" : "these" %> first.</small></div>
        <% elsif c[:by_exposure]["Yes"].positive? -%>
          <% yes = pkg.select { |f| !f.ignored && f.exposure && f.exposure[:verdict] == "Yes" } -%>
          <div class="banner amber"><a class="banner-link" <%= banner_href(yes, "v:Yes") %>><%= c[:by_exposure]["Yes"] %> finding<%= c[:by_exposure]["Yes"] == 1 ? " is" : "s are" %> really exposed<%= yes.size == 1 ? ": #{h yes.first.primary_id}" : "" %> →</a> <small>The app loads or uses the vulnerable package: start there.</small></div>
        <% elsif c[:by_exposure]["Likely"].positive? -%>
          <% likely = pkg.select { |f| !f.ignored && f.exposure && f.exposure[:verdict] == "Likely" } -%>
          <div class="banner amber"><a class="banner-link" <%= banner_href(likely, "v:Likely") %>><%= c[:by_exposure]["Likely"] %> finding<%= c[:by_exposure]["Likely"] == 1 ? " is" : "s are" %> probably exposed<%= likely.size == 1 ? ": #{h likely.first.primary_id}" : "" %> →</a> <small>The vulnerable package ships with the app, but no use of the vulnerable part was found in the app's own code.</small></div>
        <% elsif added.empty? -%>
          <div class="banner green">✓ <%= c[:total].zero? ? "No open findings" : "Nothing exposed was found" %><%= gaps.empty? ? "" : " in what was checked" %>.<% unless c[:total].zero? %> <small><%= c[:total] %> open finding<%= c[:total] == 1 ? "" : "s" %> left: <%= [["Needs review", "to review"], ["Unlikely", "only installed"]].select { |k, _| c[:by_exposure][k].positive? }.map { |k, t| "#{c[:by_exposure][k]} #{t}" }.join(", ") %>.</small><% end %></div>
        <% end -%>
        <% [["gem", gem_changes], ["npm", npm_changes]].each do |kind, list| risky = list.select { |g| g.risk == "high" } -%>
        <% unless risky.empty? -%>
          <div class="banner red"><a class="banner-link" href="#<%= kind %>-updates">⚠ <%= risky.size %> <%= kind %> update<%= risky.size == 1 ? " looks" : "s look" %> risky: <%= h risky.first(3).map { |g| [g.name, g.to].compact.join(" ") }.join(", ") %> →</a> <small>Check before installing.</small></div>
        <% end -%>
        <% end -%>
        <% unless gaps.empty? -%>
          <div class="banner amber">⚠ <%= gaps.size %> scan<%= gaps.size == 1 ? "" : "s" %> did not run: <%= h gaps.map { |g| g[:scan] }.join(", ") %>. <small>No findings from <%= gaps.size == 1 ? "it" : "them" %> does not mean nothing is there. <a href="#coverage" style="color:inherit">What was checked</a></small></div>
        <% end -%>
      </div></header>
      <nav><div class="wrap">
        <a href="#summary">Summary</a>
        <% unless plan.empty? %><a href="#fix-first">Fix first (<%= plan.size %>)</a><% end %>
        <% unless gem_changes.empty? %><a href="#gem-updates">Gem updates (<%= gem_changes.size %>)<%= gem_changes.any? { |g| g.risk == "high" } ? " ⚠" : "" %></a><% end %>
        <% unless npm_changes.empty? %><a href="#npm-updates">npm updates (<%= npm_changes.size %>)<%= npm_changes.any? { |g| g.risk == "high" } ? " ⚠" : "" %></a><% end %>
        <a href="#coverage">What was checked<%= gaps.empty? ? "" : " ⚠" %></a>
        <% unless @r.runtimes.empty? %><a href="#runtimes">Runtimes and services</a><% end %>
        <a href="#whats-new">What's new</a>
        <a href="#findings">Findings (<%= pkg.size %>)</a>
        <% unless code.empty? %><a href="#code">App code (<%= code.size %>)</a><% end %>
        <% unless @r.notes.empty? %><a href="#notes">Notes (<%= @r.notes.size %>)</a><% end %>
        <a href="#sources">Sources</a>
        <% if full_list? %><a href="#packages">All packages (<%= package_rows.size %>)</a><% end %>
      </div></nav>
      <main>
      <section id="summary">
      <div class="cards">
        <div class="card wide"><div class="k">Open findings</div><div class="v"><%= c[:total] %></div>
          <% if c[:total].positive? -%><div class="bar" title="Critical <%= s['CRITICAL'] %> · High <%= s['HIGH'] %> · Moderate <%= s['MODERATE'] %> · Low <%= s['LOW'] %> · Unrated <%= s['UNRATED'] %>"><% { "CRITICAL" => "crit", "HIGH" => "high", "MODERATE" => "mod", "LOW" => "low", "UNRATED" => "unr" }.each do |k, v| %><% if s[k].positive? %><span style="width:<%= (100.0 * s[k] / c[:total]).round(2) %>%;background:var(--<%= v %>)"></span><% end %><% end %></div><% end -%>
          <div class="s">Critical <%= s["CRITICAL"] %> · High <%= s["HIGH"] %> · Moderate <%= s["MODERATE"] %> · Low <%= s["LOW"] %><% if s["UNRATED"].positive? %> · Unrated <%= s["UNRATED"] %><% end %></div></div>
        <% if c[:malicious].positive? -%><div class="card"><div class="k">Malicious packages</div><div class="v" style="color:var(--t-crit)"><%= c[:malicious] %></div><div class="s">remove; treat installers as compromised</div></div><% end -%>
        <div class="card<%= c[:known_exploited].zero? ? ' zero' : '' %>"><div class="k">Known exploited</div><div class="v" style="color:var(--t-crit)"><%= c[:known_exploited] %></div><div class="s">on CISA's KEV list: fix first</div></div>
        <div class="card<%= c[:by_exposure]['Yes'].zero? ? ' zero' : '' %>"><div class="k">Really exposed</div><div class="v" style="color:var(--high)"><%= c[:by_exposure]["Yes"] %></div><div class="s">the app loads or uses it, and it ships</div></div>
        <div class="card<%= c[:by_exposure]['Likely'].zero? ? ' zero' : '' %>"><div class="k">Probably exposed</div><div class="v" style="color:var(--mod)"><%= c[:by_exposure]["Likely"] %></div><div class="s">it ships; no use of the vulnerable part was found</div></div>
        <div class="card<%= c[:by_exposure]['Needs review'].zero? ? ' zero' : '' %>"><div class="k">Needs review</div><div class="v" style="color:var(--review)"><%= c[:by_exposure]["Needs review"] %></div><div class="s">cannot tell from the code</div></div>
        <div class="card<%= c[:by_exposure]['Unlikely'].zero? ? ' zero' : '' %>"><div class="k">Installed only, safe</div><div class="v" style="color:var(--low)"><%= c[:by_exposure]["Unlikely"] %></div><div class="s">dev, test or build tooling only</div></div>
        <div class="card"><div class="k">New since last run</div><div class="v"><%= whats_new_h[:first_run] ? "–" : @r.findings.count(&:is_new) %></div><div class="s"><%= whats_new_h[:first_run] ? "first run" : "#{whats_new_h[:fixed_since_last_run].size} fixed" %> · <%= @r.findings.count(&:recent) %> published in <%= @config["report"]["recent_days"] %> days</div></div>
        <div class="card"><div class="k">Packages checked</div><div class="v"><%= c[:packages] %></div><div class="s"><%= @r.manifests.size %> lockfiles and sources</div></div>
        <div class="card"><div class="k">Code (Brakeman)</div><div class="v"><%= c[:by_kind][:code] %></div><div class="s"><%= h(@r.scans["brakeman"] || "not run") %></div></div>
        <div class="card<%= c[:ignored].zero? ? ' zero' : '' %>"><div class="k">Ignored</div><div class="v"><%= c[:ignored] %></div><div class="s">accepted in the config</div></div>
      </div>
      </section>

      <% unless plan.empty? -%>
      <h2 id="fix-first">Fix first <span class="count">(<%= plan.size %> package<%= plan.size == 1 ? "" : "s" %>)</span></h2>
      <p class="muted">One row per vulnerable package, in the order to fix them. Severity, exploit activity and exposure are separate signals; a package is higher when it is malicious, known exploited or really used. Packages only installed for development, test or build are left out (they are in Findings).</p>
      <div class="scroll-x"><table class="plan"><tr><th>#</th><th>Action</th><th>Package</th><th>Where, and how it is pulled in</th><th>Severity</th><th>Exploited</th><th>Is the app exposed?</th><th>Advisories</th></tr>
      <% plan.first(PLAN_ROWS).each_with_index do |r, i| -%>
        <tr><td class="muted"><%= i + 1 %></td><td><div class="act"><strong><%= h r[:action] %></strong><% r[:fixes].first(FIX_ROWS).each do |x| %><% if x[:command] %><code class="cmd"><%= h x[:command] %></code><% end %><% if x[:note] %><div class="muted small"><%= h x[:note] %></div><% end %><% end %></div></td>
        <td class="mono"><%= h r[:package] %> <%= h r[:version] %><% if r[:malicious] %> <span class="chip red">MALICIOUS</span><% end %></td>
        <td class="mono"><div class="where"><%= h r[:where].first(2).join(", ") %><%= r[:where].size > 2 ? " +#{r[:where].size - 2}" : "" %><% if r[:path] %><div class="muted"><%= h r[:path] %></div><% end %></div></td>
        <td><span class="sev" style="background:<%= SEV_COLOR.fetch(r[:severity].to_s, '#5A6473') %>"><%= h r[:severity] %></span></td>
        <td><% if r[:kev] %><span class="chip red" title="On CISA's KEV list since <%= h r[:kev][:added] %>">KNOWN EXPLOITED</span><% end %><% if r[:epss] %><span class="chip" title="Chance of exploitation in the next 30 days (FIRST EPSS)">EPSS <%= format("%.1f", r[:epss].to_f * 100) %>%</span><% end %><% unless r[:kev] || r[:epss] %><span class="muted">—</span><% end %></td>
        <td><div class="exp"><strong style="color:<%= EXP_COLOR[r[:exposure]] %>"><%= h EXPOSURE_LABEL.fetch(r[:exposure], r[:exposure]) %></strong><div class="muted small"><%= h r[:reason].to_s[0, 160] %><%= r[:reason].to_s.size > 160 ? "…" : "" %></div><% unless r[:evidence].empty? %><div class="mono small"><%= r[:evidence].map { |e| h e }.join("<br>") %></div><% end %></div></td>
        <td><% r[:advisories].first(6).each do |id| %><a class="chip" href="#f-<%= h id %>"><%= h id %></a><% end %><%= r[:advisories].size > 6 ? "+#{r[:advisories].size - 6}" : "" %></td></tr>
      <% end -%>
      </table></div>
      <% if plan.size > PLAN_ROWS %><p class="muted"><%= plan.size - PLAN_ROWS %> more in <a href="#findings">Findings</a>.</p><% end %>
      <% end -%>

      <% unless gem_changes.empty? -%>
      <h2 id="gem-updates">Gem updates to review <span class="count">(<%= gem_changes.size %>)</span></h2>
      <p class="muted">Gems added or updated in the lockfile (or just added to the Gemfile) since <%= h(@config.dig_s("gem_diff", "base") || "HEAD") %>, each compared with the version before; a new gem's name, age and downloads are checked too. The .gem files are downloaded from rubygems.org and read as data; nothing is installed or run. A high risk is not proof of malware: read the diff before installing.<% if (name_hint = GemNames.hint(gem_changes)) %> <%= h name_hint %><% end %></p>
      <div class="scroll-x"><table class="plan"><tr><th>Risk</th><th>Gem</th><th>From → to</th><th>Published</th><th>What changed</th></tr>
      <% gem_changes.each do |g| -%>
        <tr><td><strong style="color:<%= RISK_COLOR.fetch(g.risk.to_s, 'var(--review)') %>"><%= h g.risk.to_s.upcase %></strong></td>
        <td class="mono nowrap"><% if g.to %><a href="https://rubygems.org/gems/<%= h g.name %>/versions/<%= h g.to %>"><%= h g.name %></a><% else %><%= h g.name %><% end %><div class="muted small"><%= h g.lockfile %></div></td>
        <td class="mono<%= " nowrap" unless g.pending %>"><%= h g.from_text %><%= g.to ? " → #{h g.to}" : "" %></td>
        <td class="mono small"><%= h(g.published || "—") %></td>
        <td><% if g.error %><div class="bad">Could not be reviewed: <%= h g.error %></div><% end %><% if g.signals.empty? %><% unless g.error %><span class="ok">Nothing risky found</span><% end %><% else %><% g.signals.each do |x| %><div><strong style="color:<%= RISK_COLOR[x[:level]] %>"><%= h x[:level] %></strong> <%= h x[:text] %><% unless x[:where].empty? %><div class="mono small muted"><%= x[:where].map { |w| h w }.join("<br>") %></div><% end %></div><% end %><% end %></td></tr>
      <% end -%>
      </table></div>
      <% end -%>

      <% unless npm_changes.empty? -%>
      <h2 id="npm-updates">npm updates to review <span class="count">(<%= npm_changes.size %>)</span></h2>
      <p class="muted">Since <%= h(@config.dig_s("gem_diff", "base") || "HEAD") %>. <%= h NPM_INTRO %><% if (npm_hint = NpmDiff.hint(npm_changes)) %> <%= h npm_hint %><% end %></p>
      <% unless npm_rows.empty? -%>
      <div class="scroll-x"><table class="plan"><tr><th>Risk</th><th>Package</th><th>From → to</th><th>Published</th><th>What changed</th></tr>
      <% npm_rows.each do |g| -%>
        <tr><td><strong style="color:<%= RISK_COLOR.fetch(g.risk.to_s, 'var(--review)') %>"><%= h g.risk.to_s.upcase %></strong></td>
        <td class="mono"><a href="https://www.npmjs.com/package/<%= h g.name %>/v/<%= h g.to %>"><%= h g.name %></a><div class="muted small"><%= h g.lockfile %></div></td>
        <td class="mono"><%= h g.from_text %> → <%= h g.to %></td>
        <td class="mono small"><%= h(g.published || "—") %></td>
        <td><% if g.error %><div class="bad">Could not be reviewed: <%= h g.error %></div><% end %><% g.signals.each do |x| %><div><strong style="color:<%= RISK_COLOR[x[:level]] %>"><%= h x[:level] %></strong> <%= h x[:text] %></div><% end %></td></tr>
      <% end -%>
      </table></div>
      <% end -%>
      <% if npm_quiet %><p class="muted"><%= h npm_quiet %></p><% end %>
      <% end -%>

      <h2 id="coverage">What was checked</h2>
      <% unless gaps.empty? %><div class="empty bad">⚠ <%= gaps.size %> scan<%= gaps.size == 1 ? "" : "s" %> did not run, so this report is incomplete: <%= h gaps.map { |g| g[:scan] }.join(", ") %>.</div><% end %>
      <table class="coverage"><tr><th>Scan</th><th>Status</th><th>Detail</th></tr>
      <% coverage.each do |cv| -%>
        <tr><td class="mono"><%= h cv[:scan] %></td><td class="<%= { ran: 'ok', none: 'muted', off: 'muted', failed: 'bad' }[cv[:state]] %>"><%= h COVERAGE_LABEL[cv[:state]] %></td><td><%= h cv[:detail] %><% if cv[:note] %><div class="muted small"><%= h cv[:note].to_s[0, 300] %></div><% end %></td></tr>
      <% end -%>
      </table>

      <% unless @r.runtimes.empty? -%>
      <h2 id="runtimes">Runtimes, services and base images</h2>
      <table><tr><th>Runtime</th><th>Version</th><th>Pinned in</th><th>Support</th><th>CVEs</th></tr>
      <% @r.runtimes.each do |rt| e = rt[:eol] || {} -%>
        <tr><td><strong><%= h(rt[:label] || (rt[:runtime] == "ruby" ? "Ruby" : "Node.js")) %></strong><% if rt[:kind] && rt[:kind] != "runtime" %> <span class="chip"><%= h rt[:kind] %></span><% end %></td><td class="mono"><%= h rt[:version] %></td><td class="mono"><%= h rt[:where].join(", ") %></td>
        <td class="<%= e[:ended] || Remediation.ends_soon?(e) ? 'bad' : (e[:known] ? 'ok' : 'muted') %>"><%= h eol_text(rt) %></td>
        <td><%= rt[:exact] ? h(cve_count(rt)) : "<span class='muted'>#{h rt[:note]}</span>" %></td></tr>
      <% end -%>
      </table>
      <% end -%>

      <h2 id="whats-new">What's new</h2>
      <% if @r.compared %><p><%= h compared_text %></p><% end %>
      <% w = whats_new_h; recent = @r.findings.select(&:recent) -%>
      <% if w[:first_run] -%>
        <p class="muted">First run: everything below is open today. The next run lists what is new and what was fixed since this one.</p>
      <% else -%>
        <p>Since the last run (<%= h(w[:previous_run] && w[:previous_run]["finished_at"]) %>): <strong><%= w[:new_since_last_run].size %> new</strong>, <strong><%= w[:fixed_since_last_run].size %> fixed</strong>.</p>
        <% if @r.findings.any?(&:is_new) || w[:fixed_since_last_run].any? -%>
        <table><tr><th></th><th>Advisory</th><th>Severity</th><th>Affects</th><th>Is the app exposed?</th></tr>
        <% @r.findings.select(&:is_new).each do |f| -%>
          <tr><td><span class="chip new">NEW</span></td><td><a href="<%= h link(f) %>"><strong><%= h f.primary_id %></strong></a></td><td><%= sev(f) %></td><td><%= h f.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(3).join(", ") %></td><td><%= verdict(f) %></td></tr>
        <% end -%>
        <% w[:fixed_since_last_run].each do |x| -%>
          <tr><td><span class="chip fixed">FIXED</span></td><td><s><%= h x["id"] %></s></td><td><%= h x["severity"] %></td><td><%= h Array(x["affects"]).join(", ") %></td><td class="ok">no longer present</td></tr>
        <% end -%>
        </table>
        <% end -%>
      <% end -%>
      <% unless recent.empty? -%>
        <p><strong>Published in the last <%= @config["report"]["recent_days"] %> days</strong> and open here:
        <% recent.each do |f| %><a class="chip" href="<%= h link(f) %>"><%= h f.primary_id %> · <%= h f.severity %> · <%= h exposure_label(f) %></a><% end %></p>
      <% end -%>

      <h2 id="findings">Findings <span class="count">(<%= pkg.size %>)</span></h2>
      <div class="legend"><% EXPOSURE_LABEL.each do |k, v| %><div><strong style="color:<%= EXP_COLOR[k] %>"><%= h v %></strong>: <%= h EXPOSURE_MEANING[k] %></div><% end %></div>
      <% if pkg.empty? -%><div class="empty ok">No known vulnerabilities in the packages and runtimes checked.</div><% else -%>
      <div class="toolbar" id="ftools">
        <input id="fq" placeholder="Search: id, package, file, reason…" oninput="applyFilters()">
        <button class="on" data-f="all">All</button>
        <% if pkg.any?(&:malicious?) %><button data-f="mal">Malicious</button><% end %>
        <% if pkg.any?(&:kev) %><button data-f="kev">Known exploited</button><% end %>
        <% EXPOSURE_LABEL.each do |k, v| %><% n = pkg.count { |f| !f.ignored && f.exposure && f.exposure[:verdict] == k } %><% if n.positive? %><button data-f="v:<%= h k %>"><%= h v %> (<%= n %>)</button><% end %><% end %>
        <% if pkg.any?(&:is_new) %><button data-f="new">New</button><% end %>
        <% if pkg.any? { |f| !f.ignored && f.in_base == false } %><button data-f="added">Not in <%= h @r.compared[:base] %></button><% end %>
        <% if pkg.any? { |f| %w[CRITICAL HIGH].include?(f.severity) } %><button data-f="crit">Critical and high</button><% end %>
        <% if pkg.any?(&:ignored) %><button data-f="ign">Ignored</button><% end %>
        <span class="shown" id="fshown"><%= pkg.size %> shown</span>
      </div>
      <table id="findings-table"><thead><tr><th>Advisory</th><th>Severity</th><th>Affects</th><th>Fixed in</th><th>Is the app exposed?</th><th>Found by</th></tr></thead>
      <% pkg.each do |f| -%>
        <tbody id="f-<%= h f.primary_id %>" class="f s-<%= h f.severity %><%= f.ignored ? ' ignored' : '' %>" data-v="<%= h(f.ignored ? 'ignored' : (f.exposure && f.exposure[:verdict])) %>" data-kev="<%= f.kev ? 1 : 0 %>" data-mal="<%= f.malicious? ? 1 : 0 %>" data-new="<%= f.is_new ? 1 : 0 %>" data-added="<%= !f.ignored && f.in_base == false ? 1 : 0 %>" data-sev="<%= h f.severity %>">
        <tr>
          <td><a href="<%= h link(f) %>"><strong><%= h f.primary_id %></strong></a><% (f.all_ids - [f.primary_id]).first(3).each do |a| %><br><small class="muted"><%= h a %></small><% end %><br>
            <%= f.in_base == false ? "<span class='chip new'>NOT IN #{h @r.compared[:base]}</span>" : "" %>
            <%= f.malicious? ? "<span class='chip red'>MALICIOUS</span>" : "" %><%= f.kev ? "<span class='chip red' title='#{h Exploits.label(f)}'>KNOWN EXPLOITED</span>" : "" %><%= f.epss ? "<span class='chip' title='Chance of exploitation in the next 30 days (FIRST EPSS)'>EPSS #{format('%.1f', f.epss[:score] * 100)}%</span>" : "" %><%= f.kind == :runtime ? "<span class='chip'>#{f.affects.any? { |a| a[:origin] == :service } ? 'service' : 'runtime'}</span>" : "" %><%= f.is_new ? "<span class='chip new'>NEW</span>" : "" %><%= f.recent ? "<span class='chip'>published #{h f.published}</span>" : "" %></td>
          <td><%= sev(f) %></td>
          <td><% f.affects.uniq { |a| [a[:package], a[:version], a[:lockfile]] }.first(6).each do |a| %><strong><%= h a[:package] %></strong> <span class="mono"><%= h a[:version] %></span><br><small class="muted mono"><%= h a[:lockfile] %></small><br><% end %></td>
          <td class="mono"><%= h(fixed_text(f)) %></td>
          <td><%= f.ignored ? "<em>ignored</em>" : verdict(f) %></td>
          <td><% f.found_by.each do |b| %><span class="chip"><%= h b %></span><% end %></td>
        </tr>
        <tr class="detail"><td colspan="6">
          <div><%= h f.summary.to_s.empty? ? f.title : f.summary %></div>
          <% if f.kev %><div class="why"><strong class="bad">Known exploited:</strong> on CISA's KEV list since <%= h f.kev[:added] %><%= f.kev[:ransomware] ? ", used in ransomware campaigns" : "" %>. Attackers are using it now.</div><% end %>
          <% if f.ignored %><div class="why"><strong>Ignored:</strong> <%= h f.ignored %></div><% else %><div class="why"><strong>Why <%= h exposure_label(f) %>:</strong> <%= h f.exposure[:reason] %></div><% end %>
          <% Array(f.exposure && f.exposure[:evidence]).first(3).each do |path, line, text| %><div class="ev"><span class="mono"><%= h path %>:<%= line %></span> <span class="mono muted"><%= h text.to_s[0, 140] %></span></div><% end %>
          <% if f.eol && f.eol[:ended] %><div class="why"><strong class="bad">This version line is end of life: no more security fixes.</strong></div><% end %>
          <small><% links_for(f).each do |u, l| %><a href="<%= h u %>"><%= h l %></a> · <% end %><%= f.published ? "published #{h f.published}" : "" %><%= f.first_seen ? " · first seen here #{h f.first_seen}" : "" %></small>
        </td></tr>
        </tbody>
      <% end -%>
      </table>
      <div class="empty muted" id="fnone" style="display:none">No finding matches these filters.</div>
      <script>
        (function () {
          var mode = "all";
          var btns = document.querySelectorAll("#ftools button");
          btns.forEach(function (b) { b.addEventListener("click", function () { mode = b.getAttribute("data-f"); btns.forEach(function (x) { x.classList.toggle("on", x === b); }); applyFilters(); }); });
          // From a banner: show only that group in Findings and scroll there.
          window.showFiltered = function (f) {
            var b = document.querySelector('#ftools button[data-f="' + f + '"]');
            if (b) b.click();
            var q = document.getElementById("fq"); if (q && q.value) { q.value = ""; applyFilters(); }
            document.getElementById("findings").scrollIntoView();
            return false;
          };
          window.applyFilters = function () {
            var q = document.getElementById("fq").value.toLowerCase(), shown = 0;
            document.querySelectorAll("#findings-table tbody.f").forEach(function (tb) {
              var d = tb.dataset, ok = true;
              if (mode === "kev") ok = d.kev === "1";
              else if (mode === "mal") ok = d.mal === "1";
              else if (mode === "new") ok = d.new === "1";
              else if (mode === "added") ok = d.added === "1";
              else if (mode === "crit") ok = d.sev === "CRITICAL" || d.sev === "HIGH";
              else if (mode === "ign") ok = d.v === "ignored";
              else if (mode.indexOf("v:") === 0) ok = d.v === mode.slice(2);
              if (ok && q) ok = tb.textContent.toLowerCase().indexOf(q) >= 0;
              tb.style.display = ok ? "" : "none";
              if (ok) shown++;
            });
            document.getElementById("fshown").textContent = shown + " shown";
            document.getElementById("fnone").style.display = shown ? "none" : "";
          };
        })();
      </script>
      <% end -%>

      <% unless code.empty? -%>
      <h2 id="code">App code (Brakeman) <span class="count">(<%= code.size %>)</span></h2>
      <table><tr><th>Confidence</th><th>Warning</th><th>Location</th></tr>
      <% code.each do |f| -%>
        <tr class="<%= f.ignored ? 'ignored' : '' %>"><td><%= sev(f) %><br><small class="muted"><%= h f.confidence %></small></td>
        <td><a href="<%= h link(f) %>"><%= h f.title %></a><br><span class="mono muted"><%= h f.details.to_s.lines.first.to_s[0, 160] %></span></td>
        <td class="mono"><%= h f.location %></td></tr>
      <% end -%>
      </table>
      <% end -%>

      <% unless @r.notes.empty? -%>
      <h2 id="notes">Notes <span class="count">(<%= @r.notes.size %>)</span></h2><ul><% @r.notes.each do |n| %><li><%= h n %></li><% end %></ul>
      <% end -%>

      <h2 id="sources">Sources read <span class="count">(<%= @r.manifests.size %>)</span></h2>
      <% if @r.manifests.empty? -%><div class="empty muted">No lockfiles or other package sources found.</div><% else -%>
      <table><tr><th>File</th><th>Kind</th><th>Packages</th><th>Not checked (no exact version)</th></tr>
      <% @r.manifests.each do |m| -%>
        <tr><td class="mono"><%= h m.path %></td><td><%= h m.kind %></td><td><%= Array(m.packages).size %></td><td class="mono muted"><%= h Array(m.unpinned).first(8).join(", ") %><%= Array(m.unpinned).size > 8 ? " and #{Array(m.unpinned).size - 8} more" : "" %></td></tr>
      <% end -%>
      </table>
      <% end -%>

      <% if full_list? -%>
      <h2 id="packages">All packages <span class="count">(<%= package_rows.size %>)</span></h2>
      <div class="toolbar"><input id="q" placeholder="Filter: name, version, source, vulnerable…" oninput="filterRows(this.value)"></div>
      <table id="pkgs"><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Source</th><th>Dependency</th><th>Scope</th><th>Status</th></tr>
      <% package_rows.each do |p| -%>
        <tr><td><strong><%= h p[:name] %></strong></td><td class="mono"><%= h p[:version] %></td><td><%= h p[:ecosystem] %></td><td class="mono"><%= h p[:source] %></td><td><%= h p[:dependency] %></td><td><%= h p[:scope] %></td>
        <td><%= p[:status] == "vulnerable" ? "<span class='bad'>vulnerable</span> <small class='mono'>#{h p[:advisories].join(', ')}</small>" : "<span class='muted'>no known advisories</span>" %></td></tr>
      <% end -%>
      </table>
      <script>
        function filterRows(q) { q = q.toLowerCase(); document.querySelectorAll('#pkgs tr').forEach(function (tr, i) { if (i) tr.style.display = tr.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none'; }); }
      </script>
      <% end -%>
      </main>
      <a class="top-link" href="#summary">↑ Top</a>
      <script>
        (function () {
          var root = document.documentElement, btns = document.querySelectorAll(".theme button");
          function mark() { var t = root.getAttribute("data-theme") || "light"; btns.forEach(function (b) { b.classList.toggle("on", b.getAttribute("data-theme") === t); }); }
          btns.forEach(function (b) {
            b.addEventListener("click", function () {
              var t = b.getAttribute("data-theme");
              root.setAttribute("data-theme", t);
              try { localStorage.setItem("exposure_audit_theme", t); } catch (e) {}
              mark();
            });
          });
          mark();
        })();
      </script>
      </body></html>
      HTML
  end
end
