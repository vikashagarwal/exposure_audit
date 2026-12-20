# frozen_string_literal: true

require "erb"
require "json"
require "fileutils"

module ExposureAudit
  # Writes the report files: index.html, report.md, report.json and (with the full list) packages.csv.
  class Report
    include ERB::Util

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

    def full_list?
      @config["report"]["full_package_list"] ? true : false
    end

    def json
      {
        tool: "exposure_audit #{VERSION}", project: @r.project, source: @r.source_label,
        started_at: @r.started_at.iso8601, finished_at: @r.finished_at.iso8601, config: @r.config_path,
        scans: @r.scans, counts: @counts, runtimes: @r.runtimes, notes: @r.notes,
        manifests: @r.manifests.map(&:to_h),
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
      md << "| Open findings | Critical | High | Moderate | Low | Really exposed (Yes) | Likely | Packages checked | Ignored |\n"
      md << "|---|---|---|---|---|---|---|---|---|\n"
      s = c[:by_severity]
      md << "| #{c[:total]} | #{s['CRITICAL']} | #{s['HIGH']} | #{s['MODERATE']} | #{s['LOW']} | #{c[:by_exposure]['Yes']} | #{c[:by_exposure]['Likely']} | #{c[:packages]} | #{c[:ignored]} |\n\n"
      md << "**Malicious packages: #{c[:malicious]}** — remove them and treat the machines that installed them as compromised.\n\n" if c[:malicious].positive?
      md << "**Known exploited (CISA KEV): #{c[:known_exploited]}** — attackers are using these now: fix them first.\n\n" if c[:known_exploited].positive?
      md << "**Scans:** #{@r.scans.map { |k, v| "#{k} (#{v})" }.join(', ')}\n\n"
      unless @r.runtimes.empty?
        md << "## Runtimes, services and base images\n\n| Runtime | Version | Pinned in | Support | CVEs |\n|---|---|---|---|---|\n"
        @r.runtimes.each { |rt| md << "| #{rt[:label] || rt[:runtime]} | #{rt[:version]} | #{rt[:where].join(', ')} | #{eol_text(rt)} | #{rt[:exact] ? rt[:cves] : (rt[:kind] == 'base OS image' ? 'not checked (OS image)' : 'not checked (line only)')} |\n" }
        md << "\n"
      end
      md << "## What's new\n\n"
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
                  f.is_new ? "**NEW**" : nil, f.recent ? "published #{f.published}" : nil].compact.join(" ")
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

      def md_cell(text)
        text.to_s.gsub("|", "\\|").tr("\n", " ")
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

      def eol_text(rt)
        e = rt[:eol] || {}
        return "unknown" unless e[:known]
        return "END OF LIFE (#{e[:eol]}), latest #{e[:latest]}" if e[:ended]

        "supported until #{e[:eol]}#{e[:behind] ? ", latest patch #{e[:latest]}" : ''}"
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
        <% if c[:malicious].positive? -%>
          <div class="banner red">⚠ <%= c[:malicious] %> malicious package<%= c[:malicious] == 1 ? "" : "s" %> installed. <small>Remove <%= c[:malicious] == 1 ? "it" : "them" %>, then rotate the secrets of every machine that installed <%= c[:malicious] == 1 ? "it" : "them" %>.</small></div>
        <% elsif c[:known_exploited].positive? -%>
          <div class="banner red">⚠ <%= c[:known_exploited] %> finding<%= c[:known_exploited] == 1 ? " is" : "s are" %> on CISA's Known Exploited list. <small>Attackers are using <%= c[:known_exploited] == 1 ? "it" : "them" %> now: fix <%= c[:known_exploited] == 1 ? "it" : "these" %> first.</small></div>
        <% elsif c[:by_exposure]["Yes"].positive? -%>
          <div class="banner amber"><%= c[:by_exposure]["Yes"] %> finding<%= c[:by_exposure]["Yes"] == 1 ? " is" : "s are" %> really exposed. <small>The app's own code uses the vulnerable package: start there.</small></div>
        <% else -%>
          <div class="banner green">✓ Nothing really exposed. <small><%= c[:total] %> open finding<%= c[:total] == 1 ? "" : "s" %> to review<%= c[:total].zero? ? "" : " when you can" %>.</small></div>
        <% end -%>
      </div></header>
      <nav><div class="wrap">
        <a href="#summary">Summary</a>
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
          <div class="s">Critical <%= s["CRITICAL"] %> · High <%= s["HIGH"] %> · Moderate <%= s["MODERATE"] %> · Low <%= s["LOW"] %></div></div>
        <% if c[:malicious].positive? -%><div class="card"><div class="k">Malicious packages</div><div class="v" style="color:var(--crit)"><%= c[:malicious] %></div><div class="s">remove; treat installers as compromised</div></div><% end -%>
        <div class="card<%= c[:known_exploited].zero? ? ' zero' : '' %>"><div class="k">Known exploited</div><div class="v" style="color:var(--crit)"><%= c[:known_exploited] %></div><div class="s">on CISA's KEV list: fix first</div></div>
        <div class="card<%= c[:by_exposure]['Yes'].zero? ? ' zero' : '' %>"><div class="k">Really exposed</div><div class="v" style="color:var(--high)"><%= c[:by_exposure]["Yes"] %></div><div class="s">the app's code loads it and it ships</div></div>
        <div class="card<%= c[:by_exposure]['Likely'].zero? ? ' zero' : '' %>"><div class="k">Probably exposed</div><div class="v" style="color:var(--mod)"><%= c[:by_exposure]["Likely"] %></div><div class="s">ships inside something the app uses</div></div>
        <div class="card<%= c[:by_exposure]['Needs review'].zero? ? ' zero' : '' %>"><div class="k">Needs review</div><div class="v" style="color:var(--review)"><%= c[:by_exposure]["Needs review"] %></div><div class="s">cannot tell from the code</div></div>
        <div class="card<%= c[:by_exposure]['Unlikely'].zero? ? ' zero' : '' %>"><div class="k">Installed only, safe</div><div class="v" style="color:var(--low)"><%= c[:by_exposure]["Unlikely"] %></div><div class="s">dev, test or build tooling only</div></div>
        <div class="card"><div class="k">New since last run</div><div class="v"><%= @r.findings.count(&:is_new) %></div><div class="s"><%= whats_new_h[:fixed_since_last_run].size %> fixed · <%= @r.findings.count(&:recent) %> published in <%= @config["report"]["recent_days"] %> days</div></div>
        <div class="card"><div class="k">Packages checked</div><div class="v"><%= c[:packages] %></div><div class="s"><%= @r.manifests.size %> lockfiles and sources</div></div>
        <div class="card"><div class="k">Code (Brakeman)</div><div class="v"><%= c[:by_kind][:code] %></div><div class="s"><%= h(@r.scans["brakeman"] || "not run") %></div></div>
        <div class="card<%= c[:ignored].zero? ? ' zero' : '' %>"><div class="k">Ignored</div><div class="v"><%= c[:ignored] %></div><div class="s">accepted in the config</div></div>
      </div>
      <p class="muted">Scans: <% @r.scans.each do |k, v| %><span class="chip"><%= h k %>: <%= h v %></span><% end %>
      <% skipped = Config::SCANS.reject { |x| @config.scan?(x) } %><%= skipped.empty? ? "" : " · turned off: #{h skipped.join(', ')}" %></p>
      </section>

      <% unless @r.runtimes.empty? -%>
      <h2 id="runtimes">Runtimes, services and base images</h2>
      <table><tr><th>Runtime</th><th>Version</th><th>Pinned in</th><th>Support</th><th>CVEs (NVD)</th></tr>
      <% @r.runtimes.each do |rt| e = rt[:eol] || {} -%>
        <tr><td><strong><%= h(rt[:label] || (rt[:runtime] == "ruby" ? "Ruby" : "Node.js")) %></strong><% if rt[:kind] && rt[:kind] != "runtime" %> <span class="chip"><%= h rt[:kind] %></span><% end %></td><td class="mono"><%= h rt[:version] %></td><td class="mono"><%= h rt[:where].join(", ") %></td>
        <td class="<%= e[:ended] ? 'bad' : (e[:known] ? 'ok' : 'muted') %>"><%= h eol_text(rt) %></td>
        <td><%= rt[:exact] ? rt[:cves] : "<span class='muted'>#{h rt[:note]}</span>" %></td></tr>
      <% end -%>
      </table>
      <% end -%>

      <h2 id="whats-new">What's new</h2>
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
        <% if pkg.any? { |f| %w[CRITICAL HIGH].include?(f.severity) } %><button data-f="crit">Critical and high</button><% end %>
        <% if pkg.any?(&:ignored) %><button data-f="ign">Ignored</button><% end %>
        <span class="shown" id="fshown"><%= pkg.size %> shown</span>
      </div>
      <table id="findings-table"><thead><tr><th>Advisory</th><th>Severity</th><th>Affects</th><th>Fixed in</th><th>Is the app exposed?</th><th>Found by</th></tr></thead>
      <% pkg.each do |f| -%>
        <tbody class="f s-<%= h f.severity %><%= f.ignored ? ' ignored' : '' %>" data-v="<%= h(f.ignored ? 'ignored' : (f.exposure && f.exposure[:verdict])) %>" data-kev="<%= f.kev ? 1 : 0 %>" data-mal="<%= f.malicious? ? 1 : 0 %>" data-new="<%= f.is_new ? 1 : 0 %>" data-sev="<%= h f.severity %>">
        <tr>
          <td><a href="<%= h link(f) %>"><strong><%= h f.primary_id %></strong></a><% (f.all_ids - [f.primary_id]).first(3).each do |a| %><br><small class="muted"><%= h a %></small><% end %><br>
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
          window.applyFilters = function () {
            var q = document.getElementById("fq").value.toLowerCase(), shown = 0;
            document.querySelectorAll("#findings-table tbody.f").forEach(function (tb) {
              var d = tb.dataset, ok = true;
              if (mode === "kev") ok = d.kev === "1";
              else if (mode === "mal") ok = d.mal === "1";
              else if (mode === "new") ok = d.new === "1";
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
      <table><tr><th>File</th><th>Kind</th><th>Packages</th><th>Not pinned (not checked)</th></tr>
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
