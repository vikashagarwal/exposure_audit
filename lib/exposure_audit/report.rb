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
          properties: { tags: ["security", f.kind.to_s], "security-severity" => format("%.1f", f.score || SARIF_SCORE.fetch(f.severity.to_s.upcase, 0.0)) }
        }
        places = f.kind == :code && f.location ? [f.location.to_s] : f.affects.map { |a| a[:lockfile].to_s }.reject(&:empty?).uniq
        places = ["."] if places.empty?
        places.each do |place|
          path, line = place.split(":", 2)
          what = f.affects.select { |a| a[:lockfile].to_s == path }.map { |a| "#{a[:package]} #{a[:version]}".strip }.uniq.join(", ")
          fixed = fixed_text(f)
          text = [what.empty? || f.kind == :code ? nil : "#{what}:", f.title.to_s.sub(/\.?\s*\z/, "."),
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
      md << "**Scans:** #{@r.scans.map { |k, v| "#{k} (#{v})" }.join(', ')}\n\n"
      unless @r.runtimes.empty?
        md << "## Runtimes\n\n| Runtime | Version | Pinned in | Support | CVEs |\n|---|---|---|---|---|\n"
        @r.runtimes.each { |rt| md << "| #{rt[:runtime]} | #{rt[:version]} | #{rt[:where].join(', ')} | #{eol_text(rt)} | #{rt[:exact] ? rt[:cves] : 'not checked (line only)'} |\n" }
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
          tags = [f.is_new ? "**NEW**" : nil, f.recent ? "published #{f.published}" : nil].compact.join(" ")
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
      <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Exposure audit — <%= h File.basename(@r.project) %></title>
      <style>
        :root { --ink:#18202B; --muted:#5A6473; --line:#E1E5EB; --bg:#F6F8FA; }
        * { box-sizing: border-box; }
        body { font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: var(--ink); margin: 0; background: var(--bg); }
        main { max-width: 1280px; margin: 0 auto; padding: 28px 24px 60px; }
        h1 { font-size: 24px; margin: 0 0 4px; } h2 { font-size: 18px; margin: 32px 0 10px; }
        .meta { color: var(--muted); margin-bottom: 18px; }
        .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
        .card { background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; }
        .card .k { font-size: 11px; letter-spacing: .06em; color: var(--muted); text-transform: uppercase; }
        .card .v { font-size: 28px; font-weight: 700; } .card .s { font-size: 12px; color: var(--muted); }
        table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
        th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }
        th { background: #EEF1F5; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); white-space: nowrap; }
        tr.detail td { background: #FBFCFD; font-size: 13px; color: #333; padding-top: 4px; }
        tr.ignored td { opacity: .55; }
        .sev { color: #fff; border-radius: 4px; padding: 1px 6px; font-size: 11px; font-weight: 700; white-space: nowrap; }
        code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
        .muted { color: var(--muted); } .chip { display: inline-block; border: 1px solid var(--line); border-radius: 10px; padding: 0 7px; font-size: 11px; margin: 0 3px 2px 0; background: #fff; }
        details { margin: 6px 0; } summary { cursor: pointer; font-weight: 600; }
        .filter { margin: 8px 0; } .filter input { padding: 6px 10px; border: 1px solid var(--line); border-radius: 6px; width: 320px; }
        .ok { color: #1E8449; font-weight: 600; } .bad { color: #C0392B; font-weight: 600; }
      </style></head><body><main>
      <h1>Exposure audit — <%= h File.basename(@r.project) %></h1>
      <div class="meta">Checked <%= h @r.source_label %> · <%= h @r.finished_at.strftime("%d %b %Y %H:%M") %> · took <%= (@r.finished_at - @r.started_at).round %> s · exposure_audit <%= h VERSION %><%= @r.config_path ? " · config #{h @r.config_path}" : " · default settings" %></div>
      <% c = @counts; s = c[:by_severity] -%>
      <div class="cards">
        <div class="card"><div class="k">Open findings</div><div class="v"><%= c[:total] %></div><div class="s">Critical <%= s["CRITICAL"] %> · High <%= s["HIGH"] %> · Moderate <%= s["MODERATE"] %> · Low <%= s["LOW"] %></div></div>
        <div class="card"><div class="k">New since last run</div><div class="v"><%= @r.findings.count(&:is_new) %></div><div class="s"><%= whats_new_h[:fixed_since_last_run].size %> fixed · <%= @r.findings.count(&:recent) %> published in <%= @config["report"]["recent_days"] %> days</div></div>
        <div class="card"><div class="k">Really exposed</div><div class="v" style="color:#C0392B"><%= c[:by_exposure]["Yes"] %></div><div class="s">the app's code loads it and it ships</div></div>
        <div class="card"><div class="k">Probably exposed</div><div class="v" style="color:#B9770E"><%= c[:by_exposure]["Likely"] %></div><div class="s">ships inside something the app uses</div></div>
        <div class="card"><div class="k">Needs review</div><div class="v" style="color:#7D3C98"><%= c[:by_exposure]["Needs review"] %></div><div class="s">cannot tell from the code</div></div>
        <div class="card"><div class="k">Installed only, safe</div><div class="v" style="color:#2874A6"><%= c[:by_exposure]["Unlikely"] %></div><div class="s">dev, test or build tooling only</div></div>
        <div class="card"><div class="k">Packages checked</div><div class="v"><%= c[:packages] %></div><div class="s"><%= @r.manifests.size %> lockfiles and sources</div></div>
        <div class="card"><div class="k">Code (Brakeman)</div><div class="v"><%= c[:by_kind][:code] %></div><div class="s"><%= h(@r.scans["brakeman"] || "not run") %></div></div>
        <div class="card"><div class="k">Ignored</div><div class="v"><%= c[:ignored] %></div><div class="s">accepted in the config</div></div>
      </div>
      <p class="muted">Scans: <% @r.scans.each do |k, v| %><span class="chip"><%= h k %>: <%= h v %></span><% end %>
      <% skipped = Config::SCANS.reject { |x| @config.scan?(x) } %><%= skipped.empty? ? "" : " · turned off: #{h skipped.join(', ')}" %></p>

      <% unless @r.runtimes.empty? -%>
      <h2>Runtimes</h2>
      <table><tr><th>Runtime</th><th>Version</th><th>Pinned in</th><th>Support</th><th>CVEs (NVD)</th></tr>
      <% @r.runtimes.each do |rt| e = rt[:eol] || {} -%>
        <tr><td><%= h rt[:runtime] == "ruby" ? "Ruby" : "Node.js" %></td><td class="mono"><%= h rt[:version] %></td><td class="mono"><%= h rt[:where].join(", ") %></td>
        <td class="<%= e[:ended] ? 'bad' : (e[:known] ? 'ok' : '') %>"><%= h eol_text(rt) %></td>
        <td><%= rt[:exact] ? rt[:cves] : "<span class='muted'>#{h rt[:note]}</span>" %></td></tr>
      <% end -%>
      </table>
      <% end -%>

      <h2>What's new</h2>
      <% w = whats_new_h; recent = @r.findings.select(&:recent) -%>
      <% if w[:first_run] -%>
        <p class="muted">First run: everything below is open today. The next run lists what is new and what was fixed since this one.</p>
      <% else -%>
        <p>Since the last run (<%= h(w[:previous_run] && w[:previous_run]["finished_at"]) %>): <strong><%= w[:new_since_last_run].size %> new</strong>, <strong><%= w[:fixed_since_last_run].size %> fixed</strong>.</p>
        <% if @r.findings.any?(&:is_new) || w[:fixed_since_last_run].any? -%>
        <table><tr><th></th><th>Advisory</th><th>Severity</th><th>Affects</th><th>Is the app exposed?</th></tr>
        <% @r.findings.select(&:is_new).each do |f| -%>
          <tr><td><span class="chip" style="background:#FDEDEC">NEW</span></td><td><a href="<%= h link(f) %>"><strong><%= h f.primary_id %></strong></a></td><td><%= sev(f) %></td><td><%= h f.affects.map { |a| "#{a[:package]} #{a[:version]}" }.uniq.first(3).join(", ") %></td><td><%= verdict(f) %></td></tr>
        <% end -%>
        <% w[:fixed_since_last_run].each do |x| -%>
          <tr><td><span class="chip" style="background:#E9F7EF">FIXED</span></td><td><s><%= h x["id"] %></s></td><td><%= h x["severity"] %></td><td><%= h Array(x["affects"]).join(", ") %></td><td class="ok">no longer present</td></tr>
        <% end -%>
        </table>
        <% end -%>
      <% end -%>
      <% unless recent.empty? -%>
        <p><strong>Published in the last <%= @config["report"]["recent_days"] %> days</strong> and open here:
        <% recent.each do |f| %><a class="chip" href="<%= h link(f) %>"><%= h f.primary_id %> · <%= h f.severity %> · <%= h exposure_label(f) %></a><% end %></p>
      <% end -%>

      <h2>Findings</h2>
      <p class="muted"><% EXPOSURE_LABEL.each do |k, v| %><strong style="color:<%= EXP_COLOR[k] %>"><%= h v %></strong>: <%= h EXPOSURE_MEANING[k] %><br><% end %></p>
      <% pkg = @r.findings.reject { |f| f.kind == :code } -%>
      <% if pkg.empty? -%><p class="ok">No known vulnerabilities in the packages and runtimes checked.</p><% else -%>
      <table><tr><th>Advisory</th><th>Severity</th><th>Affects</th><th>Fixed in</th><th>Is the app exposed?</th><th>Found by</th></tr>
      <% pkg.each do |f| -%>
        <tr class="<%= f.ignored ? 'ignored' : '' %>">
          <td><a href="<%= h link(f) %>"><strong><%= h f.primary_id %></strong></a><% (f.all_ids - [f.primary_id]).first(3).each do |a| %><br><small class="muted"><%= h a %></small><% end %><%= f.kind == :runtime ? "<br><span class='chip'>runtime</span>" : "" %><%= f.is_new ? "<br><span class='chip' style='background:#FDEDEC'>NEW</span>" : "" %><%= f.recent ? "<br><span class='chip'>published #{h f.published}</span>" : "" %></td>
          <td><%= sev(f) %></td>
          <td><% f.affects.uniq { |a| [a[:package], a[:version], a[:lockfile]] }.first(6).each do |a| %><strong><%= h a[:package] %></strong> <span class="mono"><%= h a[:version] %></span><br><small class="muted mono"><%= h a[:lockfile] %></small><br><% end %></td>
          <td class="mono"><%= h(fixed_text(f)) %></td>
          <td><%= f.ignored ? "<em>ignored</em>" : verdict(f) %></td>
          <td><% f.found_by.each do |b| %><span class="chip"><%= h b %></span><% end %></td>
        </tr>
        <tr class="detail <%= f.ignored ? 'ignored' : '' %>"><td colspan="6">
          <%= h f.summary.to_s.empty? ? f.title : f.summary %>
          <% if f.ignored %><br><strong>Ignored:</strong> <%= h f.ignored %><% else %><br><strong>Why <%= h f.exposure[:verdict] %>:</strong> <%= h f.exposure[:reason] %><% end %>
          <% Array(f.exposure && f.exposure[:evidence]).first(3).each do |path, line, text| %><br><span class="mono"><%= h path %>:<%= line %></span> <span class="mono muted"><%= h text.to_s[0, 140] %></span><% end %>
          <% if f.eol && f.eol[:ended] %><br><strong class="bad">This runtime line is end of life: no more security fixes.</strong><% end %>
          <br><small><% links_for(f).each do |u, l| %><a href="<%= h u %>"><%= h l %></a> · <% end %><%= f.published ? "published #{h f.published}" : "" %><%= f.first_seen ? " · first seen here #{h f.first_seen}" : "" %></small>
        </td></tr>
      <% end -%>
      </table>
      <% end -%>

      <% code = @r.findings.select { |f| f.kind == :code } -%>
      <% unless code.empty? -%>
      <h2>App code (Brakeman) — <%= code.size %></h2>
      <table><tr><th>Confidence</th><th>Warning</th><th>Location</th></tr>
      <% code.each do |f| -%>
        <tr class="<%= f.ignored ? 'ignored' : '' %>"><td><%= sev(f) %><br><small class="muted"><%= h f.confidence %></small></td>
        <td><a href="<%= h link(f) %>"><%= h f.title %></a><br><span class="mono muted"><%= h f.details.to_s.lines.first.to_s[0, 160] %></span></td>
        <td class="mono"><%= h f.location %></td></tr>
      <% end -%>
      </table>
      <% end -%>

      <% unless @r.notes.empty? -%>
      <h2>Notes</h2><ul><% @r.notes.each do |n| %><li><%= h n %></li><% end %></ul>
      <% end -%>

      <h2>Sources read</h2>
      <table><tr><th>File</th><th>Kind</th><th>Packages</th><th>Not pinned (not checked)</th></tr>
      <% @r.manifests.each do |m| -%>
        <tr><td class="mono"><%= h m.path %></td><td><%= h m.kind %></td><td><%= Array(m.packages).size %></td><td class="mono muted"><%= h Array(m.unpinned).first(8).join(", ") %><%= Array(m.unpinned).size > 8 ? " and #{Array(m.unpinned).size - 8} more" : "" %></td></tr>
      <% end -%>
      </table>

      <% if full_list? -%>
      <h2>All packages (<%= package_rows.size %>)</h2>
      <div class="filter"><input id="q" placeholder="Filter: name, version, source, vulnerable…" oninput="filterRows(this.value)"></div>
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
      </main></body></html>
      HTML
  end
end
