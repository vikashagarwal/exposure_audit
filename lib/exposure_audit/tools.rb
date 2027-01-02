# frozen_string_literal: true

require "open3"
require "tmpdir"
require "timeout"
require "rbconfig"
require "json"
require "date"
require "fileutils"
require "stringio"
require "rubygems/package"

module ExposureAudit
  # The scanners this gem runs as separate processes: Brakeman and bundler-audit (both installed with
  # this gem, so the app's Gemfile needs neither) and npm audit (uses npm from PATH when present).
  module Tools
    module_function

    # Path to a gem's executable, whether or not the app's bundle contains it.
    def gem_bin(gem_name, exe)
      Gem.bin_path(gem_name, exe)
    rescue Gem::Exception, LoadError
      nil
    end

    # Runs a command with a timeout; returns [stdout, stderr, exit status or :timeout].
    def run(cmd, chdir:, timeout:, env: {})
      out = +""
      err = +""
      status = nil
      clean = env.merge("BUNDLE_GEMFILE" => nil, "RUBYOPT" => nil, "BUNDLE_BIN_PATH" => nil)
      Open3.popen3(clean, *cmd, chdir: chdir) do |stdin, o, e, wait|
        stdin.close
        reader_o = Thread.new { out << o.read.to_s }
        reader_e = Thread.new { err << e.read.to_s }
        unless wait.join(timeout)
          Process.kill("TERM", wait.pid) rescue nil
          sleep 2
          Process.kill("KILL", wait.pid) rescue nil
          status = :timeout
        end
        reader_o.join(5)
        reader_e.join(5)
        unless status
          st = wait.value
          status = st.exitstatus || "signal #{st.termsig}"
        end
      end
      [out, err, status]
    end

    # The project's files on disk: the root itself, or (for --ref) a temporary export of that commit. With
    # `paths`, only those files are exported (a large repository's whole commit can be gigabytes).
    def with_tree(source, paths: nil)
      return yield(source.root) unless source.ref

      dir = Dir.mktmpdir("exposure_audit")
      begin
        cmd = ["git", "-C", source.root, "archive", "--format=tar", source.ref]
        cmd += ["--"] + paths if paths
        archive, = Open3.capture2(*cmd, binmode: true)
        untar(archive, dir)
        yield dir
      ensure
        remove_tree(dir)
      end
    end

    # Deletes a temporary tree. On Windows, Ruby cannot list a folder whose path is longer than 260
    # characters, so what cannot be deleted stays in the temp folder instead of failing the scan.
    def remove_tree(dir)
      FileUtils.rm_rf(dir)
    end

    # Unpacks `git archive` tar output into dir without a tar command. Long paths come in pax "x" headers,
    # which RubyGems' reader does not apply itself. Symlinks are skipped (Windows needs extra rights to make
    # them); nothing is written outside dir.
    def untar(data, dir)
      root = File.expand_path(dir)
      long_name = nil
      Gem::Package::TarReader.new(StringIO.new(data)) do |tar|
        tar.each do |entry|
          flag = entry.header.typeflag
          if flag == "x"
            long_name = pax_path(entry.read.to_s)
            next
          end
          next if flag == "g"

          name = long_name || entry.full_name
          long_name = nil
          dest = File.expand_path(name, root)
          next unless dest.start_with?("#{root}/")

          if entry.directory?
            FileUtils.mkdir_p(dest)
          elsif entry.file?
            FileUtils.mkdir_p(File.dirname(dest))
            File.binwrite(dest, entry.read.to_s)
          end
        end
      end
    end

    # The "path" record of a pax extended header ("<length> path=<value>\n" records).
    def pax_path(body)
      body = body.b
      pos = 0
      while pos < body.size
        len = body[pos..-1][/\A\d+/].to_i
        break if len <= 0

        key, value = body[pos, len].sub(/\A\d+ /, "").chomp.split("=", 2)
        return value.force_encoding(Encoding::UTF_8) if key == "path"

        pos += len
      end
      nil
    end

    # ------------------------------------------------------------------ Brakeman

    def brakeman(source, config, log: nil)
      if (file = config.dig_s("brakeman", "json_file"))
        path = File.expand_path(file, source.root)
        log&.call("Brakeman: reading #{path}")
        return [parse_brakeman(JSON.parse(File.read(path, encoding: "UTF-8")), path), nil]
      end
      apps = rails_apps(source)
      return [[], nil, "none found: not a Rails app"] if apps.empty?

      bin = gem_bin("brakeman", "brakeman") or return [[], "Brakeman is not installed (it comes with this gem: reinstall exposure_audit)."]
      timeout = config["brakeman"]["timeout_minutes"].to_i * 60
      with_tree(source) do |dir|
        findings = []
        notes = []
        apps.each do |app|
          app_dir = app == "." ? dir : File.join(dir, app)
          out_file = File.join(Dir.tmpdir, "exposure_audit_brakeman_#{Process.pid}.json")
          cmd = [RbConfig.ruby, bin, "-q", "--no-pager", "--no-exit-on-warn", "--no-exit-on-error", "-f", "json", "-o", out_file, app_dir] +
                Array(config["brakeman"]["extra_args"]).map(&:to_s)
          log&.call("Brakeman: analysing #{app == '.' ? 'the app' : app} (can take a while on large apps; timeout #{timeout / 60} min)")
          _out, err, status = run(cmd, chdir: app_dir, timeout: timeout)
          if status == :timeout
            notes << "Brakeman timed out on #{app} after #{timeout / 60} minutes (raise brakeman.timeout_minutes)."
            next
          end
          unless File.exist?(out_file)
            why = err.lines.last(3).join.strip[0, 300]
            why = "it was killed (#{status}), most likely out of memory: give it more memory, or run Brakeman separately and pass --brakeman-json" if why.empty? || status.to_s =~ /signal 9|\A137\z/
            notes << "Brakeman failed on #{app}: #{why}"
            next
          end
          data = JSON.parse(File.read(out_file, encoding: "UTF-8"))
          File.delete(out_file)
          found = parse_brakeman(data, "Brakeman #{data.dig('scan_info', 'brakeman_version')}")
          if app != "."
            found.each do |f|
              f.location = File.join(app, f.location.to_s)
              f.exposure[:evidence] = f.exposure[:evidence].map { |p, l, t| [File.join(app, p.to_s), l, t] }
              f.affects.each { |a| a[:lockfile] = File.join(app, a[:lockfile].to_s) }
            end
          end
          findings.concat(found)
        end
        [findings, notes.empty? ? nil : notes.join(" ")]
      end
    rescue JSON::ParserError, Errno::ENOENT => e
      [[], "Brakeman results could not be read: #{e.message[0, 200]}"]
    end

    # Folders holding a Rails app (config/application.rb; config/environment.rb for Rails 2.x, which has no
    # application.rb), outside vendor, node_modules and tests.
    def rails_apps(source)
      source.files.select { |f| f =~ %r{(\A|/)config/(application|environment)\.rb\z} }
            .map { |f| File.dirname(File.dirname(f)) }.uniq
            .reject { |d| d =~ %r{(\A|/)(vendor|node_modules|spec|test|tmp|examples?|templates?)(/|\z)} }
            .sort_by(&:length).first(5)
    end

    def parse_brakeman(data, label)
      sev = { "High" => "HIGH", "Medium" => "MODERATE", "Weak" => "LOW" }
      Array(data["warnings"]).map do |w|
        Finding.new(
          id: "BRAKEMAN-#{w['fingerprint'].to_s[0, 10]}", kind: :code, title: "#{w['warning_type']}: #{w['message']}"[0, 200],
          summary: w["message"].to_s, details: [w["code"], w["link"]].compact.join("\n"),
          severity: sev.fetch(w["confidence"].to_s, "LOW"), confidence: w["confidence"],
          location: [w["file"], w["line"]].compact.join(":"), references: [w["link"]].compact,
          affects: [{ package: "app code", version: "", ecosystem: "code", lockfile: w["file"], origin: :code, fixed_in: [] }],
          found_by: ["brakeman"], exposure: { verdict: "Yes", reason: "In the app's own code (#{label}). Confidence: #{w['confidence']}.", evidence: [[w["file"], w["line"].to_i, w["code"].to_s[0, 200]]] }
        )
      end
    end

    # ------------------------------------------------------------------ bundler-audit

    def bundler_audit(source, manifests, config, log: nil)
      lockfiles = manifests.select { |m| m.kind == :gemfile_lock }
      bin = gem_bin("bundler-audit", "bundle-audit")
      return lockfiles.empty? ? [[], nil, "none found"] : [[], "bundler-audit is not installed (it comes with this gem)."] unless bin

      findings = []
      errors = []
      failed = []
      problem = AdvisoryDb.update(bin, refresh: config["bundler_audit"]["update"], log: log) # the Ruby CVEs are read from it too
      return [[], problem, "none found"] if lockfiles.empty?
      return [[], problem] if problem && !AdvisoryDb.there?(AdvisoryDb.path)

      errors << problem if problem
      ignores = Array(config["bundler_audit"]["ignore"]).map(&:to_s)
      lockfiles.each do |m|
        Dir.mktmpdir("exposure_audit_ba") do |dir|
          # Without BUNDLED WITH: RubyGems would activate that exact Bundler version (crash when it is not installed)
          # and an older Bundler refuses the file. The gem list is all bundler-audit needs.
          File.write(File.join(dir, "Gemfile.lock"), source.read(m.path).to_s.sub(/^BUNDLED WITH\n.*\n?/, ""))
          File.write(File.join(dir, "Gemfile"), "")
          cmd = [RbConfig.ruby, bin, "check", "--gemfile-lock", "Gemfile.lock", "--format", "json", "--quiet"]
          cmd += ["--ignore", *ignores] unless ignores.empty?
          out, err, st = run(cmd, chdir: dir, timeout: 300, env: { "BUNDLER_AUDIT_DB" => AdvisoryDb.path })
          json = out[/\{.*\}/m]
          begin
            data = JSON.parse(json.to_s)
          rescue JSON::ParserError
            errors << "bundler-audit on #{m.path} failed (exit #{st}): #{(err.empty? ? out : err).strip.lines.first.to_s.strip[0, 200]}"
            failed << m.path
            next
          end
          Array(data["results"]).each do |r|
            if r["type"] == "unpatched_gem"
              findings << bundler_audit_finding(r, m.path)
            elsif r["type"] == "insecure_source"
              errors << "#{m.path}: insecure gem source #{r['source']}"
            end
          end
        end
      end
      log&.call("bundler-audit: #{findings.size} advisories")
      # A note alone (an older list, an insecure source) does not mean that it did not run.
      [findings, errors.empty? ? nil : errors.join("; "), "#{findings.size} advisories#{", but it failed on #{failed.join(', ')}" if failed.any?}"]
    end

    def bundler_audit_finding(r, lockfile)
      adv = r["advisory"] || {}
      gem = r["gem"] || {}
      ids = [adv["cve"] && "CVE-#{adv['cve']}", adv["ghsa"] && "GHSA-#{adv['ghsa']}", adv["osvdb"] && "OSVDB-#{adv['osvdb']}", adv["id"]].compact
      crit = adv["criticality"].to_s.upcase
      crit = "MODERATE" if crit == "MEDIUM"
      score = adv["cvss_v3"] || adv["cvss_v2"] || AdvisoryDb.cvss_v4(adv["path"])
      Finding.new(
        id: ids.first, aliases: ids.drop(1), kind: :package, title: adv["title"].to_s, summary: adv["title"].to_s,
        details: adv["description"].to_s[0, 1500], more: adv["description"].to_s[1500, 20_000], severity: crit.empty? ? (Cvss.rating(score&.to_f) || "UNRATED") : crit,
        score: score, published: adv["date"].to_s[0, 10], references: [adv["url"]].compact,
        affects: [{ package: gem["name"], version: gem["version"], ecosystem: "RubyGems", lockfile: lockfile, origin: :lockfile,
                    fixed_in: Array(adv["patched_versions"]) }],
        found_by: ["bundler-audit"]
      )
    end

    # ------------------------------------------------------------------ pip resolve

    # `rel` (a path written in a file under `dir`) as a project path with "/" separators, or nil when it is
    # absolute or leaves the project. Plain string work, so it is the same on Windows (no drive letters).
    def project_path(dir, rel)
      rel = rel.tr("\\", "/")
      return nil if rel.start_with?("/") || rel =~ /\A[A-Za-z]:/

      parts = []
      ((dir == "." ? "" : dir.tr("\\", "/")).split("/") + rel.split("/")).each do |part|
        next if part.empty? || part == "."
        return nil if part == ".." && parts.empty?

        part == ".." ? parts.pop : parts << part
      end
      parts.empty? ? nil : parts.join("/")
    end

    # The requirements files pip will read: these, and the files they include with -r / -c, inside the project.
    def requirement_files(source, paths)
      seen = []
      queue = paths.dup
      until queue.empty?
        path = queue.shift
        next if seen.include?(path)

        text = source.read(path) or next
        seen << path
        text.each_line do |line|
          next unless line =~ /\A\s*(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)/

          inc = project_path(File.dirname(path), Regexp.last_match(1))
          queue << inc if inc
        end
      end
      seen
    end

    # For requirements files with unpinned lines, the exact versions pip would install today (transitive ones
    # too), added to that manifest. Nothing is installed: `pip install --dry-run --report`.
    def python_resolve(source, manifests, config, log: nil)
      targets = manifests.select { |m| m.kind == :requirements && !Array(m.unpinned).empty? }
      return [0, nil] if targets.empty?

      names = Gem.win_platform? ? %w[py python python3] : %w[python3 python]
      python = names.lazy.map { |n| which(n) }.find(&:itself) or return [0, "Unpinned Python requirements not resolved: python3 is not on PATH."]
      timeout = config["python"]["timeout_minutes"].to_i * 60
      added = 0
      errors = []
      with_tree(source, paths: requirement_files(source, targets.map(&:path))) do |dir|
        targets.each do |m|
          Dir.mktmpdir("exposure_audit_pip") do |tmp|
            report = File.join(tmp, "report.json")
            log&.call("pip: resolving #{m.path}")
            cmd = [python, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet", "--disable-pip-version-check",
                   "--no-input", "--report", report, "-r", File.join(dir, m.path)]
            _out, err, status = run(cmd, chdir: File.dirname(File.join(dir, m.path)), timeout: timeout, env: { "PIP_TARGET" => tmp })
            unless status.is_a?(Integer) && status.zero? && File.exist?(report)
              # Debian and Ubuntu ship python3 without pip.
              next errors << "pip is not installed for #{python} (on Debian/Ubuntu: sudo apt install python3-pip)" if err.include?("No module named pip")

              errors << "#{m.path}: #{status == :timeout ? 'timed out' : err.lines.reject { |l| l.strip.empty? }.last(2).join(' ').strip[0, 200]}"
              next
            end
            have = m.packages.map { |p| p.name.downcase }
            Array(JSON.parse(File.read(report, encoding: "UTF-8"))["install"]).each do |i|
              name = i.dig("metadata", "name").to_s
              version = i.dig("metadata", "version").to_s
              next if name.empty? || version.empty? || have.include?(name.downcase)

              m.packages << Package.new(name: name, version: version, ecosystem: "PyPI", lockfile: m.path, direct: i["requested"] ? true : false,
                                        dev: m.path =~ /dev|test/i ? true : false, parents: [], origin: :resolved,
                                        note: "not pinned: resolved by pip on #{Date.today} (what `pip install -r #{File.basename(m.path)}` picks today)")
              added += 1
            end
          end
        end
      end
      [added, errors.empty? ? nil : "pip could not resolve: #{errors.join('; ')}"]
    rescue JSON::ParserError => e
      [added || 0, "pip report unreadable: #{e.message[0, 120]}"]
    end

    # ------------------------------------------------------------------ npm audit

    def npm_audit(source, manifests, config, log: nil)
      locks = manifests.select { |m| m.kind == :npm }
      others = manifests.count { |m| %i[yarn pnpm bun].include?(m.kind) }
      osv_only = "npm audit only reads package-lock.json; #{others} yarn/pnpm/bun lockfile(s) were checked through OSV.dev only" if others.positive?
      return [[], osv_only, "none found: no package-lock.json"] if locks.empty?

      npm = which("npm") or return [[], "npm audit skipped: npm is not on PATH."]
      findings = []
      errors = []
      timeout = config["npm_audit"]["timeout_minutes"].to_i * 60
      version = npm_version(npm)
      major = version.to_s[/\A\d+/].to_i
      if version && major < 6
        return [[], "npm audit skipped: npm #{version} has no audit command (it arrived in npm 6, which ships with Node.js 10); " \
                    "the npm lockfiles were checked through OSV.dev only."]
      end

      # A few lockfiles at a time (npm audit mostly waits on the registry); results are kept in lockfile order.
      runs = Compat.parallel_map(locks, 4) do |m|
        found = []
        errs = []
        npm_audit_one(source, m, npm, major, config, timeout, found, errs, log)
        [found, errs]
      end
      runs.each do |found, errs|
        findings.concat(found)
        errors.concat(errs)
      end
      ran = "#{findings.size} advisories" if errors.empty? # so that the note about the other lockfiles is no failure
      log&.call("npm audit: #{findings.size} advisories")
      notes = errors + [osv_only].compact
      [findings, notes.empty? ? nil : notes.join("; "), ran]
    end

    def npm_audit_one(source, m, npm, major, config, timeout, findings, errors, log)
      text = source.read(m.path).to_s
      lock_version = (JSON.parse(text)["lockfileVersion"].to_i rescue 0)
      if major == 6 && lock_version >= 3
        errors << "npm audit on #{m.path}: npm 6 cannot read lockfileVersion #{lock_version} (written by npm 9 or newer); checked through OSV.dev only"
        return
      end

      Dir.mktmpdir("exposure_audit_npm") do |dir|
        dir_of = File.dirname(m.path)
        pj = source.read(dir_of == "." ? "package.json" : File.join(dir_of, "package.json"))
        File.write(File.join(dir, "package.json"), pj || "{}")
        File.write(File.join(dir, File.basename(m.path)), text)
        cmd = [npm, "audit", "--json", "--package-lock-only"]
        # npm 7 renamed --production to --omit=dev.
        cmd << (major == 6 ? "--production" : "--omit=dev") if config["npm_audit"]["omit_dev"]
        log&.call("npm audit: #{m.path}")
        out, err, st = run(cmd, chdir: dir, timeout: timeout)
        next errors << "npm audit on #{m.path} timed out" if st == :timeout

        data = begin
          JSON.parse(out)
        rescue JSON::ParserError
          errors << "npm audit on #{m.path}: #{(err.empty? ? out : err).strip.lines.last.to_s[0, 200]}"
          next
        end
        next errors << "npm audit on #{m.path}: #{data.dig('error', 'summary') || data['error']}"[0, 250] if data["error"]

        findings.concat(data["advisories"] ? npm6_findings(data, m) : npm_findings(data, m))
      end
    end

    # "10.9.2" for the npm at this path, nil when it does not answer.
    def npm_version(npm)
      out, _err, st = run([npm, "--version"], chdir: Dir.pwd, timeout: 60)
      st != :timeout && out.to_s.strip =~ /\A\d+\.\d+/ ? out.strip : nil
    rescue SystemCallError
      nil
    end

    def npm_severity(value)
      sev = value.to_s.upcase
      return "MODERATE" if sev == "MEDIUM"
      return "LOW" if sev == "INFO"

      SEVERITY_ORDER.key?(sev) ? sev : "UNRATED"
    end

    # npm 6 (Node.js 10 to 14) reports one entry per advisory under "advisories", with the installed
    # versions under "findings"; npm 7 and newer report per package under "vulnerabilities" (npm_findings).
    def npm6_findings(data, manifest)
      versions = manifest.packages.group_by(&:name)
      Array(data["advisories"]).map do |_key, adv|
        name = adv["module_name"].to_s
        ghsa = adv["github_advisory_id"] || adv["url"].to_s[%r{GHSA-[\w-]+}]
        found = Array(adv["findings"])
        installed = found.map { |x| x["version"] }.compact.uniq
        copies = if installed.empty? then npm_affected(versions[name], adv["vulnerable_versions"])
                 else Array(versions[name]).select { |p| installed.include?(p.version) }
                 end
        installed = copies.map(&:version).uniq if installed.empty?
        Finding.new(
          id: ghsa || Array(adv["cves"]).first || "NPM-#{adv['id']}", kind: :package, title: adv["title"].to_s,
          summary: adv["title"].to_s, details: adv["overview"].to_s[0, 1500], severity: npm_severity(adv["severity"]),
          score: adv.dig("cvss", "score"), vector: adv.dig("cvss", "vectorString"), references: [adv["url"]].compact,
          affects: (installed.empty? ? [nil] : installed).map do |ver|
            { package: name, version: ver || adv["vulnerable_versions"], ecosystem: "npm", lockfile: manifest.path, origin: :lockfile,
              fixed_in: adv["patched_versions"].to_s.empty? || adv["patched_versions"] == "<0.0.0" ? [] : ["#{name} #{adv['patched_versions']}"],
              dev: npm6_dev?(found, copies.empty? ? versions[name] : copies) }
          end,
          found_by: ["npm-audit"]
        )
      end
    end

    # npm 6 marks dev-only findings with "dev" only in some releases; otherwise the lockfile says.
    def npm6_dev?(found, packages)
      flagged = found.select { |x| x.key?("dev") }
      return true if !flagged.empty? && flagged.all? { |x| x["dev"] }
      return nil unless flagged.empty?

      !Array(packages).empty? && Array(packages).all? { |p| p.dev == true } ? true : nil
    end

    def npm_findings(data, manifest)
      versions = manifest.packages.group_by(&:name)
      Array(data["vulnerabilities"]).flat_map do |name, v|
        Array(v["via"]).select { |x| x.is_a?(Hash) }.map do |via|
          ghsa = via["url"].to_s[%r{GHSA-[\w-]+}]
          sev = npm_severity(via["severity"])
          copies = npm_affected(versions[name], via["range"])
          installed = copies.map(&:version).uniq
          Finding.new(
            id: ghsa || "NPM-#{via['source']}", kind: :package, title: via["title"].to_s, summary: via["title"].to_s,
            severity: sev, score: via.dig("cvss", "score"), vector: via.dig("cvss", "vectorString"),
            references: [via["url"]].compact,
            affects: (installed.empty? ? [nil] : installed).map do |ver|
              { package: name, version: ver || v["range"], ecosystem: "npm", lockfile: manifest.path, origin: :lockfile,
                fixed_in: v["fixAvailable"].is_a?(Hash) ? ["#{v['fixAvailable']['name']}@#{v['fixAvailable']['version']}"] : [],
                npm_audit_fix: v["fixAvailable"] ? true : false, # npm knows a fix, but does not always say which version
                dev: copies.all? { |p| p.dev == true } ? true : nil }
            end,
            found_by: ["npm-audit"]
          )
        end
      end
    end

    # npm names the package, not which of its installed copies the advisory is about: the ones in its range. All of them
    # when none is, as npm did find one.
    def npm_affected(packages, range)
      inside = Array(packages).reject { |p| NpmRange.outside?(range, p.version) }
      inside.empty? ? Array(packages) : inside
    end

    # Full path of a command on PATH. On Windows, commands have extensions (npm.cmd, python.exe, py.exe),
    # tried in PATHEXT order, and PATH entries may be quoted.
    def which(cmd, windows: Gem.win_platform?, path: ENV["PATH"], pathext: ENV["PATHEXT"])
      exts = windows && File.extname(cmd).empty? ? (pathext || ".COM;.EXE;.BAT;.CMD").split(";").reject(&:empty?) : [""]
      sep = windows ? ";" : File::PATH_SEPARATOR
      path.to_s.split(sep).each do |dir|
        dir = dir.delete('"')
        next if dir.empty?

        exts.each do |ext|
          [ext, ext.downcase].uniq.each do |e|
            p = File.join(dir, cmd + e)
            return p if File.file?(p) && (windows || File.executable?(p))
          end
        end
      end
      nil
    end
  end
end
