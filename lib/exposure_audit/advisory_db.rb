# frozen_string_literal: true

module ExposureAudit
  # The ruby-advisory-db that bundler-audit checks with. bundler-audit fetches it with git; on a machine without
  # git the same files are downloaded as one archive (under 1 MB) into this gem's own cache, so nothing is put
  # where a later `git pull` of bundler-audit would trip over it.
  module AdvisoryDb
    URL = "https://codeload.github.com/rubysec/ruby-advisory-db/tar.gz/refs/heads/master"
    MAX_BYTES = 25 * 1_048_576
    KEEP = 6 * 3600 # seconds before the archive is downloaded again

    module_function

    # Where the list is, for bundler-audit (BUNDLER_AUDIT_DB) and for the Ruby CVEs read from it.
    def path
      return ENV["BUNDLER_AUDIT_DB"] if ENV["BUNDLER_AUDIT_DB"]

      !git? && there?(own) || !there?(shared) ? own : shared
    end

    # bundler-audit's own place.
    def shared
      File.join(Gem.user_home, ".local", "share", "ruby-advisory-db")
    end

    def own
      File.join(Http::CACHE_DIR, "ruby-advisory-db")
    end

    def there?(dir)
      File.directory?(File.join(dir, "gems"))
    end

    # The gems an advisory is listed for, by its ids: a flaw in a library that comes with Ruby (rexml, uri) has one file
    # for Ruby and one for the gem. [{ gem: "rexml", platform: nil, patched: [">= 3.4.2"], unaffected: ["< 3.3.3"] }]
    def gems_for(ids)
      files = ids.flat_map { |i| index[i] || [] }.uniq
      files.map do |file|
        e = Compat.yaml_load(File.read(file, encoding: "UTF-8"), [Date])
        { gem: e["gem"].to_s, platform: e["platform"], patched: Array(e["patched_versions"]), unaffected: Array(e["unaffected_versions"]) }
      end
    rescue SystemCallError, Psych::Exception
      []
    end

    # The CVSS 4.0 score in an advisory's file: bundler-audit leaves it out of its answer, and newer advisories often have no other.
    def cvss_v4(file)
      score = File.binread(file.to_s)[/^cvss_v4:\s*["']?(\d+(?:\.\d+)?)/, 1]
      score && score.to_f
    rescue SystemCallError
      nil
    end

    # { "CVE-2025-58767" => [".../gems/rexml/CVE-2025-58767.yml"] }, read once per list.
    def index
      dir = path
      return {} unless there?(dir)

      @index ||= {}
      @index[dir] ||= inside(File.join(dir, "gems")).select { |d| File.directory?(d) }.flat_map { |d| inside(d) }.select { |f| f.end_with?(".yml") }
                                                    .group_by { |f| File.basename(f, ".yml") }
    end

    # What a folder holds, as paths. Not Dir[]: in a pattern, the backslashes of a Windows path are escapes.
    def inside(dir)
      (Dir.entries(dir) - %w[. ..]).sort.map { |f| File.join(dir, f) }
    end

    def git?
      Tools.which("git") ? true : false
    end

    # Brings the list up to date, with git when there is one. refresh: false only makes sure that there is a list.
    # Returns what went wrong, or nil.
    def update(bundle_audit, refresh: true, log: nil)
      return nil if !refresh && there?(path)
      return download(log) unless git?

      log&.call("bundler-audit: updating the ruby-advisory-db")
      _o, e, st = Tools.run([RbConfig.ruby, bundle_audit, "update", "--quiet"], chdir: Dir.tmpdir, timeout: 180)
      return nil if st == 0
      return "bundler-audit update failed (#{e.strip[0, 150]}); checked with the database as last downloaded" if there?(ENV["BUNDLER_AUDIT_DB"] || shared)

      download(log)
    end

    def download(log = nil)
      if ENV["BUNDLER_AUDIT_DB"] # someone else keeps it
        return there?(path) ? nil : "there is no ruby-advisory-db in #{path} (BUNDLER_AUDIT_DB)"
      end
      return nil if there?(own) && Time.now - File.mtime(own) < KEEP

      log&.call("ruby-advisory-db: downloading it without git")
      unpack(Http.get_bytes(URL, max_bytes: MAX_BYTES) || raise(Error, "it is not at #{URL}"))
      nil
    rescue Error, SystemCallError, Zlib::Error, Gem::Package::Error => e
      "the ruby-advisory-db could not be downloaded (#{e.message})#{there?(path) ? '; checked with the one last downloaded' : ''}"
    end

    # Into a new folder first, so a scan running at the same time never sees half a list; beside the final one, as
    # a folder cannot be renamed to another drive.
    def unpack(bytes)
      FileUtils.mkdir_p(File.dirname(own))
      Dir.mktmpdir("advisory-db", File.dirname(own)) do |dir|
        Tools.untar(Zlib::GzipReader.new(StringIO.new(bytes)).read, dir)
        top = inside(dir).find { |d| there?(d) } or raise Error, "the archive holds no advisories"
        FileUtils.rm_rf(own)
        File.rename(top, own)
        FileUtils.touch(own)
      end
    end
  end
end
