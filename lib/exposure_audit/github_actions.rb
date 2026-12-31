# frozen_string_literal: true

require "zlib"

module ExposureAudit
  # Advisories for GitHub Actions. OSV.dev's query by name and version answers nothing for most of them: they
  # give only version ranges, which OSV does not compare for this ecosystem, and its names are case-sensitive
  # (azure/setup-kubectl is Azure/setup-kubectl there). So the whole list, about 125 KB, is fetched once a day
  # and compared here. The names of the actions a project uses are not sent anywhere.
  module GithubActions
    LIST_URL = "https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip"
    ECOSYSTEM = "GitHub Actions"
    CACHE_TTL = 86_400
    MAX_ZIP = 20 * 1_048_576
    MAX_ENTRY = 5 * 1_048_576

    module_function

    def scan(packages, log: nil)
      list = advisories
      log&.call("GitHub Actions: #{packages.uniq(&:key).size} action versions against #{list.size} advisories")
      packages.group_by(&:key).values.flat_map do |pkgs|
        list.map do |vuln|
          hit = pkgs.select { |p| affects?(vuln, p) && !at_fix?(vuln, p) }
          Osv.build(vuln, hit) unless hit.empty?
        end.compact
      end
    end

    def advisories
      file = Http.cache_file(LIST_URL)
      return JSON.parse(File.read(file, encoding: "UTF-8")) if File.exist?(file) && Time.now - File.mtime(file) < CACHE_TTL

      bytes = Http.get_bytes(LIST_URL, max_bytes: MAX_ZIP)
      raise Error, "OSV.dev's list of GitHub Actions advisories was not found" unless bytes

      list = unzip(bytes).map { |text| JSON.parse(text) }.reject { |v| v["withdrawn"] }
      raise Error, "OSV.dev's list of GitHub Actions advisories is empty" if list.empty?

      FileUtils.mkdir_p(Http::CACHE_DIR)
      File.binwrite(file, JSON.generate(list))
      list
    rescue JSON::ParserError, Zlib::Error => e
      raise Error, "OSV.dev's list of GitHub Actions advisories could not be read (#{e.class})"
    end

    def affects?(vuln, pkg)
      entries(vuln, pkg).any? { |a| in_range?(a, pkg.version) }
    end

    # Every use is pinned to a commit the advisory names as its fix: not affected, whatever version the comment
    # beside it says.
    def at_fix?(vuln, pkg)
      ranges = entries(vuln, pkg).flat_map { |a| Array(a["ranges"]) }.select { |r| r["type"] == "GIT" }
      fixes = ranges.flat_map { |r| Array(r["events"]).map { |e| e["fixed"] } }.compact.map(&:downcase)
      refs = pkg.note.to_s.split(", ").map { |ref| ref.split("@", 2).last.to_s.downcase }
      refs.any? && refs.all? { |ref| fixes.include?(ref) }
    end

    # The advisory's entries about this action. One for owner/repo covers every path in it; one for
    # owner/repo/path covers only workflows that use that path.
    def entries(vuln, pkg)
      used = [pkg.name] + pkg.note.to_s.split(", ").map { |ref| ref.split("@").first.to_s }
      used = used.map(&:downcase)
      Array(vuln["affected"]).select do |a|
        next unless a.dig("package", "ecosystem") == ECOSYSTEM

        name = a.dig("package", "name").to_s.downcase.sub(%r{\Ahttps?://github\.com/}, "").chomp("/")
        !name.empty? && used.any? { |u| u == name || u.start_with?("#{name}/") }
      end
    end

    # OSV's own rule: walk the events in version order; "introduced" starts the affected part, "fixed" and
    # anything above "last_affected" end it.
    def in_range?(affected, version)
      mine = Version.parse(version)
      return false if mine.nil?
      # As written: "1" in this list is the tag v1, not 1.0.0.
      return true if Array(affected["versions"]).any? { |v| v.to_s.sub(/\Av/, "") == version }

      Array(affected["ranges"]).any? do |range|
        next if range["type"] == "GIT"

        events = Array(range["events"]).flat_map { |e| e.to_a }.map { |kind, v| [kind, Version.parse(v)] }.reject { |_, v| v.nil? }
        inside = false
        events.each_with_index.sort_by { |(_, v), i| [v, i] }.each do |(kind, v), _|
          case kind
          when "introduced" then inside = true if v <= mine
          when "fixed" then inside = false if v <= mine
          when "last_affected" then inside = false if v < mine
          end
        end
        inside && (events.any? { |kind, _| %w[fixed last_affected].include?(kind) } || below_last_known?(affected, mine))
      end
    end

    # A range with no end can still name one beside it: "last_known_affected_version_range": "< 3.0.0".
    def below_last_known?(affected, mine)
      m = affected.dig("database_specific", "last_known_affected_version_range").to_s.match(/\A\s*(<=?)\s*(\S+)/)
      limit = m && Version.parse(m[2])
      return true if limit.nil?

      m[1] == "<" ? mine < limit : mine <= limit
    end

    # The text of every .json file in a zip, read from its central directory (Ruby has no zip reader of its own).
    def unzip(bytes)
      tail = bytes.rindex("PK\x05\x06".b)
      raise Error, "OSV.dev's list of GitHub Actions advisories is not a zip file" unless tail

      count, _size, at = bytes[tail + 10, 10].unpack("vVV")
      Array.new(count) do
        raise Error, "OSV.dev's list of GitHub Actions advisories is damaged" unless bytes[at, 4] == "PK\x01\x02".b

        method = bytes[at + 10, 2].unpack("v").first
        packed, size, name_len, extra_len, comment_len = bytes[at + 20, 14].unpack("VVvvv")
        local = bytes[at + 42, 4].unpack("V").first
        name = bytes[at + 46, name_len]
        at += 46 + name_len + extra_len + comment_len
        next unless name.end_with?(".json") && size <= MAX_ENTRY

        skip = bytes[local + 26, 4].unpack("vv").inject(:+)
        data = bytes[local + 30 + skip, packed]
        text = method.zero? ? data : inflate(data)
        text.force_encoding("UTF-8")
      end.compact
    end

    def inflate(data)
      z = Zlib::Inflate.new(-Zlib::MAX_WBITS)
      z.inflate(data)
    ensure
      z.close if z
    end
  end
end
