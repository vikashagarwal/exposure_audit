# frozen_string_literal: true

module ExposureAudit
  # Is a newly added gem the one that was meant? AI assistants suggest gem names that do not exist, and people
  # mistype them; attackers register such names ("slopsquatting", "typosquatting"). Used by GemDiff for gems new
  # to the project. Fixed rules only: a list of the most downloaded gems shipped with this gem, the project's own
  # gem names, and the gem's download count and first release from rubygems.org.
  module GemNames
    LIST = File.expand_path("popular_gems.txt", __dir__)
    ESTABLISHED = 100_000 # downloads above which a similar name is taken as a gem in its own right
    YOUNG = 30 * 86_400

    IDS = %i[missing lookalike few_downloads].freeze # the signals gem_diff.allow turns off
    HINT = "Checked a new gem and it is the right one? Add its name to gem_diff.allow in .exposure_audit.yml."

    module_function

    # HINT when one of these gem changes was flagged for its name, else nil.
    def hint(changes)
      return HINT if changes.any? { |c| Array(c.signals).any? { |s| IDS.include?(s[:id]) } }

      update = changes.find { |c| c.from && c.risk == "high" && Array(c.signals).none? { |s| s[:id] == :yanked } }
      update && "Read the update and it is fine? Add \"#{update.name} #{update.to}\" to gem_diff.allow in .exposure_audit.yml: only that version is accepted."
    end

    def popular
      @popular ||= File.read(LIST, encoding: "UTF-8").split(/\r?\n/).reject { |l| l.empty? || l.start_with?("#") }.freeze
    end

    # The well-known (or, failing that, the project's own) gem whose name `name` could be mistaken for, or nil:
    # the same letters with other separators (rspec_rails), or one letter added, dropped, changed or swapped.
    # Returns [name, :popular | :project].
    def lookalike(name, known = [])
      return nil if popular.include?(name)

      found = popular.find { |p| similar?(name, p) }
      return [found, :popular] if found

      found = known.find { |k| k != name && similar?(name, k) }
      found && [found, :project]
    end

    def similar?(a, b)
      return false if a == b
      return true if squash(a) == squash(b)
      return false if [a.size, b.size].min < 5 # short names are one letter apart by chance
      return false if a.gsub(/\d+/, "0") == b.gsub(/\d+/, "0") # drive_v2 and drive_v3 are siblings

      one_edit?(a.downcase, b.downcase) && !acronyms?(a, b)
    end

    # aws-sdk-ecs and aws-sdk-eks: names that differ only in a short acronym are siblings too.
    def acronyms?(a, b)
      a = a.split(/[-_]/)
      b = b.split(/[-_]/)
      a.size > 1 && a.size == b.size && a.zip(b).all? { |x, y| x == y || [x.size, y.size].max <= 3 }
    end

    def squash(name)
      name.downcase.delete("-_.")
    end

    # One letter added, dropped, changed, or two neighbours swapped.
    def one_edit?(a, b)
      a, b = b, a if a.size > b.size
      return false if b.size - a.size > 1

      i = 0
      i += 1 while i < a.size && a[i] == b[i]
      return a[i..-1] == b[(i + 1)..-1] if a.size < b.size

      a[(i + 1)..-1] == b[(i + 1)..-1] ||
        (a[i] == b[i + 1] && a[i + 1] == b[i] && a[(i + 2)..-1] == b[(i + 2)..-1])
    end

    def signal(level, id, text)
      { level: level, id: id, text: text, where: [] }
    end

    # rubygems.org has no such gem. `other_hosts`: other gem servers the project uses, where it may come from.
    def missing(name, known, other_hosts)
      like, = lookalike(name, known)
      hint = like ? " Did you mean #{like}?" : ""
      if other_hosts.any?
        return signal("medium", :missing, "is not on rubygems.org; check that it comes from #{other_hosts.join(' or ')}: anyone can register a free name on rubygems.org.#{hint}")
      end

      signal("high", :missing, "is not on rubygems.org: a made-up name (AI assistants invent them), a typo, or a gem removed from there. Anyone can register a free name.#{hint}")
    end

    # A gem that exists. `first`: the time of its first release.
    def signals(name, known, downloads, first, min_downloads)
      out = []
      like, kind = lookalike(name, known)
      if like && downloads < ESTABLISHED
        whose = kind == :popular ? "the well-known" : "this project's"
        out << signal(kind == :popular ? "high" : "medium", :lookalike,
                      "its name is almost the same as #{whose} #{like}, and it has only #{count(downloads)} downloads: check it is the gem you meant")
      end
      if downloads < min_downloads
        young = first && Time.now - first < YOUNG
        out << signal(young ? "high" : "medium", :few_downloads,
                      "#{young ? 'new, and ' : ''}only #{count(downloads)} downloads in all: check it is the gem you meant")
      end
      out
    end

    def count(n)
      n.to_s.reverse.scan(/\d{1,3}/).join(",").reverse
    end

    RUBYGEMS = /(\A|\.)rubygems\.org\z/.freeze
    NOT_RUBYGEMS = /(?:\A|[,\s:])(git|github|gist|bitbucket|path|source)["']?\s*(?::|=>)/.freeze

    # Gems a Gemfile names, taken from rubygems.org (not git:, path: or source: ones, alone or in a block), and
    # the hosts of its other global sources: [names, hosts].
    def gemfile(text)
      names = []
      hosts = []
      blocks = []
      text.to_s.each_line do |raw|
        line = raw.sub(/(\A|\s)#.*/, "").strip
        if line =~ /\Agem[\s(]+["']([^"']+)["'](.*)/
          name = Regexp.last_match(1)
          names << name unless blocks.include?(:other) || Regexp.last_match(2) =~ NOT_RUBYGEMS
        elsif line =~ /\bend\b/ && line !~ /\bdo\b/
          blocks.pop
        elsif line =~ /\A(source|git|github|path|gist)\b.*\bdo\b/
          host = line[%r{\Asource[\s(]+["']https?://([^"'/]+)}, 1]
          blocks << (host && host_name(host) =~ RUBYGEMS ? :block : :other)
        elsif line =~ /\bdo\b\s*(\|[^|]*\|)?\z/ || line =~ /\A(if|unless|case|begin|def|while)\b/
          blocks << :block
        elsif line =~ %r{\Asource[\s(]+["']https?://([^"'/]+)}
          host = host_name(Regexp.last_match(1))
          hosts << host unless host =~ RUBYGEMS
        end
      end
      [names.uniq, hosts.uniq]
    end

    # Only the host is ever kept: a gem server's URL can hold a password.
    def host_name(authority)
      authority.split("@").last.sub(/:\d+\z/, "").downcase
    end
  end
end
